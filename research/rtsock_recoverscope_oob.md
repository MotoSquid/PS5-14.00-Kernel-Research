# rtsock `sa6_recoverscope` OOB — exploitability assessment

Source: `research/subagent_netcontrol_rtsock2.md` §3.3.  Static only.

## The write

`route_output` parses the user's `AF_ROUTE` message into a `M_TEMP` buffer
(`malloc(round_up_1024(m_len), M_TEMP, M_ZERO)`), then walks the sockaddrs:

```
80d07b4c  movzx eax,byte [r12]     ; sa_len
80d07b51  lea  rcx,[r12+rax]
80d07b55  cmp  rcx,r13             ; r13 = buf+m_len
80d07b58  ja   error               ; ONLY check: sa_len <= remaining
80d07b66  cmp  byte [r12+1],0x1c   ; AF_INET6
80d07b76  call 0x80daa520          ; sa6_recoverscope(sa, 1)  -- ignores sa_len
```

`sa6_recoverscope` (`0x80daa520`) treats `sa` as a full `sockaddr_in6`:

```
uVar7 = *(uint*)(sa+0x18)          ; sin6_scope_id (may be OOB)
if (uVar7 == 0) { embedded-scope path: parse sa+8 .. sa+0x17 }
if (uVar7 != 0 && uVar7 <= max_ifindex && ifp_byindex(uVar7 & 0xffff)) {
    *(ushort*)(sa+0x0a) = bswap16(uVar7);   ; sin6_addr.s6_addr[2..3]
    *(uint*)(sa+0x18)   = 0;                ; sin6_scope_id
}
```

If `sa = buf + m_len - 8` (last 8 bytes, `sa_len <= 8`), the two writes land at
`buf+m_len+2` (2 bytes) and `buf+m_len+0x10` (4-byte zero).  With
`sa = buf + m_len - 0x10` they land at `-6` (in-bounds) and `+8`.  With
`sa = buf + m_len - 0x18` they land at `-0x0e` (in-bounds) and `+0` (next chunk
offset 0).  So the zero-write offset into the next chunk is selectable
(0 / 8 / 0x10) by choosing `sa`'s position.

## The guard is the problem

The guard **reads the same 4 bytes the zero-write overwrites**:
`uVar7 = *(uint*)(sa+0x18)`.  For the explicit path it must satisfy
`uVar7 <= max_ifindex` and `ifp_byindex(uVar7 & 0xffff) != 0`.  So the target
field at the chosen offset must already be a **small valid ifindex (1..max)**.
The embedded path instead requires the next chunk's first 16 bytes to be a
link-local/multicast IPv6 address, with the zone in bytes 2..3 — even more
specific.

Consequences:

- If the next chunk is a free `M_TEMP` chunk (free-list pointer at +0), the
  guard fails.
- If the next chunk is our own sprayed `M_TEMP` buffer (M_ZERO), `uVar7 == 0`
  and the embedded path fails unless the first bytes are link-local — the
  write, if any, is harmless (it only rewrites our buffer).
- To be useful the next chunk must be a **malloc'd kernel object** whose field
  at offset 0/8/0x10 is a small integer (1..max_ifindex) and whose zeroing is
  useful (refcount, length, count).  That is a narrow class: most kernel
  structs use UMA zones (cred, socket, vnode, mbuf, vm_object, ...), not
  `malloc`, so they are not adjacent to the `M_TEMP` chunk at all.

## Primitive shape

A **conditional 4-byte zero-write** (plus a 2-byte `bswap16(ifindex)` write at
+2) into the next `malloc` chunk, gated on that chunk already holding a small
ifindex at the same offset.  It is **not** an arbitrary write and does not
obviously give a refcount-free or a length corruption against a UMA object.

## Grooming options

1. **M_TEMP spray**: fill the 0x400 malloc bucket with controlled 0x400-byte
   `M_TEMP` buffers (e.g. `sendmsg` control data / `getdents`), free a slot,
   then let `route_output` allocate into it.  The next chunk is then a
   controlled buffer — good for proving the OOB fires, useless as a target.
2. **Malloc-object target**: find a `malloc(..., M_..., ...)` object of the
   same size class with a useful small integer at +0/8/0x10 (candidates to
   check: `shmfd` (`M_SHMFD`), `prison`, `filedesc`, `ksem`/`posix_sem`,
   `aio`, Sony `evf`/`osem` if malloc-backed).  Then groom adjacency by
   freeing that object and allocating the `M_TEMP` into the hole, so the
   target sits at the next chunk.
3. **Parser confusion instead of heap target**: place `sa` mid-buffer with a
   short `sa_len` so the fixed-offset writes corrupt the *next* sockaddr's
   `sa_len`; the loop then advances by `SA_SIZE(corrupted_len)` and parses a
   forged sockaddr.  This is in-bounds and fully user-controlled, but it only
   gives a second `sa6_recoverscope` call — the OOB still needs the heap
   guard.

## Verdict

Deterministic write site, but a **weak, guarded zero-write**.  Before spending
boots, the cheap static check is: does any same-size-class malloc object have a
field at +0/8/0x10 that is a small integer and whose zeroing is security
relevant?  If none, this lane is a dead end for a kernel R/W primitive.

## Probe if we proceed

1. `socket(AF_ROUTE, SOCK_RAW, 0)`.
2. Build a 0x400-byte message: `rtm_msglen = 0x400`, a valid `rtm_type`, and
   an `AF_INET6` sockaddr at `buf+0x3f8` with `sa_len = 8`,
   `sin6_family = AF_INET6`, `sin6_scope_id = 0` (embedded) or 1 (explicit).
3. `write(sock, msg, 0x400)`.
4. Spray 0x400-byte `M_TEMP` buffers with `fe80::1` / `+0x10 = 1` before the
   write so the next chunk is controlled; observe whether the route call
   returns a different errno (guard passed) vs EINVAL/ENXIO.

## Refinement — better placement at `sa = buf+m_len-0x18`

`sa6_recoverscope` checks the address bytes at `sa+8` for a link-local /
multicast prefix (`0xfe`/`0xff`) in **both** the explicit and embedded paths.
If `sa` is at the very tail (`buf+m_len-8`), `sa+8` is the next chunk's start,
so the guard requires the adjacent chunk to look like an IPv6 address — no
useful object does.

Better: place `sa` at `buf+m_len-0x18` with `sa_len=0x18`.  Then:
- `sa+8` is **in-bounds** (the user message) -> we control the address check.
- `sa+0x18 = buf+m_len` -> the **next chunk's offset 0**.
- Guard: `uVar7 = *(uint*)(buf+m_len)` must be a valid ifindex (1..max).
- Write: `*(uint*)(buf+m_len) = 0` (4-byte zero), plus a 2-byte in-bounds write.

So the usable primitive is a **conditional 4-byte zero at the next malloc
chunk's offset 0**, gated on that word already being a small ifindex.  The
target must therefore be a `malloc(..., M_..., ...)` object whose first field
is a small integer (refcount / count / length) in 1..max_ifindex.  UMA-zone
objects (cred, socket, vnode, mbuf, vm_object) are not adjacent to `M_TEMP`
chunks at all.

Candidate first-field-small-integer malloc structs to check: `prison.pr_ref`,
`mount.mnt_ref`, `filedesc.fd_refcnt`, `shmfd`, `ksem`, `aio`, and any Sony
malloc-backed `evf`/`osem`.  The VFS/IPC subagent is covering several of
these; cross-check its report before building the probe.

If no such target exists in the matching size class, this lane is a dead end
for a kernel R/W primitive: the write is a guarded zero of a small integer,
not an arbitrary write.

## Quick static check of candidate target objects

Reachable zero-write offsets are `0x18 - sa_len` for `sa_len` in 2..0x18.  The
`sa+8` address check is in-bounds only when `sa_len > 8`, i.e. offsets **0..0xf**;
offsets >= 0x10 require the adjacent chunk itself to start with `fe80`/`ff02`.

| object | refcount offset | size / bucket | usable? |
|---|---|---|---|
| `prison` | `pr_ref` +0x14 | ~0x900 / 0x1000 | +0x10 write hits `pr_id`, +0x14 out of range |
| `mount` | `mnt_ref` ~+0x64 | ~0x300-0x400 / 0x400 | out of range |
| `filedesc` | `fd_refcnt` ~+0x30 | ~0x80 / 0x100 | out of range |
| `shmfd` | `shm_refs` +0x08 | ~0x130 / 0x200 | offset ok, **bucket mismatch** |
| `ksem` | `ks_ref` +0x00 | ~0x80 / 0x80 | offset ok, **bucket mismatch** |
| `evf` | refcount +0x50 | 0x58 / 0x80 | out of range, bucket mismatch |
| `osem` | refcount +0x54 | 0x60 / 0x80 | out of range, bucket mismatch |

No object combines (a) a small integer at an in-range offset with (b) the same
malloc bucket as the `M_TEMP` buffer (0x400+).  The only way to reach a smaller
bucket is page-boundary adjacency (the `M_TEMP` chunk is the last chunk of its
slab page and the next page is a target slab), which is imprecise and still
needs the offset to line up.

**Verdict: A is a dead end for a clean kernel R/W primitive.**  The write is a
guarded zero at a small, non-refcount field of a same-bucket malloc object.
Close the lane.
