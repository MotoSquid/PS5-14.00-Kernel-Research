# `im6o_grow` / `imo_grow` write-after-free — next hardware experiment design

**Status:** design only. No hardware run, no source changes, no commits.
**Target:** PS5 14.00 (`Neko.1400`), sandboxed WebContent (`uid 1`).
**Harness:** `rev=packed-winnerview-self-read1+winscan+linemodel2`, `VERDICT 168`.
**Inputs:** `research/audit_socket_options.md` §2.1, `research/.tmp_decomp/ffffffff80b0f8b0.c`,
`ffffffff80b0e3d0.c`, `ffffffff80b0f490.c`, `research/hardware_results.md`
(probe75/80/81/85/86), `research/unaudited_surface.md`, `PHASE2_PLAN.md` §12,
`AGENT.md` §8–11, `document/en/ps5/src/native/{rop,call,boot}.js`,
`document/en/ps5/src/core.js`, `dump/libkernel_web.sprx`, and the FreeBSD 11.4
sources (`kern_malloc.c`, `kern_mbuf.c`, `vm_machdep.c`).

---

## 0. Verdict

**No-go on a trigger boot.** The chain-length problem is solvable; the
allocation-failure problem is not, with anything WebContent can reach today.

Two independent blockers, in order of severity:

1. **There is no way to force one of the two `M_NOWAIT` reallocs to fail.** The
   premise in the task ("4088 is a kmem bucket, 12264 is page-backed") is
   **wrong for this kernel**. On FreeBSD 11.4 `kmem_zmax = 65536`, so *every*
   growth up to and including `max=1023→2047` is served from a UMA zone
   (`4096`, `16384`, `65536`, …). A fresh slab needs free pages, and a
   `M_NOWAIT` slab allocation fails only when the VM free list is **empty**.
   The largest reachable sink is fd-bounded socket buffers: ~1–2 GB at 4096
   fds, and per-zone mbuf caps (≈2 GB of 2 KiB clusters alone at stock
   defaults) stop it even with unlimited fds. A console with the browser open
   has several GB free and a pagedaemon that refills the free list, so the
   empty-list condition is not reachable. The only structural zone-vs-page
   split is `max=2047→4095` (32760 in the 32768 zone vs 98280 in
   `uma_large_malloc`), which needs 2048 joins and is ~2–3 KB beyond the 64 KB
   stage arena.
2. Even with a failure, the return value is identical (`ETOOMANYREFS`) for the
   harmless both-fail case and the corrupting exactly-one case, so a probe
   cannot "detect" the bug without exercising the dangling pointer. The first
   real attempt is a win-or-panic experiment.

**What *is* worth doing:** (a) an offline/one-boot confirmation that the
compact thread chain can drive 1024 joins (needed for any future attempt);
(b) a single `getrlimit(RLIMIT_NOFILE)` reading, which decides whether the
socket-buffer sink can even be in the right order of magnitude. Neither is a
trigger. Neither should be scheduled ahead of the static P1 work.

Confidence: **high** on the chain arithmetic and the allocator model;
**medium-high** on the pressure ceiling (PS5-specific `nmbclusters`/fd limits
are unreadable from the sandbox); **high** that an fd- and zone-cap-bounded
socket-buffer sink sits below the free-page baseline. The fd limit is the one
unmeasured input.

---

## 1. The bug, restated with the exact failure semantics

`im6o_grow` (0xffffffff80b0f8b0) and `imo_grow` (0xffffffff80b1e460) are
byte-identical in shape (IPv4 offsets +0x1c/+0x20/+0x28):

```c
max = *(u16 *)(imo + 0x0c);                 /* 31, 63, 127, ... 2047        */
if (max < 0x800) {
    newmax = max * 2 + 1;
    a = realloc(imo->membership, newmax * 8,    M_IP6MOPTS,  M_NOWAIT);
    b = realloc(imo->mfilters,   newmax * 0x18, M_IN6MFILTER, M_NOWAIT);
    if (a && b) {
        /* initialise new filter slots, then */
        imo->max = newmax; imo->membership = a; imo->mfilters = b;
    }
    if (a && b) return 0;
    if (a) free(a, M_IP6MOPTS);             /* frees the NEW array          */
    if (b) free(b, M_IN6MFILTER);
}
return ETOOMANYREFS;                        /* 0x3b = 59                    */
```

Three facts that matter and are easy to get wrong:

* **The failing join does not write.** In `ip6_setmoptions` the
  `if (grow() != 0) goto error` precedes the `membership[num] = 0` /
  `count++` sequence (decompiled `0xffffffff80b0e3d0`, lines 198–217).
  `count` and `max` stay equal.
* **`realloc` always moves when growing.** FreeBSD 11.4 `realloc()` only
  returns the old pointer when `size <= alloc && size > alloc/2`; every growth
  here is larger, so it does `malloc + bcopy + free(old)`. Therefore on
  "first succeeds, second fails" the object keeps a pointer to the **old,
  already-freed** array, and the error path frees the new one too.
* **The dangling block is the old array, not the headline size.** At the
  `max=255→511` growth the object points at the freed 255-entry array
  (2040 B, 2048 zone); the 4088 B block is a second, unreferenced free block.
  The sizes that decide the failure are the *new* ones (4088 / 12264).

What the next call does:

| next operation | first touch | effect |
|---|---|---|
| `join` (new group, `count == max`) | `im6o_match_group` walks the freed array (255/511 pointers), then `grow()` again | `realloc(freed)` → malloc reads a freed block, `bcopy` from it, `free()` it a second time → duplicate free / freelist self-loop; if both succeed the object is "healed" onto fresh blocks but the old block stays double-freed |
| `leave` (existing group) | match walk, then the compaction loop `membership[i] = membership[i+1]` for `i = idx .. count-2`, zero the tail, `count--` | direct 8-byte stores of kernel pointers through the freed array (and a decrement of `count` at +0xa) |
| `getsockopt(IPV6_MSFILTER)` | walks `im6o_mfilters` | read of freed memory; no write |
| `close` (also process exit) | `ip6_freemoptions` → `free(membership)`, `free(mfilters)` | frees the already-freed pointer → second duplicate free |

A partial failure therefore leaves a socket that is *internally consistent
enough to keep running* but owns a block that is on a malloc freelist. That is
the primitive: a reclaimable 2040/4088-byte array of kernel pointers that the
socket still trusts.

---

## 2. Q1 — how many joins can the harness actually carry?

### 2.1 Cost per call in the current builder

`build_call_sequence` (`native/rop.js`) emits, for every call:

```
pop_rax + value                       2 qwords
pop_rdi/rsi/rdx/rcx/r8/r9 + value    12 qwords
target address                        1 qword
pop_rdi + result slot + store_rax     3 qwords   (always: boot.js passes RESULT_OFF)
                                     ----------
                                     18 qwords = 144 bytes
final pop_rsp + c1                    2 qwords
```

The guard is `ROP_H + cursor > ROP_LIMIT` with `ROP_LIMIT = ROP_H + 0x1800`,
i.e. **6144 bytes = 768 qwords**. Therefore:

```
floor((768 - 2) / 18) = 42 calls, including the prepended getpid
=> 41 POC calls, of which one must be the socket => 39 joins maximum
```

That only reaches the **first** growth (`31→63`, at join #32). probe85 (32
joins + socket + leave + errno = 36 calls, 650 qwords) is already at 85 % of
the budget. **256/512/2048 joins do not fit in the checked-in main chain.**

The `ROP_TOO_LONG|6384` figure is not reproducible from the checked-in code:
6384 = `0x18F0` is 6384 *bytes* (798 qwords, 44 calls) if the beacon printed a
byte cursor, or 6384 *qwords* (51072 bytes, ~`0xC780`) if it printed a qword
cursor. Either way it describes an experimental enlarged window, not this
`rop.js`. Design against 768 qwords.

### 2.2 Three mechanisms, with arithmetic

| mechanism | bytes/join | capacity | calls | joins reached | growth reached |
|---|---:|---:|---:|---:|---|
| main chain as checked in (18 qwords, 144 B) | 144 | 768 qwords | 42 | **39** | 31→63 only |
| main chain, window `0x4000..0xE000` (0xA000 B) + `RESULT_OFF=0xE000` | 144 | 5120 qwords | 284 | **281** | **max=255** |
| main chain, window `0x4000..0x10000` (0xC000 B) + results below `ROP_H` | 144 | 6144 qwords | 341 | **338** | max=255 |
| thread chain, full form (error-safe) | 104 | 64 KB arena | ~560 | ~540 | max=511 (tight) |
| thread chain, compact (rdx+rcx reload + stub) | 40 | 64 KB arena | ~1230 | **~1200** | **max=1023** |
| thread chain, 2048 joins | 40 | needs ~98 KB | — | — | **no** |

Main-chain extension is a two-constant change (`ROP_LIMIT`, `RESULT_OFF`) and
keeps per-call `POC_RESULT` logging, which is very valuable. It stops at 256
joins: 515 calls for 512 joins = 9270 qwords, far over any window that does not
collide with `HEAP_OFFSET` or the results. **max=255 is the main-chain
ceiling.**

### 2.3 The compact thread chain (the only way to max=1023)

The libkernel_web stub for syscall 105 is at RVA `0x1c420`:

```
48 c7 c0 69 00 00 00   mov rax, 0x69        ; setsockopt
49 89 ca               mov r10, rcx
0f 05                  syscall
72 01                  jb  errno_path
c3                     ret
```

It preserves `rdi/rsi/r8/r9` on the success path and sets `rax` itself, so a
hand-built chain needs only `rdx` (overwritten with `retval[1]` by
`cpu_set_syscall_retval`) and `rcx` reloaded per join:

```
pop_rdx + 0x80000c     ; name 12 | sandbox-bypass bit 23   (rdx is clobbered:
                       ;   cpu_set_syscall_retval writes retval[1] into tf_rdx)
pop_rcx + &mreq[i]     ; the only genuinely varying argument
<stub 0x1c420>         ; 8 bytes
= 40 bytes per join
```

`cpu_set_upcall` sets `rsp = ((stack_base + stack_size) & ~0xf) - 8` and stores
a 0 sentinel there, so with the chain placed at `stack_base + stack_size` and
`entry = pop_rax` the chain starts exactly at its first qword (this is the
probe39 pattern, now confirmed from `sys/amd64/amd64/vm_machdep.c`).

Budget for **1024 joins** (the `max=1023→2047` growth, join #1024):

```
header (set rdi=5, rsi=0, rdx=0x80000c, r8=8)     64 B
1024 * 40                                      40,960 B
31 argument reloads (before joins 32..992)      1,984 B
tail (store last rax, thr_exit)                    48 B
mreq table 1024 * 8                             8,192 B
thread stack 0x400 + tls 0x400 + param 0x68       2,168 B
                                                --------
                                               ~52.2 KB  of 64 KB
```

**2048 joins** need `2048*40 + 2048*8 = 98,304 B`, i.e. 1.5× the arena. Only a
gadget that sets `rdx` and advances `rcx` for free (module-scan candidates:
`mov edx, imm32; ret`, `add rcx, 8; ret`) brings 2048 into range, and even then
it is ~80 KB. **Treat 2048 as out of scope.**

Two caveats that decide whether the compact chain is usable:

* **Any syscall error jumps to the shared errno path**, which calls
  `__error()` and clobbers `rdi/rsi/rdx/r8`. The thread must have the fake TCB
  (`[tls+0x10] = tls+0x200`, `errno` at `tls+0x388`, probe37/39 pattern) or the
  error path itself is fatal. After an error the compact chain is running on
  garbage argument registers; the calls then fail benignly (`EBADF`/`EINVAL`)
  but the run is over.
* Mitigate by reloading all four fixed args every 32 joins (+64 B per 32
  joins, ~1.6 B/join) and by putting only `pop_rdi/store_rax/thr_exit` after
  the final join, so a failure *at the boundary* is still logged.

### 2.4 Answer to Q1

The current chain carries 39 joins (32 demonstrated). A two-constant window
extension carries 256 joins and reaches `max=255`. A single `thr_new` thread
with a 40-byte-per-join chain carries 1024 joins (≈52 KB of the 64 KB arena)
and reaches `max=1023`. **2048 joins (`max=2047`) is not reachable** without a
new gadget or a larger stage, and it is the only growth with a structural
zone-vs-page split — which is unfortunate, because that split is the one that
would not need a page-starvation race.

---

## 3. Q2 — does splitting joins across sockets help?

**No for the count.** `im6o_*` lives in the `inpcb`'s `ip6_moptions`
(`in6p_moptions +0x128`); the arrays and `max` are per socket. Only the target
socket's `max` advances, so only the target socket can hit `count == max`.
Joins on other sockets never touch it.

**Yes for two secondary purposes:**

* *Pressure*: each socket at `max=255` holds 2040 + 6120 B of arrays plus 255
  `in_multi`/`ip_multi` objects (≈100–300 KB total). A thousand such sockets
  is a few hundred MB — an order of magnitude worse than socket buffers per fd,
  so it is not a useful sink.
* *Zone seeding*: a throwaway socket driven to a given `max`, then closed,
  frees arrays of a known size **of the same malloc type** (`M_IP6MOPTS` /
  `M_IN6MFILTER`). This is the type-safe seed discussed in §4.3. Caveat: closing
  it also frees the matching `mfilters` array into the *larger* zone, which is
  exactly the zone the trigger wants empty. Seed with the membership array of
  one throwaway socket and drain/pollute carefully, or use `IPV6_MSFILTER`
  (different type, same zones only if `numzones == 1`).

Threads *can* share the target socket: the `inp` lock serialises the joins and
`count` increments monotonically. Splitting across threads is equivalent to
one thread for this purpose (and harder to keep error-safe), so use one thread.

---

## 4. Q3 — what can force exactly one realloc to fail?

### 4.1 The allocator model is not what the task assumed

FreeBSD 11.4 `kern_malloc.c`:

```c
#define KMEM_ZMAX 65536
static u_long kmem_zmax = KMEM_ZMAX;   /* only lowered to PAGE_SIZE if RAM < 128 MB */
...
if (size <= kmem_zmax) { ... uma_zalloc(kmemzones[indx].kz_zone[...]) }
else { size = roundup(size, PAGE_SIZE); uma_large_malloc(size, flags); }
```

with zones `16, 32, 64, … 4096, 8192, 16384, 32768, 65536`. The 14.00 kernel
contains the `kmem_zmax` string and zone-name strings up to `65536`, and
`realloc`/`malloc` have the stock shape, so this applies.

Consequences:

* `4088 → 4096 zone`, `12264 → 16384 zone`, `8184 → 8192`, `24552 → 32768`,
  `16376 → 16384`, `49128 → 65536`.
* **The only page-backed (`uma_large_malloc`) request in the whole schedule is
  98280 at `max=2047→4095`.** Everything else is a UMA zone slab.
* There is no "kmem bucket vs page-backed" asymmetry to exploit at
  `max=255`/`511`. Both allocations need a fresh slab whenever their zone has
  no cached free item, and a fresh slab needs free VM pages.

### 4.2 What "exactly one fails" really requires

`uma_zalloc(zone, M_NOWAIT)` tries, in order: per-CPU free bucket → zone free
list → `slab_zalloc` → `kmem_malloc(..., M_NOWAIT)` → `vm_page_alloc` with
`VM_ALLOC_NOWAIT`. `M_NOWAIT` does **not** wait for the pagedaemon and does not
reclaim; it returns NULL when the free page list is empty at that instant
(a multi-page slab needs N successful page allocations in a row, so it fails if
the list empties at any point in the loop).

Therefore the only way to get the wanted outcome ("membership succeeds,
mfilters fails") is:

1. the membership request is served **from a per-CPU zone cache** (zero pages),
2. the mfilters request needs a **fresh slab** and the free page list hits
   **zero** during it.

Because `free()` returns objects to the zone, not to the VM, a `M_IP6MFILTER`
temp (`IPV6_MSFILTER(nsrcs=32)` allocates exactly 4096) both seeds (1) and
demonstrates the mechanism. But (2) is the wall.

### 4.3 The growth table (all numbers verified from `imo_grow`)

Join #N is the join that sees `count == max == N-1` and grows.

| join | max→new | new membership (zone) | new mfilters (zone) | old membership (referenced after a partial failure) | seed `IPV6_MSFILTER` nsrcs |
|---:|---|---|---|---|---:|
| 32 | 31→63 | 504 (512) | 1512 (2048) | 248 (256) | 4 |
| 64 | 63→127 | 1016 (1024) | 3048 (4096) | 504 (512) | 8 |
| 128 | 127→255 | 2040 (2048) | 6120 (8192) | 1016 (1024) | 16 |
| 256 | 255→511 | 4088 (4096) | 12264 (16384) | **2040 (2048)** | 32 |
| 512 | 511→1023 | 8184 (8192) | 24552 (32768) | **4088 (4096)** | 64 |
| 1024 | 1023→2047 | 16376 (16384) | 49128 (65536) | 8184 (8192) | 128 |
| 2048 | 2047→4095 | 32760 (32768) | 98280 (**uma_large, 24 pages**) | 16376 (16384) | none (max 16384) |

Note the last column: `IPV6_MSFILTER` is capped at `nsrcs ≤ 128`, so it can seed
zones up to 16384 only. That makes `max=2047→4095` unseedable *and*
unreachable.

### 4.4 Pressure sources, ranked, with byte counts

All are evaluated against the requirement "hold the VM free list at zero for
the microseconds of one 4–17 page slab allocation".

1. **Socket buffers with queued TCP/unix data — the only serious lever.**
   `SO_RCVBUF`/`SO_SNDBUF` are clamped to 0x80000 (512 KiB) by `sosetopt`
   (`0x80000 < val` clamp at `0xffffffff807147xx`). A loopback TCP connection
   can pin roughly 512 KiB in the receiver's `so_rcv` **plus** 512 KiB in the
   sender's `so_snd`, i.e. **~1 MiB per 2 fds**; a unix socketpair pins ~512 KiB
   per 2 fds. Total = `fds/2 MiB`. At `RLIMIT_NOFILE=1024` → 512 MiB;
   at 4096 → 2 GiB; at 8192 → 4 GiB. Sandbox allows it (`socketpair` confirmed,
   `socket(AF_INET)` confirmed, `send` confirmed via probe75). **But**: each
   queued byte is also bounded by the mbuf zones (`nmbclusters` etc.), and
   reaching several GiB needs tens of thousands of fds. The `vm_lowmem` handler
   does run `mb_reclaim`, but in 11.4 `tcp_drain` only flushes reassembly
   queues, so it does **not** reliably free queued `so_rcv`/`so_snd` data; the
   real constraints are the fd count and the per-zone caps, not a drain.
2. **mbuf caps as computed by 11.4 defaults.** `maxmbufmem =
   min(physmem, vm_kmem_size)/2` and `vm_kmem_size = physmem` on amd64
   (`VM_KMEM_SIZE_SCALE=1`), so on 16 GB: `maxmbufmem = 8 GiB`,
   `nmbclusters = 8 GiB/2 KiB/4 = 1,048,576` → **2 GiB of clusters**;
   `nmbjumbop` another ~2 GiB (`m_getm2` uses 4 KiB jumbo pages for sends
   >2 KiB); `nmbufs` ~1.6 GiB. The *caps* allow several GiB, but the *fd-bound
   queue* cannot reach them, and PS5 may tune them down (unreadable:
   `kern.ipc.*` sysctls are blocked).
3. **`IPV6_2292PKTOPTIONS` transient mbuf allocation.** `soopt_getm` is
   `M_WAITOK` in syscall context, and the size cap is
   `nmbclusters*MCLBYTES/4 ≈ 512 MiB` per call. This can push free pages to the
   pagedaemon's floor and *hold* them there for a 512 MiB copyin, but `M_WAITOK`
   waits instead of failing, so the free list never goes to zero; it just
   hovers at `vm_page_free_min`, where `M_NOWAIT` allocations still succeed.
   It also needs a 512 MiB user mapping (probably outside WebContent's budget).
   Useful only as a DoS.
4. **`shm_open` + `mmap` + touch (anonymous memory).** Consumes physical pages
   but is charged to WebContent's own budget; the stage boot already OOMs at
   times with ~100 MB of carriers, so the reachable anon footprint is likely
   well under 1 GiB, and none of it is kernel memory. It reduces the baseline
   somewhat but cannot reach zero.
5. **Many sockets with 255 memberships.** ~16 KiB of arrays + ~100–300 KiB of
   `in_multi` per socket. 1000 sockets ≈ 0.3 GiB, at the cost of 1000 fds and
   256 000 joins. Strictly worse than (1) per fd and per syscall.
6. **Sony allocation syscalls.** `apr_ctrl` cmd 0x32 is an unbounded
   `malloc(N<<4, M_WAITOK|M_ZERO)` but is cred-gated and `M_WAITOK`
   (`research/audit_sony_buffers.md`); `blockpool_map`/`mmap_dmem` are gated;
   `namedobj_create` is reachable but its objects are ~0x100 B. `evf_*` /
   `osem_*` are unprobed but small-object zones. None is a page sink.
7. **UMA churn (send/recv loops, mmap/munmap loops).** Freeing does not return
   pages to the VM; UMA keeps slabs/kegs. Churn warms caches and then stops
   consuming pages. It cannot outrun the pagedaemon in steady state.
8. **Kernel VA (kmem arena) exhaustion.** `vm_kmem_size = physmem` (16 GB);
   reaching it would need 16 GB of kernel VA. Dead end.

**Conclusion for Q3.** The only mechanism that could produce the failure is a
transient empty free list. The largest reachable sink is fd- and zone-cap
bounded: ~1–2 GiB at 4096 fds, against a console that has several GiB free and
a pagedaemon that refills the list. No combination of the listed primitives can
hold the free page list at zero long enough for a 4–17 page `M_NOWAIT` slab
allocation. `shm`/anon memory does not help because it is process-budget-bound;
the kernel's own caps are the binding constraint, not RAM.

**What would change this:** a measured free-page floor (a kernel read), a
non-drainable kernel-memory sink of several GiB, a `zone_set_max`-style limit
on a malloc zone, or evidence that PS5 sets `nmbclusters`/`maxmbufmem` far
below the stock values.

---

## 5. Q4 — expected observable, and the safest first probe

### 5.1 Outcomes of a boundary join under pressure

| case | return | state | later observable |
|---|---|---|---|
| both reallocs succeed | 0 | normal, `max` advanced | none |
| both reallocs fail | `ETOOMANYREFS` | unchanged, **safe**, retryable | none (indistinguishable from the row below) |
| membership succeeds, mfilters fails | `ETOOMANYREFS` | membership pointer dangles (old block freed); new 4088/8184 block also freed | next join: `realloc(freed)` + `free(freed)` → duplicate free; next leave: 8-byte store through freed memory; later `malloc` returns the block to another subsystem → aliasing; process exit frees it again |
| mfilters succeeds, membership fails | `ETOOMANYREFS` | mfilters pointer dangles | leave writes `mfilters[idx]` through freed memory |

The single return value cannot distinguish the safe row from the two corrupting
rows. A probe therefore cannot "confirm the bug" without taking the corrupting
branch.

**Expected failure mode once it triggers:** not a clean WebContent crash. The
write happens in kernel context into a freed kernel object; if the block has
been reclaimed with non-pointer data, `im6o_match_group` dereferences garbage
as `struct in6_multi *` → kernel page fault → **panic** (console reboot, repair
cycle). If the block is not reclaimed, the duplicate free silently corrupts a
UMA freelist: the next allocation hands the same block to two owners, and the
crash comes later and non-deterministically (zone corruption, a wild write, or
a WebContent kill). Note that the object only ever dangles at the **old zone
block** (2040/4088/8184 B), never at a `uma_large_malloc` block, so this bug
does not directly reach `free()`'s `vtoslab()==NULL` panic; the damage is
freelist aliasing, which is quieter and harder to attribute.

**Safest first probe:** a boundary join with **no pressure at all**, where all
reallocs are expected to succeed. That exercises the join count, the growth
path, the thread chain and the mreq table, cannot produce a partial failure,
and gives a clean baseline (all returns 0) for later comparison. That is
probe87 below.

Do **not** combine the first capacity probe with pressure "to see what
happens": a partial failure is a one-way door for that socket and for the
process (close/exit frees the dangling pointer), and there is no beacon that
distinguishes it from the harmless case.

---

## 6. Q5 — recommendation and concrete probe designs

### 6.1 Recommendation

**Do not spend a boot on the `imo_grow` trigger.** Record this report as the
gate. The bug remains a real write-after-free and the best *unprivileged
socket* write candidate in the tree, but it is now gated on a primitive that
does not exist: a way to make a `M_NOWAIT` slab allocation fail. That is not a
chain-engineering problem; it is an allocator-state problem, and the measured
direction of the kernel (fd-bounded sinks, per-zone mbuf caps, `M_WAITOK`
waits) is against it.

Priority order from here:

1. Static P1 work (`ioctl`, `evf_*`, `thr_set_ucontext`, `mmap2`/`batch_map`,
   rest of the `setsockopt` table) — unchanged from `PHASE2_PLAN.md` §12.
2. CVE-2026-127748 page-cache primitive — confirmed, deterministic, needs a
   consumer.
3. If a future primitive gives a kernel read of `vm_page_free_count`, or a
   non-drainable multi-GiB kernel sink, revisit this bug with the arithmetic in
   §4. Target `max=511` (join #512, 4088-byte dangling array in the 4096 zone,
   24552-byte big slab) and secondarily `max=255` (join #256) for the fully
   logged main-chain version.
4. Optional, only if the team wants the mechanism pre-built: probe87. It is a
   one-boot capacity check, not an exploit attempt; it can also be validated
   offline by checking the emitted chain length. Defer it until a forcing
   primitive is in sight.

### 6.2 probe87 — `payload.probe87.js`, 1024-join capacity (non-triggering)

Purpose: prove the compact thread chain drives 1024 IPv4 joins on one socket,
that the `max=1023→2047` growth happens, and that the error-path/TLS setup is
safe. **No pressure, no expected failures.** This is the mechanism test the
`PHASE2_PLAN.md` §12 gate asks for, without the pressure loop.

```js
// 1024 IPv4 joins on fd 5 in one compact thread chain; no allocation failure
// is forced. Join #1024 is the 1023 -> 2047 growth. Expected: all ret 0.
const N = 1024;

function poc_run() {
  const t = native_context.targets;
  const base = Number(t.errno_fn) - OFFSETS.lk_errno;
  const stub = base + 0x1c420;          // syscall 105 (setsockopt) stub
  const thr_exit = base + 0x1b6d0;      // syscall 431 stub
  const w = (a, v) => write64(a, v);

  const slot = malloc(8);               // last join result
  const mreq = malloc(N * 8);
  for (let i = 0; i < N; i++) {
    // 239.1.(i>>8).(i&0xff), imr_interface = 127.0.0.1
    write32(mreq + i * 8, (0xef | 0x0100 | ((i >> 8) << 16) | ((i & 0xff) << 24)) >>> 0);
    write32(mreq + i * 8 + 4, 0x0100007f);
  }

  // Chain lives at stack_base + stack_size: cpu_set_upcall puts a 0 sentinel
  // at (base+size & ~0xf)-8 and starts at `entry`, which pop_rax consumes,
  // then `ret` lands on chain[0].
  const stack = 0x400;
  const reloads = Math.floor((N - 1) / 32);        // before joins 32..992
  const chainLen = 64 + N * 40 + reloads * 64 + 48 + 16;
  const blob = malloc(stack + chainLen + 8);
  const H = blob + stack;
  let ci = 0;
  const e = (q) => { w(H + ci * 8, q); ci++; };
  const pr = (g, v) => { e(g); e(v); };
  const args = () => { pr(t.pop_rdi, 5); pr(t.pop_rsi, 0); pr(t.pop_rdx, 0x80000c); pr(t.pop_r8, 8); };

  args();
  for (let i = 0; i < N; i++) {
    if (i > 0 && (i % 32) === 0) args();  // restore regs if join i-1 failed
    pr(t.pop_rdx, 0x80000c);
    pr(t.pop_rcx, mreq + i * 8);
    e(stub);
  }
  pr(t.pop_rdi, slot); e(t.store_rax);  // survives a failing last join
  pr(t.pop_rdi, 0); e(thr_exit);

  const p = malloc(0x68);
  const tls = malloc(0x400);
  const ctid = malloc(8), ptid = malloc(8), ts = malloc(0x10);
  w(tls + 0x10, tls + 0x200);           // fake TCB: __error -> tls+0x388
  w(ts, 0); w(ts + 8, 300000000);       // 300 ms
  w(p + 0x00, t.pop_rax);               // entry: pop sentinel, ret into chain
  w(p + 0x08, 0);                       // arg -> rdi
  w(p + 0x10, blob); w(p + 0x18, stack);
  w(p + 0x20, tls);                     // tls_base
  w(p + 0x30, ctid); w(p + 0x38, ptid);

  globalThis.PROBE_OUTPUTS = [
    { tag: 'imo_slot', addr: slot, length: 8 },
    { tag: 'errno', addr: tls + 0x388, length: 4 },
    { tag: 'ctid', addr: ctid, length: 8 },
    { tag: 'ptid', addr: ptid, length: 8 },
  ];

  return [
    { rax: SYSCALL.socket, address: t.syscall_wrapper, args: [2, 2, 0], tag: 'sock4' },
    { address: base + 0x1d470, args: [p, 0x68], tag: 'thr' },
    { rax: SYSCALL.nanosleep, address: t.syscall_wrapper, args: [ts, 0, 0, 0, 0, 0], tag: 'wait' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}

function poc_finish() {
  // Beacons read the stage slots; no native call is made here.
  const out = globalThis.PROBE_OUTPUTS;
  const slot = read_memory(out[0].addr, 8, 'IMO_SLOT');
  beacon('IMO_CAP', 'n=1024|slot_hex=' + hex_bytes(slot));
  flush_beacons();
}
```

What it proves and what it does not:

* `POC_RESULT` for `sock4` should be fd 5; `thr` should be 0; `ctid/ptid`
  nonzero proves the thread ran.
* `imo_slot` must be 0 (the 1024th join, which performs the 1023→2047 grow).
  A `-1` means the growth failed and the run is a *pressure* result even with
  no pressure — that would itself be interesting (a per-socket limit) and is a
  hard error, not the bug.
* If a join fails mid-chain, the errno path clobbers the argument registers and
  the remaining joins fail benignly; `tls+0x388` holds the last errno. The
  chain's tail still stores and exits, so the run is diagnosable.
* It does **not** validate seeding, pressure, or the failure path.
* Risks: 1024 memberships is ~0.3 MB of kernel objects; no partial-failure path
  is reachable because no `M_NOWAIT` allocation should fail. The socket is left
  open (process exit closes it); with all reallocs successful that is a normal
  close.

Offline checks before the boot: `stack + ci*8 <= STAGE_SIZE` (it is ~52 KB in
total), `N*8` for the mreq table, every `mreq+8i` inside
`[HEAP_OFFSET, STAGE_SIZE)`, and that `blob + stack` is 16-aligned (arena
`malloc` is 16-byte aligned). Note `chainLen` must include the periodic
`args()` reloads, otherwise the chain writes past `blob` and `malloc`'s range
check throws.

### 6.3 probe88 — the only boot worth considering now: `RLIMIT_NOFILE`

One call, near-zero risk, and it decides whether the socket-buffer sink can
even matter:

```js
function poc_run() {
  const t = native_context.targets;
  const rl = malloc(16);
  globalThis.PROBE_OUTPUTS = [{ tag: 'nofile', addr: rl, length: 16 }];
  return [
    { rax: 194 /* getrlimit */, address: t.syscall_wrapper, args: [8 /* RLIMIT_NOFILE */, rl], tag: 'nofile' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}
function poc_finish() {
  const rl = globalThis.PROBE_OUTPUTS[0];
  const b = read_memory(rl.addr, 16, 'RLIMIT');
  beacon('RLIMIT_NOFILE', 'hex=' + hex_bytes(b));
  flush_beacons();
}
```

Interpretation: `fds/2 MiB` is the maximum socket-buffer pin.
`< 1024` → the sink is < 0.5 GiB, mechanism dead. `4096` → ~2 GiB, below the
likely free-page baseline. `≥ 16384` → several GiB; worth re-deriving the
pressure budget (per-zone mbuf caps then become the next ceiling). This is a
measurement, not a candidate: bundle it into any future probe rather than
spending a boot on it alone.

### 6.4 If a forcing primitive ever appears — `payload.probe89.js` sketch (do not run)

For completeness, the trigger shape that the arithmetic supports, at
`max=511` (join #512):

1. Main chain: `socket(AF_INET, SOCK_DGRAM)` → fd 5.
2. Main chain: `thr_new` a 512-join compact chain (26 KB: 512×40 B chain +
   4 KiB mreqs + 2 KB stack/TLS).
3. Optionally seed the 8192 zone immediately before the last join:
   `setsockopt(41, IPV6_MSFILTER, nsrcs=64)` ×4 (each allocates and frees
   exactly 8192 B). Caveat: only valid if the kernel's `numzones == 1`
   (stock default); otherwise use a same-type seed.
4. Pressure: a second thread pinning socket buffers to the fd limit; a third
   thread churning 512 KiB loopback TCP sends.
5. Join #512: expect 0 (normal) or `ETOOMANYREFS` (either failure case).
6. **Stop.** Store the return, do not join/leave again in the same run.
7. `poc_finish` beacons the last returns and errno; leave the socket open.

Even in this sketch, step 5 succeeding cleanly is the overwhelmingly likely
outcome, and step 5 partially failing is a panic risk. The design is recorded
only so that the work is not repeated; it is not a recommendation.

---

## 7. Corrections and open questions

**Corrections to the brief**

* `4088` is **not** a "kmem bucket vs page-backed" split against `12264`;
  both are UMA zones (`4096`, `16384`) because `kmem_zmax = 65536`. The only
  `uma_large_malloc` request in the schedule is `98280` at `max=2047→4095`.
* The first growth `31→63` is `504` (512 zone) / `1512` (2048 zone): two
  different zones, both seedable, but neither is page-backed.
* The dangling block after a partial failure is the **old** array
  (2040 B at join #256, 4088 B at #512), not the headline new size.
* The checked-in `ROP_LIMIT` gives 768 qwords / 42 calls, not 6384 of
  anything; the 6384 beacon is from an unreported enlarged-window build.

**Open questions (all cheap, none require a boot)**

1. Does Sony's `mallocinit` keep `numzones == 1` (stock)? If not, the MSFILTER
   seeding does not share the zone and must be replaced by a same-type seed.
   Resolve by decompiling `mallocinit`/`mtp_get_subzone` xrefs in
   `kernel_1400.elf`.
2. Does PS5 override `kern.ipc.nmbclusters` / `maxmbufmem` / `vm.kmem_size`?
   Static strings/tunables in the kernel or a live `sysctl` from a privileged
   context would answer it; the sandbox blocks `kern.ipc.*`.
3. Is `RLIMIT_NOFILE` large enough for the sink? One `getrlimit` call.
4. Is there a user-reachable allocation that pins several GiB of kernel memory
   and is not reclaimed on low memory? None found in this pass; the Sony
   buffer/object families audited so far are all small or cred-gated.

**Kill criterion for this bug on 14.00:** if questions 1–3 do not produce a
sink of at least the console's free-page baseline, mark `im6o_grow`/`imo_grow`
as *not reachable from WebContent* and cite this report in `AGENT.md` §6.
