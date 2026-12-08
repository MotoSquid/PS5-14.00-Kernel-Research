# Socket-option lifetime audit — PS5 14.00 (FreeBSD 11-derived Sony kernel)

**Scope:** the `setsockopt(105)` / `getsockopt(118)` option paths reachable from
WebContent, with emphasis on the *persistent* IPv6 packet-option buffers
(`IPV6_RTHDR` / `IPV6_DSTOPTS` / `IPV6_HOPOPTS` / `IPV6_RTHDRDSTOPTS`, plus
`IPV6_2292PKTOPTIONS`) that the page-cache / kqueue work flagged as a possible
128-byte reclaim object.

**Target:** `dump/kernel_1400/kernel_1400.elf` (14.00, `J03984597`, Sep 9 2026),
unslid text base `0xffffffff80210000`, file offset = VA − base + `0x10000`.
All VAs below are unslid text VAs. Static only: no hardware probes run, nothing
committed.

**Artefacts:** `dump/sysent_1400.csv`, `dump/ghidra_out/functions.csv`,
`research/.tmp_decomp/*.c` (existing decompilation), fresh Ghidra 12.2 headless
decompilation via `/tmp/opencode/decomp_flag.py`, `objdump -D -b binary
-m i386:x86-64` on VA-mapped slices, and the FreeBSD 11.4 sources in
`dump/freebsd/` plus `releng/11.4 ip6_output.c` / `ip6_input.c` fetched for
comparison.

---

## 0. Verdict

**No deterministic use-after-free, double-free or length mismatch exists in the
lifetime of the IPv6 persistent packet-option buffers on this build.**

I traced every allocation, every free and every consumer of
`inp->in6p_outputopts` (`inpcb+0x120`) and of each `ip6_pktopts` field:

* every setter that replaces a variable-length buffer frees the old object *and
  writes `NULL` into the field* before allocating the replacement (`PKTINFO`
  instead reuses its fixed 20-byte buffer in place); the malloc length, the
  `bcopy` length and the validated header length are the same register
  (verified in disassembly, §2.4);
* every getter re-derives the copy length from the same stored header byte and
  copies **under the inp read lock** into a private `M_TEMP` buffer before
  releasing the lock (`ip6_ctloutput` GET block, §2.3) — this is *stronger* than
  stock 11.4, which called `ip6_getpcbopt()` with no inp lock at all;
* the whole-`ip6_pktopts` free path (`ip6_pcbopts`, `ip6_freepcbopts`) clears or
  invalidates the inpcb pointer before freeing, and the only two consumers that
  cache the pointer (`ip6_output`, `ip6_optlen`) run under the same inp write
  lock as the setters.

What *is* present:

1. a genuine dangling-pointer bug in the multicast membership-array growth
   helpers `im6o_grow()` / `imo_grow()` — inherited from stock 11.4, not a Sony
   regression, reachable unprivileged from WebContent, but the *trigger* is a
   single `M_NOWAIT realloc` failure (§3.1);
2. a deterministic but leak-only lifetime defect in the `IPV6_2292DSTOPTS ->
   ip6po_dest1/dest2` alias, where the setter overwrites a pointer without
   freeing the old buffer (§3.2);
3. the lock-drop in `ip6_getmoptions()` that re-uses the `ip6_moptions *`
   captured before the unlock (§3.3) — harmless on its own only because the
   `ip6_moptions` object itself is never replaced; it becomes the *consumer* of
   candidate 1's dangling array.

**Reachability of the 128-byte buffers themselves is privilege-gated**, so they
are not a WebContent victim and not even a WebContent spray object (§4). The
sandbox option-filter bypass (bit 23 of `sopt_name`, `FUN_80e60080`) does not
help: the per-handler `PRIV_NETINET_SETHDROPTS` check (`priv 0x1f9`) runs inside
`ip6_setpktopt()` before any allocation.

---

## 1. Reachable handler map

### 1.1 Syscalls (`dump/sysent_1400.csv`)

| # | name | handler |
|---|---|---|
| 97 | `socket` | `0xffffffff80738280` |
| 104 | `bind` | `0xffffffff80738e10` |
| 105 | `setsockopt` | `0xffffffff8073b4f0` |
| 118 | `getsockopt` | `0xffffffff8073b600` |
| 28 | `sendmsg` (cmsg path into the same options) | `0xffffffff8073ab10` |
| 27 | `recvmsg` (receive-side control data) | `0xffffffff8073b310` |
| 125 | `netgetiflist` (ifindex source used by the MCAST_* joins) | `0xffffffff80738800` |

`sys_setsockopt`/`sys_getsockopt` are thin: `getsock_cap`, build `struct sockopt`
(`dir +0x00, level +0x04, name +0x08, val +0x10, valsize +0x18, td +0x20`),
call the socket's `pr_ctloutput`, drop the file reference.

### 1.2 Generic option plumbing

| function | VA | notes |
|---|---|---|
| sandbox option filter (`sosetopt`/`sogetopt` hook) | `0xffffffff80e60080` | bit-23 "trusted" bypass, see §4 |
| `sosetopt` | `0xffffffff80713b60` | `SOL_SOCKET` + Sony-private options |
| `sogetopt` | `0xffffffff80714b00` | idem |
| `sooptcopyin` | `0xffffffff80713ae0` | reject `valsize < minlen`; clamp to `len`; update `sopt_valsize` |
| `sooptcopyout` | `0xffffffff80714a80` | clamp to caller's `valsize`; update it |
| `soopt_getm` | `0xffffffff80715270` | builds the control mbuf chain (224 / 2048-byte pieces) |
| `soopt_mcopyin` | `0xffffffff807155b0` | copies per-mbuf `m_len`; frees `m` on copyin error |

### 1.3 Per-protocol / per-level dispatchers

| function | VA | level |
|---|---|---|
| `ip_ctloutput` | `0xffffffff80bc43e0` | `IPPROTO_IP` (0) |
| `ip_pcbopts` (IPv4 `IP_OPTIONS`) | `0xffffffff80a6b650` | `IPPROTO_IP` |
| `ip6_ctloutput` | `0xffffffff8083f0c0` | `IPPROTO_IPV6` (41) |
| `tcp_ctloutput` | `0xffffffff80ae8fc0` | `IPPROTO_TCP` (6) |
| `udp_ctloutput` | `0xffffffff80ca45a0` | `IPPROTO_UDP` (17), forwards to IP/IPv6 |
| `icmp6_ctloutput` → `icmp6_filter_set` | `0xffffffff80d6a220` → `0xffffffff80a625b0` | `IPPROTO_ICMPV6` (58), raw only |
| `ip6_raw_ctloutput` | `0xffffffff80840240` | `IPV6_CHECKSUM` |

### 1.4 IPv6 persistent packet-option machinery (`ip6_output.c` TU)

| function | VA | role |
|---|---|---|
| `ip6_ctloutput` | `0xffffffff8083f0c0` | SET/GET dispatch; `IPV6_2292PKTOPTIONS` at `case 0x15` |
| `ip6_pcbopt` wrapper (Sony) | `0xffffffff808400a0` | get-or-create `ip6_pktopts`, then `ip6_setpktopt(sticky=1)` |
| `ip6_pcbopts` | `0xffffffff8083ffc0` | rebuild the whole `ip6_pktopts` from an mbuf |
| `ip6_setpktopts` | `0xffffffff80840850` | init/copy pktopts + walk control mbuf cmsgs |
| `ip6_setpktopt` | `0xffffffff80840970` | per-option parser/allocator (the core of this audit) |
| `ip6_clearpktopts` | `0xffffffff80840380` | per-field free + `NULL` |
| `copypktopts` | `0xffffffff80840610` | deep copy of one `ip6_pktopts` (sticky → per-packet) |
| `ip6_copypktopts` | `0xffffffff80840580` | malloc(0xd0) + `copypktopts` |
| `ip6_freepcbopts` | `0xffffffff80840820` | `clearpktopts(-1)` + `free(pktopts)` |
| `ip6_optlen` | `0xffffffff80841020` | sums `(len+1)*8` of the stored headers (lockless reader) |
| `ip6_output` | `0xffffffff8083ce30` | `MAKE_EXTHDR` consumes `ip6po_hbh/dest1/rthdr/dest2` |
| `ip6_copyexthdr` | `0xffffffff8083ecc0` | `m_getcl`/`m_get` + `bcopy` of one header |
| `ip6_getpmtu_ctl` | `0xffffffff80840190` | `IPV6_PATHMTU` |

`ip6_pktopts` layout recovered from this build (size **0xd0**, `M_IP6OPT`):

```
+0x08 ip6po_hlim (int)            +0x60 ip6po_hbh        (malloc'd)
+0x10 ip6po_pktinfo (20)          +0x68 ip6po_dest1      (malloc'd)
+0x18 ip6po_nexthop (sockaddr)    +0x70 ip6po_rthdr      (malloc'd)
+0x20 ip6po_nextroute.ro_rt       +0x78 ip6po_route.ro_rt (rtentry)
+0xc0 ip6po_tclass                +0xb8 ip6po_dest2      (malloc'd)
+0xc4 ip6po_minmtu                +0xc8 ip6po_prefer_tempaddr
+0xcc ip6po_flags
```

### 1.5 IPv6 multicast (`in6_mcast.c` TU)

| function | VA |
|---|---|
| `ip6_setmoptions` | `0xffffffff80b0e3d0` |
| `ip6_getmoptions` | `0xffffffff80b0df80` |
| `ip6_setmsfilter` (`IPV6_MSFILTER` SET) | `0xffffffff80b0f490` |
| `in6p_findmoptions` (`ip6_moptions` get-or-create) | `0xffffffff80b0f330` |
| `im6o_grow` | `0xffffffff80b0f8b0` |
| `im6o_match_group` | `0xffffffff80b0c990` |
| `im6o_match_source` | `0xffffffff80b0ca20` |
| `im6f_get_source` / `im6f_remove_source` | `0xffffffff80b0f9e0` / `0xffffffff80b0c750` |
| `im6f_purge` / `im6f_reap` / `im6f_leave` | `0xffffffff80b0fb00` / `0xffffffff80b0fbf0` / `0xffffffff80b0df00` |
| `in6m_merge` / `in6m_join` | `0xffffffff80b0d540` / `0xffffffff80b0d2d0` |
| `inp_setmoptions` (IPv4) | `0xffffffff80b1c170` |
| `imo_grow` (IPv4) | `0xffffffff80b1e460` |

`ip6_savecontrol` / `ip6_savecontrol_v4` (receive side) live in the `ip6_input`
TU. They were **not** resolved to a unique VA in this session (no symbols, and
no xref from any pktopt free/replace site). Semantically they consume only the
*received* mbuf's extension headers plus `inp_flags`/`in6p_cksum`; they never
read `in6p_outputopts`, so they cannot observe a freed option buffer. This is a
documented gap in the address map, not a candidate.

---

## 2. The persistent-buffer lifecycle, in full

### 2.1 Allocation sites

All persistent option buffers are allocated in `ip6_setpktopt`
(`0xffffffff80840970`) with `malloc(len, M_IP6OPT, M_NOWAIT)` (malloc type
`0xffffffff8242db90`, flag 1) and immediately `bcopy`'d from the user buffer:

| optname | case | field | length | verification |
|---|---|---|---|---|
| `IPV6_2292PKTINFO` 19 / `IPV6_PKTINFO` 46 | `0x13/0x2e` | `+0x10` | 0x14 | `len != 0x14 -> EINVAL` |
| `IPV6_2292HOPLIMIT` 20 / `IPV6_HOPLIMIT` 47 | `0x14/0x2f` | `+0x08` (int) | 4 | `len != 4 -> EINVAL` |
| `IPV6_2292NEXTHOP` 21 / `IPV6_NEXTHOP` 48 | `0x15/0x30` | `+0x18` | `sa_len` (==28) | `sa_family==AF_INET6`, `sa_len==28` |
| `IPV6_2292HOPOPTS` 22 / `IPV6_HOPOPTS` 49 | `0x16/0x31` | `+0x60` | `(ip6h_len+1)*8` | `len == (ip6h_len+1)*8` exactly |
| `IPV6_2292DSTOPTS` 23 | `0x17` | `+0x68` **or** `+0xb8` | `(ip6d_len+1)*8` | `len == (ip6d_len+1)*8` exactly |
| `IPV6_RTHDRDSTOPTS` 35 | `0x23` | `+0x68` | `(ip6d_len+1)*8` | idem |
| `IPV6_DSTOPTS` 50 | `0x32` | `+0xb8` | `(ip6d_len+1)*8` | idem |
| `IPV6_2292RTHDR` 24 / `IPV6_RTHDR` 51 | `0x18/0x33` | `+0x70` | `(ip6r_len+1)*8` | type 0, len>0, even, `len/2 == segleft` |

Nothing allocates with one length and copies another. `IPV6_2292PKTOPTIONS`
(25) does not allocate buffers directly: it rebuilds a whole `ip6_pktopts` from
the user's control blob (`ip6_pcbopts` → `ip6_setpktopts` → per-cmsg
`ip6_setpktopt(..., sticky=0, cmsg=1)`), so the same table applies.

### 2.2 Free sites

Three, all under the inpcb **write** lock:

1. `ip6_clearpktopts(pktopt, optname)` (`0xffffffff80840380`) — the disassembly
   and the decompiled switch (lines 11–110 of
   `research/.tmp_decomp/ffffffff80840380.c`) implement exactly the 11.4 case
   list:

   ```
   case -1 / 0x2e : free(+0x10); ... then (for -1) 0x20, 0x18, 0x60, 0x68,
                    0x70, 0x78, 0xb8
   case 0x30       : free(+0x20 rtentry); free(+0x18 nexthop)
   case 0x31       : free(+0x60 hbh)
   case 0x23       : free(+0x68 dest1)              <-- RTHDRDSTOPTS only
   case 0x32       : free(+0xb8 dest2)              <-- DSTOPTS only
   case 0x33       : free(+0x70 rthdr); free(+0x78 route)
   ```

   Each free is followed by `field = NULL`; the `-1` path is a plain union of
   all cases with the pointer resets it does not already have.
2. `ip6_pcbopts` (`0xffffffff8083ffc0`) — `clearpktopts(old, -1)`, then
   `*pktopt = NULL`, then either `free(old)` (empty m) or rebuild and
   `*pktopt = old`. On rebuild error: `clearpktopts(new,-1)` + `free(new)`, and
   `*pktopt` stays `NULL`.
3. `ip6_freepcbopts` (`0xffffffff80840820`) — `clearpktopts(p,-1)` + `free(p)`,
   called from pcb detach.

### 2.3 Use sites

* **GET (the only user-triggerable read of a buffer):** `ip6_ctloutput`
  GET block, `0xffffffff8083f8xx`–`0xffffffff8083f96x`. It takes the inp rlock
  (`FUN_809e3b00`, rw_rlock), reloads `inp->in6p_outputopts`, derives `len`
  from the stored header byte, `malloc(len, M_TEMP /*0xffffffff82e3cb40*/,
  M_NOWAIT)`, `bcopy` under the lock, **unlocks**, then `sooptcopyout`, then
  `free`. Decompiled excerpt (`research/.tmp_decomp/ffffffff8083f0c0.c`,
  525–570):

  ```c
  case 0x32:                              /* IPV6_DSTOPTS */
    if (lVar10 != 0) { puVar14 = *(ulong **)(lVar10 + 0xb8); goto copy; }
  ...
  copy:
    uVar8 = (ulong)*(byte *)((long)puVar14 + 1) * 8 + 8;   /* from stored hdr */
    lVar10 = malloc(uVar8, M_TEMP, 1);
    if (!lVar10) { unlock; return ENOMEM; }
    bcopy(puVar14, lVar10, uVar8);                         /* under rlock */
    unlock;
    uVar7 = sooptcopyout(sopt, lVar10, uVar8);
    free(lVar10, M_TEMP);
  ```

  This closes the 11.4 race where `ip6_getpcbopt()` ran unlocked; it cannot be
  a UAF because the copy happens before the unlock and the setters need the
  write lock.
* `ip6_output` (`0xffffffff8083ce30`) → `MAKE_EXTHDR` →
  `ip6_copyexthdr` (`0xffffffff8083ecc0`) copies into mbufs; called under the
  inp write lock from `udp6_output` (`0x8064b090`, lock at entry, unlock at
  exit) / TCP.
* `ip6_optlen` (`0xffffffff80841020`) sums the stored header lengths with no
  explicit inp lock; it is a lockless *reader* only (see §3.4).
* `copypktopts` (`0xffffffff80840610`) deep-copies by header length into a
  fresh `M_IP6OPT` buffer; on failure `clearpktopts(dst,-1)`.

### 2.4 The disassembly check that matters

`ip6_setpktopt` case 0x17/0x23/0x32, `0xffffffff80840dae`:

```
80840dae  movzx eax, BYTE PTR [rsi+0x1]      ; header length byte
80840db2  lea   r8d, [rax*8+0x8]             ; (len+1)*8
80840dbf  cmp   edx, r8d                     ; edx = sopt/cmsg length
80840dc2  jne   EINVAL
...
80840f40  mov   rdi, rcx                     ; pktopt
80840f43  mov   esi, eax                     ; optname
80840f45  call  ip6_clearpktopts
80840f4d  lea   rsi, [M_IP6OPT]
80840f54  mov   edx, 1                       ; M_NOWAIT
80840f59  mov   rdi, r14d                    ; len  (same edx as above)
80840f5c  call  malloc
80840f61  mov   [r15], rax                   ; field = new
80840f67  je    ENOMEM
80840f6d  mov   rdi, rbx                     ; src (user buffer)
80840f70  mov   rsi, rax                     ; dst
80840f73  mov   rdx, r14d                    ; len  (identical)
80840f76  call  bcopy                        ; FUN_80461810(src,dst,n)
```

`r14d` is assigned from `edx` on both the `+0x68` and `+0xb8` paths
(`80840ded`, `80840f28`), so **malloc len == bcopy len == validated header
len**. HOPOPTS/NEXTHOP use the same shape at `0xffffffff80840ef4` and
`0xffffffff80840d8c` (NEXTHOP overrides `r14d` with `*sa_len`, which was
already checked equal to the copied length). The RTHDR case additionally checks
`len >= 4`, `type == 0`, `len even`, `len/2 == segleft`, all before the
free/alloc.

### 2.5 Conclusion for the buffers

No stale reference, no double free, no length mismatch, no OOB in
`ip6_setpktopt` / `ip6_clearpktopts` / `ip6_pcbopts` / the GET path. The only
interaction that is not a plain "free-then-NULL" is the `IPV6_2292DSTOPTS`
alias, §3.2.

---

## 3. Ranked candidates

### 3.1 [C1] `im6o_grow()` / `imo_grow()` — dangling membership/mfilter arrays after a partial `realloc`

* **Syscalls:** `setsockopt(IPV6_JOIN_GROUP=12)` / `MCAST_JOIN_GROUP=80` /
  `MCAST_JOIN_SOURCE_GROUP=82` on `AF_INET6, SOCK_DGRAM`; or
  `setsockopt(IP_ADD_MEMBERSHIP=12)` / `MCAST_JOIN_GROUP=80` on `AF_INET,
  SOCK_DGRAM`. Consumed by the next join/leave or by
  `getsockopt(IPV6_MSFILTER=74)`.
* **Handlers:** `ip6_setmoptions 0xffffffff80b0e3d0` (case `0xc/0x50/0x52`),
  growth helper `im6o_grow 0xffffffff80b0f8b0`; IPv4
  `inp_setmoptions 0xffffffff80b1c170`, growth helper
  `imo_grow 0xffffffff80b1e460`. Array creation in
  `in6p_findmoptions 0xffffffff80b0f330` (31-entry arrays, `max=31`).
* **Allocation site:** `in6p_findmoptions` (`malloc(0xf8)`, `malloc(0x2e8)`,
  `malloc(0x20)`), grown by `im6o_grow`:

  ```c
  /* im6o_grow, research/.tmp_decomp/ffffffff80b0f8b0.c (same shape as
     imo_grow at 0x80b1e460, confirmed by fresh decompilation) */
  uVar2 = *(ushort *)(imo + 0xc);                    /* max  */
  if (uVar2 < 0x800) {
      lVar1 = (u32)uVar2 * 2 + 1;                    /* newmax */
      lVar5 = realloc(imo->im6o_membership, lVar1 * 8,   M_IP6MOPTS, M_NOWAIT);
      lVar6 = realloc(imo->im6o_mfilters,   lVar1 * 0x18, M_IN6MFILTER, M_NOWAIT);
      if (lVar6 != 0 && lVar5 != 0) {
          /* init new slots ... */
          imo->im6o_max_memberships = (short)lVar1;
          imo->im6o_membership = lVar5;              /* both good: update */
          imo->im6o_mfilters    = lVar6;
      }
      if (lVar5 != 0 && lVar6 != 0) return 0;
      if (lVar5 != 0) free(lVar5, M_IP6MOPTS);       /* frees the NEW block  */
      if (lVar6 != 0) free(lVar6, M_IN6MFILTER);
  }
  return 0x3b;                                       /* ETOOMANYREFS */
  ```

* **Free site / stale reference:** `realloc(p, n)` frees `p` on success. If
  *exactly one* of the two `realloc`s succeeds, the corresponding `imo` field is
  left holding the **old, freed** block (the code neither restores it nor
  updates it), and the error path frees the *new* block of the other field.
  `imo->im6o_max_memberships` and the count are unchanged, so the socket keeps
  `num == max` with a dangling array.
* **Use site (on the next syscall, same socket):**
  * `im6o_match_group 0xffffffff80b0c990` walks `imo->im6o_membership[0..num)`
    and dereferences each entry (`inm+0x20` = ifp, `inm+0x10` = address) →
    arbitrary read / crash with a reclaimed array;
  * the join path writes `membership[idx] = 0; num++` and
    `bzero(mfilters + idx*0x18, 0x18)` → **write to freed memory**;
  * the leave path compaction copies entries and writes through the dangling
    `mfilters` pointer;
  * `ip6_getmoptions` (C3) walks the dangling `mfilters`/source RB tree and
    copies entries to userland.
* **Why deterministic:** the *defect* needs no race — it is a straight-line
  error path in a single-threaded syscall; once taken, the socket is
  permanently poisoned. The **trigger**, however, is one `M_NOWAIT` allocation
  failure, which is probabilistic (allocator pressure), not timing-based. The
  two sizes are in different buckets (`newmax*8` ≤ 32 KiB kmem vs
  `newmax*0x18` up to 96 KiB page-backed), so a targeted failure of only one is
  plausible. Stock 11.4 has the identical bug (`dump/freebsd/in6_mcast_11.4.c`
  lines 222–262) — it is not a Sony regression.
* **Reclaim:** the *dangling* block is the **old** array: `oldmax*8` or
  `oldmax*0x18` with `oldmax ∈ {31,63,127,255,511,1023,2047}` →
  `248,504,1016,2040,4088,8184,16376,32760` bytes (membership) and
  `744,1512,3048,6120,12264,24552,49128,98280` (mfilters). Bucket-perfect
  unprivileged fillers:
  * `IP_MSFILTER`/`IPV6_MSFILTER` source vector = `nsrcs * 128` fully
    user-controlled bytes (`nsrcs ≤ 128`): 4 → 512 (fills a 504 block), 8 →
    1024 (1016), 16 → 2048 (2040), 32 → 4096 (4088). The vector is transient
    (freed inside the same `setsockopt`), so it works only as a
    cross-thread timed reclaim while another thread consumes the dangling
    array;
  * persistent 2048-byte mbuf clusters (classic small mbuf cluster) carrying
    user bytes — a persistent `MCLBYTES` cluster matches the 2040/2048 member
    arrays and the 1512/2048 mfilter arrays reasonably well;
  * another socket's `im6o_membership`/`im6o_mfilters` (same malloc type/size,
    but content not attacker-chosen).
* **Rank:** 1 — the only candidate that yields a kernel **write** through an
  unprivileged socket option.

### 3.2 [C2] `IPV6_2292DSTOPTS` writes `dest1`/`dest2` without clearing it — orphaned 8…2048-byte buffer

* **Syscall:** `sendmsg(28)` with a `cmsghdr` `{cmsg_level=41,
  cmsg_type=IPV6_2292DSTOPTS(23), cmsg_len=16+len}` (the sticky
  `setsockopt(IPV6_2292DSTOPTS)` form only sets an `IN6P_*` flag and never
  reaches the allocator).
* **Handler:** `ip6_setpktopt` case `0x17`, `0xffffffff80840970`
  (`research/.tmp_decomp/ffffffff80840970.c`, 236–270);
  `ip6_clearpktopts` `0xffffffff80840380` has **no `case 0x17`**.
* **Allocation site:** `0xffffffff80840f40`–`0xffffffff80840f76`
  (`malloc(len, M_IP6OPT, M_NOWAIT)` + `bcopy`), target chosen at
  `0xffffffff80840dd6`–`0xffffffff80840de4`:

  ```c
  if (iVar3 == 0x32)                       /* IPV6_DSTOPTS   -> dest2 */
      plVar6 = (long *)(param_4 + 0xb8);
  else if (iVar3 == 0x23)                  /* RTHDRDSTOPTS   -> dest1 */
      plVar6 = (long *)(param_4 + 0x68);
  else {                                   /* 2292DSTOPTS: depends on rthdr */
      if (iVar3 != 0x17) { plVar6 = NULL; ... }
      if (*(long *)(param_4 + 0x70) == 0)  /* rthdr == NULL -> dest1 */
          plVar6 = (long *)(param_4 + 0x68);
      else
          plVar6 = (long *)(param_4 + 0xb8);   /* else -> dest2 */
  }
  ip6_clearpktopts(param_4, optname);      /* NO-OP for optname 23 */
  lVar5 = malloc(param_3, M_IP6OPT, M_NOWAIT);
  *plVar6 = lVar5;                         /* old dest1/dest2 leaked */
  bcopy(param_2, lVar5, param_3);
  ```

* **Free site:** none for the old buffer. The only later free is
  `clearpktopts(-1)` / `clearpktopts(0x32)` / `clearpktopts(0x23)` on the
  *current* pointer, so the orphan is never reclaimed by the kernel.
* **Why deterministic:** every accepted 2292-DSTOPTS cmsg leaks the previous
  `dest1` (no rthdr) or `dest2` (rthdr set) — fully deterministic, no race, no
  allocator failure, and the ordering is user-chosen:
  `setsockopt(IPV6_DSTOPTS)` → `sendmsg(2292DSTOPTS)` with a routing header
  present leaks the `IPV6_DSTOPTS` buffer, etc.
* **Impact:** leak only (8…2048 bytes of `M_IP6OPT` per message; the contents
  are user data). It is a useful *heap-shaping* primitive (a 120-byte dst
  option is a persistent 128-byte, fully user-controlled chunk), but it cannot
  be turned into a UAF by itself: the pointer is overwritten, never copied
  anywhere else. Requires `PRIV_NETINET_SETHDROPTS`, so it is **not reachable
  from WebContent**.
* **Rank:** 2 — deterministic lifetime defect, but no memory corruption and
  privileged.

### 3.3 [C3] `ip6_getmoptions()` keeps using the `ip6_moptions *` across an unlock (the consumer that turns C1 into a read)

* **Syscall:** `getsockopt(IPV6_MSFILTER=74)` (also
  `IPV6_MULTICAST_IF/HOPS/LOOP`); handler `ip6_getmoptions
  0xffffffff80b0df80`.
* **Code** (`research/.tmp_decomp/ffffffff80b0df80.c`, 20–95):

  ```c
  FUN_809e30f0(inp + 0x180);              /* INP_WLOCK */
  plVar5 = *(long **)(param_1 + 0x128);   /* imo = inp->in6p_moptions */
  ...
  if (iVar8 == 0x4a) {                    /* IPV6_MSFILTER */
      FUN_809e38f0(inp + 0x180);          /* INP_WUNLOCK - copyin window */
      sooptcopyin(sopt, &local_d0, 0x98, 0x98);
      ...
      FUN_809e30f0(inp + 0x180);          /* INP_WLOCK */
      plVar18 = (long *)plVar5[2];        /* memfilters from the stale imo */
      uVar3   = *(ushort *)((long)plVar5 + 10);   /* count, same stale imo */
      ... walks the RB tree at *(long *)(lVar10 + lVar12) ...
  ```

* **Stale reference:** the `ip6_moptions` object itself is never freed or
  replaced by any `setsockopt` (only by pcb detach, which the syscall's file
  reference excludes), so the stale *imo* is fine. But the fields it reads —
  `imo->im6o_mfilters` and the 0x18-byte filter slots — are exactly what C1
  leaves dangling on a partial grow. In that state the code re-reads the freed
  pointer under the lock and walks the user-reclaimable source RB tree
  (`plVar18[0..6]` dereferences, then writes `sockaddr_storage` records into a
  zeroed `(min(nsrcs,128)<<7)` buffer and `copyout`s them).
* **Why not deterministic:** this is the amplification path, not a bug on its
  own; it needs C1's allocator failure and, for a cross-thread reclaim, a long
  copyin (page-fault window). Ranked 3.
* **Side note (same function):** `IPV6_MULTICAST_IF` GET dereferences
  `imo->im6o_multicast_ifp` (`*plVar5 + 0x5c`) without a reference. The setter
  stores a raw `ifnet_byindex()` result (`0x806c26b0`, no refcount) — exactly as
  stock 11.4 — so the pointer is only as stable as the interface's lifetime.
  Interface teardown is privileged and removes the ifp from the byindex table
  before freeing, so this is not a WebContent primitive (contrast the join path,
  which *does* take/release an ifnet reference via `0x806c2630` / `0x806c31b0`).

### 3.4 Noted, not ranked

* `ip6_optlen 0xffffffff80841020` reads `in6p_outputopts` and the
  `hb/dest1/rthdr/dest2` length bytes with no explicit inp lock. Every free is
  under the inp write lock, and its callers (TCP/UDP MSS paths) normally hold
  that lock, so no deterministic window was found; it is the third lockless
  reader worth a KCSAN-style check, not a candidate.
* `ip6_pcbopts` / `soopt_mcopyin` leak the control mbuf when
  `soopt_mcopyin` fails after `soopt_getm` succeeded (same in 11.4) — DoS only.
* `SO_ACCEPTFILTER` (`do_setopt_accept_filter 0xffffffff80d2bee0`) never
  installs a filter and returns `ENOENT`; `ICMP6_FILTER` is raw-socket-only and
  its 32-byte destination is allocated in `icmp6_attach`; neither is a lifetime
  bug.
* IPv4 `IP_OPTIONS` (`ip_ctloutput 0xffffffff80bc43e0` case 1,
  `ip_pcbopts 0xffffffff80a6b650`): frees the old `inp->inp_options`
  (`inp+0x108`) and NULLs it *before* validating the new mbuf, rejects
  `m_len` that would not fit `m_data+4+len < m+0x100`, and only stores on
  success; GET `m_copym`s under the rlock and copies out from the copy. Clean.

---

## 4. Reachability: the 128-byte buffers are not a WebContent object

* **Privilege:** each buffer setter begins with
  `priv_check_cred(cred, 0x1f9)` where `0x1f9` is `PRIV_NETINET_SETHDROPTS`
  (the adjacent `0x1fa` is `PRIV_NETINET_BINDANY`, used for `IPV6_BINDANY(64)`)
  — disassembly `0xffffffff80840a16`, `80840a68`, `80840ae9` for
  HOPOPTS/DSTOPTS/RTHDR, and the same check gates NEXTHOP. It runs **before** `ip6_clearpktopts`/`malloc`, so a denied call has
  no side effect. WebContent (uid 1) does not hold it.
* **Sandbox filter bypass does not help:** bit 23 of `sopt_name`
  (`| 0x800000`) is cleared by `FUN_80e60080` and only skips the Sony
  block-list/audit; the real handler still sees the unmodified optname and its
  own privilege check (`research/audit_socket_options.md` §2.2).
* **Cmsg form is gated too:** `udp6_output` (`0x8064b090`) calls
  `ip6_setpktopts(control, &opt_space, inp->in6p_outputopts,
  td->td_ucred, uproto)` with a non-NULL credential, so
  `HOPOPTS/DSTOPTS/RTHDR/NEXTHOP` cmsgs hit the same `priv_check_cred`.
* **What is reachable unprivileged in this area:** `IPV6_PKTINFO(46)`
  (20-byte buffer), `IPV6_HOPLIMIT(47)`, `IPV6_TCLASS(61)`, `IPV6_DONTFRAG(62)`,
  `IPV6_USE_MIN_MTU(42)`, `IPV6_PREFER_TEMPADDR(63)`,
  `IPV6_2292PKTOPTIONS(25)` rebuilding a `0xd0` `ip6_pktopts` from
  non-privileged cmsgs, all multicast joins, `IP_MSFILTER`/`IPV6_MSFILTER`,
  and `IP_OPTIONS` (subject to the sandbox block-list).
* **As a reclaim object** the buffers would be ideal if the gate were ever
  bypassed: `IPV6_RTHDR`/`IPV6_HOPOPTS` with `len = 120` gives a persistent,
  fully user-controlled 128-byte chunk (same bucket as the 0x68 `EVFILT -15`
  hook); `len = 8…2048` gives every small bucket with 8-byte granularity.
  FreeBSD malloc types are accounting tags only, so an `M_IP6OPT` 120-byte
  allocation does reclaim an `M_KQUEUE` 0x68 free. Today that requires root.

---

## 5. Hardware probe recommendation

**One probe is worth running, and it is cheap: confirm the privilege gate on the
persistent buffers from WebContent.** It decides whether the whole
128-byte-reclaim lane is open or closed.

```
s = socket(AF_INET6, SOCK_DGRAM, 0)            # syscall 97, expect 0
opt = <120-byte ip6_hbh: next=0, len=14, 14 bytes of payload>
r1 = setsockopt(s, 41, 49 /*IPV6_HOPOPTS*/, opt, 120)
r2 = setsockopt(s, 41, 51 /*IPV6_RTHDR*/, rthdr120, 120)
r3 = setsockopt(s, 41, 35 /*IPV6_RTHDRDSTOPTS*/, dest120, 120)
r4 = setsockopt(s, 41, 50 /*IPV6_DSTOPTS*/, dest120, 120)
g  = getsockopt(s, 41, 49, buf, &len)          # does the buffer persist?
```

Expected: `r1..r4` return `EPERM` (1) and `g` returns an empty option / the
stored `IPV6_HOPOPTS` is absent. If any `rN` returns 0, the privilege number or
the credential plumbing is wrong in this build, the buffers are
WebContent-reachable, and the 120-byte persistent option becomes a first-class
reclaim object for the kqueue-hook UAF (and the `IPV6_2292DSTOPTS` leak becomes
a spray). The same call pair with the sandbox-bypass bit
(`name | 0x800000`) should behave identically — it tests §4 directly.

A second, independent probe is worth one shot: `IPV6_JOIN_GROUP` through 32
distinct groups on one UDP socket, then `getsockopt(IPV6_MULTICAST_IF)` — it
confirms the `31 → 63` growth path and the `ip6_moptions` reachability used by
C1. Do **not** spend hardware time trying to force the partial `realloc`
failure (C1): the failure is allocator-pressure dependent and not reliably
reproducible on a live console; the static defect is unambiguous.

Not worth probing: C2 (leak, privileged, no observable corruption) and C3
(requires C1's failure state).

---

## 6. Method notes / caveats

* All VAs are unslid text addresses from `dump/ghidra_out/functions.csv`; slices
  were disassembled with `objdump -D -b binary` after mapping
  `file_off = VA - 0xffffffff80210000 + 0x10000`. The decompiler traps from
  `research/audit_sony_buffers.md` were accounted for: `FUN_80461810` is
  `bcopy(src,dst,n)`, and the unsigned `(x-1) < max` style predicates in the
  AIO code are decompiler artifacts (the option predicates quoted here were
  read from the disassembly, not from the C).
* The Sony kernel is not stock 11.4: `ip6_pktopts` has the `ip6po_rhinfo` /
  `ip6po_route` split and `dest2` at `+0xb8`, `sosetopt`/`sogetopt` take a
  `thread *`, and `ip6_getpcbopt` has been rewritten into an in-lock
  copy-to-temp shape. Comparisons were made at the level of individual
  checks/copies, not by assuming struct layout.
* `ip6_savecontrol`/`ip6_savecontrol_v4` were verified semantically (received
  mbuf + `inp_flags` only) but not pinned to a VA; the `ip6_input` TU is the
  `0x8085xxxx`–`0x8087xxxx` range. This does not affect any conclusion above.
* No hardware was run; no files outside `research/` were modified.
