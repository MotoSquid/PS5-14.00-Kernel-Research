# Socket-surface audit — PS5 14.00, deterministic (single-threaded) bugs

**Target:** `dump/kernel_1400/kernel_1400.elf` (14.00, Sep 9 2026), `dump/sysent_1400.csv`.
Unslid text base `0xffffffff80210000`; file offset = VA − base + `0x10000`.

**Scope:** `setsockopt`/`getsockopt` (105/118) option switch, `sendmsg`/`sendto`/
`recvmsg`/`recvfrom` (28/133/27/29), `connect`/`bind`/`connectat`/`bindat`
(98/104/684/683), `getpeername`/`getsockname`/`accept`/`accept4`/`listen`
(31/32/30/686/106), plus the Sony socket syscalls `socketex` (113),
`netgetsockinfo` (102), `netgetiflist` (125).

**Method:** static. Every load-bearing claim was read from
`capstone`/`objdump` disassembly of raw VA slices (not only Ghidra output).
Fresh decompilation was done with Ghidra 12.2 headless on a throw-away copy of
the project (`/tmp/opencode/audproj`); decompiled files referenced below are in
`dump/tmp_audit/out/`. Nothing outside `research/` was modified; nothing was
committed, pushed or uploaded.

**Excluded by construction:** anything requiring a second thread (the
`im6o_moptions` unlock window in `ip6_getmoptions`/`ip6_setmfilter`, the
`EVFILT_TIMER`/`EVFILT -15` drain races, `unp_internalize`'s fd-validation
window, etc.). Those are already covered by other notes.

---

## 0. TL;DR — ranked shortlist

| # | Surface / syscall | Handler VA | Class | Confidence |
|---|---|---|---|---|
| 1 | `sendmsg` (28) on `AF_UNIX`: empty `SCM_RIGHTS` cmsg followed by a second cmsg leaves the control-chain cursor `NULL`; the second cmsg's mbuf store goes to VA 0 | `0xffffffff8073ab10` → `uipc_send 0xffffffff80b9bbb0` | deterministic kernel NULL-page write (panic; pointer leak if page 0 is mapped) | **[C]** code verified instruction-by-instruction |
| 2 | `netgetsockinfo` (102): `flags = 0x10004`, `pid = -1` bypasses the per-socket credential check and dumps **every socket in the system** into a user buffer | `0xffffffff80738790` → `0xffffffff80aa4f40` / `0xffffffff80aa5970` | deterministic unprivileged cross-process info disclosure (addresses, ports, pids, socket metadata; probe needed to see whether any field is a kernel pointer) | **[C]** gate/bypass verified; leak value = **[H]** |
| 3 | `netgetiflist` (125): a negative record `count` disables the record bound; the kernel then writes one 0x1e0-byte record per interface at `buf + i*0x1e0` | `0xffffffff80738800` → `0xffffffff8088f020` → `0xffffffff8088e5f0` | deterministic out-of-bounds `copyout` past the caller's declared buffer (user VA only; process-local) | **[C]** |
| 4 | `getsockopt`/`setsockopt` option switch (SOL_SOCKET, IP, IPV6, TCP, UDP/Sony) | — | **no deterministic overflow / uninit copyout / lifetime bug found** | [C] negative |
| 5 | `bind`/`connect`/`bindat`/`connectat`/`accept`/`accept4`/`getpeername`/`getsockname`/`listen` | — | **no `sa_len`/`namelen` memory-safety bug found** | [C] negative |

The only hard kernel memory-corruption primitive in the audited set is #1. #2
is the highest-value *new* surface because it is deterministic, single-syscall
and (if the syscall passes the sandbox filter) violates a process boundary; it
may also be a KASLR leak. #3 is a validation bug with no kernel-boundary impact.

---

## 1. [C] `sendmsg(28)` AF_UNIX — empty `SCM_RIGHTS` leaves a NULL control cursor

### 1.1 Where

| Thing | VA |
|---|---|
| `sys_sendmsg` (28) | `0xffffffff8073ab10` |
| `kern_sendit` | `0xffffffff8073a500` |
| `uipc_send` (contains inlined `unp_internalize`) | `0xffffffff80b9bbb0` |
| `sbcreatecontrol` | `0xffffffff80b2ee80` |

`sys_sendmsg` is the stock FreeBSD 11.4 wrapper: copyin 0x30-byte `msghdr`,
`copyiniov` (rejects `iovcnt > 1024`), call `kern_sendit`. `kern_sendit` caps
`msg_namelen ≤ 0xff`, requires `msg_controllen ∈ [0x0c, 0x800]`, allocates one
`MT_CONTROL` mbuf and copyins the control buffer. Control is only interpreted
by `uipc_send` (AF_UNIX); other protocols drop/ignore it.

### 1.2 The bug

`unp_internalize` walks the user's `cmsghdr` list and builds an internal mbuf
chain. The chain cursor is `&local_control_head`, and `local_control_head` is
initialised to `NULL`:

```
80b9bc18  mov  qword ptr [rbp-0x48], 0      ; local_control_head = NULL
80b9bc31  lea  r14,[rbp-0x48]
80b9bc44  mov  [rbp-0x30], r14              ; controlp = &head
...
80b9bc4e  cmp  eax, 0xc                     ; clen >= sizeof(cmsghdr)
80b9bc57  cmp  dword ptr [r13+4], 0xffff    ; cmsg_level == SOL_SOCKET
80b9bc65  mov  ecx,[r13]                    ; cmsg_len
80b9bc69  cmp  ecx, 0x10                    ; cmsg_len >= CMSG_SPACE(0)=16
80b9bc72  cmp  ecx, edi                     ; cmsg_len <= clen
...
80b9bcac  test r15d,r15d                    ; r15 = cmsg_len-16 (fd bytes)
80b9bcaf  je   80b9bfcd                     ; EMPTY SCM_RIGHTS: skip alloc/store
```

For a first cmsg `SOL_SOCKET/SCM_RIGHTS` with `cmsg_len == 16` (zero fds), the
`je` skips the `sbcreatecontrol`+store, so `*controlp` is never set and stays
`NULL`. The loop tail then executes **unconditionally**:

```
80b9bffa  mov  r14, qword ptr [r14]         ; controlp = *controlp  == NULL
80b9bffd  lea  r13,[r13+rcx+0x10]           ; advance to next cmsg
80b9c002  test r13,r13
80b9c005  jne  80b9bc44                     ; next cmsg with controlp == NULL
```

The loop accepts any second cmsg whose `level/type` is in the accepted set
(SCM_RIGHTS 1..4 at 0x80b9bc7c) or any non-`SOL_SOCKET` level (default path).
Whichever path is taken ends in a store through `controlp`:

```
80b9bd4c  mov  qword ptr [rcx], rax         ; SCM_RIGHTS: *controlp = new_mbuf
80b9bea2  ...                               ; SCM_CREDS
80b9bf67  ...                               ; SCM_BINTIME
80b9bfab  mov  qword ptr [r14], rax         ; SCM_TIMESTAMP: *controlp = new_mbuf
```

With `controlp == NULL` this is a supervisor-mode store of a kernel mbuf
pointer to virtual address `0x0` (`m_next` at offset 0).

The upstream guard `if (*controlp != NULL) controlp = &(*controlp)->m_next;`
exists in `releng/12.1`+ and is **absent here and in `releng/11.4`**.

### 1.3 Determinism / impact

* One syscall, no second thread, no allocator grooming, no timing.
* `security.bsd.map_at_zero` is BSS zero (`0xffffffff83b5b758`), so page 0 is
  not mapped: the store is an unrecoverable supervisor page fault → panic
  (sandbox DoS). If the tunable is ever enabled, the same store instead leaks a
  kernel mbuf pointer into user page 0 and orphans the internal rights chain
  (`f_count` leak) — still a defect, but not a controlled write.
* The write target is fixed at 0 and the value is a kernel pointer, so this is
  not a controllable corruption primitive.

### 1.4 Probe

Cold boot / sacrificial console. `socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)`, then
`sendmsg(sv[0], &m, 0)` with:

```
ctl[0..15] = { cmsg_len=16, level=SOL_SOCKET(0xffff), type=SCM_RIGHTS(1) }
ctl[16..31]= { cmsg_len=16, level=SOL_SOCKET(0xffff), type=SCM_TIMESTAMP(2) }
msg_iov    = one 1-byte iov
msg_controllen = 32
```

Expected: `sendmsg` either never returns (panic) or the console dies. If the
console survives, read `/proc`-less page 0 through a `mmap(MAP_FIXED,0)` probe
and treat it as a pointer-leak primitive. (This exact chain is the
`subagent_kqueue_scm.md` finding; it is re-verified here against the 14.00
image because `sendmsg` is in this audit's scope.)

---

## 2. [C-code / H-impact] `netgetsockinfo(102)` — unprivileged all-socket dump

### 2.1 Where

| Thing | VA |
|---|---|
| `sys_netgetsockinfo` (102) | `0xffffffff80738790` |
| arg-setup thunk (supplies 7th arg `userland = 1`) | `0xffffffff80aa5950` |
| socket-list iterator | `0xffffffff80aa4f40` |
| per-socket record filler | `0xffffffff80aa5970` |

ABI (`narg = 4`): `netgetsockinfo(pid, buf, count, flags)`.
Handler reads `uap[0]` = pid (signed), `*(u64*)(uap+2)` = `buf`,
`uap[4]` = `count`, `uap[6]` = `flags`.

### 2.2 The missing privilege check

The top-level gate in `FUN_80aa4f40` (`rdi=td, esi=pid, rdx=buf, ecx=count,
r8d=flags, r9=&out_count`):

```
80aa4f90  test ecx,ecx
80aa4f92  js   80aa5927                 ; count < 0 -> EINVAL
80aa4f9e  test r8d, 0xfffdefbf          ; flags & block-mask
80aa4fa5  mov  ecx, 0x110
80aa4faa  mov  r13d, r8d
80aa4fb0  sete al                        ; al = (flags & mask)==0
80aa4fb3  bextr ecx, r8d, 0x110          ; cl = bit16(flags)
80aa4fb8  or   cl, al
80aa4fba  jne  80aa4fd7                  ; bit16 set OR mask clear -> SKIP priv_check
...
80aa4fca  call 0xffffffff80e5f870        ; priv_check(cred)
80aa4fd1  je   80aa5927                  ; unprivileged -> EINVAL
```

So for unprivileged callers the "trusted" shortcut is `flags & 0x10000`.
Now, in the per-socket filler `FUN_80aa5970`:

```
FUN_80aa5970(td, so, inpcb, &cursor, max, &count, flags, record, &seen)
...
if ((param_7 & 4) == 0) {            ; flags bit 2 clear
        if (socket_pid != td_pid) {
                if (!priv_check_cred(td->td_cred)) return;
        }
} else {
        /* no credential check at all */
}
```

`param_7` is the *same user `flags`*. Therefore `flags = 0x10004`
(bit 16 satisfies the top gate, bit 2 selects the unchecked branch) plus
`pid = -1` (the iterator's `param_2 < 0` test selects every socket) makes any
unprivileged caller enumerate **all** sockets:

* `0xffffffff80aa4fd7`…: `count` is capped at `0xc40`, buffer is
  `malloc(count * 0xa0)`; each record is 0xa0 bytes and is fully `bzero`'d
  before being filled (`FUN_80aa5970` line `bzero(record, 0xa0)`), so the
  record itself is not an uninitialised-stack leak.
* The record is built from `struct socket` / `struct inpcb` fields:
  `so+0x150/0x154/0x29c/0x298`, `so+0xc4/0xc6/0xd4/0xd8/0xe0`, the family/state
  words, the two sockaddrs at `so+0xc8`/`so+0xd8`, and four 64-bit Sony fields
  at `so+0x3ec/0x3f4/0x3fc/0x404` copied into record offsets
  `0x54/0x4c/0x8c/0x94` (with `rec+0x5c/0x60/0x98` forced to zero).

### 2.3 Why it is interesting

* It is a deterministic, one-syscall, unprivileged **cross-process**
  disclosure of socket endpoints (local/remote address + port), pid and socket
  state. That is a real isolation break even without pointers.
* The three 64-bit fields at `so+0x3f0..0x404` are unnamed in the socket map
  (`audit_socket_options.md` only names `so_accf +0x340`, `so_fibnum +0x368`,
  `so_user_cookie +0x36c`, profile ptr `+0x3a8`, name `+0x4c0`, family
  `+0x4f4`). If any of them is a pointer, the record is a **KASLR leak**. This
  must be settled by a probe; it is the single highest-value open question in
  this audit.

### 2.4 Probe

```
buf = mmap(NULL, 0xa0*4)
r = syscall(102, /*pid*/ -1, buf, /*count*/ 4, /*flags*/ 0x10004)
```

* Positive signal: `r == 0` and >0 records; scan the 0xa0-byte records for
  `0xffffffff8…`/`0xffff888…`-shaped words and for a pid that is not ours.
* Control: same call with `flags = 0x10000` (no bit 2) — foreign sockets should
  be skipped; `flags = 0x10000|1` and `flags = 0x10004` should differ if the
  credential check is doing anything.
* If the syscall-number filter rejects 102, try the raw stub RVA `0x1d510` /
  the same call through a `syscall` gadget; the number is not in the
  WebContent-confirmed set, so reachability is the first thing to prove.

---

## 3. [C] `netgetiflist(125)` — negative count disables the record bound

### 3.1 Where / code

`sys_netgetiflist` (`0xffffffff80738800`) forwards to
`FUN_8088f020(buf, count, flags, 1)` → `FUN_8088e5f0(buf, count, flags, 1)`.

`FUN_8088e5f0(long user_buf, int max_count, uint flags, int userland)`:

```
0x...e670  if (param_1 != 0) {                 ; buf != NULL
0x...e677      if (param_2 <= iVar5) goto next;  ; SIGNED compare with record index
0x...e678      ... build 0x1e0-byte record into bzero'd stack object ...
0x...e7xx      lVar9 = (long)iVar5 * 0x1e0 + param_1;
0x...e7xx      copyout(local_218, lVar9, 0x1e0);
0x...e7xx  }
0x...e67b  iVar5 = iVar5 + 1;
```

`param_2` is the signed `int` count. For `count < 0`, `param_2 <= iVar5` is
false for every `iVar5 ≥ 0`, so the bound is never applied and the kernel
copies a 0x1e0-byte record per interface at `buf + i*0x1e0`.

### 3.2 Determinism / impact

* Deterministic: `netgetiflist(buf, -1, flags)` with a small `buf`.
* `copyout` validates each user page, so this is a user-VA OOB write only (the
  handler hard-codes `userland = 1`; the `bcopy` branch with `param_4 == 0` is
  unreachable from the syscall). No kernel memory corruption.
* Still a genuine missing-bounds-check: it can spray kernel-controlled bytes
  past a declared buffer into whatever user mappings follow (e.g. a shared
  mapping), which is useful only as a process-local gadget. Rank it low.

### 3.3 Probe

```
buf = mmap(NULL, 0x1e0)                ; exactly one record
r = syscall(125, buf, /*count*/ -1, 0)
```

Expect `r == 0` and (on a console with >1 interface) writes beyond the mapping
that either `EFAULT` on the second record or silently modify the next mapping.
Compare with `count = 1` (should write one record and return).

---

## 4. Surfaces that are clean (with the evidence)

### 4.1 `setsockopt`/`getsockopt` wrappers

* `sys_setsockopt` `0xffffffff8073b4f0`: rejects `(val == NULL && valsize != 0)`
  (`0x8073b51a..b52b`) and `valsize` with the sign bit set
  (`0x8073b531..b533`); builds `sockopt{dir,level,name,val,valsize,td}` and
  calls `sosetopt`; the only user length is passed as a non-negative 64-bit
  value and every consumer clamps with `sooptcopyin`.
* `sys_getsockopt` `0xffffffff8073b600`: if `val != NULL`, copyin the 4-byte
  `optlen` and reject negative (`0x8073b671..b678`); if `val == NULL`
  (`cmp qword [rsi+0x18],0` / `je 0x8073b682`) it skips the optlen read and
  passes `valsize = 0` (the length is then written back as 0). After
  `sogetopt` it copies back `sopt_valsize`, which `sooptcopyout` has already
  clamped to the user length. A non-NULL `val` with `optlen == NULL` fails the
  optlen copyin with EFAULT (copyin from user NULL, not a kernel fault).
* `sooptcopyin` `0xffffffff80713ae0` rejects `valsize < minlen`, clamps to
  `len`, and updates `sopt_valsize`; `sooptcopyout` `0xffffffff80714a80`
  clamps to `sopt_valsize`. No wrapper path uses a length before checking it.

### 4.2 `SOL_SOCKET` and the Sony-private options

`sosetopt 0xffffffff80713b60`, `sogetopt 0xffffffff80714b00`.

* Every fixed-size option uses `sooptcopyin(dst, len, minlen)` with
  `minlen == len` (4 for flags/ints, 8 for `SO_LINGER`, 16 for the timeval
  forms); the Sony-private options 0x1105/06/08/09, 0x1200..0x1203,
  0x1300..0x1305 all use `minlen == len == 4` (or the 0x1f-byte name copy).
* `0x1202` (socket name): `sooptcopyin(so+0x4c0, 0x1f, 1)` + `NUL` at
  `so+0x4de`; the field is 32 bytes and the socket is zero-allocated. No
  overrun and no out-of-field data exposed.
* `0xfffe` (single-bit level): the RMW is genuinely 16-bit —
  `0x80714039 movzx ecx, word ptr [rbx+6]` … `0x80714052 mov word ptr [rbx+6], cx`.
  A name with bit ≥ 16 therefore modifies nothing; there is no 32-bit write
  into the adjacent `so_options` word.
* GET timeval forms 0x1005/0x1006 and 0x1105/06/08/09 fully initialise the
  16-byte / 4-byte source locals before `sooptcopyout` (0x80714fa5,
  0x807150d3). The 0xfffe GET derives `local_5c` from a zero-extended
  `u16` AND, and clamps the copyout to `min(4, valsize)`.

### 4.3 `IPPROTO_IP` / `IPPROTO_IPV6` / `IPPROTO_TCP` / UDP

`ip_ctloutput 0xffffffff80bc43e0`, `ip6_ctloutput 0xffffffff8083f0c0`,
`tcp_ctloutput 0xffffffff80ae8fc0`, `udp_ctloutput 0xffffffff80ca45a0`.

* All `sooptcopyin` sites in these dispatchers were enumerated (84 call sites
  across the kernel). The only sites whose `minlen < len` are the deliberate
  ones: TCP_CONGESTION (0xf/1) which then writes `name[min(valsize,15)] = 0`
  inside a 0xf-byte buffer, `TCP_FUNCTION_BLK` (0x24/0x24), the
  `IPV6_2292PKTOPTIONS` mbuf path (0x800/0), and the UDP Sony option 0x80
  (0x28/0x28). None leaves an uninitialised field that is later copied out.
* `IPV6_PKTINFO` (46) requires `len == 0x14` before reading 20 bytes;
  `IPV6_HOPLIMIT`/`TCLASS`/`DONTFRAG`/`PREFER_TEMPADDR`/`USE_MIN_MTU` require
  `len == 4`; `NEXTHOP` requires `len >= 0x10`, `sa_family == 28`,
  `sa_len == 0x1c`; `HOPOPTS`/`DSTOPTS`/`RTHDRDSTOPTS` require
  `len == (hdr_len+1)*8`; `RTHDR` additionally requires even length and
  `segleft == len/2`. `ip6_setpktopt 0xffffffff80840970` was read in full; every
  `malloc(n)` is followed by `bcopy(n)` with the same `n`.
* `IP_OPTIONS`/`IP_RETOPTS` GET: `m_copym(inp_options, 0, M_COPYALL, M_NOWAIT)`
  then `sooptcopyout(m_data, m_len)`; `ip_pcbopts` validated `m_len` and the
  option lengths at set time.
* `TCP_INFO` (0x20) GET calls `0xffffffff80ae9fb0`, which starts with
  `bzero(ti, 0xec)` and only then fills fields, so no stack padding leak.
* `TCP_FUNCTION_BLK` (`0x2000`) GET copies 0x24 bytes from a stack object that
  is fully written: `FUN_ffffffff80b92860` is a `strlcpy`-like helper that
  **zero-fills the remainder** of the 32-byte name, then the code sets
  `name[32]=0` and `pcbcnt`. Guessed-NUL over-read in the SET lookup
  (`strcmp` at `0xffffffff808355c0`) cannot extend past the registered name's
  own NUL, so it is not a leak.
* `IPV6_MSFILTER` GET (`ip6_getmoptions 0xffffffff80b0df80`): `__msfilterreq`
  0x98 is copied with `minlen == len`; the source array is
  `malloc(nsrcs*0x80, M_NOWAIT|M_ZERO)` (flags `0x101`; `M_ZERO = 0x100`,
  confirmed by `kqueue`'s known `0x128,0x102` allocation at
  `0xffffffff8051b2d3`); the copyout length is the *count actually filled*
  (`[rbp-0xc0] << 7`), bounded by the user count; no uninitialised padding.
* UDP Sony option 0x80 (`udp_ctloutput`): GET requires `valsize == 0x28`, the
  request struct is copied in, and the two data buffers (0x80 and 0x200) are
  `bcopy`'d from the stored objects before `copyout` with the *stored* length
  (sa_len ≤ 16; data length restricted to 0x1ff/0x200 by
  `0x80ca4a9d lea ecx,[rax-0x201]; cmp ecx,0xfffffe00; jb error`). The
  destination allocation is 0x200, so the copyout cannot exceed it. No uninit
  or overflow.

### 4.4 `bind` / `connect` / `bindat` / `connectat` — `sa_len`

`bind 0xffffffff80738e10`, `connect 0xffffffff80739bd0`,
`bindat 0xffffffff807390b0`, `connectat 0xffffffff80739fd0` all use the stock
`getsockaddr` shape inline:

```
movsxd rbx, [uap+namelen]        ; 0x80738e1e / 0x80739bde / ...
cmp rbx, 0xff ; ja  ENAMETOOLONG
cmp ebx, 2    ; jb  EINVAL
malloc(rbx, M_SONAME, M_WAITOK)
copyin(user_sa, buf, rbx)
mov byte ptr [buf], bl           ; sa_len = namelen  (kernel overrides user sa_len)
```

Because `sa_len` is overwritten with the exact copy length, a user cannot make
`sa_len` larger than the allocation; the per-protocol handlers then enforce
exact lengths. `in_pcbconnect`/`in_pcbbind_setup` reject any `sa_len` other
than `sizeof(struct sockaddr_in)` (hardware confirms this: the 128-byte
AF_INET `bind` in `research/hardware_results.md` probe152 returned `-1` with
`in_bind rejects sa_len=128`). `unp_connect 0xffffffff80b9d0d0` enforces
`3 ≤ sa_len ≤ 106` with the single 8-bit test
`(u8)(sa_len - 0x6b) < 0x98` at `0x80b9d10a..d112`
(`lea r8d,[rbx-0x6b]` / `cmp r8b,0x98` / `jb EINVAL`). AF_UNIX `bind` is blocked by the
sandbox (`EACCES`/`EAFNOSUPPORT`, probe150/152), so the only reachable
AF_UNIX name paths are `connect`/`socketpair`/`get*name`, all of which were
read. No path was found where a protocol reads past the `malloc(namelen)`
object in a way that is returned to userland. The "`sa_len = namelen`" write
is stock FreeBSD `getsockaddr`, not a bug.

### 4.5 `accept` / `accept4` / `getpeername` / `getsockname` / `listen`

* `getsockname` core `0xffffffff8073b790`: copyin 4-byte `*alen`; after
  `pru_sockaddr` it computes `eax = min(*alen, sa->sa_len)` with
  `0x8073b8cf movzx eax, byte [rcx]` / `0x8073b8d2 cmp edx,eax` /
  `0x8073b8d4 cmovb eax,edx`, stores the clamped value in `*alen` and copies
  out exactly that many bytes. `getpeername` core `0xffffffff8073ba90` has the
  identical clamp at `0x8073bb9a..bba6`.
* `accept`: the wrapper copies in the user `namelen` (`0x80739a62`), and
  `kern_accept 0xffffffff80739230` at `0x80739872..987e` does
  `if (*namelen > sa->sa_len) *namelen = sa->sa_len;`
  before the wrapper copies out `namelen` bytes. `accept4` additionally rejects
  any flag outside `SOCK_CLOEXEC|SOCK_NONBLOCK`
  (`0x80739ba8 test r8d,0xcfffffff`). The accepted socket is closed on
  copyout failure (`0x80739afd..9b3a`).
* `listen` (`0xffffffff80739160`) passes the signed backlog to `solisten`
  (`0xffffffff80710c10`), which clamps it; no user length reaches a copy.
* `sa_len` in every kernel-produced sockaddr comes from a validated object.
  For the paths reachable from WebContent: `unp_connect`'s peer address is a
  `malloc(0x6a)` object whose `sun_len` is the source `unp_addr->sun_len`
  (itself produced by `unp_connect`, ≤ 106; the default is 16),
  `sockaddr_in` is 16, `sockaddr_in6` is 28. The only way to create a longer
  `unp_addr` is AF_UNIX `bind`, which the sandbox blocks. So the
  `min(namelen, sa_len)` copyout cannot over-read the kernel object.

### 4.6 `sendto` / `recvfrom` / `recvmsg`

* `sendto 0xffffffff8073a480` builds a `msghdr` with `msg_control = NULL`;
  `kern_sendit`'s `msg_controllen` load is guarded by
  `0x8073a573 test r13,r13 / je`, so the uninitialised `msg_controllen` field
  the wrapper leaves in its stack `msghdr` is never read.
* `recvit 0xffffffff8073abd0` clamps the name copyout:
  `0x8073af0e movzx r15d, byte [fromsa]` (sa_len),
  `0x8073af12 cmp rax,r15 / cmovb r15,rax` (min with msg_namelen as unsigned),
  then `copyout`; a negative/`0xffffffff` namelen therefore degenerates to the
  `sa_len` value, not a huge length.
* `sendmsg`/`recvmsg` iovec sums are 64-bit with sign/overflow checks
  (`0x8073a880..a887` for send, `0x8073acc0..acc7` for receive);
  `copyiniov 0xffffffff8098ff70` rejects `iovcnt > 1024`.
* The only control-message defect is §1.

### 4.7 Sony record buffers

`netgetiflist`'s 0x1e0-byte record is `bzero`'d at `0x8088e6d0`
(base `rbp-0x210`, `bzero(.., 0x1e0)`) before any field is written, and the
whole record ends exactly at the stack canary (`rbp-0x30`). `netgetsockinfo`'s 0xa0-byte record is
`bzero`'d in `FUN_80aa5970` before filling, and the output buffer is
`malloc(count*0xa0)` with `count ≤ 0xc40` and a per-record
`if (max <= count) return;` bound. No uninitialised copyout.

### 4.8 `socketex` (113)

`0xffffffff80738470`: non-`AF_UNIX` domains are credential-gated
(`FUN_80e5f970`); the name is `copyinstr(user_name, so+0x4c0, 0x20, NULL)` into
the 32-byte field; `FUN_8070fb20` builds a normal `socreate` socket. No
user-controlled length beyond the 0x20 name copy.

---

## 5. Summary and suggested order of work

1. **Run probe 2 first** (`netgetsockinfo`, flags `0x10004`, pid `-1`). It is
   cheap, non-destructive, and two outcomes are both valuable: a cross-process
   socket dump (report as an isolation bug) and, if any 0xa0 record word looks
   like a kernel pointer, a KASLR leak that changes the value of every other
   candidate.
2. **Probe 1** (`sendmsg` empty-SCM_RIGHTS) on a cold boot; expect a panic.
   This closes the only hard deterministic kernel-write in the set.
3. **Probe 3** (`netgetiflist` negative count) only as a loader/validity test;
   low severity.
4. The `setsockopt`/`getsockopt`, `connect`/`bind`, and
   `accept`/`getname` surfaces can be considered audited for deterministic
   bugs; further time there is better spent on the Sony object families
   (`evf_*`, `osem_*`) or the VM/mapping surfaces, not on more option-table
   reading.

---

## 6. Caveats

* `setsockopt`/`getsockopt`'s *Sony sandbox filter* (`FUN_80e60080`, bit 23 of
  `sopt_name`) is a real policy bypass (`audit_socket_options.md` §2.2) and it
  widens reachability for the option parsers above; it is not memory
  corruption and is not re-ranked here.
* The `im6o_grow`/`imo_grow` partial-`realloc` write-after-free remains the
  only write primitive in the option table, but it needs an allocator failure
  (not deterministic) and is explicitly out of this report's determinism
  requirement.
* `netgetsockinfo` reachability from the WebContent syscall filter is
  **unproven** (the stub exists at RVA `0x1d510`, but the number is not in the
  confirmed-reachable set). Probe 2 settles this.
* All VAs are unslid. `M_ZERO = 0x100` and `M_WAITOK = 0x2` were confirmed
  against the known `kqueue` allocation (`0x102` at `0xffffffff8051b2d3`).
