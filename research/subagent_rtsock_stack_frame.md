# rtsock `RTM_ADD` → `RTM_GET` stack zeroing: frame map, data flow and verdict (14.00)

Static analysis only.  Artifacts: `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`), Ghidra project copy
`/tmp/opencode/ghproj_f`, auxiliary Python/capstone scans.

**TL;DR**

1. **The `bzero` is a bound-limited, exact-length write that cannot reach the
   canary.**  `FUN_80d061e0` (the `rtsock_fix_netmask`-style helper) does
   `bzero(out, dst->sa_len)` with `out = route_output:rbp-0x130`.  `sa_len` is a
   byte (`movzx eax, byte [rdi]`), so the maximum is `0xff` bytes, and the
   kernel `bzero` is an exact `rep stosq`/`rep stosb` loop.  The last byte
   touched is `rbp-0x32`; the stack canary is at `rbp-0x30`.  **The wipe stops
   exactly 2 bytes short of the canary in every caller**, no rounding, no
   over-store.  There is no field/offset combination in this path that reaches
   `rbp-0x30`, `rbp-0x28` or the return address.
2. **The only memory outside the destination buffer that gets zeroed is the
   caller's `struct rt_addrinfo` reply vector** (`rbp-0xb0 .. rbp-0x31`).  Every
   one of those fields that is consumed after the call is either re-initialised
   after the call (`rti_info[2..5,7]`, `rti_addrs`) or NULL-checked
   (`rti_info[1], rti_info[6]`).  The single unguarded consumer is
   `FUN_80d08760` at `0x80d087a7`, which dereferences `rti_info[0]` → a
   **NULL-pointer read/panic** (DoS), not a write.  No wiped local is used as a
   copy length, index, or pointer-arithmetic term.
3. **The trigger is privilege-gated.**  A route whose stored `rt_dst->sa_len`
   is `> 0x80` can only be installed by `RTM_ADD`/`RTM_CHANGE`, and
   `route_output` calls `priv_check(curthread, PRIV_NET_ROUTE /* 0x18c */)` for
   every non-`RTM_GET` type (`0x80d07e8b..0x80d07eac`).  In this image
   `priv_check_cred` resolves `0x18c` to the same
   `(cred[0x60] >> 62) & 1` predicate that already returned EPERM for
   `PRIV_NETINET_SETHDROPTS` (`0x1f9`) in probe175.  So, on a sandboxed
   WebContent credential, `RTM_ADD` returns EPERM and the bzero is
   **unreachable**.  (The earlier note "RTM_ADD is not privilege-gated" is
   wrong; see §5.)
4. `sa6_recoverscope`'s request-parse OOB is a separate, **unprivileged**
   (the sockaddr parse runs before the privilege check), **guarded 4-byte
   zero** into the next `malloc`/UMA chunk, not a stack write.  It is unchanged
   in shape from `research/rtsock_recoverscope_oob.md`; the prior dead-end
   verdict stands.

**Verdict: the rtsock `RTM_ADD`/`RTM_GET` lane is not a deterministic
kernel-stack write, and is not even reachable from the WebContent credential.
Do not spend boots trying to reach the canary with it; the only useful next
experiment is the one-line privilege-gate probe in §8-A.**

---

## 1. Where the write actually is

`FUN_80d061e0` is a leaf helper with **no stack frame of its own** beyond the
saved registers.  The "frame" that matters is its caller, `route_output`
(`0xffffffff80d079d0`).  The actual sequence is:

```
80d0849b  mov  r12,[rbp-0x200]        ; r12 = rt (found route)
80d084a2  lea  rdx,[rbp-0x130]        ; out = &ss
80d084a9  mov  rax,[r12+0x18]         ; rt->rt_dst
80d084ae  mov  [rbp-0xa8],rax         ; info.rti_info[RTAX_DST]
80d084b5  mov  rax,[r12+0x60]         ; rt->rt_gateway
80d084ba  mov  [rbp-0xa0],rax         ; info.rti_info[RTAX_GATEWAY]
80d084c1  mov  rdi,[r12+0x18]         ; dst
80d084c6  mov  rsi,[r12+0x20]         ; mask (radix mask key)
80d084cb  call 0xffffffff80d061e0
```

and in the helper (`Ghidra`: `FUN_ffffffff80d061e0`):

```
80d061f6  movzx eax,byte ptr [rdi]    ; eax = dst->sa_len          (0..255)
80d061ff  mov  rdi,rdx                ; rdi = out
80d06202  mov  rbx,rdx
80d06205  mov  rsi,rax
80d06208  call 0xffffffff80460c20     ; bzero(out, dst->sa_len)
80d0620d  movzx edx,byte ptr [r14]    ; mask->sa_len (<= 0x20)
80d06217  call 0xffffffff80460ce0     ; memcpy(out, mask, mask_len)
80d0621c  movzx eax,byte ptr [r15]    ; out[0] = dst->sa_len
80d06220  mov  byte ptr [rbx],al
80d06222  movzx eax,byte ptr [r15+1]  ; out[1] = dst->sa_family
80d06227  mov  byte ptr [rbx+1],al
```

`bzero` is `0xffffffff80460c20`; it is byte-exact:

```
80460c4a  mov  rcx,rsi
80460c4f  shr  rcx,3
80460c54  rep stosq qword ptr [rdi],rax
80460c57  mov  rcx,rsi
80460c5a  and  rcx,7
80460c5e  rep stosb byte ptr [rdi],al
```

so `n = 0xff` writes offsets `0..0xfe` from `out`, i.e. `rbp-0x130 .. rbp-0x32`.

Frame geometry of `route_output` (prologue `push rbp; mov rbp,rsp; push
r15/r14/r13/r12/rbx; sub rsp,0x1f8` at `0x80d079d0..0x80d079dd`):

```
80d079e4  lea  r15,[rip+0x2e54925]    ; r15 = &__stack_chk_guard
80d079f1  mov  rax,[r15]
80d079f4  mov  [rbp-0x30],rax         ; canary
...
80d07dfd  mov  rax,[r15]
80d07e00  cmp  rax,[rbp-0x30]         ; check
```

* `out` / `ss` = `rbp-0x130`, size `0x80` (zeroed with `0x80` at
  `0x80d07ef3..0x80d07efb`, `sa_len=0x80` set at `0x80d07f1b`; used as the
  netmask storage for `FUN_805fad20`).
* `rt_addrinfo` = `rbp-0xb0`, size `0x80` (zeroed at
  `0x80d07aae..0x80d07aba`).
* `rbp-0x30` = canary.
* Distance `out → canary` = **0x100**.  Max write = 0xff.  **2-byte gap.**

There is no other local in `[rbp-0x130, rbp-0x30]`: a scan of every
`[rbp-X]` reference in `0x80d079d0..0x80d08760` (including
`[rbp+r15*8-0xa8]`) shows only the `ss` buffer, the `rt_addrinfo` fields, and
the canary in that window.  In particular the reply length
(`local_1bc` at `rbp-0x1b4`, `lea rcx,[rbp-0x1b4]` at `0x80d085be` /
`0x80d08636`) and the capacity (`rbp-0x1d8`, `0x80d07abf`) are **below**
`rbp-0x130` and cannot be zeroed by this bug.

---

## 2. Frame table

Offsets are from `rbp`; "out off" is the offset from `out = rbp-0x130`.
"Live after bzero" = consumed after the `call` at `0x80d084cb` on the
`RTM_GET` reply path.

| rbp | out off | size | object / field | written at | live after bzero? |
|---|---|---|---|---|---|
| `-0x130..-0xb1` | `0x00..0x7f` | `0x80` | `sockaddr_storage ss` (netmask output; `out`) | zeroed `0x80d07ef3`; `ss[0]=0x80` `0x80d07f1b` | **yes**, becomes `rti_info[2]` (`0x80d084d0`) |
| `-0xb0` | `0x80` | 4 | `info.rti_addrs` | `0x80d07b1f` (from `rtm_addrs` `[rbx+0xc]`) | overwritten by `rtsock_msg_buffer` (`0x80d077d9`), then read at `0x80d08676` |
| `-0xac` | `0x84` | 4 | `info.rti_flags` | `0x80d07e3b` (from `rtm_flags` `[rbx+8]`), also `0x80d07f4d/0x80d07f58` | **no** — GET reply uses `[rbx+0xc]` (`0x80d084e2`), not this |
| `-0xa8` | `0x88` | 8 | `rti_info[0]` DST | `0x80d084ae` | **yes, unguarded** — `FUN_80d08760` reads it (`0x80d087a7`) when `rtm_addrs & 0x30` |
| `-0xa0` | `0x90` | 8 | `rti_info[1]` GATEWAY | `0x80d084ba` | NULL → skipped by `rtsock_msg_buffer` (`0x80d07802`) |
| `-0x98` | `0x98` | 8 | `rti_info[2]` NETMASK | `0x80d084d0` (after) | yes (`ss`) |
| `-0x90` | `0xa0` | 8 | `rti_info[3]` GENMASK | `0x80d084d7` = 0 | no |
| `-0x88` | `0xa8` | 8 | `rti_info[4]` IFP | `0x80d08515` or `0x80d0856f` | yes |
| `-0x80` | `0xb0` | 8 | `rti_info[5]` IFA | `FUN_80d08760` (`0x80d08836`/`0x80d08902`) or `0x80d0857a` | yes |
| `-0x78` | `0xb8` | 8 | `rti_info[6]` AUTHOR | parse loop `0x80d07b85` | NULL → skipped |
| `-0x70` | `0xc0` | 8 | `rti_info[7]` BRD | `0x80d0859b` | yes |
| `-0x68` | `0xc8` | 8 | info tail A (rti_ifa slot) | `0x80d080fb`/`0x80d081d8` (ADD/DELETE only) | no |
| `-0x60` | `0xd0` | 8 | info tail B | `0x80d080ff`/`0x80d081dc` (ADD/DELETE only) | no |
| `-0x58..-0x49` | `0xd8..0xe7` | 0x10 | info tail C/D | — | no |
| `-0x48..-0x41` | `0xe8..0xef` | 8 | request `rtm_rmx` qword (`local_50`) | `0x80d07b25` | no (dead store; no reader after) |
| `-0x40..-0x39` | `0xf0..0xf7` | 8 | unused / padding | — | no |
| `-0x38..-0x31` | `0xf8..0xff` | 8 | request sockaddr-area ptr (`local_40`) | `0x80d07b29` | no (dead store) |
| `-0x30` | `0x100` | 8 | **stack canary** | `0x80d079f4` | **untouched** |

The last byte touched by a 0xff wipe is `rbp-0x32`; `rbp-0x31` (the top byte
of the dead `local_40` pointer) survives, which is why the canary at
`rbp-0x30` and the saved registers above it are never reached.

Notes:

* The `rt_addrinfo` layout in this build is
  `{ int rti_addrs; int rti_flags; struct sockaddr *rti_info[8]; ... }`
  (`rti_info[0]` at `+8`, `rti_info[7]` at `+0x40`, tail to `+0x7f`), total
  `0x80`, which is why `bzero(&info, 0x80)` at `0x80d07aae` has exactly the same
  size as the `ss` buffer.
* `rti_addrs`/`rti_flags` occupy `+0` and `+4`; `rti_info[]` starts at `+8`.
  This matches the stores at `0x80d07b1f` (`[rbp-0xb0]`), `0x80d07e3b`
  (`[rbp-0xac]`) and `0x80d07b85` (`[rbp+r15*8-0xa8]`).

---

## 3. Data-flow verdict: what the 0x81..0xff wipe changes

### 3.1 Fields that are re-initialised after the call

`0x80d084d0` writes `rti_info[2] = out`; `0x80d084d7` writes
`rti_info[3] = 0`.  If the request's `rtm_addrs` had `RTA_IFP`/`RTA_IFA`
(`test byte [rbx+0xc],0x30` at `0x80d084e2`), the code re-fills `rti_info[4]`
(`0x80d08512/0x80d08515`) and `rti_info[5]` (inside `FUN_80d08760`), and
optionally `rti_info[7]` (`0x80d0859b`).  `rti_addrs` itself is *derived*, not
read: `rtsock_msg_buffer` zeroes `*param_2` and ORs one bit per non-NULL
`rti_info[i]` (`0x80d077d9`, `0x80d07802`, `0x80d07807..0x80d0780c`).  So a
wiped `rti_addrs` has no effect.

### 3.2 Fields that stay wiped and are harmless

`rti_info[1]` (GATEWAY) and `rti_info[6]` (AUTHOR) are not re-set after the
call, but `rtsock_msg_buffer` tests each pointer for NULL before use
(`0x80d07802`), and the post-reply de-embed loop tests
`uVar21 != 0` (`0x80d07c41`).  Missing addresses only shrink the reply.

### 3.3 The one unguarded consumer → NULL deref, not a write

If the request asked for IFP or IFA and the route has an `rt_ifa`, the reply
path calls `FUN_80d08760(&info, rt_ifa, rt, storage, curproc)`
(`0x80d0852a`).  Inside:

```
80d087a7  mov  rax,qword ptr [rbx + 8]   ; rbx = info; [info+8] = rti_info[0] (DST)
80d087ab  movzx ecx,byte ptr [rax + 1]   ; rax == 0 after the wipe -> read 0x1
```

That is a kernel page fault (panic), deterministic but a DoS.  There is no
store through `rax`; the later writes in that helper go to its own locals and
to `info->rti_info[5]`, which is in-bounds.

### 3.4 `rtsock_msg_buffer` remains destination-bounded

The reply fill loop still enforces the destination capacity:

```
80d07802  test rbx,rbx ; je skip           ; NULL entry skip
80d0780e  movzx ecx,byte ptr [rbx]         ; sa_len
80d07811  lea r15d,[rcx-1] ; and ~7 ; +8   ; SA_SIZE (<=0x100)
80d07830  sub r12d,r15d                    ; remaining -= need
80d07833  jl  skip                         ; no copy if it does not fit
80d07854  bcopy(sa, rbp-0xb0, 0x1c)        ; AF_INET6 de-embed (read)
80d07860  sa6_recoverscope(rbp-0xb0)
80d07884  bcopy(src, dst, SA_SIZE)         ; copy into reply
80d078c6  cmp eax,ecx ; jge ...            ; final capacity check
```

The size pass (`0x80d085c7`, `dst=NULL`) and the copy pass (`0x80d0864b`) see
the same `info` and the same source bytes, so the size computed in pass 1 is
always >= the bytes copied in pass 2.  The over-long `sa_len=0xff` netmask
entry produces the known **0x80-byte stack over-read** (the leak), not an
over-write.

### 3.5 Partial-wipe pointers (choosing `sa_len < 0xff`)

Because the length is a full byte, an attacker can stop the zeroing *inside* a
pointer: `L=0x89..0x8f` partially zeroes `rti_info[0]`, `L=0x91..0x97`
partially zeroes `rti_info[1]`, etc.  This produces a wild pointer, which is
consumed only as:
* a `sa_len`/`sa_family` byte read and a `bcopy` *source* in
  `rtsock_msg_buffer` (destination still bounded), and
* the post-reply de-embed loop `0x80d07c39..0x80d07c75`, which
  `bcopy(&ss, ptr, 0x1c)`-writes back only if `*(byte*)(ptr+1)==0x1c`.

For `L=0x91`, the low byte of `rt_gateway` is zeroed and the pointer still
lands inside the route's own `rt_setgate` allocation: `rt_gateway = rt_dst+0x100`,
so the zeroed pointer is `floor(rt_dst+0x100) = floor(rt_dst)+0x100`, i.e. in
`[rt_dst+1, rt_dst+0x100]`, and the 0x1c write-back at `0x80d07c75` is
in-bounds to attacker-supplied key bytes.  For `L=0x89` (low byte of
`rti_info[0]` itself) the pointer becomes `floor(rt_dst)`, which is up to
`0xff` bytes **before** the dst key — i.e. the previous 0x400/0x200 malloc
chunk in the same UMA slab.  If that chunk's byte `+1` is `0x1c`, the
post-reply loop writes its own first `0x1c` bytes back to it, with
`sa6_recoverscope` (`0x80daa690`) changing at most `+0x0a..+0x0b` (to zero) and
`+0x18..+0x1b` (to a small ifindex).  That is a guarded read-modify-write of a
neighbouring heap object, not a stack write; the address is only
slab-alignment-controlled and the value is the object's own bytes.  For deeper
zeroing (two or more low bytes) the pointer is unmapped
(`0xffffc5xx00000000`-style) and faults.  None of this is an attacker-chosen
address or value, and none of it touches the stack.

**Conclusion for task 1: no wiped local is used as a copy length, index, or
pointer-arithmetic term.  The only post-bzero write outside the destination
buffer is the optional heap write-back of §3.5, which is not controllable.
There is no OOB *write*; the worst case is a NULL-deref panic.**

---

## 4. `sa_len` provenance and its true maximum

* **Source.** `route_output` copies the user message into an `M_TEMP` buffer
  (`malloc(round_up_1024(m_len), type=0xffffffff82e3cb40, flags=1)`:
  `0x80d07a74..0x80d07a8d`; `m_len >= 0x98` and `m_len == *(u16*)m_data`:
  `0x80d07a50..0x80d07a67`).  The sockaddr loop stores a pointer to each
  user sockaddr in `info.rti_info[i]` (`0x80d07b85`) and calls
  `sa6_recoverscope` for `AF_INET6` (`0x80d07b76`).  No length validation
  beyond `sa_len <= remaining` (`0x80d07b4c..0x80d07b58`).
* **Installation.** `rtrequest1_fib(RTM_ADD)` (`0x805f9a00`) takes
  `dst = info->rti_info[0]` (`param_2+8`), checks only the family, and calls
  the `rt_setgate` helper `FUN_805faa10` (call at `0x805f9b6e` in the ADD/CHANGE
  common path; a second refresh call at `0x805fa1f2`).  `FUN_805faa10` computes
  `SA_SIZE(dst->sa_len)` with no clamp
  (`0x805faa33..0x805faa43`), `malloc`s that plus the gateway
  (`0x805faa98`), and `bcopy`s `SA_SIZE` bytes of the user sockaddr into the
  route key (`0x805faab0`, stores `rt->rt_dst = buf` at `0x805faac9`).  The
  only `sa_len` bound in the whole function is in the **RTM_DELETE** case:
  `0x805f9dc6  cmp rdi,0x80 ; ja error`.
* **Maximum.** `sa_len` is a byte (`0x80d061f6`, `0x805faa33`), so
  `SA_SIZE = ((n-1)&~7)+8` evaluates to at most `0x100`; the `bzero` length is
  at most `0xff`.  There is no sign extension, no 16-bit field.
* **Mask copy.** The `memcpy(out, mask, mask->sa_len)` at `0x80d06217` cannot
  exceed `0x20`: `rn_addmask` (`0x80aa9d10`) does
  `mov eax,0x20; movzx r8d,byte [rdi]; cmp r8b,0x20; cmovb eax,r8d`
  (`0x80aa9d2f..0x80aa9d3c`), and the mask node key is stored with that trimmed
  length (`local_58[0] = uVar5`).  So the second copy cannot carry 255 bytes.
* **Different field/offset.** The rtsock module contains exactly five
  `bzero(dst, sockaddr->sa_len)` clones, all with the destination at
  `rbp-0x130` and the canary at `rbp-0x30` (same 0x100 gap):

  | helper | `lea dst` | bzero call |
  |---|---|---|
  | `FUN_80d06010` | `0x80d060a5` | `0x80d060af` |
  | `FUN_80d061e0` (this one) | caller `0x80d084a2` | `0x80d06208` |
  | `FUN_80d06240` | `0x80d062b9` | `0x80d062c3` |
  | `FUN_80d06b30` | `0x80d06bd3` | `0x80d06bdd` |
  | `FUN_80d06fe0` | `0x80d07272` | `0x80d0727c` |

  A `FUN_80d061e0` has exactly one caller (`0x80d084cb`).  No caller passes a
  different `out`.  The only other byte-length `bzero`s in the image that a
  quick scan surfaced are the interface-message builders
  `0x80bd3f13`/`0x80ca9b5d`, where the length is `ifp->if_addrlen`
  (`byte [ifp+0x9d]`), not `sa_len`.  `if_addrlen` is driver-set (typically
  6/8/20); `FUN_80bd3de0` even clamps it to `0x2e - sdl_nlen`, while
  `FUN_80ca9a80` does not — a latent canary smash if a driver ever reports
  `if_addrlen > 0x40`, but that is not an unprivileged `sa_len` path.

**Conclusion for task 2: `sa_len` is fully attacker-controlled in
1..0xff but is a byte; the maximum zero write is 0xff and the canary is 0x100
away.  No field/offset combination closes the 2-byte gap.**

---

## 5. Reachability: `RTM_ADD` is behind `PRIV_NET_ROUTE` (correction)

This is the part the earlier note missed.  `route_output` runs the
privilege check **after** the sockaddr parse and **before** the type switch:

```
80d07e8b  cmp  byte ptr [rbx+3],4     ; rtm_type == RTM_GET ?
80d07e8f  mov  rdi,[rbp-0x208]        ; curthread
80d07e96  mov  [rbp-0x1e4],edx
80d07e9c  je   0x80d07ec8             ; RTM_GET: skip the check
80d07e9e  mov  esi,0x18c              ; PRIV_NET_ROUTE
80d07ea3  call 0xffffffff80d052d0     ; priv_check(td, 0x18c)
80d07ea8  test eax,eax
80d07eaa  je   0x80d07ebb
80d07eac  xor  r12d,r12d              ; error path
80d07eaf  mov  [rbp-0x1f0],rax        ; error = 1 (EPERM)
80d07eb6  jmp  0x80d086de
```

`0x80d052d0` is the `priv_check` thunk: `mov rdi,[rdi+0x140]` (td_ucred) and
`jmp 0x80d05120` (`priv_check_cred`).  The jump table at
`0xffffffff81b14908` (`priv-2`) maps:

```
priv 0x18c (PRIV_NET_ROUTE) -> 0xffffffff80d051f8
priv 0x1f9 (PRIV_NETINET_SETHDROPTS) -> 0xffffffff80d051f8
```

and `0x80d051f8` is the single-predicate case:

```
80d051f8  mov  rdi,r14
80d051fb  call 0xffffffff80810f20     ; (cred[0x60] >> 62) & 1
80d05200  mov  ecx,eax
80d05202  mov  eax,1                  ; EPERM
80d05207  cmp  ecx,1
80d0520a  jne  0x80d05138             ; bit62 == 0 -> deny
```

`0x80810f20` is `mov rax,[rdi+0x60]; shr rax,0x3e; and eax,1`
(`0x80810f24..0x80810f2c`).  `0x80e13110` (called first from
`0x80d0512f`) is `prison_priv_check`: it returns 0 (no jail-level denial) when
`cred->cr_prison == prison0`, and for a jailed cred it has a deny list that
**contains both `0x18c` and `0x1f9`**.  A prison0 cred therefore reaches the
bit-62 case; a jailed cred is denied at the jail check.  Either way `0x18c`
is denied when bit 62 is 0.

Hardware already establishes the outcome for WebContent: probe175 set the IPv6
persistent options (`priv_check` `0x1f9`) and got **EPERM**
(`research/hardware_results.md`, "probe175: IPv6 persistent options are
EPERM", `set49/51/35/50 = -1, errno 1`).  `0x1f9` and `0x18c` go through the
same two gates (`prison_priv_check` jail list and the `0x80d051f8` bit-62
case), so `RTM_ADD`/`RTM_CHANGE`/`RTM_DELETE` from the same credential return
EPERM.

Consequences:

* The `RTM_GET` half is unprivileged, but the route it looks up must already
  exist.  All kernel-created routes have sane `sa_len` (`0x10`/`0x1c`/`0x38`),
  so `dst->sa_len > 0x80` never appears without an attacker `RTM_ADD`.
* `RTM_CHANGE` cannot install a new dst key either (it matches an existing key
  and only updates gateway/metrics), and it is gated identically.
* Therefore the `bzero` at `0x80d06208` is **not reachable from WebContent**
  under the current credential.  This supersedes the "RTM_ADD is not
  privilege-gated" sentence in `research/subagent_netcontrol_rtsock2.md`
  §3.4 and §4 row 1.

Caveat: this is a *credential* conclusion, not a code conclusion.  If the
harness that will carry the chain ever runs with `cred[0x60]` bit 62 set, the
gate opens.  Probe A (§8) settles it in one boot.

Note that the **sockaddr parse, including `sa6_recoverscope`, runs before the
privilege check** (`0x80d07b40..0x80d07bb0` vs `0x80d07e8b`), so the heap-OOB
lane in §7 is reachable unprivileged even though the reply/bzero lane is not.

---

## 6. `FUN_80d061e0`'s exact contract (for the record)

`FUN_ffffffff80d061e0(dst, mask, out)`:

1. if `dst == NULL || mask == NULL` return NULL (no write);
2. `bzero(out, dst->sa_len)`;
3. `memcpy(out, mask, mask->sa_len)` (`mask->sa_len <= 0x20`);
4. `out[0] = dst->sa_len`, `out[1] = dst->sa_family`;
5. return `out`.

`route_output` stores the return in `rti_info[2]`
(`0x80d084d0  mov [rbp-0x98],rax`).  So for the oversized route the reply's
NETMASK is a `sockaddr` whose `sa_len` is `0xff` but whose storage is only
`0x80` bytes — the source of the 0xe4-style stack over-read.  The same
`out[0] = dst->sa_len` is why the over-read survives even after the wipe
removes DST/GATEWAY from the reply vector.

---

## 7. `sa6_recoverscope` request-parse OOB (task 3)

Function `0xffffffff80daa520` (`sa6_recoverscope(sa, 1)`), called from the
parse loop at `0x80d07b76` for every `AF_INET6` sockaddr:

```
80daa541  mov  r15d,dword ptr [rbx+0x18]   ; uVar7 = *(u32*)(sa+0x18)
...
80daa64f  cmp  dword ptr [max_ifindex],r15d ; r15d <= max_ifindex
80daa656  jb   out
80daa658  movzx edi,r15w
80daa65c  call ifp_byindex
80daa669  test rcx,rcx ; je out
80daa66e  movbe word ptr [rbx+0x0a],r15w    ; 2-byte write = bswap16(ifindex)
80daa677  mov  dword ptr [rbx+0x18],0       ; 4-byte zero
```

Exact write values:

* `sa+0x0a` (2 bytes) = `bswap16(uVar7)`, i.e. the big-endian image of the
  low 16 bits of `uVar7`.  It is **not arbitrary**: `uVar7` must be
  `1..max_ifindex` and `ifp_byindex(uVar7 & 0xffff) != 0`; the address bytes
  at `sa+8` must also be a valid link-local (`0xfe`, `sa[9] >= 0xc0`) or
  multicast (`0xff`, `(sa[9]&0xf) in {1,2}`) prefix (`0x80daa620..0x80daa648`).
* `sa+0x18` (4 bytes) = 0.  This is the word the guard just read.

Allocation / placement:

* The request is copied into `malloc(round_up_1024(m_len), type=0xffffffff82e3cb40
  /* M_TEMP malloc_type */, flags=1 /* M_NOWAIT, not M_ZERO */)` at
  `0x80d07a74..0x80d07a8d`, min `m_len = 0x98`.
* The parse bound is `m_len`, not the allocation size, so the fixed-offset
  writes only leave the allocation when `m_len % 0x400 == 0`
  (`0x80d07a74: lea r12d,[r13+0x3ff]; and r12d,0xfffffc00`).
* With `m_len = 0x400` and `sa = buf+0x400-0x18`, the zero lands at the
  next 0x400-class chunk's offset 0, the 2-byte write stays in-bounds, and
  `sa+8` is still user data (so the prefix guard is ours).  `sa` at
  `-0x14/-0x10` moves the zero to +4/+8.
* This is the "conditional 4-byte zero at next chunk +0..8" from
  `research/rtsock_recoverscope_oob.md`.  The guard is weak (any small
  refcount 1..max_ifindex passes), but the target must be a same-size-class
  `malloc`-backed object (UMA `malloc-4096`) with a security-relevant small
  integer at that offset.  The prior survey found none; nothing in this
  re-check changes that.  Adjacency *is* groomable (same size class, free a
  slot, let `route_output` allocate into it), but the write is a guarded zero,
  not an arbitrary write, and it has no stack component.

**Conclusion for task 3: separate heap lane, unprivileged, weak; not a stack
write.  Close it as before unless a new 0x400-class malloc object with a
useful +0/+4/+8 integer appears.**

---

## 8. Probe design

### A. Privilege-gate probe (safe, decisive — do this first)

Goal: decide whether the `RTM_ADD` half is reachable at all.  Nothing in this
probe creates an oversized route or can corrupt memory.

1. `s = socket(17 /*AF_ROUTE*/, 3 /*SOCK_RAW*/, 0)` (known to work).
2. Control: send a normal `RTM_GET` (type 4) for an existing route
   (e.g. `127.0.0.1`, `sa_len=0x10`, family 2), `rtm_addrs = RTA_DST`,
   `m_len = 0xa8`, version 5.  Expect a reply / `ENOENT`, not `EPERM`.
3. Test: send a normal `RTM_ADD`:
   * `dst = 10.99.99.99`, `sa_len=0x10`, family 2 at `buf+0x98`;
   * `gateway = 127.0.0.1`, `sa_len=0x10`, family 2 at `buf+0xa8`;
   * `netmask = 255.255.255.255`, `sa_len=0x10`, family 2 at `buf+0xb8`;
   * `rtm_addrs = 7`, `m_len = 0xc8`, `rtm_version = 5`, `rtm_type = 1`,
     `rtm_flags = 0`.
4. Read `write()`'s return/errno, and if a reply is queued, parse
   `reply+0x18` (`rtm_errno`) and `reply+0xc` (`rtm_addrs`).

Interpretation:

| result | meaning |
|---|---|
| `write` = -1 / `EPERM` (1), or `reply+0x18 == 1` | bit 62 = 0 → **lane closed**; stop. |
| `write` = 0 and `reply+0x18 == 0` | ADD succeeded → go to B. |
| `EEXIST` (17) | route already present (also proves the gate passed) → go to B. |
| other routing error (`ENETUNREACH` 51, `ESRCH` 3, `EINVAL` 22) | gate passed, ADD core rejected the shape; tune the shape, then B. |

The control in step 2 distinguishes "syscall filter blocks the payload" from
"`PRIV_NET_ROUTE` denies the type".

### B. Wipe-reach probe (only if A shows the gate passes; safe)

1. `RTM_ADD` exactly as A-3 but with **`dst->sa_len = 0xff`** (family still 2;
   keep the same `10.99.99.99` address bytes; `m_len = 0x1b8` so the three
   sockaddrs fit: dst `SA_SIZE = 0x100`, gateway `0x10`, netmask `0x10`).
   Confirm the ADD's `reply+0x18 == 0` (or that the route is findable).
2. `RTM_GET` with `dst = 10.99.99.99`, `sa_len=0x10`, family 2,
   `rtm_addrs = RTA_DST|RTA_GATEWAY` (3), and **no** `RTA_IFP`/`RTA_IFA`.
3. Parse the reply:
   * `reply+0xc` (`rtm_addrs`):
     * `4` (only `RTA_NETMASK`) → the `0xff` bzero reached offset `0x88+` and
       wiped `rti_info[0]`/`[1]`; the frame map is confirmed.
     * `7` (`DST|GATEWAY|NETMASK`) → the bzero was bounded / the route's dst
       was not oversized.
   * `reply+0x0` (`rtm_msglen`) ≈ `0x198` and the NETMASK sockaddr at
     `reply+0x98` has `sa_len=0xff` → cross-check that
     `out[0]=dst->sa_len` was applied.
   * Re-run with a **normal** `dst->sa_len` (e.g. `0x10`): `rtm_addrs` should
     then be `7`.  The delta `7 → 4` is the direct signature of the wipe.

This probe never requests IFP/IFA, so `FUN_80d08760` is not called and the
reply is well formed (the over-read remains, but the stack above `ss` is
mapped).

### C. Optional destructive confirmation (throw-away boot only)

Repeat B-2 with `rtm_addrs = RTA_DST|RTA_GATEWAY|RTA_IFP|RTA_IFA` (0x33).
If the bzero wiped `rti_info[0]`, `FUN_80d08760` executes
`0x80d087a7 mov rax,[rbx+8]` (rax=0) then `0x80d087ab movzx ecx,[rax+1]` and
panics.  A panic with `rip=0xffffffff...80d087ab` (plus slide) confirms the
wipe of a live pointer, but it is a DoS and buys nothing beyond B.  Do not run
it on a box that matters.

### D. `sa6_recoverscope` heap probe

The parse-before-priv-check fact means this works on a plain WebContent
credential.  Shape (from `research/rtsock_recoverscope_oob.md` §"Probe"): a
`0x400`-byte `RTM_*` message, header `m_len=0x400`, with filler sockaddrs that
advance the cursor to `buf+0x3e8`, then an `AF_INET6` sockaddr there with
`sa_len=0x18`; pre-spray the `malloc-4096` class so the next chunk's `u32 @ +0`
is `1` (a valid ifindex), then send.

**Correction to the old probe note:** the parse loop *discards*
`sa6_recoverscope`'s return value — the call at `0x80d07b76` is followed by
`0x80d07b7b mov edx,8` and a reload of the length — so the guard's
success/failure is **not** observable through the route errno.  A useful probe
must have a target object whose corruption is visible, or a deliberately
planted redzone in the same 0x400 UMA slab.  Without such a target this lane
has no oracle and is not worth boots.

---

## 9. Corrections and confidence

* **Correction 1.** `research/subagent_netcontrol_rtsock2.md` §3.4 / §4 row 1
  says `RTM_ADD` is not privilege-gated ("no `priv_check` call").  It is:
  `0x80d07e9e mov esi,0x18c; call 0x80d052d0`, the `priv_check(td, ...)` thunk,
  for every non-`RTM_GET` type.  This is the strongest single result of this
  note.
* **Correction 2.** The request `malloc` uses flags `1` (M_NOWAIT), not
  M_ZERO (`0x80d07a7e mov edx,1`; the allocator tests bit 2 for M_WAITOK and
  bit 0x100 for M_ZERO at `0x80e314d9..0x80e31509`).  `m_copydata` fills the
  `m_len` bytes; the round-up slack is uninitialised.
* **Confirmation.** The "2 bytes short of the canary" claim is exact
  (`out=rbp-0x130`, max length `0xff`, last byte `rbp-0x32`, canary
  `rbp-0x30`), and all five rtsock clones share the same geometry.
* **Confidence.** Frame/offsets/data flow: high (instruction-level, Ghidra +
  capstone agree).  Privilege gate: high statically
  (`0x18c → 0x80d051f8 → bit62`) and corroborated by the probe175 EPERM on
  the same case; the only assumption is that the harness credential is the
  same one probe175 used.
* **What would reopen the lane.** (a) Probe A returns success (bit 62 set);
  (b) a non-`RTM_ADD` way to install a route with `sa_len > 0x80` (none found
  in `rtrequest1_fib`); (c) a different bug that moves `out` or the canary
  (none in this path).

---

## Appendix — address quick reference

| item | VA |
|---|---|
| `route_output` | `0xffffffff80d079d0` |
| canary load / store | `0x80d079f1` / `0x80d079f4` |
| canary check | `0x80d07dfd` / `0x80d07e00` |
| `m_len` checks | `0x80d07a50`, `0x80d07a61..0x80d07a67` |
| request `malloc(round_up_1024)` / flags=1 | `0x80d07a74..0x80d07a8d` / `0x80d07a7e` |
| `m_copydata` | `0x80d07aa9` |
| `bzero(&info,0x80)` | `0x80d07aae..0x80d07aba` |
| `rti_addrs` store | `0x80d07b1f` |
| sockaddr loop bound / AF_INET6 / sa6 call | `0x80d07b4c..0x80d07b58` / `0x80d07b66` / `0x80d07b76` |
| `rti_info[i]` store | `0x80d07b85` |
| `rti_flags` store | `0x80d07e3b` |
| **priv gate (non-GET)** | `0x80d07e8b..0x80d07eac` |
| `priv_check` thunk | `0xffffffff80d052d0` |
| `priv_check_cred` | `0xffffffff80d05120` |
| priv jump table | `0xffffffff81b14908` |
| `PRIV_NET_ROUTE` case | `0xffffffff80d051f8` |
| bit-62 predicate | `0xffffffff80810f20` |
| `prison_priv_check` | `0xffffffff80e13110` |
| type switch | `0x80d07f70..0x80d07f8e` |
| `RTM_GET` entry | `0x80d07f90` |
| reply: `rdx=&ss`, dst/gw stores, call | `0x80d084a2`, `0x80d084ae`, `0x80d084ba`, `0x80d084cb` |
| reply: `rti_info[2..7]` refills | `0x80d084d0`, `0x80d084d7`, `0x80d08515`, `0x80d0852a`, `0x80d0859b` |
| `FUN_80d061e0` | `0xffffffff80d061e0` |
| `bzero(out, dst->sa_len)` | `0x80d061f6`, `0x80d06205`, `0x80d06208` |
| `memcpy(out, mask, mask->sa_len)` | `0x80d0620d..0x80d06217` |
| `out[0]/out[1] = dst len/family` | `0x80d0621c..0x80d06227` |
| exact `bzero` impl (`rep stosq/stosb`) | `0xffffffff80460c20`, body `0xffffffff80460c4a..0xffffffff80460c5e` |
| `FUN_80d08760` NULL read | `0x80d087a7` / `0x80d087ab` |
| `rtsock_msg_buffer` | `0xffffffff80d076f0` |
| reply fill: NULL / SA_SIZE / cap / copy | `0x80d07802` / `0x80d0780e..1f` / `0x80d07830`,`33`,`c6` / `0x80d07884` |
| stack over-read de-embed | `0x80d07854`, `0x80d07860`, `0x80d07884` |
| post-reply de-embed write-back | `0x80d07c39..0x80d07c75` |
| `rtrequest1_fib` | `0xffffffff805f9a00` |
| RTM_DELETE `sa_len <= 0x80` | `0x805f9dc6` |
| `FUN_805faa10` (`rt_setgate` copy) | `0xffffffff805faa10`; SA_SIZE `0x805faa33..43`; malloc `0x805faa98`; copies `0x805faab0`,`0x805faadd`; stores `0x805faac9`,`0x805faad0` |
| `rn_addmask` / 0x20 cap | `0xffffffff80aa9d10` / `0x80aa9d2f..0x80aa9d3c` |
| `sa6_recoverscope` (parse) | `0xffffffff80daa520`; writes `0x80daa66e`, `0x80daa677`; guards `0x80daa64f..0x80daa669` |
| `sa6_recoverscope` (reply) | `0xffffffff80daa690` |
| other `sa_len` bzero clones | `0x80d060af`, `0x80d062c3`, `0x80d06bdd`, `0x80d0727c` (all `out=rbp-0x130`) |
