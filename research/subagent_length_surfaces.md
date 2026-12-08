# Static audit — Sony length/count syscalls, PS5 14.00

**Status:** research note, 2026-11-30. Static only: no hardware, no commits, no publishing.
**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, unslid, `TEXT_BASE 0xffffffff80210000`,
file offset = VA − `0xffffffff80210000` + `0x10000`), `dump/sysent_1400.csv`.
**Question:** is there a deterministic kernel memory-safety bug (write / type confusion /
info leak) reachable from sandboxed WebContent (`uid 1`, `is_in_sandbox = 1`) in the seven
requested handlers?

**Answer: no.** All seven handlers validate their length/count/offset arithmetic correctly
for the reachable call shapes. `batch_map`'s unbounded `n` is a DoS only (already known, not
re-reported as memory corruption). `set_uevt` is a no-op stub. The two remaining
code-hygiene problems (a `memcpy`-to-user variant and a `param_7 == 0` variant) have **no
static caller** in this image, so they are not primitives. Details, addresses and the
explicit negatives follow.

| # | syscall | handler | verdict | primitive |
|---:|---|---|---|---|
| 725 | `mmap2` | `0xffffffff80cde080` → core `0xffffffff80cdd9d0` | **safe** | — |
| 548 | `batch_map` | `0xffffffff80ce13b0` | **safe for corruption**; unbounded `n` = DoS | DoS |
| 125 | `netgetiflist` | `0xffffffff80738800` → `0x8088f020` → `0x8088e5f0` | **safe** | — |
| 102 | `netgetsockinfo` | `0xffffffff80738790` → `0x80aa5950` → `0x80aa4f40` | **safe**; cross-process metadata only double-gated | info leak (hypothesis) |
| 640 | `set_uevt` | `0xffffffff80cb31c0` | **dead stub** (`xor eax,eax; ret`) | — |
| 622 | `ipmimgr_call` | `0xffffffff809eb760` | **wrapper safe**; ~50 RPC backends un-audited | none found |
| 732 | `cffmgr_call` | `0xffffffff809a6130` | **safe** + `cap_check(0x2b3)` | — |

---

## 0. Method and helper semantics

Byte-slice extraction + `objdump -D -b binary -m i386:x86-64 --adjust-vma=…`, cross-checked
against Ghidra decompilation (`dump/tmp_audit/DecompList.java`, outputs in
`dump/tmp_audit/out/ffffffff*.c`). Where the decompiler and disassembly disagreed I used the
disassembly; the two cases that matter are called out inline (§1 `shl`-based offset test, §4
`param_7`/argument order).

Helpers re-confirmed by disassembly (all in `0xffffffff80460…`):

| Address | Semantics | Evidence |
|---|---|---|
| `0xffffffff80460c20` | `memset(dst, len)` (2 args) | `rep stos` with `rax=0` |
| `0xffffffff80460ce0` | `memcpy(dst, src, n)` — **no `stac`/`clac`** | `rep movs`, no SMAP bracket |
| `0xffffffff80460e00` | `copyout(kva, uva, n)`: rejects `uva+n` wrap and `uva+n > 0x800000000000`, then `stac`/`clac` | 0x80460e20–0x80460e72 |
| `0xffffffff80460eb0` | `copyin(uva, kva, n)` (same range checks) | 0x80460ef6–0x80460f4a |
| `0xffffffff804613c0` | `suword32(uaddr, val)`: single 4-byte store, `uaddr ≤ 0x7ffffffffffc`, `stac`/`clac` | 0x804613db–0x80461418 |
| `0xffffffff80461810` | `bcopy(src, dst, n)` — **first arg is source** | `xchg rsi,rdi` + `rep movs` |
| `0xffffffff80e314c0` | `malloc(size, type, flags)` | — |
| `0xffffffff80644270` | `uma_zalloc(zone, 0, 2)` | — |
| `0xffffffff80d052d0` | `cap_check(cred, cap)` — 0 = allowed | cffmgr gate |
| `0xffffffff80810f20` | `(cred+0x60 >> 62) & 1` | per prior audit |
| `0xffffffff80e5f870` | unidentified credential predicate used by the socket and IPMI gates | see §4, §6 |

Syscall handlers receive `(td, uap)` where `uap` is a **kernel** array (the syscall entry
copies the 6 register args to `frame+0/8/0x10/0x18/0x20/0x28` at `0xffffffff8045fb44`–
`0xffffffff8045fb5c`, and the dispatcher passes `&rbp-0x78` of its own frame at
`0xffffffff805f85fc`). Therefore none of these handlers has a user-pointer TOCTOU on its
argument block; only the *pointed-to* user buffers are read/written, through the helpers
above. 7th/8th args are real: `sendfile` (narg 8) is driven with a 7th argument on hardware
(`probe64/65` reproduced the page-cache write), so `mmap2`'s 7th argument is genuinely
user-controlled.

### 0.1 Sandbox reachability status

All seven numbers have a libkernel_web stub, so all are callable by number. The per-number
sandbox filter is the open question, not the ABI:

| syscall | stub RVA | hardware status | note |
|---|---|---|---|
| 102 `netgetsockinfo` | `0x1d510` | unprobed | needs `flags&1` + cred predicate for foreign pids |
| 125 `netgetiflist` | `0x1c5c0` | `probe44` filed, shape `(0,0,0)` | `(0,0,0)` cannot exercise the copyout (§3) |
| 548 `batch_map` | `0x1c050` | unprobed | DoS only |
| 622 `ipmimgr_call` | `0x1b1b0` | unprobed | some commands authid-gated, commands >0x301 not |
| 640 `set_uevt` | `0x1cc20` | unprobed | handler is a stub; filter status irrelevant |
| 725 `mmap2` | `0x1c940` | unprobed | shared core with confirmed `mmap(477)` |
| 732 `cffmgr_call` | `0x1ceb0` | unprobed | `cap_check(0x2b3)`, likely denied |

Per the project rule, a raw `-1` from any of these means "blocked or invalid", not "safe". None
of the negatives below depends on a hardware result, so none of them needs a boot to be
trusted.

---

## 1. `mmap2` — 725 / 0x2d5 — `0xffffffff80cde080`

```
80cde080: 55                push rbp
80cde081: 48 89 e5          mov  rbp,rsp
80cde084: 5d                pop  rbp
80cde085: e9 46 f9 ff ff    jmp  0xffffffff80cdd9d0      ; shared mmap core
```

`mmap` (477) at `0xffffffff80cdd960` copies the 6-arg uap into a local `{addr,len,prot,flags,
0,fd,offset}` and calls the same core. `mmap2` passes the uap straight through, so its ABI is

```
arg0 addr, arg1 len, arg2 prot(u32), arg3 flags(u32),
arg4 extra(u64), arg5 fd(u32), arg6 offset(u64)
```

Evidence (core prologue):

```
80cdda14  mov rax,[rsi]        ; addr  -> rbp-0x70/-0x80
80cdda26  mov rcx,[rsi+0x20]   ; extra -> rbp-0x98
80cdda2a  mov rax,[rsi+8]      ; len   -> rbp-0xb8
80cdda2e  mov r8d,[rsi+0x10]   ; prot  -> rbp-0x84
80cdda32  mov rdx,[rsi+0x30]   ; off   -> rbp-0xa0
80cdda36  mov r12d,[rsi+0x18]  ; flags
```

**Length arithmetic — correct.**

```
80cddcab  mov  edx,r12d            ; off
80cddcb2  and  edx,0x3fff          ; 16 KiB page (PS5)
80cddcb8  mov  rcx,rdx
80cddcbb  xor  rcx,0xffffffffffffbfff
80cddcc2  cmp  rcx,rsi             ; rsi = len
80cddcc5  jae  0x80cddcf0          ; proceed iff len <= 0xffffffffffffbfff - (off&0x3fff)
...
80cddd07  lea  r14,[rsi+rdx+0x3fff]
80cddd0f  and  r14,0xffffffffffffc000   ; roundup cannot wrap (checked above)
```

This is FreeBSD 11.4 `kern_mmap`'s `len > SIZE_MAX - (off & PAGE_MASK)` check re-expressed for
a 14-bit page mask. The `MAP_FIXED` path (`0x80cddd16` `test r9b,0x10`) then validates
`addr`/`addr+len` against `vmspace` bounds with carry checks (`0x80cddd8d`–`0x80cdddb7`).
For `MAP_ANON` the offset is additionally required to be `< 0x4000` by the anonymous mapping
helper `0xffffffff80cdf4b0`:

```
80cdf632  mov  rcx,rdx          ; rdx = offset (arg9)
80cdf635  mov  r13d,0x16
80cdf63b  shl  rcx,0x32         ; zero iff offset < 2^14
80cdf63f  je   0x80cdf653
80cdf641  ...                   ; else return EINVAL
```

(This is a `shl`-based test, not the `off & 0x3fff` that the decompiler prints at that line —
another instance of the decompiler restating a bit test in a different form; the disassembly is
authoritative.) File-backed mappings go through `0xffffffff80ce3f70` to the vnode's `d_mmap`
instead, after the core has already checked the wrap and the `MAP_FIXED` address range.

**`extra` (arg4) is an enum, not a length.** Validated at

```
80cddc54  mov edi,r9d ; and edi,3 ; cmp edi,3 ; setne cl   ; reject flags&3 == 3 (SHARED|PRIVATE)
80cddc5a  cmp rsi,4   ; setb dl                            ; require extra < 4
80cddc61  and dl,cl   ; cmp dl,1 ; jne error
80cddc68  test r9d,0x1000                                  ; MAP_ANON?
80cddc8f  cmp rsi,3 ; je error                             ; extra != 3 for anon
80cddc77  mov ecx,r9d; and ecx,0x88000; or rcx,rsi; je ok  ; non-anon requires extra == 0
```

In the helper `0xffffffff80cdf4b0`, `extra` only feeds page-size bits — decompiled
`dump/tmp_audit/out/ffffffff80cdf4b0.c` shows `uVar7 |= (extra & 1) << 21` and
`if (1 < extra)` selecting the 1 GiB/2 MiB page behaviour. It is never used as a size.

**Verdict:** safe. No truncation of `len`, `off` or the roundup; the `extra` field cannot
reach a length. Shared code with the already-confirmed `mmap(477)` limits the residual risk to
a general mmap bug (none found).

---

## 2. `batch_map` — 548 / 0x224 — `0xffffffff80ce13b0`

*ABI (from the descriptor writes):* `batch_map(dmem_fd, flags, out_count_ptr, desc_array, n)`.

```
80ce13d5  mov r13d,[rsi+0x18]   ; n
80ce13d9  test r13d,r13d
80ce13dc  js  error             ; only the sign is checked
```

Descriptor loop:

```
80ce14b8  mov  r12,[rbx+0x10]   ; desc_array (u64, kernel uap copy)
80ce14ce  add  r12,r14          ; r12 += i*0x20 (64-bit)
80ce14d6  mov  edx,0x20
80ce14e5  call 0xffffffff80460eb0   ; copyin(desc_array + i*0x20, &local_a0, 0x20)
80ce14a8  inc  r15
80ce14ab  add  r14,0x20
80ce14af  cmp  r13,r15
80ce14b2  je   done             ; i < n, both 64-bit
```

* `i` and the byte offset are 64-bit; `n` is zero-extended from a non-negative 32-bit value.
  `desc_array + i*0x20` can only wrap for an attacker-supplied pointer near 2^64, which the
  `copyin` range check then rejects (`uva+n` wrap → `EFAULT`).
* Op dispatch `0x80ce1523`–`0x80ce1541` (table `0xffffffff81b135d4`, ops 0–4):
  * op 0 → `mmap_dmem` (`0x80ce2a90`, called at `0x80ce15ce`) on the privileged branch, or the
    generic mmap core (`0x80ce178e` → `0x80cdd9d0`) on the fallback branch after alignment
    checks at `0x80ce1715`–`0x80ce175d` (`va & 0x3fff == 0`, `len & 0x3fff == 0`,
    `off & 0x8000000000003fff == 0`, prot bit 3 clear);
  * op 1 → `munmap` core (`0x80cde150`), addr+len page-aligned (`0x80ce16d5`–`0x80ce16f5`);
  * op 2 → `mprotect` (`0x804d3e80`), addr+len page-aligned and **carry-checked**:
    `add rdx,rsi; jb error` at `0x80ce1635`–`0x80ce1638`;
  * op 3 → generic mmap with `flags = syscall arg1 | MAP_ANON`, fd −1, offset 0
    (`0x80ce166e`–`0x80ce16d0`);
  * op 4 → `uma_zalloc(0xffffffff83e37278,0,2)` (`0x80ce146a`…`0x80ce1478`) and
    `bcopy(&local_a0, node+8, 0x20)` (`0x80ce147d`–`0x80ce1490`). The zone is created with
    `uma_zcreate(...,0x28,...)` at `0x80ce4010`, so `node+8..node+0x28` is in bounds.
* Out count: `suword32(out_count_ptr, count)` (`0xffffffff804613c0`, called at `0x80ce18xx`),
  a single bounded 4-byte store; the count itself is produced by the flush helper
  `0x80ce1900`, which checks `cred` against the dmem gates (`0x808114f0`, `0x80811530`) before
  touching the object list.

**Verdict:** no OOB, no overflow, no kernel write. `n` is uncapped, so `n = 0x7fffffff` with
op-4 descriptors is a memory-exhaustion DoS (one `0x28` UMA object per entry before the
privilege gate is reached). **This is the already-known DoS and is not re-reported as a
vulnerability.** Note the user must keep a 64 GiB descriptor array readable or the first
faulting `copyin` aborts the loop.

---

## 3. `netgetiflist` — 125 / 0x7d — `0xffffffff80738800`

*ABI:* `netgetiflist(buf, count, flags)`.

```
80738827  mov  rax,[rsi]        ; buf
8073882a  mov  edx,[rsi+8]      ; count (u32)
8073882d  mov  ecx,[rsi+0x10]   ; flags (u32)
80738833  call 0xffffffff8088f020
```

`0x8088f020` rejects `(buf != NULL && count == 0)` (EINVAL, `0x8088f031`–`0x8088f03e`) and
calls the worker `0x8088e5f0(buf, count, flags, 1)`; the return value is stored to
`td->retval` (`0x8073883c`). The 4th argument `1` selects the **`copyout`** path.

Worker record loop (`0x8088e5f0`):

```
8088e6b7  cmp  ebx,r15d          ; r15d = count
8088e6ba  jge  next              ; signed; record index < count
8088e6cb  call 0xffffffff80460c20 ; memset(local, 0x1e0)   <- no uninit leak
...
8088ede5  movsxd rax,ebx
8088ede8  imul r14,rax,0x1e0     ; 64-bit
8088edef  add  r14,[rbp-0x298]   ; dst = buf + i*0x1e0
8088ee1a  mov  edx,0x1e0
8088ee1f  lea  rdi,[rbp-0x210]   ; src = local record
8088ee29  call 0xffffffff80460e00 ; copyout(kva, uva, 0x1e0) — range-checked
```

* Record size is exactly the `0x1e0` memset and the `0x1e0` copyout.
* `i*0x1e0` is a 64-bit `imul`; `i < count ≤ 0x7fffffff`, so no wrap, and `copyout` rejects a
  destination range that wraps or exceeds `0x800000000000`.
* Loop terminates on list end, so the number of records is also bounded by the interface
  count, not by the user count.
* The record builder's internal arrays are self-bounded: IPv4 pairs use index `0/1` under
  `edx + ecx < 2` (`0x8088e782`–`0x8088e7c8`), IPv6 slots use `r13 = 0/1` under `iVar2 < 2`
  (`0x8088e876`–`0x8088e94c`).

### 3.1 Dead unsafe sibling (not reachable)

The same worker has a `param_4 == 0` branch that writes the record with a plain `memcpy`
**without the `copyout` range check or SMAP bracket**:

```
8088e65e  mov edx,0x1e0
8088e663  mov rdi,r14           ; user pointer
8088e666  lea rsi,[rbp-0x210]
8088e66d  call 0xffffffff80460ce0   ; memcpy, no stac/clac
```

It is reached only from `0x8088e5a0`, a wrapper that passes `ecx = 0` (`xor ecx,ecx` at
`0x8088e5c5`). **`0x8088e5a0` has no caller**: no direct `call`/`jmp` anywhere in the text
segment and no 8-byte pointer to it anywhere in the image. `netgetiflist` goes through
`0x8088f020` (`mov ecx,1`, `0x8088f047`). So this is a latent bug, not a primitive. If a
future change routes a syscall to `0x8088e5a0`, it becomes "kernel `rep movs` to an
unvalidated user address" (SMAP fault → panic; or an overrun of the caller's buffer).

**Verdict:** safe. `probe44` used `(0,0,0)`; that only proves reachability — with `buf == NULL`
the worker skips every record, so the copyout path has *not* been exercised on hardware.

---

## 4. `netgetsockinfo` — 102 / 0x66 — `0xffffffff80738790`

*ABI:* `netgetsockinfo(pid, buf, count, flags)`.

```
807387b7  mov  eax,[rsi]        ; pid  (s32; negative = "all")
807387b9  mov  rdx,[rsi+8]      ; buf
807387bd  mov  ecx,[rsi+0x10]   ; count (u32)
807387c0  mov  r8d,[rsi+0x18]   ; flags (u32)
807387c6  call 0xffffffff80aa5950     ; pushes 1 and calls 0x80aa4f40
```

`0x80aa5950` is a 3-instruction thunk that adds the 7th argument `1`; the real worker is
`0x80aa4f40(td, pid, buf, count, flags, &out_len, 1)`.

**Count / allocation:**

```
80aa4f90  test ecx,ecx ; js error          ; negative count -> EINVAL
80aa4ff2  cmp  edx,0xc40                   ; if count >= 0xc40
80aa4ff8  mov  eax,0xc40
80aa5004  cmovae edx,eax                   ; count = 0xc40
80aa5007  shl  eax,5                       ; 32-bit ...
80aa5017  lea  edi,[rax+rax*4]             ; ... size = count * 0xa0
80aa501a  call 0xffffffff80e314c0          ; malloc(size, type, 0x101)
```

The multiplication is 32-bit but the **cap precedes it**, so the maximum is
`0xc40 * 0xa0 = 0x7a800`. (If the cap were ever moved below the multiply this becomes a
classic truncation; as written it cannot overflow.)

**Per-record write bound** (callee `0x80aa5970`):

```
80aa5a96  cmp  QWORD PTR [rcx],0        ; out pointer NULL -> skip
80aa5a9d  je   skip
80aa5aa3  cmp  eax,r8d                  ; *out_len vs count
80aa5aa6  jge  skip
...
80aa5acb  call 0xffffffff80460c20        ; memset(record, 0xa0)
...
80aa5ee2  mov  rdi,[rcx]                 ; current dst
80aa5ef0  call 0xffffffff80460ce0        ; memcpy(dst, record, 0xa0)
80aa5ef9  add  QWORD PTR [rbx],0xa0      ; dst += 0xa0
80aa5f03  inc  eax ; mov [r9],eax        ; *out_len += 1
```

so at most `count` records of `0xa0` are written into a `count*0xa0` buffer.

**Final copyout** (`0x80aa58df`–`0x80aa5911`):

```
80aa58e6  lea  rsi,[rip+…]           ; "copyout" label for the fault handler
80aa58ef  movsxd rax,[out_len]
80aa58fb  shl  rax,5
80aa58ff  lea  rbx,[rax+rax*4]       ; len = *out_len * 0xa0  (64-bit)
80aa5908  mov  rdi,r12               ; malloc base
80aa590b  mov  rsi,r15               ; user buf
80aa5911  call 0xffffffff80460e00    ; copyout, range-checked
80aa5918  call 0xffffffff80e31770    ; free
```

`*out_len ≤ count` and the allocation is `count*0xa0`, so the copyout never exceeds the
source. The record is zeroed before use, so no uninitialised kernel stack is disclosed by the
normal path.

### 4.1 Residual (hypothesis, not a primitive): pid < 0

The inpcb walks accept `pid < 0` as "match all" (`0x80aa510d`/`0x80aa51ed`/… `js`), and the
callee emits foreign-socket records only when `flags & 1` **and** a credential predicate
succeeds:

```
80aa59b0  test r14b,0x4 ; jne 0x80aa5a1f   ; flags&4 path
80aa59bc  cmp  r13d,eax ; je  0x80aa5a2d   ; same pid as curproc -> proceed
80aa59c1  mov  rax,[rdi+0x140]             ; cred
80aa59e3  mov  rdi,rax
80aa59e6  call 0xffffffff80e5f870          ; cred predicate
80aa59eb  mov  r8d,r14d                    ; restore count
80aa59f1  mov  r14d,[rbp-0x30]             ; restore flags
80aa59fd  test r14b,0x1 ; je  0x80aa5f08   ; flags bit0 required
80aa5a16  test eax,eax  ; jne 0x80aa5a2d   ; predicate must be nonzero
```

So a `pid = -1` dump that includes *other* processes' endpoints needs both `flags & 1` and
whatever `0x80e5f870` checks. Whether WebContent satisfies that predicate is unproven. If it
does, the primitive is an **information disclosure** of socket endpoints/protocol state (the
`0xa0` record is FreeBSD `xtcp_info`-shaped: addresses, ports, state, socket options and
interface properties — copied fields observed at `0x80aa5af2`–`0x80aa5e71`; I did not spot a
kernel pointer among them), not memory corruption.

### 4.2 Dead unsafe sibling (not reachable)

A second wrapper `0x80aa4f20` calls the worker with the 7th argument `0` (`mov DWORD PTR
[rsp],0x0` at `0x80aa4f28`). In that mode `param_7 == 0`, so **no allocation and no cap**;
records are written straight to the user pointer with `memcpy` (`0xffffffff80460ce0`, call at
`0x80aa5ef0`). `0x80aa4f20` has **no caller and no pointer reference** in the image, and no
sysent entry points at it. Latent only.

**Verdict:** safe for memory corruption; the only interesting behaviour is the double-gated
cross-process metadata dump.

---

## 5. `set_uevt` — 640 / 0x280 — `0xffffffff80cb31c0`

```
80cb31c0: 55                push rbp
80cb31c1: 48 89 e5          mov  rbp,rsp
80cb31c4: 31 c0             xor  eax,eax
80cb31c6: 5d                pop  rbp
80cb31c7: c3                ret
```

Nine bytes, returns 0, touches no argument. Confirmed via the sysent thunk
`0xffffffff80470de0` → `jmp 0xffffffff80cb31c0` (`dump/sysent_1400.csv` row 640). Despite
`narg = 8` and a libkernel_web stub (`0x1cc20`), this is a **stub**. The "widest user surface"
in the table has no parser at all. No memory effect, no leak, no DoS.

---

## 6. `ipmimgr_call` — 622 / 0x26e — `0xffffffff809eb760`

*ABI:* `ipmimgr_call(cmd, arg1, out_status_ptr, in_ptr, in_len, unused)`.

```
809eb782  mov rax,[rsi+0x10]   ; out_status_ptr -> rbp-0x80
809eb786  mov r14d,[rsi]       ; cmd
809eb789  mov r15d,[rsi+8]     ; arg1
809eb78d  mov r13,[rsi+0x18]   ; in_ptr
809eb791  mov r12,[rsi+0x20]   ; in_len
809eb7a5  cmp r12,0x40
809eb7a9  jbe 0x809eb815       ; > 0x40 -> status 0x800e0001
```

On the length error it writes the 4-byte status to `out_status_ptr` with `copyout`
(`0x809eb7c5`–`0x809eb7d2`), which is range-checked.

Stack buffer and copy-in:

```
809eb86f  lea  rdi,[rbp-0x70]
809eb873  mov  esi,0x40
809eb878  call 0xffffffff80460c20      ; memset(buf, 0x40)  (buf ends at canary rbp-0x30)
...
809eb8bb  lea  rsi,[rbp-0x70]          ; one representative copy-in site
809eb8bf  mov  rdi,r13                 ; in_ptr
809eb8c2  mov  rdx,r12                 ; in_len (<= 0x40)
809eb8c5  call 0xffffffff809ec5d0      ; -> jmp 0xffffffff80460eb0  (copyin)
```

`0x809ec5d0` is a thin wrapper: it sets the "copyin" fault label and tail-jumps to
`0xffffffff80460eb0`. Every command site passes `rdx = r12` (the checked length); the one
fixed-size site (`0x809ebf8d`–`0x809ebf99`) requires `in_ptr != NULL && in_len == 0x40`
(`0x809ebf73`–`0x809ebf87`) and copies exactly `0x40`. All writes therefore stay inside
`[rbp-0x70, rbp-0x30)`, immediately below the canary.

Privilege gates (authid equality helpers `0x808110a0`, `0x80810fd0`, `0x80811060`,
`0x808110e0`) apply to a bitmap of commands in `0x100..0x133` and to `0x271/0x372/0x473`
(`0x809eb822`–`0x809eb869`, `0x809eb936`–`0x809eb95f`). **Commands above `0x301` — e.g.
`0x302`, `0x310`, `0x400` — have no authid gate.**

### 6.1 What the ungated backends do with the 0x40 struct

Sampled:

* `cmd 0x302` → `0xffffffff809edbf0` (call site `0x809eba21`): reads `*(u64 *)buf` and uses it
  as the destination of a 4-byte `copyout` (`0x809edd58`–`0x809edd64`:
  `copyout(&status, *(u64 *)buf, 4)`). That is an **attacker-chosen user address for a 4-byte
  status write**, but `copyout` rejects anything that wraps or is `≥ 0x800000000000`, so it is
  not a kernel write.
* `cmd 0x310` → `0xffffffff8049f720`: reads `*(u64 *)buf` as a user pointer passed to
  `0x804a0120`; all payload handling is through `copyin`/`copyout`.
* `cmd 0x400` → `0xffffffff8059d9a0`: interprets the struct as
  `{u64 handle, u64 len, u64 ptr, u64 user_ptr}` and **bounds `len` to `1..0x2000`**
  (`0x8059da94`–`0x8059daa1`: `lea rax,[len-0x2001]; cmp rax,0xffffffffffffdfff; ja ok`),
  then `copyin(user_ptr, &x, 4)`. Bounded.

So the struct is an IPC message carrying embedded user pointers; the backends re-validate them.
I did not find a backend that reads past `+0x40`. A per-command audit of all ~50 backends is
still the honest residual (they are RPC stubs for the IPMI manager), but the wrapper itself is
arithmetically safe, and the two sampled ungated commands are bounded.

**Verdict:** no length/count bug in the handler. The only "wider than expected" behaviour is
that certain commands above `0x301` are reachable without the authid gates that the lower
commands require — a policy question, not memory safety.

---

## 7. `cffmgr_call` — 732 / 0x2dc — `0xffffffff809a6130`

*ABI:* `cffmgr_call(cmd, arg1, out_status_ptr, in_struct_ptr, subtype)`.

```
809a6161  mov  esi,0x2b3
809a6170  call 0xffffffff80d052d0    ; cap_check(cred, 0x2b3)
809a6175  test eax,eax
809a6177  jne  0x809a64cc            ; != 0 -> return (EPERM path)
```

* Copy-in is **fixed-size** `0x48`:

```
809a62aa  mov  r14,[rbp-0x88]        ; in_struct_ptr
809a62b1  lea  rsi,[rbp-0x78]
809a62b5  mov  edx,0x48
809a62bd  call 0xffffffff80460eb0    ; copyin(uva, &rbp-0x78, 0x48)
```

The frame is `sub rsp,0x68` with the canary at `[rbp-0x30]` (`0x809a6148`); the buffer
`[rbp-0x78, rbp-0x30)` is exactly `0x48` bytes, so the copy-in ends precisely at the canary.
No user length reaches this copy.

* The subtype `arg4` is bounded: `cmp r15d,6; ja …` (`0x809a62fa`).
* `0x809a6500(buf, subtype)` first requires `*(u16 *)buf >= 0x48` (`0x809a6500`), then rewrites
  `buf+8..buf+0x27` and `buf+0x28..buf+0x47` from static tables; every index comes from those
  tables (`*(u16 *)(0xffffffff81965eb4 + i*4 + 0x10) & 0x1ff`), not from the user struct. All
  writes stay inside `0x48`.
* `0x809a66b0(buf, in_struct_ptr)` is a `copyout(buf, user_ptr, 0x48)`; the final status write
  is `copyout(&status, out_status_ptr, 4)` at `0x809a64b7`–`0x809a64c3`.

**Verdict:** safe, and additionally gated by `cap_check(cred, 0x2b3)` (WebContent almost
certainly fails it, so this is also likely unreachable).

---

## 8. 32/64-bit arithmetic summary

| Site | Expression | Width | Precondition | Result |
|---|---|---|---|---|
| `0x80ce14ab` batch_map | `i*0x20` | 64 | `i < n ≤ 0x7fffffff` | no wrap |
| `0x80ce14ce` batch_map | `desc + i*0x20` | 64 | `copyin` range check | `EFAULT` on wrap |
| `0x8088ede8` netgetiflist | `i*0x1e0` | 64 `imul` | `i < count` | no wrap |
| `0x8088ee29` netgetiflist | `copyout(…,0x1e0)` | fixed | `dst = buf+i*0x1e0` | range-checked |
| `0x80aa5014/17` netgetsockinfo | `count*0xa0` | **32** | **after cap 0xc40** | max `0x7a800` |
| `0x80aa58ff` netgetsockinfo | `out_len*0xa0` | 64 | `out_len ≤ count` | ≤ allocation |
| `0x809eb7a5` ipmimgr | `len ≤ 0x40` | 64 vs 0x40 | — | exact |
| `0x809a62bd` cffmgr | `copyin(…,0x48)` | fixed | buffer `0x48` | exact |
| `0x80cddcbb` mmap2 | `off&0x3fff` vs `len` | 64 | — | rejects wrap |
| `0x80cddd07` mmap2 | `len + (off&0x3fff) + 0x3fff` | 64 | check above | cannot wrap |

---

## 9. FreeBSD 11.4 comparison

* `mmap2` is `kern_mmap` with one extra Sony argument. The overflow check and roundup match
  `sys_mmap` in 11.4 (`len > SIZE_MAX − (off & PAGE_MASK)`), with a 16 KiB page instead of
  4 KiB. The extra argument is Sony-only and is an enum.
* `batch_map` has no upstream counterpart (batched `dmem` map/munmap/mprotect). Its per-entry
  validation (`addr`/`len` aligned, `len+addr` carry-checked, offset page-aligned) matches the
  discipline of `kern_munmap`/`kern_mprotect`.
* `netgetiflist` resembles 11.4 `SIOCGIFCONF`/`ifconf`, but upstream passes a **byte length**
  (`ifc_len`) and truncates; Sony passes a **record count**, which eliminates the classic
  "kernel overruns the user array while packing ifreq entries" class.
* `netgetsockinfo` resembles `net.inet.tcp.pcblist` (fixed `xsocket`-shaped record per inpcb).
  Upstream builds the reply with `sbuf`; Sony uses an explicit `malloc(count*0xa0)` + bounded
  record loop, and the bound is correct. The `pid < 0` / `flags` model is Sony-specific.
* `ipmimgr_call` / `cffmgr_call` / `set_uevt` are Sony managers with no 11.4 analogue.

---

## 10. Ranked residual leads (none is a bootable candidate today)

Ranked by *remaining proximity to a memory primitive*, not by confirmed impact.

### 1. `ipmimgr_call` RPC backends (unconfirmed)
`0xffffffff809eb760` hands a zeroed, user-filled `0x40` stack buffer plus `arg1` to ~50
backends; commands above `0x301` have no authid gate. The wrapper is safe, and the sampled
backends (`0x809edbf0`, `0x8049f720`, `0x8059d9a0`) only read/write bounded fields, but the
full backend set is un-audited. Primitive would be a stack over-read (canary leak) or a
pointer/length misuse inside one backend. Next step: decompile every target of the cmd
dispatch in `0x809eb760` and grep for `[rsi/rdx/rcx + disp ≥ 0x40]` and for `copyout` lengths
> `0x40`. **Not worth a boot.**

### 2. `netgetsockinfo` cross-process metadata (`pid < 0`) (unconfirmed)
`0xffffffff80aa4f40` accepts `pid < 0` and the callee emits foreign-pid records only when
`flags & 1` and the `0x80e5f870` credential predicate pass. If WebContent satisfies both, the
result is a socket-endpoint/protocol-state disclosure across processes. Primitive: info leak
(no obvious kernel pointer among the copied fields). A read-only probe with `pid=-1, flags=1`
and a `count=8` buffer would classify it, but its result is only meaningful once
`0x80e5f870` is identified, so it should wait for that static step. **Not worth a boot yet.**

### 3. Latent `memcpy`-to-user variants in the socket-net workers (dead)
`0x8088e5a0` (netgetiflist worker, `ecx=0`) and `0x80aa4f20` (netgetsockinfo worker,
`param_7=0`) both write records to a user pointer with plain `memcpy` (`0xffffffff80460ce0`,
no `stac`/`clac` and no `copyout` range check). Neither has a caller or a pointer reference in
the Sep 9 image. If a later build or a Sony patch routes a syscall to either, it becomes a
kernel `rep movs` to an unvalidated user VA (SMAP fault/panic, or a caller-buffer overrun).
Worth a one-line note in any future diff of 14.00 vs 14.10/14.20. **Not reachable.**

---

## 11. Explicit negative results

| Claim | Status |
|---|---|
| `set_uevt` parses an 8-argument event registration | **false** — `0xffffffff80cb31c0` is `xor eax,eax; ret` |
| `mmap2` has a length/offset truncation | **false** — 64-bit check at `0x80cddcbb`, roundup at `0x80cddd07`; `extra` is an enum |
| `batch_map` has a descriptor-array OOB | **false** — 64-bit index/stride, `copyin` range-checked; only the DoS remains |
| `netgetiflist` has a count/stride overrun or uninit leak | **false** — 64-bit `imul`, `memset(0x1e0)`, checked `copyout` |
| `netgetsockinfo` has a count vs allocation mismatch | **false** — cap precedes the 32-bit multiply; per-record and copyout bounds correct |
| `netgetsockinfo` leaks uninitialised stack in the record | **false** — `memset(0xa0)` before fill |
| `cffmgr_call` copies a user length into a fixed stack buffer | **false** — fixed `0x48` into a `0x48` slot ending at the canary; plus `cap_check(0x2b3)` |
| `ipmimgr_call` copy-in length exceeds the stack buffer | **false** — `len ≤ 0x40` into `0x40`, all copy sites checked |
| any of the seven is a kernel *write* primitive | **no evidence found** |

Additional confirmed facts:

* `netgetiflist`'s hardware probe shape so far (`(0,0,0)`, `probe44`) cannot exercise the
  record copyout — `buf == NULL` skips every record. A positive `0` only proves reachability.
* `netgetsockinfo`'s `param_7 == 0` and `netgetiflist`'s `ecx == 0` paths are unreferenced in
  this image (no direct branch and no 8-byte pointer to `0xffffffff80aa4f20` /
  `0xffffffff8088e5a0` anywhere in `kernel_1400.elf`).

---

## 12. Evidence index

| Item | Value |
|---|---|
| text slice | `dump/kernel_1400/kernel_1400.elf`, offset `VA − 0xffffffff80210000 + 0x10000` |
| sysent | `dump/sysent_1400.csv` (narg, sy_call thunk, handler) |
| helpers | `0x80460c20` memset, `0x80460ce0` memcpy, `0x80460e00` copyout, `0x80460eb0` copyin, `0x804613c0` suword32, `0x80461810` bcopy |
| mmap2 | `0x80cde080` thunk → `0x80cdd9d0` core; helpers `0x80ce3f70`, `0x80cdf4b0` |
| batch_map | `0x80ce13b0`; flush `0x80ce1900`; zone `0x80ce4010` |
| netgetiflist | `0x80738800` → `0x8088f020` → `0x8088e5f0`; dead wrapper `0x8088e5a0` |
| netgetsockinfo | `0x80738790` → `0x80aa5950` → `0x80aa4f40`; record `0x80aa5970`; dead wrapper `0x80aa4f20` |
| set_uevt | `0x80cb31c0` (9 bytes) |
| ipmimgr_call | `0x809eb760`; copyin wrapper `0x809ec5d0`; sampled backends `0x809edbf0`, `0x8049f720`, `0x8059d9a0` |
| cffmgr_call | `0x809a6130`; parser `0x809a6500`; copyout `0x809a66b0` |
| decompiled C | `dump/tmp_audit/out/ffffffff80aa4f40.c`, `…80aa5970.c`, `…8088e5f0.c`, `…809eb760.c`, `…80ce13b0.c`, `…80cde080.c`, `…809a6130.c`, `…80cdf4b0.c` |

**Bottom line:** the requested length/count set is clean. The next deterministic-write lead in
this area is not in these handlers; it is either deeper in the `ipmimgr` RPC backends (needs a
per-command static pass, not a boot) or in the previously noted `free_stack`/`blockpool`
type-confusion surfaces in `research/audit_sony_objects.md`.
