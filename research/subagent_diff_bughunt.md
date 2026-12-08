# 14.00 → 14.22 delta bug-hunt (README: read the verdict first)

**Scope:** read-only static audit. Nothing was committed, pushed, uploaded or run
on hardware. Only this file was written.

**Images**

| Image | Path | Build | md5 |
|---|---|---|---|
| 14.00 | `dump/kernel_1400/kernel_1400.elf` | J03984597 / Sep 9 | `6b988775455a79e1a23c60da7676b134` |
| 14.22 | `dump/kernel.elf` | J04018345 / Oct 27 | `d68c45f39851741129afefe4bae15189` |

Addresses are unslid VAs. `VA - 0xffffffff80200000` = file offset for the first
LOAD (text) segment.

---

## 0. Verdict (short)

I rebuilt the changed-function set from `fuzzy_good.json` **independently of the
earlier reports**: 307 fuzzy-matched pairs, of which **218 are pure register/spill
or operand-layout noise**, **9 are literal/offset-only changes** and **80 have a
different mnemonic sequence**. Of the 403 functions with no exact hash match, 96
are not in `fuzzy_good.json`; 35 of those are recovered by VT and **61 have no VT or fuzzy
counterpart** (only one is a confirmed removed entry point: `dsp_oss_syncstart`,
i.e. the known `SNDCTL_DSP_SYNCSTART` deletion; the rest are PSLINK/USB/HID
rewrites and 18–34-byte split artifacts).

**No new attacker-controlled kernel memory-corruption primitive is reachable from
WebContent in this delta beyond the already-known items.** Two concrete new
memory-safety deltas exist, but only one is WebContent-reachable and it is an
*information-disclosure / access-control* fix, not an overwrite:

1. **`sys_netgetsockinfo` (syscall 102) privilege-check bypass.** In 14.00, flag
   bit `0x10000` short-circuits the `ucred`-bit-62 check for *every other flag
   value*, so a uid-1 caller can request the privileged output modes (`0x2` =
   raw 0x20-byte socket block, `0x20` = global epoll enumeration). 14.22 replaces
   the bypass with a second, narrower mask (`0x7ffcef9c`). **Best new
   WebContent-reachable candidate** (info leak / privileged metadata disclosure).
2. **`ajmBatchWait` (0x8081b320) uninitialised 0x20-byte kernel stack buffer
   copied to user space.** 14.22 adds a conditional `memset(local,0,0x20)` right
   before the `copyout`. Proven instruction-level info leak, but **not
   WebContent-reachable** (Sony-internal AJM module; no syscall/ioctl edge found).

The previously known items all reproduce as stated and are only summarised here:
`SNDCTL_DSP_SYNCSTART` removal, HID 0x8000 cap, netgetiflist/netcontrol
address-identity dedupe, VM wiring/enum feature.

**One-liner for the next agent:** the only *new* delta that is both a real defect
and WebContent-reachable is the netgetsockinfo flag-mask bypass
(`0x80aa4f9e..0x80aa4fba`); confirm on retail whether `flags = 0x10000|0x2`
returns socket records for uid 1, and whether the 0x20 bytes at
`struct socket + 0x4c0` contain uninitialised/padded kernel data.

---

## 1. Method (reproducible)

1. Rebuilt the pair set from `dump/tmp_diff/fuzzy_good.json` (307 rows; the
   21-pair `cand_a/cand_b` list in the brief is a subset, not the whole set).
2. Normalised each instruction sequence (hex literals → `#`) and classified:
   * `N` = identical after operand normalisation (register allocation, spill
     slot, `lea` re-materialisation, moved `nop`);
   * `C` = same mnemonic sequence but a literal/offset/width changed;
   * `S` = mnemonic sequence differs (insert/delete/replace of an opcode).
3. Disassembled every `S` function in **both** images with Capstone 5 and
   produced an opcode-aligned side-by-side (`difflib` on normalised text), so
   each claim below is checked against the *other* image's instruction, not only
   the Ghidra decompilation.
4. Rebuilt the 14.00 direct call graph from all 26,307 Ghidra function bodies
   (Capstone, `call rel32` decoded properly — 112,240 edges) and computed the
   shortest caller path from every candidate to a `sysent_1400.csv` handler.
   This is how "reachability" was measured; `-` means no syscall ancestor within
   3 hops (function-pointer table / module dispatch).
5. Recovered 14.22 counterparts for the 96 non-fuzzy functions from
   `vt_matches.txt` (ACCEPTED rows) and flagged the truly-removed functions.
6. Reviewed the already-published notes (`research/subagent_1400_diff_deltas.md`,
   `research/subagent_kernel_diff.md`, the AIO reports) and did not re-audit
   closed AIO lifetime work.

---

## 2. Security-relevant deltas, with instruction evidence

### 2.1 [NEW, best candidate] `sys_netgetsockinfo` — flag `0x10000` disables the credential check

**14.00 `0xffffffff80aa4f40`, prologue:**

```
80aa4f90  test ecx, ecx                 ; len < 0 -> EINVAL
80aa4f92  js   0x80aa5927
80aa4f9e  test r8d, 0xfffdefbf          ; r8d = flags
80aa4fa5  mov  ecx, 0x110
80aa4faa  mov  r13d, r8d
80aa4fad  mov  r15, rdx
80aa4fb0  sete al                       ; al = (flags & 0xfffdefbf) == 0
80aa4fb3  bextr ecx, r8d, ecx           ; ecx = (flags >> 16) & 1   <-- bit 0x10000
80aa4fb8  or   cl, al
80aa4fba  jne  0x80aa4fd7               ; bit16 set  =>  SKIP cred check, any other flags
80aa4fbc  mov  rax, qword ptr [rbp - 0x198]
80aa4fc3  mov  rdi, qword ptr [rax + 0x140]   ; td->td_ucred
80aa4fca  call 0xffffffff80e5f870             ; == ucred[+0x60] bit 62
80aa4fcf  test eax, eax
80aa4fd1  je   0x80aa5927                     ; EPERM
```

**14.22 `0xffffffff80aa65d0`:**

```
80aa662b  test r8d, 0x10000
80aa6632  mov  eax, 0xfffdefbf
80aa6637  mov  edx, 0x7ffcef9c
80aa663c  mov  r13d, r8d
80aa6645  cmove edx, eax                 ; bit16 clear -> old mask; set -> 0x7ffcef9c
80aa6648  test edx, r8d
80aa664b  je   0x80aa6668               ; allowed without cred only if none of those bits
80aa664d  mov  rax, qword ptr [rbp - 0x198]
80aa6654  mov  rdi, qword ptr [rax + 0x140]
80aa665b  call 0xffffffff80e62f80       ; same bit-62 predicate, new address
80aa6660  test eax, eax
80aa6662  je   0x80aa6fb7               ; EPERM
```

`0xfffdefbf & ~0x7ffcef9c = 0x80010023` → with bit 16 set, 14.22 additionally
requires the credential for flag bits **0, 1, 5, 16, 31**; because bit 16 is set
by definition, in practice **any other meaningful flag now requires the
credential**, whereas 14.00 let `0x10000 | X` through for arbitrary `X`.

**What the privileged flags expose.** The per-socket record builder
`0xffffffff80aa5970` (the callee reached for every matching socket) does:

```
80aa5a5f  test param_7, 2
80aa5a63  je   ...
80aa5a65  memcpy(param_8, param_2 + 0x4c0, 0x20)   ; flag 0x2: raw 0x20-byte copy
```

and flag `0x20` selects the global `bnet_epollinfo` list walk
(`DAT_ffffffff83d6dce0`) which emits records for sockets of **all** pids
(per-entry visibility check at `0x80aa566x`). 14.00 allows both with
`flags = 0x10000 | 0x2` / `0x10000 | 0x20` and `ucred` bit 62 = 0.

**Reachability [PROVEN, static]**
`syscall 102 netgetsockinfo` (`sysent_1400.csv`) → handler `0xffffffff80738790`
(unpacks `{int ifindex; ...; u64 buf; int len; int flags}`) →
`0xffffffff80aa5950` → `0xffffffff80aa4f40`. No credential gate at the syscall
handler. WebContent has bit 62 = 0 (measured negative for `jitshm_create` in
prior reports), so `0x10000|0x2` is exactly the bypass case.

**Verdict:** PROVEN access-control change; the 0x20-byte block is a raw kernel
copy from `socket+0x4c0`, so the 14.00 behaviour is an unprivileged
kernel-memory/metadata disclosure. Whether the leaked 0x20 bytes contain
pointers/uninitialised padding is **INFERRED** (struct field not resolvable from
the image); even as pure socket metadata it is a bit-62-gated payload.

**Next step (static, no console):** resolve `struct socket + 0x4c0` from the
`0x80aa5970` stores/`0x8089b6c0` consumers; if it is a partially-initialised
`sockaddr`/`so_*` blob, this is a KASLR-grade leak. Safe oracle later:
`netgetsockinfo(flags=0x10000, len=0)` must be denied (`EPERM`) on 14.22 and
accepted (0 or a positive match count) on 14.00; today's 14.00 does not evaluate
the credential at all for that call.

### 2.2 [NEW] `netcontrol` case `0x10000002` — two missing NULL checks before a 16-bit store

**14.00 `0xffffffff80cf48e0` (called from `0x80cf40a0`, case `0x10000002`):**

```
80cf4977  mov  qword ptr [rax], 0        ; slot.obj = NULL
80cf497e  mov  rax, qword ptr [rax + 8]  ; rax = slot.obj2
80cf4982  mov  word ptr [rax + 0x76], 0  ; <-- no NULL check, no indirection
```

**14.22 `0xffffffff80cf6fc0`:**

```
80cf7057  mov  qword ptr [rax], 0
80cf705e  mov  rax, qword ptr [rax + 8]
80cf7062  test rax, rax
80cf7065  je   0x80cf7075
80cf7067  mov  rax, qword ptr [rax]      ; *holder
80cf706a  test rax, rax
80cf706d  je   0x80cf7075
80cf706f  mov  word ptr [rax + 0x76], 0
```

The extra `mov rax,[rax]` is **not** a new write offset: 14.22 also changed the
slot payload from "address object" to "holder object" in the paired add path
(`0x80cf3cc0` compares `*holder` instead of the pointer — the known
address-identity dedupe). Both builds therefore store 0 at the same
`addr_obj+0x76`. What 14.22 adds is the `holder != NULL && *holder != NULL`
guard.

**Reachability [PROVEN, static]** `syscall 99 netcontrol` → handler
`0xffffffff80738670` (plain thunk, **no cred gate**) → `0x80cf40a0`; case
`0x10000002` needs `len >= 0x20`, then calls `0x80cf48e0`. uid 1 can reach it if
the sandbox syscall filter allows 99 (same family as 125, which is known
allowed).

**Verdict:** added NULL check only → 14.00 can do a 2-byte kernel write through a
NULL `slot.obj2` (kernel page-fault/panic). **Hardening, DoS at worst**, not an
attacker-controlled address. Do not over-claim it.

### 2.3 [NEW] `ajmBatchWait` — uninitialised 0x20-byte kernel stack copyout

**14.22 `0xffffffff8081ba80`, before the record is built:**

```
8081bb4c  cmp  qword ptr [rbp + 0x30], 0
8081bb71  je   0x8081bb87
8081bb73  lea  r14, [rbp - 0x288]
8081bb7a  mov  esi, 0x20
8081bb7f  mov  rdi, r14
8081bb82  call 0xffffffff80460c20        ; memset(&local, 0, 0x20)
8081bb87  ...
```

and at the tail the same buffer is copied out — here shown in **14.00**, which
lacks the zeroing (the 14.22 copyout is at `0x8081c142`, same length):

```
8081b9e2  lea  rdi, [rbp - 0x288]        ; kernel src
8081b9e9  mov  edx, 0x20
8081b9ee  mov  rsi, rbx                  ; user dst
8081b9f1  call 0xffffffff80460e00        ; copyout(..., 0x20)
```

14.00 `0xffffffff8081b320` has no `memset` at that point. The function is
`ajmBatchWait` (string `.../sys/internal/modules/ajm/service/batch_wait.cc`,
`ajmBatchWait` at `0xffffffff815b230e`).

**Reachability [NOT PROVEN]** callers `0x8081c140`, `0x808ff440`, and
`0x808aee00`; `0x808aee00` has no direct caller and no absolute pointer anywhere
in the ELF, i.e. it is dispatched by a separately-loaded Sony module. No
syscall/ioctl path within the image. **Interesting but not WebContent.**

**Verdict:** PROVEN uninitialised-stack disclosure (14.00), 0x20 bytes to a user
pointer; reachability outside WebContent. Keep as a second-string lead if a
module entry point is found later.

### 2.4 AIO — already covered, but two deltas confirmed

* `_aio_multi_delete` `0xffffffff805b81f0` → `0x805b86a0` adds a generation check
  (`mov r14,[obj]` … `cmp qword ptr [rax], r14; jne bail`) and moves to the new
  object layout (`+8`/`+0xa` fields, struct grew 8 bytes). This is a
  recycled-handle guard.
* `_aio_submit_cmd` `0x805ba970` → `0x805bae30` adds
  `lock xadd qword ptr [rip+0x31540b5], 1` (a reference on the AIO engine)
  before publishing the request, and reorders the object install.
* `aior_cancel_entry`, `_aio_multi_wait` are layout-only.

These match the already-published AIO lifetime work; not re-reported as new.
`aio_submit_cmd` (669) is not reachable from WebContent without an AIO fd.

### 2.5 VM — enum/feature change, no removed check

The recurring Oct-only block

```
movzx eax, [page+0x6b]        ; queue id
lea   ecx, [rax-5]
cmp   cl, 3
jae   next
and   ecx, 3
imul  rcx, rcx, 0x8d0
cmp   byte [domain + 0x8c8 + rcx], 1
jne   next
...  call 0x80e329b0
```

appears inlined in `vm_page_free_toq_batch` (`0x80db1100`), `0x80db1c50`,
`0x80db1db0`, `vm_page_reclaim_run` (`0x80db3b30`) and `0x80e62dd0`. It is the
ID remap `5..7 → 1..3` / `10 → 0` described earlier (a new deferred-free-queue
feature), **not** a bound that 14.00 lacked. Likewise:

* `vm_map_*` matching `0x804d0680`: adds `if (entry->field_6c != 0) compare
  entry->field_14f` — stricter entry identity, hardening.
* `vm_fault_hold` `0x80911d40`: adds a `call 0x8066e110; test eax; jns` gate and
  a new `test al,8` branch — new feature flag, no check removed.
* `vm_page` accounting `0x80aee780`, `0x8075d330`, `0x8075d910`: extra range
  argument (`lea rdx,[rsi+0x200000]`) and new type predicate; register
  allocation dominates the rest.

### 2.6 Confirmed known items (brief)

| Item | 14.00 | 14.22 | Reach |
|---|---|---|---|
| `SNDCTL_DSP_SYNCSTART` | case `0x8004501d` at `0x80a3b658` → `0x80a3e240` (`"pcmsg"` msleep/UAF) | case absent; `"pcmsg"` absent; `dsp_oss_syncstart` deleted | root-only `aout` cdev, 0600 |
| HID wLength cap | `0x80b7bd30` copyin, no cap | `0x80b7d400`, `cmp rcx,0x8000; ja` at `0x80b7d432` | `/dev/hid` 0666 but ioctl gated on ucred bit 62 |
| netgetiflist identity | `0x80cf3cc0` compares `slot.obj == addr_obj` | compares `*(slot.obj) == *(addr_obj)` | syscall 125, uid 1 |
| netcontrol dedupe | same pointer-identity model, slot payload = addr obj | slot payload = holder, value compare | syscall 99, uid 1 |

Verified independently at instruction level:
`0x80cf3d1b cmp qword ptr [rax+8], r14` (14.00) vs
`0x80cf6301 mov rdx,[rax+8]; … mov rdx,[rdx]; cmp rdx,r13` (14.22).

---

## 3. Behaviour-relevant changed functions (curated)

`R` = reachability: `WC` = uid-1 syscall path, `root` = needs privilege,
`-` = no syscall ancestor.

| # | 14.00 | 14.22 | what changed | class | R | verdict |
|---|---|---|---|---|---|---|
| 1 | `80aa4f40` | `80aa65d0` | netgetsockinfo flag mask: `0x10000` no longer bypasses cred for other flags | access control / info leak | **WC** (102) | **best new candidate** |
| 2 | `80cf48e0` | `80cf6fc0` | netcontrol `0x10000002`: 2 NULL checks + holder deref before `[obj+0x76]=0` | NULL check | **WC** (99) | DoS hardening |
| 3 | `8081b320` | `8081ba80` | AJM batch wait: `memset(local,0,0x20)` before `copyout(...,0x20)` | uninit leak | not proven | real leak, not WC |
| 4 | `805b81f0` | `805b86a0` | `_aio_multi_delete`: generation check `cmp [obj],gen`; +8 layout | lifetime | aio fd | already audited |
| 5 | `805ba970` | `805bae30` | `_aio_submit_cmd`: `lock xadd [engine_ref],1`; install reorder | refcount | aio fd | already audited |
| 6 | `805bcef0` | `805bd3c0` | `aior_cancel_entry`: +8 layout only | layout | aio fd | noise |
| 7 | `804d0680` | `804d08b0` | vm map entry match: also compare `+0x14f` when `+0x6c != 0` | stricter identity | WC (mmap/mprotect…) | hardening |
| 8 | `80db1100` | `80db3860` | page-free queue: `5..7→1..3` remap + notify call | feature | WC (execve/…) | not a fix |
| 9 | `80db1c50` | `80db43e0` | queue id range `[5,7]` + per-domain flag + call | feature | WC | not a fix |
| 10 | `80db1db0` | `80db45a0` | same queue feature | feature | fork/exec | not a fix |
| 11 | `80db3b30` | `80db63e0` | same queue feature in reclaim | feature | WC | not a fix |
| 12 | `80e62dd0` | `80e664e0` | same queue feature in dfq | feature | WC | not a fix |
| 13 | `80911d40` | `80912ff0` | vm_fault: `call 0x8066e110/jns` gate; `test al,8` branch | feature/flag | WC (all faults) | no check removed |
| 14 | `80aee780` | `80aefe50` | pmap free: extra end address arg `rsi+0x200000` | feature | WC (munmap…) | not a fix |
| 15 | `8087ea80` | `8087fd10` | list walk: NULL-check list head before `[+0x18]` | NULL check | - | hardening |
| 16 | `80738c20` | `807392b0` | netgetiflist add: value-identity dedupe (known) | identity | WC (125) | known |
| 17 | `80738d10` | no match | netcontrol del helper: 2 puts on success = slot ref + lookup ref (symmetric with add), no bug | refactor | WC (99) | correct, not a bug |
| 18 | `8075d910` | `8075df80` | dmem container: `cmp arg,[obj+0x6b]; jne` type check | type check | WC (mmap…) | hardening |
| 19 | `8075d330` | `8075d990` | dmem container: same checks, regalloc | type check | - | hardening |
| 20 | `80b9a300` | `80b9ba00` | USB/HID object: `and edx,0xfff9; mov [obj+0x6a],dx` clears bits 1/2 | state flag | - | functional |
| 21 | `8099dfb0` | `8099f9c0` | `cmp cl,2` added in a 913-byte table walk (pairing noisy) | bound? | - | unresolved, no WC |
| 22 | `80bcd790` | `80bcee70` | blockpool: `cmp [r13],0x24`, `cmp rax,[tbl+idx*8+0x80]` | bound | root (suspend) | root-only |
| 23 | `80c10850` | `80c12cf0` | app mgr `test dword [..+0x150],0x4000` (new field) | feature | - | not WC |
| 24 | `80d079d0` | `80d0a0b0` | `route_output`: only `jbe→ja` inversion + spill slots | **noise** | route socket | no change |
| 25 | `80a413e0` | `80a41e70` | `sendfile`: `xor→mov` only | **noise** | 393 | no change |
| 26 | `80a3b080` | `80a3be10` | sound `dsp_ioctl`: `0x8004501d` case removed (known) | removed surface | root | known CVE |
| 27 | `80b7bd30` | `80b7d400` | HID copyin 0x8000 cap (known) | bounds | cred bit62 | known |
| 28 | `80b7ced0` | `80b7e5b0` | HID wLength producer: `cmp edi,0x8001` | bounds | cred bit62 | companion to #27 |
| 29 | `808a6060` | `808a7310` | HID ioctl switch: new `case 0xe` | feature | cred bit62 | functional |
| 30 | `80550620` | `80550980` | PSLINK headset transfer: `case 0xe` | feature | - | functional |
| 31 | `805f1b80` | `805f2060` | PSLINK populateDeviceInfo: `dec/cmp/ja` table-size 11→15 | bound/feature | - | functional |
| 32 | `80cc9e10` | `80ccc390` | PSLINK controller DFU `0x21→0x23` | feature | - | functional |
| 33 | `80c5fd60` | `80c62270` | PSLINK v1 headset: `if (pClient==NULL) return` | NULL check | - | hardening |
| 34 | `80a52660` | `80a530f0` | PSLINK v2 headset: NULL checks | NULL check | - | hardening |
| 35 | `804c2f60` | `804c3150` | `psp_mbox_map_tmr`: timer-id mask widened | feature | - | not a fix |
| 36 | `808a53b0` | `808a6660` | HID helper: call reordering only | noise | cred bit62 | no change |
| 37 | `80c06450` | `80c08340` | `inc→dec` on a boot counter | functional | root | not a fix |
| 38 | `804cf760` | `804cf9c0` | mmap/vm_lookup: large refactor, new helper `0x8066dba0`, no removed check | refactor | WC (mmap) | no fix found |
| 39 | `8066dba0` | `8066e170` | object kind `[+0x9d]==7` → attr `[+0x150]` helper | helper | WC | layout |
| 40 | `80cf3a70` | `80cf6000` | ifaddr slot walk, `+0x8d0` stride | layout | WC | known cluster |

The remaining `S` rows are PSLINK/DFU/telemetry (strings `PSLINK ERROR: %s.%d`,
`pslinkService_*`, `pslinkHidApp_*`), app-manager swap (`80c0e610`,
`80c137e0`), or pure register-allocation drift around the 0x10-byte struct growth
(`imul …,0x8c0 → 0x8d0`, field `0x140→0x150`, `0x28→0x30`, `0x1d8→0x1ec`). None
contain a removed bounds check; see the appendix for the complete enumeration.

---

## 4. Deltas that are explicitly *not* bugs

| 14.00 | 14.22 | Why it looks scary but is not |
|---|---|---|
| `8081e850` | `8081f7a0` | +187 bytes, `imul …,0x8d0` and queue counters — app-mount bookkeeping with the grown struct, no new bound |
| `80c0e610` | `80c106e0` | app swap; `movzx→mov` + log lines |
| `80df3e60` | `80df7710` | PSLINK PD; new list loop but only `cmp byte [rcx],3` on an enum |
| `80ddd640`..`80ddded0` | `80de0480`..`80de0d40` | PSLINK PD migration; `cmp eax,0x2a/0x2b` is an ID-range extension |
| `80e5f210` | (none) | 94-byte stub, no VT match, unchanged semantics (duplicate hash bucket) |
| `804cd530`..`804cd7a0` | `804cd720`..`804cd950` | VM wiring helpers, implied matches only |
| 61 no-VT functions | — | 8 PSLINK, 6 USB/HID, 4 ifaddr-cluster rewrites, `dsp_oss_syncstart`, plus 18–34-byte split artifacts |

---

## 5. PROVEN vs INFERRED

**PROVEN (instruction-level, both images)**
* 218 of 307 fuzzy pairs are operand-normalisation noise; 9 are literal-only.
* `netgetsockinfo`: 14.00 `bextr`/`or`/`jne` bypass vs 14.22 `cmove`/`test` mask;
  flag `0x2` gates a 0x20-byte raw copy from `socket+0x4c0`; flag `0x20` gates
  the global epoll walk. Syscall 99/102/125 handlers are plain thunks with no
  cred gate.
* `netcontrol` `0x10000002`: 14.00 stores to `[slot[8]+0x76]` with no NULL
  check; 14.22 adds `test rax,rax` twice and one extra deref.
* `ajmBatchWait`: 14.22 adds `memset(&local,0,0x20)` immediately before
  `copyout(&local, user, 0x20)`; 14.00 has neither.
* AIO: generation check and engine `lock xadd`.
* VM: queue-id remap and new fault flag; no `cmp`/`jcc` was removed in any
  WebContent-reachable VM path.
* `dsp_oss_syncstart` is the only deleted non-stub entry point.

**INFERRED**
* That the netgetsockinfo 0x20-byte block contains uninitialised padding or
  kernel pointers (struct field `+0x4c0` unresolved).
* That the netcontrol NULL deref is reachable at runtime (needs an interface
  whose slot has a NULL payload; likely requires a race/teardown state).
* That WebContent's sandbox syscall policy allows 99/102/125. 125 is known
  allowed; 99/102 are the same family but not measured here.
* Retail 14.00 (26.06-14.00.00.39) matches this Sep-9 pre-release build; byte
  signatures are given so it can be relocated.

---

## 6. Single best bug + next step

**Best bug:** `sys_netgetsockinfo` (102), 14.00 `0xffffffff80aa4f40`.

* **Missing check:** the credential predicate is only evaluated when flag bit
  `0x10000` is clear. `0x80aa4fb3 bextr ecx,r8d,0x110` extracts bit 16 and
  `0x80aa4fba jne 0x80aa4fd7` jumps over the `ucred+0x60` bit-62 test. 14.22
  (`0x80aa6645 cmove edx,eax` / `0x80aa6648 test edx,r8d`) makes bit 16 unable
  to carry any other flag through unprivileged.
* **Sink:** `0xffffffff80aa5970` — `if (flags & 2) memcpy(record, socket+0x4c0,
  0x20)`; and the flag-`0x20` global epoll list walk. Record is copied to the
  user buffer (`0xffffffff80460e00`, `copyout`).
* **User-controlled value:** `flags` (arg 3 of the 4-argument syscall struct),
  `ifindex`, `len`, `buf`.
* **Primitive:** unprivileged read of bit-62-gated socket records / a raw
  0x20-byte kernel object slice → information disclosure (KASLR-grade if the
  slice holds pointers or uninitialised padding).
* **Reachability:** syscall 102 → `0x80738790` → `0x80aa5950` → `0x80aa4f40`;
  no gate; uid 1 / `is_in_sandbox=1`; PROVEN static, runtime syscall policy
  INFERRED.

**Next step (static, no console):**
1. Resolve `struct socket + 0x4c0` (0x20 bytes) by reading the stores in
   `0x80aa5970`, `0x8089b6c0`, `0x8088e5f0`; decide pointer vs `sockaddr` vs
   uninitialised padding. If it is a pointer-bearing field, this is a KASLR
   leak and should be escalated.
2. Cross-check `libkernel_web.sprx` for wrapper `netgetsockinfo` and confirm the
   `flags` argument is exposed to WebContent JS/`posix` surface.
3. Only then a passive oracle: one call with `flags = 0x10000` (no `0x2`,
   `len = 0`) on 14.00 vs 14.22; expect success vs `EPERM`. Do **not** pass
   `0x2` with a short buffer, and do not touch the AJM or netcontrol paths.

---

## 7. Appendix — every changed function (307 fuzzy pairs)

Class: `N` operand/register noise; `C` literal or offset only; `S` mnemonic
sequence changed. Every `S` row is either described in §3 or is PSLINK/DFU,
app-manager, or struct-growth drift (grouped in §4). Reach column = syscall
ancestors within 3 direct-call hops (empty = none found; cdevsw/function-pointer
dispatch not modelled).

| addr14 | addr22 | size14/22 | cls | first string | reach |
|---|---|---|---|---|---|
| `0xffffffff8049a9f0` | `0xffffffff8049a9f0` | 1494/1494 | N | sceSblAuthMgrAuthHeader | get_ppr_sdk_compiled_version,get_sdk_compiled_version,get_self_auth_info |
| `0xffffffff8049ba60` | `0xffffffff8049bc50` | 71/71 | N | sceSblAuthMgrReserveMemory | - |
| `0xffffffff804c2f60` | `0xffffffff804c3150` | 387/391 | S | psp_mbox_map_tmr | - |
| `0xffffffff804cd680` | `0xffffffff804cd8a0` | 149/161 | S | - | - |
| `0xffffffff804ce320` | `0xffffffff804ce580` | 326/326 | N | VMID %d is assigned to a system map %p | app_save,batch_map,execve,exit |
| `0xffffffff804cf760` | `0xffffffff804cf9c0` | 3729/3689 | S | system | execve |
| `0xffffffff804d0680` | `0xffffffff804d08b0` | 1483/1529 | S | - | batch_map,madvise,mlockall,mmap_dmem |
| `0xffffffff804d10e0` | `0xffffffff804d13d0` | 2337/2337 | N | - | batch_map,dynlib_unload_prx,execve,exit |
| `0xffffffff804d3ba0` | `0xffffffff804d3e90` | 217/217 | N | gpuvm_recreate(%p,%#lx,%#lx,%p,%#lx,%# | kill,process_terminate |
| `0xffffffff804d3c80` | `0xffffffff804d3f70` | 495/495 | N | dmem_vmo_get_type 2: %d | - |
| `0xffffffff804d3e80` | `0xffffffff804d4170` | 5204/5204 | N | mulitimap check : not implemented yet | batch_map,dynlib_unload_prx,execve,mprotect |
| `0xffffffff804d69b0` | `0xffffffff804d6b50` | 1175/1175 | N | suspended entry %p [%#lx, %#lx) | execve,exit,munlock |
| `0xffffffff804d7890` | `0xffffffff804d79e0` | 67/67 | N | exceed vm_map_2mb_pages_reserved | batch_map,mlockall,mprotect,munlock |
| `0xffffffff804dafb0` | `0xffffffff804db1b0` | 581/581 | N | no vm_map_entry %p: [%#lx, %#lx) | - |
| `0xffffffff804db9c0` | `0xffffffff804dbc30` | 85/79 | S | - | apr_ctrl |
| `0xffffffff804dba30` | `0xffffffff804dbc30` | 79/79 | N | - | apr_ctrl |
| `0xffffffff804dba80` | `0xffffffff804dbc80` | 1558/1558 | N | map entry not found. sva %#lx | - |
| `0xffffffff804dc0a0` | `0xffffffff804dc2a0` | 611/611 | N | [a53mm] failed to create mmhub mapping | - |
| `0xffffffff804dc310` | `0xffffffff804dc510` | 526/526 | N | range [%#lx, %#lx) of map %p is not fu | - |
| `0xffffffff804dc520` | `0xffffffff804dc720` | 575/575 | N | suspend_direct_memory_release %d %d %# | - |
| `0xffffffff804dd420` | `0xffffffff804dd620` | 953/953 | N | gvmsw->map error %d | - |
| `0xffffffff804dd880` | `0xffffffff804dda80` | 807/807 | N | entry [%#lx, %#lx) has vanished | - |
| `0xffffffff804ddcd0` | `0xffffffff804dded0` | 211/223 | S | - | - |
| `0xffffffff804dddb0` | `0xffffffff804dded0` | 206/223 | S | - | - |
| `0xffffffff804deb30` | `0xffffffff804def10` | 79/79 | N | resume_direct_memory_release %d | - |
| `0xffffffff805279a0` | `0xffffffff80de0230` | 75/75 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805279f0` | `0xffffffff80527de0` | 510/510 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80527bf0` | `0xffffffff80527fe0` | 1545/1438 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80528680` | `0xffffffff80528a00` | 270/270 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80528790` | `0xffffffff80528b10` | 2314/2292 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80529120` | `0xffffffff80529490` | 458/458 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8052b440` | `0xffffffff8052b7b0` | 678/678 | N | dpfs2m_header_flush | - |
| `0xffffffff80535b28` | `0xffffffff80535e7c` | 45/45 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80535c20` | `0xffffffff805360a0` | 84/84 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80535fa0` | `0xffffffff805362b0` | 98/98 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80550240` | `0xffffffff80de0230` | 75/75 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80550290` | `0xffffffff805505f0` | 897/897 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff80550620` | `0xffffffff80550980` | 1297/1365 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80550bf0` | `0xffffffff80550f90` | 511/511 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80550df0` | `0xffffffff80551190` | 424/424 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80550fa0` | `0xffffffff80551340` | 266/266 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805510b0` | `0xffffffff80551450` | 200/200 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80551180` | `0xffffffff80551520` | 224/224 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805512e0` | `0xffffffff80551680` | 213/213 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805513c0` | `0xffffffff80551760` | 203/203 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80551490` | `0xffffffff80551830` | 166/166 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80551540` | `0xffffffff805518e0` | 169/169 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80593150` | `0xffffffff80593570` | 8751/8751 | N | self_load_shared_object | - |
| `0xffffffff80597220` | `0xffffffff80597640` | 688/688 | N | self_slurp_unloadable_segment | - |
| `0xffffffff805b81f0` | `0xffffffff805b86a0` | 2241/2253 | S | _aio_multi_delete | - |
| `0xffffffff805b8ae0` | `0xffffffff805b8fa0` | 3534/3535 | S | _aio_multi_wait | - |
| `0xffffffff805b98f0` | `0xffffffff805b9db0` | 1610/1610 | C | _aio_multi_poll | - |
| `0xffffffff805b9f80` | `0xffffffff805ba440` | 2472/2473 | C | _aio_multi_cancel | - |
| `0xffffffff805ba970` | `0xffffffff805bae30` | 2113/2130 | S | _aio_submit_cmd | - |
| `0xffffffff805bb1c0` | `0xffffffff805bb690` | 1151/1151 | N | __aio_init | - |
| `0xffffffff805bb980` | `0xffffffff805bbe50` | 934/935 | C | _get_aio_debug_request_info | - |
| `0xffffffff805bc3b0` | `0xffffffff805bc880` | 986/986 | N | - | - |
| `0xffffffff805bc7c0` | `0xffffffff805bcc90` | 113/113 | N | free_queue_entry | - |
| `0xffffffff805bc880` | `0xffffffff805bcd50` | 557/558 | C | - | - |
| `0xffffffff805bcef0` | `0xffffffff805bd3c0` | 1181/1182 | S | aior_cancel_entry | - |
| `0xffffffff805bd3b0` | `0xffffffff805bd880` | 4631/4631 | N | system_suspend_phase2_sync | - |
| `0xffffffff805beee0` | `0xffffffff805bf3b0` | 125/125 | N | system_suspend_handler | - |
| `0xffffffff805f1230` | `0xffffffff805f1700` | 87/87 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1300` | `0xffffffff805f17d0` | 198/198 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f14d0` | `0xffffffff805f19a0` | 337/337 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1630` | `0xffffffff805f1b00` | 482/482 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1820` | `0xffffffff805f1cf0` | 616/625 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1b80` | `0xffffffff805f2060` | 328/347 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1d50` | `0xffffffff805f2240` | 323/323 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f1ea0` | `0xffffffff805f2390` | 261/261 | N | pslinkHidApp_convPslinkHidReq_to_sceHi | - |
| `0xffffffff805f2120` | `0xffffffff805f2610` | 249/249 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f22c0` | `0xffffffff805f27b0` | 3958/3864 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f3250` | `0xffffffff805f36e0` | 371/371 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff805f3810` | `0xffffffff805f3c70` | 877/835 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8071d620` | `0xffffffff8071dbf0` | 71/71 | N | - | - |
| `0xffffffff8071d670` | `0xffffffff8071dc40` | 265/265 | N | [HID_POWER_SUPPLY]%s.%d:  | - |
| `0xffffffff8071d910` | `0xffffffff8071dee0` | 353/357 | S | [HID_POWER_SUPPLY]%s.%d:  | - |
| `0xffffffff807317d0` | `0xffffffff80731e60` | 2795/2795 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80732530` | `0xffffffff80732bc0` | 123/123 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80738c20` | `0xffffffff807392b0` | 238/234 | S | - | - |
| `0xffffffff8075d330` | `0xffffffff8075d990` | 1192/1208 | S | - | - |
| `0xffffffff8075d910` | `0xffffffff8075df80` | 706/722 | S | - | execve,free_stack,shm_open |
| `0xffffffff8075e350` | `0xffffffff8075e9d0` | 310/310 | N | no vm_page %#lx | - |
| `0xffffffff8075ed20` | `0xffffffff8075f3a0` | 148/148 | N | - | begin_app_mount |
| `0xffffffff8076d010` | `0xffffffff8076d690` | 726/726 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076d2f0` | `0xffffffff8076d970` | 712/712 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076d5c0` | `0xffffffff8076dc40` | 313/313 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076d700` | `0xffffffff8076dd80` | 354/354 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076d870` | `0xffffffff8076def0` | 211/232 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076d950` | `0xffffffff8076dfe0` | 285/285 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076da70` | `0xffffffff8076e100` | 285/285 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076dce0` | `0xffffffff8076e3d0` | 1086/1227 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076e120` | `0xffffffff8076e8a0` | 774/783 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076e430` | `0xffffffff8076ebb0` | 177/177 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076e4f0` | `0xffffffff8076ec70` | 122/122 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076e580` | `0xffffffff8076ed00` | 1850/1850 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff8076ecc0` | `0xffffffff8076f440` | 229/229 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076edb0` | `0xffffffff8076f530` | 219/219 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076ee90` | `0xffffffff8076f610` | 277/290 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076efb0` | `0xffffffff8076f740` | 71/71 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff8076f000` | `0xffffffff8076f790` | 146/146 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076f0a0` | `0xffffffff8076f830` | 101/101 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8076f110` | `0xffffffff8076f8a0` | 217/217 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff807e1680` | `0xffffffff807e1e10` | 882/841 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff807fff10` | `0xffffffff80800670` | 163/163 | N | - | - |
| `0xffffffff808000d0` | `0xffffffff80800830` | 435/435 | N | - | begin_app_mount,kill,process_terminate |
| `0xffffffff8081b320` | `0xffffffff8081ba80` | 2100/2112 | S | copyout | - |
| `0xffffffff8081cca0` | `0xffffffff8081d410` | 493/493 | N | - | begin_app_mount |
| `0xffffffff8081ce90` | `0xffffffff8081d600` | 1295/1295 | N | - | - |
| `0xffffffff8081d4e0` | `0xffffffff8081dc90` | 384/384 | N | - | app_save,begin_app_mount,end_app_mount,execve |
| `0xffffffff8081d660` | `0xffffffff8081de10` | 817/817 | N | - | execve,free_stack,shm_open |
| `0xffffffff8081da60` | `0xffffffff8081e270` | 142/142 | N | can't find the segment for m %p contai | execve |
| `0xffffffff8081dcd0` | `0xffffffff8081e4e0` | 267/267 | N | - | - |
| `0xffffffff8081ddf0` | `0xffffffff8081e600` | 393/393 | N | - | app_save,begin_app_mount,end_app_mount,execve |
| `0xffffffff8081df80` | `0xffffffff8081e790` | 1245/1245 | N | - | - |
| `0xffffffff8081e4a0` | `0xffffffff8081ed50` | 155/155 | N | - | app_save,begin_app_mount,end_app_mount |
| `0xffffffff8081e540` | `0xffffffff8081ed50` | 155/155 | N | - | - |
| `0xffffffff8081e850` | `0xffffffff8081f7a0` | 894/1081 | S | - | begin_app_mount,end_app_mount |
| `0xffffffff8081ec60` | `0xffffffff8081fc70` | 34/34 | N | - | __getcwd,app_save,apr_ctrl,apr_resolve |
| `0xffffffff8083b930` | `0xffffffff8083c940` | 1842/1842 | N | [KERNEL] invalid vm_object %p is given | get_ppr_sdk_compiled_version,get_sdk_compiled_version,get_self_auth_info,kill |
| `0xffffffff8083c180` | `0xffffffff8083d1d0` | 288/288 | N | Both text container and nda text conta | get_ppr_sdk_compiled_version,get_sdk_compiled_version,get_self_auth_info |
| `0xffffffff8084aed0` | `0xffffffff8084bf40` | 202/202 | N | pslink_service_auth_sema | - |
| `0xffffffff8084afa0` | `0xffffffff8084c010` | 243/243 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084b170` | `0xffffffff8084c1e0` | 704/704 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084b430` | `0xffffffff8084c4a0` | 1290/1294 | C | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084b940` | `0xffffffff8084c9b0` | 513/513 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084bb50` | `0xffffffff8084cbc0` | 185/185 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084bc10` | `0xffffffff8084cc80` | 1345/1345 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8084c2c0` | `0xffffffff8084d330` | 194/194 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086dd90` | `0xffffffff8086ee00` | 208/208 | N | pslink_service_v1controller_sema | - |
| `0xffffffff8086de60` | `0xffffffff80dc8ed0` | 176/176 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086df10` | `0xffffffff8086ef80` | 543/543 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086e130` | `0xffffffff8086f1a0` | 1287/1287 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086e640` | `0xffffffff8086f6b0` | 1325/1325 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086eb70` | `0xffffffff8086fbe0` | 532/532 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8086ed90` | `0xffffffff8086fe00` | 1780/1819 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8087e400` | `0xffffffff8087f550` | 147/164 | S | - | swapon |
| `0xffffffff8087ea80` | `0xffffffff8087fd10` | 422/462 | S | - | - |
| `0xffffffff808a53b0` | `0xffffffff808a6660` | 2275/2275 | S | - | - |
| `0xffffffff808a6060` | `0xffffffff808a7310` | 495/495 | S | - | - |
| `0xffffffff80911d40` | `0xffffffff80912ff0` | 7683/7711 | S | vmf_de | dl_get_info,dl_get_info_2,mdbg_service,process_terminate |
| `0xffffffff809951a0` | `0xffffffff80996bb0` | 147/157 | S | - | - |
| `0xffffffff80995270` | `0xffffffff80996c80` | 80/80 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809953a0` | `0xffffffff80996db0` | 2021/2021 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80995b90` | `0xffffffff809975a0` | 178/178 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80995c50` | `0xffffffff80997660` | 759/759 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80995f60` | `0xffffffff80997970` | 603/603 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80996210` | `0xffffffff80997c20` | 861/861 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80996570` | `0xffffffff80997f80` | 815/815 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80996930` | `0xffffffff80998340` | 902/902 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff8099dfb0` | `0xffffffff8099f9c0` | 913/913 | S | - | - |
| `0xffffffff809f7410` | `0xffffffff809f8e10` | 203/203 | N | pslink_service_v2adapter_sema | - |
| `0xffffffff809f74e0` | `0xffffffff809f8ee0` | 171/171 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809f8d90` | `0xffffffff809fa500` | 484/484 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809f9f10` | `0xffffffff809fb100` | 666/674 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fa1b0` | `0xffffffff809fb3b0` | 323/323 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fc8e0` | `0xffffffff809fd370` | 295/295 | N | - | - |
| `0xffffffff809fca10` | `0xffffffff809fd4a0` | 275/275 | N | - | - |
| `0xffffffff809fcb30` | `0xffffffff809fd5c0` | 305/305 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fcc70` | `0xffffffff809fd700` | 535/535 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fce90` | `0xffffffff809fdb20` | 177/177 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fcf50` | `0xffffffff809fdbe0` | 141/141 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fcfe0` | `0xffffffff809fdc70` | 242/242 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fd0e0` | `0xffffffff809fdd70` | 482/482 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff809fd2f0` | `0xffffffff809fdf80` | 1175/1175 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff809fd900` | `0xffffffff809fe680` | 210/210 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff809fd9e0` | `0xffffffff809fe760` | 287/287 | N | - | - |
| `0xffffffff80a0b5a0` | `0xffffffff80a0c300` | 577/589 | S | g_load_class | - |
| `0xffffffff80a0bde0` | `0xffffffff80a0cb50` | 476/486 | S | - | swapon |
| `0xffffffff80a0c2d0` | `0xffffffff80a0d050` | 681/681 | N | g_access(%p(%s), %d, %d, %d) | swapon |
| `0xffffffff80a0caf0` | `0xffffffff80a0d870` | 344/358 | S | - | swapon |
| `0xffffffff80a3b080` | `0xffffffff80a3be10` | 6596/6477 | S | - | - |
| `0xffffffff80a413e0` | `0xffffffff80a41e70` | 5024/5024 | S | W:/Build/J03984597/sys/freebsd/sys/ker | - |
| `0xffffffff80a52330` | `0xffffffff80c62000` | 100/100 | N | pslink_service_v2headset_sema | - |
| `0xffffffff80a523a0` | `0xffffffff80a52e30` | 92/92 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80a52660` | `0xffffffff80a530f0` | 2386/2538 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80aa4f40` | `0xffffffff80aa65d0` | 2539/2540 | S | bnet_epollinfo | netgetsockinfo |
| `0xffffffff80addb10` | `0xffffffff80adf1a0` | 814/821 | S | g_disk_start | - |
| `0xffffffff80aea8d0` | `0xffffffff80aebf70` | 4764/4810 | S | invlgn | - |
| `0xffffffff80aee780` | `0xffffffff80aefe50` | 950/957 | S | - | mmap_dmem,munmap,netbsd_msync |
| `0xffffffff80b2e890` | `0xffffffff80b2ff60` | 177/177 | S | - | - |
| `0xffffffff80b642a0` | `0xffffffff80b65970` | 100/100 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b64310` | `0xffffffff80b659e0` | 676/676 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b64900` | `0xffffffff80b65fd0` | 262/262 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b64a10` | `0xffffffff80b660e0` | 428/428 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b64bc0` | `0xffffffff80b66290` | 290/290 | C | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b64cf0` | `0xffffffff80b663c0` | 644/650 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b66450` | `0xffffffff80b67b20` | 172/172 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80b7bd30` | `0xffffffff80b7d400` | 235/248 | S | - | - |
| `0xffffffff80b7ced0` | `0xffffffff80b7e5b0` | 507/533 | S | - | - |
| `0xffffffff80b9a300` | `0xffffffff80b9ba00` | 1481/1493 | S | - | - |
| `0xffffffff80bcd790` | `0xffffffff80bcee70` | 1058/1059 | S | no tmr memory in snapshot (%d, %d) | suspend_system |
| `0xffffffff80bf72f0` | `0xffffffff80bf8a10` | 443/443 | N | gbase_map_to_vmid0 | - |
| `0xffffffff80bf9780` | `0xffffffff80bfaea0` | 1129/1129 | N | gbase_gvmsw_open | blockpool_batch,blockpool_map,blockpool_move |
| `0xffffffff80bfff50` | `0xffffffff80c01670` | 2307/2307 | N | gbase_force_free_all | - |
| `0xffffffff80c00cc0` | `0xffffffff80c023e0` | 3412/3412 | N | gbase_unmap_one_2_2m64k | - |
| `0xffffffff80c025e0` | `0xffffffff80c03d00` | 1265/1265 | N | gbase_set_attr_one_2_2m64k | - |
| `0xffffffff80c058b0` | `0xffffffff80c06fd0` | 1210/1210 | N | app-sysbudget-invalidate | - |
| `0xffffffff80c05ef0` | `0xffffffff80c07d90` | 542/542 | N | DMEM has already been configured | begin_app_mount |
| `0xffffffff80c061f0` | `0xffffffff80c08090` | 599/599 | N | - | begin_app_mount |
| `0xffffffff80c06450` | `0xffffffff80c08340` | 78/78 | S | - | prepare_to_resume_process |
| `0xffffffff80c064a0` | `0xffffffff80c08340` | 78/78 | N | - | suspend_process |
| `0xffffffff80c06530` | `0xffffffff80c083d0` | 43/43 | N | - | aio_init,app_save,apr_resolve,apr_stat |
| `0xffffffff80c06560` | `0xffffffff80c08400` | 117/117 | N | - | - |
| `0xffffffff80c06600` | `0xffffffff80c084a0` | 2898/2900 | C | copyin | - |
| `0xffffffff80c07170` | `0xffffffff80c09010` | 1463/1463 | N | sceSblAppSwapSetRandKey()=0x%08x | begin_app_mount |
| `0xffffffff80c07e00` | `0xffffffff80c09ca0` | 654/654 | N | Bad link in "list", elm != prev->next, | begin_app_mount |
| `0xffffffff80c08750` | `0xffffffff80c0a5f0` | 1833/1831 | C | Direct Memory | begin_app_mount |
| `0xffffffff80c08e80` | `0xffffffff80c0ad20` | 297/297 | N | invalid fgc loan memory size: %lx | begin_app_mount |
| `0xffffffff80c0a460` | `0xffffffff80c0c400` | 1305/1305 | N | copyin | - |
| `0xffffffff80c0b4e0` | `0xffffffff80c0d480` | 95/95 | N | Could not find key_id.(appid=0x%08x) | - |
| `0xffffffff80c0b790` | `0xffffffff80c0d730` | 58/58 | N | - | - |
| `0xffffffff80c0d400` | `0xffffffff80c0f3a0` | 1338/1338 | N | - | - |
| `0xffffffff80c0d960` | `0xffffffff80c0f900` | 1692/1692 | N | app_pre_swapout | - |
| `0xffffffff80c0e610` | `0xffffffff80c106e0` | 5813/5831 | S | APPRSTR | kill,process_terminate |
| `0xffffffff80c10220` | `0xffffffff80c12310` | 322/322 | N | Bad link in "p_app_siblings", elm != p | - |
| `0xffffffff80c10710` | `0xffffffff80c12bb0` | 309/308 | S | - | - |
| `0xffffffff80c10850` | `0xffffffff80c12cf0` | 1780/1776 | S | Disable | - |
| `0xffffffff80c113f0` | `0xffffffff80c13880` | 477/477 | N | [KERNEL] WARNING: appswap_swap(%#x,%d, | app_save,begin_app_mount,kill,process_terminate |
| `0xffffffff80c11670` | `0xffffffff80c13b00` | 215/215 | N | - | begin_app_mount |
| `0xffffffff80c11770` | `0xffffffff80c13be0` | 1346/1346 | N | application_nptprot_handle_ownerchange | app_save,kill,process_terminate |
| `0xffffffff80c11cd0` | `0xffffffff80c14140` | 815/815 | N | application_nptprot_assert_appswap_blo | app_save |
| `0xffffffff80c12690` | `0xffffffff80c14b00` | 60/60 | N | - | - |
| `0xffffffff80c12700` | `0xffffffff80c14b70` | 61/61 | N | - | - |
| `0xffffffff80c137e0` | `0xffffffff80c15cf0` | 2048/2044 | S | copyin | - |
| `0xffffffff80c14170` | `0xffffffff80c16680` | 186/186 | N | - | - |
| `0xffffffff80c143d0` | `0xffffffff80c168e0` | 174/174 | N | - | - |
| `0xffffffff80c14480` | `0xffffffff80c16990` | 152/152 | N | - | - |
| `0xffffffff80c14520` | `0xffffffff80c16a30` | 161/161 | N | - | - |
| `0xffffffff80c148d0` | `0xffffffff80c16de0` | 215/215 | N | SceAppmgr | - |
| `0xffffffff80c149b0` | `0xffffffff80c16ec0` | 190/190 | N | DMMYAPPID | - |
| `0xffffffff80c5faf0` | `0xffffffff80c62000` | 100/100 | N | pslink_service_v1headset_sema | - |
| `0xffffffff80c5fb60` | `0xffffffff80a52e30` | 92/92 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c5fbc0` | `0xffffffff80c620d0` | 416/416 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c5fd60` | `0xffffffff80c62270` | 2291/2284 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c60660` | `0xffffffff80c62b60` | 1407/1407 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c60be0` | `0xffffffff80c630e0` | 114/114 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c60c60` | `0xffffffff80c63160` | 184/184 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c60d20` | `0xffffffff80c63220` | 1498/1536 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80c61300` | `0xffffffff80c63820` | 349/349 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cabed0` | `0xffffffff80cae3f0` | 581/581 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cc9e10` | `0xffffffff80ccc390` | 2344/2358 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ccaf50` | `0xffffffff80ccd4e0` | 213/213 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ccb030` | `0xffffffff80ccd5c0` | 123/123 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ccb180` | `0xffffffff80ccd710` | 191/191 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cf48e0` | `0xffffffff80cf6fc0` | 224/237 | S | - | - |
| `0xffffffff80cfe960` | `0xffffffff80d01050` | 90/90 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cfe9c0` | `0xffffffff80d010b0` | 1753/1753 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff80cff550` | `0xffffffff80d01c40` | 270/270 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cff660` | `0xffffffff80d01d50` | 428/428 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80cff810` | `0xffffffff80d01f00` | 217/217 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d079d0` | `0xffffffff80d0a0b0` | 3472/3593 | S | route_output | - |
| `0xffffffff80d351f0` | `0xffffffff8086ee00` | 223/208 | S | pslink_service_v1adapter_sema | - |
| `0xffffffff80d35390` | `0xffffffff80d37af0` | 861/861 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d356f0` | `0xffffffff80d37e50` | 1762/1762 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d365c0` | `0xffffffff80d38d20` | 244/244 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d366c0` | `0xffffffff80d38e20` | 1954/1958 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d36f80` | `0xffffffff80d396e0` | 780/780 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d37290` | `0xffffffff80d399f0` | 423/423 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d37440` | `0xffffffff80d39ba0` | 113/113 | N | - | - |
| `0xffffffff80d374c0` | `0xffffffff80d39c20` | 655/655 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d71860` | `0xffffffff80d73fc0` | 501/501 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d71e10` | `0xffffffff80d74570` | 715/718 | C | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80d723a0` | `0xffffffff80d74b00` | 397/397 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80db1100` | `0xffffffff80db3860` | 737/800 | S | vm_page_free_toq_batch | execve,free_stack,shm_open |
| `0xffffffff80db1c50` | `0xffffffff80db43e0` | 350/431 | S | - | execve,get_self_auth_info,jitshm_alias,jitshm_create |
| `0xffffffff80db1db0` | `0xffffffff80db45a0` | 279/362 | S | - | - |
| `0xffffffff80db3b30` | `0xffffffff80db63e0` | 1529/1596 | S | vm_page_reclaim_run | - |
| `0xffffffff80db4130` | `0xffffffff80db6a30` | 276/297 | S | vmwait | batch_map,begin_app_mount,end_app_mount,execve |
| `0xffffffff80db4250` | `0xffffffff80db6c70` | 188/209 | S | pfault | - |
| `0xffffffff80db4f50` | `0xffffffff80db7990` | 586/595 | S | pgrbwt | execve |
| `0xffffffff80db68a0` | `0xffffffff80db92f0` | 1414/1414 | N | - | - |
| `0xffffffff80db71a0` | `0xffffffff80db9bf0` | 260/260 | N | - | - |
| `0xffffffff80dbdde0` | `0xffffffff80de01e0` | 76/76 | N | pslink_service_v1dfu_sema | - |
| `0xffffffff80dbde30` | `0xffffffff80de0230` | 75/75 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dbde80` | `0xffffffff80dc08d0` | 529/529 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dbe0a0` | `0xffffffff80dc0af0` | 1240/1247 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dbe870` | `0xffffffff80528a00` | 270/270 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dbf180` | `0xffffffff80529490` | 488/458 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc62e0` | `0xffffffff8086ee00` | 208/208 | N | pslink_service_v2controller_sema | - |
| `0xffffffff80dc63b0` | `0xffffffff80dc8ed0` | 176/176 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc6460` | `0xffffffff80dc8f80` | 1796/1796 | N | PSLINK WARN: %s.%d : | - |
| `0xffffffff80dc7540` | `0xffffffff80dca2f0` | 2008/2033 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc7d20` | `0xffffffff80dcaaf0` | 567/567 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc7f60` | `0xffffffff80dcad30` | 143/143 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc7ff0` | `0xffffffff80dcadc0` | 519/519 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc94c0` | `0xffffffff80dcc300` | 608/608 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc9720` | `0xffffffff80dcc560` | 614/614 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc9990` | `0xffffffff80dcc7d0` | 615/615 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dc9c30` | `0xffffffff80dcca70` | 580/580 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddd3a0` | `0xffffffff80de01e0` | 76/76 | N | pslink_service_v2pd_sema | - |
| `0xffffffff80ddd3f0` | `0xffffffff80de0230` | 75/75 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddd440` | `0xffffffff80de0280` | 511/511 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddd640` | `0xffffffff80de0480` | 1410/1417 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80dddbd0` | `0xffffffff80de0a10` | 761/804 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddded0` | `0xffffffff80de0d40` | 643/662 | S | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddea50` | `0xffffffff80de2520` | 375/375 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddebd0` | `0xffffffff80de26a0` | 135/135 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80ddec60` | `0xffffffff80de2730` | 106/106 | N | - | - |
| `0xffffffff80ddeef0` | `0xffffffff80de27a0` | 477/477 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80de2be0` | `0xffffffff80de6490` | 10392/10392 | N | HID LOG: %s.%d : | - |
| `0xffffffff80df3e60` | `0xffffffff80df7710` | 2270/2308 | S | - | - |
| `0xffffffff80e05880` | `0xffffffff80e08f90` | 892/892 | N | PSLINK ERROR: %s.%d : | - |
| `0xffffffff80e49310` | `0xffffffff80e4ca20` | 530/530 | N | W:/Build/J03984597/sys/internal/module | - |
| `0xffffffff80e49640` | `0xffffffff80e4cd50` | 605/605 | N | W:/Build/J03984597/sys/internal/module | - |
| `0xffffffff80e62dd0` | `0xffffffff80e664e0` | 1835/1906 | S | dfqrsv | - |
| `0xffffffff80edfa40` | `0xffffffff80ee3190` | 93/93 | S | - | - |
