# Syscall sweep — full 14.00 table, focus on the un-audited 500–736 range

**Status:** subagent note, 2026-12-01. Static only — no hardware, no commits, nothing uploaded.
**Target:** `dump/kernel_1400/kernel_1400.elf` (unslid, `TEXT_BASE 0xffffffff80210000`,
`file = VA − 0xffffffff80210000 + 0x10000`; seg2 at `0xffffffff80ef0000`/file `0xcf0000`,
seg3 at `0xffffffff81c95000`/file `0x1a95000`), `dump/sysent_1400.csv`,
`dump/ghidra_out/functions_full.csv` (function sizes).
**Mode:** Capstone linear disassembly bounded by the real function size; every claim below is
an instruction address in the ELF. Prior notes listed in §5 were **not** re-litigated.
**Premise:** retail 14.00, sandboxed WebContent (uid 1, `is_in_sandbox = 1`), authid
`0x4800000010000004 + {0,d,e,f}` or `0x4800000000001010` (`subagent_aio_apr_audit.md` §1).

---

## 0. Bottom line

The table has **737 rows → 460 distinct live handlers** (239 rows are `obs_*`/`#`/the shared
`0xffffffff8076aa20` stub). I swept every live handler for copyin/copyout/copyinstr/malloc,
stack-frame size, user-count arithmetic and gate calls, then decompiled the ~25 handlers that
had a user length/pointer and no prior audit.

**No new deterministic, single-call kernel memory-corruption primitive was found in the
un-audited set.** The pattern is uniform and worth stating plainly: *every* remaining handler
that takes a user length, count or pointer is either

1. **arithmetically bounded** (the count/size is range-checked before the copy or the
   multiply — §3 entries 5–10), or
2. **behind an exact-authid, bit‑62 or boot-mode predicate that WebContent cannot satisfy**
   (all the `acinfo`/`fgcinfo`/`app_*`/`apr_*`/`budget_*`/`dl_*`/paging families).

Three things in this sweep *are* new and useful:

| # | Fact | Why it matters |
|---:|---|---|
| 1 | **`dynlib_get_list` 592 / `dynlib_get_info*` 593/608/656/659/660/672 are gated only on `proc->p_ldrctx`** (`[proc+0x3e8]`), not on any authid. | This is the last user-buffer syscall family in the table with no credential gate. Copy sizes are fixed or clamped and the capacity is checked (§3.1–3.3), so I found no bug — but it is the only genuinely **probe-worthy** new surface. |
| 2 | **`test_debug_rwmem` 619 is a dead stub**: `push rbp; mov rbp,rsp; mov eax,0x4e; pop rbp; ret`. | Kills the most attractive-looking name in the table (`research/unaudited_surface.md` flagged it). |
| 3 | **`mname` 588, `set_timezone_info` 636, `streamwrite` 709, `utrace` 335, `kenv` 390 are correctly bounded.** | Recorded in §4 so nobody re-audits them; `set_timezone_info` in particular looks like an 8 KiB global write but the count is clamped to `0x200` and the buffer is exactly `0x2000`. |

Also: **CSV rows 735/736 are not syscalls.** `narg` is garbage (`2152131392`, `2152131344`) and
the "handlers" (`0xffffffff80b20790`, `0xffffffff805b18f0`) are an ATA/SCSI-style opcode
dispatcher and a memcpy helper — the real sysent array is `0..734`. Do not build probes from
those two rows.

---

## 1. Method (and one trap to avoid)

Function extents came from `dump/ghidra_out/functions_full.csv` (`addr,size`), not from a fixed
`0x1400`-byte window. That matters: **`test_debug_rwmem` 619 (`0x80c48080`, 11 bytes) and
`set_chicken_switches` 643 (`0x80c48090`) are 16 bytes apart**, so a window-based sweep reports
619 as doing `cap_check + copyin + bcopy` and invents a kernel-rwmem primitive. Bounded
disassembly shows 619 is a five-instruction stub.

Gate helpers decoded for this note (return non-zero = pass; the authid/cred ones take `cred` in
`rdi`, the boot-mode ones take no argument):

| Helper | Predicate | Arms |
|---|---|---|
| `0xffffffff80810f20` | `(cred[0x60] >> 62) & 1` | generic privilege bit‑62 |
| `0xffffffff80810f80` | `((cred[0x58] & 0xff0f000000000000) + 0xb7ff000000000000) >> 0x31 == 0` | "system-service authid range" sweep |
| `0xffffffff80810fb0` / `80811010` | `cred[0x58] == 0x4800000000010003` | loader |
| `0xffffffff80810fd0` | `== 0x4800000000000006` | loader |
| `0xffffffff80810ff0` | `== 0x4800000000000036` | |
| `0xffffffff80811030` | `== 0x4800000000000021 \|\| 0x480000000000002d` | appmgr |
| `0xffffffff80811060` | `== 0x22 \|\| 0x2e \|\| 0x101f` | appmgr |
| `0xffffffff808110a0` | `== 0x4800000000000007` | appmgr |
| `0xffffffff808110c0` | `== 0x480000000000000f` | |
| `0xffffffff808110e0` | `== 0x4800000000000010` | budget/fgcinfo |
| `0xffffffff80811100` | `== 0x4800000000000015` | |
| `0xffffffff80811120` | `== 0x480000000000001f` | |
| `0xffffffff80811140` | `== 0x4800000000020001` | |
| `0xffffffff808118a0` | `== 0x480100000000003e \|\| 0x480180000000000f` | |
| `0xffffffff80811820` | `cred[0x80]` bit 24 / bit 25 / `cred[0x83]` bit 0 → helpers `0x807ad8e0`/`0x807ad9c0` | credential flags, not authid |
| `0xffffffff808118d0` | `0x807ad750() == 1` | page-size / phys query predicate |
| `0xffffffff80811260` | WebCore set `0x4800000010000004+{0,d,e,f}`, `0x4800000000001010` | DMEM only |
| `0xffffffff80d2d1c0` | `boot_mode == 2` | devkit |
| `0xffffffff80d2d1e0` | `boot_mode == 3 \|\| 4` | devkit/testkit |
| `0xffffffff80d2d230` | `boot_mode == 4` | testkit |
| `0xffffffff80d052d0` | `cap_check(cred, cap)` | capability |
| `0xffffffff80c06530` | appmgr context present | appmgr |

**Every exact-authid list in the table compares `cred[0x58]` against a `0x4800000000xxx`
value — either `0x48000000000000xx` / `0x4800000000010003` or, in the phys/DMEM helpers,
`0x4801...`.** WebContent's `0x48000000100000xx` never matches, so for reachability purposes
those handlers are "unreachable on retail" *unless the gate is OR'd with a boot-mode/cap term* —
which is exactly what `begin_app_mount` 706 does (§3.15).

Helpers re-confirmed here: `0x80460eb0 copyin`, `0x80460e00 copyout`, `0x80461530 copyinstr`
(`dst=kernel, src=user, len`; NUL included), `0x80e314c0 malloc(size,type,flags)`,
`0x80d50960 malloc(size,type)` (loader pool), `0x80644270 uma_zalloc`, `0x80b663f0 strlcpy`,
`0x8064d8a0 strlen`.

---

## 2. Coverage arithmetic

| Bucket | Rows | Distinct handlers |
|---|---:|---:|
| total sysent rows | 737 | 461 |
| dead (`obs_*` 103, `#n` 85, shared `0xffffffff8076aa20` 51) | 239 | 1 |
| **live** | **498** | **460** |
| live handlers that make ≥1 direct copyin/copyout/copyinstr/malloc/uma call | — | 198 |
| live handlers with a user length used as a byte count | — | see below |

The second row counts handlers whose *own body* calls a memory helper (many more reach one
through a callee). "User length used as a byte count" is the set I decompiled in full:
`335` `390` `591` `601` `636` `709` `722`, plus `326` (`__getcwd`), `548` and `607` which are
already owned by prior notes. There is no further handler that reads `uap[i]` and uses it as a
size without one of the bounds or gates in §3.

---

## 3. Ranked residual candidates (top 15)

Ranking = *reachability from WebContent* × *amount of attacker-shaped data* × *not already
audited*. "Verdict" is my static conclusion; "probe" says whether a one-call probe is worth it.

### 3.1 `dynlib_get_list` — 592 / `0x250` — handler `0xffffffff80553cf0`

**Args (narg 3):** `(void *handles_out, u32 capacity, u64 *count_out)`.
**Gate:** only `proc->p_ldrctx` — no authid, no bit‑62, no cap. **Reachable in principle.**

Evidence:

```
80553cf4  mov rax,[rsi]         ; uap[0] handles_out
80553cf7  mov rdi,[rdi+8]       ; td->td_proc
80553cfb  mov rdx,[rsi+8]       ; uap[1] capacity
80553cff  mov r8,[rsi+0x10]     ; uap[2] count_out
80553d0c  jmp 0x80553d20
80553d3f  mov r15,[rdi+0x3e8]   ; proc->p_ldrctx
80553d46  test r15,r15 ; je 0x80553d9d   ; -> print "this is not dynamic linked program." ; ret 1
80553d4b  mov rax,[r15+0x10]
80553d4f  cmp qword [rax+0x148],0 ; je 0x80553d9d
80553d79  mov eax,[r15+0x28]    ; n_modules
80553d82  cmp r12,rax ; jae 0x80553dc8  ; capacity >= n_modules -> ok, else EINVAL 0xc
80553dc8  lea rbx,[rax*4]                 ; n_modules*4
80553de0  call 0x80d50960                 ; malloc(n_modules*4)
80553e18  cmp rbx,rcx ; ja 0x80553e4c     ; loop bound: index > n_modules
80553e2f  cmp rbx,r12 ; jae 0x80553eed    ; second bound: index >= capacity
80553e43  mov [r14+rbx*4],ecx             ; kbuf[i] = module handle
80553e97  shl rbx,2
80553eaa  call 0x80460e00                 ; copyout(kbuf, uap[0], filled*4)
80553edc  call 0x80460e00                 ; copyout(8) of count to uap[2]
```

**Verdict: clean.** The second argument is a **capacity**: `capacity < n_modules` is rejected
with `EINVAL` at `0x80553d93`, the loop is doubly bounded (`index ≤ n_modules` at `0x80553e18`
*and* `index < capacity` at `0x80553e2f`), and the copyout length `filled*4` is therefore
`≤ min(n_modules, capacity)*4 = capacity*4`. The `0x80553d9d` path is a diagnostic print +
`return 1` (EPERM), not a panic — I resolved the three `lea` strings:
`copyout_module_handle_list`, `"ERROR"`, `this is not dynamic linked program.\n`.
**Probe: yes** — it is the cheapest way to prove WebContent has `p_ldrctx` and to see the
module list (`handles=NULL, capacity=0, &n` returns EINVAL if `n>0`, which is itself a
positive signal). Expect a small positive return, not a crash.

### 3.2 `dynlib_get_info_ex` — 608 / `0x260` — handler `0xffffffff805545a0`

**Args (narg 3):** `(u32 module_id, u32 flags, struct { u64 size; ... } *out)`.

```
805545c4  mov r15,[rbx+0x3e8]        ; p_ldrctx, same null check as 592
805545e6  mov eax,[rsi+8]            ; flags
805545e9  mov r12d,[rsi]             ; module_id
805545ec  mov r14,[rsi+0x10]         ; out
80554616  call copyin(dst=[rbp-0x38], src=r14, 8)
8055462a  cmp qword [rbp-0x38],0x1a8 ; je ok, else EINVAL
8055463d  mov edi,0x1a8 ; mov esi,0xa ; call 0x80d50960   ; malloc(0x1a8)
8055468a  call memset(r14, 0x1a8)
8055467c  cmp r12d,[r15+0x28]         ; id match
805546f7  mov edx,0x100 ; call 0x80b92860  ; strlcpy(rec+8, name, 0x100)
80554a3d  call copyout(..., 0x1a8)
```

**Verdict: clean.** The user struct is only read for its 8-byte size/version header (must be
`0x1a8`); every copy is fixed-size and every string copy is `strlcpy` with an explicit cap.
**Probe: yes, same call as 3.1.**

### 3.3 `dynlib_get_info` 593 / `dynlib_get_info2` 660 / `dynlib_get_info_for_libdbg` 656 /
`dynlib_get_list2` 659 / `dynlib_get_list_for_libdbg` 672

All six share the `p_ldrctx` prologue and fixed copyouts (`0x160` for 593/660/656, list
variants like 592). `dynlib_get_info_for_libdbg` 656 additionally `memset(...0x160)` then
`copyout(0x160)`; `get_info2` 660 `copyin(8)` then `copyout(0x160)`.
**Verdict: clean (fixed sizes). No new probe needed beyond §3.1/3.2.**

### 3.4 `dynlib_dlsym` — 591 / `0x24f` — handler `0xffffffff80553670`

**Args (narg 3):** `(u32 handle, const char *symbol, void **out)`.

```
80553693  mov rax,[rdi+8]            ; proc
8055369e  mov r14,[rax+0x3e8]        ; p_ldrctx
805536b0  test r14,r14 ; je 0x80553817
805536bd  cmp qword [rax+0x148],0 ; je 0x80553817   ; note: [rax], not [ldr+0x10]
8055367d  sub rsp,0xa38              ; frame
805536fa  mov edx,0xa00
80553702  call copyinstr(dst=rbp-0xa30, src=uap[1], 0xa00)
```

Frame `0xa38`, canary at `rbp-0x30`; buffer `rbp-0xa30 .. rbp-0x30` is **exactly `0xa00`**
bytes, so the `copyinstr` cannot reach the canary. The hardware probe already returns `-1`
(`unaudited_surface.md`), i.e. it fails before the copy or at the ldr check.
**Verdict: clean (bounded). Not a corruption primitive.**

### 3.5 `mdbg_service` — 601 / `0x259` — handler `0xffffffff80eca4a0`

**Args (narg 3):** `(u32 cmd, void *in, u64 in_len)`; `cmd ∈ 0..0x27` (40 commands, dispatch
through a jump table at `0x80eca4d3 + 0xdbe806`).

This is by far the largest un-audited parser in the table (10 KB, 15+ copyins). Asset list:

```
80eca520  copyin 0x10                       ; per-command header
80ecabde  malloc(0x1000) → 80ecac0a copyinstr(0x1000)
80ecae12  malloc(0x480)  → 80ecae43 copyin(0x480)
80ecb0c8  malloc(0x1000) → 80ecb108 copyinstr(0x1000)
80ecb825  malloc(0x480)  → 80ecb86b copyin(0x480) ; 80ecb9f8 copyout(0x480)
80ecc569  malloc(0x80000)
80ecc84f  malloc(len+1)  → 80ecc87f copyin(len)   ; len = uap[2], alloc is +1
```

Gates at the entry: `test byte [td+0x529],1` (`0x80eca54d`), `test byte [proc+0x563],4`
(`0x80eca587`), `proc+0x568` object present, plus `0x80810fb0/0x808110a0/0x80d2d1e0/bit62`
checks on the individual commands.
**Verdict: no arithmetic bug found in the parts I read**; every `malloc(x)`/`copyin(y)` pair I
sampled has `y ≤ x` (`malloc(len+1)` + `copyin(len)` is correct). **Reachability: no** —
`td+0x529`/`proc+0x563` are debugger-attachment state, and `ws1_sony_syscalls.md` records that
the 14.10 `cmd 0x1B` path kills the console. **Do not probe.** If a future note wants this
surface, audit the 40-entry jump table command-by-command; the risk is a command whose
`in_len` is checked only against a *different* field than the one used as the copy size.

### 3.6 `workspace_ctrl` — 722 / `0x2d2` — handler `0xffffffff8085bbd0`

**Args (narg 5):** `(u32 cmd, void *in, u64 in_len, u64 must0_a, u64 must0_b)`; `cmd ∈ 1..0xe`,
plus `0x7fff0001`.

```
8085bbf8  call 0x80d2d1c0     ; boot_mode==2 ?
8085bbff  jne 0x8085bc0e
8085bc01  call 0x80d2d1e0     ; boot_mode==3||4 ?
8085bc06  test eax,eax ; je 0x8085bc9d   ; -> printf + return 1
8085bc0e  cmp qword [r15+0x18],0 ; jne EINVAL   ; uap[3] must be 0
8085bc1e  cmp dword [r15+0x20],0 ; jne EINVAL   ; uap[4] must be 0
8085bc2c  lea eax,[rcx-1] ; cmp eax,0xd ; ja ...
8085bcc8  cmp ecx,0x7fff0001 ; jne ...          ; then call 0x80d2d230 (boot_mode==4)
```

Command 1: `copyin(0x30)` at `0x8085bdf4`, then
`edi = dword[rbp-0x1b0]` (count) → `lea ecx,[rdi-0x401]; cmp ecx,0xfffffc00; jb error`
(`0x8085be14`) = **count ∈ 1..0x400**, `malloc(count*8)` at `0x8085be4b`, `copyin(count*8)` at
`0x8085be85` (≤ `0x2000`). Another command does `malloc(0x400)` + `copyinstr(0x400)`
(`0x8085bfdb/0x8085c011`).
**Verdict: bounded; unreachable on retail** (boot mode ∉ {2,3,4} is the normal console case —
same predicate family as 717, which prior work found unreachable). One probe of the boot-mode
value would close this permanently; do not call 722 itself.

### 3.7 `set_timezone_info` — 636 / `0x27c` — handler `0xffffffff808c96d0`

**Args (narg 2):** `(struct tz_entry *entries, u32 count)`.

```
808c96da  mov rdi,[rdi+0x140]       ; td->td_ucred
808c96e4  call 0x80810f20           ; bit-62; 0 -> return 1
808c971c  mov r15d,[rbx+8]          ; count
808c9748  mov rdx,r15 ; shl r15,4   ; count*16
808c974b  call copyin(dst=global, src=uap[0], count*16)
808c976d  mov [rip+...],esi         ; store count
```

Bound check before the copy (`0x808c96f1..0x808c9704`):
`ecx = count + 0xfffffdff; cmp ecx,0xfffffe00; jb error` ⇒ **count ∈ 1..0x200** ⇒ ≤ `0x2000`
bytes. The destination is `0xffffffff83b55920` and the count word is at `0xffffffff83b57924`,
i.e. an `0x2004`-byte static `{u32 count; entry[0x200];}` at `0xffffffff83b55920`. Exactly fits.
**Verdict: clean (and bit‑62 gated anyway).** This was the most plausible "static buffer
overflow" shape in the range and it is correct.

### 3.8 `utrace` — 335 / `0x14f` — handler `0xffffffff807f0cd0`

**Args (narg 3):** `(void *addr, u32 len, u32 ...)`.

```
807f0ce4  call 0x80d2d230            ; boot_mode==4 only
807f0cf5  mov rcx,[rbx+8]            ; td->td_proc
807f0cf9  test byte [rcx+0x338],0x80 ; proc flag bit 7
807f0d06  test byte [rbx+0xec],4     ; td flag
807f0d13  mov rdi,[r14+8]            ; len
807f0d1c  cmp rdi,0x800 ; ja EINVAL
807f0d35  call malloc(len)           ; len <= 0x800
807f0d5b  call copyin(uap[0], kbuf, len)
807f0da6  mov [ktrace_rec+0x48],kbuf ; ownership handed to ktrace
```
**Verdict: clean; also devkit-gated (`boot_mode==4`) and needs `ktrace()` already enabled.**
Note the buffer is freed on the `copyin` error path (`0x807f0d79`) and transferred on success —
no double free at handler level.

### 3.9 `kenv` — 390 / `0x186` — handler `0xffffffff80685cb0`

**Args (narg 5):** `(u32 what, const char *name, char *value, u32 len, ...)`; `what ∈ 0..3`.

```
80685cc1  mov eax,[rsi]              ; what
80685cd3  cmp eax,3 ; jne 0x80685d54 ; what==3 -> dump-all
80685cd8  mov rdi,r13 ; mov esi,0x2a4 ; call cap_check
80685ced  mov eax,[r12+0x18]         ; uap[3] len
80685cf2  mov ecx,0x20400 ; cmp eax,0x20400 ; cmovb ecx,eax   ; len = min(uap[3],0x20400)
80685d54  malloc(0x81) ; 80685d96 copyinstr(uap[1], kbuf, 0x81)   ; name, always capped
80685e18  movsxd rax,[rcx+0x18]      ; uap[3] user buffer size
80685e1c  inc r12                    ; strlen(value)+1
80685e23  cmp r12,rax ; cmovae r12,rax ; r12 = min(strlen+1, len)   ; clamp
80685f78  call copyout(kbuf, uap[2], filled)                      ; dump-all path
80685fca  mov r12d,0x81 ; cmovb r12d,ecx                          ; set path: min(len,0x81)
80685fdc  malloc(r12d) ; 8068600a copyinstr(uap[2], kbuf, r12d)
```
**Verdict: clean.** Name is always `copyinstr`-bounded at `0x81`; the value copy on the `what==0`
path is clamped with `cmovae` to the caller's buffer size; the `what==1` set path clamps to
`min(len, 0x81)` before `malloc`; the dump-all path (`what==3`) clamps each item to the
remaining budget (`0x80685ee8 sub eax,[rbp-0x30]; cmp ecx,eax; cmovb eax,ecx`) before
`copyout`. `what==0` and `what==3` additionally require cap `0x2a4`.

### 3.10 `streamwrite` — 709 / `0x2c5` — handler `0xffffffff80eb1cb0`

**Args (narg 4):** `(u32 cmd, u32 handle, u64 len, void *data)`.

```
80eb1ce2  call 0x80c06530            ; appmgr context, non-zero -> EPERM
80eb1d13  mov r14,[rbx+0x10]         ; len
80eb1d17  lea rcx,[r14-1]; cmp rcx,0x3f; ja EINVAL   ; len in 1..0x40
80eb1d3c  lea rsi,[rbp-0x70]         ; stack buffer
80eb1d46  call copyin(r15, rbp-0x70, r14)
```
Buffer `rbp-0x70..rbp-0x30`, canary at `rbp-0x28`: `0x40` bytes fit exactly.
**Verdict: clean.** (Previously touched in `audit_sony_buffers.md`; recorded here with the
bound proof so it is not reopened.)

### 3.11 `fgcinfo_add` 729 / `fgcinfo_delete` 730 / `fgcinfo_get_all_for_coredump` 731

`acinfo_*` (718–720) were audited; the **`fgcinfo_*` sibling was not**, and it has a different
gate.

```
729 80c0cc00  call 0x80475460 -> 0x808110e0   ; authid == 0x4800000000000010
730 80c0ce71  call 0x80475460                 ; same
731 (authid 0x80810fb0 = 0x4800000000010003)
729 80c0cc2f  mov edx,0xd0 ; 80c0cc37 call copyin(0xd0)   ; stack buffer 0xd0 in a 0xf8 frame
729 80c0cc44  cmp qword [rbp-0x100],0xd0 ; jne EINVAL     ; version/size check
729 80c0cd30  imul r13,rdx,0xc8                            ; slot 0 or 0xc8
729 80c0cd6b  memcpy(+4, 0x25) ; +0x29 (0xb) ; +0x48 (0x80) ; +0x34 (8)   ; all inside 0xc8
```
The 0x5b8 slot array is byte-tested: slot 0 if `[arr] >= 0`, else slot 1 if `[arr+0xc8] >= 0`,
else error — so `r13 ∈ {0, 0xc8}` and the four memcpys stay inside one `0xc8` record.
**Verdict: clean and authid-gated to `0x4800000000000010`** (not WebContent). This closes the
`fgcinfo` family.

### 3.12 `notify_app_event` — 714 / `0x2ca` — handler `0xffffffff80c0b890`

**Args (narg 2):** `(u32 app_id, u32 event)`.
No credential gate at all. It `id_lookup`s the app object through the global table
`0x805a2620(obj, &out, 0x8010)` (`0x80c0b8d3`), rejects `event ∉ {1,2}` (`0x80c0b916`), then
walks `obj+0x40` and calls each callback **after a range check on the function pointer**:

```
80c0b9ac  mov r13,[r12+0x28]      ; callback
80c0b9b1  lea rax,[rip-0x79d320]
80c0b9b8  sub rax,r13 ; ror rax,3
80c0b9bf  cmp rax,0x197 ; jbe 0x80c0b970   ; only call if inside the known table
80c0b9d1  call 0x806582d0                  ; else log and skip
```
**Verdict: no memory-safety issue found.** The one thing to note for future work is that the
callback list is process-global (`id_lookup` by app id, not by caller), so an unprivileged
process can trigger *another* app's notification callbacks — a logic/cross-app signal, not a
kernel write. **Probe: optional; expect 0/EPERM, no crash.**

### 3.13 `opmc_*` — 563–567, 625, 626

`opmc_get_hw` 626 (`0xffffffff8080ccd0`, narg 5) and `opmc_get_ctr` 567 (`0xffffffff8080b9c0`,
narg 3) have **no handler-level credential gate**; they read PMU counters and `copyout(8)` to a
user pointer (`0x8080cfb2`, `0x8080bc1c`). `opmc_set_hw` 625 also ungated but only writes PMU
select registers.
**Verdict: clean.** Register programming with user-selected counter indices; the reachable
effect is reading/writing performance counters (a hardware side channel at worst), not memory.
`opmc_enable/disable/set_ctl/set_ctr` (563–566) are additionally behind `0x80811820`.

### 3.14 Ungated global/thread-state writers — `reserve_2mb_page` 675, `debug_init` 560,
`set_chicken_switches` 643, `workaround8849` 605

These are the only **completely ungated** syscalls left that change kernel state, so they get an
explicit negative:

```
675 804db6f4  mov dword [rip+0x17fb0a2],1        ; global enable
675 804db6fe  mov qword [rip+0x2ac5fef],-1       ; global sentinel
560 806fe7c4  mov ecx,[rsi] ; 806fe7dc mov [rip+...],ecx   ; one-shot global, set-once
643 80c4809a  mov esi,[rsi] ; 80c480b3 or dword [proc+0xa34],eax
605 80c473f1  mov edi,[rsi] ; cmp against 4 magic opcodes; 80c47439 mov [td+0x408],rcx
```
**Verdict: no memory-safety impact.** 675 flips a 2 MiB-page global; 560 latches a debug mode
once (subsequent calls return `0x10` if different); 643 ORs a user dword into `proc+0xa34`;
605 stores an id into `td+0x408` only for four hard-coded opcodes. All are single scalar writes
to fixed fields. Recorded so they are not mistaken for "arbitrary write" leads later.

### 3.15 App-lifecycle allow-list — `begin_app_mount` 706, `end_app_mount` 707,
`app_save` 710, `app_restore` 711, `saved_app_delete` 712, `app_state_change` 648,
`notify_a53_bind_progress` 723

706 is the interesting one because its gate is an **OR** of four authid predicates:

```
80c06645  call 0x80475460   ; == 0x4800000000000010
80c0664c  jne 0x80c06682
80c06655  call 0x808110a0   ; == 0x4800000000000007
80c0665c  jne 0x80c06682
80c06665  call 0x80811060   ; == 0x22 | 0x2e | 0x101f
80c0666c  jne 0x80c06682
80c06675  call 0x80811030   ; == 0x21 | 0x2d
80c0667a  test eax,eax ; je 0x80c06a70   ; all four zero -> error
80c066b2  lea rsi,[rbp-0x1a8] ; mov edx,0x178 ; call copyin(0x178)
```

All of those values are `0x48000000000000xx`, so WebContent is excluded. The 0x178 copyin lands
in a `0x1c8` frame (`rbp-0x1a8 .. rbp-0x30` = 0x178) and the embedded user pointer at
`[rbp-0xf8]` is only used with `copyout(4)` (`0x80c06846`), which validates the address.
**Verdict: bounded + unreachable.** 707/710/711/712/648/723 use a single one of the same
predicates (7, 7, 7, 7, 7, 7 respectively).

---

## 4. Checked and clean (do not re-audit)

Everything below was read this pass and has **no memory-safety defect at handler level**.
Address is the sysent handler; the note says what was checked.

| # | name | handler | what was checked |
|---:|---|---|---|
| 588 | `mname` | `0xffffffff80ce1b40` | `copyinstr(name, 0x20)` into a 0x38-frame stack buffer; the `(start,len)` pair is range-checked against `vm_map->[0x20]/[0x28]` at `0x80ce1b73..0x80ce1b93` before `vm_map_set_name(map,start,end,name)`. No overflow. |
| 326 | `__getcwd` | `0xffffffff809a04a0` | `cap_check(0x2ab)`; `buflen = uap[1]` must be ≥ 2; `r14d = min(buflen,0x400)`; `malloc(r14d)`; builder `0x809a0650` does `dec r9d; mov byte [buf+r9],0` and returns `ENOMEM` when the space runs out; `copyout(buf, uap[0], strlen(buf)+1)` so the copy is always ≤ `min(buflen,0x400)`. |
| 586 | `dmem_container` | `0xffffffff805d6a20` | `cap_check(0x2ad)`; index `uap[0]` range-checked `≤ 4` at `0x805d6a6d` before `imul rcx,r14,0x138` array access. |
| 619 | `test_debug_rwmem` | `0xffffffff80c48080` | **dead stub**, 11 bytes, `return 0x4e`. |
| 643 | `set_chicken_switches` | `0xffffffff80c48090` | `proc+0xa34 \|= *user_dword`; scalar only. |
| 560 | `debug_init` | `0xffffffff806fe7c0` | one-shot global latch; no buffer. |
| 605 | `workaround8849` | `0xffffffff80c473d0` | magic-opcode switch, `td+0x408 = id`; no buffer. |
| 617 | `set_gpo` | `0xffffffff80ae0f40` | one user byte → GPIO helper. |
| 623 | `get_gpo` | `0xffffffff80ae0f70` | bit-62; `copyout(4)` of a kernel dword. |
| 624 | `get_vm_map_timestamp` | `0xffffffff80ce2a40` | returns a timestamp; no user buffer. |
| 636 | `set_timezone_info` | `0xffffffff808c96d0` | see §3.7 — count 1..0x200, 0x2000 buffer. |
| 638/639 | `utc_to_localtime` / `localtime_to_utc` | `0xffffffff808c97c0` / `0xffffffff808c9a00` | tz table index derived from the kernel tz count, not from user; copyouts 8/0x10/4. |
| 646 | `get_kernel_mem_statistics` | `0xffffffff80ce3710` | bit-62; fixed copyouts. |
| 647/713 | `get_sdk_compiled_version` / `get_ppr_...` | `0xffffffff80ce3d00` / `0xffffffff80ce3d80` | bit-62; fixed copyouts. |
| 671 | `get_page_table_stats` | `0xffffffff80ce3e00` | bit-62; two `suword32` of counts. |
| 733 | `get_resident_fmem_count2` | `0xffffffff80ce2550` | arg2 ∈ {0,10}; two `copyout(8)` into a zeroed 0xb0 record (also in `subagent_vm_mmap.md`). |
| 715 | `ioreq` | `0xffffffff807f8f90` | bit-62; writes `td+0x3f0` bits; `copyout(4)` of a td field. |
| 716 | `openintr` | `0xffffffff80b05d00` | thin wrapper: `open(path, O_..., flag=1)`; same cap path as `open` 5. |
| 705 | `get_phys_page_size` | `0xffffffff804db730` | predicate `0x808118d0` (`0x807ad750()==1`); `copyout(8)` of the page size. |
| 612 | `get_proc_type_info` | `0xffffffff80555680` | `0x80811820` credential-flag check; `copyin(8)` then a fixed record. |
| 616 | `thr_get_name` | `0xffffffff80641670` | `strlcpy(name, thread+0x294, 0x20)` into a zeroed 0x20 stack buffer, then `strlen+1` (≤ 0x20) `copyout`; authid/bit‑62 branch only selects another thread. |
| 649 | `dynlib_get_obj_member` | `0xffffffff805557d0` | `copyout(8)`; id must match ldr entry. |
| 598 | `dynlib_get_proc_param` | `0xffffffff80555170` | two `copyout(8)`. |
| 652 | `process_terminate` | `0xffffffff80e11c20` | bit-62; two `copyout(4)`. |
| 689 | `procctl` | `0xffffffff80d08e90` | `copyin(0x50)`/`copyout(0x50)`; standard FreeBSD `procctl`. |
| 734 | `trace_ctrl` | `0xffffffff8030edb0` | `int3` fill — immediate `#BP` panic, DoS only (already in `subagent_syscall_sweep2.md`). |
| 735/736 | *(no name)* | `0xffffffff80b20790`, `0xffffffff805b18f0` | **not syscalls** — misparsed table tail. |

---

## 5. Coverage map — what earlier notes already own

Do not re-open these; they are listed so this file can be the index.

| Range / family | Where |
|---|---|
| 99 netcontrol, 141 kqueueex, 102 netgetsockinfo, 114 socketclose | `subagent_kqueueex_netcontrol_deep.md` |
| 535, 536, 604, 717, 568–571, 609, 610, 650, 700–704, 718–720, 722, 407, 408, 441 | `subagent_remaining_syscalls.md` |
| AIO 255/256/314–317/359/465/661–670/688/726/727 | `subagent_aio_osem_deep.md`, `subagent_aio_apr_audit.md` |
| 700–704 APR, 548 batch_map, 628 mmap_dmem, AIO submit_cmd | `subagent_aio_apr_audit.md` |
| devices / ioctl / devfs target | `subagent_devices.md`, `pivot_findings.md`, `subagent_devfs_ioctl.md` |
| socket family 27–32/97–118/683–690 | `subagent_socket_surface_audit.md`, `audit_socket_options.md` |
| VM: 73–78/203/324/325/477/482/483/547/548/572/611/613/615/618/620/628/642/653–657/671/673/674/725/733 | `subagent_vm_mmap.md` |
| 125 netgetiflist, 102, 640 set_uevt, 622 ipmimgr_call, 732 cffmgr_call | `subagent_length_surfaces.md` |
| 482/483 shm, evf 538–546, osem 549–556, 417/416/632–635/603/725 | `subagent_sony_syscall_audit.md` |
| 622 ipmimgr backends | `subagent_ipmi_backends.md` |
| 620 free_stack | `free_stack_analysis.md` |
| 653–657/673 blockpool | `blockpool_analysis.md` |
| 607 get_self_auth_info, 734 trace_ctrl, ~30 allocators | `subagent_syscall_sweep2.md` |
| 557/558 namedobj, 549–556 osem, 629/630 physhm, 601 mdbg | `ws1_sony_syscalls.md` |
| 454 `_umtx_op` | `ws2_umtx.md` |

Handlers **first examined here** (not in any of the above): 335, 560, 586, 588, 589, 590, 591,
592, 593, 594, 595, 596, 597, 598, 599, 600, 605, 606, 608, 612, 616, 617, 619, 623, 624, 625,
626, 627, 631, 636, 638, 639, 643, 649, 656, 659, 660, 672, 675, 676, 705, 706, 707, 708, 709,
710, 711, 712, 713, 714, 715, 716, 723, 724, 729, 730, 731.

---

## 6. What would change the verdict

1. **A hardware read of the boot-mode globals.** `workspace_ctrl` 722, `dl_get_info_2` 717,
   `utrace` 335 and the devkit branch inside `evf_create`/`osem_create` all test
   `0xffffffff80d2d1c0/d1e0/d230`. One read of the three dwords behind them (they are plain
   `mov ecx,[rip+...]` loads) would let us collapse half the "gated / unprobed" rows into
   "unreachable" or "reachable" in one shot. That is the single highest-value follow-up.
   (Note `namedobj_create` 557 calls `0x80d2d1e0` only as an *optional extra* step at
   `0x80cec9ab` — it does not gate creation, which is why the hardware probe returned handle
   `0x9f`.)
2. **A `dynlib_get_list` probe** (592: `handles = array of n entries, capacity = n, &count`).
   `capacity < n_modules` returns `EINVAL`, so pass a generous capacity (e.g. 64 entries).
   It is the only user-buffer syscall left with no credential gate; a positive return proves
   `p_ldrctx` is present in WebContent and unlocks 591/593/608/656/659/660/672 as a family.
3. **A command-by-command pass over `mdbg_service` 601's 40-entry jump table** (only if a
   debugger-attachment path is ever found — currently `td+0x529`/`proc+0x563` make it
   unreachable, and `ws1` records that 14.10 kills the console on the `cmd 0x1B` shapes).
4. **A 15-entry budget object.** `subagent_remaining_syscalls.md` ranks `budget_get` 570 as the
   one stack write with a missing `min(n,14)` clamp; `budget_create` caps `n` at 14 today, so
   the invariant holds. If any future path can create a 15-entry budget, that becomes a real
   stack overflow. Unchanged by this sweep.

*No hardware was touched. Nothing was committed, pushed or uploaded.*
