# Static audit — remaining loader / budget / APR / acinfo / ksem syscalls (PS5 14.00)

**Status:** subagent note, 2026-12-01. Static only — no hardware probes, no commits, no uploads.
**Target:** `dump/kernel_1400/kernel_1400.elf`, text base `0xffffffff80210000`,
`VA→file = VA − 0xffffffff80210000 + 0x10000`; `dump/sysent_1400.csv`;
Ghidra decompiles in `dump/ghidra_out/syscalls/` treated as hints, every verdict re-read from
the disassembly (`research/kd.py`, Capstone).
**Scope:** 535, 536, 604, 717 (loader); 568–571, 609, 610, 650 (budget); 700–704 (APR);
718–720 (`acinfo_*`) and 722 (`workspace_ctrl` — the task’s “718–720” label is off by two);
407, 408, 441 (POSIX ksem).
**Premise:** retail 14.00, uid-1 WebContent. WebContent’s `cred+0x58` (authid) is a
`0x48000000100000xx` WebCore-family id (see `subagent_aio_apr_audit.md` §1), **not** a system
service authid.

---

## 0. Bottom line

**No deterministic, single-threaded kernel memory-corruption primitive was found in this set.**
The reason is mostly *reachability*, not code quality: every loader / budget-create / acinfo /
workspace handler sits behind a credential or capability test that WebContent is not expected to
pass (bit-62 privilege, an exact authid, or a devkit/testkit predicate).

What is left is two real but gated defects, one gated panic, and one probably-reachable
cross-process logic bug:

| # | Surface | Handler | Defect | Class | Deterministic | Reachable from WebContent |
|---:|---|---|---|---|---|---|
| 1 | `budget_get` 570 | `0xffffffff807aff20` | object path lacks the `min(n,14)` clamp the BSS path has; a 15-entry budget object would write through the stack canary | kernel **stack write** (panic; canary check blocks control) | yes | **no** — bit-62, and `budget_create` caps count at 14 so the invariant holds today |
| 2 | `apr_ctrl` 704 | `0xffffffff8084df60` | cmd `0x32`: `malloc(N<<4, M_WAITOK|M_ZERO)` + `copyin(N<<4)`, then `malloc(N*0x18)`; no upper cap on `N` | kernel OOM/panic | yes | **no** — `cred+0x60` bit 62 |
| 3 | `dl_get_list` 535 | `0xffffffff806fef50` | module-list walk panics (`ud2`) at the 0x300-entry cap instead of returning an error | kernel panic | yes | **no** — authid ∈ {`…10003`,`…0006`,`…0007`} |
| 4 | `apr_wait` 703 | `0xffffffff8084dbf0` | completion id is one **global** 32-bit namespace; the only owner test is “another thread is currently waiting”, and the result is copied to the *submitter’s* stored user pointer | cross-process request theft / DoS (not a kernel write) | yes | **maybe** — app-ctx + appid `<0x1000` or `0x10300` |
| 5 | `dl_get_metadata` 604 | `0xffffffff806ffcd0` | u64 metadata size clamped to `0xffffffff`; a size ≥ 4 GiB becomes a 4 GiB-1 `copyout` | heap over-read (leak) if loader metadata is inconsistent | yes | **no** — same authid allow-list |
| 6 | `dl_get_info_2` 717 | `0xffffffff806ffbb0` | privileged variant only adds a boot-mode-4 + own-pid path; copyout is a fixed, fully-zeroed 0xa58 | none (no uninit leak) | yes | **no on retail** — `80d2d230()==1` requires boot mode 4 |

Everything else in the list is clean or dead:

* `dl_get_list`/`dl_get_info`/`dl_get_metadata` (535/536/604) and the non-fallback part of 717 share
  the authid allow-list at `0x80810fb0/fd0/110a0`; WebContent is excluded.
* `budget_create` 568 and `budget_delete` 569 require **bit-62 only**. The
  `authid == 0x4800000000000010` test at the top of both is a **deny/no-op**, not an allow-list:
  create writes the fake handle `0x7fffdead` (`807af5f3`) and returns 0, delete jumps straight to
  the epilogue with `eax=0` (`807afc56`). So if bit-62 is ever set, a WebContent authid (not
  `…0010`) *does* pass both. Prior notes that described this as “requires authid E” read the
  branch backwards. The known kqueue/`+0x44` delete bug therefore stays gated by bit-62 alone on
  the delete side; the kqueue side needs an appid in `{0,0x10000,0x10200,0x10300}` and >256 MiB
  of process memory, and `0x10300` is the same value that would make APR reachable (§2.5).
* `budget_get` 570, `budget_set` 571, `budget_getid` 609, `budget_get_ptype_of_budget` 650 require
  bit-62 only. `budget_get_ptype` 610 is the only partly ungated one (self / `pid==-1`) and
  touches no user buffer.
* `acinfo_add` 718 and `acinfo_delete` 719 allow authid 7 or 16; `acinfo_get_all` 720 allows 7 or 6.
  Internally all three are in-bounds: the 0x5c0 object holds a 0x400 name buffer at `+0xcc` and a
  pointer to a separately `malloc(0x3200)` 64×200-byte slot array; every slot index is `≤ 0x3f`.
* `workspace_ctrl` 722 requires a devkit/testkit predicate (`80d2d1c0`/`80d2d1e0`).
* `ksem_getvalue` 407, `ksem_destroy` 408, `ksem_timedwait` 441 are ungated but correct: `fget`
  reference held for the whole call, `f_type == 9` checked, destroyed bit tested under the global
  semaphore lock, ksem object is `malloc(0x80)` with all field offsets `≤ 0x6f`.

Section 3 gives the ranked hypotheses, §4 the probe plan, §5 what would change the verdict.

---

## 1. Reachability primitives (disassembly)

These tiny functions decide almost every verdict; they are worth having in one place.

| VA | Semantics (asm) |
|---|---|
| `0xffffffff80810f20` | `mov rax,[rdi+0x60]; shr rax,0x3e; and eax,1` → **bit 62 = “privileged”** |
| `0xffffffff80810fb0` | `cmp qword [rdi+0x58], 0x4800000000010003; sete al` |
| `0xffffffff80810fd0` | `cmp qword [rdi+0x58], 0x4800000000000006; sete al` |
| `0xffffffff808110a0` | `cmp qword [rdi+0x58], 0x4800000000000007; sete al` |
| `0xffffffff808110e0` | `cmp qword [rdi+0x58], 0x4800000000000010; sete al` |
| `0xffffffff80811060` | returns 1 for authid `0x4800000000000022`, `…002e`, `0x480000000000101f` |
| `0xffffffff80475460` / `…68` | thunks to `808110e0` / `80810fb0` (short-call table) |
| `0xffffffff80c06530` | `if (!proc) return 2; if (!proc[0x578]) return 2; *out = *(u32*)(proc[0x578]+0x118); return 0` → app ctx + appid |
| `0xffffffff80d2d230` | returns 1 iff the global boot mode word `== 4` |
| `0xffffffff80d2d1c0/e0` | devkit / testkit predicates (both must be 0 to deny) |

`0x80810f20` is a *privilege* predicate, not a sandbox predicate: `priv_check_cred`
(`0x80d05120`) grants the `PRIV_NET_*` cases when bit 62 is set, and the same bit widens private
setsockopt ranges (`subagent_ifioctl_audit.md` §3.2). **The runtime value for WebContent is still
inference, not measurement** (`[C]` gate, `[H]` value) — probe P1 below settles it.

A second, independent gate is the per-number sandbox filter. It has not been probed for any of
the numbers below (they are all in the “unprobed” rows of `unaudited_surface.md`). Everything in
this note is therefore *kernel-side* reachability: if a raw `syscall` for 535/536/604/717/610/
700–704/718–722 is filtered before the handler, the probe returns the filter’s error and the
credential analysis is moot. The probes below distinguish the two cases by the raw return code.

---

## 2. Surface-by-surface

### 2.1 `dl_get_list` 535 — `0xffffffff806fef50`

```
806fef76  mov rdi,[td+0x140]              ; cred
806fef8c  call 80475468 (→80810fb0, authid …10003)
806fef9d  call 80810fd0 (authid …0006)
806fefae  call 808110a0 (authid …0007)
806fefb5  all three zero ⇒ 806ff042, return EPERM(1)
806fefcc  malloc(0x1800, …, 0x8002)       ; 0x300 × 8 handle buffer
806fefde  pfind(pid=args[0]) + module ref ; args = (pid, out, count, count_out)
806feffb  list walk / copyout (806ff120)
```
Inside `0xffffffff806ff120`:

* `sx_xlock(proc[0x3e8]+0x70)`; walk `next = *next` collecting `node[0x28]` into the 0x1800 buffer;
* **`cmp r15,0x300; je 0xffffffff806ff315`**, which prints and executes `ud2` — a hard panic, not
  `ENOMEM`, if the process ever has 769 loaded modules;
* `r12d = args[2]`; the copyout is gated by `args[2] != 0 && args[2] >= count`
  (`806ff1d8…806ff1e9`), then `copyout(buf, args[1], count*8)` and `copyout(&count, args[3], 4)`.

Bounds are correct; only the 0x300 panic is a (non-attacker-controlled) DoS. **Gate is fatal for
WebContent.**

### 2.2 `dl_get_info` 536 / `dl_get_info_2` 717 — `0xffffffff806ff3d0` / `0xffffffff806ffbb0`

Both build a per-process module record in a **0xa58-byte stack buffer** and copy the whole thing
to `args[2]`/`args[3]` with a *fixed* length:

```
806ff5db  lea r15,[rbp-0xa88]
806ff5e2  mov esi,0xa58 ; memset(r15,0,0xa58)      ← fully initialised
806ffb2d  mov rsi,[rbp-0xb08] ; user out pointer
806ffb3b  mov edx,0xa58
806ffb40  call 80460e00      ; copyout(stack, user, 0xa58)
```

No user length exists for this call, and there is no uninitialised byte (memset precedes every
fill). The inner fill loops are all bounded: segment descriptors `min(count,8)` at
`806ff8bc…806ff8c7`, needed-module list `cmp r14,0x80; jb` at `806ff9ea` into a
`0x80×8 = 0x400` array that ends exactly at `rbp-0x4e8`. Nothing to report.

`dl_get_info_2` differs only in having a fourth arg and this gate tail:

```
806ffbd4  call 80475468        ; authid …10003
806ffbeb  call 80810fd0        ; authid …0006
806ffbfb  call 808110a0        ; authid …0007
806ffc90  call 80d2d230        ; boot mode == 4?
806ffcac  cmp ecx,[r14]        ; curproc->p_pid == args[0]
```

So on a retail boot (mode ≠ 4) the own-pid fallback returns `EPERM(1)`. Same allow-list otherwise.

### 2.3 `dl_get_metadata` 604 — `0xffffffff806ffcd0`

Gate at `806ffd10/…20/…30` is the same three authids (all zero → `806ffe8c`, return 1).
Data path:

```
806ffdb2  rax = module[0x148]        ; metadata object
806ffdc2  r12 = [rax+0x98]           ; data pointer (loader-owned)
806ffdc9  rax = [rax+0xa0]           ; size (u64)
806ffdd0  r13d = 0xffffffff
806ffdd6  cmp rax,r13 ; cmovb r13,rax ; size = min(size, 0xffffffff)
806ffdee  cmp r14d,r13d ; jae copy
   else:  copyout(&size32, args[4], 4); return 0xc
806ffebf  copyout(data, args[2], r13)
806ffeff  copyout(&size32, args[4], 4)
```

The user’s `buflen` (`args[3]`) is compared *before* the copy, so the only way to make this a
4 GiB over-read is a PRX whose metadata length field is ≥ `0xffffffff` while the backing data is
shorter — both fields are signature-checked loader state, not user input. Latent hardening issue,
not a WebContent primitive.

### 2.4 Budget family — table at `0xffffffff838c44d0`, id table at `0xffffffff838c4bd8`

The “5 × 0x168 table” is five records, each **15 entries × 0x18 bytes**:

```
entry { u32 type; u32 flags; u64 limit; u64 used; }        // 0x18
record(type) = 0xffffffff838c44d0 + type*0x168             // type 0..4
```

`0xffffffff838c44e8` is `record0 + 0x18`, i.e. **entry 1**: entry 0 is a sentinel that the static
getter deliberately skips. The table is BSS; `0xffffffff807ae680` (`memset(rec,0x168)` at
`807ae753`, then 15 stores per record) (re)builds one record, and its only callers are in
`app_save` (`80c0df29`, `80c0fc7e`), which is authid-gated. `budget_create` is the *only*
`id_install(…,0x2000,…)` on the budget id table — verified by scanning every
`0xffffffff838c4bd8` reference: one store at `807b1077` (table creation) and lookups only.

#### `budget_get` 570 — `0xffffffff807aff20` (**rank 1, latent write**)

```
807aff46  call 80810f20 ; bit-62 or return 0x4e
807aff5a  r14 = args[2]                      ; user out count pointer
807aff84  copyin(r14, &local_194, 4)         ; requested count (s32)
807aff91  if (local_194 <= 0) return 0x16
807aff9e  id_lookup_shared(table, args[0], 0x2000, &entry)
```

Two paths:

*BSS path* (`args[0] ∈ {-6..-2}`, check `lea ecx,[r14+6]; cmp ecx,4; ja` at `807b00dc`):

```
807b0101  eax = min(local_194, 0xe)                    // hard cap = 14
807b0113  rdx = 0xfffffffe - id                        // 0..4
807b0133  rdx = 0x838c44d0 + rdx*0x168 + 0x20
807b0140  loop reads [rdx+rsi-8] (entry+0), [..-4], [..] for rsi = 0,0x18,…,0xd8
          writes [rbp+rsi-0x180 …]
```

That reads entries 1..14 and writes exactly the 14-entry (`0x150`-byte) stack array
`rbp-0x180…rbp-0x31`; the canary is at `rbp-0x30`. **Exact fit.**

*Object path* (handle lookup succeeded): `807affee eax = [obj+0x34]` (count), then

```
807b0010..807b006e
  rsi = [rcx + r14]        ; entry+0
  ...
  r15++ ; cmp r15,r12 (user count) ; jae done
  cmp r15, rdx (obj count) ; jl loop
```

i.e. `n = min(user_count, obj->count)` with **no `min(…,14)`**. The destination is the same
14-entry buffer. Prologue: `push rbp; push r15,r14,r13,r12,rbx; sub rsp,0x178`, so the saved
registers sit at `rbp-0x8` (r15), `-0x10` (r14), `-0x18` (r13), `-0x20` (r12), `-0x28` (rbx),
the canary at `rbp-0x30` (`807aff42`), and the array at `rbp-0x180…rbp-0x31`. A budget object
with `count == 15` would write entry 14 (24 bytes) at `rbp-0x30`, `rbp-0x28`, `rbp-0x20` —
the canary plus saved `rbx`/`r12` — and the epilogue canary check (`mov rcx,[r13]; cmp
rcx,[rbp-0x30]; jne → call 809088b0` at `807b00b1/807b0209`) then panics. `count == 15` also
clobbers `r12` (the user-count register) and `rbx` (the uap) before the copyout/return; entry 15
reaches saved `r13/r14/r15`, and entry 16 reaches the saved frame pointer and return address —
but only after a failing canary check, so the realistic outcome is a panic, not control flow.

*Why it is not exploitable today:* `budget_create` (`0xffffffff807af590`) gates the count with
`cmp dword [uap+0x18], 0xe; ja EINVAL` (`807af5d4`) — note the gate is bit-62 only; the
`authid …0010` test at `807af5ea` sends that authid to a fake-success path, it does not admit it
— allocates `count*0x18`
(`807af6c5`/`807af6d2`/`807af6bd`) and stores that same field into `obj+0x34`
(`807af898 mov eax,[r12+0x18]; 807af89d mov [rbx+0x34],eax`). No other code installs a
`0x2000` object into `0x838c4bd8`. So the missing clamp is a *latent* constraint violation, not a
live bug; it is still the closest thing to a kernel write in this set.

#### `budget_get_ptype` 610 — `0xffffffff807b0870` (the only partly ungated budget call)

```
807b089a  call 80810f20                     ; bit 62
807b08a3  edi = uap->pid
807b08ac  if (!bit62) { if (pid != -1 && pid != curpid) return 0x4e; }
807b08b9  pfind(pid) → proc, lock held (proc+0x148)
807b08c3  id = proc->0x5cc
807b08d9  sx_unlock(proc+0x148)
807b08fa  id_lookup_shared(table, id, 0x2000, &entry)
807b0904  eax = entry->0x30 ; if 4 → 0 ; td_retval[0] = eax ; return 0
```

No user buffer, no index, no length. A WebContent call with `pid == -1` or `pid == getpid()` is
ungated but reads only its own `proc->0x5cc`; with no budget set the lookup fails with 2.
**Clean.**

`budget_getid` 609 (`807b0810`) is bit-62 only and returns `proc->0x5cc` via `td_retval`;
`budget_get_ptype_of_budget` 650 (`807b0970`) is bit-62 only, looks up `args[0]` and returns
`entry->0x30` (clamped: `4 → 0`). `budget_set` 571 (`807b0210`) requires bit-62; it only stores a
looked-up id into `proc->0x5cc` (and `proc->0x5d0 = ptype`) and bumps `entry->0x38`.

`budget_delete` 569 (`807afc10`) is bit-62 only (authid `…0010` → immediate no-op success at
`807afc56`). It takes **any** id from the global budget table (`807afc74 id_lookup_exclusive`) with
no caller-ownership check. A bit-62 caller can therefore free another process’s budget object;
the victim’s `proc->0x5cc` then dangles, but every consumer re-looks the id up and fails cleanly
(`budget_get` 2, `budget_get_ptype` 2, `kqueueex`’s `budget_ref` no-op). The only raw-pointer
consumer I found is `kq+0x120` (the known `+0x44` bug). That reference is taken when
`proc+0x5d8 > 0xfffffff` and the appid is in `{0,0x10000,0x10200,0x10300}`. Note `0x10300` is in
that set and is also the one special-cased by the APR gate, so **if WebContent’s appid is
`0x10300`, a WebContent kqueue can hold the reference**, and the chain reduces to:
bit-62 (for `budget_delete`) + a process memory counter above 256 MiB + kqueue close. That is the
one path by which a bit-62 finding would matter beyond OOM.

### 2.5 `apr_*` 700–704 — app-ctx + appid, then per-call gates

Entry gate for `apr_submit/resolve/stat/wait` is only:

```
mov rdi,[td+8]                 ; curproc
call 80c06530                  ; 2 if proc+0x578 == 0 ; else appid at [proc+0x578+0x118]
cmp eax,0x1000 ; setae cl
cmp eax,0x10300 ; setne dl
test cl,dl ; jne return 0x2d  ; allowed: appid < 0x1000 or appid == 0x10300
```

`probe134` already proved `proc+0x578 != 0` for WebContent (`subagent_aio_apr_audit.md` §1), so
the only open question is whether WebContent’s appid is `<0x1000` or `0x10300`. The exact
`0x10300` special case plus the `0x10300` branch in the app-content creator (`80c07549`) makes
“WebContent = `0x10300`” plausible; it is not measured. **Rank 4 depends on this.**

* **`apr_submit` 700** (`8084c460`): type `1..6` (`8084c6c6`); name pointer must be 4-byte
  aligned (`test r12b,3`); no length copy in the handler. Async path `8084c560` allocates a
  0x30 node (`8084c6ba`), stores the name pointer in the appmgr request
  (`80898af0` stores it at `req+0x68`) and the 4-byte out pointer, and returns. The name is not
  parsed in the syscall context.
* **`apr_resolve` 701** (`8084c970`): count `1..0x400` (`lea rcx,[r8-0x401]; cmp rcx,-0x400; jb`).
  The component bitmap at `rbp-0x4b0` is 0x80 bytes and is indexed `(i>>5)*4` with `i < 0x400`,
  so max offset `0x7c` (in bounds). The concatenation is genuinely correct:
  `S = baselen+complen`; `lea rcx,[S-0x402]; cmp rcx,-0x402; ja` accepts exactly `S ∈ [1,0x401]`,
  and `bcopy(stack_path, base+baselen-1, complen)` ends at `base+S-2 ≤ base+0x3ff` in the
  0x400 malloc’d base buffer. `S=0x402` is rejected with `0x3f` (ENAMETOOLONG). **No overflow.**
* **`apr_stat` 702** (`8084da00`): key `≤ 0x50ffffff`; container = key>>24 (0..0x50, table stride
  0x1b0); `slot = key & 0xffffff`; rejects `slot < base` and `slot ≥ base+count`; index into the
  per-container table is `slot-base+1 ≤ count` (1-based table, entry 0 sentinel). The pointer
  passed in the ioctl struct is the user out pointer (`[rbp-0x40] = args[2]`), so the fs driver
  copyouts to user space.
* **`apr_wait` 703** (`8084dbf0` → `8084dc70`): see rank 4. `args[1]` must be 1; `args[0]` is a
  *pointer to* a 4-byte id; lookup walks the **global** completion list at `+0x10`; the only
  owner check is `[node+0x18]` (waiter thread) — `if (waiter && waiter != td) return 0x10`; on
  success it copies 4 or 8 bytes from `node+8` to `[node]` (the submitter’s user pointer) and
  frees the node.
* **`apr_ctrl` 704** (`8084df60`): every command first executes
  `call 80810f20; test eax,eax; je 8084e026` → **bit-62 required for all 0x32 commands**
  (`8084df88`), plus `args[3]==0`, `args[4]==0`. Cmd `0x32` branch:

```
8084e428  copyin(args[1], &local_50, 0x28)
8084e438  r14d = [rbp-0x40]              ; N = struct+0x10
8084e445  if (!N) return 0
8084e44e  shl r14,4                      ; N*16, up to 0xfffffff0
8084e461  malloc(N*16, type, 0x102)      ; M_WAITOK|M_ZERO
8084e473  8085f640(user, buf, N*16)      ; APR copyin
8084e719  807b6ac0(cmd, buf, N, &count_out) ; descriptor store capped to min(N, matches) at 807b6c41
8084e773  m = [rbp-0x54] (= N, not the returned count)
8084e786  lea r14,[m*8*3]                 ; N*0x18
8084e78d  malloc(N*0x18, …, M_WAITOK|M_ZERO)
8084e79e  loop i<N: read [buf+i*0x10], write [out+i*0x18]
8084e7d9  copyout(out, user_data_ptr ([rbp-0x48]), N*0x18)
```

The descriptor reads/writes are in bounds (`i < N` into an `N*16` buffer / `N*0x18` buffer).
The bug is the unbounded `N`: two `M_WAITOK|M_ZERO` allocations of up to ~4 GiB and ~96 GiB, plus
a multi-GiB `copyin`. On a console this is an unrecoverable OOM/hang, not memory corruption.

### 2.6 `acinfo_add` 718 / `acinfo_delete` 719 / `acinfo_get_all` 720

Creator `0xffffffff80c07170`, called from `begin_app_mount` (706) at `80c06786`; one object per
mounted app. `malloc(0x5c0, M_WAITOK|M_ZERO)` object (`80c0719f/80c071ab`), `malloc(0x3200,
M_WAITOK|M_ZERO)` slot array = 64 × 200 (`80c071dd/80c071e7`, only when
`[r13+0x50] ≤ 0xffffff`), `obj+0xc0 = slots`, `obj+0xc8 = 4`, then
`id_install(table=0xffffffff827a4530, type=0x8010, obj)` at `80c0768f`.

* `acinfo_add` (`80c0c430`): gate `808110a0` (7) or `80475460`→`808110e0` (16) at
  `80c0c470/80c0c481`; `copyin(args[1], &local_108, 0xd0)`; first qword must be `0xd0`; lookup
  by `args[0]`; then it finds the first slot with `[slot] >= 0` and writes
  `slot+4 0x25`, `slot+0x29 0xb`, `slot+0x34 8`, `slot+0x40 8`, `slot+0x48 0x80` — max byte
  `0xc7`, slot size 200 (`0xc8`). `copyout(&index, args[2], 4)`.
* `acinfo_delete` (`80c0c710`): same gate; index `args[1] ≤ 0x3f` (`80c0c760`); lookup; if
  `[slot] < 0` then `bzero(slot,200)`.
* `acinfo_get_all` (`80c0c870`): gate 7 or 6; walks all 64 slots, `memset` a 0xd0 record, fills
  it, `copyout(&record, args[1] + n*0xd0, 0xd0)` for each set slot; then `copyout(&n, args[2], 4)`.

The only quirk is that `acinfo_get_all` has no user-provided buffer length, so the caller must
supply `64*0xd0` bytes; that is a user-memory write, not a kernel one. All slot indices are
bounded by 64 and the object layout is exactly 64 × 200. **Gate makes it dead anyway.**

Latent NULL deref worth knowing about: the creator only allocates the 0x3200 slot array when
`[r13+0x50] ≤ 0xffffff` (`80c071c4`). For a larger value it still installs the object with
`obj+0xc0 = 0` (`80c0763d` copies `r15`, which is 0). Any `acinfo_add/delete/get_all` on such an
object faults on `slot_base + idx*200` (a low user-range address, so SMAP/fault → panic). The
three callers are authid-gated, so this is a latent DoS for that process class, not a WebContent
primitive.

### 2.7 `workspace_ctrl` 722 — `0xffffffff8085bbd0`

```
8085bbf8  call 80d2d1c0
8085bbfd  jne 8085bc0e          ; devkit → proceed
8085bc01  call 80d2d1e0
8085bc06  je  8085bc9d          ; retail/testkit → print + return 1
```

then `args[3]==0`, `args[4]==0`, cmd `1..0xd` with exact per-command lengths (plus `0x7fff0001`
which itself needs boot mode 4 at `8085bcd4`). Safely bounded (re-verified in
`audit_sony_buffers.md` §2c0-adjacent). **Dead on retail.**

### 2.8 ksem 407 / 408 / 441 — clean

Object created by `0xffffffff80e6d4b0` (`malloc(0x80)` at `80e6d525`): `+0x00` ref/magic,
`+0x04` u16, `+0x08` uid, `+0x0c` gid, `+0x10` value, `+0x18` lock (0x10 bytes init’d by
`8094a890`), `+0x28` waiters, `+0x2c` flags (`0x1` named/alloc, `0x2` destroyed), `+0x30/+0x40/+0x50`
timespecs, `+0x60` `getnanouptime` scratch. Every access is `≤ +0x6f`.

* `ksem_getvalue` (`80e6d1f0`): `fget(fd, file, rights)` → `file+0x20` (`f_type`) must be 9 →
  `ksem = *file`; if `!(ksem[0x2c] & 2)` then under the global lock `840311f8` read
  `ksem[0x10]` and stamp `ksem+0x30`; drop the **file** reference (`lock xadd [file+0x28],-1`,
  `fdrop` at 1); `copyout(&value, args[1], 4)`. The file reference keeps the ksem alive across
  the copyout; `f_type` prevents type confusion.
* `ksem_destroy` (`80e6d350`): same type check; already-destroyed → drop; if `ksem[0x2c] & 1`
  (named) and `ksem[0x28] == 0` (no waiters) → set destroyed bit, unlock, `kern_sem_unlink`;
  else `EBUSY(0x10)`. Reference dropped exactly once on every path.
* `ksem_timedwait` (`80e6d120`): `copyin(args[1], ts, 0x10)`; only `tv_nsec > 999999999` is
  rejected (`999999999 < local_40; ja`), negative `tv_sec` is not — but `do_sem_wait`
  (`80e6ceb0`) converts to an sbintime and takes the negative branch (`js 80e6d0a2`) to an
  immediate timeout; it never indexes memory with it. The core increments `ksem[0x28]` under the
  lock before sleeping and decrements it after, so `destroy`’s `waiters == 0` test is exact.

No deterministic bug. This matches the earlier lifetime sweep; I re-checked the three handlers
named in the task.

---

## 3. Ranked hypotheses

### H1 — `budget_get` (570) object-path missing upper clamp → kernel stack write (latent)

* **Handler:** `0xffffffff807aff20`; loop `807b0010…807b006e`; array `rbp-0x180…rbp-0x31`;
  canary `rbp-0x30`; `budget_create` cap `807af5d4` (`count ≤ 0xe`).
* **Bug:** object path copies `min(user_count, obj->count)` entries with no `min(…,14)`; the BSS
  path has the clamp (`807b0101`). 15 entries write entry 14 over the canary + saved `rbx/r12`;
  16 reaches the return address (after the canary check would already have fired).
* **Why deterministic:** single-threaded, no race; a single syscall with a 15-entry object.
* **Why it is not a primitive today:** only `budget_create` creates `0x2000` objects, and it
  caps the count at 14 (`807af5d4`), independently of the caller’s credentials; the create call
  itself needs bit-62, and the authid `…0010` check is only a no-op path. The canary check
  (`807b0209` → `809088b0`) fires before the corrupted frames are used, so the realistic outcome
  is a panic.
* **Probe:** P1 (`570, [-2, buf(0x150), &n(14)]`) settles bit-62 and exercises the *clamped* BSS
  path; a created-object test is only meaningful after P1 returns 0, and it cannot reach count 15
  through the public ABI.

### H2 — `apr_ctrl` (704) cmd `0x32` unbounded `M_WAITOK|M_ZERO`

* **Handler:** `0xffffffff8084df60`; `8084e44e` `shl r14,4`; `8084e461` malloc; `8084e78d`
  malloc `N*0x18`; `8084e473` copyin.
* **Bug:** `N = *(u32*)(struct+0x10)` has no upper bound; 0xffffffff → ~4 GiB `copyin` into a
  ~4 GiB zeroed allocation, then a ~96 GiB zeroed allocation plus a 0xffffffff-iteration loop.
* **Why deterministic:** one syscall; allocation is `M_WAITOK|M_ZERO`.
* **Reachability:** bit-62 gate at `8084df88` (`je 8084e026` → return 1).
* **Probe:** P6 (`704, [1, &struct8, 8, 0, 0]`); `1` = bit-62 deny. Do not escalate to a large `N`
  unless the goal is a controlled panic.
* **Value:** OOM/panic only.

### H3 — `dl_get_list` (535) 0x300-module hard panic

* **Handler:** `0xffffffff806fef50`; inner walk `806ff1a0` (`cmp r15,0x300; je`), panic block
  `806ff315` (print, `80a002f0`, `80a00240`, `ud2`).
* **Bug:** the cap is a panic instead of a graceful `ENOMEM`; a process with 769 loader modules
  kills the kernel.
* **Why deterministic:** list walk under the loader `sx`; no race.
* **Reachability:** authid allow-list `80810fb0/fd0/110a0`. Not controllable by a WebContent
  process and the module list is loader-owned, so this is a robustness note, not a probe target.
* **Probe:** P3 (`535, [getpid(), buf, 0x300, &n]`); expect `1`. Even if the gate passed we would
  hit the count check, not the panic, because only a loader-side list of 769 entries triggers it.

### H4 — `apr_wait` (703) global completion-id namespace → cross-request theft

* **Handler:** `0xffffffff8084dbf0` → `0xffffffff8084dc70`; list head at
  `[rip+0x31d8a82]`; compare `8084dd00 cmp [rbx+0x10],ecx`; owner test `8084dd13…8084dd24`;
  copyout `8084de18…8084de35` (`rsi=[rbx]`, `rdi=rbx+8`, `rdx=4` or `8`).
* **Bug:** completion ids are allocated from a **global** appmgr table (`807b7f70`: index =
  bits 20..29 of the id via `bextr ecx,edi,0xa14`, masked to `0x1ff`; bits 30..31 select one of
  three 0x200-slot tables) and `apr_wait` accepts any id. The only “owner” check is
  `node+0x18` (the *currently waiting* thread), which is 0 until someone sleeps. A process that
  guesses/enumerates an id can consume another process’s completion: the 4/8-byte result is
  written to the *submitter’s* stored user pointer (in the caller’s address space) and the node
  is freed, so the real requester’s `apr_wait` later returns 3.
* **Why deterministic:** one syscall per id; no race (global mutex held).
* **Value:** cross-process integrity/DoS; a 4–8 byte write to an address the attacker can map
  but not a kernel write. Reachable only if the appid gate passes.
* **Probe:** P4 (`700, [malloc(0x20), 1, 1, 0, 0, 0]`, `703, [&id, 1]`); `0x2d` closes it. If APR
  works, P5 sweeps ids `0x10…0x1000` and looks for `0` on an id we never submitted.

### H5 — `dl_get_metadata` (604) `size = min(u64, 0xffffffff)`

* **Handler:** `0xffffffff806ffcd0`; clamp `806ffdd0…806ffdd9`; `copyout(data,args[2],size)`
  `806ffed6…806ffedf`.
* **Bug:** a metadata size ≥ 4 GiB truncates to `0xffffffff`, and the user only has to pass
  `buflen == 0xffffffff` to reach the copy; the length is loader-controlled.
* **Why deterministic:** yes, but requires an inconsistent PRX metadata record; not user-writable.
  Gate is the authid allow-list.
* **Probe:** P3 (`604, [getpid(), 0, buf, 0x100, &len]`); expect `1`.

### H6 — `dl_get_info_2` (717) own-pid path

* **Handler:** `0xffffffff806ffbb0`; fallback `806ffc90` (`80d2d230` boot-mode 4) and pid compare
  `806ffca6…806ffcb4`; copyout `806ffb3b` fixed 0xa58 after `memset` at `806ff5f2`.
* **Bug:** none found — the fixed record is fully zeroed and all inner loops are capped. Only a
  reachability note: on a devkit/testkit boot this gives an ungated own-pid `dl_get_info`.
* **Probe:** P3 (`717, [getpid(), 1, 0, out(0xa58)]`); `1` on retail (boot mode ≠ 4).

---

## 4. Probe plan (next free numbers are 216+)

Raw `native_syscall` returns the syscall’s `rax`; the interesting codes here are
`1` = EPERM(authid), `0x4e` (78) = EPERM(bit-62), `0x2d` (45) = ENOSYS/app-gate,
`2` = ENOENT, `3` = ESRCH, `0x16` (22) = EINVAL, `0x10` (16) = EBUSY.

| Probe | Number/args | Positive signal | What it settles |
|---|---|---|---|
| **P1** `budget_get` gate + clamp | `570, [0xfffffffe (-2), buf(0x150), &n]` with `n=14` | `0` + `n==14` + 14×0x18 bytes of the static table ⇒ **bit-62 is set**; `0x4e` ⇒ clear | bit-62 for WebContent; also exercises the BSS path end-to-end (should never panic) |
| **P2** `budget_get_ptype` self path | `610, [0xffffffff]`, then `[getpid()]` | `2` (ENOENT) or `0` with `td_retval` in the stage; never `0x4e` | confirms the only ungated budget call is harmless; sanity for the harness |
| **P3** loader allow-list | `535, [getpid(), buf, 0x300, &n]`; `536, [getpid(), 0, out]`; `604, [getpid(), 0, buf, 0x100, &len]` | all `1` (EPERM) | confirms the authid allow-list; if any returns `0`, the “WebContent authid” assumption is wrong and 536/604 become live (536 would then copy a fixed 0xa58 record) |
| **P4** appid/app-ctx | `700, [malloc(0x20), 1, 1, 0, 0, 0]` (name, arg1, type, async, a4, a5) and `703, [&id, 1]` | `0`/`0x16`/`3` vs `0x2d` (45) | `0x2d` ⇒ appid gate denies; anything else ⇒ APR is reachable, then run P5 |
| **P5** `apr_wait` id sweep | `703, [&id, 1]` for `id = 0x10,0x20,…,0x1000` (one per call, check return) | `0` on an id we did not create ⇒ cross-request completion stolen; `3` = no node; `0x10` = someone is waiting | H4 reachability/impact; non-destructive (ids that miss return 3) |
| **P6** `apr_ctrl`/`workspace` gate | `704, [1, &struct, 8, 0, 0]`; `722, [1, 0, 0, 0, 0]` | `1` (bit-62) / `1` (devkit) | closes 704/722 without ever reaching the `0x32` allocator |
| **P7** ksem sanity | `194, [&fd_out, 0]` (ksem_init returns the fd via copyout), then `407, [fd, &val]`, `408, [fd]`; `441, [fd, &ts]` with `tv_nsec=1000000000` | `0`/`0x16` | confirms the ungated ksem path behaves; no corruption expected |

Do **not** run H2 (`apr_ctrl` cmd `0x32` with large `N`) or H1 (needs a 15-entry budget) on the
console — both are panic/OOM probes with no upside.

If P1 shows bit-62 **is** set for WebContent, the immediate follow-ups are: `571 budget_set(0)`
on a budget id obtained from `609` (or created with `568`), then `570` with `n=14` to confirm the
clamp; `704` with a small `N` to see whether `apr_ctrl` works, and only then consider the OOM
test. Even with bit-62, the budget family has no live corruption path: create clamps the count to
14 regardless of credentials, and the delete-side `+0x44` bug still needs a system-appid kqueue.

---

## 5. What would change the verdict

1. **WebContent `cred+0x60` bit 62 set** (P1). Opens `budget_create/delete/get/set/getid/
   get_ptype_of_budget` and `apr_ctrl`. Budget itself stays bounds-safe (H1 is latent; create
   clamps to 14), but `budget_delete` can free any id in the global table and the known
   kqueue `+0x44` UAF becomes reachable **if** the appid is `0x10300` and the process is over
   256 MiB. `apr_ctrl`: OOM only.
2. **WebContent appid `0x10300`** (P4). Opens `apr_submit/resolve/stat/wait`; H4 (cross-request
   completion theft) becomes live. `apr_resolve`/`apr_stat` themselves stay safe as far as this
   audit can tell; `apr_stat`’s on-media table would be the next thing to fuzz if a writable APR
   container ever appears.
3. **A second creator of type-`0x2000` budget objects** (or a change to `budget_create`’s count
   cap). Turns H1 into a deterministic kernel stack write; the loop and buffer arithmetic are
   already known.
4. **A bug that yields a system-service authid** (`…10003` / `…0006` / `…0007`). Then
   535/536/604/717/718/719/720 open; the acinfo and dl code is bounds-clean, but
   `dl_get_metadata`’s truncation becomes reachable and the acinfo slot machinery is now a
   (correct) 64×200 table. Note that authid `…0010` would *not* open budget create/delete — it is
   the no-op path there.

---

## Appendix — handler / gate address quick reference

```
535 dl_get_list            806fef50   gate 806fef8c.. (80810fb0/fd0/110a0)   cap 806ff1a0 / panic 806ff315
536 dl_get_info            806ff3d0   gate 806ff405.. (same)                 copyout 806ffb3b (0xa58)
604 dl_get_metadata        806ffcd0   gate 806ffd10.. (same)                 clamp 806ffdd0
717 dl_get_info_2          806ffbb0   gate 806ffbd4.. + 806ffc90 (bootmode 4) + pid 806ffca6
568 budget_create          807af590   gate 807af5bd (bit62); authid 10 → fake 0x7fffdead (807af5f1)
569 budget_delete          807afc10   gate 807afc3d (bit62); authid 10 → no-op return 0 (807afc56)
570 budget_get             807aff20   gate 807aff4d (bit62); BSS 807b0101; obj loop 807b0010
571 budget_set             807b0210   gate 807b023d (bit62)
609 budget_getid           807b0810   gate 807b081d (bit62)
610 budget_get_ptype       807b0870   gate 807b089a + self/-1 807b08ac
650 budget_get_ptype_of_b. 807b0970   gate 807b099a (bit62)
700 apr_submit             8084c460   gate 8084c48e (80c06530) + 8084c4a1 (appid) + type 8084c4c6
701 apr_resolve            8084c970   gate 8084c9a6 + 8084c9bf; count 8084ca0a; concat 8084d0b9
702 apr_stat               8084da00   gate 8084da2a + 8084da40; index 8084daa7..8084daf5
703 apr_wait               8084dbf0   gate 8084dc19 + 8084dc2c; list 8084dd00; copyout 8084de18
704 apr_ctrl               8084df60   gate 8084df88 (bit62); cmd 0x32 8084e428..8084e7de
718 acinfo_add             80c0c430   gate 80c0c470 (authid 7) / 80c0c481 (authid 16)
719 acinfo_delete          80c0c710   gate 80c0c743 / 80c0c753; index 80c0c760
720 acinfo_get_all         80c0c870   gate 80c0c8b1 (authid 7) / 80c0c8c2 (authid 6)
722 workspace_ctrl         8085bbd0   gate 8085bbf8 (80d2d1c0) / 8085bc01 (80d2d1e0)
407 ksem_getvalue          80e6d1f0   f_type 80e6d211; destroyed bit ksem+0x2c
408 ksem_destroy           80e6d350   f_type 80e6d365; destroyed bit / +0x28 waiters
441 ksem_timedwait         80e6d120   copyin 80e6d12b; core 80e6ceb0
table 0x838c44d0 (5 × 0x168, 15 × 0x18)   id table 0x838c4bd8
budget_get stack array rbp-0x180..rbp-0x31 (14 × 0x18), canary rbp-0x30
```
