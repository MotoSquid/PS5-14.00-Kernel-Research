# shm/ksem prefix reachability — can `strlen(*(cred+0x30)+0x220) >= 0x400`?

**Date:** 2026-12-06
**Target:** `dump/kernel_1400/kernel_1400.elf` (retail 14.00, unslid, `TEXT_BASE 0xffffffff80210000`;
file offset = `VA - 0xffffffff80200000`).
**Scope:** static, read-only. No hardware, no commits. Cross-checked against
`research/subagent_sony_syscall_audit.md`, `research/subagent_vfs_ipc_hunt.md` §3.3,
`research/subagent_jail_consumers.md` §1.3, `research/unaudited_surface.md`, and
`research/hardware_results.md` (2026-12-01 entry).

---

## Verdict — **CLOSED**

The `0x400 - strlen(prefix)` underflow is a real code defect, but **the wrap is not reachable**:

* `*(cred+0x30)+0x220` is an inline `char[MAXPATHLEN]` = `char[0x400]` (the jail/prison `pr_path`
  field). The next field (`pr_hostname`, `char[0x100]`) starts at `+0x620`; both are independently
  copied by `0x80e132f0` (`strlcpy(...,+0x220,0x400)` then `strlcpy(...,+0x620,0x100)`).
* **No instruction in the 47.6 MB image writes a string to `+0x220`.** All `+0x220` accesses on the
  prison-shaped object are reads. The only value that exists in the image is the static `prison0`
  path at `0xffffffff82e37200`, which is `"/\0"` (length 1).
* The only writers of `cred+0x30` are `crcopy` (inherits the pointer and takes a ref) and the
  fork/clone credential install, which explicitly sets it to `prison0` (`0xffffffff82e36fe0`).
  There is **no `malloc(..., M_PRISON, ...)`** anywhere in the image: the `M_PRISON` malloc type at
  `0xffffffff82e35340` is referenced only by a data table (`0xffffffff8101a710`), not by code.
* Consequence for WebContent: `strcmp(pr_path, "/") == 0` at `0x80a1c1ac` → `je 0x80a1c24f`
  (`xor eax,eax`, `lVar14 = 0`) → `copyinstr(name, buf, 0x400, 0)`. The vulnerable
  `strlcpy`/`0x400 - len` pair is **skipped**.

> Correction to the Rank-1 note: the guard is `strcmp(prefix, "/")`, not `strcmp(prefix, "")`.
> The constant at `0xffffffff814df4ef` is `"/\0"`. This matters: the root prison is precisely the
> case that bypasses the prefix copy.

The defect remains a latent robustness bug if a future image (or an out-of-tree module) ever creates a
prison and fills `pr_path` with an unterminated 0x400-byte blob. It is **not** a WebContent primitive
on 14.00.

---

## 1. Credential and prison layout (PROVEN)

### 1.1 `cred+0x30` is the jail/prison object

| fact | address | instruction / data |
|---|---|---|
| `td->td_ucred` | `td+0x140` | `getuid` `0xffffffff804b0ac0`: `mov rax,[rdi+0x140]` |
| `cred` size | `0x168` | `crcopy` `0x804b32f1`: `mov edi,0x168` |
| `cred+0x30` is refcounted | — | `crfree` `0x804b13d0`: `0x804b1403 mov rdi,[rbx+0x30]` → `0x804b140c call 0x80e122c0` |
| prison refcount / destructor | `+0x14` | `prison_hold` `0x80e12330`: `inc dword [rdi+0x14]`; destructor `0x80e122c0`: `dec dword [rbx+0x14]` |
| `cred+0x30` initialized | — | fork/clone `0x80e260d0`: `0x80e2646d lea rcx,[prison0]`; `0x80e26474 mov [rax+0x30],rcx`; `0x80e26480 call prison_hold` (second site `0x80e26738/3f/4b`) |
| `cred+0x30` inherited | — | `crcopy` `0x804b32e0`: copy `0xdc` bytes from old `cred+4` (`0x804b3337`) then `0x804b3360 mov rdi,[r14+0x30]; call prison_hold` |

So `cred+0x30` is `cr_prison` (a Sony-named "sceSbj", shape-identical to FreeBSD `struct prison`).

### 1.2 Prison object layout (offsets observed in `0x80e12d..0x80e14`)

| offset | field | evidence |
|---:|---|---|
| `+0x10` | prison id (int) | `0x80e1223f` compare in `prison_find` |
| `+0x14` | `pr_ref` | `prison_hold` `0x80e1234c` |
| `+0x18` | `pr_uref` | `0x80e1238c` / `0x80e126...` |
| `+0x1c` | `pr_flags` | `0x80e122aa`, `0x80e12431`, `0x80e128a6` |
| `+0x58` | lock | `0x80e122ca`, every helper |
| `+0x60` | deferred-release object (task queue entry) | destructor `0x80e1230b add rbx,0x60`; queued to the pool at `0xffffffff83783968` |
| `+0xb0` | root/vnode pointer (its `+0x18` compared to a vnode) | `0x80e12eca`, `0x80e12f96`, `0x80e13049` |
| `+0xf8` | flag byte | `0x80e12ddc`, `0x80e13143` |
| `+0x100` | mode int (0 = root/unrestricted, 1, 2 = restricted) | `0x80e12ec0`, `0x80e12f87`, `0x80e1314c` |
| **`+0x220`** | **`pr_path` inline `char[MAXPATHLEN]` = `char[0x400]`** | readers below |
| **`+0x620`** | **`pr_hostname` inline `char[0x100]`** | `0x80e12e85 add r15,0x620; strlcpy(...,0x100)`; `0x80e13549 lea rsi,[r13+0x620]; mov edx,0x100` |

The field extent is **fixed by adjacency and sizes**, not inferred:
`0x80e132f0` copies `src+0x220` with size `0x400` at `0x80e13530..0x80e13540`, then immediately
copies `src+0x620` with size `0x100` at `0x80e13545..0x80e13555`. Therefore `pr_path` spans
`0x220..0x61f`, exactly 0x400 bytes, and `pr_hostname` begins at `0x620`.

`prison0` (the static template) is at `0xffffffff82e36fe0`; its data:

```
+0x14  01 00 00 00 01 00 00 00   pr_ref=1, pr_uref=1
+0x100 00 00 00 00               mode=0 (unrestricted / root)
+0x220 -> 0xffffffff82e37200    "/\0"
+0x620  00 ...                   pr_hostname = ""
```

---

## 2. Every writer (PROVEN, by exhaustive scan)

### 2.1 Writers of `cred+0x30`

Only two sites exist:

1. **fork/clone credential install** `0x80e260d0`
   * `0x80e2646d lea rcx,[rip+0x2010b6c]` → `0xffffffff82e36fe0` (`prison0`)
   * `0x80e26474 mov [rax+0x30], rcx`  (rax = `crget()` result)
   * `0x80e26480 call 0x80e12330` (`prison_hold`)
   * same at `0x80e26738` / `0x80e2673f` / `0x80e2674b`.
2. **`crcopy`** `0x804b32e0`
   * `0x804b3320 mov edx,0xdc`; `0x804b3337` copies old `cred+4..+0xdf` (includes `+0x30`);
   * `0x804b3360 mov rdi,[r14+0x30]; 0x804b3364 call prison_hold`.

No syscall sets it to a new object. `setuid`/`seteuid` go through `crcopy` and modify only the uid
fields.

### 2.2 Writers of `prison+0x220`

**None.** A full-image scan for the 4-byte displacement `0x220` (all encodings, then disassembly
around every hit) yields these accesses on the prison object — all reads:

```
0x80e12ee3  add rbx,0x220            ; strcmp(rbx,"/"); strlen(rbx)         (FUN_80e12eb0)
0x80e12fb2  lea r13,[r14+0x220]      ; strcmp/strlen                       (FUN_80e12f60)
0x80e13056  add r14,0x220            ; strcmp/strlen                       (FUN_80e12f60)
0x80e13358  lea rdx,[r14+0x220]      ; saved source for the 0x400 copy
0x80e13500  lea rbx,[r13+0x220]      ; saved source
0x80e13530  lea rsi,[r13+0x220]      ; strlcpy(dst, src, 0x400)            (FUN_80e132f0)
0x80a1c1a5  add r13,[rax+0x30]       ; r13=0x220; shm_open prefix
0x80a1c5a7  add r13,[rax+0x30]       ; shm_unlink prefix
0x80e6c927  add r13,[rax+0x30]       ; ksem_open prefix
0x80e6d9d6  add r15,[rax+0x30]       ; ksem family prefix
```

The other `+0x220` stores in the image belong to unrelated structures (e.g. `0x8052485f`,
`0x80b8b070`, `0x80de00e1`) and are not reachable from `cred+0x30`.

The `+0x620` field is likewise only read (`0x80e12e85`, `0x80e13549`); no writer.

### 2.3 No prison allocation exists

* `M_PRISON` malloc type: struct at `0xffffffff82e35340`, `ks_shortdesc = "prison"` (string at
  `0xffffffff81544b1f`).
* The 8-byte address `0xffffffff82e35340` occurs exactly once in the image, at
  `0xffffffff8101a710` (a data/registry table). There is **no** code `lea rsi,[rip+...]`,
  `movabs`, or other reference to `M_PRISON`.
* No `uma_zcreate("prison", ...)`: the string `"prison"` is only referenced from `.data`
  (`0xffffffff80f6fd08` / the malloc-type table), never `lea`'d by code.
* The only statically initialized prison-shaped template with a non-zero refcount is `prison0`
  (scan of the data segment for `+0x14==1, +0x18==1` and a `'/'` string at `+0x220` returns only
  `0xffffffff82e36fe0`).

Therefore every credential's `cr_prison` is `prison0`, and `pr_path` is the static `"/\0"`.

> The earlier subagent note ("bounded ~48 bytes") came from `FUN_808118f0`, a generic path classifier
> whose only caller is `0x8049a6a0` (a path utility, not the prison code). It is not the source of
> `cred+0x30+0x220`. The actual reachable value is the even shorter `"/"`.

---

## 3. Reachable length for WebContent (PROVEN)

`shm_open` `0x80a1c0d0`:

```
0x80a1c191  mov rax,[rbx+0x140]        ; cred
0x80a1c198  mov r13d,0x220
0x80a1c1a5  add r13,[rax+0x30]         ; r13 = cred->pr_prison->pr_path
0x80a1c1ac  call 0x804736f0            ; strcmp(pr_path, "/")
0x80a1c1b3  je  0x80a1c24f             ; "/" -> eax=0, skip strlcpy
...
0x80a1c1c4  call 0x80b663f0            ; (not taken) strlcpy(buf, pr_path, 0x400)
0x80a1c24f  xor eax,eax
0x80a1c251  mov [rbp-0x48],r15         ; buf
0x80a1c255  lea r13,[r15+rax]          ; buf + 0
0x80a1c259  mov r15d,0x400
0x80a1c271  sub r15,rax                ; 0x400 - 0 = 0x400
0x80a1c284  call 0x80461530            ; copyinstr(name, buf, 0x400, 0)
```

`shm_unlink` `0x80a1c560` (`0x80a1c593..0x80a1c5f8`), `ksem_open` `0x80e6c8b0`
(`0x80e6c913..0x80e6c978`) and `ksem_unlink` are identical. `physhm_open`/`physhm_unlink`
(629/630) have no prefix at all.

Result:
* For `prison0`: `strlen = 1`, branch taken, `copyinstr` max = `0x400`. **No underflow.**
* Even if a hypothetical non-root prison existed, `pr_path` is a `char[0x400]` and every copy *into*
  it would have to be found in the image; none exists. A `strlcpy(dst, src, 0x400)` would guarantee
  `strlen <= 0x3ff`; only a raw non-terminating `memcpy` of 0x400 bytes could defeat this, and no
  such writer exists.
* Non-termination is therefore also unreachable: the only value is the statically NUL-terminated
  `"/"`.

**Max reachable `strlen` for a WebContent credential: 1 byte.**

---

## 4. PROVEN vs INFERRED

| claim | status |
|---|---|
| `cred+0x30` is a refcounted prison/jail object; `crfree`/`crcopy` hold it | **PROVEN** (`0x804b13d0`, `0x804b32e0`) |
| `+0x220` is `char[0x400]` (`MAXPATHLEN`), `+0x620` is `char[0x100]` (`pr_hostname`) | **PROVEN** (adjacency; `0x80e13530..0x80e13555`) |
| `prison0->pr_path == "/"` statically | **PROVEN** (`0xffffffff82e36fe0+0x220 -> 0xffffffff82e37200`) |
| No code writes `prison+0x220` | **PROVEN** (full-image displacement scan; all hits are reads) |
| No `malloc(...,M_PRISON,...)` / `uma_zcreate("prison")` | **PROVEN** (single data reference to `M_PRISON`; no code ref to the `"prison"` string) |
| Only `cred+0x30` writers are fork/clone (`=prison0`) and `crcopy` (inherit) | **PROVEN** (only sites) |
| WebContent's cred therefore has `pr_path == "/"` and skips the prefix copy | **PROVEN** by the above exhaustion; no alternate assignment exists in the image |
| A future image/module could set a >0x3ff `pr_path` | **INFERRED risk only**; would still require a non-terminating writer to wrap |

---

## 5. Probe (optional confirmation) and the next surface

Because the lane is closed statically, a hardware probe is not required to keep exploit work off it.
If a one-boot confirmation is wanted, it is safe:

1. **Read the prefix indirectly.** Call `shm_open("/probe", O_CREAT|O_RDWR, 0666)` (482) from
   WebContent and force the policy denial (a name not under `/SceWebCore/`). The denial logger
   `0xffffffff80a1bf30` prints the constructed buffer at `0x80a1c31b`. Expected: `"/probe"` (root
   prison, no prefix). A jail prefix would show up before `/probe`.
2. **Length ladder (tests only the copyinstr bound).** Pass a 0x400- and a 0x500-byte name. With
   `len=0` the correct code returns `ENAMETOOLONG` (`errno 63`) at the `copyinstr` bound; any
   success or panic would be a positive signal. With `pr_path="/"`, the max copy is exactly 0x400,
   so panic risk is essentially zero.
3. **Reachability caveat.** No probe file exists for 482/483; if the per-number sandbox filter denies
   the syscall before the handler, nothing happens. That does not change the static conclusion.

**Single next unaudited surface (from `research/unaudited_surface.md`):**
`ipmimgr_call` (622, handler `0xffffffff809eb760`, 6 user args). `research/subagent_length_surfaces.md`
finds the wrapper safe but explicitly leaves **~50 RPC backends un-audited**; it is the remaining P3
surface in that list that has no dedicated report (`cffmgr_call` is safe + `cap_check(0x2b3)`;
`set_uevt` is a dead stub).

---

## 6. Address appendix

| item | address |
|---|---|
| `shm_open` / `shm_unlink` | `0xffffffff80a1c0d0` / `0xffffffff80a1c560` |
| `ksem_open` / `ksem_unlink` | `0xffffffff80e6c8b0` / `0xffffffff80e6c8e0` |
| `physhm_open` / `physhm_unlink` (no prefix) | `0xffffffff80b2b130` / `0xffffffff80b2b760` |
| `strlcpy` helper (returns `strlen(src)`) | `0xffffffff80b663f0` |
| `copyinstr` | `0xffffffff80461530` |
| `strcmp` helper | `0xffffffff804736f0` |
| `"/"` literal | `0xffffffff814df4ef` (`2f 00 ...`) |
| `shm_open` prefix / guard / copyinstr | `0x80a1c1a5` / `0x80a1c1ac..0x80a1c1b3` / `0x80a1c284` |
| `prison0` | `0xffffffff82e36fe0`; path `0xffffffff82e37200` = `"/"` |
| `prison_hold` / destructor | `0xffffffff80e12330` / `0xffffffff80e122c0` |
| `crcopy` / `crfree` | `0xffffffff804b32e0` / `0xffffffff804b13d0` |
| fork/clone cred install | `0xffffffff80e2646d..0x80e26480`, `0xffffffff80e26738..0x80e2674b` |
| field-extent proof (`+0x220` 0x400, `+0x620` 0x100) | `0xffffffff80e13530..0xffffffff80e13555` |
| `M_PRISON` malloc type | `0xffffffff82e35340` (only data ref `0xffffffff8101a710`) |
| denial logger | `0xffffffff80a1bf30` |
