# kqueueex / netcontrol / netgetsockinfo / socketclose — deep refcount + ownership audit

**Image:** `dump/kernel_1400/kernel_1400.elf` (PS5 14.00, Sep 9 2026). Text base
`0xffffffff80210000`, file offset `VA - base + 0x10000`.
**Syscall map:** `dump/sysent_1400.csv`.
**Method:** static only. Every load-bearing instruction below was read with
`objdump -D -b binary -m i386:x86-64 --adjust-vma=VA` on a byte slice cut from the ELF
at the documented file offset, plus capstone for a whole-text RIP-relative xref sweep.
**No hardware was run. No source file was modified; nothing was committed or uploaded.**

Legend: **[C]** confirmed by disassembly; **[H]** hypothesis / needs runtime; **[N]**
confirmed negative (checked and found safe).

---

## 0. TL;DR

1. **[C] `kqueueex` (141) is reference-balanced on every path.** The 875-byte handler
   `0xffffffff8051b4c0..0x8051b82b` takes exactly three references (per-uid
   `kqcnt` +1, `crhold(td_ucred)`, one `falloc` file reference) and every failure
   path releases exactly what it took. The old ≤12.70 `cr_ref` leak is fixed, and I
   found **no new single-call asymmetry** in `copyinstr`, the `finit` path, the app
   object, the per-process `p_fd` TAILQ or the global `bnet_epollinfo` registry.
   The one residual hazard is structural: `kq+0xa8` is a **raw `p_fd *`** and
   `kq+0xf0` a `ucred *`, i.e. process-lifetime pointers stored in a file-lifetime
   object. That only becomes a UAF if the kq `struct file` can outlive the creating
   process — i.e. via cross-process fd passing (§4.2).
2. **[C] `netcontrol` (99): there is no "second command with the Poopsploit bug".**
   Out of the 20 live commands, only three ever take a file reference
   (`0x20000003` register, `0x20000007` unregister, `0x20000024` peer-link). A
   whole-function call-target scan shows **zero** calls to `fget` (`0x80937820`) or
   `_fdrop` (`0x80937700`) in the six other helpers, so none of the `0x1000xxxx` /
   other `0x2000xxxx` commands can double-drop or leak a `struct file *`.
   Register/unregister balance (2 fget refs in, 2 fdrop out) is exact even through
   `dup()` and multiple interface tables. Peer-link takes two fget refs, drops both,
   and the peer pointers it leaves behind are correctly torn down in `soclose`.
3. **[C] The one real memory-safety bug in this family remains the `netcontrol`
   notify path** (`0x20000010`, and 17 other in-kernel call sites including TCP/UDP
   input): `0xffffffff80cf3a70` copies the bare `struct socket *` out of the
   `ifp+0x570` slot under the locks, **drops both locks, then dereferences it with no
   reference held**. Close/unregister on another thread (or the same CPU's packet
   path racing a close) frees the socket in the gap → UAF write to `socket+0x76`,
   `mutex_lock(socket+0xf0)`, and a second UAF through `so_peer` at `+0x448`.
   This is corroborated by the fact that the Oct-2026 build adds an `fhold` here
   (prior report `subagent_netcontrol.md` §3.4); I re-confirmed the 14.00 code has
   no hold of any kind.
4. **[C] `netgetsockinfo` (102) is not a socket-info syscall at all** — it is the
   `bnet_epollinfo` enumerator (`0x80738790 → 0x80aa5950 → 0x80aa4f40`) that walks
   the same global `{pid, kqueue*}` list that `kqueueex` populates. It emits 0xa0-byte
   records containing `name[32]`, `pid`, the kq's **fd number**, and a type byte
   `0x0b`. Integer/size math is exact (count clamped to 0xc40, `n*0xa0` fits), the
   list is serialised by a sleep-flag (`0x83d6dd08`) that close also honours, so this
   is an **info-leak surface only**, gated by `pid == curpid` or privilege.
5. **[C] `socketclose` (114) is a plain close**: inline fd-table removal + fcaps free
   at `0x80938260`, then `closef` at `0x80937c40`. It respects `f_count`, so it cannot
   free a socket that `netcontrol` has pinned, and it adds no new lifetime edge.

Ranked list and probe designs: §4, §5. What is closed vs unknown: §6.

---

## 1. Verified address map

| Object | Address | Notes |
|---|---|---|
| `sys_kqueueex` thunk | `0xffffffff804703b0` | `jmp 0x8051b4c0` |
| **`sys_kqueueex` body** | **`0xffffffff8051b4c0`..`0x8051b82b`** | 0x36b = 875 bytes |
| `sys_kqueue` body | `0xffffffff8051b230` | same prologue minus name copy |
| `kqueue_close` (fo_close) | `0xffffffff8051d5c0` | unregister / TAILQ / seldrain / kqcnt−1 |
| `falloc` | `0xffffffff80938e40` | returns fp in [rbp-0x38], fd in [rbp-0x3c] |
| `finit` | `0xffffffff8093a340` | sets f_data/f_type/f_ops |
| `fdclose` (remove fd **and** drop one file ref) | `0xffffffff80939e60` | drops `[fp+0x28]` at `0x80939fc3` |
| `fdrop` fast path / `_fdrop` | inline `lock xadd [fp+0x28],-1` / `0xffffffff80937700` | |
| `crhold` / `crfree` | `0xffffffff804b3110` / `0xffffffff804b13d0` | |
| `kqcnt` changer (`uidinfo+0x50`) | `0xffffffff806ab320` | strings `"kqcnt"` @`0xffffffff814abcd4`, `"negative %s for uid = %d"` |
| `kqcnt` limit getter | `0xffffffff806aad60` | called as `(td, 13)` |
| `bnet_epollinfo` register / unregister | `0xffffffff80aa4be0` / `0x80aa4d20` | global list `0x83d6dce0` |
| `netgetsockinfo` thunk | `0xffffffff80738790` | narg 4 |
| `netgetsockinfo` body | `0xffffffff80aa5950 → 0x80aa4f40` | mode 1 = kqueue |
| `netcontrol` uap trampoline | `0xffffffff80738670` | `(ifindex, cmd, data, len)` |
| `netcontrol` body | `0xffffffff80cf40a0` | jump tables below |
| netcontrol jump tables | `0x81b14220` (1..0x30), `0x81b142e0` (0x10000002..31), `0x81b143a0` (0x20000002..27) | |
| `ifnet_list_lock` / `ifnet_list` | `0xffffffff837776d8` / `0xffffffff837776e8` | `if_index` = `u16 [ifp+0x5c]` |
| netevent mutex / global slot table | `0xffffffff83f01840` / `0xffffffff83f018e0` | 3×0x20 slots, `+0x14` bit0 = occupied |
| netcontrol register / unregister | `0xffffffff80cf3cc0` / `0x80cf3dc0` | key = `fp->f_data` (socket) |
| netcontrol dequeue | `0xffffffff80cf48e0` | cmd `0x10000002` |
| netcontrol notify | `0xffffffff80cf3a70` | 17 kernel call sites + cmd `0x20000010` |
| netcontrol peer-link | `0xffffffff80738860` | cmd `0x20000024` |
| `soclose` / `sofree` | `0xffffffff80710cc0` / `0xffffffff807107c0` | peer teardown @`0x807108b0` |
| `socreate` (`+0x444=-1`, `+0x448=0`) | `0xffffffff8070fccc` | confirms peer-owner convention |
| `sys_socketclose` thunk / body | `0xffffffff80938490` / `0x80938260` | tail `closef` `0x80937c40` |

---

## 2. `kqueueex` (141) — full path ledger

### 2.1 Gate and user pointers

`syscall(141, name)`, narg = 1. There is **no capability check** in the handler
(correct for a kqueue-create analogue); the only user pointer is `uap[0]`.

| Step | Instruction | Effect |
|---|---|---|
| entry | `0x8051b4c0` | save td/uap |
| p_fd | `0x8051b4ea..4fe` | `[td+8]→proc`, `[proc+0x48]→p_fd` stored `[rbp-0x48]` |
| cred/uidinfo | `0x8051b4ee`, `0x8051b4f9` | `r12=[td+0x140]` (ucred), `r14=[ucred+0x28]` (uidinfo) |
| cap | `0x8051b502` | `806aad60(td,13)` → limit |
| kqcnt +1 | `0x8051b512` | `806ab320(uidinfo,+1,limit)`; 0 ⇒ `ENOMEM` `0x8051b556` |
| falloc | `0x8051b531` | `falloc(td,&fp,&fd,0,7,0)` |
| falloc fail | `0x8051b549` | `kqcnt−1`; return err. **balanced** |
| kq = malloc(0x128,M_ZERO\|M_WAITOK) | `0x8051b560..571` | M_WAITOK cannot fail (no NULL check needed) |
| mtx_init kq+0x18 | `0x8051b592` | |
| list/cred fields | `0x8051b5a5..b63b` | `kq+0x88` empty-list sentinel, `kq+0x118=fd` |
| `crhold` | `0x8051b62c` | `kq+0xf0 = crhold(td_ucred)` |
| state \|= 0x20000 | `0x8051b63b` | `or byte [kq+0xb2],2` |
| `name = uap[0]` | `0x8051b64a` | NULL ⇒ skip copy |
| `copyinstr(name,kq+0xf8,0x1f)` | `0x8051b67f` | **maxlen 0x1f**, field is 0x20 ⇒ 1 byte spare |
| copyinstr error | `0x8051b688..6f8` | `kqcnt−1`, `mtx_destroy`, `crfree(kq->cred)`, `free(kq)`, `fdclose`, `fdrop` |
| register | `0x8051b6fd` | `80aa4be0(td,kq)` → global `bnet_epollinfo` |
| app object | `0x8051b717..773` | optional, gated by `proc+0x5d8 ≥ 0x10000000` + Sony cap |
| p_fd TAILQ insert | `0x8051b77a..7b9` | node `kq+0x28`/`kq+0x30`, head `p_fd+0x60`, lock `p_fd+0x40` |
| `finit(fp,FREAD\|FWRITE,DTYPE=5,kq,&kqueueops)` | `0x8051b7be` | |
| fdrop (falloc caller ref) | `0x8051b7e2..7fc` | `count→1` (fd table) |
| retval | `0x8051b801` | `td_retval[0]=fd` |

### 2.2 Reference ledger

| Reference | Taken at | Released at |
|---|---|---|
| `uip_kqcount +1` | `0x8051b512` | error: `0x8051b549` (falloc fail), `0x8051b697` (copyinstr fail); success: `kqueue_close` `0x8051da3d` |
| `crhold(ucred)` | `0x8051b62c` | error: `0x8051b6a5`; success: `kqueue_close` `0x8051da49` |
| `falloc` file ref | `0x8051b531` | error: `fdclose` `0x8051b6ca` + `fdrop` `0x8051b6d3`; success: `fdrop` `0x8051b7e2` |
| global registry entry (`malloc 0x20`) | `0x8051b6fd` | `kqueue_close` `0x8051d8f3` → `0x80aa4d20` (only after copyinstr succeeded) |
| p_fd TAILQ node | `0x8051b7b9` | `kqueue_close` `0x8051d93e..999` |
| app object `kq+0x120` | `0x8051b773` | `kqueue_close` `0x8051d9a5` (`807af530`) |

**[C] No path takes a reference it does not later release, and no path releases one
twice.** In particular:

* The `copyinstr` fault happens **after** `crhold` and after the one-shot
  `falloc` — the fault path is the complete inverse of the prologue, in order:
  `kqcnt−1`, `mtx_destroy(kq+0x18)`, `crfree(kq->cred)`, `free(kq)`,
  `fdclose(td,fp,fd)`, `fdrop(fp)`. There is no ordering hole: `free(kq)` happens
  after `crfree`/`mtx_destroy`, and `fp`/`kq` are not touched afterwards except the
  independent `fdrop` which uses `fp` only (`0x8051b6d3` reloads `[rbp-0x38]`).
* `fdclose` (`0x80939e60`) **itself drops one file reference** (`0x80939fc3`), so
  the error path releases table-ref + caller-ref = 2. That matches `falloc`
  exactly: the file allocator sets `f_count = 1` (`0x80938fae`), the fd-install
  helper `0x80938cd0` raises it to 2 before publishing the descriptor
  (`lock add [fp+0x28],1` at `0x80938d76`), and a failed install drops it once
  (`0x80938e9e`). So `falloc` returns `f_count = 2` (fd table + caller) and the
  handler's `fdclose`+`fdrop` pair is correct, not a double-drop. This is the same
  convention used by `socket()`, `socketex()`, `kern_open`, `kern_close`, etc.
  (17 other call sites of `0x80939e60` all follow it).
* `name == NULL` skips `copyinstr` entirely and still runs the full success path.
* `M_WAITOK|M_ZERO` (flags `0x102`) kq allocation cannot return NULL; the missing
  NULL test at `0x8051b576` is therefore not reachable. (The registry allocation
  uses `0x101` and *does* test for NULL.)
* `kqueue_close` is the exact inverse of the success path; in particular
  `kq+0xf0` (cred) and `uip_kqcount` are both released once.

### 2.3 Two things that look like bugs but are not

**[N] `falloc` → `finit` window vs. a racing `close(fd)`.** `falloc` installs the fd
before `finit`, so another thread can `close()` it. But `falloc` returns `f_count=2`
(table + caller), so the racing close only drops to 1; the handler's later `finit`
and `fdrop` are safe, and the final `fdrop` invokes `kqueue_close` which unregisters
the kq and frees it. The only observable effect is that the syscall can return an
fd number that a racing thread already closed (fd-number reuse confusion), not a
kernel memory bug. (The same shape exists in `socket()`/`socketex()`.)

**[N] `kqcnt` over/underflow.** `806ab320` does `lock xadd`, compares the *new* value
with the cap, and rolls back if it overshot (`lock sub` at `0x806ab34c`), so the
counter cannot exceed the cap even with concurrent creators. The decrement path
warns on negative but is reachable only if +1/−1 ever disagree; §2.2 shows they do
not.

---

## 3. `netcontrol` (99) — command-by-command

### 3.1 ABI / gate

`syscall(99, ifindex, cmd, data, len)`, narg 4. Trampoline `0x80738670`:
`esi=uap[0]`, `edx=uap[1]`, `rcx=uap[2]`, `r8d=uap[3]`, then `jmp 0x80cf40a0`.

Body gate (`0x80cf40a0`):
* `data == NULL` → all commands return `EINVAL` (`0x80cf411b`).
* `len > 0xa0` (unsigned) → `EINVAL` (`0x80cf40c3`).
* `buf = malloc(0xa0, M_ZERO|M_NOWAIT)` (`0x80cf41e5`).
* `cmd & 0x30000000` → `copyin(data,buf,len)` (`0x80cf422b`).
* `ifindex ≥ 0` → `ifnet_list_lock`, linear scan of `ifnet_list` by
  `u16 ifp+0x5c`, else `ifp = NULL` (`0x80cf40e8..4115`). **An unmatched/non-negative
  ifindex silently becomes the global fallback table** `0x83f018e0`.
* copy-out **only if `(cmd & 0x30000000) != 0x20000000`** (`0x80cf466a`). Therefore
  every `0x2000xxxx` command is copy-in only; `0x1000xxxx` and `1..0x30` copy out.

### 3.2 Live commands and ownership verdict

Slot layout (confirmed from register/notify/dequeue/unregister): 3 slots, stride
0x20, `slot[0]` = u64 event mask (writer: notify, reader: dequeue), `slot[8]` =
`struct socket *`, `slot[0x10]` = u32 fd (metadata only), `slot[0x14]` bit0 =
occupied.

| cmd | handler | min len | takes fd/file ref? | verdict |
|---|---|---|---|---|
| `0x1` | `0x80cf415c` | 0x18 | no | reads `proc+0x580` counters; 24-byte zeroed buffer; safe |
| `0x2` | `0x80cf44dc` | 0x28 | no | copies global 0x40 bytes + inserts a per-pid `{pid}` node (0x18) into `0x83f01868`; no pointer, leak-only |
| `0x14` | `0x80cf4540` | 4 | no | `80e5fa60` → u32 |
| `0x29` | `0x80cf4559` | 0x20 | no | fills 0x0c bytes |
| `0x30` | `0x80cf4599` | 0x50 | no | `copyin` 0x50 then `808a23d0(buf)`; helpers never exceed the 0xa0 buffer |
| `0x10000002` | `0x80cf42ce` → `0x80cf48e0` | 0x20 | **no** | matches slot by stored fd, returns event mask, clears it, writes `socket+0x76=0` **under the locks**; socket pinned by slot ref |
| `0x10000012` | `0x80cf45ef` → `80558fd0` | 0xa0 | no | netevent helper, no fget/fdrop |
| `0x10000025` | `0x80cf45dc` → `805591f0` | 0x20 | no | idem |
| `0x10000026` | `0x80cf45c6` → `80558f10` | 0x88 | no | idem |
| `0x10000027` | `0x80cf43ba` | 0x20 | no | rejects `ifp != NULL` (`EINVAL`) |
| `0x10000028` | `0x80cf4629` → `805592d0` | 0x40 | no | idem |
| `0x10000031` | `0x80cf4605` | 0x10 | no | flag validation + `8040a5f0` |
| `0x20000002` | `0x80cf4261` | 0x28 | no | uid/privilege flags; global 0x28 copy |
| `0x20000003` | `0x80cf4418` → `0x80738c20` | 8 | **yes, fget** | register; see §3.3 |
| `0x20000007` | `0x80cf449d` → `0x80738d10` | 8 | **yes, fget** | unregister; see §3.3 |
| `0x20000010` | `0x80cf4432` → `0x80cf3a70` | 4 | **no** | **UAF**, §4.1 |
| `0x20000012` | `0x80cf4462` → `80557ac0` | 0xa0 | no | netevent helper, no fget/fdrop |
| `0x20000024` | `0x80cf44b7` → `0x80738860` | 0xc | **yes, 2×fget** | peer-link; see §3.4 |
| `0x20000025` | `0x80cf4481` → `80558130` | 0x20 | no | netevent helper |
| `0x20000027` | `0x80cf43ba` | 0x20 | no | same as `0x10000027` |

`cmd` values 3..0x13, 0x15..0x28, 0x2a..0x2f and the vast majority of `0x1000xxxx`
/ `0x2000xxxx` jump to `0x80cf463d` (return the buffer unchanged). The copy-target
of every live command is the fixed 0xa0 kernel buffer, so even a helper that writes
0xa0 cannot exceed the allocation; `copyin`/`copyout` are `len`-bounded with
`len ≤ 0xa0` (negative `len` fails the unsigned `jbe`).

**[C] Whole-function scan:** the ranges of `80558f10`, `80558fd0`, `805591f0`,
`805592d0`, `80558130`, `80557ac0`, `0x80cf48e0` contain **no direct call to**
`fget 0x80937820`, `_fdrop 0x80937700`, `fdclose 0x80939e60`, `falloc 0x80938e40`,
`crhold 0x804b3110` or `crfree 0x804b13d0`. So the "store a `struct file *` and drop
it later on an error path" class is structurally absent from every command except
the three listed.

### 3.3 register / unregister ledger

`register` (`0x80cf3cc0`) matches slots by **socket pointer** (`slot+8 == fp->f_data`),
not by fd. On a free slot it writes `[slot+0x14] |= 1`, `[slot+8]=socket`,
`[slot+0x10]=*user_fd`, `*(socket+0x490)=ifp`. Caller (`0x80738c20`) keeps its
`fget` reference on success; if `*already == 1` it drops it (`0x80738cca..d3`).
`unregister` (`0x80cf3dc0`) matches the same key, `memset(slot,0,0x20)` at
`0x80cf3e40`, returns 0, and drops **nothing**. Caller (`0x80738d10`):
```
fget(fd)                 ; +1
unregister(ifp, socket)  ; clears slot
if (err == 0) fdrop(fp)  ; -1  (the slot's ref from register)
fdrop(fp)                ; -1  (this handler's fget ref)
```
Total on success: +1 then −2 = net −1, exactly cancelling the register fget. On
`ENOENT` only the fget ref is dropped. This is balanced, including:
* `dup(fd)` (two descriptors, one `struct file`): base 2 + slot 1 = 3, fget→4,
  −2 → 2 = the two fd refs. Correct.
* the same fd registered in two *different* tables (e.g. global + `eth0`): each
  table holds its own +1 and each cmd7 releases its own pair. Correct.
* `close(fd)` before cmd7: the slot ref keeps the file alive; cmd7 cannot run
  (`fget` fails) and the slot is stranded (§4.3).

The only things cmd7 can free are (a) the register reference and (b) its own; it can
never drop the fd-table reference. **No double-free.**

### 3.4 peer-link (`0x20000024`, `0x80738860`)

Data `{u32 fd1, u32 fd2, s32 ms}`. Two fgets (`0x807388e7`, `0x8073891c`); on the
second failure it drops the first (`0x8073892c`); on success it links
`S1->peer=S2` (`0x80738999`), `S2->peerfd=fd1` (`0x807389a3`),
`S2->peer=S1` (`0x807389aa`), optionally arms a callout on `S2+0x450`
(`0x80738a0f`), then drops both refs (`0x80738a2f`, `0x80738a46`).

**[N] The peer pointers are correctly torn down on close.** `socreate` initialises
`socket+0x444 = -1` and `socket+0x448 = 0` (`0x8070fccc`), so `+0x444 == -1` marks the
*non-owning* side. `sofree` (`0x807108b0..0x80710920`) drains the owner's callout
(both cases handled by the `cmp [socket+0x444],-1` at `0x807108b0`), clears
`peer->peer` (`0x807108ea`), clears `socket->peer` (`0x807108fc`), then calls
`callout_drain(socket+0x450)` again. Both link orders, self-link (`fd1==fd2`) and
re-link therefore leave no dangling peer. **[H]** The only residual is that the
notify path reads `peer` without taking `0x837c8128`, which is part of §4.1.

---

## 4. Ranked shortlist

### 4.1 **[C] #1 — `netcontrol` notify: `struct socket *` used after both locks are dropped (UAF write, plus peer UAF)**

`0xffffffff80cf3a70` (called by cmd `0x20000010` at `0x80cf47e1`, and by **17
other in-kernel** netevent sites: `0x804b7eb0`, `0x80651b59`, `0x806c36a6`, `0x806c3db5`,
`0x806c58a7`, `0x806c592a`, `0x807a40d2`, `0x80828816`, `0x809a3432`, `0x80a46ace`,
`0x80a46b36`, `0x80a48260`, `0x80bd1b15`, `0x80bd1bd2`, `0x80bd2b32`, `0x80bd2b78`,
`0x80c9675a`, `0x80cf47e1`):

```
80cf3b26  mtx_lock(0xffffffff83f01840)
80cf3b38  rax = [slot]                 ; event mask
80cf3b40  rbx = [slot+8]               ; *** bare struct socket * ***
80cf3b45  [slot] |= r12
80cf3b9f  mtx_unlock(0xffffffff83f01840)
80cf3bc0  if (ifp) ifp_unlock(ifp+0x278)
80cf3bc5  if (rbx == NULL) next
80cf3bce  mov WORD [rbx+0x76], 4       ; <-- unlocked use #1 (write)
80cf3bda  mtx_lock(rbx+0xf0)           ; <-- unlocked use #2 (lock word)
80cf3be1  r13 = [rbx+0x448]            ; <-- so_peer read with no ref/lock
80cf3c40  mov WORD [r13+0x76], 0xa5    ; <-- unlocked use #3 (write)
80cf3c4d  mtx_lock(r13+0xf0)           ; <-- unlocked use #4
```

No `fhold`/`fget`/`refcount_acquire` exists anywhere in this function (checked
whole-function). The slot's `fget` reference *does* pin the file while the slot is
occupied — but the handler has already released the only lock that serialises it
against `cmd 0x20000007` (unregister, same `0x83f01840`). A second thread that closes
the descriptor (`dup` first so cmd7 still has a valid fd) and issues
`netcontrol(ifp,0x20000007,{fd},8)` frees the file and socket inside the notify
window. The `so_peer` half is *more* exposed: `so_peer` holds no reference at all,
so a plain `close(fd2)` of the peer frees `r13` even if the slot socket stays alive.

**Why this is the top candidate:** it is a socket-zone UAF with attacker-influenced
reclaim. The freed object is exactly `sizeof(struct socket)` from the socket zone; a
replacement socket's `+0x448` is attacker-settable via `0x20000024`, and a
replacement socket can be linked to a chosen target socket, turning the fixed
`0xa5` write at `peer+0x76` and the `mutex_lock(peer+0xf0)` into corruption of a
chosen kernel socket's state word / mutex. And it is the one spot the Oct-2026
build patched with an `fhold`, i.e. Sony agrees it was a bug.

**Why it is hard:** window is small — the unlocked region before the first write is
only `mtx_unlock`, `ifp_unlock`, `test`, `je`, `mov`. It is a race, not single-call;
it needs ≥2 cores and either two threads or packet-driven notification.

### 4.2 **[C]** #2 — `kqueueex`: `kq+0xa8` (raw `p_fd *`) can outlive the creating process via fd passing

`kqueueex` stores a **raw `struct filedesc *`** in the kq object
(`0x8051b625`: `mov [kq+0xa8], p_fd`) and a raw `ucred *` in `kq+0xf0`
(`0x8051b634`). Both are process-lifetime, not file-lifetime. `kqueue_close`
(`0x8051d5c0`) unconditionally trusts them:

```
8051d8fb  r12 = [kq+0xa8]              ; p_fd
8051d902  [kq+0xa8] = 0
8051d90d  r13 = [r12+0x58]             ; lock-owner word
8051d93e  unlink kq+0x28 from [p_fd+0x60] TAILQ
8051d9e4  mtx_destroy(kq+0x18)
8051da3d  kqcnt-- via [kq->cred+0x28]
8051da49  crfree(kq->cred)
8051da58  free(kq)
```

The kq is a `struct file` (`f_type=DTYPE_KQUEUE`), and `SCM_RIGHTS` fd passing is
implemented in this image (`unp_internalize`/`unp_externalize` are present and the
sandbox can use `AF_UNIX`). If a `kqueueex` fd is passed to **another process**,
that process can hold the last reference while the creator exits. The later close
then runs `kqueue_close` with a **freed `p_fd`**: `mtx_lock`/unlink write into
freed `struct filedesc` memory (the cred itself is safe because `kq->cred` is a
real reference). This is a clean cross-process lifetime violation, not a refcount
arithmetic bug, and it does not show up in any single-call audit of the handler.

Reachability is the open question (§6): it needs (a) a real cross-process fd
transfer and (b) the receiver to close after the sender exits. `fork`/`rfork` are
blocked; whether the sandbox allows a named `AF_UNIX` connection to another
process/daemon is unproven.

### 4.3 **[C]** #3 — `netcontrol` slot pinning: deterministic reference leak + global-table lockout

Confirmed by inspection of `register`/`unregister` and the absence of any
close-time hook: nothing releases a slot when the registered fd is closed.
`cmd 0x20000007` needs `fget(fd)` to succeed, so after `close(fd)` the slot can
never be cleared. Consequences:

* Three `close()`-ed sockets registered with a **negative ifindex** permanently
  occupy the *global* table `0x83f018e0`. After that, **every** subsequent
  `netcontrol(ifindex<0, 0x20000003, …)` on the system returns `5` (ENOENT)
  forever. This is a stable DoS, not a crash.
* Each such registration also pins one `struct file` + `struct socket`
  (`f_count` never reaches 0, `sofree` never runs). This is a small, bounded leak
  (3 per table; tables = interfaces + 1).
* The pinned slot is still a *handle* to the unreachable socket: `cmd 0x10000002`
  matches by the stored fd number (`slot+0x10`), so after fd-number reuse the
  dequeue path still writes `socket+0x76=0` on the pinned socket. Harmless alone;
  it is the "keep a live unreachable socket in the table" ingredient that makes
  the #1 race easy to keep firing.
* The only other slot-clearing helper, `0x80cf3e90`, is reached only from
  `0x80969db7` when `socket+0x76 == 0xf1` (socket already dying); the slot's file
  reference prevents the socket from ever reaching that state while the slot is
  occupied, so it cannot rescue a stranded slot.

Not memory corruption by itself; rank #3 because it is deterministic and it is the
enabling side condition for #1.

---

## 5. Hardware probe designs (for later; not run here)

### 5.1 Probe A — notify UAF (#1)

**Setup (single process, 4 threads).**
```
fdA = socket(AF_INET, SOCK_STREAM, 0);
fdA2 = dup(fdA);                                  // same struct file, 2 fds
fdB = socket(AF_INET, SOCK_STREAM, 0);            // peer, not registered
ifx = <real if_index>;                            // netgetiflist(125) or 1/2
netcontrol(ifx, 0x20000003, {u32 fdA,0}, 8);      // slot: socket A
netcontrol(ifx, 0x20000024, {u32 fdA,u32 fdB,-1}, 12);  // A<->B, no timer
```
`data` for register/unregister = `{ int fd; u32 pad; }`, 8 bytes.
`data` for peer-link = `{ int fd1; int fd2; int ms; }`, 12 bytes (`ms<0` disables
the callout, keeping the race purely about `+0x76`).

**Racer thread (tight loop, one per core):**
```
close(fdA);                    // 3 -> 2
netcontrol(ifx,0x20000007,{fdA2,0},8);   // fget->3, unreg, -2 -> 1
close(fdA2);                   // -> 0, sofree(A), A page freed
fdA = socket(...); dup(...);   // reclaim the socket-zone slot
netcontrol(ifx,0x20000003,{fdA,0},8);    // re-arm for next iteration
```
**Trigger threads:** loop `netcontrol(ifx, 0x20000010, {0}, 4)`; `ifp` must be
non-NULL (handler returns 5 for the global table). Because 18 packet-path sites
also call the notifier, additionally drive traffic to the registered socket
(connect/send to its own loopback address) so the unlocked use fires from the
network stack.

**Expected signal.**
* Clean UAF hit: kernel page fault writing `[rax+0x76]` with `rax` = a freed or
  recycled socket address, or a hang/spin in `mtx_lock` on `socket+0xf0` when the
  reclaimed object's lock word is not a valid mutex. A recycled socket usually just
  takes the `4`/`0xa5` writes silently (data-only corruption).
* Best confirmation: panic PC in `0x80cf3bce` or `0x80cf3c40`; a
  `spin lock 0x… already locked` / `mtx_lock` assertion; or (data-only) corruption
  of `socket->so_state` (`+0x76`) observable via `getsockopt`/`ioctl` on a
  reclaimed socket.
* Estimated hit rate: low per iteration (window ~10 instructions). Plan ≥1e7
  iterations on 4 threads first; record whether the box panics or survives.

### 5.2 Probe B — cross-process `kqueueex` p_fd UAF (#2)

**Precondition test (cheap, do this first):** determine whether uid 1/WebContent
can hand an fd to a *different* process.
```
socketpair(AF_UNIX, SOCK_STREAM, 0, sv);        // control: intra-process only
// sendmsg(sv[0], SCM_RIGHTS, fd) + recvmsg(sv[1]) in a helper thread proves
// SCM_RIGHTS decoding only.
// Real test: connect() to a named AF_UNIX / Sony IPC endpoint owned by another
// process and pass a harmless fd. If every documented/observed endpoint rejects
// or strips SCM_RIGHTS, this probe is dead and #2 is closed as unreachable.
```
**If fd passing works:**
```
K = kqueueex("uaf-probe");          // syscall(141, name) -> fd K
pass K to process B over the connected socket; B does not close it
B: recvmsg -> K' (same struct file)
A: exit / close(K)                  // B is now the last reference
B: close(K')                        // kqueue_close uses kq->a8 = A's freed p_fd
```
**Struct/offset facts to assert in the crash dump:** `kq+0xa8` = `p_fd`,
`kq+0x118` = fd, `kq+0xf8` = name, `kq+0xf0` = ucred, `kq+0x28/0x30` = TAILQ node.
**Expected signal:** panic in `mtx_lock(p_fd+0x40)` / write to `p_fd+0x60`/`+0x68`
with `p_fd` pointing into a freed `filedesc` (slab poison / different process's
data), or a silent list unlink of `kq+0x28` through freed memory. If the address
is reused by a new process's `filedesc`, this becomes cross-process list
corruption rather than an immediate panic — the more interesting outcome.

### 5.3 Probe C — slot pinning / global lockout (#3)

Deterministic, no race:
```
for i in 0..2: fd[i]=socket(AF_INET,SOCK_STREAM,0); netcontrol(-1,3,{fd[i],0},8);
for i in 0..2: close(fd[i]);
rc = netcontrol(-1, 3, {new_fd,0}, 8);   // expect rc == 5 (ENOENT) forever
```
**Expected signal:** `rc == 5` on every later `ifindex<0` register; sockets are
never freed (observable indirectly: `kern.file`/socket count via `netgetsockinfo`
does *not* expose them, but `kern.ipc.maxsockets`-adjacent counters or repeated
probe with a 4th interface table show the same behaviour). Negative result to watch
for: if the 4th register succeeds, the table was cleared somewhere I did not find
(re-open §3.3).

### 5.4 Probe D (informational) — `netgetsockinfo` cross-process metadata

`syscall(102, pid, buf, count, flags)` with `count ≥ 1` emits 0xa0-byte records:
```
+0x00 name[32]     (from kq+0xf8, NUL-padded)
+0x20 u32 pid
+0x24 u32 fd       (the kq fd in the *creating* process)
+0x28 u8  type = 0x0b
+0x44 u32 2
+0x48 u32 flags
```
Call it for your own pid after `kqueueex("x")` (expect one record, fd matches), then
for pid 1 / a daemon pid and for a bogus pid. Expect `pid==curpid`-only entries for
unprivileged callers (gate at `0x80aa572a`: `cmp entry_pid, curpid` / `p_cansee`).
If a foreign pid returns records from uid 1, that is a cross-process metadata leak
(no kernel pointers, no R/W) — report separately, do not chase as corruption.

---

## 6. Closed vs unknown

### Closed **[C]/[N]**
* `kqueueex` copyinstr error path: `crfree` + `kqcnt−1` + `free` + `fdclose` +
  `fdrop` are all present and ordered; **old P2JB `cr_ref` leak is fixed**, and no
  new single-call asymmetry exists in the handler (all 6 references accounted for).
* `kqueueex` success path vs `kqueue_close`: exact inverse (kqcnt, cred, registry,
  p_fd TAILQ, app object, file ref).
* `netcontrol` register/unregister: 2 refs in / 2 refs out on success, 1/1 on
  error, correct under `dup`, multiple interface tables, and `close()` ordering.
* `netcontrol` peer-link: 2 fgets / 2 fdrops, and `socreate`/`sofree` implement a
  consistent "callout owner" convention (`socket+0x444==-1` marks the non-owner);
  both peers' back-pointers and the callout are torn down on either close order.
* `netcontrol` commands other than 3/7/0x24: **no file/ucred references at all**
  (whole-function call-target scan), so no second double-fdrop can exist in this
  handler.
* `netcontrol` buffer handling: single 0xa0 `M_ZERO` allocation, unsigned
  `len ≤ 0xa0`, copyin/copyout bounded by `len`; no size overflow in the
  `0x1000xxxx` handlers.
* `netgetsockinfo`: count clamped to 0xc40, allocation `count*0xa0`,
  `n ≤ count`, `n*0xa0` cannot overflow; record writes stay inside 0xa0; the
  global list is serialised by the sleep-flag protocol used by both register,
  unregister and the reader, and `kqueue_close` unregisters before freeing, so the
  reader cannot see a freed kq.
* `socketclose`: inline fd-table remove + fcaps free then `closef`; respects
  `f_count`; cannot free a pinned socket; no extra reference.

### Unknown / needs runtime **[H]**
1. **Notify race hit rate and reclaim behaviour** (#1). Static proves the unlocked
   use; only hardware can tell whether the window is reachable in practice and
   whether the socket zone reclaim is controllable enough for `so_peer` to become a
   useful target.
2. **Cross-process fd passing reachability** (#2). Whether a uid-1 WebContent can
   deliver `SCM_RIGHTS` to another process is not proven from static analysis. If
   not, #2 is dead on this target (it still matters for any two-process setup).
3. **`ifnet` destruction vs `socket+0x490`.** Register writes a raw `ifp *` into
   `socket+0x490`; the only reader is `0x80cf3e90` (called from `0x80969db7` when
   `socket+0x76==0xf1`), which locks `ifp+0x278` and clears the slot. If an
   unprivileged path can destroy a non-cloned ifnet while such a socket exists,
   this is another UAF; no such path was found from WebContent (no ifconfig /
   interface-clone syscall in the reachable set). Not re-litigated further.
4. **`0x20000010` event value / `ifp+0x9f` type gate** (`4` if type==2 else `8`) is
   recorded but its semantic (which netevent class fires) is not mapped; this only
   affects which slots the notifier treats as armed, not the UAF.
5. **`netgetsockinfo`'s other mode** (`0x80aa4f20`, mode 0, record type/base differs)
   was not fully traced; no sysent entry points at it directly in
   `sysent_1400.csv`, and no live command in `netcontrol` calls it. Unknown caller.

### Explicit non-claims
* No hardware runs were performed; no primitive was demonstrated.
* The Oct-2026 `fhold` diff for #1 is taken from prior work
  (`research/subagent_netcontrol.md` §3.4); I independently confirmed the 14.00
  absence of any hold, not the Oct instruction bytes.
* The per-uid counter is identified as a `uidinfo`-style object from the
  `"kqcnt"` / `"negative %s for uid = %d"` strings and the `uidinfo+0x50`/`+0x60`
  accesses; the exact `td_ucred`↔`cr_ruidinfo` offset chain is inferred, not
  symbol-confirmed.

---

## 7. Repro recipe for the static claims

```
# file offset for a VA in text:
off = VA - 0xffffffff80210000 + 0x10000
dd if=dump/kernel_1400/kernel_1400.elf bs=1 skip=$((off)) count=N \
  | objdump -D -b binary -m i386:x86-64 --adjust-vma=0xVA -M intel -
```
Key slices to re-read:
* `0x8051b4c0` len 0x36b — kqueueex (all six ref sites).
* `0x8051d5c0` len ~0x4c0 — kqueue_close inverse.
* `0x80cf40a0` len 0x6c0 — netcontrol switch; jump tables at the three addresses
  in §1 (each entry is `movsxd rax,[rcx+idx*4]; add rax,rcx; jmp rax`).
* `0x80cf3a70` len 0x24b — notify UAF (`0x80cf3bce`, `0x80cf3be1`, `0x80cf3c40`).
* `0x80cf3cc0` / `0x80cf3dc0` / `0x80738c20` / `0x80738d10` — register/unregister.
* `0x80738860` — peer-link; `0x8070fccc` — socreate peer init; `0x807108b0` —
  sofree peer/callout teardown.
* `0x80aa4f40` len ~0xa60 — netgetsockinfo body; records at `0x80aa57b7`/`0x80aa57dd`.
* `0x80938260` / `0x80937c40` / `0x80939e60` — socketclose / closef / fdclose.
