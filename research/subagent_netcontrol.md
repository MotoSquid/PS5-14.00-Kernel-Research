# netcontrol (syscall 99): ABI, the `ifp+0x570` table, and the 14.00 → Oct 27 change

Static analysis only. Inputs: `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026) and
`dump/kernel.elf` (Oct 27 2026). Nothing committed; no project source modified.
Scratch scripts/outputs are under `dump/tmp_netcontrol/`.

**Bottom line.** The prior framing of this delta ("Oct now dedupes two objects
that 14.00 treats as different") is **not** what the code does. The membership
key is the same object in both builds — the `struct socket *` stored in
`file->f_data`. What changed is *what the slot keeps a reference to and who
drops it*:

* 14.00 stores a **bare `struct socket *`** in the slot, keeps a `struct file`
  reference alive on the side, and `cmd 7` drops the **caller's `struct file`**
  twice (slot ref + fget ref).
* Oct stores the **`struct file *`** itself, `cmd 7` drops the **stored file**
  once plus the caller's file once, and — the security-relevant part — the
  **notifier now takes a temporary `fhold` on the stored file** before it uses
  the socket.

The concrete 14.00 defect is therefore **not** a double-`fdrop` on unregister
(that path is refcount-balanced) but a **use-after-free race in the notify path**
(`netcontrol` cmd `0x20000010`, and every kernel netevent caller of the same
notifier): 14.00 copies the socket pointer out of the slot while holding the
locks, **releases both locks, then dereferences the socket with no reference**.
`cmd 7` (+ `close`) can free that socket in the gap. Oct fixes it by holding a
file reference across the unlocked use. That is a real memory-safety primitive
and it is reachable from a plain `socket()` fd. Details and confidence labels
below.

---

## 0. Function map (confirmed)

| Role | 14.00 | Oct 27 |
|---|---|---|
| sysent 99 thunk | `0xffffffff80470810` | `0xffffffff8046dce0` |
| uap trampoline | `0xffffffff80738670` | `0xffffffff80738d00` |
| real handler | `0xffffffff80cf40a0` | `0xffffffff80cf6780` |
| cmd `0x20000003` caller | `0xffffffff80738c20` | `0xffffffff807392b0` |
| fd→file wrapper (type check) | `0xffffffff80738140` | `0xffffffff807387d0` |
| `fget` | `0xffffffff80937820` | `0xffffffff80939230` |
| `fdrop` | `0xffffffff80937700` | `0xffffffff80939110` |
| register (slot fill) | `0xffffffff80cf3cc0` | `0xffffffff80cf62a0` |
| cmd `0x20000007` caller | `0xffffffff80738d10` | `0xffffffff807393a0` |
| unregister (slot clear) | `0xffffffff80cf3dc0` | `0xffffffff80cf63f0` |
| notify (slot walk) | `0xffffffff80cf3a70` | `0xffffffff80cf6000` |
| cmd `0x20000024` (peer link) | `0xffffffff80738860` | (unchanged family) |

The handler body is instruction-for-instruction equivalent between the two
builds (length checks, switch, copyin/copyout logic) — only the three netevent
helpers above differ. `sysent` narg = 4 in both.

---

## 1. `netcontrol` ABI

### 1.1 Entry and arguments (confirmed)

`0xffffffff80738670` is the uap trampoline:

```
mov  eax, dword ptr [rsi]        ; uap[0]
mov  edx, dword ptr [rsi + 8]    ; uap[1]
mov  rcx, qword ptr [rsi + 0x10] ; uap[2]
mov  r8d, dword ptr [rsi + 0x18] ; uap[3]
jmp  0xffffffff80cf40a0
```

So the userland signature is

```c
int netcontrol(int ifindex, int cmd, void *data, unsigned len);
```

with `ifindex`/`cmd`/`len` as **32-bit** values (`cmd` is zero-extended into
`rdx`; the handler compares it as `uint`) and `data` a user pointer.

Handler preamble (`0xffffffff80cf40a0`) — confirmed:

* `data == NULL` → `puVar6 = NULL`; the whole command switch is guarded by
  `if (puVar6 != NULL)`, so it returns `EINVAL (0x16)` without touching fd/ifp.
* `len > 0xa0` → `EINVAL (0x16)` (note: *before* anything else).
* `buf = malloc(0xa0, ..., 0x101)`; failure → `ENOMEM (0xc)`.
* `cmd & 0x30000000` → `copyin(data, buf, len)`.
* copyout happens only when `(cmd & 0x30000000) != 0x20000000`. Because
  `0x20000003` has only bit `0x20000000`, **cmd 3 is copy-in only: no copyout.**
* `cmd` is dispatched by ranges: `1..0x101/0x102`, `0x1000xxxx`,
  `0x2000xxxx`. `0x20000003` and `0x20000007` both require `len > 7`.

Note `0x101` in the `malloc` flags field is M_ZERO by the local convention; the
buffer is therefore zero-initialised before the `copyin`. This matters only for
commands that copy out uninitialised tail bytes; cmd 3 does not.

### 1.2 `ifindex` → `ifnet`, and the NULL/global case (confirmed)

```c
if ((int)ifindex < 0) ifp = NULL;
else {
    lock(&ifnet_list_lock /* 0xffffffff837776d8 */);
    for (ifp = ifnet_list /* 0xffffffff837776e8 */; ifp; ifp = ifp->next)
        if ((u16)ifindex == *(u16 *)((char*)ifp + 0x5c)) break;   /* if_index */
    if (!ifp) ifp = NULL;
    unlock(...);
}
```

* `if_index` is the `u16` at `ifnet+0x5c`.
* **Any** negative or non-matching value yields `ifp == NULL`. There is no
  "invalid ifindex" rejection.
* Per-interface table state lives at `ifp+0x570`; when `ifp == NULL` the
  helpers fall back to a **global** table at `0xffffffff83f018e0` (and a global
  event flag word at `0xffffffff83f018d8`).
* Only cmd `0x20000010` (notify) rejects `ifp == NULL` (`return 5`). cmd
  `0x20000003` and `0x20000007` *accept* NULL and operate on the global table.

Locks: the helpers always take the global mutex `0xffffffff83f01840`
(`FUN_ffffffff806cf300/806cf8a0`); if `ifp != NULL` they additionally take the
`ifnet` address lock at `ifp+0x278` (`FUN_ffffffff809e3b00 / 809e4110`). The
global mutex is the 12.02 "Poopsploit" serialisation fix; it is present in both
builds.

### 1.3 cmd `0x20000003` user data

`len > 7` (i.e. at least 8 bytes) and `len <= 0xa0`. The callee reads exactly
**one** field:

```c
u32 fd = *(u32 *)userdata;    /* +0x00 */
```

`userdata[4..len)` is copied in but **never read** by any of the register,
unregister or notify helpers. The fd is also written into the slot at `+0x10`
as pure metadata — no reader exists in the kernel text (the field is a leftover
from the pre-12.02 code that compared fd *numbers*). Byte `+4..+7` is not a
flags word in 14.00; it is not consulted anywhere.

Practical consequence: the minimum useful buffer is 8 bytes, contents
`{ int fd; u32 unused; }`. The 8-byte requirement is historical, not structural.

### 1.4 fd → file → socket validation (confirmed)

`0xffffffff80738140` (Oct: `0xffffffff807387d0`, identical, mask and message
offsets included):

```c
fdp = td->td_proc->p_fd;                    /* +0x48 from proc */
if (!fdp) return 9;                         /* EBADF */
err = fget(fdp, fd, ..., &fp, 0);           /* FUN_ffffffff80937820 */
if (err) return err;
if (*(u16 *)(fp + 0x20) > 0x12 ||            /* f_type */
   ((0x48004u >> (*(u16 *)(fp + 0x20) & 0x1f)) & 1) == 0) {
        fdrop(fp); return 0x26;               /* ENOTSOCK */
}
if (*(void **)fp == NULL) {                    /* f_data */
        fdrop(fp); if (out_flag) *out_flag = fp->f_flag; return 9;
}
if ((*(u8 *)(*(void **)fp + 0x12) & 8) != 0) { /* socket flag byte */
        fdrop(fp); return 0xa3;
}
*out_file = fp;                                /* reference kept */
return 0;
```

Decoded `struct file` layout (confirmed from `FUN_ffffffff8093a340`, `fget`,
`fdrop` and this check):

| off | field |
|---|---|
| `0x00` | `void *f_data` (for a socket: `struct socket *`) |
| `0x08` | `struct fileops *f_ops` (`fo_close` at `+0x38`) |
| `0x10` | `f_vnode`-class pointer (not used here) |
| `0x18` | `f_cred`-class pointer |
| `0x20` | `u16 f_type` |
| `0x24` | `u32 f_flag` |
| `0x28` | `int f_count` |

Type mask `0x48004` = bits 2, 15, 18:

| f_type | meaning (confirmed) |
|---|---|
| 2 | `DTYPE_SOCKET` — every non-AF_UNIX socket (`socket()` sets 2 for `domain != 1`) |
| 15 (`0xf`) | Sony's AF_UNIX socket type (`socket()`/`socketpair()` set 15 for `domain == 1`) |
| 18 (`0x12`) | Sony `socketex()` type (`socketex` sets `0x12` for the privileged named-socket case) |

No other family in the image creates a file with f_type 2/15/18: of the 20
callers of the f_data/f_type setter `FUN_ffffffff8093a340`, only
`socket`/`socketex`/`socketpair`/`accept` pass 2/15/18; every other caller
passes 1, 3, 4, 5, 8, 9, 0xc, 0xe, 0x10 or 0x11 (all 20 call sites checked).

### 1.5 Does a normal WebContent socket qualify?

* `f_type == 2` → yes for any `AF_INET`/`AF_INET6`/`AF_UNIX`-non-unix socket.
* `f_data != NULL` → yes for a live socket.
* The remaining gate is `(*(u8 *)(socket + 0x12) & 8) == 0`, else errno `0xa3`.

`socket+0x12` is a Sony socket flag byte (bit 1 is cleared by `accept`, bit 2 is
cleared by the peer-link command `0x20000024`, bit 7 is set elsewhere). Bit 3
(0x8) is what cmd 3 rejects. Static evidence for who sets bit 3 is weak (the two
`or byte [x+0x12], 8` sites in the image are in unrelated packet/queue code);
**HYPOTHESIS: a freshly created socket has bit 3 clear** (the pre-12.02
Poopsploit primitive used ordinary sockets). This is exactly the point a
one-call hardware probe should settle (see §6).

Behaviour of a `close(fd)` on such a file (confirmed): `fdrop` calls
`f_ops->fo_close` only when `f_count` hits 0; `soo_close` (`0xffffffff805fcab0`)
does `socket = fp->f_data; fp->f_data = NULL; fp->f_ops = &dead_fileops;
sofree(socket)`. So a socket is freed exactly when the last file reference is
dropped.

---

## 2. The `ifp+0x570` three-slot table

Three slots, stride `0x20`, base `ifp+0x570` (global fallback
`0xffffffff83f018e0`):

| slot | base | `+0x00` | `+0x08` | `+0x10` | `+0x14` |
|---|---|---|---|---|---|
| 0 | `0x570` | `u64 event mask` | pointer | `u32 fd` | `u32 flags`, bit0 = occupied |
| 1 | `0x590` | `u64 event mask` | pointer | `u32 fd` | bit0 |
| 2 | `0x5b0` | `u64 event mask` | pointer | `u32 fd` | bit0 |

* `+0x14` bit 0 is the only occupied bit tested/set (register, unregister,
  notify).
* `+0x00` is a 64-bit event-interest mask. If the slot is already occupied, the
  slot mask is **OR**'ed with the event; it is never cleared by unregister
  (unregister `memset`s the whole 0x20 bytes).
* `+0x08` is the payload: in 14.00 a `struct socket *`; in Oct a
  `struct file *`.
* `+0x10` is the fd passed to cmd 3, stored for information only.
* Slot selection: first free slot in order 0→1→2; if all three are occupied,
  cmd 3 returns `5` (and the caller drops its `fget` reference).

The notifier (`0xffffffff80cf3a70`) walks all three slots. For a non-NULL
payload it does (after dropping the locks — see §3.4):

```
*(u16 *)(socket + 0x76) = 4;                     /* state word, "up" */
peer = *(long *)(socket + 0x448);                /* so_peer (set by cmd 0x24) */
mutex_lock(socket + 0xf0);
if ((*(u16 *)(socket + 0x178) & 0x1bc) == 0) mutex_unlock(socket + 0xf0);
else FUN_ffffffff80b2d650(socket, socket + 0x88);
if (peer && !(*(u8 *)(socket + 0x10) & 1)) {
    *(u16 *)(peer + 0x76) = 0xa5;
    mutex_lock(peer + 0xf0); ... wakeup ...
}
```

Observed `struct socket` offsets (from these paths): `+0x10` flags dword,
`+0x12` flag byte, `+0x76` u16 state/queue word, `+0xf0` mutex, `+0x178` u16
state bits, `+0x440` own fd, `+0x448` `so_peer`, `+0x450` callout,
`+0x490` back-pointer to `ifnet`, `+0x4c0` name[0x20]. `socket+0x490` is
**written by register only and read nowhere in the kernel text** (full-text
displacement scan); it is effectively vestigial.

**Reference/lifetime model (confirmed).** Register keeps the `fget` reference it
took (`f_count` +1 per successful registration). Only cmd `0x20000007` can
release it. Nothing releases it on `close()`; after the fd is closed the slot is
permanently stuck (cmd 7 needs `fget(fd)` to succeed to find the key), pinning
the file and its socket until reboot. With 3 slots per `ifnet` and a *shared*
global table for `ifindex < 0`/non-matching, an unprivileged process can park
three long-lived sockets and make `cmd 3` return `5` forever for everyone using
that table — a small, confirmed DoS/leak; not memory corruption.

---

## 3. 14.00 vs Oct: the exact difference

### 3.1 Register (`0x20000003`)

Both builds do: `fget(fd) → fp`, `key = fp->f_data = S` (socket).

| | 14.00 (`0x80cf3cc0`) | Oct (`0x80cf62a0`) |
|---|---|---|
| slot `+0x08` gets | `S` (socket pointer) | `fp` (file pointer) |
| membership test | `slot[+8] == S` | `*(void**)(slot[+8]) == S` |
| back-pointer write | `*(void**)(S+0x490) = ifp` | `*(void**)(S+0x490) = ifp` (S = `*(void**)fp`) |
| on match (`already`) | `*already = 1`, no store | same |
| on success | caller **keeps** the fget ref | same |

Assembly proof (14.00): caller `mov rdx, [r12]` where `r12 = fget` result, then
`cmp [slot+8], r14` / `mov [slot+8], r14` / `mov [r14+0x490], rbx`.
Oct: caller passes `rsi = fp`; callee `mov r13, [rsi]`,
`mov rdx, [slot+8]; cmp [rdx], r13` / `mov [slot+8], rsi`, `mov [r13+0x490], rbx`.

### 3.2 Unregister (`0x20000007`)

14.00 (`0xffffffff80738d10`):

```
fp = fget(fd);                       /* +1 */
err = unregister(ifp, fp->f_data, userdata);
if (err == 0) fdrop(fp);             /* drop #1: the slot's reference */
fdrop(fp);                           /* drop #2: the fget reference   */
```

Oct (`0xffffffff807393a0` + `0xffffffff80cf63f0`):

```
fp = fget(fd);                       /* +1 */
err = unregister(ifp, fp->f_data, userdata);
/* inside unregister, on match:
 *     f = slot[+8];  memset(slot, 0, 0x20);  ...
 *     fdrop(f);     <-- drops the *stored* file's reference
 */
fdrop(fp);                           /* drop: the fget reference */
```

So: **the total number of drops is the same (2 on success), but 14.00 drops the
caller's file twice, Oct drops one reference on each of the two files.**

`0xffffffff80cf3dc0` (and Oct `0xffffffff80cf63f0`) has exactly one caller —
the cmd `0x20000007` handler — so command 7 is the only way a registration is
ever removed. Commands `0x20000004/05/06/08…0x2000000f` and 15 of the other
`0x2000xxxx` cases are `break`-only no-ops in the handler. Nothing else in the
kernel walks or clears `ifp+0x570` (full-text displacement scan).

### 3.3 What is compared, and what can collide

* Both builds compare the same thing: the **socket object** (`f_data`).
  14.00 compares the stored value to `S`; Oct dereferences the stored file to
  get `S` and compares. There is **no new dedupe**: for any single file the
  decisions are identical.
* The comparison results can only differ if `stored_fp->f_data` changed after
  registration. The only writer of `f_data` is `soo_close`, which runs only when
  `f_count == 0` — which the slot's own reference prevents. So the two builds'
  *membership* behaviour is identical.
* The only way 14.00's double-drop becomes wrong is **two distinct `struct file`
  objects with the same `f_data`**. Then 14.00 drops the caller's file one time
  too many (`f_count` underflow → `fo_close` + free while fds still point at it)
  and leaks the stored file's reference. I could not find any way to build such
  a pair: `dup`/`dup2`/`fork`/`rdup`/SCM_RIGHTS share the *file*; `socket`,
  `socketex`, `socketpair` and `accept` each allocate a fresh socket. So this
  branch is **HYPOTHESIS / probably unreachable**, not the bug being fixed.
  (No slot overwrite, no double registration, no lost reference in the normal
  path: that part is confirmed balanced.)

### 3.4 The reachable bug: notify uses the socket after unlocking it

14.00 notify, disassembly (`0xffffffff80cf3b33` … `0xffffffff80cf3bf4`,
confirmed by objdump, not just the decompiler):

```
call  lock(global_mutex 0x83f01840)
rbx = [slot + 8]                ; socket pointer, copied under the lock
... mask |= event ...
call  unlock(global_mutex)
if (ifp) call unlock(ifp+0x278)
if (rbx != NULL) {
    mov word ptr [rbx + 0x76], 4        ; <-- use after both locks are gone
    r13 = [rbx + 0x448]
    call lock(rbx + 0xf0)               ; <-- mutex op on possibly-freed memory
    ...
}
```

There is **no `fhold`/`fdrop` anywhere in 14.00's notify** (no access to
`+0x28`). Oct's notify (`0xffffffff80cf6000`) does:

```
call lock(global_mutex)
rbx = [slot + 8]                ; struct file *
if (rbx) lock add dword [rbx + 0x28], 1     ; fhold
r13 = [rbx]                                 ; socket, now pinned
... mask |= event ...
call unlock(global_mutex); if (ifp) call unlock(ifp+0x278)
... use r13 (socket) freely ...
lock xadd dword [rbx + 0x28], -1; if (==1) fdrop(rbx)   ; at end of the slot iteration
```

That is the whole point of switching the slot payload from socket to file: the
notifier needs an object it can reference-count. **14.00 has a UAF race;
Oct does not.**

Winning the race (14.00): the freeing sequence is
`cmd 7`'s `fget` (+1) → `unregister` clears the slot → `cmd 7` drops twice;
together with a concurrent `close(fd)` (which drops the descriptor reference
between the `fget` and the drops) `f_count` reaches 0 **inside** `cmd 7`'s second
drop → `soo_close` → `sofree`. A notifier that already copied the socket pointer
and released the locks then writes `[S+0x76]`, locks `S+0xf0`, reads
`S+0x178`/`S+0x448` and may call `FUN_ffffffff80b2d650(S, S+0x88)`. Serialisation
by the locks does not help: the notifier's *read* of the slot is protected, its
*use* of the socket is not.

Effect: a 2-byte write at `S+0x76`, then mutex operations and a call whose first
argument is the stale pointer. If `S` is reallocated (same `struct socket` UMA
zone; the attacker can spray sockets) the second half becomes an
attacker-influenced fake-object operation. Immediately it is a reliable panic
vector; escalation needs heap shaping and a way to widen the gap (the write
happens ~2 instructions after the unlock, so the natural window is small; the
`mutex_lock(S+0xf0)` that follows is the part that can be made to block).

---

## 4. What a minimal sequence looks like

Not an exploit; a description of the state machine.

```
ifidx = <valid if_index>                 /* netgetiflist(125), or brute force 1..N */
s = socket(AF_INET, SOCK_STREAM, 0)      /* f_type 2, f_data = S */
r1 = netcontrol(ifidx, 0x20000003, &s, 8)   /* slot0 = {S, fd=s}; f_count 1 -> 2 */
r2 = netcontrol(ifidx, 0x20000003, &s, 8)   /* "already": fget +1 then dropped; returns 0 */
```

Normal removal (balanced in both builds):

```
r3 = netcontrol(ifidx, 0x20000007, &s, 8)   /* fget +1; clear slot; 2 drops; f_count -> 1 */
close(s)                                    /* file freed, socket closed */
```

14.00 race (3 threads; T1 must pass `fget` before T2's `close`, and T3 must have
copied the slot pointer before T1 clears it):

```
T1: netcontrol(ifidx, 0x20000007, &s, 8)   /* fget(+1), then blocks on the mutex */
T2: close(s)                                /* drops the descriptor ref            */
T3: netcontrol(ifidx, 0x20000010, &dummy, 4)/* lock, copy S, unlock, use S         */
   -> T1's two drops reach f_count 0 while T3 is between "unlock" and "[S+0x76]=4"
```

`dummy` must be a readable 4-byte user buffer (cmd 0x20000010 is copy-in only).

---

## 5. Reachability and gating

* **No credential, authid, capability or capsicum check in the handler.** The
  only "privileged" hook is `if (*(u8*)(td->td_proc + 0xef) & 1) ktrace_log(...)`.
  There is no `priv_check`, no `is_in_sandbox`, no uid test.
* `ifindex` is not validated; cmd 3/7 work with `ifindex = -1` (global table).
  cmd `0x20000010` needs a real `if_index` (returns `5` otherwise).
* WebContent (`uid 1`, sandbox active; `SANDBOX_MAP.md`) can already create
  `AF_INET` sockets (`socket` returns fd 5), `socketpair`s, and call
  `setsockopt`. That is sufficient for everything above **provided syscall 99
  itself is in the WebContent allow-list** — not yet probed. The pre-12.02
  Poopsploit was an unprivileged app (`bnet_netevent_unset_queue` double
  `fdrop`), so syscall 99 is historically open to unprivileged code; whether
  the WebContent filter is narrower than the app filter is the one unknown.
* `netgetiflist` (125) is the intended ifindex oracle. Its wrapper
  (`0xffffffff8088f020`) requires `buf != NULL`, second arg `0` and a size in the
  third; the record builder (`0xffffffff8088e5f0`, 0x1e0-byte records) copies
  `if_index` out of `ifnet+0x5c`. Exact record layout not fully decoded.
  Brute-forcing `ifindex` 1..32 with cmd 0x20000010 (return `0` vs `5`) is a
  cheap alternative and does not touch any registered socket.

---

## 6. Recommended probe (go/no-go)

**GO for the ABI/reachability probe**, on a console you can reboot. It exercises
only the balanced paths:

1. `s = socket(AF_INET, SOCK_STREAM, 0)`.
2. `r = netcontrol(-1, 0x20000003, &s, 8)`.
   * `0` → syscall allowed **and** f_type/f_data/flag-byte checks passed (proves
     the §1.5 bit-3 hypothesis and the global-table path).
   * `9` EBADF, `0x26` ENOTSOCK, `0xa3` socket-flag rejection, `5` table full.
3. Immediately `netcontrol(-1, 0x20000007, &s, 8)`; expect `0` (found/cleared).
   Net refcount change over 2+3 is zero, so this is safe by construction.
4. `netcontrol(idx, 0x20000010, &dummy, 4)` for `idx = 1..32`: `0` identifies a
   valid `if_index` without registering anything (`5` = no such ifp).
5. Optional: a second `cmd 3` with the same fd (expects `0`, no refcount change)
   before step 3.

Value: confirms the entire chain reachable from WebContent in three syscalls,
and gives the ifindex. Do **not** combine steps with `close()`.

**NO-GO for the race probe** (step §4) on the main console right now. It is a
kernel UAF whose expected first outcome is a panic/corruption, not an observable
result; it also needs (a) a recovery path, (b) a socket-zone spray to see what
reoccupies the freed object, and (c) a plan to widen the
unlock→`[S+0x76]=4` window. That is a separate, riskier piece of work.

---

## 7. Open questions

1. `socket+0x12` bit 3 — set by which state? Only a hardware probe (or a much
   wider data-flow pass) can answer. If a fresh WebContent socket has it set,
   cmd 3 returns `0xa3` and the whole lead is dead for WebContent.
2. Is syscall 99 permitted in the WebContent filter? One call settles it.
3. Oct's `fhold` makes the notify safe, but the *slot* still pins a file
   reference forever if the fd is closed. The leak is unchanged in Oct; not a
   memory-safety issue.
4. Adjacent, not fixed by this delta: cmd `0x20000024` (`0xffffffff80738860`)
   links two sockets through `socket+0x448` and arms a callout on
   `socket+0x450`, then drops both `fget` references. **Correction (diff
   follow-up):** `sodealloc` clears the peer (`0x807108ea mov [peer+0x448],0`)
   and stops/drains the callouts before the free, so a quiescent link is safe.
   The reachable UAF is only against an **in-flight** peer use: the wide-window
   case is `0x80715b40` (shutdown/netabort), which captures `+0x448`, drops the
   lock, calls `0x80b2d650`, and only then writes `+0x76`/locks the peer. See
   `research/subagent_netcontrol_siblings.md`.

---

## 8. Corrections to earlier notes

* `research/subagent_kernel_diff.md` §3b.2 says the change dedupes "two distinct
  objects that denote the same address". That is not supported by the code: the
  membership key is the socket in both builds and the decisions are identical.
  The change is about **which object owns/drops the reference**, and its
  security value is the **notify-path UAF fix** (§3.4).
* The same report's reachability chain "`netgetiflist` (125) → `0x8088f020` →
  `0x8088e5f0` → `0x80738c20`" is wrong: `0x80738c20` has exactly one caller,
  the `netcontrol` handler at `0x80cf4428` (cmd `0x20000003`). `netgetiflist`
  only walks the ifnet list; it never touches `ifp+0x570`.
