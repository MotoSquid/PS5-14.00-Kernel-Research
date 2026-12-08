# `_umtx_op` PI-mutex vs exiting thread — 14.00 / 14.22 static audit

**Scope:** read-only static audit of `dump/kernel_1400/kernel_1400.elf` (14.00, r229834,
`Sep  9 2026`) and `dump/kernel.elf` = `dump/kernel_1422.elf` (14.22, r230580,
`Oct 27 2026`). No hardware, no writes to the console.

---

## Verdict

**The fix is ABSENT in both images. The lane is LIVE.**

`umtxq_sleep_pi()` calls `umtx_pi_setowner(pi, td1)` after `tdfind()` with only the
`pi->pi_owner == NULL` test. There is **no read of `td1->td_proc->p_flag` and no read
of `td1->td_dbgflags`** at the call site in 14.00 or in 14.22. The upstream fix
`75be7006` (2026-07-27) adds exactly those two tests; the 14.22 delta is a pure
relocation (+0x420), not a backport.

The stale-ownership state is real and reachable from WebContent (454 is callable,
`thr_new` works). Exploitability beyond **panic / hung mutex** is *INFERRED, not
demonstrated*: the stale pointers live in dedicated allocators (`M_UMTX` umtx_q,
`thread` UMA zone) and the kernel has `QUEUE_MACRO_DEBUG`-style `pi_link`
validation that turns list corruption into `panic("Bad link in \"pi_link\"…")`.

---

## 1. Reachability and code map (14.00)

`sysent[454]` (`dump/sysent_1400.csv`):

```
454,0x1c6,5,_umtx_op,0xffffffff804704c0,0xffffffff80587480,1
453,0x1c5,0,obs_{,    0xffffffff80470620,0xffffffff8076aa20,1   <- nosys, no alt entry
```

* `0xffffffff804704c0` is a 5-byte thunk: `jmp 0xffffffff80587480`.
* `0xffffffff80587480` reads `uap->op` (`[rsi+8]`), rejects `op > 0x1b` with
  `EINVAL`, indexes the 28-entry op table at `0xffffffff8109f3d0`, and range-checks
  the entry (`sub/ror 3/cmp 0x3a5`) before `jmp rcx`. The out-of-range path calls
  `0xffffffff806582d0` (CFI slow path), not an authorization gate.
* Table entries: `[0]=[1] 0xffffffff805882e0` → `EOPNOTSUPP (0x2d)`;
  `[2] 0xffffffff805882f0` WAIT; `[3] 0xffffffff80588410` WAKE;
  `[4] 0xffffffff805884c0` TRYLOCK; `[5] 0xffffffff805884e0` **MUTEX_LOCK**;
  `[6] 0xffffffff805885c0` UNLOCK.
* Op 5 (`0xffffffff805884e0`) validates the optional timeout at `uap->uaddr2`
  (`[rsi+0x20]`), ignores `val`/`uaddr1`, and calls
  `0xffffffff8058c7c0` (`do_lock_umutex`) with `(td, m, timo, 0)`. No capability
  or cred check.

`do_lock_umutex` (`0xffffffff8058c7c0`, 5418 bytes) dispatches on
`(m_flags >> 2) & 3` (`bextr eax,r12d,0x202`, jump table `0xffffffff816f7d68`):

| flags bits | target | path |
|---|---|---|
| `0x0` | `0xffffffff8058c837` | normal |
| `0x4` `UMUTEX_PRIO_INHERIT` | `0xffffffff8058c9c3` | **PI** |
| `0x8` `UMUTEX_PRIO_PROTECT` | `0xffffffff8058c8dd` | PP |
| `0xc` | `0xffffffff8058c9b9` | `EINVAL` |

The PI branch allocates/looks up the `umtx_pi`, CAS-sets the `UMUTEX_CONTESTED` bit
in `m_owner`, and on failure calls `umtxq_sleep_pi` at
`0xffffffff8058d87a` → `0xffffffff8058df60`.

`struct umutex` layout used by the code: `m_owner u32 @0`, `m_flags u32 @4`
(`lea rdi,[m+4]` at `0xffffffff8058c7e1`). PI bit = `0x4`.

---

## 2. The vulnerable site in 14.00 — instruction evidence

`umtxq_sleep_pi` = `0xffffffff8058df60` … `0xffffffff8058e4f1` (1441 bytes).
Prologue confirms the signature `(uq, pi, owner, wmesg, timo, shared)`:
`mov rax,[rdi+0x38]` = `uq->uq_thread`, `lea r15,[rdi+0x10]` = `&uq->uq_key`,
`mov [rbp-0x34],r8d` = shared flag, `mov [rbp-0x40],edx` = owner lwpid,
`mov r12,rsi` = pi.

Owner lookup and insertion (**stock pre-fix code**):

```
ffffffff8058e0ac  be ff ff ff ff        mov  esi, 0xffffffff          ; shared ? -1
ffffffff8058e0b1  75 0e                 jne  .Lpid
ffffffff8058e0b3  48 8b 45 d0           mov  rax, [rbp-0x30]          ; td
ffffffff8058e0b7  48 8b 40 08           mov  rax, [rax+8]             ; td->td_proc
ffffffff8058e0bb  8b b0 bc 00 00 00     mov  esi, [rax+0xbc]          ; p_pid
ffffffff8058e0c1  8b 7d c0              mov  edi, [rbp-0x40]          ; owner
ffffffff8058e0c4  e8 27 cc 82 00        call 0xffffffff80dbacf0       ; tdfind()
ffffffff8058e0c9  48 8d 3d c8 2b 11 03  lea  rdi, [umtx_lock]
ffffffff8058e0d0  49 89 c6              mov  r14, rax                 ; td1
ffffffff8058e0d3  …                     call mtx_lock
ffffffff8058e0de  4d 85 f6              test r14, r14                 ; td1 != NULL
ffffffff8058e0e1  74 26                 je   0xffffffff8058e109
ffffffff8058e0e3  49 83 3c 24 00        cmp  qword ptr [r12], 0       ; pi->pi_owner == NULL
ffffffff8058e0e8  75 0b                 jne  0xffffffff8058e0f5        ; skip setowner
ffffffff8058e0ea  4c 89 e7              mov  rdi, r12                 ; pi
ffffffff8058e0ed  4c 89 f6              mov  rsi, r14                 ; td1
ffffffff8058e0f0  e8 4b 05 00 00        call 0xffffffff8058e640       ; umtx_pi_setowner
ffffffff8058e0f5  bf 48 01 00 00        mov  edi, 0x148
ffffffff8058e0fa  49 03 7e 08           add  rdi, [r14+8]             ; &td1->td_proc->p_mtx
ffffffff8058e0fe  …                     call mtx_unlock
```

**Between `test r14,r14` and the `setowner` call the only test is `[pi] == 0`.**
`td1->td_proc` is not even loaded until *after* `setowner`, for `PROC_UNLOCK`.
There is no `p_flag` test at `p_flag = 0xb0`, no `td_dbgflags` test, no
`P_WEXIT`/`TDB_EXIT` bit, and no branch that skips `setowner` for an exiting
owner.

`umtx_pi_setowner` itself (`0xffffffff8058e640`, MPASS/panic on non-NULL owner):

```
ffffffff8058e640  48 83 3f 00           cmp  qword ptr [rdi], 0      ; pi->pi_owner != NULL -> panic
ffffffff8058e646  48 8b 86 88 00 00 00  mov  rax, [rsi+0x88]         ; owner->td_umtxq
ffffffff8058e64d  48 89 37              mov  [rdi], rsi              ; pi->pi_owner = owner
ffffffff8058e650  48 c7 47 10 00…       mov  qword [rdi+0x10], 0     ; pi_link.next = NULL
ffffffff8058e65c  48 8b 50 60           mov  rdx, [rax+0x60]         ; uq_pi_contested.tqh_last
ffffffff8058e660  48 89 57 18           mov  [rdi+0x18], rdx         ; pi_link.prev
ffffffff8058e664  48 89 3a              mov  [rdx], rdi
ffffffff8058e667  48 89 48 60           mov  [rax+0x60], rcx         ; tqh_last = &pi_link.next
```

This unconditional `panic("pi_owner != NULL")` is present, but the race does not
trip it: both callers test `[pi] == 0` under `umtx_lock` immediately before the
call.

`tdfind` (`0xffffffff80dbacf0`) filters on pid/pgid and `p_state`, **not** on
`P_WEXIT` (`cmp [td+0x9c],lwpid`, `cmp [proc+0xbc],pgid` after `td_proc=[td+8]`,
`cmp [proc+0xb8],0`).
`sys_thr_exit` (`0xffffffff80640e00`) calls `umtx_thread_exit`
(`0xffffffff805875c0` → cleanup `0xffffffff805875d0`) *first*, then
`kern_thr_exit` (`0xffffffff80640e50`), which sets `TDB_EXIT` and calls
`tidhash_remove` only near its end:

```
ffffffff80640ec2  80 8b c1 02 00 00 04   or   byte ptr [rbx+0x2c1], 4   ; td_dbgflags |= TDB_EXIT (0x400)
ffffffff80640f03  e8 e8 a0 77 00         call 0xffffffff80dbaff0        ; tidhash_remove(td)
```

(`td_dbgflags` = `0x2c0` in this fork; `TDB_EXIT` = `0x400`.) So there is a real
window in which `tdfind` can still return a thread whose PI list has already been
cleaned up, and the fix's `TDB_EXIT` test would be a `test dword [td1+0x2c0],0x400`
— which is absent.

---

## 3. 14.22 delta — the decisive comparison

`umtxq_sleep_pi` in 14.22 starts at `0xffffffff8058e380` (same shape; the
0x591-byte body differs in 82 bytes and every one of those runs is a RIP-relative
displacement — no added instructions). The same block:

```
ffffffff8058e4c8  f6 45 cc 01           test byte ptr [rbp-0x34], 1   ; shared
ffffffff8058e4cc  be ff ff ff ff        mov  esi, 0xffffffff
ffffffff8058e4d1  75 0e                 jne  0xffffffff8058e4e1
ffffffff8058e4d3  48 8b 45 d0           mov  rax, [rbp-0x30]
ffffffff8058e4d7  48 8b 40 08           mov  rax, [rax+8]             ; td->td_proc
ffffffff8058e4db  8b b0 bc 00 00 00     mov  esi, [rax+0xbc]          ; p_pid
ffffffff8058e4e1  8b 7d c0              mov  edi, [rbp-0x40]          ; owner
ffffffff8058e4e4  e8 57 f2 82 00        call 0xffffffff80dbd740       ; tdfind()
ffffffff8058e4e9  48 8d 3d a8 27 11 03  lea  rdi, [umtx_lock]
ffffffff8058e4f0  49 89 c6              mov  r14, rax                 ; td1
ffffffff8058e4f3  …                     call mtx_lock
ffffffff8058e4fe  4d 85 f6              test r14, r14
ffffffff8058e501  74 26                 je   0xffffffff8058e529
ffffffff8058e503  49 83 3c 24 00        cmp  qword ptr [r12], 0       ; pi->pi_owner == NULL
ffffffff8058e508  75 0b                 jne  0xffffffff8058e515
ffffffff8058e50a  4c 89 e7              mov  rdi, r12
ffffffff8058e50d  4c 89 f6              mov  rsi, r14
ffffffff8058e510  e8 4b 05 00 00        call 0xffffffff8058ea60       ; umtx_pi_setowner
ffffffff8058e515  bf 48 01 00 00        mov  edi, 0x148
ffffffff8058e51a  49 03 7e 08           add  rdi, [r14+8]
```

Same for the sibling `umtx_pi_claim` (`0xffffffff8058de10` / 14.22
`0xffffffff8058e230`): only `pi_owner` state, never owner-thread flags.

**14.00 and 14.22 are instruction-identical here. The 75be7006 backport never
happened.** (14.22 also still has the `pi_link` debug-check panic sites at
`0xffffffff80587be0/…7c1e` and `0xffffffff8058eb39/…eb7a`.)

What the fix would have inserted (absent):

```
mov  rax, [r14+8]                     ; td1->td_proc
test dword ptr [rax+0xb0], 0x2000     ; p_flag & P_WEXIT
jne  skip_setowner
test dword ptr [r14+0x2c0], 0x400     ; td_dbgflags & TDB_EXIT
jne  skip_setowner
cmp  qword ptr [r12], 0               ; pi->pi_owner == NULL
```

(`P_WEXIT = 0x2000` at `proc+0xb0`, `TDB_EXIT = 0x400` at `td+0x2c0` in this fork.)
No such load/test exists in either build.

---

## 4. Corrected lifetime model (important correction to ws2 §4.5)

ws2 §4.5 says the stale `uq_pi_contested` "survives into a reused `struct thread`
because `umtx_thread_alloc()` does not reinitialize it". That is **not** how this
fork works (it matches `releng/11.0`, not the 11.4 description):

* `struct umtx_q` is a **separate 0x80-byte `M_UMTX` malloc**, allocated per
  thread by `umtx_thread_init()` (`umtxq_alloc`), not embedded in `struct thread`.
  Confirmed inlined into `thr_new` (`0xffffffff805874f0`–`0x80587551`: malloc
  0x80 at `call 0xffffffff80587511`, `TAILQ_INIT(uq_pi_contested)` at
  `+0x58/+0x60` at `0x8058753a/0x80587546`, `uq_thread = td` at `0x80587558`,
  `td->td_umtxq = uq` at `0x80587551`).
* `thread_fini` → `umtx_thread_fini` frees the uq (and its 0x48 spare queue) with
  `M_UMTX`; the `struct thread` comes from the dedicated `thread` UMA zone, whose
  `init` re-runs `umtx_thread_init` (fresh uq) on every allocation.
* Therefore the stale `umtx_pi` keeps `pi_owner = <old td>` and
  `pi_link.prev = <old uq>+0x58`. After exit, the old uq is freed; the old td may be
  recycled by a new thread (with a new uq) — `pi_owner` then aliases a live thread.
* The stock `KASSERT`s in `umtx_thread_alloc` (`uq_flags`, `uq_thread`,
  `uq_pi_blocked`, `TAILQ_EMPTY(uq_pi_contested)`) are **compiled out**: their
  message strings (`"uq_pi_contested is not empty"`, `"uq_flags != 0"`, …) are
  absent from both images. `INVARIANTS` is off for these. The stale state is
  silent, exactly as the mission assumed.
* However `QUEUE_MACRO_DEBUG` is on for `pi_link`: `umtx_pi_disown`
  (`0xffffffff8058e6a0`) and the exit cleanup (`0xffffffff8058761e…`) validate
  `*prev == elm` and `next->prev == &elm->next` and `panic("Bad link in
  \"pi_link\"…")` on mismatch (strings at `0xffffffff814ddb49`,
  `0xffffffff8159b471`). This converts list corruption into a panic.

Relevant offsets confirmed in the 14.00 code: `umtx_q.uq_key=0x10`,
`uq_flags=0x30`, `uq_thread=0x38`, `uq_pi_blocked=0x40`, `uq_lockq=0x48`,
`uq_pi_contested=0x58` (`tqh_last=0x60`), `uq_inherited_pri=0x68`,
`uq_spare_queue=0x70`, `uq_cur_queue=0x78`; `umtx_pi.pi_owner=0`,
`pi_refcount=0x08`, `pi_link=0x10`, `pi_hashlink=0x20`, `pi_blocked=0x30`,
`pi_key=0x40`; `thread.td_proc=0x08`, `td_umtxq=0x88`, `td_rb_*=0x3d8/0x3e0/0x3e8`;
`proc.p_flag=0xb0`, `p_pid=0xbc`, `p_mtx=0x148`.

---

## 5. How to hit it — race design

Trigger (all from WebContent; 454 and 455 are callable, 431 `thr_exit` exists):

1. `mmap` a page; `struct umutex *m`; `m->m_flags = UMUTEX_PRIO_INHERIT (0x4)`.
2. Create victim `V` with `thr_new` (`param_size=0x68`, `start_func=thr_exit`,
   `child_tid`/`parent_tid` written by the kernel; `probe26` proved this returns 0
   and gives a TID). `V` stores its TID where contenders can read it.
3. Write `m->m_owner = V_tid`; have 1–6 contender threads call
   `_umtx_op(m, 5, 0, 0, &timeout)` around the moment `V` enters `thr_exit`.
   `do_lock_pi` CASes the `UMUTEX_CONTESTED` bit into `m_owner`, then calls
   `umtxq_sleep_pi(uq, pi, V_tid, …)`.
4. `umtxq_sleep_pi` drops `umtx_lock`, calls `tdfind(V_tid)` and — with
   `pi_owner == NULL` — `umtx_pi_setowner(pi, V_td)`, linking `pi` into
   `V_td->td_umtxq->uq_pi_contested`.

Window: `sys_thr_exit` calls `umtx_thread_exit` **first** (cleanup walks and
disowns the list under `umtx_lock` at `0xffffffff805875d0`), then does
`suword(state)`, `kern_umtx_wake`, and only in `kern_thr_exit` sets `TDB_EXIT`
and calls `tidhash_remove`. A contender that acquires `umtx_lock`/runs `tdfind`
in `[cleanup done, tidhash_remove]` wins: its `pi` is inserted *after* the walk
and is never disowned. Contenders that arrive *before* the cleanup are harmless
(cleanup disowns their `pi`), so a contender blocked on `umtx_lock` during the
walk is actually the ideal starter — it proceeds immediately after the walk
while `V` still has hundreds of instructions to run before `tidhash_remove`.

The fixed check targets this window (and the wider ptrace-stop case where
`TDB_EXIT` is set and `ptracestop` holds the LWP after cleanup; note
`kern_thr_exit` sets `TDB_EXIT` before `tidhash_remove`). Without a debugger the
window is short (~µs); a ladder of contenders with staggered spin delays after
`V`'s userland "about to exit" store is the practical way to cover it. Every
loser that slept on a live `V` is disowned by `V`'s cleanup and returns
`ETIMEDOUT` (the loop's `error` stays nonzero at the top of `do_lock_pi`).

No userland success/failure oracle distinguishes the win: the winner's
`_umtx_op` returns `ETIMEDOUT` exactly like a legitimate timeout. The
distinguishing state is kernel-side (`pi_owner` pointing at the exiting td).

---

## 6. What the stale state gives (and what it does not)

After a win, `pi` is in the kernel hash with `pi_owner = V_td` and
`pi_link.prev = V_uq+0x58`, while `V_uq` is freed by `thread_fini` and `V_td` may
be recycled.

Paths that touch it:

* **Wake-up of the winner** — post-sleep `umtx_repropagate_priority(pi)` does
  `uq_owner = pi->pi_owner->td_umtxq`, then `TAILQ_FOREACH(pi2,
  &uq_owner->uq_pi_contested, pi_link)` and reads `pi2->pi_blocked` /
  `uq->uq_thread`, then `thread_lock(pi->pi_owner)` + `sched_lend_user_prio`.
  With a recycled/freed td this is a **UAF read** of the freed uq and possibly a
  lock op on a cached td. Freed uq bytes are usually unchanged, so this is often
  silently benign.
* **Last `umtx_pi_unref`** — when the winner's refcount drops to 0 and
  `pi_owner != NULL`, `umtx_pi_unref` calls `umtx_pi_disown(pi)`:
  `TAILQ_REMOVE(&pi->pi_owner->td_umtxq->uq_pi_contested, pi, pi_link)`.
  This is the write: with `pi_link.next == NULL` it writes
  `head->tqh_last = pi_link.prev` into `td_umtxq+0x60` and `*pi_link.prev = NULL`
  (i.e. `NULL` at the old uq's `+0x58`).
* **`umtx_pi_claim` / `do_unlock_pi`** — `umtx_pi_claim` returns `EPERM` when
  `pi_owner != td`, so no contender can ever take over the stale pi. In
  `do_unlock_pi` the contested branch (`uq_first != NULL`) also returns `EPERM`;
  with no blocked waiter it takes the `umtx_pi_lookup` branch, disowns only if
  `pi_owner == td`, and can still CAS `m_owner` and return 0 while leaving the
  stale pi in the hash. Net: the mutex is permanently contaminated for
  PI-claim purposes (DoS/leak) and any later disown is the trigger above.

Corruption limits (**INFERRED**, from the allocator geometry):

* The only reclaimer of the freed 0x80 umtx_q chunk is another umtx_q
  (`M_UMTX`, same size class). A write at old_uq+0x58 therefore lands in another
  thread's `uq_pi_contested.tqh_first` — list corruption inside the same type,
  not a cross-cache object.
* `pi_owner` reuse is a `thread`-zone object; `umtx_pi_disown` reads
  `td_umtxq` from it and writes to that uq, again a umtx_q.
* If the uq chunk is **not** reused, `*prev == pi` still holds, `TAILQ_REMOVE`
  passes its checks, and the operation is effectively benign (two writes into
  free memory then `pi_owner = NULL`, pi freed).
* If the chunk **is** reused (new thread → new uq, zeroed), `*prev` is `0` or a
  different `pi`, so the `pi_link` debug check fires:
  `panic("Bad link in \"pi_link\", elm != prev->next…")`.

Net: PROVEN kernel-side UAF of the umtx_q / stale PI ownership; INFERRED outcome
is panic or DoS, not a clean kernel R/W primitive. Do not budget a privesc on
this lane without a way around the `pi_link` validation or a cross-cache reclaim
of `M_UMTX`, neither of which is demonstrated.

---

## 7. Safe first probe (crash attribution with a control, no reclaim)

Stage A — preconditions (low risk, one boot):

* **A1** PI round-trip: `m_flags=0x4`, `m_owner=0`, op 5 then op 6 same thread.
  Expect ret 0, `m_owner` 0 → own TID → 0. If op 5 fails, the PI path is gated
  and the lane dies here.
* **A2** non-PI control: same with `m_flags=0` (ops 4/5/6).
* **A3** live-owner contention (exercises `tdfind` + `setowner` **without** the
  exit race): `V` op5-locks the PI mutex; `C` op5-locks with `m_owner=V_tid`
  and a 1 ms timeout; `V` unlocks (op 6). Expect `V` unlock 0, `C` returns 0 and
  `m_owner` = `C_tid` (or `C_tid | UMUTEX_CONTESTED` if more than one waiter).
  This is the positive proof that the vulnerable function works from WebContent
  and is the control for the race arm.

Stage B — race arm (medium/high risk, disposable console, one cold boot):

* Harness: persistent contender threads + fresh `thr_new` victims
  (`start_func=thr_exit`), `m_owner = V_tid`, op 5 with a 1 ms timeout, 4–6
  contenders with staggered spin delays after `V`'s "about to exit" store.
* **No reclaim**: do not add spray/thread churn beyond the contestants; the goal
  is attribution, not exploitation.
* Print before the first victim: `EXPECT: PI arm may panic "Bad link in pi_link"
  or hang; control arm must not.`
* Control: run the identical harness with `m_flags=0` (no pi, no `tdfind`).
  A control panic means the harness itself is broken, not the bug.
* Run ~256 iterations, then dump per-call return/errno and `m_owner` on both
  arms.

Expected observable:

* **Win + chunk reused** → kernel panic `Bad link in "pi_link"` (deterministic
  attribution).
* **Win + chunk still free** → no crash; later PI activity on the same address
  may hang the mutex; a null result is **inconclusive**, not a disproof.
* **No win** → both arms clean; the result is inconclusive (the window is
  ~µs).

Because a no-reclaim run cannot force uq reuse, treat a clean run as
"inconclusive". The forced-reclaim stage (spawn `thr_new` churn after the victim
exits, before the winner's last `unref`) is the next escalation and is where the
panic should become reproducible; that is also the point at which the lane
becomes a deliberate DoS rather than a probe.

---

## 8. PROVEN vs INFERRED

| Claim | Status |
|---|---|
| 14.00 `umtxq_sleep_pi` calls `umtx_pi_setowner(td1)` with only `pi_owner == NULL` | **PROVEN** (0xffffffff8058e0de–f0) |
| 14.00 has no `P_WEXIT`/`TDB_EXIT` test at that site | **PROVEN** (no `[td1+8]` load before the call; `tdfind` doesn't filter) |
| 14.22 has the same code (relocated +0x420), no backport | **PROVEN** (0xffffffff8058e4fe–510; function identical modulo relocations) |
| `umtx_thread_alloc` KASSERT is compiled out in both | **PROVEN** (message strings absent) |
| `umtx_pi_setowner`'s `panic("pi_owner != NULL")` is present but not reachable via this race | **PROVEN** (callers test `[pi]==0` under `umtx_lock`) |
| `sys_thr_exit` orders cleanup before `tidhash_remove`, leaving a real window | **PROVEN** (0xffffffff80640e00 → 0xffffffff805875c0; `kern_thr_exit` sets `TDB_EXIT` then removes hash) |
| 454/op5/`thr_new` are reachable and ungated from WebContent | **PARTIAL** — 454 op 16 returned 0 on hardware; op 5 not yet probed; `thr_new_0x68` returned 0 with a TID |
| A win leaves `pi_owner` pointing at the exiting td and the pi never disowned | **PROVEN** (cleanup walk already done; setowner inserts after it) |
| The stale state yields kernel panic / hung mutex | **INFERRED** (allocator geometry + `pi_link` debug checks) |
| The stale state yields controlled kernel R/W or privesc | **NOT DEMONSTRATED / unlikely** without cross-cache reclaim or defeating `pi_link` checks |

---

## 9. Sony deltas seen on the way (task 6)

* 453 is `obs_`/`nosys` (handler `0xffffffff8076aa20` = `syscall` 0's nosys);
  the only live umtx entry is 454. No Sony gate in the 454 thunk/handler; the
  only extra is a CFI range check on the op-table entry, which still dispatches.
* The op table is **28 entries (0..27)**, one more than releng/11.4:
  `[26] = 0xffffffff8058c010` returns `ENOSYS (0x4e)`; `[27] =
  0xffffffff8058c020` implements robust lists (`val <= 0x18`, copyin 0x18,
  stores `td_rb_list/td_rbp_list/td_rb_inact` at `td+0x3d8/0x3e0/0x3e8`).
  This explains the 14.10 probe's `-1` for op 26 and means **ws2 §6.9 P7 uses
  the wrong op number** on PS5 — use 27.
* PI path (op 4/5/6, flags `0x4`) is stock 11.0; no Sony check, no capability
  test, no size/owner gate.

---

## 10. Next step

1. Run **A1/A3** on hardware (cheap, non-lethal): prove op 5 works, the PI bit is
   accepted, and the live-owner `tdfind`/`setowner` handoff returns `m_owner =
   C_tid`.
2. If A3 passes, run **Stage B without reclaim** on a disposable console with the
   non-PI control; record the exact panic string if any. A clean run is
   inconclusive — do not close the lane on it.
3. Only if a panic is attributed to the PI arm, consider the reclaim stage; if
   the `pi_link` debug check fires first, this lane terminates as a kernel DoS
   (no privesc), and the WS2/EVFILT work should not depend on it.

## Appendix — key VAs (14.00 / 14.22)

| Object | 14.00 | 14.22 |
|---|---|---|
| `sys__umtx_op` handler | `0xffffffff80587480` | not re-resolved (same op shape) |
| op table (28 × 8) | `0xffffffff8109f3d0` | — |
| op 5 MUTEX_LOCK thunk | `0xffffffff805884e0` | — |
| `do_lock_umutex` | `0xffffffff8058c7c0` | `0xffffffff8058cbe0` |
| PI dispatch target (`flags&0xc==4`) | `0xffffffff8058c9c3` | `0xffffffff8058cde3` (same +0x420) |
| `umtxq_sleep_pi` | `0xffffffff8058df60` | `0xffffffff8058e380` |
| `tdfind` | `0xffffffff80dbacf0` | `0xffffffff80dbd740` |
| `umtx_pi_setowner` | `0xffffffff8058e640` | `0xffffffff8058ea60` |
| `umtx_pi_disown` (+ `pi_link` checks) | `0xffffffff8058e6a0` | `0xffffffff8058eac0` |
| exit cleanup (`umtx_thread_exit`) | `0xffffffff805875c0 → 805875d0` | — |
| `sys_thr_exit` | `0xffffffff80640e00` | — |
| PI-owner decision site | `0xffffffff8058e0de–e0f5` | `0xffffffff8058e4fe–e515` |
