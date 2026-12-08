# AIO completion-path UAF check — PS5 14.00 (the §6.1 obligation of `subagent_aio_fresh_lifetime.md`)

**Status:** read-only static subagent pass, 2026-12-06. No hardware, no console, no commits.
Only this file was written. Build: `dump/kernel_1400/kernel_1400.elf` (`J03984597`).
VA→file = `VA − 0xffffffff80200000`; text LOAD `0xffffffff80210000 @ 0x10000`.
All addresses below are 14.00 and were disassembled directly (capstone 5.0.7); Ghidra
bodies from `research/scratch/tmpopencode/decomp1400/` were used only as a cross-check.
Helper written for this pass: `research/scratch/tmpopencode/{d14c,xref14c,rip14,disp14}.py`.

---

## 0. Verdict

**(b) — closure, for a corrected reason.** The §6.1 obligation is **disproved**: the
asynchronous completion direction never carries the `qe` or the `reqhdr`. The only
kernel object that crosses into the file-system / device from the AIO layer is the
**`struct file`** (`qe+0x40`, an `fget` reference) plus an 8-byte in/out token:
`fo_ioctl(file, 0x80089169, &local_50, cred, td)` at `0x805bc703..0a`, and the
completion/status query is the AIO side polling the *same file* with
`fo_ioctl(file, 0x8004916b, &local_3c, cred, td)` at `0x805bf225`. The FS/device is
never handed `qe`, `hdr`, `split` or `obj`, and `aio_init`/engine init registers no
callback into the AIO module (`805bb1c0` only locks, copies the config and calls
`805bbd30`; `805bf120` is called only from the AIO module: `805bc880` and the aiod).

The `qe`/`hdr` **are** dereferenced after "completion" — but by AIO-internal code
(the aiod worker `805bd3b0` and the poll helper `805bc880`), which obtains them from
the AIO id-table or from the engine queues, and those are serialized against the
teardown by the per-mode mutex and by the `process_exit` drain. What remains is a
**scheduling race**, not free-before-use ordering (see §5): it needs the aiod to
*start* the finalize block in the `fdescfree` window **after** the drain has already
returned. That is the precise blocker; the reclaim actor (another process) cannot be
placed inside the free→use interval.

**Verdict in the brief's terms: (b), with a (c)-style residual.** There is no
free-before-use ordering; the only way to reach a post-free dereference is a
scheduling race at process exit (reachable only at exit, blocker = terminal owner +
no schedulable reclaim window), so it is a teardown-robustness bug, not the
controlled-write class the parent report hoped for.

The brief's "reclaim the freed 0x78 qe chunk" is a size typo: the `qe` is
`malloc(0x58)` (`0x805bae31` / `0x805bae81`, type `0x81cf5df0`), i.e. 88 bytes. The
`hdr` and the `split` are also `0x58`; `obj` and `common` are `0x30`; the descriptor
array is `n*0x28`.

---

## 1. End-to-end completion trace (Task 1)

### 1.1 Submit side: what the FS is given

`aio_submit_cmd` (`805ba970`) is the only caller of `805bc3b0`
(xref `call 0xffffffff805baf81`). `805bc3b0(count, mode, cmd, obj, engine)` walks
`obj->queue_ent[]`, does `fget` on the user fd, and issues the private FS ioctl:

```
805bc4ae..4c8   version gate (proc+0x5d4/5d8) ; two fget variants 80938720 / 8093a4e0
805bc6d8  mov rax,[r15+8]            ; file->f_ops
805bc6dc  mov rcx,[r14+0x140]        ; td_ucred
805bc6e3  mov r9,[rax+0x18]          ; fo_ioctl
805bc6fb  mov esi, 0x80089169
805bc700  mov rdi, r15               ; struct file *
805bc703  lea rdx, [rbp - 0x48]      ; &local_50  (8 bytes: in = desc->buf)
805bc70a  call r9                    ; fo_ioctl(fp, 0x80089169, &local_50, cred, td)
...
805bc59e  mov [r12+8], rax           ; qe->0x08 = token returned by the FS
```

The ioctl data is **8 bytes** (`local_50`: in = descriptor buffer VA, out = opaque
token). No `qe`, `hdr`, `obj` or `split` address is passed. `qe->0x40` is the file
(`mov [r12+0x40], ...` in the same block) and is the only long-lived cross-object
reference.

The only in-kernel decoders of the constant are the FS/devfs dispatcher at
`0x80c34ce4` (`cmp rcx, 0x80089169 ; je 0x80c34f78`) and the POSIX-aio submitter at
`0x80671906`. The dispatcher consumes `[r15]` (the buffer) and writes back one qword
token (`0x80c3505f..6a`). It stores no pointer into the AIO layer.

### 1.2 Completion side: the FS is *polled*, and only by file

The AIO layer learns about completion by querying the file:

```
805bf120(file)                       ; "aio_get_state" helper
  805bf19d..1c8  walk vnode->mount->fstype, accept "ufs" / "nullfs" / "ppr_pfs"
  805bf216  lea rdx,[rbp-0x34]       ; &local_3c
  805bf21a  mov esi, 0x8004916b
  805bf21f  mov rdi, rbx             ; struct file *
  805bf225  call r15                 ; fo_ioctl(file, 0x8004916b, &local_3c, cred, td)
```

Callers of `805bf120` (complete xref list): `805bca05` (inside the poll helper
`805bc880`, which itself is called only from `aio_multi_poll` `805b98f0` and
`aio_multi_wait` `805b8ae0`) and `805bdfc7` / `805be33d` (inside the aiod worker).
In both cases the argument is `qe->0x40` (the struct file); at `805bdfbf`
`mov rdi,[rbx+0x40]` where `rbx` = qe.

**No completion-side load of `qe+0x20`, `qe+0x38`, `qe+0x40`, `hdr+4`, `hdr+0x20`
or `hdr+0x50` exists outside the AIO module's own list/id lookups.** The only
`+0x28` locker of the file is the AIO layer's own `fget`/`fdrop` discipline.

### 1.3 The `qe`/`hdr` users (all AIO-internal), with their lookup

The worker `805bd3b0` takes the qe from the engine queue while holding the per-mode
mutex:

```
805bd565  lea r14,[engine+mode*0x20+0xd8]; call 806cf300   ; mtx_lock(per-mode)
805bd58f  mov rbx,[rax+r13]        ; rbx = *(engine+0x40+mode*0x10)  (queue A head)
805bd5c0  mov rbx,[rbx+0x48]       ; next
805bd5d9  mov [r15+0x10], rax      ; worker slot (engine+0x4c0) = qe->common->proc
805bd9d1  call 806cf8a0            ; mtx_unlock (r14)
805bd9d9/805bda30  mov r13,[rbx+0x20]   ; hdr = qe->0x20  (finalize block, no lock)
```

Finalize block uses (identical to the fresh report, now with the owner identified):

```
805bda30  mov r13,[rbx+0x20]           ; hdr
805bda43/4a  lea r14,[r13+0x20]; 80e19dd0  ; mtx_lock(hdr+0x20)
805bda57  cmp dword [r13+8],1 / mov [r13+8],2
805bdd80  mov r12,[rbx+0x10]           ; desc
805bddc6  mov rax,[rbx+0x28]           ; split
805bdfbf  mov rdi,[rbx+0x40]; call 805bf120   ; fs status query by file
805be1da  lea r12,[r13+0x20]; call 80e19dd0   ; mtx_lock(hdr+0x20)
805be205  dec dword [r13+4]            ; hdr->remaining--
805be209  mov dword [rbx+0x38],3       ; qe->state = 3
805be210  rax=[rbx+0x40]; lock xadd [rax+0x28],-1; if 1 -> 80937700(fdrop)
805be240  cmp [r13+4],0 ; cmp byte [r13+0xd],1 ; mov [r13+8],eax ; walk [r13+0x50]
```

`aio_multi_wait`'s poll helper `805bc880` re-validates ids through
`id_lookup_shared 805a2620` and then also only touches the file
(`805bc9f4 fget`, `805bca05 805bf120`).

So the "completion" that dereferences `qe`/`hdr` is the aiod, reached only
(a) through the engine queues under the per-mode mutex, or (b) through a qe pointer
already in a register from such a dequeue. It is not a function of the device
completion.

---

## 2. Ordering at `fdescfree` (Task 2)

`fdescfree` (`80e0f9f0`) itself invokes **both** AIO events, in this order
(name strings resolved by `lea` target; handler-call sites verified):

```
80e0fced  lea rdi,[0xffffffff8151c6a4 = "process_exit"];  call 8094a650  ; list lookup
80e0fd4c  mov rdi,[rbx+0x18]        ; node->arg
80e0fd50  mov rsi,r14               ; exiting proc
80e0fd53  call qword ptr [rbx+0x28] ; -> aio process_exit handler 805be8e0  ("drain")

80e0fe22  call 80e2ebe0             ; msleep (chan = proc+0xb68, flags 0x100)  <-- window
80e0fe77  lea rdi,[0xffffffff814aad82 = "process_exit_fd_closed"]; call 8094a650
80e0fecc  mov rdi,[rbx+0x18]
80e0fed0  mov rsi,r14
80e0fed3  call qword ptr [rbx+0x28] ; -> 805a33b0 -> 805bcef0 (teardown/free)
```

`fdescfree` callers are all terminal: `80767473` (kern_sig.c exit path),
`808f05e8` (exec-failure path, followed by `ud2`), `80b3434f` (`kthread_exit`).
There is **no per-fd close trigger**: a plain `close()` of the last fd does not run
`805a33b0`; only whole-process exit / terminal exec failure / kthread teardown do.

The drain `805be8e0`:

```
805be961..997  add this proc to target_aio_procs (0x837109c0)
805be9b0  cmp [engine+0x4c0], proc ; if equal: loop { msleep(engine+0x4b0,...) }
805bea1b  cmp [engine+0x538], proc ; if equal: loop { msleep(engine+0x528,...) }
```

`engine+0x4c0` / `+0x538` are the two workers' `thread_arg+0x10`, set to
`qe->common->proc` at `805bd5d9` for the entry being processed and cleared at
`805bdd07` immediately before the worker blocks on the AIO cv. Therefore:

* While a worker is processing *any* qe for the exiting proc, the drain waits.
* The finalize block (`805bda30..805be240`, no per-mode lock) is fully inside that
  "slot == proc" window, so the drain covers it **if it is still running**.

Also note the drain's `target_aio_procs` insertion makes the worker skip *state-1*
qes of an exiting proc (`805bd5ea..623`, `805bd623 je 805bd5a5`, which unlocks and
advances to `[rbx+0x48]`). So the only qes still processable after the drain are
already `state==2`.

This corrects the brief's "no drain": a drain does exist (`805be8e0`, registered as
`process_exit`) and it is ordered *before* the free in the same `fdescfree`. What
survives from the parent report is the weaker statement: the drain only covers the
window in which a worker is actively processing a qe, not a qe that is merely
in-flight in the FS.

Teardown (pass 1 + pass 2) relevant instructions:

```
805bcf7b  qe = obj->queue_ent[i]
805bd00b / 805bd073  edx = qe->0x38          ; STATE READ WITHOUT THE PER-MODE LOCK
805bd018..05a  state==2: split release/free ; qe->0x28 = 0
805bcfe3 / 805bcf60  call 805bcac0(qe, mode, state, engine)
    805bcaf2  mtx_lock(engine+mode*0x20+0xd8)     ; SAME LOCK the worker holds
    805bcb36  cmp [qe+0x38], param_3 ; jne  (no unlink on mismatch)
    805bcb48  mov [qe+0x38],4 ; unlink from queue A/B
805bd0fd  pass 2 (no state test, no lock): hdr=qe->0x20, split=qe->0x28
805bd151  mtx_destroy(hdr+0x20)
805bd18b  lock xadd [file+0x28],-1 ; if 1 -> fdrop(file)
805bd0d9  free(qe)
805bd355  free(obj->0x10)  805bd365 free(obj->0x20)
805bd375  free(obj->0x28)  805bd388 free(obj)
```

**Answer to Task 2:** at `fdescfree` time the in-flight request *is* still
`state==2` in queue A (the FS op can still be outstanding; nothing drains it), and
pass 1 unlinks it under the per-mode mutex. The device completion therefore cannot
"later dereference the freed qe": it does not know the qe at all, and the AIO-side
lookup no longer finds it. The one residual hazard is the unlocked state read at
`805bd00b` versus the worker's transition (see §5.3).

---

## 3. Split lifetime (Task 3)

The `split` is **not** refcounted. It is a 0x58 state record, allocated either from
a per-mode double slot at `engine + mode*0xb0 + 0x1e0` (busy bytes `+0x48` /
`+0xa0`, `0x805befaf..b8` and `0x805beffd..00c`) or `malloc(0x58)` at `0x805befe4`,
then stored at `qe->0x28` (`0x805bf08a`). It holds the chunking state (block size
from `engine+mode*4+0x190`, sequence at `+0x28`, flags `+0x49/+0x4a/+0x4c/+0x54`,
0x28-byte completion record at `+0x30`).

Only the aiod uses it (`805bd630` loads `[rbx+0x28]`, `805bd8a1..` advances it),
inside the per-mode mutex. The teardown releases it in pass 1 **outside** that mutex:

```
805bd018..02b  if (split->0x48) split->0x48 = 0     ; return pool slot
805bd02d..045  else free(split)                      ; malloc'd split
805bd05a       qe->0x28 = 0
```
(and the batch twin at `805bd08b..0b6`). This is the one place where the teardown
does not take the per-mode lock before touching an object the worker may be using.

But again: the completion direction never holds the split. So the split is not the
thing that makes the finding a primitive; it only widens the race window in §5.

---

## 4. Reachability / trigger surface (Task 4)

| path | reaches `80e0f9f0`? | AIO teardown `805a33b0`? | process survives? |
|---|---|---|---|
| `sys_exit` `80e0f8e0` → exit path (`80c1bbc0`/`806fe9b0`) → fdescfree | yes | yes | no (terminal) |
| `sigexit`/fatal-signal path (`80767300`, kern_sig.c) → fdescfree | yes | yes | no (terminal) |
| exec-failure terminal path (`808edf10` → `808f05e8`) | yes | yes | no (`ud2` after) |
| `kthread_exit` (`80b342d0` → `80b3434f`) | yes | yes (AIO object of a kthread proc) | no |
| `close(fd)` (single fd, last fd) | no | no | yes, but teardown not reached |
| `aio_multi_cancel/delete` | no | no | yes |

Event handler registration: `805a31a0` → `8094a0b0(0,"process_exit_fd_closed", ...)`
and the engine init `805bbd30` → `8094a0b0(0,"process_exit", 0x80470628→805be8e0,...)`.

So:
* there is **no per-fd close path** that invokes `805a33b0`; only whole-process
  exit / terminal exec / kthread teardown;
* the exiting process is not a usable reclamer: `fdescfree` is on the terminal path
  (sys_exit / sigexit / kthread_exit / exec-failure+`ud2`), so no same-process thread
  can be relied on to allocate the freed chunk inside the free→use window; a
  **sibling process** in the same appid/engine (or any uid-1 process) *can* be the
  reclamer and *can* force the aiod to run: the AIO condvar `0x8370f2f0` is global
  and `aio_submit_cmd` broadcasts it (`805bb16a cv_broadcast`), so any
  `aio_submit_cmd` from a sibling wakes every aiod.

---

## 5. What is actually left (Task 5)

### 5.1 PROVEN (instruction level)

1. The FS/device completion path carries only `struct file` + an 8-byte token:
   `805bc703..0a` (submit), `805bf225` (status). No `qe`/`hdr`/`split` pointer is
   ever passed out of the AIO module; `aio_init` performs no event/function-pointer
   registration (locks + config `copyin` + `805bbd30`).
2. The `qe`/`hdr` users are the aiod (`805bd3b0`) and the poll helper
   (`805bc880`); both get the `qe` from the AIO id table / engine queues.
3. Queue use is serialized: worker `mtx_lock(engine+mode*0x20+0xd8)` at
   `805bd565` … `mtx_unlock` at `805bd9d1`; teardown unlinking goes through the
   same lock (`805bcaf2`), and refuses to unlink unless `qe->0x38 == param_3`
   (`805bcb36`, `805bcbc6`).
4. The `process_exit` drain runs *inside* `fdescfree` **before**
   `process_exit_fd_closed` (`80e0fced` vs `80e0fe77`), and the teardown/free is
   deferred while either worker has a qe of the exiting proc in the finalize block
   (`engine+0x4c0`/`+0x538` set at `805bd5d9`, cleared at `805bdd07`).
5. `target_aio_procs` makes the worker skip state-1 qes of the exiting proc
   (`805bd5ea..623`), so only already-`state==2` qes can be touched after the drain.
6. The teardown pass 2 frees `qe`, `hdr`, `desc`, `qe array`, `obj`, `common`
   unconditionally (`805bd0d9`, `805bd151..8b`, `805bd355/365/375/388`,
   `805bd2c9..2e0`).

### 5.2 INFERRED / residual (the blocker, stated precisely)

The only way to get a post-free dereference is:

> the aiod starts the finalize block (`805bda30`) **after** the drain at
> `80e0fced` has returned, and the teardown's pass 2 (`805bd0d9`/`805bd355`)
> runs while the worker is between `805bd9d1` (unlock) and `805be25c` (end).

That is a **scheduling race**, not free-before-use ordering:
* the free is in the exiting thread; the first post-unlock deref is 2 instructions
  after `805bd9d1` (`805bda30`), and the free→use interval for the later writes
  (`805be205`, `805be209`, `805be219`) is only the worker's own execution — tens to
  hundreds of ns;
* the only possible reclamer is another process; no userspace syscall (bind/msgsnd
  spray targeting the 128-byte class) can be placed inside that interval;
* a same-process reclaim actor is impossible: `fdescfree` is terminal (sys_exit,
  sigexit, kthread_exit, exec-failure+`ud2`), and there is no per-`close()` path.

**Why not (a):** nothing about the ordering guarantees the aiod is inside the
finalize block when the teardown runs; the drain is designed to prevent exactly
that, and only a post-drain wake (sibling `aio_submit_cmd` → global cv broadcast
`805bb16a`) can beat it. And even when the race is won, the free→use gap has no
schedulable point for the reclaim.

### 5.3 One unresolved detail that would upgrade the finding (next static check)

Pass 1 reads `qe->0x38` **without** the per-mode lock (`805bd00b`, `805bd073`) and
only later takes it in `805bcac0` (`805bcaf2`). The state-1→2 transition
(`805bd6ee`) is not reachable after the drain (the drain has already put the proc in
`target_aio_procs`, §2), but the finalize **2→3** transition at `805be209` is. If
pass 1 reads `state==2`, then the worker sets `state=3` in the finalize block before
pass 1 acquires the lock, `805bcac0` is called with `param_3=2`, mismatches
(`805bcb36`) and returns 3 **without unlinking**, while pass 2 still frees the qe.
That would leave a freed qe linked in `engine+0x40+mode*0x10` — a *persistent*
dangling entry that the next aiod pass (any sibling `aio_submit_cmd`) would
dereference with attacker-controlled contents after an easy reclaim. That is the
difference between a race-only robustness bug and a real primitive.

I could not settle statically whether the finalize path (`805bd966..972`) leaves
the qe linked: at `805bd966` `if (split+0x38 == 0) goto unlink (805bd974)`, else
`if (split+0x4c == 0) goto finalize-without-unlink (805bd9a2)`. Strong indirect
evidence that the normal finalize **does** unlink: `aio_multi_delete`
(`805b81f0` → `805bc7c0`) frees qes **without any queue unlink**, so if completed
qes stayed linked, every delete-after-completion would corrupt the queue — that
would be a trivially reproducible AIO crash in normal use. But the branch above is
the one thing to verify.

**Single next step:** settle that branch. Cheapest static route: decompile
`805bd3b0` with a real decompiler and check the `split+0x38 / +0x4c` invariants set
in `805bef70` (`0x805bf038..0f0`); or, on hardware, after a normal
`aio_submit_cmd` + completion + `aio_multi_delete`, read `engine+0x40+mode*0x10`
(the queue head) from a debugger — non-zero after all deletes ⇒ persistent dangling
list ⇒ (a) with a trivial reclaim; zero ⇒ (b)/(c) closure as written here.

---

## 6. Oracle (safe, read-only first)

**O1 (non-panicking, already proposed in the parent report, still valid):**
process P submits `aio_submit_cmd` on a pipe read that cannot complete, then
`_exit(0)`; peer Q uses `get_aio_debug_submit_info(pid=P,...)` — `n==0` after P is a
zombie confirms `805a33b0 → 805bcef0` ran (the point the parent report corrects).
It does not dereference freed memory (`726/727` revalidate `state==3`).

**O2 (only after §5.3 is settled; panic-class):** P submits a *large* pfs read
(len > `engine+mode*4+0x190` = 0x100000, so `805bef70` creates a split), does **not**
poll/delete, and exits. A sibling process runs `aio_submit_cmd` in a tight loop
starting just before P's exit to keep the global cv hot. Expected if the §5.3
dangling-list scenario is real: a panic in `805bda30`/`805be1da` on the second/third
sibling submit (the aiod walking the reclaimed qe), not on P's exit. Run with a
control (sibling submits a normal request, P exits without any AIO) so a panic is
attributable. Do not run before O1 and a recovery plan.

---

## 7. Address appendix (14.00, this pass)

```
submit / FS
  805bc3b0  submit all qes ; 805bc6fb esi=0x80089169 ; 805bc70a call fo_ioctl
  805bc59e  qe+0x08 = token
  80c34ce4  FS ioctl dispatcher: cmp rcx,0x80089169 ; je 80c34f78
  805bf120  status helper: 805bf225 fo_ioctl(file,0x8004916b,&local_3c,cred,td)
  qe = 0x58 (805bae31/ae81), hdr/split = 0x58, obj/common = 0x30, desc = n*0x28
aiod
  805bd565  mtx_lock(engine+mode*0x20+0xd8)
  805bd58f  rbx = queue A head       805bd5c0  next
  805bd5d9  worker slot = qe->common->proc
  805bd9d1  mtx_unlock
  805bda30  r13 = qe->0x20 (hdr)     805be1da lock hdr+0x20
  805be205  dec [hdr+4]             805be209  qe->0x38 = 3
  805be219  lock xadd [file+0x28],-1
  805be240..258  hdr publish + waiter walk [hdr+0x50]
  805bdd07  slot = 0 (before cv_wait)    805bdd37 cv_wait(0x8370f2f0)
  805bb16a  cv_broadcast after aio_submit_cmd
drain / teardown
  805be8e0  process_exit drain ; 805be961 add target_aio_procs ;
            805be9b0/805bea1b cmp engine+0x4c0/+0x538 ; msleep
  805a33b0  process_exit_fd_closed ; 805a33eb call 805bcef0
  805bcef0  pass1: 805bd00b/805bd073 unlocked state read ; 805bd018..05a split
            805bcfe3/805bcf60 call 805bcac0 ; (805bcaf2 mtx_lock, 805bcb36 cmp state)
  805bcef0  pass2: 805bd0fd loop ; 805bd151 mtx_destroy(hdr+0x20)
            805bd18b fdrop(file) ; 805bd0d9 free(qe)
            805bd355 free(hdr) 805bd365 free(desc) 805bd375 free(qe array)
            805bd388 free(obj)
fdescfree
  80e0fced  invoke "process_exit"         80e0fd53 call handler(proc)
  80e0fe22  msleep (window)
  80e0fe77  invoke "process_exit_fd_closed"  80e0fed3 call handler(proc)
fdescfree callers: 80767473 (sigexit), 808f05e8 (exec terminal + ud2),
                   80b3434f (kthread_exit)
```
