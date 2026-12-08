# AIO exit-unlink → reclaim design — PS5 14.00 (re-scoped after probe529)

**Status:** read-only static design audit, 2026-12-06. No hardware, no console, no
commits. Only this file was written.
**Image:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`). VA→file =
`VA − 0xffffffff80200000`; all addresses are 14.00. Disassembled directly with
capstone 5.0.7 (helper `/tmp/opencode/aio_dis.py`); prior reports are cited where
their decode is reused.
**Inputs:** `subagent_aio_exit_unlink.md`, `subagent_aio_fresh_lifetime.md`,
`subagent_aio_completion_uaf.md`, `prolapse_build.md`, `reclaim_inventory.md`,
`hardware_results.md` (probe528 / run 1530; probe529 / run 1531),
`subagent_rtm_leak.md`, `subagent_diff_bughunt.md`.

---

## 0. Verdict (updated for probe529)

**Route A is CLOSED for a controlled primitive. It is also closed for a plain
free→use without a second process.** The unlink defect is real and
hardware-confirmed, but three independent static facts kill the no-sibling path:

1. **Process creation is credential-gated, not flag-gated.** `fork`, `vfork` and
   `rfork` all call `0x80810f20(cred)` as their first substantive act and return
   `EPERM` (`eax=1`) unless `cred+0x60` bit 62 is set. WebContent has bit 62 = 0
   (probe529: `rfork` = −1, errno 1; `fork` = −1, sandbox). No flag combination
   reaches `fork1`. There is no `pdfork`/`posix_spawn`/`clone` in
   `dump/sysent_1400.csv`.
2. **The exiting process cannot reclaim its own qe and cannot keep a thread
   alive.** The only caller of the teardown is the `process_exit_fd_closed`
   handler; whole-process exit is terminal and `exit1` has stopped the other
   threads. A same-process helper cannot issue a syscall after the free.
3. **The consumer is destroyed after the free, before any no-sibling wake can
   run it.** The same exit function that invokes the AIO teardown
   (`0x80e0f9f0`) later invokes `process_exit_vmspace_exited` → `0x805becc0`,
   which removes the proc from `target_aio_procs`, sets the two worker stop
   flags, wakes both aiods, **destroys the four per-mode mutexes** and
   **`bzero(engine, 0x5a8)`** (`0x805bee53`). The A-list head
   (`engine+mode*0x10+0x40`) is zeroed and the aiod exits at its stop-flag check
   (`0x805bdd53` → `0x805be529`). There is no “the aiod later loads the freed
   qe” unless a **different process** broadcasts the AIO cv in the short
   interval between the fd-closed free and this teardown.

The remaining hard requirements are therefore: (i) a second process that can
call `aio_submit_cmd` / allocate zone-128 chunks and (ii) a controlled reclaim
inside the exit window. No second process is obtainable from WebContent. The
only unexplored re-opening is browser site isolation (a cross-origin iframe in
its own WebContent process); §8 is the cheap test. Until that is proven, Route A
stays closed.

**This file still records the full would-be design** (fake-qe states, pointer
route, primitive chain, choreography, oracles) because it is the reference for
the sibling case if §8 finds a second process. Every step that requires a
reclaim is marked **[RECLAIM]**.

---

## 1. What probe529 changes, precisely

### 1.1 `fork`/`vfork`/`rfork` are all gated on `cred+0x60` bit 62

| syscall | handler | gate | fail |
|---|---|---|---|
| `fork` 2 | `0x80edb320` | `0x80edb345 call 0x80810f20(cred)`; `test eax,eax; je 0x80edb397` | `eax=1` → `EPERM` |
| `vfork` 66 | `0x80edb9b0` | `0x80edb9d5 call 0x80810f20(cred)`; `je 0x80edba27` | `eax=1` |
| `rfork` 251 | `0x80edba50` | `0x80edba7b call 0x80810f20(cred)`; `je 0x80edbaf3` | `eax=1` |

`0x80810f20` is exactly:

```
80810f20  mov rax,[rdi+0x60] ; shr rax,0x3e ; and eax,1 ; ret
```

i.e. `(cred[0x60] >> 62) & 1`. It is the same predicate used by `mdbg_*` and the
other privileged Sony paths; WebContent is known to fail it. The check is before
the `rfork` flag test at `0x80edba8c` (`test edi,0x90060000`), so **no rfork
flags help**. `fork` additionally appears sandbox-filtered (errno untouched in
the probe), but the kernel gate alone is sufficient.

There is no other process-creation entry: `dump/sysent_1400.csv` contains only
`fork`/`vfork`/`rfork`; `exec`/`posix_spawn` are sandboxed and exec is terminal
anyway.

### 1.2 The teardown is exit-only

`0x805bcef0` has exactly one direct caller: `0x805a33eb` inside the
`process_exit_fd_closed` handler `0x805a33b0`. That handler is invoked only from
`fdescfree`/`exit1` at `0x80e0fed3`. `close(fd)` never runs it. `805a33b0` is
reached by the event table, not a `call`, so the earlier “no caller” conclusion
was the only reason this looked reachable.

### 1.3 No same-process thread can be the reclaimer

`exit1` is terminal for the whole process (`sys_exit 0x80e0f8e0` →
`0x806fe9b0` → `0x80767473` → `0x80e0f9f0`; `sigexit` and exec-failure share
the same tail). By the time the fd table is freed, the other threads have been
stopped; even if one could run, the qe free is inside the exiting thread’s
`fdescfree`, and a reclaimer would have to allocate zone-128 *after* that free
and *before* the engine `bzero`. No user thread is scheduled in that interval.

---

## 2. The decisive new fact: the exit path tears the engine down after the free

`0x80e0f9f0` is the whole terminal exit body (the prior reports called the
fd-closed part “fdescfree”). Its handler order is straight-line:

```
80e0fced  dispatch "process_exit"            -> 805be8e0  drain
80e0fe77  dispatch "process_exit_fd_closed"  -> 805a33b0 -> 805bcef0
80e0fed3     call [handler]                  ; pass 1 + pass 2: free qe/hdr/desc/obj/common
80e0ff10  fd-table / other cleanup
80e0ff9b  vmspace cleanup (proc+0x200, 0x80c05770, ...)
80e1002a  dispatch "process_exit_vmspace_exited" -> 805becc0  (handler 8046db48)
```

`0x805becc0` (event string `0x815516f0`, registered at `0x805bc1fd`) does, when
`[engine+0x4a0] != 0` (i.e. an engine was ever initialized by this app):

```
805bed5d..bdbc  remove this proc from target_aio_procs  (0x837109c0 / +8)
805bedcc        cmp dword [engine+0x4a0],0 ; je skip
805bedd9        rax=[engine+0x4d8] ; mov dword [rax],1   ; worker-1 stop flag
805bedf9        call 8094b2f0(cv=0x8370f2f0, engine+0x4b0) ; wake worker 1
805bedfe        rax=[engine+0x550] ; mov dword [rax],1   ; worker-2 stop flag
805bee1e        call 8094b2f0(cv=0x8370f2f0, engine+0x528) ; wake worker 2
805bee23..4e   mtx_destroy(engine+0xd8 / +0xf8 / +0x118 / +0x138)  (806d0730)
805bee53        bzero(engine, 0x5a8)   (80460c20 = rep stosq)
```

and the aiod’s stop check is:

```
805bdd37  cv_wait(0x8370f2f0, 0x8370f2d0)
805bdd53  cmp dword [rbp-0x54],0      ; the flag whose address is engine+0x4d8
805bdd57  jne 805be529                ; kthread deregister + kthread_exit (ud2)
```

Consequences (PROVEN, instruction level):

* After `0x805bee53` the A-list head is zero. The dangling qe pointer is gone.
* After the two stop flags are set, the aiods do not scan; they exit at
  `0x805bdd53`.
* The four per-mode mutexes are destroyed before the `bzero`; a worker that
  tried to scan would take a destroyed mutex.

So the “free→use” the exit-unlink report predicted is **not automatic**. It
requires the aiod to be woken **between `0x80e0fed3` and `0x805bee5b`** by an
external `cv_broadcast`, and to win the mode mutex before it is destroyed. With
no second process, nothing broadcasts in that interval: the drain has already
forced the aiod quiescent, and the vmspace-exit wake sets the stop flag first.
The only post-exit actor is the kernel itself, which is shutting the engine
down.

This also explains probe528: the unlink differential is visible from the same
process (cancel path), but no crash/UAF followed, because the exit destroyed the
consumer.

### 2.1 `target_aio_procs` is a second, independent reason for the state-1 qe

The `process_exit` drain inserts the exiting proc into the global list
`0x837109c0` (`805be961..997`) and never removes it in that handler. The aiod’s
state-1 path compares `[qe+0x18]→+8` (the qe’s `common->proc`) against that list
and, on a match, unlocks and advances (`805bd620` → `805bd623` → `805bd5a5`)
without unlinking or finalizing. The removal is *not* at reap: it is at
`process_exit_vmspace_exited` (`805bed88..bdbc`) and at
`process_resume_phase2` (`805be750`). A dead proc never resumes, and the
vmspace-exit removal is immediately followed by the engine `bzero`.
So even in the tiny pre-`bzero` interval the state-1 qe is skipped, and after it
the queue no longer exists.

---

## 3. Fake-qe field table per state (instruction-level)

All states reach the unconditional prologue at the A-head walk:

```
805bd58f  rbx = [engine + mode*0x10 + 0x40]     ; A head = dangling qe
805bd5d1  rax = [rbx+0x18]                      ; common  (always)
805bd5d5  rax = [rax+8]                         ; common->proc
805bd5d9  [worker+0x10] = rax                   ; worker slot (engine+0x4c0/+0x538)
805bd5dd  eax = [rbx+0x38]                      ; state
805bd5e0  cmp eax,2 ; je 805bd630
805bd5e5  cmp eax,1 ; jne 805bd5c0              ; any other state: advance
```

**No state avoids `[qe+0x18]` and `[common+8]`.** State 3/4 cannot be used to
dodge the pointer requirement; they only advance.

| qe off | state 1 use | state 2 use | state 3/4 |
|---|---|---|---|
| +0x00 | `cmd` read at `805bd695` only if `engine[mode*4+0x1a0]!=0`; later finalize branch `805bdbc3` | not read before split | not read |
| +0x04 | not read (seq was only for the exit helper) | not read | not read |
| +0x08 | stored to `engine+mode*8+0x140` (`805bd7e0`/`805bd6fd`) | same | not read |
| +0x10 | `desc`: `[desc+8]` = nbytes at `805bd6aa` (split decision); finalize `805bdba4`, `805bdc0a`, `805bdc26`; copyout target `[desc+0x18]` | finalize only | not read |
| +0x18 | `common`: skip compare `805bd616..623`; finalize cred swap `805bdafa..bdb8c` | prologue + finalize | **read at 805bd5d1** |
| +0x20 | `hdr`: finalize `805bda30`, `mtx_lock(hdr+0x20)` `805bda4e`, `cmp/write [hdr+8]` `805bda57/5e`, `dec [hdr+4]` `805be205`, publish/waiter walk `805be240..258` | same (if split not finished) | not read |
| +0x28 | 0 for state 1; finalize reads it at `805bdc40` | `split`: `805bd630`, `+0x4a/+0x49` check `805bd653..663`, fields `+0x28/+0x2c/+0x30/+0x38/+0x4c`, `bcopy(split,worker,0x28)` `805bd8d6`, writes `+0x28`, `+0x38`, `+0x00`, `+0x10`, `+0x30` | not read |
| +0x30 | error; not a pointer | split arithmetic | not read |
| +0x38 | must be 1; finalize writes 3 at `805be209` | must be 2; set 2 by aiod at `805bd6ee` | must be 3/4 to be inert |
| +0x40 | `file`: finalize `805bdbe5/805bdc22/805bdc2f`, status query `805bdfbf`→`805bf120`, `lock xadd [file+0x28],-1` `805be219`, `fdrop` at 1 `805be226..233` | same | not read |
| +0x48 | `next` for the advance and for the non-chunked unlink `805bd720/805bd77f` | `next` for the split-path unlink `805bd974` | `next` for the advance |
| +0x50 | `prev` for the unlink (`805bd74a..75b`) | `prev` for the unlink | not read |

### 3.1 State 1 path, exactly

```
805bd5ea  if target_aio_procs == NULL -> 805bd682
          else lock list, walk: rcx=[rbx+0x18]; rcx=[rcx+8]
          if rcx == entry->proc -> 805bd5a5 (unlock, advance)
          else next; end -> 805bd670 (unlock) -> 805bd682
805bd682  if engine[mode*4+0x1a0] == 0 -> 805bd720
          else if [rbx+0] != 1 -> 805bd720
          else rax=[rbx+0x10]; rax=[rax+8]          ; desc->nbytes
               if rax <= engine[mode*4+0x1b0] || rax > 0x7fffffff
                  || rax <= engine[mode*4+0x190] -> 805bd77f
               else call 805bef70(qe,mode,worker)   ; build split
                    [rbx+0x38]=2 ; engine[mode*8+0x140]=[rbx+8]
                    -> 805bd9b0
805bd720  unlink rbx from A via [rbx+0x48]/[rbx+0x50]
          [rbx+0x38]=2 ; dec engine[mode*4+0x1c0] ; -> 805bd7dc
805bd77f  unlink variant; [rbx+0x38]=2 ; dec engine[...0x1c0] ; -> 805bd7dc
805bd7dc  engine[mode*8+0x140]=[rbx+8] ; drain B ; -> 805bd9b0
805bd9b0  devkit check; unlock engine+mode*0x20+0xd8; if rbx != 0 -> 805bda30
```

The finalize (`805bda30`) then:

```
805bda30  r13 = [rbx+0x20] (hdr)
805bda43  mtx_lock(hdr+0x20)
805bda57  if [hdr+8]==1 -> [hdr+8]=2
805bda66  second mtx_lock(hdr+0x20)
805bdafa  rdx=[rbx+0x18] (common): rax=[rdx], rsi=[rdx+8], rax=[rdx+0x10]
805bdb3f  curthread->td_ucred = common->cred
805bdb53  compare proc->0x200 / cred->0x200; if differ:
805bdb6d     proc->0x200 = common->cred ; lock add [cred+0x2e0],1
805bdb7c     call 80aed8f0 ; 805bdb8c call 804cdf20
805bdbc3  branch on [rbx] (cmd 1=read / 2=write)
805bdbe5  file = [rbx+0x40]; desc = [rbx+0x10]; split = [rbx+0x28]
          ... file status / read / write via 805bf120 / fo_read / fo_ioctl
805be1da  mtx_lock(hdr+0x20)
805be205  dec dword [hdr+4]
805be209  mov dword [rbx+0x38],3
805be210  rax=[rbx+0x40]; lock xadd [rax+0x28],-1; if 1 -> fdrop(file)
805be240  cmp [hdr+4],0; cmp byte [hdr+0xd],1; mov [hdr+8],eax; walk [hdr+0x50]
```

**The finalize consumes `common` as a live `{td,proc,cred}` triple, not merely a
readable pointer.** A KASLR-picked global with `+8 = 0` gets past the skip but
then derails at `805bdb1d` (`[proc+0x200]`), `805bdb28` (`[cred+0x200]`),
`805bdb74` (`[cred+0x2e0]`) and the cred swap. That is a harder requirement than
the brief’s “readable common whose +8 is a proc not in target_aio_procs”.

### 3.2 State 2 path, exactly

```
805bd630  r15 = [rbx+0x28] (split)
805bd634  test r15,r15 ; jne 805bd653
805bd639  log(NULL split)                  ; then falls through
805bd653  cmp byte [r15+0x4a],0            ; r15==0 => read at 0x4a -> kernel NULL fault
805bd658  jne 805bd8a1
805bd65e  cmp byte [r15+0x49],0 ; jne advance
805bd669  al=1 ; jmp 805bd8a3
805bd8a3  [split+0x49]=1 ; [worker+0x75]=al
          rdi=[rbx+0x28]; edx=[split+0x28]; [split+0x28]++
          bcopy(split, [rbp-0x88], 0x28)
          [worker+0x60]=split+0x30
          rax=[split+0x38]; chunk=engine[mode*4+0x190]
          if rax<chunk: [worker+0x38]=rax; [split+0x38]=0
          else: [split+0x38]=rax-chunk; [worker+0x38]=chunk;
                [split+0]+=chunk; [split+0x10]+=chunk
          if [split+0x4c]!=0: cmpxchg loop on [split+0x30]
          if [split+0x38]==0 || [split+0x4c]!=0 -> unlink rbx from A
          else -> 805bd9a2 (unlock -> 805bda30 finalize)
```

State 2 bypasses the `target_aio_procs` compare but **not** the prologue
`[rbx+0x18]→+8` read, and it still ends in the same finalize. Its only advantage
is the null-split panic at `805bd653` (a clean oracle), and the fact that a fake
split gives controlled reads/writes at `split+0x00/+0x10/+0x28/+0x30/+0x38`.
It does **not** remove the need for a controlled qe, and the finalize still
needs `common`/`hdr`/`file`.

### 3.3 State 3/4

`805bd5dd`: not 2, not 1 → `805bd5c0`: `rbx=[rbx+0x48]`; no write, no call.
The only access is the prologue read at `805bd5d1/5d5`. A freed qe in state 3/4
is therefore a read-only dangling-list walk; if the chunk was reused with a
non-canonical `+0x18`, the aiod faults, but there is no controlled operation.

---

## 4. The pointer problem (why even a reclaim would not be enough by itself)

A reclaimed fake qe must supply four pointers; the brief under-counts them:

1. **`qe+0x18` → common** must be a live `{td, proc, cred}` triple:
   - `[common]` = a thread pointer stored to `curthread+0x390` (`805bdb2f`);
   - `[common+8]` = a `struct proc *` used at `[proc+0x200]` (`805bdb1d`);
   - `[common+0x10]` = a `struct ucred *` installed as `curthread->td_ucred`
     (`805bdb3f`) and dereferenced at `[cred+0x200]`, `[cred+0x2e0]`.
   A zeroed global fails at the first `[proc+0x200]`. The cheapest live common
   is another **live AIO object’s** common in the same engine; without a second
   process there is none.
2. **`qe+0x20` → hdr**: needs `hdr+0x20` to be a lockable `mtx` (zeroed is fine),
   `hdr+4` a dword worth decrementing, `hdr+8` a dword, `hdr+0x50` a waiter list
   head. A KASLR-slid zeroed BSS global can satisfy the lock and gives a
   **targeted 4-byte decrement at global+4** — the best “clean” operation.
3. **`qe+0x40` → file**: `805bf120` dereferences `file->f_vnode` /
   `v_mount->mnt_fstype` and calls `fo_ioctl` through `f_ops+0x18`; `fdrop`
   uses `file+0x28`. A fake file needs a fake `f_ops` table at a **known kernel
   address containing attacker bytes**. We have no such address.
4. **`qe+0x10` → desc**: only a kernel buffer whose `+8` is the length and
   `+0x18` is a user copyout VA; it can point at a freed descriptor array, but
   that address is unknown to userland.

**KASLR is not the missing piece.** The RTM leak gives the boot slide and kernel
text/data (`slide = read64(reply+0x170) − 0xffffffff83b5c310`; cross-check
`reply+0x180 − 0xffffffff80d08650`). `netgetsockinfo(flags=0x10000|0x2)` leaks
`socket+0x4c0` (0x20 bytes) due to the `0x80aa4f9e..fba` bit-16 bypass, but that
is socket metadata, not the address of a user-controlled chunk (whether it
contains a pointer is INFERRED). **The missing fact is a kernel heap pointer to
a user-controlled zone-128 chunk** (our fake qe/split/f_ops), plus a controlled
allocator. Neither leak provides it.

Even with a fake qe, the operation set is:
* `dec dword [hdr+4]` (known global → targeted 4-byte decrement);
* `mov [hdr+8],eax`, `mov [qe+0x38],3` (writes into chosen/freed memory);
* `lock xadd [file+0x28],-1` and `fdrop` via fake `f_ops` (arbitrary call if a
  fake f_ops table exists);
* the transient cred swap (common->cred installed on the aiod thread).
That is a real primitive class, but it is downstream of the four pointers above.

---

## 5. Reclaim choreography (sibling-only; unavailable after probe529)

The prior design is preserved here for the §8 contingency. It assumes a second
process **P** and a victim **V**.

| actor | action |
|---|---|
| P | `aio_submit_cmd(cmd=1, mode=3, n=1, desc=blocking read)` on an idle pipe; the aiod workers block on P’s request, worker slot = P’s proc. |
| V | `aio_submit_cmd(cmd=1, mode=1, n=1, desc=read, token=0)` → first A insert, `qe+4=0`, state 1. Then exit (or fatal signal) immediately. |
| V exit | `process_exit` drain: inserts V into `0x837109c0`; slot = P ≠ V, so no wait. `process_exit_fd_closed`: pass 1 helper searches B for `qe+4=0`, returns 3, no unlink; pass 2 free(qe) at `805bd202`; `engine[mode*4+0x1c0]` stays nonzero. |
| P (window) | spray zone-128 [RECLAIM]: `bind`/`connectat` namelen 0x51..0x60 (120), `sendmsg`/`sendto` namelen 0x51..0x60, `readv`/`writev`/`sendmsg` iovcnt 4–7 (64/80/96/112), `aio_submit_cmd` count=2/3 (0x50/0x78, persistent). Then `aio_submit_cmd` (any mode) → `cv_broadcast(0x8370f2f0)` at `805bb16a` → the aiod walks the dangling A head. |
| aiod | `805bd58f` loads the freed qe; `805bd5d1` derefs fake common; state 1 → skip check (fake proc ≠ V) → finalize. |

Constraints the prior design under-weighted:

* **The window is inside V’s exit**, between `0x80e0fed3` (free) and
  `0x805bee5b` (`bzero`). The aiod must be woken and must take the mode mutex
  before `0x805bee23`. After `bzero` the list head is gone. A post-exit wake
  (the old plan) is too late.
* **The qe itself must be reclaimed**, because the real `common->proc` is V and
  V is in `target_aio_procs` until `0x805bedbc`; the state-1 skip then avoids
  the finalize. A spray that lands only on *other* objects does nothing.
* **The Sony allocator quarantines frees**: `free 0x80e31770` → `0x80644ab0`
  appends to a 125-deep per-CPU quarantine (`cache[0]`); `malloc 0x80e314c0`
  pops the separate stock (`cache[1]`). A single free is invisible to the next
  allocation (hardware-measured, `hardware_results.md` 2026-12-04). The spray
  must exceed ~125 same-zone frees/allocations, or be a self-draining
  allocate/free storm, to pull the qe out of quarantine.
* **The engine may be per-process, not shared.** The `process_exit_vmspace_exited`
  teardown destroys the engine on any proc exit; if the aiod is per-process,
  P’s blocking request is in P’s engine and cannot hold V’s aiod. The prior
  “same-appid shared engine” assumption is unverified (see §7). If per-process,
  the choreography cannot keep V’s aiod away, and V’s own request is either
  processed (state 2) or the drain waits on V (slot = V), both of which prevent
  a dangling state-1 entry.

**Verdict for §5:** with a sibling, the window exists but is tiny and requires
the reclaim to land inside the exit; without a sibling, P does not exist and the
engine teardown closes the window.

---

## 6. Staged oracle plan

**O1 (already done, probe528).** Cancel differential: first submission in a
fresh mode is not cancelled (status 0x2), second is (0x4). Proves the `qe+4`
list misselection. No UAF, no reclaim.

**O2 (read-only list-head check).** Not runnable as written: there is no
arbitrary kernel read. `get_aio_debug_request_info` (727) re-validates the id
entry (`state==3`) and the teardown clears the entry (`805a33f0 and byte
[entry+0x26],0xfd`), so it cannot read the freed obj. A debugger is not
available. O2 stays theoretical.

**O3 (panic-class, sibling-only).** The cleanest controlled panic is the
state-2 null-split deref:

1. `aio_init` (670) with `cfg[2]=1` and chunk size/threshold `0x1000001`
   (`805bb1c0` writes mode1 `0x194`/`0x1a4`/`0x1b4`; the aiod reads
   `engine+mode*4+0x1a0/0x190`).
2. V submits a **large READ** (`cmd=1`, `nbytes > 0x1000001`) in a fresh mode.
   `805bd682` → `805bef70` builds a split, state=2, and the qe stays in A
   (chunked path).
3. P blocks the aiod elsewhere (mode 3), so the drain sees P’s proc and does not
   wait for V.
4. V exits: pass 1 state=2 frees the split and sets `qe+0x28=0`
   (`805bd018..05a`); `805bcac0` searches B for `qe+4=0`, returns 3; pass 2
   frees qe.
5. P releases its blocker and/or submits to broadcast; the aiod walks the freed
   qe, `[rbx+0x38]=2`, `r15=[rbx+0x28]=0`, `805bd653` reads `[0x4a]` → **kernel
   NULL-page fault at CR2=0x4a, RIP=0x805bd653**. If the aiod instead continues
   via `805bd8b6` on a stale `r15`, the fault is at `[0+0x28]` (CR2=0x28).
   A hit is a panic with those RIPs; a miss is a clean return/no panic (the qe
   was completed, or the engine teardown won).
   Panic risk: intentional, but confined to the expendable console.
6. Control: same flow with a small READ (no split, state 1) — no `805bd653`
   panic; if it panics elsewhere, the attribution is different.

**No-sibling run.** The same payload without P is expected to be a **negative**:
V exits, the aiod is quiescent, `process_exit_vmspace_exited` zeroes the engine,
no panic. That is a useful confirmation of §2 but not a UAF proof (no control to
attribute a miss). Do not spend a boot on it unless a sibling test is
simultaneously instrumented.

---

## 7. PROVEN vs INFERRED

**PROVEN (instruction level, 14.00):**
* `fork`/`vfork`/`rfork` all gate on `0x80810f20` = `cred[0x60] bit 62`; the
  gate precedes the rfork flag test; failure is `eax=1` (`EPERM`). No other
  process-creation syscall exists.
* `805bcef0` is called only from `805a33b0` ← `process_exit_fd_closed`; the
  teardown is whole-process-exit only (no `close()` path).
* The terminal exit body `0x80e0f9f0` dispatches, in order: `process_exit`
  (`80e0fced`), `process_exit_fd_closed` (`80e0fe77`, the qe free), then
  `process_exit_vmspace_exited` (`80e1002a`).
* `805becc0` removes the proc from `0x837109c0`, sets two stop flags, wakes both
  aiods, destroys the four mode mutexes (`805bee23..4e`), and `bzero(engine,
  0x5a8)` (`805bee53`, `80460c20` = `rep stosq`).
* The aiod stop check is `805bdd53` → `805be529` (kthread exit).
* The A-head walk derefs `[qe+0x18]→+8` unconditionally for every state
  (`805bd5d1/5d5`); state 1 then applies the `target_aio_procs` skip
  (`805bd5ea..623`); state 2 without a split panics at `805bd653`; state 3/4
  advance.
* The finalize uses `common` as `{td, proc, cred}` and performs the cred swap
  (`805bdafa..bdb8c`), then the hdr lock/decrement, qe state write, and file
  refcount/fdrop (`805bda30..805be25c`).
* The allocator’s 125-deep quarantine and separate stock cache are the model in
  `hardware_results.md` (2026-12-04), consistent with `free 0x80e31770` →
  `0x80644ab0` and `malloc 0x80e314c0`.

**INFERRED / open:**
* That the engine is per-appid-shared (the prior choreography) vs per-process.
  The `process_exit_vmspace_exited` teardown on any proc exit suggests the
  shared-engine design would be fragile; this must be settled before any
  sibling attempt.
* That no existing peer process (browser UI, network/GPU process, another
  renderer) can be made to call `aio_submit_cmd` or allocate our zone-128 bytes.
  The browser userland is not in the kernel image; §8 is the empirical test.
* That the freed qe/common chunks stay mapped (no reuse) in the no-sibling case.
  If a later kernel allocation reuses them with garbage, the aiod’s prologue
  read can fault (DoS), but that is not controlled.
* Whether `netgetsockinfo`’s `socket+0x4c0` block contains a kernel pointer
  (would be a heap-leak candidate, not a fake-chunk address).

---

## 8. The exact next payload to build

**probe530 — “is there a second controllable WebContent process?”** This is the
only fact that re-opens Route A without `fork`.

* Serve the exploit page from **origin A** (`http://host:9021/…`) and a second
  copy of the same page from **origin B** (a second port or host). Page A creates
  a cross-origin `<iframe src="http://host:9022/…">`; both copies run the same
  native `getpid` beacon (`syscall 20`) and print `P530A/P530B pid=…`.
* If the pids are **equal** → single WebContent process; Route A is closed, move
  to another family.
* If the pids **differ** → the browser isolates origins into separate
  WebContent processes. That is a second controllable process **without
  `rfork`**. Then:
  - probe530b: check whether both pids share the AIO engine/appid (submit in A,
    read `get_aio_debug_submit_info(pid=B)` from B or vice versa; if both see
    the same engine context, the shared-engine assumption holds).
  - probe531: the sibling O3 of §6.3 (P blocks mode 3; V large first READ mode
    1 + exit; P sprays zone-128 and wakes inside the exit window; expect the
    `805bd653` panic). Even then, note the reclaim must beat `0x805bee5b` and
    the 125-deep quarantine; a single `bind(120)` is not enough.
* If the iframe cannot run the native exploit (CSP/origin restrictions, or the
  browser refuses a second renderer), the answer is “no second process” and
  Route A is closed.

**Do not build** a no-sibling “reclaim” payload that assumes a post-exit aiod
walk: §2 shows the engine is zeroed and the workers are stopped after the free.

---

## 9. Address appendix (14.00)

```
process creation
  fork 80edb320 ; vfork 80edb9b0 ; rfork 80edba50
  gate 80810f20: (cred[0x60]>>62)&1 ; fail eax=1 at 80edb397/80edba27/80edbaf3
  rfork flag test 80edba8c (after the gate)
exit / teardown order (function 80e0f9f0)
  80e0fced dispatch process_exit        -> 805be8e0
  80e0fe77 dispatch process_exit_fd_closed -> 805a33b0 -> 805bcef0
  80e0fed3   call [handler]             ; free qe 805bd0df/805bd202
  80e0ff30..80e1001e fd/vmspace cleanup
  80e1002a dispatch process_exit_vmspace_exited -> 805becc0
engine teardown 805becc0 (thunk 8046db48, event 815516f0, reg 805bc1fd)
  805bed5d..bdbc remove proc from 837109c0
  805bedcc cmp [engine+0x4a0],0
  805bede0 [engine+0x4d8]=1 ; 805bedf9 wake worker1
  805bee05 [engine+0x550]=1 ; 805bee1e wake worker2
  805bee23..4e mtx_destroy engine+0xd8/f8/118/138 (806d0730)
  805bee53 bzero(engine,0x5a8) (80460c20)
aiod stop
  805bd489 cmp [engine+0x4a0],0 (startup) ; 805bdd37 cv_wait 8370f2f0
  805bdd53 cmp [rbp-0x54],0 ; jne 805be529 (kthread exit)
target_aio_procs
  head 837109c0, free 837109c8 ; insert 805be961..997
  remove at vmspace_exit 805bed5d..bdbc ; at resume 805be750/805be7cc..82c
  insert at suspend 805be5f0/805be60f
aiod walk
  805bd58f A head ; 805bd5d1 [qe+0x18] ; 805bd5d5 [common+8] ; 805bd5d9 slot
  805bd5dd state ; 805bd5e0 je 805bd630 ; 805bd5e5 jne 805bd5c0
  805bd5ea..623 skip ; 805bd620 cmp ; 805bd623 je 805bd5a5 (advance)
  805bd630 split ; 805bd653 [split+0x4a] (NULL fault) ; 805bd8a3 split body
  805bd682 config ; 805bd720/77f unlink ; 805bd9b0 unlock ; 805bda30 finalize
finalize
  805bda30 hdr=[rbx+0x20] ; 805bda43 lock hdr+0x20 ; 805bda57 hdr+8
  805bdafa common ; 805bdb3f td_ucred=common->cred ; 805bdb53..bdb8c swap
  805bdbe5/805bdc22 file=[rbx+0x40] ; 805bdc40 split=[rbx+0x28]
  805be1da lock hdr+0x20 ; 805be205 dec [hdr+4] ; 805be209 [rbx+0x38]=3
  805be219 lock xadd [file+0x28],-1 ; 805be226..233 fdrop
  805be240..258 [hdr+8] ; [hdr+0xd] ; walk [hdr+0x50]
aio_init 805bb1c0 -> engine writes 0x174/0x184/0x194/0x1a4/0x1b4/0x178/0x188/0x198/0x1a8/0x1b8/0x17c/0x18c/0x19c/0x1ac/0x1bc
  cfg[2] -> engine+mode*4+0x1a0 (split enable) ; chunk -> +0x190 ; threshold -> +0x1b0
allocator
  malloc 80e314c0 ; free 80e31770 -> 80644ab0 ; 125-deep quarantine (hw)
leaks
  RTM slide: reply+0x170 - 0xffffffff83b5c310 ; reply+0x180 - 0xffffffff80d08650
  netgetsockinfo 80aa4f40 bit16 bypass ; socket+0x4c0 copy at 80aa5a65
```
