# Sony table/handle families — general-malloc UAF audit (14.00)

**Status:** static only, 2026-11-30. No hardware, no network, no commits.
**Image:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, build root `J03984597`);
`TEXT_BASE 0xffffffff80210000`, text file offset `VA − base + 0x10000`; data
`0xffffffff80ef0000` → `+0xcf0000`, `0xffffffff81c95000` → `+0x1a95000`.
**Method:** capstone 5.0.7 linear disassembly of every claimed address, Ghidra
decompiles in `dump/tmp_audit/out/` and `dump/ghidra_out/syscalls/` used only as
hints. Cross-checked against `research/subagent_netcontrol.md`,
`subagent_netevent_audit.md`, `subagent_netcontrol_siblings.md`,
`audit_sony_objects.md`, `subagent_aio_sony.md`, `subagent_syscall_sweep2.md`.

**Question:** a triggerable use-after-free on a **general-malloc** object
(`M_TEMP`/`M_KQUEUE`/`M_IOV`/`M_SONIC` or a Sony malloc) in the reachable
table/handle families, where the freed memory can be reclaimed with
attacker-controlled bytes and later used as a pointer/function pointer.

**TL;DR — none found.** No new general-malloc UAF is reachable in the audited
families. The addendum's slopkit shape was specifically re-audited: in 14.00 the
AIO waiter nodes are still heap (`malloc(n*0x38)`) but the protocol is now
serialised by `reqhdr+0x20` **and** by the waiter's id-entry shared `sx`, which
is enough to close it. The only live UAFs in the whole set are on
`struct socket` (dedicated UMA zone) in netcontrol, already known and previously
rated low value. `evf`/`osem` are safe refcount+drain+id-sx designs; `ktimer`
is a dedicated 0x120 zone with its own refcount and an unresolved (BSS) ops
table destructor, which is the only remaining async-item hypothesis.

---

## 0. Per-family table

`S` = per-process id table `proc+0xc48`; "entry sx" = the `sx` at id-entry
`+0x00`, held shared by `0x805a2620` and exclusive by `0x805a29e0`. All
addresses are 14.00 VAs. "General malloc" means `malloc()` (`0x80e314c0`) /
`free()` (`0x80e31770`), i.e. a reclaimable zone; a UMA zone is called out.

| # | Family (syscalls) | Object, allocator | Shared table / lifetime rule | Free path(s) | Consumer | Verdict | Conf. |
|---|---|---|---|---|---|---|---|
| 1 | **netcontrol 99** | per-process netevent entry, `malloc(0xa38,0x101)` at `0x80557920`/`0x80557955` → 4096 zone | global list head `0x8369f450`, mutex `0x8369f448`; `ifp+0x570` 3-slot table (global fallback `0x83f018e0`); slot `+0x08` = bare `struct socket *` + one `fget` ref | process-exit hook `0x80558200`: unlink under `0x8369f448` at `0x80558221`, clear `sock+0x3a8` for `sock+0x498==pid` across six pcb lists (`0x8055833e`/`0x8055837a`, …), `free(entry)` `0x805587ae` | netevent cmds hold `0x8369f448` across lookup + 0xa0/0x20 copy; slot table walked by notify `0x80cf3a70` | **(c)** entry lifetime safe; **(a/b) known socket UAF** in notify (see §3) — dedicated zone | high |
| 2 | **netevent 0xa0** (`0x20000012/0x20000025`, `0x10000012/0x10000025`) | 0xa0 slice of the entry (`entry+0x14+idx*0xa0`) or static table `0x83f018e0` for idx 0x10–0x13; cache pointer at `sock+0x3a8` | socket cache is recomputed by `0x805593e0` under the entry-list mutex (slot arithmetic `0x80559438`, global-table path `0x80559453`, store `0x80559467`); sockets are zeroed at alloc (`0x8070feb0` uses `uma_zalloc(zone,0,0x101)` = M_ZERO) and get `+0x498=pid` at `0x80e60870`; cache set at create `0x8070fe65`, accept/sonewconn `0x80710482`, apply `0x8071497f` | same `0x80558200` process-exit walk clears `sock+0x3a8` (under `sock+0x238`/`+0xf0`) before the entry is freed | read under `sock+0x238` at `0x8055a661` (`+0x20`), `0x8055afa9` (`+0x20`,`+0x60`), `0x80559737` (`+0x2c`,`+0x2e`) | **(c)** safe: pointer is into the owning process's live entry, cleared at exit before free | high |
| 3 | **evf 538–546** | object `malloc(0x58,0x102)` call at `0x80dd81a2`; name `malloc(0x20)` call at `0x80dd8145` — general malloc (64/128 zone) | id table `proc+0xc48`, type `0x110`; entry sx held shared for the whole syscall; name registry `0x83de5a78` for named objects; refcount `obj+0x50`, waiters `obj+0x4c` | delete `0x80dd8310`: drain `0x80dd7e70` → entry sx exclusive re-lookup → `id_free 0x805a2570` → refcount-- under name lock (`0x80dd83e8`) → `free` `0x80dd840a`/`0x80dd8415`; close `0x80dd8a80` → `free` `0x80dd8b24`/`0x80dd8b2f` | wait `0x80dd7500`; set/clear/trywait take shared sx + object mutex | **(c)** safe; waiter node is on the **caller stack** (`[rbp-0x60]` linked at `0x80dd769b`, count `+0x4c`), drain unlinks and waits for 0 | high |
| 4 | **osem 549–556** | object `malloc(0x60,0x102)` at `0x80e3ea3a`; name `malloc(0x20)` at `0x80e3e9dc` — general malloc (128 zone) | same id table, type `0x120`; refcount `+0x54`, count `+0x40`, waiters `+0x50` | delete `0x80e3eb80`: drain `0x80e3e6e0` → xlookup → `free` `0x80e3ec7a`/`0x80e3ec85`; open/close `0x80e3f030`/`0x80e3f190` | wait `0x80e3df10`, post `0x80e3e3b0`, cancel `0x80e3e530` | **(c)** safe, same stack-node + id-sx + drain structure | high |
| 5 | **ktimer 235–239** | per-proc ctx `malloc(0x120,0x102)` at `0x808c8884` (stored `proc+0x3b8`); timer objects **dedicated UMA zone** `0x83b558f8`, `uma_zalloc` `0x808c8a71` | ctx lock `proc+0x148`; slot array `ctx+0x20[id]`, id 3..0x1f; per-object mutex `+0x18`, refcount `+0x9c`, flags `+0x98`, clock-ops table `0x83b55830` indexed by `+0xa8` | delete `0x808c8fd0`: mark `+0x98`, `msleep` while `+0x9c>0`, call ops destructor `[table+0x10]` (`0x808c90f7`), clear slot `0x808c913e`, `uma_zfree` `0x808c915a`; the 10-byte callback thunk `0x808ca450`→`0x808ca2b0` (type 0) deletes all slots and `free(ctx)` `0x808ca403` | settime `0x808c91c0`, gettime `0x808c93d0`, getoverrun `0x808c9570` read the slot under `ctx lockdown`, then take `obj+0x18` and inc/dec `+0x9c` | **(c)** likely safe; **dedicated 0x120 zone**; ops table is BSS (runtime pointers) so the destructor (drain vs stop) was not resolved — hypothesis §3 | med |
| 6 | **namedobj 557/558** | record `malloc(0x18)` + name `malloc(0x20)`, both at `0x80cec8b0`; type = `0x1000\|(u16)subtype` | per-proc id table only; no open and no name consumer; record `+0x10` is uninitialised and never read by the kernel | delete `0x80ceca30`: `id_lookup_exclusive` (type match) → `id_free` → release → `free(name)`, `free(rec)` | none on 14.00 (`mdbg_service` gated) | **(c)** safe; user-controlled type only aliases 0x1000–0x1fff (evf/osem/budget/AIO are 0x110/0x120/0x2000/0x160) | high |
| 7 | **budget 568–571, 609/610/650** | `malloc(0x48)`; global/per-proc type table | budget mutex `+0x28`; refcount `+0x38`; kqueue ref `+0x44` | delete `0x807afc10` (cred-gated), object freed under the budget lock; `kqueue_close` unref `0x807af530` | get `0x807aff20`, set `0x807b0210` copy under the lock | **gated** (cred bit 62 `0x80810f20` + authid E); no reachable free | high |
| 8 | **acinfo 718–720 / fgcinfo 729–731** | **no per-record malloc**: 64–100 × 0xc8 records embedded in a global app object (type `0x8010`, `obj+0xc0`; fgcinfo array `obj+0x5b8`) created by `0x80c07170` (begin_app_mount) | global id table `0x83da4530`; global sx `0x83dedfb0` serialises add/delete/get | delete only memsets a 0xc8 slot (`0x80c0c710`, `0x80c0ce40`) | add/get under the sx | **gated** (authid 6/7/0xf: `0x80810fd0`/`0x808110a0`/`0x808110e0`; object also app-created); no free path to attack | high |
| 9 | **workspace_ctrl 722** | `malloc(count*8)` ≤ 0x2000 per call | none, freed in-syscall | n/a | n/a | **gated**: handler `0x8085bbd0` needs `boot_mode==2` (`0x80d2d1c0`) or 3/4 (`0x80d2d1e0`); retail denied | high |
| 9b | **ampr_ctrl_debug 721** | none (stack buffers only) | cmd 1..5, per-cmd exact lengths (8/0x18/…); cmd 2 needs cred bit 62 `0x80810f20` (`0x8084e8d4`) | n/a | copyin/copyout only; calls app-state helpers `0x80cf25f0`/`0x80cf2630` | **no lifetime object**; partly gated, no malloc/free | high |
| 10 | **apr_* 700–704** | `apr_submit` node `malloc(0x30)` at `0x8084c6ba`; resolve/count buffers | `proc+0x578 != 0` appmgr ctx via `0x80c06530`, appid <0x1000 or 0x10300 | node freed only on submit error `0x8084c747` (success is consumed by the appmgr worker); no user-controlled length bug | msleep/wakeup RPC in `0x8084c560` | **gated** (app ctx); no reachable general-malloc free-with-pending-consumer | high |
| 11 | **ipmimgr 622** | handle table objects | every backend resolves a `referIpmiCB` handle (`0x80816b10`); handles only by cmd 0/2/4, authid/peer gated | object-gated | — | **gated**; C1/C2 remain handle-gated (`subagent_ipmi_backends.md`) | high |
| 12 | **cffmgr 732** | — | `cap_check(0x2b3)`, fixed 0x48 copyin | — | — | **gated** | high |
| 13 | **AIO 661–670** (addendum shape) | waiter array `malloc(n*0x38)` at `0x805b8ea1` (n ≤ 0x80) — general malloc, 64/128/256/… zone | nodes linked into `reqhdr+0x50` under `reqhdr+0x20`; waiter holds the AIO object's id-entry sx **shared** for the whole syscall | unlink under `reqhdr+0x20` at `0x805b9730`/`0x805b96e6`; entry sx released `0x805b97f1`; array `free` `0x805b98bf` | completion worker `aio_worker_entry2` `0x805bd3b0` walks the list under `reqhdr+0x20` | **(c)** safe: see §2 — the 13.60 persistent-dangling stage is gone | high |

`(a)` genuine UAF on general malloc · `(b)` UAF on dedicated zone · `(c)` safe
refcount/mutex lifetime.

---

## 1. Why the entry/slot tables cannot dangle (netcontrol/netevent)

* `0x80558200` unlinks the `0xa38` entry under `0x8369f448` **before** the
  `free` at `0x805587ae`; every netevent command (`0x80557ac0`, `0x80558130`,
  `0x80558f10`, `0x80558fd0`, `0x805591f0`, `0x805592d0`, `0x805593e0`) holds
  the same mutex across the lookup and the copy. `cmd 0x10000012`'s
  cross-PID selector (`data+0x90`) is an access-control bug, not a lifetime
  bug: the entry pointer is still resolved under the mutex and the copy is
  clipped to 0xa0.
* The socket cache `sock+0x3a8` is recomputed by `0x805593e0` while holding the
  entry-list mutex, so it always names a slot of a live entry **of the socket's
  own pid** (`sock+0x498`). The process-exit walk clears it (e.g.
  `0x8055833e`/`0x8055837a`) before the free. Sockets are `M_ZERO` at alloc, so
  a recycled socket cannot inherit a stale cache from a previous process.
* Residual, LOW-confidence gap (hypothesis, not a WebContent primitive): a
  socket that outlives its creator *and* is not in one of the six pcb lists at
  the creator's exit would keep a pointer into the freed entry. Moving an fd to
  another process needs `SCM_RIGHTS`/`rdup`; WebContent can create socketpairs
  but has no second process to hand the fd to (`fork` blocked, `rdup`
  `cap_check(0x2ab)`). If that ever changes, the 0xa38 entry is a 4096-zone
  general-malloc object and its 16 slots are fully attacker-controlled through
  `cmd 0x20000012` — a high-value reclaim target. Recorded as a design gap, not
  a trigger.

---

## 2. The addendum shape: AIO waiter nodes in 14.00 (closest match, still closed)

The 13.60 public primitive (slopkit `bagagwa.js`): `aio_multi_wait(mode 0)`
links a heap `0x38` waiter node into `reqhdr+0x50`; the request stays pending,
the node is freed, a pending request retains the dangling pointer, osem objects
reclaim it, and the completion waker does `dec [node]`, `[node+0x20]=status`,
`lock [node+0x10]+0x18`.

14.00 still allocates a **heap** node array, but the lifetime is now correct:

```
0x805b8e91  imul rdi, r14, 0x38           ; n * 0x38
0x805b8ea1  call malloc(rdi, type, 0x102)  ; node array
...
0x805b909f  [rbp-frame+0x18] = reqhdr+0x20
0x805b90a7  mtx_lock(reqhdr+0x20)          ; list insert is under the reqhdr mutex
0x805b9347  mtx_unlock(reqhdr+0x20)
...
0x805b9361..0x805b97f1  wait returns, per-node unlink:
0x805b9730  mtx_lock(reqhdr+0x20)          ; unlink one node under the same mutex
0x805b96e6  mtx_unlock(reqhdr+0x20)
0x805b97f1  release id-entry shared sx     ; after the unlink loop
0x805b98bf  free(node_array)
```

Node layout (14.00): `+0x00` = &stack counter/channel, `+0x08` = &stack mode-2
counter, `+0x10` = &stack mutex base (the waker locks `+0x18` of it),
`+0x18` = reqhdr, `+0x20` = status, `+0x28` = id-entry, `+0x30` = next.

Completion worker `aio_worker_entry2` (`0x805bd3b0`) holds the reqhdr mutex for
the **entire** waiter walk:

```
0x805be1da  r12 = reqhdr+0x20
0x805be1fc  mtx_lock(reqhdr+0x20, 0x80000)
0x805be205  dec dword [reqhdr+4]            ; remaining
0x805be258  [reqhdr+8] = 3 or 4             ; completed
0x805be25c  rbx = [reqhdr+0x50]             ; waiter list head
0x805be2a6  [rbx+0x20] = [reqhdr+8]         ; status write
0x805be2b1  mtx_lock([rbx+0x10]+0x18)       ; waiter's stack mutex
0x805be2b9  dec dword [[rbx]]               ; stack counter
0x805be277  wakeup([rbx])
0x805be28f  rbx = [rbx+0x30]                ; next
0x805bd520  mtx_unlock(reqhdr+0x20)         ; only after the last node
```

Two independent serialisations close the slopkit stage:

1. the waiter's unlink takes `reqhdr+0x20` per node, and the worker never
   releases it inside the walk, so the node array cannot be freed while the
   worker follows the chain;
2. `aio_multi_delete` (the only path that frees the reqhdr) needs the AIO
   object's id-entry `sx` **exclusive** (`0x805a29e0` at `0x805b8760`), while the
   waiter holds it shared for the whole syscall (`0x805b8f54` lookup →
   `0x805b97f1` release). A live waiter therefore pins the reqhdr through the
   delete. With no live waiter the `[reqhdr+0x50]` walk is a single NULL check
   and finishes long before the delete's free path.

Conclusion: the "pending op retains freed heap node" shape is **not reachable
on 14.00 AIO**. The only residual is a micro-race where `aio_multi_delete`
reads `remaining==0` unlocked (`0x805b86f2` unlocks `reqhdr+0x20` before the
`remaining`/`completed` re-check at `0x805b8733`/`0x805b873d`) and frees the
0x58 reqhdr while the worker is still between `0x805be258` and `0x805be25c`;
that window is a few instructions and the delete's path is orders of magnitude
longer. A UAF **read** of `reqhdr+8` per remaining node is the only theoretical
effect; not a practical trigger.

---

## 3. The only live UAFs: `struct socket` (dedicated UMA zone)

These are the known Sony table defects and do **not** meet the general-malloc
goal. Re-confirmed, not re-litigated:

* **netcontrol notify** `cmd 0x20000010`, `0x80cf3a70`: socket copied from slot
  at `0x80cf3b40`, both locks released `0x80cf3bac`, used at `0x80cf3bce`
  (`[S+0x76]=4`), `0x80cf3be8` (`lock S+0xf0`), peer read `0x80cf3be1`. Free via
  `cmd 0x20000007` + `close` → `soo_close`/`sofree`/`sodealloc` `0x807107c0`.
  Window: two instructions; `mutex_lock(S+0xf0)` is the part that can block.
* **peer link** `0x80715b40` (reachable from `shutdown` 134, `netabort` 101,
  netcontrol notify): peer captured `0x80715c94`, full `0x80b2d650` call
  `0x80715cc1`, use `0x80715d3c`; second block `0x80715e82`/`0x80715ee2`.
  Wide window, but `struct socket` UMA only; the indirect call is CFI-checked
  against `0x80b2d650`'s table, and `+0x190` is kernel-set by the protocol, not
  by a reclaiming object. Callout flavour `0x80738a90` is the same object.
* Reclaim idea if this is ever revisited: the socket zone is not general
  malloc, but the *peer field* `+0x448` is settable by `netcontrol cmd
  0x20000024` and the name `+0x4c0` by `socketex`; a socket-spray reclaim can
  therefore make `r14` a live attacker-shaped socket before the stale write.
  This is the same conclusion as `subagent_netcontrol_siblings.md` §4.

`ktimer` is the only unresolved async consumer on a non-socket object: a
0x120 dedicated-zone timer whose ops destructor is called at `0x808c90f7`
through a BSS table (`0x83b55830+0x10`). If that destructor is `callout_stop`
rather than `callout_drain`, an in-flight clock callback can race
`uma_zfree` at `0x808c915a`. We could not resolve the table pointer statically
(it is BSS, filled at boot); the `+0x9c` refcount is only taken by
settime/gettime, not visibly by the callout. **Hypothesis, low-medium
confidence**, dedicated zone (not general malloc).

---

## 4. Ranked shortlist

1. **None on general malloc.** No ranked candidate meets the brief.
2. `netcontrol` notify socket UAF (`0x80cf3b40`/`0x80cf3bac`/`0x80cf3bce`) —
   live, socket zone, two-instruction window.
3. `netcontrol` peer UAF (`0x80715c94`/`0x80715cc1`/`0x80715d3c`) — live, wider
   window, socket zone, CFI-checked indirect call.
4. `ktimer` callout vs `uma_zfree` — hypothesis only; needs the clock-ops
   destructor (BSS table `0x83b55830`) or hardware.
5. **Closed:** AIO waiter-node shape (§2), `evf`/`osem` (§0 rows 3–4),
   `namedobj`, `acinfo`/`fgcinfo`, `workspace_ctrl`, `ampr_ctrl_debug`,
   `apr_*`, `budget`, `ipmimgr`, `cffmgr`, and kqueue `EVFILT -15` (timing
   window closed, `PHASE2_PLAN.md` §12).

## 5. What would change the verdict

* A WebContent-reachable way to move a socket fd to another process
  (`SCM_RIGHTS` to a system peer, a working `rdup`/`cap_check(0x2ab)`, a
  persistent `socketex` name) would revive the netevent `0xa38` dangling-cache
  path in §1 — a 4096-zone general malloc whose 16×0xa0 slots are fully
  attacker-controlled. This is the single highest-value "if".
* Resolving the `ktimer` clock-ops table (runtime read or a boot-time dump)
  would settle §3's last hypothesis.
* Any change to `aio_multi_wait`'s id-entry shared lock or to the
  `reqhdr+0x20` scope in `aio_worker_entry2` would reopen §2.

## 6. Sources / files used

`dump/kernel_1400/kernel_1400.elf`; `dump/sysent_1400.csv`;
`dump/ghidra_out/functions_full.csv`; `dump/tmp_audit/out/ffffffff805b8ae0.c`,
`ffffffff805b81f0.c`, `ffffffff805b9f80.c`, `ffffffff80dd80a0`-family
decompiles; `dump/ghidra_out/syscalls/sys2c*.c`, `sys2d*.c`,
`sys21a..222`, `sys225..22e`. Prior notes listed in the header. No hardware
was used; every verdict is static.
