# Full-sysent reachability gap — the 326-stub scope is too narrow (PS5 14.00/14.22)

**Status:** read-only static pass, 2026-12-07. No hardware, no commits. Only this
file was written.
**Trigger:** probe551 (run 1560) reached `getresuid`/`getresgid` (360/361) and
`setgid`/`setresuid`/`setresgid` (181/311/312). **None of those numbers is a
`libkernel_web` export stub**, yet the syscall wrapper executed them and the
kernel returned `0` for the getters and `EPERM` for the setters. The WebContent
filter is therefore broader than the 326-stub WebKit import table.
**Consequence:** `subagent_concurrency_1422.md` built its reachable set from the
326 stubs ("326 libkernel_web syscall numbers → 322 distinct handlers"). Its
negative covers those 322 handlers only. The non-stub numbers the filter
actually allows were not in that graph. This note re-runs the same
`free+unlock` scan over the **full 735-handler 14.22 sysent** and dispositions
the new candidates.

---

## 0. Verdict

**The scope gap is real, but the full-sysent re-run does not produce a new
credible primitive.** It surfaces 174 `free+unlock` candidates; the ones that
are reachable *only* from non-stub syscalls are almost all one of:

- process/cred teardown (`ptrace`, `exit`, `execve`, `fork`/`vfork`/`rfork`,
  `process_terminate`, `aio_waitcomplete`, `aio_fsync`, `app_restore`);
- the credential family probe551 just closed;
- gated families already documented (`budget_create` bit-62, `apr_*` cap
  0x2b3/devkit, `workspace_ctrl` devkit, `mmap_dmem` authid, `mdbg_service`
  lethal, `ptrace` cap 0x2a7, `reboot`/`mount`/`app_*` privileged);
- normal error/teardown paths (the same `free`-after-`unlock` shape the 14.22
  concurrency report already triaged for the stub set).

The one instruction-level *new* fact worth keeping: **`ptrace` is gated by
`cap_check(cred, 0x2a7)` at `0xffffffff80c4560b` before any command dispatch.**
The 14.23 scene observation that `ptrace(0,0,0,0)` panics does **not** transfer
to a 14.00 sandbox escape: uid-1 WebContent does not hold cap 0x2a7, so the
handler returns before the tracing logic.

**Do not** treat the full-sysent graph as a new bug list. Use it as a
reachability map for the next filter probe.

---

## 1. Method (reproducible)

1. Rebuild the 14.22 direct-call graph from `dump/tmp_diff/funcs_oct.txt` and
   `dump/kernel.elf` (26,323 functions, 115,267 `call rel32` edges).
2. Build roots for **all 735** `sysent_oct.csv` handlers (not the 326-stub
   subset). Map each handler VA to the nearest function entry.
3. Reverse-reachability BFS at depth 4 from every root.
4. Flag every function that calls `unlock` and later `free`/`fdrop`/`msleep`/
   `copyin`/`copyout` (same predicate as `cand_map.py`), then print only the
   candidates whose root set contains a non-stub syscall.
5. Scripts: `research/scratch/race22/graph22.py`,
   `research/scratch/race22/full_roots.py`; raw output
   `research/scratch/race22/full_roots.out` (114 lines, 174 candidates).

Numbers and helper addresses are the 14.22 ones used by
`subagent_concurrency_1422.md` (`free 0x80e34e80`, `malloc 0x80e34bd0`,
`unlock 0x806cfe70`, `fdrop 0x80939110`, …).

---

## 2. The non-stub-only candidates that matter

| Candidate | Shape | Non-stub roots | Disposition |
|---|---|---|---|
| `0xffffffff804b1370` | `free+lock+malloc+unlock` | `setgid` 181, `setresuid` 311, `setresgid` 312 | **closed by probe551**: all setters `EPERM`; this is `crcopy`/`crfree`, reached only after the kernel privilege check. |
| `0xffffffff805a24d0` | `copyin+free+lock+malloc+unlock` | `budget_create` 568, `begin_app_mount` 706 | `idt` install/free helper (`evf`/`osem`/`namedobj`); `budget_create` is bit-62, `begin_app_mount` app-lifecycle gated. |
| `0xffffffff80c21cb0`, `0xffffffff80c22cb0` | `free+lock+malloc+unlock` | `aio_fsync` 465, `aio_waitcomplete` 359, `cpuset` 484, `shm_open`/`shm_unlink` 482/483 | POSIX AIO is `cap_check(0x2ab)`-gated (`subagent_uaf_sony.md` §1); `shm_*`/`cpuset` already audited/behavioural-only. |
| `0xffffffff80edeb10` | `fdrop+lock+uma_zalloc+uma_zfree+unlock` | `aio_waitcomplete` 359, `aio_fsync` 465, `get_aio_debug_submit_info` 726 | AIO teardown; 726/727 now audited negative (`subagent_aio_debug_siblings.md`). |
| `0xffffffff807b9170` | `lock+msleep+unlock` | `apr_resolve` 701, `apr_ctrl` 704, `streamwrite` 709, `workspace_ctrl` 722 | APR/stream/workspace are cap-0x2b3 or devkit-gated (`subagent_syscall_sweep_700.md` §3.15/§4). |
| `0xffffffff804ced50`, `0xffffffff80e14440`, `0xffffffff805d2cc0`, `0xffffffff805d34d0`, `0xffffffff8089dc40` | `lock+msleep+unlock` | `ptrace` 26, `dl_get_info` 536/717, `mdbg_service` 601, `process_terminate` 652, `app_restore` 711 | debug/teardown; `ptrace` cap 0x2a7 (below), `mdbg_service` lethal, `dl_get_info` EPERM, app lifecycle gated. |
| `0xffffffff80916720` | `free+lock+malloc+unlock` | `minherit` 250, `app_restore` 711 | VM/app teardown. |
| `0xffffffff80c47d50` | `free+lock+malloc+unlock` | `ptrace` 26, `process_terminate` 652 | process exit teardown. |

None of these is a new user-controlled type confusion or a free-then-use across
a lock gap. The full-sysent scan confirms the 14.22 concurrency verdict for the
broader set, with the same dispositions.

---

## 3. `ptrace` — the 14.23 panic does not become a 14.00 escape

14.00 `sys_ptrace` (`0xffffffff80c455a0`, syscall 26):

```
80c45608  mov  rdi, r14            ; td (or cred)
80c4560b  mov  esi, 0x2a7          ; Sony capability
80c45610  call 0xffffffff80d052d0  ; cap_check(cred, 0x2a7)
80c45615  test eax, eax
80c45617  je   0xffffffff80c45639  ; pass -> command switch
...                                 ; fail -> return eax (EPERM)
```

The capability is checked **before** the `PT_*` command switch. WebContent is
uid 1 with the minimal caps (all earlier cap probes negative), so
`ptrace(PT_ATTACH, ...)` cannot reach the attach logic. The 14.23 ps2emu process
panicing on `ptrace(0,0,0,0)` is a *different process credential set*, not a
14.00 WebContent path. This closes the "ptrace into SceShellUI/UIProcess" idea
at instruction level for our chain.

## 4. What this changes

- **The concurrency/type-confusion class is still negative**, but the next time
  it is run it must be rooted at the **full 735-handler sysent**, not the 326
  stubs. `subagent_concurrency_1422.md` should be read with that caveat.
- **The filter map is now the bottleneck, not the graph.** We know the filter
  allows some non-stub numbers (360/361/181/311/312). A single safe batch probe
  of the remaining unprobed non-stub numbers — `get_self_auth_info` 607,
  `cpuset` 484, `streamwrite` 709, `aio_fsync` 465, `aio_waitcomplete` 359,
  `budget_create` 568, `apr_ctrl` 704, `workspace_ctrl` 722 — would tell us
  which of the 174 candidates are actually reachable. Use benign valid args and
  avoid `mdbg_service` 601, `trace_ctrl` 734, `reboot` 55, `mount`/`nmount`
  21/378, and the SysV IPC trio (known panic landmines on 14.23).
- **The 14.40/14.23 image is still the single artifact that would settle the
  private bug.** The full-sysent scan is a breadth check, not a fix oracle.

## 5. Recommended next action

1. Static-first: read the handlers for the unprobed non-stub numbers above and
   record their exact gates/length checks (`get_self_auth_info` is a path-based
   `copyinstr(0x400)` + `namei`, not a cred dump; `cpuset` is the FreeBSD
   multiplexor; `streamwrite` is already bounded per `subagent_length_surfaces`).
2. If a handler has a user length or a free path, design one **safe** filter
   probe (valid args, one syscall per round, no panic landmines).
3. Keep the full-sysent graph as the default for any future scan; the 326-stub
   scope is a WebKit-import artifact, not the sandbox boundary.
