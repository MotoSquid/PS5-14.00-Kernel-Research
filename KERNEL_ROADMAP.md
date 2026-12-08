# Kernel R/W Research Roadmap — PS5 14.00

> **Historical — no longer maintained (2026-12-04).** Current status lives in
> `PROGRESS.md`; chronological results in `research/hardware_results.md`;
> goals/rules in `AGENT.md`. This file is retained for the detailed plan/history.

Status: **userland chain validated on retail 14.00** (`VERDICT 148`, notification
displayed). This document defines the work needed to move from that primitive to
kernel read/write. It is a research plan, not a claim that a kernel exploit
already exists in this repository.

**Current status (2026-12-03):** beyond the userland chain we now have
(a) a **kernel KASLR/stack/heap leak** via the RTM_GET over-read,
(b) **GPU memory read+write** in the vmid-0 space from `/dev/gc` (no CPU bridge),
and (c) a **confirmed EVFILT -15 "kq hrt" taskqueue UAF** with a CFI-valid
`write32` thunk. A *CPU* kernel write is not landed yet: the last step is
landing a user-controlled persistent zone-128 chunk on a pending freed hook.
Onboarding and rules: `AGENT.md`. Quick cross-session status: `PROGRESS.md`
(read it first; it is updated at every session break).

### Recent milestones and crossroads (2026-12-03)

- **GPU memory R/W** in the vmid-0 space from `/dev/gc` (`COPY_DATA src_sel=2`,
  `WRITE_DATA dst_sel=2`), verified at two addresses/values (probe355/356). No
  CPU bridge (apertures are not identity windows).
- **Kernel KASLR/stack/heap leak** via the RTM_GET `RTA_AUTHOR` over-read
  (`reply+0x170/0x180`); slide has been `0x5e220000` on recent boots.
- **EVFILT -15 "kq hrt" taskqueue UAF confirmed** on retail 14.00 (probe371/372,
  64/64 reclaimed knotes). The stale task reads `ta_func`/`ta_context` from the
  freed `malloc(0x68)` hook.
- **Write primitive identified:** the CFI-valid in-set thunk `0x80472868`
  (`mov dword [rdi], esi; ret`) gives `write32(ta_context, ta_pending)`.
- **AIO persistent zone-128 spray verified statically and reachable:**
  `aio_submit_cmd` (669) count=3 allocates a persistent 120-byte descriptor
  array (ungated accepting path). Runtime reclaim still misses (probes
  412-418); probe417 showed the single-victim close timing does not leave a
  pending task, and probe418's one-hook `EV_DELETE` + AIO also missed.
- **Allocator answer (2026-12-04): LIFO reuse is false.** `free()` appends to a
  Sony **125-deep quarantine** (`cache[0]`); `malloc()` pops a separate stock
  bucket (`cache[1]`). A single free is invisible to the next allocation. The
  correct order-independent reclaim is a **uniform self-draining
  `bind(namelen=120)` spray** (≥2×125 allocations): each call allocates, copies
  the fake task, and frees, filling/dumping the quarantine and overwriting freed
  hooks. Probes 419-422 implemented bounded sprays; all `post129=0`.
- **Current crossroads:** the reclaim primitive is now understood, but the
  trigger does not leave a *verified* pending task in the current boot regime.
  probe417 proved the single-victim close timing leaves no pending task; probe410
  (K=1200, measured a) and the fixed/`a`-multiplier sweep (0.4/0.7/1.0/2.5) all
  give `pollD=0`. The early 64/64 boots (probe372/377) are not reproducing.
- **Deterministic AIO cancel route closed (2026-12-04):** `aio_multi_cancel`
  cannot free a blocked (state-2) `qe`; `aio_multi_delete` commits after the
  aiod's last use; the only state-2-aware free is the proc-exit id-table
  teardown (no single-process path). The real free-vs-use remains the ABA
  identity gap.
- **Next:** audit `/dev/dce` and `/dev/gic` work-queue lifetimes for a
  deterministic enqueue-then-free; fallback to a forced-backlog EVFILT trigger
  with `pollD>0` verified before spraying. Do not tune the spray further until
  a pending task/free is proven.

## 1. What the current chain actually provides

The UAF is not "just a debug message." The notification is the proof-of-execution
payload at the end of a real exploit chain:

| Capability | Where | Notes |
|---|---|---|
| WebKit UAF + reclaim | `src/webkit/arw.js` | `CSSFontFace` freed via `style.remove()` during `FontFace.loaded` resolution, reclaimed by a 192-byte `ArrayBuffer` |
| Arbitrary **userland read** | `read_memory()` in `src/native/boot.js` | Reads the WebContent process address space through a fake CSS properties graph; max 0x10000 bytes per call |
| CFI-valid native callback | `pack_callback_graph()` | Builds a valid `CSSFontFace` client/vtable graph in the reclaimed object |
| Native call / ROP | `native_call()` + `src/native/rop.js` | Up to 6 arguments, synchronous, returns a 64-bit value; runs in the WebContent process |
| Direct syscall stub | `resolve_kernel()` | `libkernel_base + lk_close + 7` (`mov r10, rcx; syscall`) |
| libSceNKWebKit + libkernel base | `read_client_module()` / `resolve_kernel()` | Derived from the `CSSFontFace` client and GOT imports |
| POC harness | `src/poc/payload.js` | Runs additional native calls after `getpid` |

What it did **not** provide as of 2026-11-29 (superseded by the status above):

- arbitrary userland **write** (all `write*` helpers are confined to the stage arena);
- ~~a kernel address leak~~ — **achieved** (RTM_GET over-read, `reply+0x170/0x180`);
- ~~a kernel read or write primitive~~ — GPU memory R/W is achieved; a *CPU*
  kernel write is not yet landed (EVFILT -15 UAF + `write32` thunk are ready,
  reclaim is the blocker);
- a sandbox escape;
- privilege escalation, root, or an ELF loader.

The README is correct: the current chain is userland-only, uid 1, inside the
sandboxed WebContent process.

## 2. Why userland R/W is not kernel R/W

`read_memory()` reads only the address space of the WebContent process. The
kernel lives in a separate address space and is not mapped into userland. The
native call primitive executes in that same sandboxed process, so every syscall
still passes through the sandbox policy.

The kernel-probe run in `kernal-code-read.log` is the evidence:

- `sysctl` probes returned `0xffffffffffffffff`;
- `open("/dev/bpf")`, `open("/dev/zero")`, `open("/dev/urandom")`,
  `open("/dev/dri/...")`, `open("/dev/kgsl-3d0")`, `open("/dev/tty")` all
  returned `0xffffffffffffffff`;
- only the notification call and `getpid` succeeded.

That is the sandbox doing its job. A kernel path needs a vulnerability in an
interface the sandbox *does* allow, or a separate sandbox escape.

## 3. What kernel R/W requires

1. **A kernel vulnerability** reachable from the WebContent sandbox. This is the
   missing ingredient. It is not present in the repository and cannot be derived
   from the WebKit bug alone.
2. **A trigger** that survives the sandbox policy (allowed syscall, allowed fd,
   IPC/shared-memory interface, or driver reachable through an allowed service).
3. **A kernel information leak** to defeat KASLR and locate kernel objects.
4. **A kernel read/write primitive**, typically from corrupting a kernel object
   or abusing a copy-in/copy-out path.
5. **Privilege escalation**: patch the process credentials / sandbox state, then
   verify uid 0 and an unsandboxed context.
6. **Stability**: the primitive must not panic the console on the first bad
   access. Expect several iterations with a test console.

Mitigations to account for: KASLR, SMAP/SMEP, kernel CFI, XOM, the sandbox
policy, and the FreeBSD-derived kernel's hardening options. The exact set for
14.00 must be confirmed from dumps, not assumed.

## 4. Attack surface to map

The current POC can already invoke arbitrary syscalls with arbitrary arguments.
The first research task is to turn that into a precise allow/deny map.

Candidate surfaces, in rough order of accessibility:

1. **Allowed syscalls** — enumerate every syscall number in `SYSCALL` plus the
   libkernel syscall table; record return value and `errno` for valid, invalid,
   and boundary arguments. Distinguish "blocked by sandbox" from "bad argument."
2. **File descriptors already held by WebContent** — sockets, shared memory,
   GPU/audio handles, font/canvas backing stores. `ioctl`/`fcntl` on these is a
   much smaller surface than opening new devices.
3. **Shared memory / IPC** — `jitshm_create`, `jitshm_alias`, `mmap`, GPU command
   buffers, audio queues, and any service the WebContent process can talk to.
4. **Network stack** — `socket`, `connect`, `sendto`, `recvfrom`, `setsockopt`,
   `getsockopt`; the process clearly has some network access.
5. **Threading / synchronization** — `thr_new`, `umtx_op`, `nanosleep`,
   `cpuset_*`; historically fertile for kernel lifetime bugs.
6. **Path-based syscalls** — `stat`, `fstat`, `getdents`, `randomized_path`;
   check which paths are visible inside the sandbox.

## 5. Research tracks

Run these in parallel where possible.

### Track A — Sandbox policy mapping (userland, low risk)

Build a probe POC that calls each allowed syscall with a matrix of valid and
invalid arguments and logs `(syscall, args, return, errno)`. This gives the team
a definitive map of what the kernel exposes to WebContent. It also validates the
POC harness and the errno path (`targets.errno_fn`).

### Track B — Kernel binary diffing

With 14.00 and a later/patched kernel dump, diff the kernel text and data. Patch
gaps often point at fixed vulnerabilities. Prioritize syscalls and drivers that
are reachable from the sandbox. This is usually the highest-signal track when a
newer firmware is available.

### Track C — Public research and CVE tracking

Track PS5 kernel research for 14.00 and FreeBSD/Orbis advisories that may apply
to the 14.00 kernel. Treat public proof-of-concepts as leads, not drop-in code:
the PS5 kernel is customized and offsets/structures differ.

### Track D — Syscall / ioctl fuzzing

Fuzz the allowed surface from the sandbox with structure-aware inputs. Because a
kernel panic reboots the console, use a dedicated test unit and checkpoint
inputs. Start with syscalls that copy variable-length data and with ioctls on
already-open fds. Capture the panic string/backtrace where possible.

### Track E — Driver / IPC audit

Audit GPU, audio, network, and shared-memory paths reachable from WebContent.
Look for lifetime bugs (UAF, double free), integer overflows in size/length
fields, and missing validation on user-controlled descriptors.

## 6. Phases and deliverables

### Phase 0 — Freeze the validated userland chain (1–2 days)

- Commit the exact winning 14.00 configuration (calibration, offsets, constants).
- Tag the known-good run and archive its full server log.
- Reconcile the historical logs (`CALIBRATION_ATTEMPT_LOGS.md`, `host.log`,
  `kernal-code-read.log`) against the current source; mark stale artifacts.
- Add a one-command reproduction checklist.

**Exit:** a fresh clone + `sudo python3 host.py` reproduces `VERDICT <pid>` and
the notification on 14.00 without edits.

### Phase 1 — Capability and sandbox map (about 1 week)

- Syscall allow/deny table with errno.
- List of inherited fds and their types.
- IPC/shared-memory interfaces reachable from WebContent.
- A probe POC and a parser that turns beacons into a table.

**Exit:** the team can answer "can we reach interface X from WebContent?" from
the table, without guessing.

**Status (2026-11-29): Phase 1 complete.**

- Confirmed reachable: general `umtx_op` (wake), `socket`/`socketpair`/
  `setsockopt`, `sysctl` `HW_*`/`KERN_OSRELEASE`/`KERN_VERSION`/`KERN_BOOTTIME`,
  `mmap`/`mprotect`/`munmap`, `/dev/{null,zero,urandom,random}`, `stat`,
  `getdents`, `randomized_path`.
- Blocked/absent: `dlsym`, `jitshm_*`, `KERN_PROC_*`, `/dev/mem`, `/dev/kmem`,
  `/dev/bpf`, `/dev/dri/card0`, `/dev/ion`, `/dev/gpu`.
- `UMTX_OP_SHM` create returns `-1`; the errno classifier is unavailable
  because libkernel text is XOM and the runtime ELF parser OOMs the stage boot.
  Treat the SHM path as **blocked/unconfirmed** until an offline libkernel dump
  provides the `_umtx_op` offset.
- The one-call harness (`getpid` + one syscall) is reliable; only positive
  returns/fds are trustworthy. A control `open("/nonexistent")` returns `-1`
  with errno `0`, proving the raw stub bypasses errno.

### Phase 2 — Candidate kernel vulnerability (2–6+ weeks)

**Candidate shortlist, revised 2026-11-29:**

1. **`IPV6_MSFILTER` UAF (CVE-2026-49412 / FreeBSD-SA-26:29).** Handler is
   reachable (`socket(AF_INET6)` fd 5, join and `msfilter nsrcs=0` both 0), but
   `thr_new` returned -1 with no thread (TID 0), so the two-thread race is
   **blocked**. Revisit only if a native thread primitive is found.
2. **Sony `namedobj`.** `namedobj_create` (`0x22D`) is reachable on 14.00
   (handle `0x9f`). The PS4 4.05 type-confusion precondition (`0x4000`) may
   survive, but the `mdbg_service` consumer is gated/lethal. Next probe:
   `namedobj_create [name, 0, 0x4000]`.
3. **General `umtx_op`** — wake is reachable; test PI mutex / robust-list /
   condition-variable operations. Search FreeBSD 9/11 `umtx` CVEs that match
   the PS5 op table.
2. **Network stack** — `socket`, `socketpair`, `setsockopt`, `netgetiflist`
   work. Probe option/ioctl boundaries and search FreeBSD socket CVEs.
3. **devfs** — `/dev/zero`, `/dev/urandom`, `/dev/random` open and `getdents`
   enumerates `/dev`. Test benign ioctls/reads on the exposed character devices.
4. **`sysctl` hardware/version** — reachable but mostly copyout; low priority.
5. **`UMTX_OP_SHM`** — only after an offline libkernel dump gives the full
   `_umtx_op` wrapper; then CVE-2024-43102 can be re-evaluated.

- At least one candidate bug with a root-cause writeup.
- A minimal trigger that reaches the bug from the sandbox.
- Crash/panic evidence (or a reliable observable effect).
- A decision: proceed to primitive development, or continue searching.

**Exit:** a candidate that can plausibly be turned into a read/write primitive.

### Phase 3 — Kernel read/write primitive (1–3 weeks after a candidate)

- Defeat KASLR with a kernel pointer leak.
- Read a known kernel address and validate the value.
- Write a controlled value to a safe, reversible location without panicking.
- Document the primitive's constraints (size, alignment, side effects).

**Exit:** reproducible kernel read and write from the exploit process.

### Phase 4 — Privilege escalation (1–2 weeks)

- Patch credentials / sandbox state.
- Verify uid 0 and an unsandboxed context.
- Keep the console stable; no panic on success.

**Exit:** a reliable uid-0 context and a documented recovery path.

### Phase 5 — Reliability and packaging

- 10/10 successful runs from a cold boot.
- Cleanup and no leaked kernel objects.
- Optional ELF loader / payload staging, if that is the desired end state.

## 7. Immediate actions

1. **Calibration fix (done):** `calibration/14.00.js` uses the confirmed
   winning bases `early_string_index=1510`, `early_dash_index=1509`,
   `winner_anchor=41`; the string/dash split matches the measured
   `stringIdx=1517`/`dashIdx=1516`.
2. **Commit/freeze the winning configuration and probe harness** and archive the
   final successful server log.
3. **Label the historical logs.** `CALIBRATION_ATTEMPT_LOGS.md` describes
   earlier calibration experiments, including a `1511/1511` result that is
   superseded by the winning `1510/1510` run in
   `14.00-winning-calibration.txt`. The older file also predates the
   `0x20000` / `lk_errno=0xf890` winning run. `host.log` references beacons
   that are not in the current source (`COMPUTED_INDICES`,
   `HIT_INDEX_CARRIER_MISMATCH`, `PLAN_RECOMPUTED`), so it is from a different
   working tree.
4. **Start Phase 2 with the confirmed surfaces.** Use the one-call harness for
   positive-return probes. `payload.probe6.js` (SHM create) and the general
   `umtx_op` wake are the templates. The parse/test tooling is in
   `tools/parse_probe_log.py` and `tools/test_probe_plan.js`.
5. **Target end state (decided):** full jailbreak. Phase 4 and the
   ELF/persistence work are part of the definition of done.
6. **Kernel starting point (decided):** no kernel vulnerability candidate and
   no 14.00 kernel dumps are available, so Phase 2 is the critical path.
   Obtain a libkernel/kernel dump or identify a FreeBSD 9/11-era CVE that
   matches the confirmed surfaces. The `_umtx_op` SHM path is blocked/
   unconfirmed until a dump provides its wrapper offset.

## 8. Risks

- **No public kernel bug for 14.00.** Research may take significantly longer than
  the userland work; there is no guarantee of a timely result.
- **Sandbox blocks the obvious interfaces.** The probe log already shows
  `sysctl` and `/dev/*` denied; the viable surface may be narrow.
- **Kernel mitigations.** KASLR, SMAP/SMEP, CFI, and XOM raise the cost of every
  step after the bug.
- **Hardware iteration is slow and risky.** A bad kernel access panics/reboots
  the console; use a dedicated test unit and keep a recovery procedure.
- **Userland chain fragility.** Heap drift and OOM already cause intermittent
  failures; do not conflate those with kernel bugs.
- **Log/code drift.** Multiple artifacts disagree. Freeze one source of truth
  before starting kernel work.

## 9. Definition of done

Kernel R/W is considered achieved when, from the WebContent exploit:

1. a known kernel address can be read and its value validated;
2. a controlled value can be written to a chosen kernel address without a panic;
3. the console remains stable across repeated runs; and
4. the team has a documented, reproducible path from a cold boot.

Privilege escalation is a separate milestone: uid 0, sandbox disabled, and a
stable post-exploitation context.

## 9. Phase 1 close-out (2026-11-29)

- The one-call probe harness is reliable (`getpid` + one syscall).
- Sandbox map is complete for return values; errno classification is not
  available because the raw `lk_close+7` stub bypasses the libkernel errno
  path. A control `open("/nonexistent")` returns `-1` with errno `0`.
- `UMTX_OP_SHM` create (op 25) returns `-1`; the CVE-2024-43102 path is not
  confirmed. Do not build a race harness on it until the failure is classified.
- Confirmed reachable surfaces for Phase 2: general `umtx_op`, network
  sockets/options, `sysctl` hardware/version, `mmap`/`mprotect`/`munmap`,
  `/dev/{zero,urandom,random}` and devfs enumeration.
- Blocked: loader (`dlsym`), GPU shared memory (`jitshm`), process-info
  sysctls, direct kernel-memory devices.
- Immediate engineering task: obtain a libkernel wrapper that sets errno (or a
  load gadget) so Phase 2 probes can distinguish `EPERM`/`EINVAL`/`ENOSYS`.
