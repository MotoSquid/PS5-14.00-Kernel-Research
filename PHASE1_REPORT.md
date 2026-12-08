# Phase 1 — Sandbox Attack-Surface Map (PS5 14.00)

**Status:** complete — 2026-11-29  
**Target:** PlayStation 5, firmware 14.00 (`Neko.1400` WebKit)  
**Chain:** Galberik userland UAF → ROP → native syscalls  
**Scope:** determine which kernel interfaces are reachable from the sandboxed
WebContent process. No kernel exploit is included in this phase.

---

## 1. Executive summary

The userland chain is confirmed on 14.00. The sandbox is active (`uid 1`,
`is_in_sandbox = 1`) but is **not uniformly restrictive**:

- Basic file, memory, socket, sysctl-hardware, devfs, and `umtx_op` wake
  operations are reachable.
- The loader (`dlsym`), GPU shared memory (`jitshm_*`), process-information
  sysctls (`KERN_PROC_*`), and direct kernel-memory devices
  (`/dev/mem`, `/dev/kmem`) are blocked.
- `UMTX_OP_SHM` create returns `-1`; the error reason could not be classified
  because the raw syscall stub bypasses the libkernel errno path. It is treated
  as **blocked/unconfirmed**.
- The most reliable probe shape is the **one-call chain**: the harness
  `getpid` plus one syscall. Larger probe batches are memory-sensitive and can
  OOM the WebContent stage.

Phase 1 exit criterion is met for return values. Kernel vulnerability research
(Phase 2) starts from the confirmed reachable surfaces.

---

## 2. Method

### 2.1 Probe harness

Probes are served scripts under `document/en/ps5/src/poc/` and selected with
`window.POC_SCRIPT` in `document/en/ps5/index.html`.

Two harness shapes were used:

1. **Main-chain batch** — several syscalls are appended to the exploit's ROP
   chain after `getpid`; results are logged as `POC_RESULT`.
2. **One-call chain** — `getpid` plus a single syscall. This is the reliable
   Phase 2 template (`payload.probe6.js`).

`poc_prepare()` and `poc_finish()` hooks exist, but post-pivot
`native_call()` is not reliable on this build. Only `read_memory()` is usable
after the pivot, and only for heap/stage addresses.

### 2.2 Calibration

The winning 14.00 configuration is:

```js
early_string_index: 1510
early_dash_index: 1509
stage_bias_cells: 11
winner_anchor: 41
FACE_CARRIER_COUNT: 2000
STREAM_PAIR_COUNT: 1700
STAGE_SIZE: 0x20000
lk_errno: 0xf890
```

Calibration is heap-sensitive: `THENABLE_STAGE_BOUNDS`,
`CAL_TARGET_CHUNK_BOUNDARY`, and ±1 `table_shift` drifts occur on unlucky
layouts. A cold boot gives the most reliable single run. One exploit run per
cold boot is recommended; Guide reloads reuse the WebContent process and its
spray.

### 2.3 Reporting

`host.py` records beacons as `[LOG] beacon TAG DATA`. The parser
`tools/parse_probe_log.py` summarizes `POC_RESULT`, `POC_OUT`, `POC_ERRNO`, and
the final `VERDICT`. The offline plan test is `tools/test_probe_plan.js`.

---

## 3. Results

### 3.1 Identity, thread, memory

| Probe | Return | Notes |
|---|---:|---|
| `getuid` | `1` | WebContent uid |
| `geteuid` | `1` | effective uid |
| `is_in_sandbox` | `1` | sandbox active |
| `thr_self` | `0` | tid `0x18e7f` |
| `mmap` anonymous RW | `0x200e6c000` | mapping allowed |
| `mmap` fixed + `mprotect` + `munmap` | `0x300000000`, `0`, `0` | memory management works |

### 3.2 Sockets and pipes

| Probe | Return | Notes |
|---|---:|---|
| `socket(AF_INET, SOCK_STREAM)` | `5` | socket allowed |
| `socketpair(AF_UNIX, SOCK_STREAM)` | `0` | fds `8,9` |
| `setsockopt(5, SOL_SOCKET, SO_REUSEADDR)` | `0` | option path works |
| `fcntl(5, F_GETFD)` | `-1` | fcntl ABI/number mismatch |
| `pipe(0x2a)` | `10` | fd pair stayed `0,0`; not the usable ABI |
| `pipe` candidates `0x2b` / `0x2c` / `0x2d` | `1` / `0` / `-1` | none wrote an fd pair |

`socketpair` is the working IPC primitive; the raw `pipe` syscall was not
usable with the tested numbers.

### 3.3 Filesystem and devfs

| Probe | Return | Output |
|---|---:|---|
| `open("/dev/null")` | `12` | — |
| `open("/dev/zero")` | `8` | — |
| `open("/dev/urandom")` | `9` | — |
| `open("/dev/random")` | `5` | — |
| `open("/dev/bpf")` | `-1` | blocked/absent |
| `open("/dev/dri/card0")` | `-1` | blocked/absent |
| `open("/dev/ion")` | `-1` | blocked/absent |
| `open("/dev/gpu")` | `-1` | blocked/absent |
| `open("/dev/mem")` | `-1` | blocked/absent |
| `open("/dev/kmem")` | `-1` | blocked/absent |
| `stat("/")` | `0` | mode `0x41fd` (`0775` dir) |
| `open("/dev")` + `getdents` | `5`, `0x540` | `.`, `..`, `random`, `urandom`, `zero`, … |
| `randomized_path` | `0` | `"2YZvvqaP1N"`, len `11` |

### 3.4 Sysctl

| Probe | Return | Output |
|---|---:|---|
| `KERN_OSTYPE` `[1,1]` | `0` | `"FreeBSD"`, len `8` |
| `KERN_OSRELEASE` `[1,2]` | `0` | `"0.0-prototype"`, len `14` |
| `KERN_VERSION` `[1,3]` | `0` | `0x00030b52`, len `4` |
| `KERN_BOOTTIME` `[1,21]` | `0` | `tv_sec=0x6b0c0f6a`, `tv_usec=0x2a16b` |
| `KERN_NPROCS` `[1,20]` | `0` | `0` |
| `KERN_PROC_ALL` `[1,14,0,0]` | `-1` | blocked |
| `KERN_PROC` app-info `[1,14,35,1]` | `-1` | blocked |
| `KERN_PROC_ARGS` `[1,14,7,1]` | `-1` | blocked |
| `HW_MACHINE` `[6,1]` | `0` | `"amd64"` |
| `HW_MODEL` `[6,2]` | `0` | `"100-000000735"` |
| `HW_NCPU` `[6,3]` | `0` | `16` |
| `HW_PHYSMEM` `[6,5]` | `-1` | denied or wrong MIB |
| `HW_PAGESIZE` `[6,7]` | `0` | `0x4000` (16 KiB) |

The process-information sysctls are blocked. The allowed sysctl set is
hardware/version only.

### 3.5 Loader, GPU, futex, Sony surfaces

| Probe | Return | Notes |
|---|---:|---|
| `dlsym(0x2001, "sceKernelGetModuleListInternal")` | `-1` | denied/ABI |
| `jitshm_create` 4K/16K/RWX | `-1` | GPU shared memory blocked |
| `jitshm_alias(0, RW)` | `-1` | blocked |
| `umtx_op` `WAKE_PRIVATE` (16) | `0` | futex path reachable |
| `umtx_op` `UMTX_OP_SHM` (25) create | `-1` | blocked/unconfirmed |
| `open("/nonexistent")` + `errno()` | `-1`, errno `0` | raw stub bypasses errno |

The PS5 syscall table includes Sony-specific surfaces not yet probed:
`osem_create=0x225`, `osem_delete=0x226`, `namedobj_create=0x22D`,
`namedobj_delete=0x22E`, `physhm_open=0x275`, `physhm_unlink=0x276`.

---

## 4. Key findings

1. **The sandbox is active but not total.** File, socket, memory, devfs,
   hardware-sysctl, and futex-wake operations are reachable.
2. **Loader and GPU shared memory are closed.** `dlsym` and `jitshm_*` fail.
3. **Process information is closed.** `KERN_PROC_*` fails; only hardware and
   version strings are exposed.
4. **Direct kernel memory is closed.** `/dev/mem` and `/dev/kmem` are absent or
   denied.
5. **`UMTX_OP_SHM` is unconfirmed.** The create returns `-1`, but the error is
   unclassified. The runtime errno classifier is unavailable:
   - the raw `lk_close+7` stub bypasses libkernel errno;
   - libkernel text is XOM, so the stub bytes cannot be read;
   - the readable ELF dynsym parser OOMs the memory-tight stage boot.
6. **The one-call harness is reliable.** `getpid` plus one syscall completes
   with a normal `VERDICT`. Larger probe batches are memory-sensitive.
7. **The winning heap geometry is fragile.** Calibration drift and stage
   bounds failures are heap-layout dependent; a cold boot is the reliable
   reset.

---

## 5. Limitations

- **Errno unavailable.** Only positive returns/fds are trustworthy. A control
  `open("/nonexistent")` returns `-1` with errno `0`.
- **No kernel/libkernel dump.** No symbols for 14.00; the full `_umtx_op`
  wrapper offset is unknown. Runtime ELF parsing is blocked by memory/XOM.
- **Heap sensitivity.** `THENABLE_STAGE_BOUNDS`, `CAL_TARGET_CHUNK_BOUNDARY`,
  and ±1 index drifts occur. One exploit run per cold boot is recommended.
- **No kernel exploit.** Phase 1 only maps reachability; no kernel R/W,
  privilege escalation, or jailbreak is claimed.

---

## 6. Artifacts

| Path | Purpose |
|---|---|
| `SANDBOX_MAP.md` | Detailed probe batches and raw results |
| `CALIBRATION_ATTEMPT_LOGS.md` | Calibration/OOM/geometry history |
| `KERNEL_ROADMAP.md` | Phases 0–5 and Phase 2 shortlist |
| `PHASE2_PLAN.md` | Phase 2 workstreams and decision gates |
| `document/en/ps5/src/poc/payload.js` | Known-good notification payload |
| `document/en/ps5/src/poc/payload.probe*.js` | Probe plans (batches, one-call templates) |
| `tools/parse_probe_log.py` | Beacon/log summarizer |
| `tools/test_probe_plan.js` | Offline plan validation |
| `14.00-winning-calibration.txt` | Winning run record |

All artifacts are local. Nothing is published or committed.

---

## 7. Phase 1 exit criteria

- [x] Syscall allow/deny table with returns (errno unavailable).
- [x] Inherited fd / basic IPC map (`socket`, `socketpair`, `setsockopt`).
- [x] Filesystem/devfs visibility map.
- [x] Sysctl hardware/version map.
- [x] GPUs/loader/process-info/direct-memory surfaces classified.
- [x] Reliable one-call probe harness.
- [ ] `UMTX_OP_SHM` reachability classified — blocked/unconfirmed pending a
  libkernel dump or a lower-memory classifier.

**Phase 1 is closed for Phase 2 purposes.** The remaining unknown is recorded
as a Phase 2 side task, not a blocker for the other candidates.

---

## 8. Phase 2 handoff

Phase 2 starts from the confirmed surfaces:

1. Sony-specific objects (`namedobj`, `osem`, `physhm`).
2. General `umtx_op` operations.
3. Network stack (`socket`/`setsockopt`/`netgetiflist`).
4. devfs character devices (`/dev/zero`, `/dev/urandom`, `/dev/random`).
5. `sysctl` hardware/version (low priority).

See `PHASE2_PLAN.md` for workstreams, milestones, and the first probe.
