# Sandbox Map — Phase 1

Purpose: determine exactly which kernel interfaces the WebContent process can
reach on PS5 14.00. This is the input to kernel vulnerability research. The
probe runs entirely in userland through the existing ROP chain; it does not
touch the kernel directly.

## How to run the probe

1. In `document/en/ps5/index.html`, set:

   ```html
   window.POC_SCRIPT = 'payload.probe.js';
   ```

2. Start the host as usual:

   ```sh
   sudo python3 host.py
   ```

3. Reload the User's Guide on the console. The exploit runs the normal main
   chain; the probe adds its syscalls to that chain and ends with `errno()`.
   Every probe reports `POC_RESULT`, `POC_OUT` for its output buffers, and the
   fallback `POC_ERRNO` gives the errno of the last probe (`sysctl`).

4. Summarize the run:

   ```sh
   python3 tools/parse_probe_log.py host.log
   ```

5. Restore `window.POC_SCRIPT = 'payload.js'` when finished.

## Reading the results

| Beacon | Meaning |
|---|---|
| `POC_RESULT tag=... ret=0x...` | Raw 64-bit return of the syscall. `0xffffffffffffffff` is `-1`. |
| `POC_OUT tag=... hex=...` | First 64 bytes of a registered output buffer (string, fd pair, struct). |
| `POC_ERRNO value=...` | Fallback: errno after the last syscall (`sysctl`), captured by `errno()`. |

A negative return means the syscall failed; the errno distinguishes “blocked by
the sandbox” (`EPERM`, `EACCES`, `ENOSYS`) from “bad arguments” (`EINVAL`,
`EFAULT`). Errno is only meaningful when the return is negative: a successful
call may leave the previous errno value in place.

The probes run inside the single main chain, before the pivot. Post-pivot
`native_call()` is not yet reliable on this build (`NATIVE_RETURN_ADDRESS`), so
the chain is kept short and ends with one `errno()` call. If a specific probe's
errno matters, move that probe to the end of the batch and rerun.

## Batch 1 — identity, memory, sockets, loader, sysctl

The first probe (`payload.probe.js`) covers:

| Tag | Syscall | Number | Arguments |
|---|---|---:|---|
| `getuid` | `getuid` | `0x18` | none |
| `geteuid` | `geteuid` | `0x19` | none |
| `is_in_sandbox` | `is_in_sandbox` | `0x249` | none |
| `thr_self` | `thr_self` | `0x1b0` | `&tid` |
| `mmap_anon` | `mmap` | `0x1dd` | `0, 0x1000, RW, PRIVATE\|ANON, -1, 0` |
| `socket_inet` | `socket` | `0x61` | `AF_INET, SOCK_STREAM, 0` |
| `socketpair_unix` | `socketpair` | `0x87` | `AF_UNIX, SOCK_STREAM, 0, &fds` |
| `pipe` | `pipe` | `0x2a` | `&fds` |
| `nanosleep_zero` | `nanosleep` | `0xf0` | zero timespec |
| `open_dev_null` | `open` | `0x5` | `/dev/null`, `O_RDONLY` |
| `stat_root` | `stat` | `0xbc` | `/`, `&statbuf` |
| `randomized_path` | `randomized_path` | `0x25a` | `0, &path, &len` |
| `dlsym_module_list` | `dlsym` | `0x24f` | `0x2001, "sceKernelGetModuleListInternal", &out` |
| `sysctl_kern_ostype` | `sysctl` | `0xca` | `[1,1], 2, &buf, &len, 0, 0` |

The chain ends with `errno()`, so the fallback `POC_ERRNO` describes the last
probe (`sysctl`). For a failing probe's exact errno, move that probe to the end
of the batch and rerun.

### What to look for in the first run

- `getuid`/`geteuid`: expected `1` in WebContent. A different value is a finding.
- `is_in_sandbox`: `1` confirms the sandbox is active; `0` would be unexpected.
- `pipe`: syscall `0x2a` returned `10` without writing the fd pair, so this
  number is not the usable `pipe` ABI on 14.00. `socketpair_unix` already covers
  the IPC surface; Batch 2 tests nearby numbers for the real `pipe`.
- `open_dev_null` / `stat_root`: `0` means basic path access works; `-1` plus
  `EPERM`/`EACCES` means the sandbox denies it, while `ENOENT`/`EFAULT` means
  the probe or path is wrong.
- `socket_inet` / `socketpair_unix`: a non-negative fd means the network/IPC
  surface is reachable; `-1` plus `EPERM` means it is blocked.
- `randomized_path`: a readable path string identifies the app's sandbox root.
- `dlsym_module_list`: a non-zero pointer in `dlsym_out` gives us a callable
  libkernel function for a later batch.
- `sysctl_kern_ostype`: `0` plus `FreeBSD` in `sysctl_ostype` means numeric
  sysctl MIBs work and the kernel version surface is open. `-1` plus
  `EPERM`/`EACCES` means the sandbox blocks it; `ENOSYS` means the syscall
  number/ABI is wrong; `EINVAL` means the MIB or length is wrong.

## Batch 1 results — Run 5, 2026-11-29

`VERDICT 370`, calibration passed (`WINNER idx=40|tableOff=0x3440|dashIdx=1516`).

| Probe | Return | Output | Interpretation |
|---|---|---|---|
| `getuid` | `1` | — | WebContent runs as uid 1 |
| `geteuid` | `1` | — | effective uid 1 |
| `is_in_sandbox` | `1` | — | sandbox is active |
| `thr_self` | `0` | tid `0x18e7f` (`102015`) | thread primitive works |
| `mmap_anon` | `0x200e6c000` | — | anonymous RW mapping allowed |
| `socket_inet` | `5` | — | `AF_INET/SOCK_STREAM` socket allowed |
| `socketpair_unix` | `0` | fds `8,9` | Unix socketpair allowed |
| `pipe` | `10` | fds `0,0` | syscall `0x2a` is not the usable pipe ABI |
| `nanosleep_zero` | `0` | — | allowed |
| `open_dev_null` | `12` | — | `/dev/null` is openable |
| `stat_root` | `0` | mode `0x41fd` (dir `0775`) | `stat("/")` works |
| `randomized_path` | `0` | `"2YZvvqaP1N"`, len `11` | app sandbox path exposed |
| `dlsym_module_list` | `-1` | `0` | denied or wrong handle/ABI; errno needed |
| `sysctl_kern_ostype` | `0` | `"FreeBSD"`, len `8` | numeric sysctl works |

The fallback errno was `3` (`ESRCH`), stale from the successful `sysctl`; it does
not describe the `dlsym` failure.

Key conclusions:

- The sandbox is active but **not** as restrictive as the earlier
  `kernal-code-read.log` suggested: `/dev/null`, `stat("/")`, anonymous `mmap`,
  `socket`, `socketpair`, and numeric `sysctl` all work.
- `dlsym` is the first clear loader-side denial; the next batch puts it last so
  the fallback errno distinguishes `EPERM`/`EACCES` from `ENOENT`/`EINVAL`.
- `pipe` via `0x2a` is not usable; `socketpair` is the working IPC primitive.
- The randomized path prefix is `2YZvvqaP1N` (length 11 including NUL), which is
  the app's storage namespace.

## Batch 2 results — Run 6, 2026-11-29

`VERDICT 371`, calibration passed.

| Probe | Return | Output | Interpretation |
|---|---|---|---|
| `socket_inet` | `5` | — | socket fd reused as fd 5 |
| `fcntl_getfd_5` | `-1` | — | `fcntl` number/ABI failed; `setsockopt` below is valid |
| `setsockopt_reuseaddr_5` | `0` | — | socket option path works on fd 5 |
| `open_dev_zero` | `8` | — | `/dev/zero` is openable |
| `open_dev_urandom` | `9` | — | `/dev/urandom` is openable |
| `open_dev_bpf` | `-1` | — | denied or absent |
| `open_dev_dri_card0` | `-1` | — | denied or absent |
| `open_dev_ion` | `-1` | — | denied or absent |
| `open_dev_gpu` | `-1` | — | denied or absent |
| `sysctl_kern_osrelease` | `0` | `"0.0-prototype"`, len `14` | kernel release string |
| `sysctl_kern_version` | `0` | `0x00030b52`, len `4` | numeric version, not a string |
| `pipe_0x2b` | `1` | fds `0,0` | not the pipe ABI |
| `pipe_0x2c` | `0` | fds `0,0` | returned 0 but wrote no fds; not the pipe ABI |
| `pipe_0x2d` | `-1` | fds `0,0` | not the pipe ABI |
| `dlsym_module_list` | `-1` | `0` | still denied/failed |

The fallback errno (`3`, `ESRCH`) is unreliable for the last probe: the exploit
uses the raw `lk_close+7` syscall stub, which bypasses the libc errno-setting
path. Treat errno as unknown until a load gadget or the real pipe syscall is
available.

Key conclusions:

- `/dev/zero` and `/dev/urandom` are reachable. GPU/BPF devices are not.
- `setsockopt` on the socket works; `fcntl` needs ABI correction.
- None of the nearby pipe numbers `0x2b`/`0x2c`/`0x2d` write an fd pair. The
  working IPC primitive remains `socketpair`.
- The kernel reports `"0.0-prototype"` and a numeric version `0x00030b52`.
- `sysctl` is the strongest confirmed kernel surface. Batch 3 targets
  `KERN_PROC_*`, `HW_*`, `KERN_BOOTTIME`, `KERN_NPROCS`, and the direct
  `/dev/mem` / `/dev/kmem` opens.

## Batch 3 results — Run 8, 2026-11-29

`VERDICT 373`, calibration passed. Run 7 hit a transient `STAGE_STOP|STRERROR_GOT`; Run 8 was clean.

| Probe | Return | Output | Interpretation |
|---|---|---|---|
| `sysctl_kern_proc_all` | `-1` | len unchanged `0x8000` | process table blocked |
| `sysctl_kern_proc_appinfo` | `-1` | — | PS5 app-info subcommand blocked |
| `sysctl_kern_proc_args` | `-1` | — | process args blocked |
| `sysctl_kern_boottime` | `0` | `tv_sec=0x6b0c0f6a`, `tv_usec=0x2a16b` | boot time readable |
| `sysctl_kern_nprocs` | `0` | `0` | returns 0; sandbox may mask it |
| `sysctl_hw_machine` | `0` | `"amd64"` | machine readable |
| `sysctl_hw_model` | `0` | `"100-000000735"` | PS5 model string |
| `sysctl_hw_ncpu` | `0` | `16` | 16 CPUs |
| `sysctl_hw_physmem` | `-1` | — | denied or wrong MIB |
| `sysctl_hw_pagesize` | `0` | `0x4000` | 16 KiB pages |
| `open_dev_mem` | `-1` | — | direct kernel memory blocked |
| `open_dev_kmem` | `-1` | — | direct kernel memory blocked |
| `open_dev_random` | `5` | — | `/dev/random` is openable |

The fallback errno was `2` (`ENOENT`), likely from the last failed device open,
but the raw stub still makes errno unreliable.

Key conclusions:

- The process-information sysctls (`KERN_PROC_*`) are blocked. The allowed
  `sysctl` set is hardware/version only, which is useful for fingerprinting but
  not a direct kernel memory path.
- `/dev/mem` and `/dev/kmem` are not exposed. Basic character devices
  (`null`, `zero`, `urandom`, `random`) are reachable.
- `HW_PAGESIZE=0x4000` (16 KiB) and `HW_NCPU=16` are useful for later structure
  layouts.
- The strongest remaining surfaces are `jitshm_create`/`jitshm_alias`, the
  thread/futex path (`thr_new`/`umtx_op`), memory management
  (`mprotect`/`munmap`), devfs enumeration, and the network stack.

## Batch 4 results — Run 9, 2026-11-29

`VERDICT 374`, calibration passed.

| Probe | Return | Output | Interpretation |
|---|---|---|---|
| `open_dev_dir` | `5` | — | `/dev` opens as fd 5 |
| `getdents_dev` | `0x540` | `.`, `..`, `random`, `urandom`, `zero`, … | devfs enumerates |
| `jitshm_create_4k` | `-1` | — | GPU shared memory blocked |
| `jitshm_create_16k` | `-1` | — | GPU shared memory blocked |
| `jitshm_create_4k_rwx` | `-1` | — | GPU shared memory blocked |
| `jitshm_alias_invalid` | `-1` | — | alias path blocked |
| `umtx_op_wake` | `0` | — | **futex/umtx path is reachable** |
| `mmap_fixed` | `0x300000000` | — | fixed mapping works |
| `mprotect_fixed` | `0` | — | protection change works |
| `munmap_fixed` | `0` | — | unmapping works |

The fallback errno was `1` (`EPERM`), almost certainly from the failed `jitshm`
family; the successful `umtx`/`mmap`/`mprotect`/`munmap` calls do not clear it.

Key conclusions:

- GPU shared memory (`jitshm_*`) is denied with `EPERM`. That path is closed.
- `umtx_op` is reachable and is now the strongest remaining kernel surface.
  FreeBSD 11.0–14.1 `UMTX_OP_SHM` has a known race/UAF
  (CVE-2024-43102, FreeBSD-SA-24:14.umtx), and the PS5 kernel is a FreeBSD
  derivative. Batch 5 tests `UMTX_OP_SHM` reachability before any race work.
- Memory management (`mmap`/`mprotect`/`munmap`) works from the sandbox.
- devfs exposes standard character devices; `/dev/mem` and `/dev/kmem` are not
  present.

## Current evidence (before Batch 1)

From `kernal-code-read.log`, an earlier POC attempted kernel-adjacent calls:

| Probe | Observed | Interpretation |
|---|---|---|
| `kern_version` | `0xffffffffffffffff` | failed |
| `kern_ostype` | `0xffffffffffffffff` | failed |
| `kern_osrelease` | `0xffffffffffffffff` | failed |
| `kern_boottime` | `0xffffffffffffffff` | failed |
| `kern_nprocs` | `0xffffffffffffffff` | failed |
| `kern_proc_all` | `0xffffffffffffffff` | failed |
| `open("/dev/bpf")` | `0xffffffffffffffff` | failed |
| `open("/dev/zero")` | `0xffffffffffffffff` | failed |
| `open("/dev/urandom")` | `0xffffffffffffffff` | failed |
| `open("/dev/dri/card0")` | `0xffffffffffffffff` | failed |
| `open("/dev/dri/renderD128")` | `0xffffffffffffffff` | failed |
| `open("/dev/ion")` | `0xffffffffffffffff` | failed |
| `open("/dev/gpu")` | `0xffffffffffffffff` | failed |
| `open("/dev/kgsl-3d0")` | `0xffffffffffffffff` | failed |
| `open("/dev/tty")` | `0xffffffffffffffff` | failed |
| `call_1` | `0x0` | succeeded; source unknown |

This is consistent with a restrictive sandbox but does not prove every path is
blocked: the earlier probe may have used invalid MIBs or a name-translation path
that the sandbox rejects. Batch 1 re-tests with a numeric MIB and valid buffers.

## Batch 2 — `payload.probe2.js`

Batch 2 runs from the same main-chain harness:

| Tag | Call | Purpose |
|---|---|---|
| `socket_inet` | `socket(AF_INET, SOCK_STREAM)` | keep the socket at fd 5 |
| `fcntl_getfd_5` | `fcntl(5, F_GETFD)` | confirm fd 5 is valid |
| `setsockopt_reuseaddr_5` | `setsockopt(5, SOL_SOCKET, SO_REUSEADDR)` | socket option surface |
| `open_dev_zero` | `open("/dev/zero")` | device visibility |
| `open_dev_urandom` | `open("/dev/urandom")` | device visibility |
| `open_dev_bpf` | `open("/dev/bpf")` | packet capture device |
| `open_dev_dri_card0` | `open("/dev/dri/card0")` | GPU device |
| `open_dev_ion` | `open("/dev/ion")` | GPU shared memory device |
| `open_dev_gpu` | `open("/dev/gpu")` | GPU device |
| `sysctl_kern_osrelease` | `sysctl([1,2])` | kernel release string |
| `sysctl_kern_version` | `sysctl([1,3])` | kernel version string |
| `pipe_0x2b` / `0x2c` / `0x2d` | syscall numbers 43/44/45 | find the real `pipe` ABI |
| `dlsym_module_list` | `dlsym(0x2001, "sceKernelGetModuleListInternal")` | last, so the fallback errno is its errno |

If one of the `pipe_0x*` rows returns `0` and writes a plausible fd pair, that
number is the usable pipe syscall and enables per-call errno capture in a later
batch.

## Batch 3 — `payload.probe3.js`

Batch 3 targets the confirmed kernel information surface:

| Tag | MIB / call | Purpose |
|---|---|---|
| `sysctl_kern_proc_all` | `[1,14,0,0]` | process table (`KERN_PROC_ALL`) |
| `sysctl_kern_proc_appinfo` | `[1,14,35,1]` | PS5 `KERN_PROC` app-info subcommand |
| `sysctl_kern_proc_args` | `[1,14,7,1]` | process arguments |
| `sysctl_kern_boottime` | `[1,21]` | boot time |
| `sysctl_kern_nprocs` | `[1,20]` | process count |
| `sysctl_hw_machine` | `[6,1]` | machine string |
| `sysctl_hw_model` | `[6,2]` | model string |
| `sysctl_hw_ncpu` | `[6,3]` | CPU count |
| `sysctl_hw_physmem` | `[6,5]` | physical memory |
| `sysctl_hw_pagesize` | `[6,7]` | page size |
| `open_dev_mem` | `open("/dev/mem", O_RDONLY)` | direct kernel memory device |
| `open_dev_kmem` | `open("/dev/kmem", O_RDONLY)` | direct kernel memory device |
| `open_dev_random` | `open("/dev/random", O_RDONLY)` | control device |

A positive fd for `/dev/mem` or `/dev/kmem` would be a major finding. The
`KERN_PROC_ALL` and app-info rows are the most likely kernel info-leak paths;
the `HW_*` rows establish how much hardware detail is exposed.

## Batch 4 — `payload.probe4.js`

Batch 4 targets the surfaces that remain after Batch 3:

| Tag | Call | Purpose |
|---|---|---|
| `open_dev_dir` | `open("/dev", O_RDONLY)` | first call, expected fd 5 |
| `getdents_dev` | `getdents(5, buf, 0x1000)` | enumerate devfs entries |
| `jitshm_create_4k` | `jitshm_create(0, 0x1000, 0)` | GPU shared memory |
| `jitshm_create_16k` | `jitshm_create(0, 0x4000, 0)` | larger GPU allocation |
| `jitshm_create_4k_rwx` | `jitshm_create(0, 0x1000, PROT_RWX)` | executable GPU mapping |
| `jitshm_alias_invalid` | `jitshm_alias(0, RW)` | syscall reachability |
| `umtx_op_wake` | `umtx_op(obj, UMTX_OP_WAKE_PRIVATE, 1)` | futex path |
| `mmap_fixed` | `mmap(0x300000000, 0x1000, RW, FIXED\|ANON\|PRIVATE)` | known mapping |
| `mprotect_fixed` | `mprotect(0x300000000, 0x1000, PROT_READ)` | memory protection |
| `munmap_fixed` | `munmap(0x300000000, 0x1000)` | unmapping |

A positive `jitshm_create_*` return means the GPU shared-memory path is open,
which is the highest-value remaining kernel surface. The `getdents_dev` buffer
shows the devfs entries visible to WebContent. The `mprotect`/`munmap` returns
confirm whether the memory-management primitives are fully usable from the
sandbox.

## Batch 5 — `payload.probe5.js` (umtx SHM)

`jitshm` was denied in Batch 4, but `umtx_op` is reachable. FreeBSD 11.0–14.1
has a `UMTX_OP_SHM` race/UAF (CVE-2024-43102, FreeBSD-SA-24:14.umtx), and the
PS5 kernel is a FreeBSD derivative. Batch 5 checks the prerequisites:

| Tag | Call | Purpose |
|---|---|---|
| `umtx_shm_creat` | `_umtx_op(0, UMTX_OP_SHM, UMTX_SHM_CREAT, key, 0)` | returns a shm fd if allowed |
| `umtx_shm_lookup` | `… UMTX_SHM_LOOKUP …` | returns another fd |
| `umtx_shm_alive` | `… UMTX_SHM_ALIVE …` | 0/1 probe |
| `umtx_shm_destroy` | `… UMTX_SHM_DESTROY …` | releases the key |
| `thr_new_null` | `thr_new(0, 0)` | syscall reachability |
| `thr_new_zeroed` | `thr_new(zeroed, 0x80)` | invalid struct must be rejected |
| `cpuset_setaffinity_16` | `(CPU_LEVEL_WHICH, TID, -1, 16, mask)` | 16-byte cpuset variant |
| `cpuset_setaffinity_32` | `(CPU_LEVEL_WHICH, TID, -1, 32, mask)` | 32-byte cpuset variant |

A positive `umtx_shm_creat`/`lookup` fd means the vulnerable SHM path is
available. The next step would be a multi-threaded race harness, which needs a
native thread entry (`thr_new`) and CPU pinning.

### Later follow-ups

1. **`sysctl` name translation** — the `sysctlbyname` shape from
   `userland.js` (`0x300000000` translate buffer, size `0x70`). If Batch 1
   `sysctl` succeeds, this tells us whether names are allowed.
2. **`ioctl` on inherited fds** — enumerate fds `0..15` with `fcntl(F_GETFD)` and
   `fstat`; then try benign `ioctl` requests on sockets/pipes. Avoid destructive
   requests.
3. **`mprotect` / `munmap`** — use the `mmap` result from a previous run or a
   fixed `MAP_FIXED` address. Confirm the memory primitives are fully usable.
4. **`jitshm_create` / `jitshm_alias`** — GPU shared-memory path; likely a
   high-value kernel surface. The ABI still needs to be established.
5. **`thr_new` / `umtx_op`** — thread creation and futex path; historically
   fertile for kernel lifetime bugs.
6. **`netgetiflist`, `getsockopt`, `setsockopt`** — network stack surface.
7. **`dynlib_load_prx` / `dynlib_unload_prx`** — loader surface; expect denial.

### If the probe stops after `SPLIT_TARGET` with an OOM

This happens in the exploit's pre-placed graph, before `boot_native_stage` loads
the probe script. Reboot the console (or fully close the User's Guide) to clear
WebContent memory, then run once. If OOM persists on a fresh boot, reduce
`FACE_CARRIER_COUNT`/`STREAM_PAIR_COUNT` in the exploit and recalibrate.

## Safety and logistics

- Use a dedicated test console. A bad probe can panic and reboot it.
- Do not probe `reboot`, `mount`, `unmount`, `setuid`, `setgid`, `kill`, or
  destructive `ioctl` requests.
- Keep batches under ~30 calls; the ROP chain is limited to a `0x1800` window.
- Record the `BOOT` line, the `VERDICT`, and the full probe block for every run.
- Run at most **one exploit/probe per cold boot**. A Guide reload reuses the
  WebContent process and its large font spray; the next run then OOMs in the
  stage boot. Between probes, fully shut down the console and power it back on.
- If the console panics, save the panic text if it is visible; it is a data
  point, not just a failure.

## Deliverable

A table with one row per reachable interface:

| Interface | Syscall/op | Arguments | Observed return | Errno | Sandbox verdict | Notes |
|---|---|---|---|---|---|---|

“Reachable” means the call succeeded with valid arguments. “Blocked” means it
returned `-1` with a permission/`ENOSYS` errno. “Invalid” means the arguments or
number were wrong and the probe must be corrected before drawing a conclusion.

This table is the input to Phase 2: pick a reachable interface with a plausible
kernel bug, or conclude that a sandbox escape is required first.

## Final probe status — 2026-11-29

The reliable harness is the **one-call chain**: `getpid` plus one syscall, same
shape as the working notification payload. Runs 220–224 completed with
`VERDICT 111/112/113/114/115`.

| Probe | Return | Interpretation |
|---|---:|---|
| `umtx_op(WAKE_PRIVATE=16)` | `0` | futex path reachable |
| `umtx_op(UMTX_OP_SHM=25, CREAT)` | `-1` | SHM create not available through the raw chain |
| `open("/nonexistent_galberik")` | `-1` | control failure |
| `errno()` after `open_bad` | `0` | **raw `lk_close+7` bypasses the errno path** |

The control probe proves the one-call `errno()` capture is invalid: a missing
file returns `-1` but the TLS errno stays `0`. The earlier nonzero errno values
(`3`, `2`) were stale, not from the last syscall. Therefore the `umtx_shm_creat`
`-1` cannot be classified as `EPERM` vs `EINVAL` with this harness.

Confirmed sandbox map (return values only; errnos untrusted):

- Reachable: `getuid/geteuid`, `is_in_sandbox`, `thr_self`, `mmap`,
  `mprotect`, `munmap`, `socket`, `socketpair`, `setsockopt`, `nanosleep`,
  `open("/dev/{null,zero,urandom,random}")`, `stat("/")`, `getdents`,
  `randomized_path`, `sysctl` `HW_*`/`KERN_OSRELEASE`/`KERN_VERSION`/
  `KERN_BOOTTIME`, `umtx_op` general wake.
- Blocked/absent: `dlsym`, `jitshm_create`/`jitshm_alias`, `KERN_PROC_*`,
  `/dev/mem`, `/dev/kmem`, `/dev/bpf`, `/dev/dri/card0`, `/dev/ion`, `/dev/gpu`.
- Unconfirmed: `UMTX_OP_SHM` create (returns `-1`, errno unavailable).

Next engineering requirement for Phase 2: a **full libkernel syscall wrapper**
(one that sets errno) or a load/copy gadget, so failing calls can be classified.
Without that, only positive returns/fds are meaningful.
