# PS5 14.00 Kernel Research

**Independent security research on a retail PlayStation 5 · firmware 14.00**

[![Platform](https://img.shields.io/badge/platform-PlayStation%205-003791?style=for-the-badge&logo=playstation&logoColor=white)](#)
[![Firmware](https://img.shields.io/badge/firmware-14.00-24292f?style=for-the-badge)](#)
[![Stage](https://img.shields.io/badge/stage-userland%20%C2%B7%20WebContent%20uid%201-orange?style=for-the-badge)](#)
[![Kernel R/W](https://img.shields.io/badge/kernel%20R%2FW-achieved%20%C2%B7%2014.00-2ea44f?style=for-the-badge)](#)
[![Debug Settings](https://img.shields.io/badge/Debug%20Settings-unlocked%20%C2%B7%2014.00-8957e5?style=for-the-badge)](https://github.com/MotoSquid/PS5-14.00-Debug-Menu)
[![License](https://img.shields.io/badge/license-MIT-2ea44f?style=for-the-badge)](LICENSE)

<h2 align="center">NOT A FULL JAILBREAK!</h2>

> **Dec 18–19, 2026 — Debug Settings + ELF64 loader + stable TCP 9021 loader + AniketosHEN v0.04w SOURCE-REBUILT LIVE on PS5 14.00.**
> The later kernel read/write path, root + cap62, GPU-vmid physical-write debug
> unlock, `jitshm` unsigned code execution, ELF64 PIE/import loader, real
> kernel R/W `payload_args` + `payload_init`, stable stock `elfldr-v0.28`
> TCP 9021 loader, and **AniketosHEN v0.04w rebuilt from source and live on
> 14.00 (single-send bootstrapper auto-spawns rebuilt private `:9020` loader +
> daemon + ShellUI Toolbox + util + Home overlay; 3 clean shutdown/reload
> cycles; ports 9021/9048)** are in
> **[PS5-14.00-Debug-Menu](https://github.com/MotoSquid/PS5-14.00-Debug-Menu)**
> ([debug](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/DEBUG_SETTINGS_14.00.md),
> [ELF](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/CODE_EXEC_ELF_14.00.md),
> [homebrew loader](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/HOMEBREW_LOADER_14.00.md),
> [AniketosHEN 14.00](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/ANIKETOSHEN_14.00.md),
> [roadmap](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/ROADMAP_14.00.md),
> [latest release](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/releases/tag/14.00-aniketoshen-source)).
> **Deepest respect and thanks to the AniketosHEN authors — AlexZero and Andriushka.exe (`negus_fire`), [xS3Cx/AniketosHEN](https://github.com/xS3Cx/AniketosHEN) — for the HEN stack we ported to 14.00.**
> Huge respect and thanks to **[mja00](https://gist.github.com/mja00/f9c4c2d551e1d85cdaff38d8aad3a76e)**
> for the public PS5 14.00 stale-GPU-PTE / PF_ROUTE KASLR writeup that gave us
> the kernel read path.
>
> **Scope.** This repository records the original userland chain and the large
> kernel-reachability research that led to the breakthrough. The original
> payload runs inside the sandboxed WebContent process (uid 1); the later
> extension adds a temporary per-boot kernel R/W + Debug Settings unlock. It is
> still **not a full jailbreak** (no ELF loader / Linux boot yet).

This is a record of the whole attempt, not only the part that worked. Bugs that
were confirmed on hardware, bugs that were proven only statically, and lanes
that were closed are all kept, with the evidence and the reason.

---

## Status at a glance

| Milestone | Status | Evidence |
|---|---|---|
| WebKit `CSSFontFace` UAF → 192-byte reclaim | ✅ Confirmed on retail 14.00 | [`USERLAND_CHAIN.md`](USERLAND_CHAIN.md), [`arw.js`](document/en/ps5/src/webkit/arw.js) |
| Arbitrary **userland** read | ✅ Confirmed | [`arw.js`](document/en/ps5/src/webkit/arw.js) |
| CFI-valid native callback + ROP | ✅ Confirmed | [`boot.js`](document/en/ps5/src/native/boot.js), [`rop.js`](document/en/ps5/src/native/rop.js) |
| Arbitrary native syscalls from WebContent | ✅ Confirmed | `VERDICT <pid>`, notification payload |
| GPU memory read/write (vmid-0) | ✅ Confirmed | probes 355/356, [`hardware_results.md`](research/hardware_results.md) |
| Kernel KASLR / stack / heap leak | ✅ Confirmed | RTM_GET `RTA_AUTHOR` over-read |
| Kernel UAF (Sony EVFILT -15 taskqueue) | ✅ Confirmed | probes 371/372, 64/64 reclaimed knotes |
| Kernel write thunk identified | ✅ Instruction-level | `write32(ta_context, ta_pending)` |
| Kernel write primitive landed | ✅ Confirmed (later work) | stale-GPU-PTE + forged fd path; see [PS5-14.00-Debug-Menu](https://github.com/MotoSquid/PS5-14.00-Debug-Menu) |
| Kernel read/write | ✅ Confirmed (14.00, temporary per boot) | stale-GPU-PTE kernel reads/writes + PTE remap; [evidence](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/evidence/14.00-debug-settings-host.log) |
| uid 0 / sandbox escape | ✅ uid/euid/gid/egid 0 + cap62 obtained (temporary) | `P714H rootOk=1`; [evidence](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/evidence/14.00-debug-settings-host.log) |
| Debug menu / RCMgr | ✅ **Debug Settings unlocked** (GPU-vmid physical write, survives Guide exit until reboot) | [screenshot](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/assets/debug-settings-14.00.png), [evidence](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/evidence/14.00-debug-settings-physical-host.log) |
| Unsigned userland JIT code execution | ✅ Confirmed (probe723–730) | `jitshm` RX/RW mapping, compiled C payload, ELF64 loader proof; [code-exec/ELF how-to](https://github.com/MotoSquid/PS5-14.00-Debug-Menu/blob/main/CODE_EXEC_ELF_14.00.md) |
| ELF loading | ✅ Multi-segment ELF64 PIE + relocations/imports + real AniketosHEN/`elfldr` load/entry | `probe731`–`749`: PIE/BSS/RELATIVE, JUMP_SLOT/NID/real libc imports, 256 KB images; real `elfldr` `__crt_start` `payload_init` returned 0 with real kernel R/W `payload_args` |
| Homebrew loader / payloads | ✅ Stable stock `elfldr-v0.28` TCP 9021 loader + standalone ELF payload execution/callback | `probe757` (`VERDICT 124`), TCP 9021 stays open; `hello_thunk.elf` → `HELLO_VIA_THUNK\n`; `net_thunk.elf` → PC `:1234` callback `NET_PAYLOAD_OK_FROM_PS5\n` |
| AniketosHEN on 14.00 | ✅ LIVE — source-rebuilt for 14.00 | single TCP 9021 `bootstrapper.elf` send auto-spawns rebuilt `:9020` loader + util + daemon + ShellUI Toolbox (pid 60) + Home overlay; 3 clean shutdown/reload cycles (~6.6–7.0 s, normal mode); ports 9021/9048 open |
| Jailbreak | ❌ Full jailbreak / Linux not achieved | debug unlock survives Guide exit but resets on reboot; no dynamic loader/Linux yet |

---

## How far we've gotten

This is the most successful progression, in the order it was unlocked. Each rung
is confirmed on retail 14.00 unless marked otherwise. The last rung is where the
chain stops.

| # | Rung | What it unlocked | What it did not |
|---:|---|---|---|
| 1 | **Sandbox reconnaissance** | ~475 reachable syscall slots, the full 735-handler graph, 147 cdevsw, and the list of denied paths/devices (`dump/`, `dmem`, `regmgr`, SBL writers). | No memory bug by itself. |
| 2 | **WebKit `CSSFontFace` UAF** | A controlled 192-byte reclaim in the renderer, then an arbitrary **userland** read via CSS serialization. | Userland only; no kernel address. |
| 3 | **CFI-valid callback + ROP** | Arbitrary native calls and raw syscalls from the sandboxed WebContent process (uid 1). First proof: `VERDICT 148` and a system notification (2026-11-28); later `VERDICT 168`. | Still uid 1, still inside the sandbox. |
| 4 | **Kernel info leak** | RTM_GET `RTA_AUTHOR` over-read gives the KASLR slide, a stack pointer, the canary, and heap pointers; slide cross-checked on two replies. | A read-only leak; no write. |
| 5 | **GPU memory R/W (vmid-0)** | `/dev/gc` PM4 `COPY_DATA src_sel=2` and `WRITE_DATA dst_sel=2` read and write GPU memory, verified at two addresses/values. | GPU virtual addresses only; the CPU bridge is closed (the system aperture crashes, vmid1 will not bootstrap). |
| 6 | **Kernel UAF** | Sony EVFILT -15 `close(kq)` frees the `malloc(0x68)` hook and knote without a taskqueue drain; the queued expiry task reads `ta_func`/`ta_context` from freed memory. probes 371/372 reached **64/64** reclaimed knotes. | Controlling the freed hook is the next problem. |
| 7 | **Kernel write thunk** | The CFI-valid in-set thunk `0x80472868` → `mov dword [rdi], esi; ret` gives `write32(ta_context, ta_pending)`. | The attacker does not yet control `ta_context` at the right moment. |
| 8 | **Reclaim attempts** | `bind`, 7-iovec `sendmsg`, and AIO count=3 carriers were built and measured; the Sony quarantine model (125-deep, PRNG dump) was mapped. | No persistent user-controlled zone-128 chunk on a **pending** hook. The arm timing is also a race. |

### The wall

The chain can make the kernel run a stale task and can point that task at a
CFI-valid `write32`. It cannot yet place attacker bytes in zone 128 on a pending
hook. That is the single missing step between the confirmed kernel UAF and a
kernel write primitive.

Three side branches were confirmed but do not close the gap:

- **CVE-2026-127748** gives a one-byte page-cache delete, but every reachable
  consumer is SELF/PRX.
- **The PFS fault-vs-truncate race** gives filesystem-local disclosure/corruption
  and a truncate DoS, not kernel R/W.
- **`/dev/gic`** exposes uninitialised heap bytes, not a write.

The current candidate is an order-independent persistent zone-128 spray
(`aio_submit_cmd` count=3) followed by a non-fatal write oracle against
`maxfilesperproc`. See [`AGENT.md`](AGENT.md) §14 and
[`PROGRESS.md`](PROGRESS.md) §6.

---

## Findings

### Confirmed on hardware

| Finding | Result | Where |
|---|---|---|
| **CSSFontFace lifetime UAF** (WebKit 312202) — `FontFaceSet::load` holds `matchingFaces`, a synchronous `FontFace.loaded` removes the `@font-face`, the face is freed and reclaimed by a 192-byte `ArrayBuffer` | ✅ Full userland chain: arbitrary read, CFI graph, ROP, `getpid` + notification | [`USERLAND_CHAIN.md`](USERLAND_CHAIN.md), [`14.00-winning-calibration.txt`](14.00-winning-calibration.txt) |
| **GPU memory R/W (vmid-0)** — `/dev/gc` PM4 `COPY_DATA src_sel=2` / `WRITE_DATA dst_sel=2` | ✅ Two addresses/values verified; no CPU bridge | probes 355/356, [`hardware_results.md`](research/hardware_results.md) |
| **KASLR leak** — RTM_GET with `RTA_AUTHOR` over-reads a stack `sockaddr_storage` | ✅ Stable text/data/stack pointers; slide cross-checked | [`research/subagent_rtm_leak.md`](research/subagent_rtm_leak.md) |
| **Sony EVFILT -15 "kq hrt" UAF** — `close(kq)` frees the `malloc(0x68)` hook and knote without a taskqueue drain; the queued expiry task reads `ta_func`/`ta_context` from freed memory | ✅ 64/64 reclaimed knotes (probes 371/372); CFI enforced | [`research/pivot_findings.md`](research/pivot_findings.md), [`research/subagent_evfilt_dump_probe.md`](research/subagent_evfilt_dump_probe.md) |
| **CFI-valid write thunk** — `0x80472868` → `mov dword [rdi], esi; ret` with `esi = ta_pending`, `rdi = ta_context` | ✅ Gives `write32(ta_context, ta_pending)`; reclaim not landed | probe381, [`AGENT.md`](AGENT.md) §14.2 |
| **PFS fault-vs-truncate race** — a fault during `pfs_setattr`'s block free resolves a freed block through the stale `vnp_size` | ✅ `write=8` at ~500 µs into the truncate, stale `0xaa` data | probe572, [`hardware_results.md`](research/hardware_results.md) 2026-12-07 |
| **CVE-2026-127748 page-cache 1-byte shift** — `tcp_pulloutofband()` shifts a non-`M_WRITABLE` mbuf; loopback `sendfile(2)` backs it onto the page cache | ✅ One byte deleted at an attacker-chosen offset; not weaponizable (consumers are SELF/PRX) | [`PAGE_CACHE_WRITE_CONFIRMED.md`](PAGE_CACHE_WRITE_CONFIRMED.md), probes 64/65 |
| **`setsockopt` bit-23 filter bypass** — `name | 0x800000` sets Sony's "trusted" flag and skips the option block-list | ✅ Reachability multiplier; not memory corruption by itself | probes 81–85, [`SANDBOX_MAP.md`](SANDBOX_MAP.md) |
| **`/dev/gic` uninitialised heap-tail leak** — `ioctl 0xc0104701` copies 0x470 bytes from a non-zeroed `malloc(0x4000)` | ✅ Up to 0x430 heap bytes exposed | [`PROGRESS.md`](PROGRESS.md) §2, probes 440/441 |
| **Sony malloc quarantine model** — free appends to a 125-deep quarantine; malloc pops a separate bucket; the quarantine dumps in PRNG order when full | ✅ Explains why single-free reclaims fail | [`research/reclaim_inventory.md`](research/reclaim_inventory.md) |
| **Sandbox syscall map** — ~475 reachable slots and the full 735-handler graph reviewed | ✅ Every admitted non-stub handler is gated | [`SANDBOX_MAP.md`](SANDBOX_MAP.md), [`PHASE1_REPORT.md`](PHASE1_REPORT.md) |

### Instruction-level / source-confirmed

| Finding | Result | Where |
|---|---|---|
| **`netgetsockinfo` global socket enumeration** (`flags=0x10000|X`) | 🟡 Read-only disclosure; not probed on hardware | [`research/subagent_diff_bughunt.md`](research/subagent_diff_bughunt.md) |
| **`rtsock sa6_recoverscope` conditional 4-byte zero-write** | 🟡 Narrow guard; no deterministic VFS write | [`research/rtsock_recoverscope_oob.md`](research/rtsock_recoverscope_oob.md) |
| **`im6o_grow` / `imo_grow` partial-realloc write-after-free** | 🟡 Static; needs an empty VM free list, unreachable from the sandbox | [`research/audit_socket_options.md`](research/audit_socket_options.md) |
| **`ksem` / `shm` prefix underflow** | 🟡 Latent; prefix is fixed/short | [`research/subagent_shm_prefix_reachability.md`](research/subagent_shm_prefix_reachability.md) |

---

## Userland chain status

Read this as a chain, not a scoreboard. Everything through the native ROP stage
is confirmed on retail 14.00. The kernel step is where it stops.

| Stage | Status | Note |
|---|---|---|
| `FontFaceSet::load` re-entrancy | ✅ Confirmed | synchronous `FontFace.loaded` resolution |
| `style.remove()` frees the CSS-backed `CSSFontFace` | ✅ Confirmed | pre-fix builds only |
| 192-byte `ArrayBuffer` reclaim | ✅ Confirmed | device-calibrated heap geometry |
| Arbitrary userland read via CSS serialization | ✅ Confirmed | `read_memory()`, 0x10000 per call |
| Module base from the client address point | ✅ Confirmed | `libSceNKWebKit` base |
| CFI-valid `CSSFontFace` client callback | ✅ Confirmed | `pack_callback_graph()` |
| Two stack captures + returning pivot | ✅ Confirmed | `PIVOT_POST` |
| Arbitrary native calls / syscalls | ✅ Confirmed | `lk_close + 7` raw syscall path |
| Native threads (`thr_new`) | ✅ Confirmed | `param_size=0x68`, stack `0x400` |
| Second process (`fork`) | ❌ Blocked | cap bit 62 |
| Kernel read/write | ❌ Not achieved | no landed primitive |

The last confirmed run on this console ended in `VERDICT 168` with
`PIVOT_POST result=0xa800000000`. The older proof is
[`14.00-winning-calibration.txt`](14.00-winning-calibration.txt).

---

## Negative results (kept on purpose)

The negative results are the useful part: they define the current blocker.

| Lane | Result | Why it closed |
|---|---|---|
| **Sony AIO / Prolapse / Relapse** | ❌ Closed | `delete` twice is a no-op; ABA needs 8 generation wraps inside an `sx` drop; the 14.00 AIO op table has no SHM registry write side. [`research/prolapse_build.md`](research/prolapse_build.md), [`research/subagent_aio_sony.md`](research/subagent_aio_sony.md) |
| **`UMTX_OP_SHM` (CVE-2024-43102)** | ❌ Closed | op 25 is `_usem2`, not SHM; op 26 is `ENOSYS`. [`research/subagent_umtx_pi_exploit.md`](research/subagent_umtx_pi_exploit.md) |
| **`netcontrol` peer UAF** | ❌ Closed | Needs a 3-thread race; payoff is a 2-byte write. [`research/subagent_netcontrol.md`](research/subagent_netcontrol.md) |
| **TCP async free / `SS_PROTOREF`** | ❌ Closed | Same family; no reclaim carrier. [`research/subagent_protoref_async_free.md`](research/subagent_protoref_async_free.md) |
| **Socket / SCM_RIGHTS** | ❌ Closed | Known fd-lifetime CVEs patched; only an empty-SCM_RIGHTS NULL-page DoS. [`research/subagent_scm_rights.md`](research/subagent_scm_rights.md) |
| **`free_stack` (0x26c)** | ❌ Closed for R/W | Freed anon pages go to the FIFO tail; PTE pages allocate from DIRECT. DoS only. |
| **`blockpool` / `dmem` / `mmap_dmem`** | ❌ Closed (gated) | Needs a type-`0x0b` entry; `mmap_dmem` rejects nonsecure WebCore. |
| **`physhm`** | ❌ Closed (DoS) | `MADV_DONTNEED` panics the pager; not a primitive. |
| **`fork` / mp3 / dmem-map** | ❌ Blocked | cap bit 62 (`(caps>>62)&1`). |
| **`regmgr_call` / debug menu** | ❌ Blocked | `EPERM` through the full stub. |
| **GC CPU bridge** | ❌ Closed operationally | vmid-0 R/W reaches only GC buffers; system aperture crashes; vmid1 cannot bootstrap. [`research/subagent_gpu_cpu_bridge.md`](research/subagent_gpu_cpu_bridge.md) |
| **Hypervisor `hc 0x14`** | ❌ Gated | `proc+0x588 & 4`; no WebContent path. [`research/subagent_hypervisor_vmcall.md`](research/subagent_hypervisor_vmcall.md) |
| **PFS block-accounting wrap** | ❌ Unreachable | Max file size 2⁴⁴; wrap offsets are 2⁴⁵+. [`research/subagent_pfs_audit.md`](research/subagent_pfs_audit.md) |
| **Canvas `getContext` UAF (CVE-2026-43720)** | ❌ Alias only | Same-type 2D alias, no JS-reachable pointer. [`research/subagent_canvas_alias_confusion.md`](research/subagent_canvas_alias_confusion.md) |
| **APNG frame OOB read (WebKit 321753)** | ❌ Leak only | Stale `ExecutableBase`/`JITCode` pair; not a live-object addrof. [`research/subagent_apng_oob.md`](research/subagent_apng_oob.md) |
| **WebKit UI/Network IPC decoder** | ❌ Closed | No OOB/UAF/type confusion; OOL mismatch is `SIGBUS` DoS. [`research/subagent_nknetwork_ipc_decoder.md`](research/subagent_nknetwork_ipc_decoder.md) |
| **Peer service / confused deputy** | ❌ Closed | Renderer module imports only WebKit/media/TLS; no system-service path. [`research/subagent_peer_service_confused_deputy.md`](research/subagent_peer_service_confused_deputy.md) |
| **`setuid` / `setgid` / saved uid** | ❌ Closed | `ru=eu=su=1`; setters return `EPERM`. Probe551. |
| **SBL firmware services** | ❌ Closed | Only read-only `GicGetData` and `DriveGetId2` reachable. |
| **Microarchitectural / side channels** | ⚪ Not modeled | Spectre/Meltdown/timing/fault attacks were not attempted. |

The living coverage matrix is
[`research/bug_class_coverage.md`](research/bug_class_coverage.md): every class,
what was checked, the evidence, and what remains.

---

## The blocker

The chain can free a kernel object and redirect a stale task, but it cannot
land a **user-controlled persistent chunk in zone 128** on a **pending** hook:

- zone 128 accepts ~63–126 bytes; 128-byte allocations round to zone 256;
- `bind`/iovec sprays are transient or one-at-a-time;
- a single `free` is invisible to the next `malloc` because of the 125-deep
  quarantine;
- the arm cost drifted from 1.68–1.90 µs to 1.05–5.40 µs, and the aligned
  trigger is a race.

The next candidate is an order-independent persistent zone-128 spray
(`aio_submit_cmd` count=3 allocates a persistent 120-byte descriptor array),
followed by a non-fatal write oracle against `maxfilesperproc`. Details:
[`AGENT.md`](AGENT.md) §14, [`PROGRESS.md`](PROGRESS.md) §6.

---

## Repository layout

```text
README.md                       this overview
USERLAND_CHAIN.md               userland chain: bug, offsets, POC API, harness
AGENT.md                        working notes: goals, rules, current state
PROGRESS.md                     cross-session log: successes, failures, next steps
KERNEL_ROADMAP.md               historical path from userland to kernel R/W
PHASE1_REPORT.md                Phase 1 sandbox attack-surface report
PHASE2_PLAN.md                  Phase 2 kernel-vulnerability workstreams
SANDBOX_MAP.md                  Phase 1 sandbox probe details and raw results
PAGE_CACHE_WRITE_CONFIRMED.md   CVE-2026-127748 page-cache write proof
CALIBRATION_ATTEMPT_LOGS.md     heap-calibration attempts
14.00-winning-calibration.txt   winning 14.00 calibration proof

host.py                         HTTPS host, beacon receiver, DNS launcher
scripts/fakedns.py              fake DNS for manuals.playstation.net
scripts/dumpserver.py           optional TCP dump receiver
certs/                          local self-signed TLS material (dev only)
assets/                         README banner

document/en/ps5/
  index.html                    User's Guide entry page
  src/core.js                   logger, version, syscall table
  src/main.js                   bootstrap and firmware selection
  src/webkit/arw.js             FontFace UAF, arbitrary read, calibration
  src/native/boot.js            stage locator, CFI graph, pivot
  src/native/rop.js             ROP chain builder
  src/native/call.js            native call helper
  src/native/arena.js           stage arena
  src/userland.js               file/module/sysctl helpers
  src/firmware/offsets/         per-firmware RVAs
  src/firmware/calibration/     per-firmware heap geometry
  src/poc/payload.js            default notification plan
  src/poc/payload.probe*.js     547 probe plans (see INDEX.md)
  src/poc/INDEX.md              probe catalogue

research/                       Phase 2 audits, hardware log, reclaim inventory
tools/                          probe parser and offline tests
```

`dump/`, `config/`, and `host.log` are intentionally **not** in the repository.

---

## Quick start

```sh
git clone https://github.com/MotoSquid/PS5-14.00-Kernel-Research.git
cd PS5-14.00-Kernel-Research
sudo python3 host.py
```

`sudo` is required on Linux/macOS to bind `443` and `53`. On Windows run
`py host.py` and allow Python through the firewall once.

`host.py` detects the host LAN address, writes a temporary DNS config, and
starts the fake DNS and HTTPS servers. `python3 host.py --help` lists `--port`,
`--dns-port`, `--ip`, and `--no-dns`.

On the console:

1. Settings → Network → Set Up Internet Connection → Advanced → DNS:
   primary = host IP, secondary = `0.0.0.0`.
2. Settings → User's Guide, accept the untrusted certificate once.
3. The page runs the chain and reports progress through beacons.

A successful run ends with `VERDICT <pid>` and a system notification. The
default plan is `payload.js`; a probe is selected by editing `window.POC_SCRIPT`
in [`document/en/ps5/index.html`](document/en/ps5/index.html).

**One exploit run per fresh WebContent process.** Close and reopen User's Guide
between attempts; a hard power-cycle is the reliable reset after a probe.

---

## How results are labelled

- ✅ **Confirmed** — observed on retail 14.00 and recorded in the beacons.
- 🟡 **Static / source-confirmed** — read from the kernel image or source, or
  proven at instruction level; not driven on hardware.
- ❌ **Closed / negative** — measured or audited and closed for a stated reason.
  Negative results stay in the repository.
- ⚪ **Not modeled** — not attempted.

Every offset and behaviour is tied to the build it was measured on. Do not mix
addresses between the 14.00 (`J03984597`, Sep 9 2026) and later images.

---

## What is not included

- No Sony firmware, kernel/libkernel dumps, SELF/PRX modules, console keys, or
  Sony source code.
- No `dump/` tree, no `host.log`, no raw beacon logs.
- No third-party dumps, private notes, or vendored exploit code. A few research
  notes that reviewed third-party material are deliberately excluded.

Older notes may still say "local-only". That was the working rule while the
research was in progress; this repository is the published snapshot. The dump
files those notes refer to remain local.

---

## Disclosure and legal

This is research code and a research record. It is not a jailbreak, not a
weapon, and not a supported product. Use it only on hardware you own and are
authorised to test. No warranty is given; a wrong offset or a bad probe can
crash or destabilise the console.

The userland chain is derived from **Galberik Userland** by
[Andrew-dll](https://github.com/Andrew-dll) (MIT). The kernel research,
calibration work, probes, and notes in this repository are the work of the
contributors listed below. No vendor coordination is claimed.

---

## Credits

- [Andrew-dll](https://github.com/Andrew-dll) — original Galberik Userland exploit
- [mja00](https://gist.github.com/mja00/f9c4c2d551e1d85cdaff38d8aad3a76e) — public 14.00 stale-GPU-PTE / PF_ROUTE KASLR writeup (huge respect and thanks)
- [timytookatimber](https://github.com/timytookatimber) — 14.00 offset fixes and testing
- [5a796d](https://github.com/5a796d) — 14.10 offsets and testing
- [MotoSquid](https://github.com/MotoSquid) — 14.00 kernel research, probes, calibration

For the time spent on research.

## License

MIT. See [LICENSE](LICENSE).
