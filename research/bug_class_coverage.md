# Bug-class coverage matrix — PS5 14.00 (living document)

**Status:** research map, 2026-12-07. Read-only synthesis of the local reports;
no hardware, no commits. This is a **coverage** document, not a claim that any
class is exhausted forever. It exists so the next session does not re-audit a
closed class and can see exactly where the blind spots are.

**Target:** retail PS5 14.00 (`26.06-14.00.00`, kernel `J03984597`, Sep 9 2026),
sandboxed WebContent (uid 1). Cross-reference: 14.22 (`J04018345`, Oct 27 2026)
is the newest local kernel and is byte-identical to the KERNELKATIO runtime dump.

**Hard constraints (2026-12-07):**
- The console is **unjailbroken** and has **no BD drive**. The WebKit Guide
  chain is the only entry point. The ps2emu/Luac0re foothold (game + save) is
  unavailable.
- We have plaintext 14.00 and 14.22 kernels. We do **not** have a plaintext
  newer/patched kernel. The local PUP is 14.00 (`BLS 0x4B2339D5`), and inner
  SELF segment data is AES-encrypted with hardware keys, so a PC cannot turn an
  official PUP into a plaintext kernel. The fix-oracle route is closed.

**Status legend:**
- **CLOSED** — instruction-level negative, or a hardware run that falsified it.
- **PROVEN** — hardware-confirmed capability (not necessarily kernel R/W).
- **LIVE/UNTESTED** — a specific defect exists statically and has not been run.
- **PARTIAL** — some sub-surfaces checked, others not.
- **NOT MODELED** — no meaningful audit yet.

"Checked" means re-derived from bytes or run on hardware, not "the report title
mentions it."

---

## 1. Coverage matrix

### 1.1 Userland / WebKit renderer

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| CSSFontFace UAF / userland chain | **PROVEN** | README, `src/webkit/arw.js`, `14.00-winning-calibration.txt` | UAF + 192-byte reclaim + userland read + CFI graph + ROP + syscalls on 14.00 | none; this is the delivery vehicle |
| Canvas `getContext` re-entrancy (CVE-2026-43720) | CLOSED (alias only) | `subagent_canvas_alias_confusion.md`, `subagent_canvas_slot_confusion.md`, `subagent_canvas_0x2d8_helper.md` | same-type `CanvasRenderingContext2D` alias; fillStyle/strokeStyle; state stack; `0x2d8` helper; context slot | no JS-reachable pointer at `+0x20/+0x70`; no safe oracle; DoS only |
| APNG frame OOB read (WebKit 321753) | CLOSED (leak only) | `subagent_apng_oob.md`, `subagent_apng_leak_object.md`, `subagent_apng_leak_executable.md` | exact RGB 64×1 OOB read; stable leak of a stale JSC ExecutableBase/JITCode pair | not a live-object addrof; grooming did not reclaim (run 1524) |
| Second WebKit/WebContent bug | CLOSED (shape A/B) | `subagent_webkit_second_bug.md` | zero `syscall` in WebKit; no `ioctl` import; peers are NKUI/NKNetwork only; 0xb1 blob path | no kernel/ioctl confused deputy through WebKit; network-process file read remains |
| JS engine / JIT bugs | NOT MODELED | scene note (14.23 interpreter-only) | — | no JIT-tier bug expected; userland R/W already have |
| Media/image/font/cert parsers in renderer | PARTIAL | `subagent_font_cert_consumer.md`, APNG/WebP reports | font/cert consumers; APNG/WebP; no privileged parser | a renderer-side parser bug is userland-only; not kernel |
| WebKit UI/Network IPC decoder | **CLOSED** | `subagent_nknetwork_ipc_decoder.md` | framing, `MessageInfo`, attachments, `ArgumentCoders`, `Decoder` lifetime | no OOB/UAF/type confusion; OOL `bodySize`/SCM mismatch = `SIGBUS` DoS only |
| WebKit UI/Network handlers | **CLOSED** | `subagent_uiprocess_handlers.md`, `subagent_diddestroyframe.md`, `subagent_postmessagetoremote.md`, `subagent_sync_9a0.md`, `subagent_register_edit.md` | 149-case WebPageProxy table; 0x6a8/0x6b2/0x9a0/0x58d; sender 0x70b190/0x70b210 | handler paths are DoS/no-op; no peer code exec |
| Peer service / confused deputy | **CLOSED** | `subagent_peer_service_confused_deputy.md` | renderer paths/URLs/fds/service calls into UI/Network; SandboxExtension stub; file chooser/save/blob; OPFS names | no system-service import; UIProcess only opens fixed `/dev/urandom`; NetworkProcess has one read-only 0xb1 blob disclosure; OPFS write is storage-root-local and name-validated |

### 1.2 Kernel syscall entry / policy

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| Sandbox syscall filter map | **PARTIAL/PROVEN** | `SANDBOX_MAP.md`, `subagent_full_sysent_reachability.md`, probe551/552 | ~475 slots probed; full 735-handler graph; non-stub admissions 607/484/709/568 | filter is broader than the 326 stubs; every admitted non-stub handler is gated |
| Tainted-length / pointer sweep | **CLOSED** | `subagent_taint_sweep.md`, `subagent_length_surfaces.md`, `audit_sony_buffers.md` | 11 variable sinks; 799-function depth-3 closure; all user lengths | negative for the tainted-length class |
| Double-fetch / TOCTOU | **CLOSED** | `subagent_double_fetch.md` | uap block is kernel memory; all user state via copyin/fuword | no double-fetch on the reachable set |
| Concurrency / type confusion (14.22, 326 stubs) | **CLOSED** | `subagent_concurrency_1422.md` | 2,911 functions, 120 free+unlock hits, idt tags, evf/osem/ktimer, netgetsockinfo, listen | no free-across-lock-gap or user-tag type confusion |
| Concurrency / type confusion (full 735) | **CLOSED** | `subagent_full_sysent_reachability.md` | 174 candidates re-rooted at all handlers | non-stub-only candidates are teardown/gated |
| Capability / authid predicate census | **CLOSED** | `subagent_capability_census.md` + probe560 | 735-row RO sysent; `+0x2c` gate; SIGSYS stub; 20 authid predicates deny-only; every multiplexor command | no missing gate; probe560 (run 1569): cap62=0, so budget/APR/dmem/uvd/regmgr/mdbg/a53mmsys are out |
| Integer / offset arithmetic (non-length) | **PARTIAL** | `subagent_length_surfaces.md`, `subagent_vm_mmap.md`, `subagent_pfs_audit.md` | mmap/mmap2/batch_map offsets; PFS block math; shm/ksem prefixes | FS block counters, `truncate`/`ftruncate`, `lseek`, `sendfile`, `copy_file_range`, `fspacectl` |
| sysctl / MIB engine | PARTIAL | `subagent_sysctl_tree.md` | 1,346 nodes; write/approval gating | mostly copyout; no kernel write found |
| Crypto / signature verification | NOT MODELED | — | — | no keys; PUP/SELF route closed |

### 1.3 Kernel object lifetimes

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| AIO (Prolapse / delete identity) | **CLOSED** | `subagent_aio_sony.md`, `subagent_aio_fresh_lifetime.md`, `subagent_aio_completion_uaf.md`, `subagent_aio_exit_unlink.md`, `subagent_aio_reclaim_design.md`, `subagent_aio_debug_siblings.md` | object/generation/id-table; delete-vs-delete no-op; 3-bit ABA; completion; exit-unlink; 726/727; siblings | ABA needs 8 wraps + `sx` barging; exit-unlink needs a second process (none) |
| EVFILT -15 "kq hrt" | **CLOSED** | `subagent_uaf_network.md`, `subagent_evfilt_*`, `subagent_free_reclaim_anomaly.md`, `subagent_taskq_hold.md` | hook UAF, task layout, CFI thunk, hold, single-kevent, bind/AIO carriers | hold and free visibility are mutually exclusive; no reclaim |
| Stock kqueue filters | **CLOSED** | `subagent_concurrency_1422.md`, `subagent_kqueue_scm.md` | stock timer uses draining `callout_stop_safe` | no UAF |
| kqueueex / refcount | **CLOSED** | `subagent_aio_sony.md`, `subagent_kqueueex_netcontrol_deep.md` | fd-creation race, ucred refcount | logic/DoS only; `falloc` reference prevents UAF |
| netcontrol / netevent | **CLOSED** | `subagent_netcontrol.md`, `subagent_netcontrol_rtsock2.md`, `subagent_netcontrol_kernel_timer.md`, `subagent_protoref_async_free.md` | slot table, notify UAF, peer links, callout, async TCP free | notify/peer UAF needs a 3-thread race and gives a 2-byte write; TCP async free is the same family |
| netgetsockinfo | **PROVEN (info leak)** | `subagent_diff_bughunt.md`, `subagent_socket_surface_audit.md` | 14.00 `flags=0x10000|X` bypass; global socket enumeration | read-only disclosure; not a write; not probed on hardware |
| Socket / SCM_RIGHTS | **CLOSED** | `subagent_scm_rights.md`, `subagent_socket_surface_audit.md`, `subagent_sockopt_lifetime.md` | CVE-2019-5607 fix present; empty SCM_RIGHTS NULL write (DoS) | no deterministic socket write |
| umtx / threads | **CLOSED (DoS)** | `subagent_umtx_pi_exit.md`, `subagent_umtx_pi_exploit.md`, `subagent_syscall_sweep_700.md` | PI-mutex vs exiting thread; ucontext; thr_* | no controlled R/W; `budget` bit-62 |
| idt families (evf/osem/ktimer/namedobj) | **CLOSED** | `subagent_deterministic_uaf.md`, `subagent_uaf_sony_tables.md`, `subagent_deterministic_uaf.md`, `subagent_concurrency_1422.md` | create/delete/wait, type tags, generations | no type confusion/UAF |
| budget / APR / acinfo / ksem / shm | **CLOSED/PARTIAL** | `subagent_remaining_syscalls.md`, `subagent_aio_apr_audit.md`, `subagent_shm_prefix_reachability.md` | gates, lengths, prefix wrap | ksem/shm prefix underflow latent but prefix is fixed/short; apr cmd 0x32 OOM (bit-62) |
| Notification units | **CLOSED** | `subagent_notification_units.md`, runs 1519-1522 | units 0/1/6/7; drain; type/field matrix | no consumer output; bounded text renderer |
| Page cache (CVE-2026-127748) | **PROVEN (asset only)** | `PAGE_CACHE_WRITE_CONFIRMED.md`, `subagent_pagecache_weaponize.md`, `subagent_jail_consumers.md`, `subagent_font_cert_consumer.md`, `subagent_media_save_consumer.md` | 1-byte page-cache write via `tcp_pulloutofband`+`sendfile`; bind-mount question; consumers | code is SELF/encrypted; font/cert/media consumers fail closed; no privileged consumer |
| VFS / namei | **PARTIAL** | `subagent_vfs_ipc_hunt.md`, `subagent_netcontrol_rtsock2.md`, `rtsock_recoverscope_oob.md` | getdents, randomized_path, shm/ksem prefixes, rtsock reply | rtsock `sa6_recoverscope` conditional 4-byte zero-write (narrow guard); no deterministic VFS write |
| **PFS / DPFS2 / unionfs** | **CLOSED** | `subagent_pfs_audit.md` + probes 553-559 | `pfs`/`ppr_pfs` write/truncate/readdir; `dpfs2` block layer; max file size 2⁴⁴; 2⁴⁵+ EFBIG; pread/pwrite at 2⁴⁴−1 survived; statfs cap-0x2ab EPERM | candidate #2 (`get_blkno` wrap) unreachable; candidate #1 latent size/block inconsistency, no observed primitive |
| devpfs | NOT ATTRIBUTED | `subagent_pfs_audit.md` §2.5 | VOP names exist but no text xrefs | unlocatable in this image |

### 1.4 VM / mapping / physical memory

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| mmap / mprotect / munmap / mmap2 | **CLOSED** | `subagent_vm_mmap.md`, `subagent_vm_phys_reverify.md` | flags, offsets, page rounding, shm | no new write/UAF; gated additions |
| physhm | **CLOSED (DoS)** | `subagent_vm_phys_reverify.md` | real `fo_mmap`; panic pager on `MADV_DONTNEED` | deterministic panic, not a primitive |
| blockpool | **CLOSED** | `subagent_vm_phys_reverify.md`, `subagent_blockpool_analysis.md`, probe166/169 | `mmap_dmem` EPERM; `obj->type 0x0b` path not reachable from WebContent | no DMEM map |
| dmem / mmap_dmem | **CLOSED (gated)** | `subagent_dev_mmap_phys.md`, `subagent_devioctl_fresh.md` | `FUN_80811260` WebCore deny; cap 0x2ad | no physical map |
| Device pager / CVE-2026-49418 | **CLOSED** | `subagent_cve_2026_49418.md`, run probe219 | hmd2_cmd/hmd_dist/camera d_mmap; `msync(MS_INVALIDATE)` | `MS_INVALIDATE` returns -1 on every mapping; patched/handled |
| KASLR / leaks | **PROVEN** | `subagent_rtm_leak.md`, `subagent_rtsock_stack_frame.md` | RTM_GET `RTA_AUTHOR` over-read; slide; cross-check | KASLR solved; heap pointer still limited |
| IOMMU / VMMCALL | **CLOSED (gated)** | `subagent_hypervisor_vmcall.md`, `subagent_dev_mmap_phys.md` | 41 VMMCALL sites; hc 0x14/0x15 via dmem | gate `proc+0x588 & 4`; no WebContent path |
| Microarch / side channels | NOT MODELED | — | — | Spectre/Meltdown/timing/fault attacks not attempted |

### 1.5 Devices / drivers

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| devfs / open gates | **PROVEN** | `subagent_devices.md`, `subagent_device_gates.md`, probe214 | 147 cdevsw; jail dirents; authid/cap/mode | map is complete for the jail |
| d_ioctl | **CLOSED** | `subagent_devioctl_fresh.md`, `subagent_sony_cdev_ioctl.md`, `subagent_dmem_ioctl.md` | every jail node's ioctl; camera/zlib/hmd2/deci/mp4/ctrlp | no new reachable memory bug |
| d_kqfilter / kn_hook | **CLOSED** | `subagent_dkqfilter_kn_hook.md` | 28 cdevsw; file ref; per-open cdevpriv; static softc | no free-while-knote-live object |
| d_mmap / d_poll / d_read / d_write | **CLOSED** | `subagent_cdev_mmap_poll_rw.md`, `subagent_dev_mmap_phys.md` | six mmap nodes, three poll nodes, all read/write | no new bug; hmd2_image latent read producer-controlled |
| HMD / camera / USB | **CLOSED/PARTIAL** | `subagent_devioctl_fresh.md`, `subagent_devices.md`, `subagent_cdev_mmap_poll_rw.md` | HMD command/image/track/leddet/slam; camera bounded; USB gated | device-only/no user control; camera 32 MiB RO |
| zlib / DCE / DMA | **CLOSED** | `subagent_zlib_dma_lifetime.md`, `subagent_devfs_ioctl.md` | DMA page lifetime; ring/ctx | no free-while-DMA |
| audio / video / codec | **CLOSED (gated)** | `subagent_devices.md`, `subagent_devioctl_fresh.md` | uvd/audio opens denied; mp3 app-gated | no reachable surface |
| **GPU / AGC** | **CLOSED (operational)** | `subagent_gc_audit.md`, `subagent_gpu_cpu_bridge.md`, probes 326/355/356/447/452/454/490-501, 562-568 | vmid-0 GPU R/W; system aperture; vmid1 bootstrap | vmid0 R/W reaches only GC `kmem_alloc_contig` buffers; the system aperture crashes on activation (562/563); the vmid1 IB page, PT clone, window, context enable, global+engine invalidate are all confirmed, yet the CP still faults (564-568). Blocker is the CP/MQD cached context. No CPU bridge on 14.00 |
| Hypervisor / TMR / SBL / MP3 | **CLOSED (gated)** | `subagent_hypervisor_vmcall.md`, `subagent_a53_kernel_lead.md`, `subagent_devices.md` | hc 0x14/0x15; a53mm/a53io/PFS; SBL/MP3 | all context/authid/cap-62 gated; no userland length path |

### 1.6 Filesystem / storage

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| PFS / DPFS2 / unionfs | **CLOSED** | `subagent_pfs_audit.md`, `subagent_unionfs_write_through.md` + probes 553-559 | see §1.3; unionfs write-through | max size 2⁴⁴; `unionfs_access 0x80cbcca0` returns EROFS before `VOP_WRITE`, writable-union path copies up; no system-file write |
| savedata / app lifecycle | **CLOSED (gated)** | `subagent_media_save_consumer.md`, `subagent_remaining_syscalls.md` | save/restore/delete; app mount | authid/privileged |
| SELF / PRX loader | **CLOSED (gated)** | `subagent_a53_kernel_lead.md`, `subagent_jail_consumers.md` | dynlib load/unload; dlsym | dlsym denied; SELF encrypted/signature |
| registry / AppDb | **CLOSED (gated)** | `subagent_jail_consumers.md`, page-cache notes | `regmgr_call`, managed IL, Sce.Vsh | EPERM; SELF/compressed |

### 1.7 Allocator / heap / reclaim

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| Sony malloc / quarantine model | **PROVEN** | `subagent_evfilt_aio_reclaim.md`, `subagent_free_reclaim_anomaly.md`, `reclaim_inventory.md` | 23/17 cache, 125-deep buckets, 7-item dumps, size-class only | no deterministic same-syscall free+content alloc |
| Reclaim carriers | **CLOSED for EVFILT/AIO** | same | `bind(120)`, same-kevent, AIO count=3, spray inventory | CPU split + deferred free; no carrier |
| Type confusion / UAF inventory | **PARTIAL** | `subagent_uaf_scan.md`, `subagent_uaf_field_frees.md`, `subagent_deterministic_uaf.md` | automated free-then-use scans; field frees | no ungated deterministic UAF found |

### 1.8 IPC / peers / services

| Class | Status | Evidence | What was checked | What remains |
|---|---|---|---|---|
| WebKit UIProcess/NetworkProcess IPC | **CLOSED** | `subagent_nknetwork_ipc_decoder.md`, `subagent_peer_service_confused_deputy.md` | framing/decoder/handlers; service/path layer | no privileged peer action; one read-only blob disclosure remains |
| System services (RegMgr/SysCore/Ipmi/ShellUI) | **CLOSED (no import)** | `subagent_peer_service_confused_deputy.md`, `subagent_jail_consumers.md`, `subagent_ipmi_backends.md` | module imports only 16 WebKit/media/TLS libs; no SceSystemService/RegMgr/Ipmi/SysCore/ShellUI/Notification/AppContent/SaveData/MediaFramework import | no renderer→service path exists in this module |
| Notification cross-process | **CLOSED** | `subagent_notification_units.md` | units/type/field matrix | no consumer output |
| Blob / temp / cache files | **PROVEN (read-only)** | `subagent_webkit_second_bug.md`, `subagent_peer_service_confused_deputy.md` | 0xb1 `fileBackedPath` stored at registration, later opened read-only by `FileSystem::openFile` (`0x39b860`); OPFS (`0x22`) writes are name-validated and storage-root-local | arbitrary read/disclosure in NKNetworkProcess; no write/device open |

---

## 2. Bug-class write-ups (the classes still worth work)

### 2.1 PFS / DPFS2 block accounting — **CLOSED**

**What it is.** Sony's filesystem stack: `pfs`/`ppr_pfs` (VFS) over `dpfs2`
(on-disk block layer) and `dpfs2m` (mirror/shadow), with `unionfs` above. It is
Sony-specific, less reviewed than the FreeBSD core, and reachable through
ordinary file operations in the writable jail tree.

**The defect.** `dpfs2_extend_file` (`0xffffffff80a020c0`) computes the new
block count with a **32-bit** round-up (`0x80a0211d lea ecx,[rcx+rbx-1]`) and
stores a **64-bit** `i_size` (`0x80a02185`). For `K·2³²` sizes the block delta
is zero, so `ftruncate(fd, K·2³²)` can leave `i_size` huge with **no blocks
allocated**. `dpfs2_get_blkno` (`0xffffffff80a044e0`) then truncates the block
number to `uint` (`0x80a044f8`) and `inc`s it (`0x80a045d1`); `lbn ==
0xffffffff` wraps to 0 and `get_idblk_offset` KASSERTs (`0x80a04aae`).

**Hardware result (probes 553-559, runs 1562-1568).** The writable tree
(`/user/system/webkit/webbrowser`) accepts `ftruncate` up to **exactly 2⁴⁴**;
`2⁴⁵+` returns **EFBIG 27**. `pread` and `pwrite` at `2⁴⁴−1` both **survived**
— the 4 KiB `lbn=0xffffffff` wrap did not fire. The 16/64 KiB wrap offsets are
beyond the max file size, so unreachable via `i_size`. `statfs`/`fstatfs` are
cap-0x2ab EPERM, so the mount identity could not be read.

**Verdict.** Candidate #2 (the `get_blkno` wrap/panic) is **unreachable on this
mount**; candidate #1 (the 32-bit `extend_file` round-up) remains a latent
size/block-accounting inconsistency with **no observed primitive** (the edge
`pwrite` allocated successfully). The lane is closed for the kernel-primitive
goal. Retained facts: the writable path, the 2⁴⁴ max size, and the statfs gate.
Do not re-run the PFS probes without a new mount or block-size fact.

### 2.2 Capability / authid predicate census — **CLOSED**

**What it is.** Every privileged multiplexor (syscall command, ioctl, device
open, service call) should have a gate. The bug class is a *missing* gate on a
sibling command/path — a logic/authz bug, not a memory-safety bug.

**What is checked.** The big gates are known: bit-62 (`0x80810f20`), `cap_check`
(`0x80d052d0`) with caps 0x2a4/0x2a7/0x2ab/0x2ad/0x2b3, authid allow-lists
(`0x80811xxx`), `FUN_80811260` WebCore predicate, devkit/testkit boot mode.
Most handlers were read in the sweeps.

**Result (`subagent_capability_census.md`).** Clean negative. `sysent` is a
global RO table (`0xffffffff810aa830`, stride 0x30; `+0x2c` 1=allow for 509
rows, 4=ENOSYS for 226), so there is no per-process table to lose a hook from.
239 rows point at the `0x8076aa20` stub; 188 are stopped at the gate, 51 raise
SIGSYS (`si_code=0x10006`) including `syscall(0)`/`__syscall`, so the
indirect-syscall bypass is dead. All 20 call sites of the WebCore authid
predicate (`80811260`/`808112a0`) are deny/ACL selectors, never grants.
Near-misses are not crossings: `set_chicken_switches` 643 sets `proc+0xa34`
with no cred check but only makes the caller's mprotect stricter;
`regmgr_call` 532 lets nine commands through without `cap_check(0x2aa)` but the
three writes still hit the per-entry WebCore ACL. **probe560 (run 1569) settled
the one open value:** `get_authinfo` returned authid `0x4800000010000011` and
caps `0x2000000000000000` (cap60=0, cap61=1, **cap62=0**). The cap-gated census
is definitively closed; budget/APR/dmem/uvd/regmgr/mdbg/a53mmsys are out.

### 2.3 Service / peer confused deputy — **CLOSED**

**What it is.** The renderer sends a message to NKUIProcess/NKNetworkProcess; the
peer opens a file, writes a file, opens a device, or calls a system service with
renderer-controlled data. The IPC decoder is clean; the question is the
peer-side action and the `SandboxExtension` stub.

**What is checked.** The peer audit (`subagent_peer_service_confused_deputy.md`):
- **No system-service import exists** in `libSceNKWebKit.sprx` (only 16 named
  WebKit/media/TLS libs; no `SceSystemService`, `RegMgr`, `Ipmi`, `SysCore`,
  `ShellUI`, `Notification`, `AppContent`, `SaveData`, `MediaFramework`).
- **NKUIProcess is closed at the filesystem layer**: its only reachable `open`
  is the fixed `/dev/urandom`.
- **NKNetworkProcess has one read-only primitive**: 0x18/0xb1
  `RegisterInternalBlobURLOptionallyFileBacked` (`0x4c7c60 → 0x5d9c10`) stores a
  renderer `fileBackedPath` with no sandbox-extension/allow-list; the later
  BlobData item reader (`0x6c4f91 → FileSystem::openFile 0x39b860`, `esi=0`)
  opens it read-only. Sink PROVEN; blob-load dispatch reachability INFERRED.
- **OPFS / NetworkStorageManager (class 0x22, 0x4f6ba4, ids 0x195..0x1d0)** does
  reach `O_RDWR|O_CREAT` and `rename`, but every name-taking handler first calls
  `0x6cabc0`, which rejects empty/`.`/`..`/any `/` in UTF-16 and Latin-1; the
  write is storage-root-local, not a system-tree primitive.

**What remains.** Only the read-only 0xb1 disclosure. The static follow-up is
the five callers of `0x6e6cb0` (`0x6eb550`, `0x6f1238`, `0x6fbe36`, `0x6ff8e9`,
`0x700b3a`) to confirm the BlobData item path is the renderer's 0xb1 string; no
boot. A read is an oracle, not a privilege crossing.

### 2.4 VFS / VM lifetime deep pass — **CLOSED (deterministic) / one race candidate**

**What it is.** UAF/race bugs in the VFS and VM layers reachable by ordinary
path/mmap operations: `mmap`/`truncate`/`revoke`, page-cache vs unlink,
buffer-cache, unionfs COW, mount teardown, device pager.

**What is checked.** `mmap`/`mprotect`/`munmap`/`mmap2`/`shm`/`physhm`/
`blockpool`/`dmem`; CVE-2026-49418 (closed); page-cache CVE (asset only);
rtsock `sa6_recoverscope` conditional 4-byte zero-write (narrow guard).

**Result (`subagent_vfs_vm_lifetime.md`).** Clean negative for deterministic
single-threaded UAF/double-free/OOB/type confusion. The FreeBSD-11.4 invariants
hold: unionfs `vm_mmap_vnode` repairs the `U`/`L` object-handle mismatch at
`0x80cdee19`; `vrecycle 0x80753c00` is gated on `v_usecount==0`;
`pfs_setattr` calls `vnode_pager_setsize` and `vm_object_page_remove`
pmap-tears down before freeing. One race candidate: `pfs_setattr 0x80c312a0`
frees blocks (`truncate_file 0x80b48020` at `0x80c320b1`) before invalidating
the page cache (`vnode_pager_setsize 0x808b3700` at `0x80c320fe`); a second
`thr_new` fault could instantiate/write a page from a freed block — **FS-local
data disclosure/corruption, not kernel R/W**. Follow-up `§7`: **race OPEN**.
pfs's `vop_getpages` is `pfs_getpages 0x80c39860` (only `VM_OBJECT_WLOCK`,
drops it, no vnode/range lock); the caller `vnode_pager_getpages 0x808b2f70`
enters the VOP with the vnode unlocked; `pfs_putpages 0x80c39970` is the same.
`truncate_file` frees blocks (`0x80b48128`) before storing `ip->i_size`
(`0x80b4816e`), and `vnode_pager_setsize` runs later. **Stage A ran (run 1570):
the single-threaded shrink invalidation is correct** (pages 1..15 non-resident
after `ftruncate(0x4000)`). The race is open statically but needs **Stage B**
(two threads, SIGBUS handler, a second file), and the payoff is FS-local data
disclosure/corruption — not kernel R/W. Decision point; not built.

### 2.5 GPU / AGC — **CLOSED (operational): no CPU bridge on 14.00**

**What it is.** `/dev/gc` accepts a user VA array of 16-byte IB packets
(`gc_insert_indirect_buffer 0x80e22dc0`), forces the caller's vmid, and checks
only `dw0 ∈ {0xc0023300, 0xc0023f00}` and a tag. vmid-0 GPU R/W is proven.

**The bridge (static, verified).** The GMC system aperture
`[0x2985<<18, 0x2986<<18)` is an identity window: inside it GPU VA = host PA
(the driver's own vmid0 "physical" path; upstream
`gfxhub_v1_0_init_system_aperture_regs` programs it in 256 KiB units and the
kernel opens all of DRAM then closes it). The registers are reachable from
WebContent through `COPY_DATA` mem→reg (probe452/454; unfiltered). The vmid0 PT
root is a known physical page (`0x64de0000`) filled with `0x40000000000000`
(`gbase_alloc_vm_space_internal 0x80bf26d0`).

**Oracle (probe562).** Read 0x28eb for the live PT base (first run: `0x64de0005`),
open a 256 KiB window over the PT arena, then **R2 open+close only** and **R3
open + `COPY_DATA src_sel=2` read PT+4 + close**. `0x00400000` (high dword of
the fill) proves VA=PA; then `WRITE_DATA dst_sel=2` of a crafted leaf into
the PT root maps any PA — arbitrary physical R/W.

**System aperture: CLOSED operationally.** probe562 v2: activation-only chain
returned ret=0 for all 24 calls, then the console died. probe563: the 29-call
open+read PT+4+close chain died before the final `VERDICT`. The invalid v1 (no
aperture) died at the same phase, so the vmid0 system aperture is not a usable
CPU bridge on 14.00.

**Fallback — context-1 identity aperture + vmid1 bootstrap.** Static
correction: the GC block base is `0x2000`, so the aperture is `0x2851..0x2856`
(LOW_LO/HI, HIGH_LO/HI, OFFSET_LO/HI; 4 KB page numbers). Mode 3 is
`0x00180701` (bits 20:19). `0x2890` is `VM_CONTEXTS_DISABLE`, not a flush.
probe564 cloned vmid1's PT with the READ-staged writes and `0x2841=3`: submit
accepted but the IB still did not execute (`post=0xff00000`, `exec=0`), then
the renderer faulted. **probe565** (read-only) then proved both: `ib0=0xc0044000`
(the IB page at `0xf800145000` is placed) and `pt=0x64de0005` (the `0x28ed`
clone writes and reads back). probe566 then showed all four `VM_CONTEXT*_CNTL` are enabled and identical
(`0x1fffe07`). probe567 showed vmid1's window already matches vmid0's
(`s1=0`, `e1=0xfbfffff000`, `ibin1=1`). So the IB page, PT clone, window,
context enable, and global invalidate are all correct, yet the fetch faults.
**probe568** added the per-engine `VM_INVALIDATE_ENG0_REQ` (`0x28a3=0x7c0002`,
vmid1) + `ACK` (`0x28b5`): `ack=0x2` (accepted) but `post=0x2|exec=0` — the IB
still faulted. **The blocker is the CP/MQD cached context; the GPU physical
bridge is CLOSED on 14.00.**

### 2.6 Hypervisor `hc 0x14` — **CLOSED (gated)**

**What it is.** `/dev/dmem ioctl(0xc0308020)` reaches `hv_iommu_unmap_pt_tmr`
with a user-chosen 64 KiB-aligned size and a DMEM kernel VA. The only gate is
`proc+0x588 & 4`.

**What is checked.** The gate is EINVAL for WebContent; `/dev/dmem` is a
privileged mapper. A bypass would need a credential/flag write (i.e., a kernel
write first). Not a userland entry.

### 2.7 TCP async free / socket-zone reclaim — **CLOSED (race-gated)**

**What it is.** A TCP socket closed while `>= TCPS_ESTABLISHED` is freed by the
network input path, not `close()`; a single user thread can capture `so_peer`
and use it after free.

**What is checked.** The window is real and wide; probes 122/123/125/126
exercised it; the peer write is a 2-byte `0xa5`/`0x04` write and the socket
zone needs a controlled reclaim. The netcontrol notify race is the same family.

**What remains.** A deterministic socket-zone reclaim carrier. None found; not
worth a boot until one exists.

### 2.8 Microarchitectural / side channel — **NOT MODELED**

**What it is.** Spectre/Meltdown-class leaks, page-fault/timing oracles, or a
fault attack on the hypervisor.

**What is checked.** Nothing.

**What remains.** Out of scope for the current static workflow; would need a
different lab setup and is unlikely to be the intended route.

---

## 3. Ranked "not checked / uncertain" list

| Rank | Class | Type | Cost | Why |
|---:|---|---|---|---|
| 1 | **GPU system aperture → CPU physical R/W** | LIVE | one boot (probe562) | identity VA=PA window; PT root known; `0x00400000` ⇒ full physical R/W |
| 2 | VFS/VM lifetime deep pass | PARTIAL | static | classic FS/VM race; FS-local only |
| 3 | Hypervisor hc 0x14 gate | CLOSED (gated) | needs a kernel write first | not an entry |
| 4 | TCP async free / socket-zone reclaim | CLOSED (race) | needs a reclaim carrier | no carrier |
| 5 | 0xb1 blob read (NetworkProcess) | PROVEN read-only | static | disclosure oracle, not a privilege crossing |
| 6 | Microarch / side channel | NOT MODELED | new lab | out of scope |

## 4. What would change the verdict

1. **A newer plaintext kernel** (14.40 or a build with the kernel fix). The PUP
   route cannot produce it; only a runtime dump from an exploited console can.
2. **A second foothold** with a different authid/device stack. The ps2emu/Luac0re
   route is unavailable on this console (unjailbroken, no BD drive).
3. **A new live bug class.** The PFS route is now closed (probes 553-559:
   max file size 2⁴⁴, 2⁴⁵+ EFBIG, the 4 KiB wrap at 2⁴⁴−1 survived, statfs
   cap-0x2ab EPERM).
4. **A missing gate found by the authz census**, which would be a logic
   escalation without a memory-safety bug.
5. **A new WebKit/peer bug** that yields code execution in UIProcess/
   NetworkProcess (not the decoder; a parser or service call).

## 5. Maintenance

Add a row when a report closes or opens a class; mark the evidence file; keep
the status legend. This document is a map, not a proof: a CLOSED row means
"checked at instruction level or on hardware in this image," not "impossible
forever." Re-open a row only with a new primitive, a new image, or a new
instruction-level contradiction.
