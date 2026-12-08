# Research note index

124 notes, alphabetically. These are the working audits and logs behind the summary in the top-level README.

| Note | Title |
|---|---|
| [`audit_socket_options.md`](audit_socket_options.md) | Socket-option path audit — PS5 14.00 (`Neko.1400`) |
| [`audit_sony_buffers.md`](audit_sony_buffers.md) | Static audit — Sony buffer/descriptor syscalls, PS5 14.00 |
| [`audit_sony_objects.md`](audit_sony_objects.md) | Static audit — Sony object/lifetime syscalls, PS5 14.00 kernel |
| [`blockpool_analysis.md`](blockpool_analysis.md) | Static analysis — Sony `blockpool_*` syscalls, PS5 14.00 |
| [`bug_class_coverage.md`](bug_class_coverage.md) | Bug-class coverage matrix — PS5 14.00 (living document) |
| [`free_stack_analysis.md`](free_stack_analysis.md) | `free_stack` (syscall 0x26c) — 14.00 static analysis |
| [`hardware_results.md`](hardware_results.md) | Phase 2 hardware results |
| [`ioctl_audit.md`](ioctl_audit.md) | Socket ioctl audit — PS5 14.00 (first pass) |
| [`kernel_landscape_1400.md`](kernel_landscape_1400.md) | PS5 14.00 Kernel Landscape — Candidate Vulnerability Report |
| [`pivot_findings.md`](pivot_findings.md) | Pivot findings — 2026-12-01 (post-Lapse) |
| [`prolapse_build.md`](prolapse_build.md) | Prolapse build state — PS5 14.00 AIO `aio_multi_delete` ABA |
| [`reclaim_inventory.md`](reclaim_inventory.md) | Kernel reclaim inventory — PS5 14.00 |
| [`rtsock_recoverscope_oob.md`](rtsock_recoverscope_oob.md) | rtsock `sa6_recoverscope` OOB — exploitability assessment |
| [`subagent_1400_diff_deltas.md`](subagent_1400_diff_deltas.md) | 14.00 → 14.22 delta analysis: removed dsp `SYNCSTART` and the HID 32 KiB cap |
| [`subagent_a53_kernel_lead.md`](subagent_a53_kernel_lead.md) | A53MM / A53IO / PFS lead — 14.00 audit and the Telegram `a53_kdump` primitive |
| [`subagent_aio_apr_audit.md`](subagent_aio_apr_audit.md) | Static audit — Sony AIO / APR / VM-object syscalls, PS5 14.00 (lifetime pass) |
| [`subagent_aio_completion_uaf.md`](subagent_aio_completion_uaf.md) | AIO completion-path UAF check — PS5 14.00 (the §6.1 obligation of `subagent_aio_fresh_lifetime.md`) |
| [`subagent_aio_debug_siblings.md`](subagent_aio_debug_siblings.md) | AIO debug syscalls 726/727 and the post-Prolapse sibling sweep — PS5 14.00 |
| [`subagent_aio_exit_unlink.md`](subagent_aio_exit_unlink.md) | AIO exit-unlink audit — is the non-0/1 `qe+0x04` a deterministic dangling-list UAF? (PS5 14.00) |
| [`subagent_aio_fresh_lifetime.md`](subagent_aio_fresh_lifetime.md) | AIO fresh-lifetime audit — PS5 14.00 (non-Bagagwa, non-Prolapse) |
| [`subagent_aio_osem_deep.md`](subagent_aio_osem_deep.md) | AIO / osem error-path audit — PS5 14.00 (uid‑1 WebContent) |
| [`subagent_aio_reclaim_design.md`](subagent_aio_reclaim_design.md) | AIO exit-unlink → reclaim design — PS5 14.00 (re-scoped after probe529) |
| [`subagent_aio_sony.md`](subagent_aio_sony.md) | Static audit — Sony AIO family and `kqueueex`, PS5 14.00 (fresh pass) |
| [`subagent_apng_leak_executable.md`](subagent_apng_leak_executable.md) | APNG leak: `ExecutableBase` / `NativeExecutable` allocation and JIT entry-point audit |
| [`subagent_apng_leak_object.md`](subagent_apng_leak_object.md) | APNG RGB leak: identifying the leaked object |
| [`subagent_apng_oob.md`](subagent_apng_oob.md) | APNG frame OOB read on PS5 14.00 — audit of `p572.html` |
| [`subagent_async_send_gate.md`](subagent_async_send_gate.md) | Async send gate and `DispatchMessageWhenWaitingForSyncReply` — 14.00 static audit |
| [`subagent_bitmap_decode.md`](subagent_bitmap_decode.md) | 0x55a `DidGetImageForFindMatch` — exact wire format and handler decode |
| [`subagent_cal_safety.md`](subagent_cal_safety.md) | CAL_ADD safety analysis — `FontFaceSet.add()` / `CSSFontFace::m_clients` |
| [`subagent_calibration_fit.md`](subagent_calibration_fit.md) | Calibration fit after the per-cell / relaxed-page change |
| [`subagent_canvas_0x2d8_helper.md`](subagent_canvas_0x2d8_helper.md) | Subagent report — the WebCore `0x2d8` "helper" vs. a stale `CanvasRenderingContext2D*` |
| [`subagent_canvas_alias_confusion.md`](subagent_canvas_alias_confusion.md) | Subagent report — CVE-2026-43720 Canvas alias: fillStyle / strokeStyle / state-stack audit |
| [`subagent_canvas_slot_confusion.md`](subagent_canvas_slot_confusion.md) | Subagent report — Canvas context-slot type-confusion audit (CVE-2026-43720) |
| [`subagent_capability_census.md`](subagent_capability_census.md) | Capability census — logical/authz lane, PS5 14.00 (WebContent, uid 1) |
| [`subagent_cdev_mmap_poll_rw.md`](subagent_cdev_mmap_poll_rw.md) | cdev `d_mmap` / `d_poll` / `d_read` / `d_write` + open-close lifetime audit — PS5 14.00 |
| [`subagent_concurrency_1422.md`](subagent_concurrency_1422.md) | Concurrency / type-confusion audit of the PS5 14.22 kernel — WebContent surface |
| [`subagent_cve_2026_49418.md`](subagent_cve_2026_49418.md) | CVE-2026-49418 (FreeBSD-SA-26:37.vm) — device pager double-insertion, PS5 14.00 |
| [`subagent_deterministic_uaf.md`](subagent_deterministic_uaf.md) | Deterministic UAFs — definition and audit of the PS5 14.00 WebContent surface |
| [`subagent_dev_mmap_phys.md`](subagent_dev_mmap_phys.md) | Static audit — reachable `d_mmap` / `d_mmap_single` and physical/kernel maps, PS5 14.00 |
| [`subagent_devfs_ioctl.md`](subagent_devfs_ioctl.md) | Devfs character-device `ioctl` audit — PS5 14.00 (`Neko.1400`) |
| [`subagent_device_gates.md`](subagent_device_gates.md) | Device gates and reachable ioctl surface — PS5 14.00 (retail), WebContent jail |
| [`subagent_devices.md`](subagent_devices.md) | Device-node audit — PS5 14.00 WebContent jail (`/dev`) |
| [`subagent_devioctl_fresh.md`](subagent_devioctl_fresh.md) | Fresh device-ioctl audit — PS5 retail 14.00 WebContent (uid 1, jailed) |
| [`subagent_diddestroyframe.md`](subagent_diddestroyframe.md) | `WebProcessProxy_DidDestroyFrame` (wire 0x6a8) — 14.00 static audit |
| [`subagent_diff_bughunt.md`](subagent_diff_bughunt.md) | 14.00 → 14.22 delta bug-hunt (README: read the verdict first) |
| [`subagent_dkqfilter_kn_hook.md`](subagent_dkqfilter_kn_hook.md) | `d_kqfilter` / `kn_hook` lifetime audit — PS5 14.00 kernel |
| [`subagent_dmem_ioctl.md`](subagent_dmem_ioctl.md) | `/dev/dmem%d` ioctl surface — full map (PS5 14.00, retail) |
| [`subagent_double_fetch.md`](subagent_double_fetch.md) | Static double-fetch / TOCTOU audit — PS5 14.00 WebContent syscall surface |
| [`subagent_evfilt_aio_reclaim.md`](subagent_evfilt_aio_reclaim.md) | Subagent audit — EVFILT -15 hook reclaim: allocator, CPU, AIO, and a bind-based probe |
| [`subagent_evfilt_dump_probe.md`](subagent_evfilt_dump_probe.md) | Subagent audit — EVFILT -15 quarantine/dump shape on 14.00 |
| [`subagent_evfilt_reclaim_discrepancy.md`](subagent_evfilt_reclaim_discrepancy.md) | Subagent audit — EVFILT -15 stale-task reclaim discrepancy (probe517, 14.00) |
| [`subagent_evfilt_single_kevent.md`](subagent_evfilt_single_kevent.md) | Subagent audit — EVFILT -15 single-`kevent` delete→add reclaim (14.00) |
| [`subagent_font_cert_consumer.md`](subagent_font_cert_consumer.md) | Subagent report — font/cert consumers and page-cache-corruption feasibility |
| [`subagent_free_reclaim_anomaly.md`](subagent_free_reclaim_anomaly.md) | Subagent report — why a freed EVFILT `-15` hook is not handed to a later same-size `malloc` |
| [`subagent_full_sysent_reachability.md`](subagent_full_sysent_reachability.md) | Full-sysent reachability gap — the 326-stub scope is too narrow (PS5 14.00/14.22) |
| [`subagent_gc_audit.md`](subagent_gc_audit.md) | `/dev/gc` (AGC/GPU) command-surface audit — PS5 14.00 retail, WebContent jail |
| [`subagent_gpu_cpu_bridge.md`](subagent_gpu_cpu_bridge.md) | GPU → CPU bridge audit — PS5 14.00 (J03984597) / 14.22 cross-check |
| [`subagent_harness_stability.md`](subagent_harness_stability.md) | Harness stability: THENABLE_STAGE_BOUNDS, post-round death, memory |
| [`subagent_hypervisor_vmcall.md`](subagent_hypervisor_vmcall.md) | Guest → hypervisor call surface (PS5 14.00): every VMMCALL, its callers, and userland reachability |
| [`subagent_ifioctl_audit.md`](subagent_ifioctl_audit.md) | Interface `ioctl` audit — PS5 14.00 (`Neko.1400`) |
| [`subagent_imo_grow_design.md`](subagent_imo_grow_design.md) | `im6o_grow` / `imo_grow` write-after-free — next hardware experiment design |
| [`subagent_ioctl_hunt.md`](subagent_ioctl_hunt.md) | ioctl hunt — PS5 14.00 (`Neko.1400`) |
| [`subagent_ipc_sender.md`](subagent_ipc_sender.md) | libSceNKWebKit.sprx — WebPage IPC sender analysis (14.00, read-only) |
| [`subagent_ipmi_backends.md`](subagent_ipmi_backends.md) | Static audit — `ipmimgr_call` command dispatch and RPC backends, PS5 14.00 |
| [`subagent_jail_consumers.md`](subagent_jail_consumers.md) | Subagent report — jail consumers: does a more privileged process read the WebContent jail? |
| [`subagent_kernel_diff.md`](subagent_kernel_diff.md) | Structural diff: 14.00 (Sep 9) vs Oct 27 kernel build |
| [`subagent_kqueue_scm.md`](subagent_kqueue_scm.md) | Fresh-surface audit — kqueue/kevent, sendmsg/recvmsg/socketpair, control-mbuf/SCM_RIGHTS, leftover AIO |
| [`subagent_kqueueex_netcontrol_deep.md`](subagent_kqueueex_netcontrol_deep.md) | kqueueex / netcontrol / netgetsockinfo / socketclose — deep refcount + ownership audit |
| [`subagent_length_surfaces.md`](subagent_length_surfaces.md) | Static audit — Sony length/count syscalls, PS5 14.00 |
| [`subagent_lifetime_sweep.md`](subagent_lifetime_sweep.md) | Deterministic lifetime sweep — PS5 14.00 kernel (WebContent-reachable Sony surfaces) |
| [`subagent_media_save_consumer.md`](subagent_media_save_consumer.md) | Subagent report — MEDIA and SAVE files as page-cache consumers: can a 1-byte deletion reach a more privileged process? |
| [`subagent_netcontrol.md`](subagent_netcontrol.md) | netcontrol (syscall 99): ABI, the `ifp+0x570` table, and the 14.00 → Oct 27 change |
| [`subagent_netcontrol_kernel_timer.md`](subagent_netcontrol_kernel_timer.md) | Kernel-context timers that use/free `so_peer` (+0x448) — 14.00 audit |
| [`subagent_netcontrol_probe_design.md`](subagent_netcontrol_probe_design.md) | 0x80715b40 / sorwakeup peer-UAF — probe design (static) |
| [`subagent_netcontrol_rtsock2.md`](subagent_netcontrol_rtsock2.md) | netcontrol 0x2xxxxxxx + rtsock request side — second pass (PS5 14.00) |
| [`subagent_netcontrol_siblings.md`](subagent_netcontrol_siblings.md) | Netcontrol fix pattern and sibling instances in 14.00 |
| [`subagent_netevent_audit.md`](subagent_netevent_audit.md) | netevent / 0xa0-slot audit (14.00, Sep 9 2026 image) |
| [`subagent_nknetwork_ipc_decoder.md`](subagent_nknetwork_ipc_decoder.md) | NKWebKit IPC decoder / framing audit — 14.00 (WebKit-7616.1.27.211.1) |
| [`subagent_nonstub_filter_handlers.md`](subagent_nonstub_filter_handlers.md) | The eight non-stub filter candidates — instruction-level read (PS5 14.00 / 14.22) |
| [`subagent_notification_units.md`](subagent_notification_units.md) | Subagent audit — `/dev/notification` unit expansion (PS5 14.00) |
| [`subagent_pagecache_weaponize.md`](subagent_pagecache_weaponize.md) | Subagent report — weaponizing the `tcp_pulloutofband` page-cache deletion |
| [`subagent_peer_service_confused_deputy.md`](subagent_peer_service_confused_deputy.md) | Peer-service / confused-deputy audit — PS5 14.00 `libSceNKWebKit.sprx` |
| [`subagent_pfs_audit.md`](subagent_pfs_audit.md) | Static audit — Sony PFS (`pfs`/`ppr_pfs`, `dpfs2`, `dpfs2m`) and `unionfs` |
| [`subagent_post1400_advisories.md`](subagent_post1400_advisories.md) | Post-14.00 FreeBSD-SA oracle: 2026-09-29, 2026-11-17 and 2026-12-02 |
| [`subagent_postmessagetoremote.md`](subagent_postmessagetoremote.md) | `WebProcessProxy_PostMessageToRemote` (wire 0x6b2) — 14.00 static audit |
| [`subagent_protoref_async_free.md`](subagent_protoref_async_free.md) | SS_PROTOREF / asynchronous socket free — can L die under S+0x448? (14.00) |
| [`subagent_register_edit.md`](subagent_register_edit.md) | `0x58d WebPageProxy_RegisterEditCommandForUndo` — malformed body, proxy lifetime, and verdict (PS5 14.00) |
| [`subagent_remaining_syscalls.md`](subagent_remaining_syscalls.md) | Static audit — remaining loader / budget / APR / acinfo / ksem syscalls (PS5 14.00) |
| [`subagent_rtm_leak.md`](subagent_rtm_leak.md) | RTM_GET / RTA_AUTHOR reply leak on 14.00 — reconstruction and provenance |
| [`subagent_rtsock_stack_frame.md`](subagent_rtsock_stack_frame.md) | rtsock `RTM_ADD` → `RTM_GET` stack zeroing: frame map, data flow and verdict (14.00) |
| [`subagent_scm_rights.md`](subagent_scm_rights.md) | SCM_RIGHTS reference leak (CVE-2019-5607) on PS5 14.00 — binary verification |
| [`subagent_sendfile_oob.md`](subagent_sendfile_oob.md) | Subagent report — CVE-2026-127748 on PS5 14.00: `tcp_pulloutofband` + `sendfile` page-cache write |
| [`subagent_shm_prefix_reachability.md`](subagent_shm_prefix_reachability.md) | shm/ksem prefix reachability — can `strlen(*(cred+0x30)+0x220) >= 0x400`? |
| [`subagent_socket_surface_audit.md`](subagent_socket_surface_audit.md) | Socket-surface audit — PS5 14.00, deterministic (single-threaded) bugs |
| [`subagent_sockopt_lifetime.md`](subagent_sockopt_lifetime.md) | Socket-option lifetime audit — PS5 14.00 (FreeBSD 11-derived Sony kernel) |
| [`subagent_sony_cdev_ioctl.md`](subagent_sony_cdev_ioctl.md) | Sony 0666 character-device `d_ioctl` audit — PS5 14.00 (WebContent jail) |
| [`subagent_sony_syscall_audit.md`](subagent_sony_syscall_audit.md) | Subagent audit — Sony syscall batch (evf / osem / ucontext / mmap2 / rdup / shm / sig) |
| [`subagent_sync_9a0.md`](subagent_sync_9a0.md) | libSceNKWebKit.sprx — synchronous 0x9a0 native bridge, 0x70b210 non-wake path, and the run-1472 frame decode |
| [`subagent_syscall_sweep2.md`](subagent_syscall_sweep2.md) | Syscall sweep 2 — reachable-but-unaudited handlers, PS5 14.00 |
| [`subagent_syscall_sweep_700.md`](subagent_syscall_sweep_700.md) | Syscall sweep — full 14.00 table, focus on the un-audited 500–736 range |
| [`subagent_sysctl_tree.md`](subagent_sysctl_tree.md) | `__sysctl` (202) on 14.00 — syscall core, MIB engine and registered tree |
| [`subagent_taint_sweep.md`](subagent_taint_sweep.md) | Taint-style sink sweep of the 14.00 kernel — PS5 WebContent |
| [`subagent_taskq_hold.md`](subagent_taskq_hold.md) | Subagent audit — holding the `SceFastTaskq` worker (14.00) |
| [`subagent_uaf_field_frees.md`](subagent_uaf_field_frees.md) | Cross-function stale-field / free-without-clear audit — PS5 14.00 |
| [`subagent_uaf_network.md`](subagent_uaf_network.md) | Network / control-path UAF audit — general-malloc target |
| [`subagent_uaf_scan.md`](subagent_uaf_scan.md) | subagent: automated "free then use" scan of the 14.00 syscall surface |
| [`subagent_uaf_sony_tables.md`](subagent_uaf_sony_tables.md) | Sony table/handle families — general-malloc UAF audit (14.00) |
| [`subagent_uaf_vm_aio.md`](subagent_uaf_vm_aio.md) | VM / mmap / AIO / thread UAF sweep — PS5 14.00 (static) |
| [`subagent_uiprocess_handlers.md`](subagent_uiprocess_handlers.md) | UIProcess-side IPC handlers in `libSceNKWebKit.sprx` (14.00) |
| [`subagent_umtx_pi_exit.md`](subagent_umtx_pi_exit.md) | `_umtx_op` PI-mutex vs exiting thread — 14.00 / 14.22 static audit |
| [`subagent_umtx_pi_exploit.md`](subagent_umtx_pi_exploit.md) | `_umtx_op` PI-mutex vs exiting thread — exploitability audit (14.00) |
| [`subagent_unionfs_write_through.md`](subagent_unionfs_write_through.md) | Static audit — unionfs/PFS write-through: can a uid-1 WebContent process modify a file in the read-only system tree? |
| [`subagent_vfs_ipc_hunt.md`](subagent_vfs_ipc_hunt.md) | Static hunt — VFS/namei + IPC, PS5 14.00 (deterministic, WebContent-reachable) |
| [`subagent_vfs_vm_lifetime.md`](subagent_vfs_vm_lifetime.md) | Static audit — VFS/VM object lifetime, PS5 14.00 (WebContent, uid 1) |
| [`subagent_vm_mmap.md`](subagent_vm_mmap.md) | Static audit — VM / mapping surface, PS5 14.00 |
| [`subagent_vm_phys_reverify.md`](subagent_vm_phys_reverify.md) | Re-audit — physical / direct-memory and VM mapping surfaces, PS5 14.00 |
| [`subagent_webkit_second_bug.md`](subagent_webkit_second_bug.md) | Second WebKit/WebContent bug — 14.00 static audit |
| [`subagent_webpage_re_1400.md`](subagent_webpage_re_1400.md) | libSceNKWebKit.sprx — WebPage object & the real LaunchOpenGLServerProcess sender |
| [`subagent_zlib_dma_lifetime.md`](subagent_zlib_dma_lifetime.md) | `/dev/sce_zlib` — DMA page-lifetime audit (PS5 14.00, WebContent jail) |
| [`unaudited_surface.md`](unaudited_surface.md) | Unaudited kernel surface — PS5 14.00 WebContent |
| [`ws1_sony_syscalls.md`](ws1_sony_syscalls.md) | WS1 — Sony-specific syscall surfaces (`namedobj`, `osem`, `physhm`, `mdbg`) |
| [`ws2_umtx.md`](ws2_umtx.md) | WS2 — `_umtx_op` attack surface (PS5 14.00) |
| [`ws3_network.md`](ws3_network.md) | WS3 — Network stack kernel vulnerabilities (PS5 14.00) |
| [`ws5_dumps.md`](ws5_dumps.md) | WS5 — Obtaining a PS5 14.00 libkernel / kernel dump and symbols |
