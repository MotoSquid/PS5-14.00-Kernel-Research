# Unaudited kernel surface — PS5 14.00 WebContent

**Status:** research note, 2026-11-29/30
**Target:** PS5 14.00 (`Neko.1400`), retail, sandboxed WebContent (`uid 1`, `is_in_sandbox = 1`)
**Purpose:** prioritize syscalls/surfaces that are (a) confirmed reachable from
WebContent or plausibly reachable by the same syscall-number filter, and (b) not
yet probed on hardware or audited in Ghidra.
**Local-only.** Nothing here is published or committed.

---

## 0. Method and sources

The two authoritative local artifacts used here are:

| Artifact | What it gives |
|---|---|
| `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` | 326 full libkernel_web syscall stubs (`num -> RVA`), extracted from `dump/libkernel_web.sprx` |
| `dump/sysent_1400.csv` | full 14.00 `sysent`: `num, narg, name, thunk, handler` (737 rows), built by `dump/sysent_map.py` from `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 kernel) |

Joining them yields **131 non-FreeBSD ("PS5 custom") syscalls that have a
libkernel_web stub**, plus 40 more custom syscalls that exist in `sysent` but
have no exported WebContent stub. `handler` addresses below are static VAs in
the **unslid** Sep 9 2026 14.00 kernel ELF (`TEXT_BASE 0xffffffff80210000`);
add the runtime KASLR slide in Ghidra if working against a live dump.

Reachability labels:

| Label | Meaning |
|---|---|
| **confirmed** | positive return/fd (or a kernel-gated errno) on this console |
| **kernel-gated** | filter passed, kernel returned `EPERM`/other (reachable code, denied policy) |
| **probe pending** | a probe file exists but no result is recorded in `hardware_results.md` |
| **unprobed** | no probe file; reachability unknown (filter may allow or deny) |
| **dead** | public bug patched or path proven inert on 14.00 |

**Caveat (important):** the sandbox filter is per-number and is not uniform —
`namedobj_create` (557) and `randomized_path` (602) pass, while `jitshm_*`
(533/534), `dlsym` (591) and `regmgr_call` (532) reach the kernel but are denied.
So "unprobed" custom numbers are *candidates*, not confirmed reachable. The
prioritized list in §3 orders by audit value and likely reachability, and flags
which rows are already confirmed.

---

## 1. PS5 custom syscalls present in `core.js` / `libkernel_web_stubs.js`

All 131 custom numbers that are both in the stub table and in the 14.00 sysent
table. "Custom" = not in the FreeBSD 11/12 standard table (PS5 renumbered the
late FreeBSD entries to 658–699, e.g. `fdatasync`=658, `wait6`=677).

| # | Hex | Name | narg | Stub RVA | 14.00 handler | Status / note |
|---:|---:|---|---:|---:|---:|---|
| 99 | 0x63 | netcontrol | 4 | 0x1d570 | 0xffffffff80738670 | **dead** — Poopsploit double-`fdrop`, patched PS5 12.02 |
| 101 | 0x65 | netabort | 2 | 0x1d190 | 0xffffffff80738690 | unprobed |
| 102 | 0x66 | netgetsockinfo | 4 | 0x1d510 | 0xffffffff80738790 | unprobed |
| 113 | 0x71 | socketex | 5 | 0x1c740 | 0xffffffff80738470 | unprobed; Sony `(name,domain,type,proto)` wrapper |
| 114 | 0x72 | socketclose | 1 | 0x1c0f0 | 0xffffffff80938490 | unprobed; same class as netcontrol (`fdrop`) |
| 125 | 0x7d | netgetiflist | 3 | 0x1c5c0 | 0xffffffff80738800 | **probe pending** (`payload.probe44.js`, result not in log) |
| 532 | 0x214 | regmgr_call | 5 | 0x1c560 | 0xffffffff80d15a70 | **kernel-gated** — `-1`/`EPERM` (probe38) |
| 533 | 0x215 | jitshm_create | 3 | 0x1c2e0 | 0xffffffff80910a70 | **denied** — `EPERM` (probe4) |
| 534 | 0x216 | jitshm_alias | 2 | 0x1c8e0 | 0xffffffff80910e50 | **denied** — `EPERM` (probe4) |
| 535 | 0x217 | dl_get_list | 4 | 0x1b7b0 | 0xffffffff806fef50 | unprobed |
| 536 | 0x218 | dl_get_info | 3 | 0x1c600 | 0xffffffff806ff3d0 | unprobed |
| 538 | 0x21a | evf_create | 3 | 0x1c540 | 0xffffffff80dd80a0 | unprobed |
| 539 | 0x21b | evf_delete | 1 | 0x1b990 | 0xffffffff80dd8310 | unprobed |
| 540 | 0x21c | evf_open | 1 | 0x1c900 | 0xffffffff80dd8920 | unprobed |
| 541 | 0x21d | evf_close | 1 | 0x1c4c0 | 0xffffffff80dd8a80 | unprobed |
| 542 | 0x21e | evf_wait | 5 | 0x1c7a0 | 0xffffffff80dd8470 | unprobed |
| 543 | 0x21f | evf_trywait | 4 | 0x1cfb0 | 0xffffffff80dd8620 | unprobed |
| 544 | 0x220 | evf_set | 2 | 0x1c920 | 0xffffffff80dd8740 | unprobed |
| 545 | 0x221 | evf_clear | 2 | 0x1ced0 | 0xffffffff80dd87c0 | unprobed |
| 546 | 0x222 | evf_cancel | 3 | 0x1bc80 | 0xffffffff80dd8870 | unprobed |
| 547 | 0x223 | query_memory_protection | 2 | 0x1c780 | 0xffffffff80cdfa90 | unprobed; VM walk + copyout |
| 548 | 0x224 | batch_map | 5 | 0x1c050 | 0xffffffff80ce13b0 | unprobed; batched VM map |
| 549 | 0x225 | osem_create | 4 | 0x1c260 | 0xffffffff80e3e930 | **probe pending/invalid** — probe11 used 3 args; 14.10 ABI is `(name,attr,init,max)` |
| 550 | 0x226 | osem_delete | 1 | 0x1b210 | 0xffffffff80e3eb80 | unprobed |
| 551 | 0x227 | osem_open | 1 | 0x1b190 | 0xffffffff80e3f030 | unprobed |
| 552 | 0x228 | osem_close | 1 | 0x1d820 | 0xffffffff80e3f190 | unprobed |
| 553 | 0x229 | osem_wait | 3 | 0x1c860 | 0xffffffff80e3ece0 | unprobed; timeout copyin/out |
| 554 | 0x22a | osem_trywait | 2 | 0x1ce90 | 0xffffffff80e3ee00 | unprobed |
| 555 | 0x22b | osem_post | 2 | 0x1cb20 | 0xffffffff80e3eee0 | unprobed |
| 556 | 0x22c | osem_cancel | 3 | 0x1c3c0 | 0xffffffff80e3ef70 | unprobed |
| 557 | 0x22d | namedobj_create | 3 | 0x1c170 | 0xffffffff80cec8b0 | **confirmed reachable** — probe10, handle `0x9f` |
| 558 | 0x22e | namedobj_delete | 2 | 0x1be70 | 0xffffffff80ceca30 | unprobed (same family as 557) |
| 559 | 0x22f | set_vm_container | 1 | 0x1dab0 | 0xffffffff80ce1a60 | unprobed |
| 560 | 0x230 | debug_init | 1 | 0x1b930 | 0xffffffff806fe7c0 | unprobed |
| 563 | 0x233 | opmc_enable | 1 | 0x1c2a0 | 0xffffffff8080afd0 | unprobed |
| 564 | 0x234 | opmc_disable | 1 | 0x1b2f0 | 0xffffffff8080b250 | unprobed |
| 565 | 0x235 | opmc_set_ctl | 3 | 0x1c320 | 0xffffffff8080b4d0 | unprobed |
| 566 | 0x236 | opmc_set_ctr | 3 | 0x1c340 | 0xffffffff8080b700 | unprobed |
| 567 | 0x237 | opmc_get_ctr | 3 | 0x1cdd0 | 0xffffffff8080b9c0 | unprobed |
| 572 | 0x23c | virtual_query | 4 | 0x1bbb0 | 0xffffffff80ce01a0 | unprobed; VM walk + copyout |
| 585 | 0x249 | is_in_sandbox | 0 | 0x1d230 | 0xffffffff80b0af70 | **confirmed reachable** — probe1 (`1`) |
| 586 | 0x24a | dmem_container | 1 | 0x1bd90 | 0xffffffff805d6a20 | unprobed |
| 587 | 0x24b | get_authinfo | 2 | 0x1c640 | 0xffffffff806ea4e0 | unprobed; user buffer |
| 588 | 0x24c | mname | 3 | 0x1b170 | 0xffffffff80ce1b40 | unprobed |
| 591 | 0x24f | dynlib_dlsym | 3 | 0x1b790 | 0xffffffff80553670 | **-1 blocked** (probe1/2) |
| 592 | 0x250 | dynlib_get_list | 3 | 0x1ba90 | 0xffffffff80553cf0 | unprobed |
| 593 | 0x251 | dynlib_get_info | 2 | 0x1d590 | 0xffffffff80553f90 | unprobed |
| 594 | 0x252 | dynlib_load_prx | 4 | 0x1c440 | 0xffffffff80552c50 | unprobed; expect denial |
| 595 | 0x253 | dynlib_unload_prx | 3 | 0x1b410 | 0xffffffff80553510 | unprobed; expect denial |
| 596 | 0x254 | dynlib_do_copy_relocations | 0 | 0x1d310 | 0xffffffff80554f30 | unprobed |
| 597 | 0x255 | dynlib_prepare_dlclose | 3 | 0x1c6e0 | 0xffffffff80555000 | unprobed |
| 598 | 0x256 | dynlib_get_proc_param | 2 | 0x1c240 | 0xffffffff80555170 | unprobed |
| 599 | 0x257 | dynlib_process_needed_and_relocate | 0 | 0x1d5f0 | 0xffffffff80555280 | unprobed |
| 600 | 0x258 | sandbox_path | 1 | 0x1afe0 | 0xffffffff80c470b0 | unprobed |
| 601 | 0x259 | mdbg_service | 3 | 0x1bb70 | 0xffffffff80eca4a0 | **dead/lethal** — do not probe |
| 602 | 0x25a | randomized_path | 3 | 0x1c200 | 0xffffffff80c471b0 | **confirmed reachable** — probe1 |
| 603 | 0x25b | rdup | 2 | 0x1d0d0 | 0xffffffff8093aff0 | unprobed |
| 604 | 0x25c | dl_get_metadata | 5 | 0x1b650 | 0xffffffff806ffcd0 | unprobed |
| 605 | 0x25d | workaround8849 | 1 | 0x1bdb0 | 0xffffffff80c473d0 | unprobed |
| 606 | 0x25e | is_development_mode | 0 | 0x1b550 | 0xffffffff80c47460 | unprobed |
| 607 | 0x25f | get_self_auth_info | 2 | 0x1c700 | 0xffffffff80ce1c60 | unprobed |
| 608 | 0x260 | dynlib_get_info_ex | 3 | 0x1d9f0 | 0xffffffff805545a0 | unprobed |
| 610 | 0x262 | budget_get_ptype | 1 | 0x1da90 | 0xffffffff807b0870 | unprobed |
| 611 | 0x263 | get_paging_stats_of_all_threads | 3 | 0x1b880 | 0xffffffff80c47490 | unprobed |
| 612 | 0x264 | get_proc_type_info | 1 | 0x1d800 | 0xffffffff80555680 | unprobed |
| 613 | 0x265 | get_resident_count | 3 | 0x1af80 | 0xffffffff80ce1f60 | unprobed |
| 615 | 0x267 | get_resident_fmem_count | 3 | 0x1c300 | 0xffffffff80ce2150 | unprobed |
| 616 | 0x268 | thr_get_name | 2 | 0x1d410 | 0xffffffff80641670 | unprobed |
| 617 | 0x269 | set_gpo | 1 | 0x1ca00 | 0xffffffff80ae0f40 | unprobed |
| 618 | 0x26a | get_paging_stats_of_all_objects | 3 | 0x1c6c0 | 0xffffffff80ce2640 | unprobed |
| 619 | 0x26b | test_debug_rwmem | 5 | 0x1b490 | 0xffffffff80c48080 | unprobed; name suggests kernel r/w test hook |
| 620 | 0x26c | free_stack | 0 | 0x1b5b0 | 0xffffffff80ce2980 | unprobed |
| 622 | 0x26e | ipmimgr_call | 6 | 0x1b1b0 | 0xffffffff809eb760 | unprobed; 6 user args |
| 623 | 0x26f | get_gpo | 1 | 0x1c620 | 0xffffffff80ae0f70 | unprobed |
| 624 | 0x270 | get_vm_map_timestamp | 0 | 0x1da70 | 0xffffffff80ce2a40 | unprobed |
| 625 | 0x271 | opmc_set_hw | 4 | 0x1d010 | 0xffffffff8080bc90 | unprobed |
| 626 | 0x272 | opmc_get_hw | 5 | 0x1baf0 | 0xffffffff8080ccd0 | unprobed |
| 627 | 0x273 | get_cpu_usage_all | 2 | 0x1b150 | 0xffffffff806ab400 | unprobed |
| 628 | 0x274 | mmap_dmem | 6 | 0x1c800 | 0xffffffff80ce2a90 | unprobed; direct-memory mapping |
| 629 | 0x275 | physhm_open | 4 | 0x1bb90 | 0xffffffff80b2b130 | **probe pending/invalid** — probe12 used path branch; sentinel is `(1,2,0,0)` |
| 630 | 0x276 | physhm_unlink | 1 | 0x1c3a0 | 0xffffffff80b2b760 | unprobed |
| 632 | 0x278 | thr_suspend_ucontext | 1 | 0x1d9b0 | 0xffffffff80641810 | unprobed |
| 633 | 0x279 | thr_resume_ucontext | 1 | 0x1be30 | 0xffffffff80641a40 | unprobed |
| 634 | 0x27a | thr_get_ucontext | 2 | 0x1bdf0 | 0xffffffff80641b20 | unprobed |
| 635 | 0x27b | thr_set_ucontext | 2 | 0x1bef0 | 0xffffffff80641d70 | unprobed |
| 636 | 0x27c | set_timezone_info | 2 | 0x1bb30 | 0xffffffff808c96d0 | unprobed |
| 637 | 0x27d | set_phys_fmem_limit | 2 | 0x1c8a0 | 0xffffffff80ce2e80 | unprobed |
| 638 | 0x27e | utc_to_localtime | 4 | 0x1bc30 | 0xffffffff808c97c0 | unprobed |
| 639 | 0x27f | localtime_to_utc | 5 | 0x1dad0 | 0xffffffff808c9a00 | unprobed |
| 640 | 0x280 | set_uevt | 8 | 0x1cc20 | 0xffffffff80cb31c0 | unprobed; 8 args |
| 641 | 0x281 | get_cpu_usage_proc | 2 | 0x1b750 | 0xffffffff806ab9a0 | unprobed |
| 642 | 0x282 | get_map_statistics | 4 | 0x1bfd0 | 0xffffffff80ce3020 | unprobed |
| 643 | 0x283 | set_chicken_switches | 1 | 0x1cdb0 | 0xffffffff80c48090 | unprobed |
| 646 | 0x286 | get_kernel_mem_statistics | 1 | 0x1d700 | 0xffffffff80ce3710 | unprobed; kernel info copyout |
| 647 | 0x287 | get_sdk_compiled_version | 1 | 0x1c8c0 | 0xffffffff80ce3d00 | unprobed |
| 648 | 0x288 | app_state_change | 1 | 0x1b1f0 | 0xffffffff80c06560 | unprobed |
| 649 | 0x289 | dynlib_get_obj_member | 3 | 0x1d490 | 0xffffffff805557d0 | unprobed |
| 652 | 0x28c | process_terminate | 2 | 0x1b290 | 0xffffffff80e11c20 | unprobed |
| 653 | 0x28d | blockpool_open | 1 | 0x1ba70 | 0xffffffff80bb5eb0 | unprobed |
| 654 | 0x28e | blockpool_map | 5 | 0x1b810 | 0xffffffff80bb7700 | unprobed |
| 655 | 0x28f | blockpool_unmap | 3 | 0x1d2b0 | 0xffffffff80bb7fa0 | unprobed |
| 656 | 0x290 | dynlib_get_info_for_libdbg | 2 | 0x1cef0 | 0xffffffff80554b30 | unprobed |
| 657 | 0x291 | blockpool_batch | 4 | 0x1bf50 | 0xffffffff80bb80d0 | unprobed |
| 661 | 0x295 | aio_submit | 4 | 0x1d130 | 0xffffffff805b81c0 | unprobed; AIO family |
| 662 | 0x296 | aio_multi_delete | 3 | 0x1b630 | 0xffffffff805b81d0 | **dead** — Prolapse, unusable 14.00/14.10 |
| 663 | 0x297 | aio_multi_wait | 5 | 0x1c480 | 0xffffffff805b8ac0 | **dead** — Bagagwa root cause, patched 14.00 |
| 664 | 0x298 | aio_multi_poll | 3 | 0x1b510 | 0xffffffff805b98d0 | unprobed |
| 665 | 0x299 | aio_get_data | 2 | 0x1d030 | 0xffffffff805b9f50 | unprobed |
| 666 | 0x29a | aio_multi_cancel | 3 | 0x1c460 | 0xffffffff805b9f60 | unprobed |
| 667 | 0x29b | get_bio_usage_all | 2 | 0x1b3f0 | 0xffffffff806abd60 | unprobed |
| 668 | 0x29c | aio_create | 2 | 0x1cb40 | 0xffffffff805b81b0 | unprobed |
| 669 | 0x29d | aio_submit_cmd | 5 | 0x1d5d0 | 0xffffffff805ba950 | unprobed |
| 670 | 0x29e | aio_init | 4 | 0x1d4d0 | 0xffffffff805bb1c0 | unprobed |
| 671 | 0x29f | get_page_table_stats | 4 | 0x1cf30 | 0xffffffff80ce3e00 | unprobed; page-table info copyout |
| 672 | 0x2a0 | dynlib_get_list_for_libdbg | 3 | 0x1d390 | 0xffffffff80554e50 | unprobed |
| 673 | 0x2a1 | blockpool_move | 4 | 0x1d530 | 0xffffffff80bb9400 | unprobed |
| 674 | 0x2a2 | virtual_query_all | 5 | 0x1d3b0 | 0xffffffff80ce0ed0 | unprobed; the sys 674 VM-map dumper |
| 675 | 0x2a3 | reserve_2mb_page | 2 | 0x1c400 | 0xffffffff804db6f0 | unprobed |
| 676 | 0x2a4 | cpumode_yield | 0 | 0x1ccf0 | 0xffffffff809044e0 | unprobed |
| 705 | 0x2c1 | get_phys_page_size | 2 | 0x1b4d0 | 0xffffffff804db730 | unprobed |
| 713 | 0x2c9 | get_ppr_sdk_compiled_version | 1 | 0x1d7c0 | 0xffffffff80ce3d80 | unprobed |
| 716 | 0x2cc | openintr | 3 | 0x1bd30 | 0xffffffff80b05d00 | unprobed |
| 717 | 0x2cd | dl_get_info_2 | 4 | 0x1c840 | 0xffffffff806ffbb0 | unprobed |
| 718 | 0x2ce | acinfo_add | 3 | 0x1be10 | 0xffffffff80c0c430 | unprobed |
| 719 | 0x2cf | acinfo_delete | 2 | 0x1b060 | 0xffffffff80c0c710 | unprobed |
| 720 | 0x2d0 | acinfo_get_all_for_coredump | 3 | 0x1d110 | 0xffffffff80c0c870 | unprobed |
| 721 | 0x2d1 | ampr_ctrl_debug | 5 | 0x1d1d0 | 0xffffffff8084e800 | unprobed |
| 722 | 0x2d2 | workspace_ctrl | 5 | 0x1b2b0 | 0xffffffff8085bbd0 | unprobed |
| 725 | 0x2d5 | mmap2 | 7 | 0x1c940 | 0xffffffff80cde080 | unprobed; extended mmap, 7 args |
| 732 | 0x2dc | cffmgr_call | 5 | 0x1ceb0 | 0xffffffff809a6130 | unprobed |
| 733 | 0x2dd | get_resident_fmem_count2 | 4 | 0x1b670 | 0xffffffff80ce2550 | unprobed |

### 1b. Custom syscalls with **no** libkernel_web stub (from sysent only)

These are unreachable through the current `LIBKERNEL_WEB_STUBS` table but exist
in the 14.00 kernel; a raw `syscall` gadget can still reach them. Listed for
Ghidra completeness.

| # | Hex | Name | narg | 14.00 handler |
|---:|---:|---|---:|---:|
| 561 | 0x231 | suspend_process | 1 | 0xffffffff804c4ae0 |
| 562 | 0x232 | resume_process | 1 | 0xffffffff804c5ca0 |
| 568 | 0x238 | budget_create | 5 | 0xffffffff807af590 |
| 569 | 0x239 | budget_delete | 1 | 0xffffffff807afc10 |
| 570 | 0x23a | budget_get | 3 | 0xffffffff807aff20 |
| 571 | 0x23b | budget_set | 1 | 0xffffffff807b0210 |
| 573 | 0x23d | mdbg_call | 3 | 0xffffffff80ec6720 |
| 589 | 0x24d | dynlib_dlopen | 6 | 0xffffffff80554ff0 |
| 590 | 0x24e | dynlib_dlclose | 1 | 0xffffffff80555090 |
| 609 | 0x261 | budget_getid | 0 | 0xffffffff807b0810 |
| 614 | 0x266 | prepare_to_suspend_process | 1 | 0xffffffff804c4580 |
| 621 | 0x26d | suspend_system | 1 | 0xffffffff804c6b30 |
| 631 | 0x277 | resume_internal_hdd | 0 | 0xffffffff804c6700 |
| 650 | 0x28a | budget_get_ptype_of_budget | 1 | 0xffffffff807b0970 |
| 651 | 0x28b | prepare_to_resume_process | 1 | 0xffffffff804c5940 |
| 700 | 0x2bc | apr_submit | 6 | 0xffffffff8084c460 |
| 701 | 0x2bd | apr_resolve | 8 | 0xffffffff8084c970 |
| 702 | 0x2be | apr_stat | 3 | 0xffffffff8084da00 |
| 703 | 0x2bf | apr_wait | 2 | 0xffffffff8084dbf0 |
| 704 | 0x2c0 | apr_ctrl | 5 | 0xffffffff8084df60 |
| 706 | 0x2c2 | begin_app_mount | 1 | 0xffffffff80c06600 |
| 707 | 0x2c3 | end_app_mount | 1 | 0xffffffff80c0a460 |
| 708 | 0x2c4 | fsc2h_ctrl | 5 | 0xffffffff80c55d10 |
| 709 | 0x2c5 | streamwrite | 4 | 0xffffffff80eb1cb0 |
| 710 | 0x2c6 | app_save | 2 | 0xffffffff80c0d960 |
| 711 | 0x2c7 | app_restore | 3 | 0xffffffff80c0fd70 |
| 712 | 0x2c8 | saved_app_delete | 1 | 0xffffffff80c0fdd0 |
| 714 | 0x2ca | notify_app_event | 2 | 0xffffffff80c0b890 |
| 715 | 0x2cb | ioreq | 3 | 0xffffffff807f8f90 |
| 723 | 0x2d3 | notify_a53_bind_progress | 3 | 0xffffffff80c0d390 |
| 724 | 0x2d4 | dynlib_get_lid_mid_info | 7 | 0xffffffff807002a0 |
| 726 | 0x2d6 | get_aio_debug_submit_info | 4 | 0xffffffff805bb640 |
| 727 | 0x2d7 | get_aio_debug_request_info | 5 | 0xffffffff805bb980 |
| 728 | 0x2d8 | virtual_query_by_pid | 5 | 0xffffffff80ce0bb0 |
| 729 | 0x2d9 | fgcinfo_add | 3 | 0xffffffff80c0cbc0 |
| 730 | 0x2da | fgcinfo_delete | 2 | 0xffffffff80c0ce40 |
| 731 | 0x2db | fgcinfo_get_all_for_coredump | 3 | 0xffffffff80c0cf90 |
| 734 | 0x2de | trace_ctrl | 3 | 0xffffffff8030edb0 |

---

## 2. Standard FreeBSD syscalls marked reachable but not probed

### 2a. Explicitly named as reachable in Phase 1/2 docs, no probe result

| # | Name | narg | Stub RVA | 14.00 handler | Named in | Why unaudited |
|---:|---|---:|---:|---:|---|---|
| 3 | read | 3 | 0x1b8d0 | 0xffffffff806f4a60 | `ws3_network.md` §2, WS4 | only pipe reads exercised (`probe27/28`); `/dev/{zero,urandom,random}` read path never tested |
| 4 | write | 3 | 0x1b830 | 0xffffffff806f4fc0 | `ws3_network.md` §2 | only routed-socket/pipe writes; no char-dev or large-payload socket write |
| 30 | accept | 3 | 0x1b430 | 0xffffffff807399f0 | `ws3_network.md` §2 | listener/socket lifetime never exercised |
| 54 | ioctl | 3 | 0x1b770 | 0xffffffff806f59a0 | `ws3_network.md` §2, `KERNEL_ROADMAP.md` §4 | entire fd-specific switch unaudited; ABI unverified |
| 92 | fcntl | 3 | 0x1c3e0 | 0xffffffff80936170 | `SANDBOX_MAP.md` Batch 2 | probed once (`F_GETFD`) and returned `-1`; needs retry, and `F_DUPFD`/`F_SETLK` are unaudited |
| 98 | connect | 3 | 0x1cbe0 | 0xffffffff80739bd0 | `ws3_network.md` §2 | `sockaddr` copyin (`sa_len`) never tested |
| 104 | bind | 3 | 0x1d210 | 0xffffffff80738e10 | `ws3_network.md` §2 | `sockaddr` copyin / name binding |
| 106 | listen | 2 | 0x1b710 | 0xffffffff80739160 | `ws3_network.md` §2 | backlog allocation / socket state |
| 118 | getsockopt | 5 | 0x1b0b0 | 0xffffffff8073b600 | `PHASE2_PLAN.md` WS3, `ws3_network.md` §2 | never probed; `optlen` is in/out → uninit-padding leak class |
| 133 | sendto | 6 | 0x1d970 | 0xffffffff8073a480 | `PHASE2_PLAN.md` WS3, `ws3_network.md` §2 | never probed; payload + dest + cmsg copyin |
| 487 | cpuset_getaffinity | 5 | 0x1d840 | 0xffffffff80a4c260 | `KERNEL_ROADMAP.md` §4 | never probed; user mask size/copyout |
| 488 | cpuset_setaffinity | 5 | 0x1cff0 | 0xffffffff80a4c630 | `SANDBOX_MAP.md` Batch 5 plan | `payload.probe5.js` filed but never reported; size field + mask copyin |

Already done, for contrast: `socket` 97, `setsockopt` 105, `recvfrom` 29,
`socketpair` 135, `mmap` 477, `mprotect` 74, `munmap` 73, `sysctl` 202,
`getdents` 272, `stat` 188, `open` 5, `nanosleep` 240, `thr_new` 455,
`umtx_op` 454, `fork` 2 (blocked), `netgetiflist` 125 (probe44 pending).

### 2b. Reachable-by-inference (same sandbox class), *not* explicitly probed

These are not named as reachable in the Phase docs but sit on the same confirmed
paths (open fds, socket stack, VM stack, IPC stack). Treat reachability as
probable, not proven.

| # | Name | narg | Stub RVA | 14.00 handler | Why interesting |
|---:|---|---:|---:|---:|---|
| 27 | recvmsg | 3 | 0x1bf10 | 0xffffffff8073b310 | control-message (`cmsghdr`) parse; SCM_RIGHTS refcount |
| 28 | sendmsg | 3 | 0x1c1e0 | 0xffffffff8073ab10 | cmsg copyin with user lengths; fd passing |
| 65 | msync | 3 | 0x1c5e0 | 0xffffffff80cde090 | shared-mapping flush; vm_object lifetime |
| 75 | madvise | 4 | 0x1bcc0 | 0xffffffff80cde3a0 | advice on user VA range; `MADV_*` switch |
| 78 | mincore | 3 | 0x1be90 | 0xffffffff80cde460 | residency bitmap copyout with user length |
| 93 | select | 5 | 0x1bf30 | 0xffffffff806f6f10 | user fd_set sizes/pointers |
| 189 | fstat | 2 | 0x1d760 | 0xffffffff809384a0 | stat copyout; fd object lifetime |
| 196 | getdirentries | 4 | 0x1d270 | 0xffffffff80b0a4f0 | dirent copyout with user buffer size |
| 203 | mlock | 2 | 0x1c6a0 | 0xffffffff80cde9a0 | wiring user pages; kmem accounting |
| 204 | munlock | 2 | 0x1d0f0 | 0xffffffff80cdec60 | unwire; page lifetime |
| 209 | poll | 3 | 0x1c130 | 0xffffffff806f6fb0 | user pollfd array length |
| 362 | kqueue | 0 | 0x1d2d0 | 0xffffffff8051b230 | kqueue object lifetime |
| 363 | kevent | 6 | 0x1b4b0 | 0xffffffff8051b830 | user kevent array, variable copyin/out |
| 400–408 | ksem_* | 1–5 | see stubs | 0xffffffff80e6c* | POSIX semaphore object lifetime; `ksem_open` name copyin |
| 416 | sigaction | 3 | 0x1d330 | 0xffffffff80765a10 | user `sigaction` copyin; handler lifetime |
| 417 | sigreturn | 1 | 0x1cfd0 | 0xffffffff80c17bb0 | user-controlled trapframe; highest-value classic surface |
| 480 | ftruncate | 2 | 0x1b9f0 | 0xffffffff806f5980 | vm_object resize on shm/dev files |
| 482 | shm_open | 3 | 0x1d9d0 | 0xffffffff80a1c0d0 | POSIX shm name/object lifetime |
| 483 | shm_unlink | 1 | 0x1d430 | 0xffffffff80a1c560 | shm object unlink/free race |
| 522 | pselect | 6 | 0x1c4a0 | 0xffffffff806f5e20 | sigmask + fd_set copyin |
| 683 | bindat | 4 | 0x1d860 | 0xffffffff807390b0 | dirfd + `sockaddr` |
| 684 | connectat | 4 | 0x1bff0 | 0xffffffff80739fd0 | dirfd + `sockaddr` |
| 686 | accept4 | 4 | 0x1cb60 | 0xffffffff80739ba0 | flags handling on accept |
| 690 | ppoll | 4 | 0x1ca60 | 0xffffffff806f7880 | pollfd + sigmask arrays |

### 2c. Probe files that exist (what is already done)

`document/en/ps5/src/poc/` contains `payload.probe.js` plus
`payload.probe2.js` … `payload.probe44.js` (45 files). Coverage:

| Probe | Syscalls / surface |
|---|---|
| `payload.probe.js` | getuid, geteuid, is_in_sandbox, thr_self, mmap, socket, socketpair, pipe(42), nanosleep, open(`/dev/null`), stat, randomized_path, dlsym, sysctl |
| `probe2` | socket, fcntl, setsockopt, opens (`/dev/zero|urandom|bpf|dri|ion|gpu`), sysctl, pipe 0x2b/0x2c/0x2d, dlsym |
| `probe3` | sysctl `KERN_PROC_*`/`HW_*`, open `/dev/mem`, `/dev/kmem`, `/dev/random` |
| `probe4` | open `/dev`, getdents, jitshm_create/alias, umtx_op wake, mmap/mprotect/munmap |
| `probe5` | umtx_op ops, thr_new(0/0x80), **cpuset_setaffinity 16/32** |
| `probe6` | umtx_op SHM raw |
| `probe7` | open + errno control |
| `probe8`, `probe9` | umtx_op SHM raw / full-stub placeholder |
| `probe10` | namedobj_create |
| `probe11` | osem_create (wrong 3-arg ABI) |
| `probe12` | physhm_open (wrong path branch) |
| `probe13` | socket AF_INET6 |
| `probe14` | socket + setsockopt IPv6 JOIN/MSFILTER |
| `probe15`, `probe16` | umtx_op SHM full stub + errno; MAP_SHARED key |
| `probe17–19`, `probe26` | thr_new variants (0x68 size fix) |
| `probe20–25` | AF_ROUTE, RTM_GET leak, RTA_AUTHOR over-read, fork |
| `probe27–37` | thr_new loop harness, pipe, socket/join/leave, error-path isolation |
| `probe38` | regmgr_call |
| `probe39–43` | IPV6_MSFILTER race variants |
| `probe44` | netgetiflist (result pending) |

No probe file exists for: `ioctl`, `getsockopt`, `sendto`, `connect`, `bind`,
`listen`, `accept`, `cpuset_getaffinity`, `recvmsg`, `sendmsg`, `sigreturn`,
`shm_open`, `ksem_*`, `mmap2`, `batch_map`, `mmap_dmem`, `evf_*`, `osem_*`
(correct ABI), `blockpool_*`, `rdup`, `query_memory_protection`,
`virtual_query*`, `thr_*_ucontext`.

---

## 3. Prioritized audit shortlist (P1 = start here)

Priority = expected kernel memory-corruption value × plausible sandbox
reachability. "Confirmed" rows are already known reachable; custom rows are
candidates whose filter status is unknown.

| P | Surface | # | Name(s) | 14.00 handler | Why it is interesting for a memory-corruption bug |
|---|---|---|---|---|---|
| **1** | `setsockopt` option switch | 105 | `setsockopt` | 0xffffffff8073b4f0 | **Confirmed reachable**; only `IPV6_MSFILTER` was audited — the rest of the option table (`IPV6_2292PKTOPTIONS`, `IP_*`, `TCP_*`, `SO_*`, SCTP) is a large copyin-with-user-length surface with lock drops |
| **1** | fd `ioctl` on inherited fds | 54 | `ioctl` | 0xffffffff806f59a0 | Fds are confirmed open (`/dev/null`, `/dev/zero`, sockets, `/dev`); the per-fd `d_ioctl` switch is entirely unaudited and takes user `cmd`/`arg` with copyin/out |
| **1** | Event-flag object family | 538–546 | `evf_create/delete/open/close/wait/trywait/set/clear/cancel` | 0xffffffff80dd80a0…8870 | Sony object table with create/open/close refcounting and `evf_wait(timeout*, …)` copyin/out; **zero** probes, and the osem family proves these tables pass the filter |
| **1** | Thread ucontext | 632–635 | `thr_get/set_ucontext`, `thr_suspend/resume_ucontext` | 0xffffffff80641810…41d70 | Copies a user `ucontext`/trapframe into a kernel thread; controlled register/stack restore is a classic kernel memory-corruption primitive |
| **1** | Extended mmap | 725 | `mmap2` | 0xffffffff80cde080 | 7-argument mmap variant (offset/len/flags), unaudited; user-controlled length and mapping type |
| **1** | Direct/batched mapping | 548, 628 | `batch_map`, `mmap_dmem` | 0xffffffff80ce13b0, 0xffffffff80ce2a90 | Batched map of a user-supplied array, and a direct-memory mapper; length/descriptor validation is the whole question |
| **1** | Block-pool allocator | 653–657, 673 | `blockpool_open/map/unmap/batch/move` | 0xffffffff80bb5eb0…80bb9400 | Sony allocator with map/unmap/move of user descriptors: lifetime, double-unmap, size/offset overflow are all plausible |
| **2** | `getsockopt` | 118 | `getsockopt` | 0xffffffff8073b600 | **Reachable socket stack**, never probed; in/out `optlen` and uninitialised padding are a direct info-leak class; several options copy kernel structs |
| **2** | `sendto` / `sendmsg` | 133, 28 | `sendto`, `sendmsg` | 0xffffffff8073a480, 0xffffffff8073ab10 | User payload length + destination `sockaddr` + control messages; mbuf chain allocation and `sa_len` handling |
| **2** | `connect` / `bind` | 98, 104 | `connect`, `bind` | 0xffffffff80739bd0, 0xffffffff80738e10 | `sockaddr` copyin with user `sa_len`; same class as the rtsock `sa_len` bug (CVE-2026-3038) but on the socket path |
| **2** | `osem` refcounted objects | 549–556 | `osem_create/delete/open/close/wait/trywait/post/cancel` | 0xffffffff80e3e930…ef70 | **Confirmed reachable on 14.10**; refcounted 0x60 object, known Bagagwa victim; probe11 used the wrong ABI, so the real handlers are untouched |
| **2** | VM map / protection queries | 547, 572, 674, 728 | `query_memory_protection`, `virtual_query*` | 0xffffffff80cdfa90…ce0ed0 | Walks kernel VM structures and copies records to a user buffer whose `count`/stride are user-controlled → uninit padding / over-read |
| **2** | `rdup` | 603 | `rdup` | 0xffffffff8093aff0 | Duplicates an fd into the process table; refcount/lifetime discipline, same class as the netcontrol double-`fdrop` |
| **2** | `shm_open` / `shm_unlink` | 482, 483 | `shm_open`, `shm_unlink` | 0xffffffff80a1c0d0, 0xffffffff80a1c560 | POSIX shm object lookup/create/unlink; name copyin and object lifetime |
| **2** | `sigreturn` / `sigaction` | 417, 416 | `sigreturn`, `sigaction` | 0xffffffff80c17bb0, 0xffffffff80765a10 | User-controlled trapframe construction; `sigreturn` is historically the highest-value single syscall here |
| **3** | `thr_new` struct parse | 455 | `thr_new` | 0xffffffff806407f0 | **Confirmed reachable** (param_size 0x68); the kernel `thr_param` copyin/parse is unaudited beyond the size gate |
| **3** | `getdents` / `stat` / `fstat` | 272, 188, 189 | `getdents`, `stat`, `fstat` | 0xffffffff80b0acf0, 0xffffffff80b07730, 0xffffffff809384a0 | **Confirmed reachable**; user buffer sizes and stat/dirent copyout; devfs node lifetime |
| **3** | Loader metadata | 535, 536, 604, 717 | `dl_get_list`, `dl_get_info`, `dl_get_metadata`, `dl_get_info_2` | 0xffffffff806fef50… | `dlsym` is blocked, but these metadata calls are separate numbers and copy structures to user buffers |
| **3** | `netgetiflist` | 125 | `netgetiflist` | 0xffffffff80738800 | Probe44 filed (result pending); Sony copyout with a user record count/stride — ifindex oracle plus uninit padding |
| **3** | `netgetsockinfo` | 102 | `netgetsockinfo` | 0xffffffff80738790 | Sony socket-info copyout; `narg=4`, unprobed |
| **3** | `ipmimgr_call` / `cffmgr_call` | 622, 732 | `ipmimgr_call`, `cffmgr_call` | 0xffffffff809eb760, 0xffffffff809a6130 | Opaque Sony manager calls with 5–6 fully user-controlled arguments; parser is unaudited |
| **3** | `set_uevt` | 640 | `set_uevt` | 0xffffffff80cb31c0 | 8-argument event registration; the widest user-controlled argument surface in the table |
| **3** | `mmap` / `mprotect` / `munmap` | 477, 74, 73 | `mmap`, `mprotect`, `munmap` | 0xffffffff80cdd960, 0xffffffff80cde2c0, 0xffffffff80cde150 | **Confirmed reachable**; VM object lifetime, `MAP_FIXED`/`MAP_SHARED`, file-backed mappings on the reachable char devices |
| **3** | `process_terminate` / `set_vm_container` | 652, 559 | `process_terminate`, `set_vm_container` | 0xffffffff80e11c20, 0xffffffff80ce1a60 | Handle/container-id arguments with no clear validation; object-table and VM-space lifetime |
| **4** | Paging/residency statistics | 611, 613, 615, 618, 642, 646, 671, 733 | `get_paging_stats_*`, `get_resident_*`, `get_map_statistics`, `get_kernel_mem_statistics`, `get_page_table_stats` | 0xffffffff80c47490…ce3e00 | Kernel memory/page-table metadata copyout; user buffer sizes → info-leak class |
| **4** | Time conversion | 636, 638, 639 | `set_timezone_info`, `utc_to_localtime`, `localtime_to_utc` | 0xffffffff808c96d0…9a00 | Copyin/out of time structs with user lengths/pointers; lower value |
| **4** | OPMC counters | 563–567, 625, 626 | `opmc_*` | 0xffffffff8080afd0…ccd0 | Performance-counter control with user buffers; low likelihood of memory corruption |
| **4** | `ksem_*` | 400–408 | `ksem_open/…/destroy` | 0xffffffff80e6c480…d350 | POSIX semaphore lifetime and name copyin; reachability unproven |
| **4** | `kqueue` / `kevent` / `poll` / `select` / `ppoll` | 362, 363, 209, 93, 690, 522 | `kqueue`, `kevent`, `poll`, `select`, `ppoll`, `pselect` | 0xffffffff8051b230…806f7880 | User arrays of variable length and fd-set copyin; classic but lower-probability |
| **5** | `aio_*` (non-Bagagwa/Prolapse) | 661, 664–670, 726, 727 | `aio_submit`, `aio_multi_poll`, `aio_get_data`, `aio_create`, … | 0xffffffff805b81c0… | Same AIO subsystem as the dead bugs; only worth auditing for a *different* lifetime bug, and the debug info calls are copyout |
| **5** | `budget_*`, `apr_*`, `acinfo_*`, `fgcinfo_*`, `workspace_ctrl` | 568–571, 609, 610, 650, 700–704, 718–720, 722, 729–731 | — | see §1/§1b | Many user structs, but low exploit value and likely policy-gated |
| **—** | `jitshm_create/alias` | 533, 534 | — | 0xffffffff80910a70/0e50 | **EPERM on 14.00**; do not spend audit time |
| **—** | `physhm_open/unlink` | 629, 630 | — | 0xffffffff80b2b130/b760 | Open returns an inert fd; mapping has no pager and kills the process — no memory primitive |
| **—** | `mdbg_service/call` | 601, 573 | — | 0xffffffff80eca4a0, 0xffffffff80ec6720 | Gated/lethal; do not probe |
| **—** | `regmgr_call` | 532 | — | 0xffffffff80d15a70 | **EPERM** for WebContent (probe38) |
| **—** | `netcontrol` | 99 | — | 0xffffffff80738670 | Poopsploit double-`fdrop`, patched PS5 12.02 |
| **—** | `namedobj_create/delete` | 557, 558 | — | 0xffffffff80cec8b0/ca30 | Create is reachable, but the PS4 4.05 consumer (`mdbg_service`) is gated; only the type field is user-controlled |

---

## 4. Explicitly known dead (do not re-litigate)

| Target | Why dead |
|---|---|
| **CVE-2026-49412 / FreeBSD-SA-26:29 — `IPV6_MSFILTER` lock-drop UAF** | 14.00 handler `0xffffffff80b0f490` does `malloc`+`copyin` **before** the membership lookup, with no `INP` unlock — the upstream fix is present (Ghidra, `hardware_results.md` 2026-11-30). The earlier "race" deaths were the loop thread's `__error` path. |
| **`UMTX_OP_SHM` / CVE-2024-43102** | Full `_umtx_op` stub (`0x1d740`) returns `-1`/`EFAULT` for both private and `MAP_SHARED` keys; op 25 is a stub/patched handler, fixed since PS5 8.00. WS2 closed. |
| **Relapse** (`aio_multi_wait` 663 UAF) | Patched in 14.00; the AIO object cannot be corrupted with the public chain. |
| **Bagagwa** (AIO 663 mode 0 decrement → `osem` refcount) | Wiki marks the AIO bug "patched: maybe 14.00"; the decrement primitive is gone. `osem` remains only a victim-object shape. |
| **Prolapse** (`aio_multi_delete` 662) | Author-confirmed non-functional on 14.00/14.10. |
| **`namedobj` 4.05 type confusion via `mdbg_service`** | `namedobj_create` (557) is reachable, but the consumer `mdbg_service` (601) is credential-gated/lethal and there is no `namedobj_ctl`; `0x22f` is `set_vm_container`. Names are not keys. |
| **`regmgr_call` / debug-menu registry** | `regmgr_call(0,0)` → `-1`, errno 1 (`EPERM`) through the full `0x214` stub. |
| **`jitshm_create` / `jitshm_alias`** | `EPERM` for 4K/16K/RWX and alias; GPU shared memory closed. |
| **`dlsym` / loader** | `dynlib_dlsym` (591) returns `-1`; loader surface blocked. |
| **`netcontrol` / Poopsploit** | Double-`fdrop` patched PS5 12.02; do not probe. |
| **`IPV6_2292PKTOPTIONS` / CVE-2020-7457** | Patched long before 14.00 (alive on PS5 7.02 only). |
| **`/dev/mem`, `/dev/kmem`, `/dev/bpf`, `/dev/dri/*`, `/dev/ion`, `/dev/gpu`** | Absent/denied. |
| **`KERN_PROC_*` sysctls** | Blocked; only `HW_*`, `KERN_OSRELEASE`, `KERN_VERSION`, `KERN_BOOTTIME` are allowed. |
| **`fork`** | `-1`, errno untouched — sandbox filter fakes failure. (Use `thr_new` with `param_size=0x68`, which works.) |
| **`pipe` via 0x2a/0x2b/0x2c/0x2d** | None writes an fd pair; `socketpair` is the working IPC primitive. (Note: `pipe2` is 687 and has not been tried.) |

---

## 5. Suggested first Ghidra passes

1. **`ioctl` (54) → `0xffffffff806f59a0`.** Enumerate the `d_ioctl`/`fo_ioctl`
   switch for fds WebContent can actually hold (`/dev/null`, `/dev/zero`,
   `/dev/urandom`, `/dev/random`, AF_INET/AF_INET6/AF_ROUTE sockets,
   `socketpair`). Look for `copyin` with user length, `malloc`+`copyin` under a
   dropped lock, and `FIODGNAME`/`FIONREAD`-style copyout.
2. **`setsockopt` (105) → `0xffffffff8073b4f0`.** Diff the option switch against
   FreeBSD 11.4; list every option that does `malloc(user_len)` or drops the
   `INP` lock. MSFILTER is fixed, but the table is large.
3. **`evf_*` (538–546) → `0xffffffff80dd80a0…8870`.** Start with
   `evf_create`/`evf_delete`/`evf_open`/`evf_close` refcount transitions, then
   `evf_wait` (timeout pointer) and `evf_cancel`. Compare with `osem_*`
   (`0xffffffff80e3e930…`) which has a known refcount object layout.
4. **`thr_set_ucontext` (635) → `0xffffffff80641d70`** and
   `thr_get_ucontext` (634) → `0xffffffff80641b20`. Verify the user-context
   size/field validation and whether the kernel copies the full trapframe.
5. **`mmap2` (725) → `0xffffffff80cde080`, `batch_map` (548) →
   `0xffffffff80ce13b0`, `mmap_dmem` (628) → `0xffffffff80ce2a90`.** Same
   question for all three: is the user-supplied length/offset/count validated
   against the descriptor array before any allocation or mapping?
6. **`blockpool_map/unmap/batch/move` (654/655/657/673) →
   `0xffffffff80bb7700…9400`.** Look for missing bounds checks on user
   offsets/sizes and double-unmap / stale-handle paths.
7. **`query_memory_protection` (547) → `0xffffffff80cdfa90` and
   `virtual_query_all` (674) → `0xffffffff80ce0ed0`.** Check the user
   `count`/`stride` handling and whether uninitialised record padding is copied
   out.
8. **`rdup` (603) → `0xffffffff8093aff0`** and `socketclose` (114) →
   `0xffffffff80938490`. fd/refcount discipline; compare with the patched
   `netcontrol` double-`fdrop` for the same pattern.

---

## 6. Source index

- `document/en/ps5/src/core.js` (SYSCALL table, constants)
- `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` (326 stubs)
- `dump/sysent_1400.csv`, `dump/sysent_map.py` (14.00 sysent: names, nargs, handlers)
- `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 14.00 kernel; handler VAs)
- `research/hardware_results.md`, `research/ws1_sony_syscalls.md`,
  `research/ws2_umtx.md`, `research/ws3_network.md`, `research/ws5_dumps.md`
- `SANDBOX_MAP.md`, `PHASE1_REPORT.md`, `PHASE2_PLAN.md`, `KERNEL_ROADMAP.md`
- `document/en/ps5/src/poc/payload.probe*.js` (45 probe files)
