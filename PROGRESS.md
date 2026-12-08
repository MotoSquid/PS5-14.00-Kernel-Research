# PROGRESS.md — cross-session status and continuity

**Read this first.** `AGENT.md` holds our goals, rules, and operating
instructions; this file holds the quick, current summary of everything we have
done, what worked, what failed, what is in flight, and what comes next.
`research/hardware_results.md` is the chronological lab log.
`KERNEL_ROADMAP.md` is historical and no longer maintained.

Last updated: **2026-12-06**.

---

## 0.0 Late-session re-plan (2026-12-06): outside-the-box retry map

**Premise correction.** `research/external_1423_repo.md` planned around "the
scene kernel bug is patched by 14.40, so acquire a 14.40 image and diff." The
scene reporting now says Jordy's 14.40 comment was *"Not patched in 14.40,
just userland, which is WebKit."* That reads as: **14.40's fix may be only the
WebKit/userland stage, and the kernel bug may survive 14.40.** Do not treat a
14.40 diff as the primary oracle until that is confirmed; audit the **14.22**
image we already have, using the 14.20/14.22 fixes as the class oracle.

**Instruction-level negative that closes a tempting shortcut.** `fchdir` cannot
flip the sandbox. `is_in_sandbox` (`0xffffffff80b0af70`) reads
`[p_fd+0x10]` = `fd_rdir` (the chroot root) and compares it to the global root
vnode; `chdir`/`fchdir` both reach `change_dir` (`0xffffffff8093afa0`), which
writes only `[p_fd+0x08]` = `fd_cdir`. `chroot` changes `fd_rdir` but is
`priv_check(0x13e)`-gated. Do not spend a boot on `fchdir`/cwd escapes.

**AIO debug / sibling audit is negative** (`research/subagent_aio_debug_siblings.md`):
726/727 (`get_aio_debug_submit_info` `0x805bb640`,
`get_aio_debug_request_info` `0x805bb980`) hold the id-table entry's shared
`sx`, release every entry, and copy only the caller's own descriptor fields
(`{fd,nbytes,offset}`) or a status summary — no kernel pointers, no kernel OOB
(the copyout is `actual <= count`). The 14.23 scene claim that 727 is a
"documented kernel info leak" is **not true for the 14.00 implementation**.
Wait/poll/cancel also take the shared lookup and never free; `aio_multi_delete`
is still the only `sx_xlock`/free path. The sibling-identity concern is closed.

**Prolapse re-check.** `subagent_aio_sony.md` §4.1 already proves the public
"delete the same id twice" kit is a **no-op** on 14.00 (`queue_ent[idx]==NULL`
at `0x805b8792` skips the free). The only residual is the 3-bit generation ABA
(8 wraps inside the `sx` drop, `0x805b874b` -> `0x805b8760`), which is
race-gated and not statically demonstrable. Do not re-run the public kit as-is.

**The credential / saved-uid route ran (probe551, run 1560) and is CLOSED.**
`getresuid`/`getresgid` returned `ru=eu=su=1` and `rg=eg=sg=1`; the process was
dropped with a full `setuid(1)`-style install, so there is no saved-root
restoration path. `setuid(0)`, `seteuid(0)`, `setresuid(0,0,0)`, `setgid(0)`,
`setresgid(0,0,0)` all returned `-1` with `EPERM` (`POC_ERRNO=1`), no panic, and
no id change. The 14.23 "setgid panics" behavior does not reproduce on 14.00:
the syscalls are reachable and cleanly denied by the kernel `priv_check`/filter.
Do not re-run the setuid/setgid family without a new credential-writer bug.
Full beacons: `research/hardware_results.md` (2026-12-07, run 1560).

**Reachability-scope correction (2026-12-07).** probe551 reached `getresuid`/
`getresgid` (360/361) and `setgid`/`setresuid`/`setresgid` (181/311/312);
**none of those is a `libkernel_web` export stub**, yet the kernel executed
them (getters `0`, setters `EPERM`). The sandbox filter is therefore broader
than the 326-stub WebKit import table, and `subagent_concurrency_1422.md`'s
"reachable set" (322 stub handlers) did not cover the non-stub numbers. The
same `free+unlock` scan was re-rooted at **all 735 `sysent_oct` handlers**
(`research/subagent_full_sysent_reachability.md`; 174 candidates, scripts
`research/scratch/race22/{graph22,full_roots}.py`). The result is still
**negative**: the non-stub-only candidates are cred teardown, AIO teardown,
`ptrace`/`mdbg`/app-lifecycle, or already-gated (`budget_create`, `apr_*`,
`workspace_ctrl`, `aio_fsync`/`aio_waitcomplete`), not a new user-controlled
free/type-confusion. Two load-bearing facts from that pass:

- **`ptrace` (26) is gated by `cap_check(cred, 0x2a7)` at `0xffffffff80c4560b`
  before the `PT_*` switch.** The 14.23 `ptrace(0,0,0,0)` panic does not
  transfer to a 14.00 WebContent escape; uid 1 lacks cap 0x2a7. Do not probe.
- **The filter map is now the bottleneck, not the call graph.** A safe batch
  probe of the still-unprobed non-stub numbers (`get_self_auth_info` 607,
  `cpuset` 484, `streamwrite` 709, `aio_fsync` 465, `aio_waitcomplete` 359,
  `budget_create` 568, `apr_ctrl` 704, `workspace_ctrl` 722) would tell us
  which of the 174 candidates are actually reachable. Avoid `mdbg_service`
  601, `trace_ctrl` 734, `reboot` 55, `mount`/`nmount` 21/378, and the SysV
  IPC trio (known panic landmines). Static priors say most are bounded/gated.

**probe552 ran (run 1561): non-stub filter map — CLOSED.** `payload.probe552.js`
(`index.html` `POC_SCRIPT='payload.probe552.js'`, `POC_ROUNDS=9`) runs one safe
syscall per round to classify the eight non-stub roots from the full-sysent
scan: 607 `get_self_auth_info` (path `"/nonexistent_552"`), 484 `cpuset(-1)`,
709 `streamwrite(0,0,0x10,buf)`, 568 `budget_create(1,0,0,0,0)`, 704
`apr_ctrl(0,...)`, 722 `workspace_ctrl(0,...)`, 465 `aio_fsync(0x80,aiocb)`,
359 `aio_waitcomplete(&aiocb,0)`, plus a `getresuid` control. The first gates
are at the top of each handler (bit-62 for `cpuset`/`budget_create`/`apr_ctrl`,
`cap_check(0x2ab)` for the AIO pair, devkit mode for `workspace_ctrl`, an app
gate for `streamwrite`, `copyinstr`+`namei` for 607), so the args are benign.
**Static read complete (`research/subagent_nonstub_filter_handlers.md`).**
All eight probe552 arguments are safe; nothing must be changed. Per-handler
first gate/errno: 607 has **no credential gate** (first op is a bounded
`copyinstr ≤0x400` into a `0x400` NAMEI-zone item; `copyout 0x88` only after the
authid check) → ENOENT 2 for the nonexistent probe path; 484 `cpuset` bit-62 →
**ENOSYS 0x4e**; 709 `streamwrite` appmgr gate → ENOENT 2 / EINVAL 0x16 /
ENOSYS 0x4e; 568 `budget_create` bit-62 → **ENOSYS 0x4e**; 704 `apr_ctrl`
bit-62 → EPERM 1; 722 `workspace_ctrl` boot mode → EPERM 1; 465/359 AIO
`cap_check(0x2ab)` → EPERM 1. `cap_check` is called with `td` and loads the cred
itself; for the AIO caps it degenerates to the bit-62 test. **14.22 delta:
zero** (all eight instruction-identical). **No memory-safety candidate**: 607 is
ungated but exactly bounded; the only real bug is `apr_ctrl` cmd 0x32's
unbounded `M_WAITOK|M_ZERO` (OOM, bit-62-gated, already known as H2). Probe
interpretation: a non-EPERM errno proves the filter admitted the number; EPERM
from 704/722/465/359 is the handler's own gate and is **ambiguous** with a
filter denial.

**Run 1561 result: 607/484/709/568 admitted; all still gated.** `P552`:
607 `-1/ENOENT 2`, 484 `-1/ENOSYS 78`, 709 `-1/ENOENT 2`, 568 `-1/ENOSYS 78`
(unambiguous admissions); 704 `-1/errno 0`, 722/465/359 `-1/EPERM 1`
(ambiguous). The four admitted numbers give no primitive: 484/568 are bit-62,
709 is appmgr-gated, and **607's `copyout 0x88` is caller-authid-gated** at
`0x80811b90` (`cred+0x58 ∈ {0x4800000000000010, 0x4800000000000007}` or payload
bit `0x4000000`; WebContent's `0x4800000010000004..13` /
`0x4800000000001010` is not accepted), so a real path returns EPERM after the
vnode lock — no authid/caps leak. **The non-stub filter lane is closed.** Do not
run probe552 or a 607 real-path probe again; the syscall surface (stub and
non-stub) is now exhausted for this class.

**Bug-class coverage map (2026-12-07).** `research/bug_class_coverage.md` is the
complete have/have-not-checked matrix: userland/WebKit, syscall policy, object
lifetimes, VM/mapping, devices, filesystems, allocator, IPC/peers, hypervisor,
microarch. It records the hard constraints (unjailbroken, no BD drive, no newer
plaintext kernel, PUP encrypted) and the ranked untested list. Top untested:
**PFS/DPFS2 block accounting — CLOSED** (probe553-559, runs 1562-1568: the
writable tree accepts `ftruncate` up to **exactly 2⁴⁴**; `2⁴⁵` and larger return
**EFBIG 27**; `pread` and `pwrite` at `2⁴⁴−1` both **survived**, so the 4 KiB
`lbn=0xFFFFFFFF` wrap did not fire; the 16/64 KiB wrap offsets are beyond the
max file size; `statfs`/`fstatfs` are cap-0x2ab EPERM. Candidate #2 is
unreachable; candidate #1 is a latent size/block inconsistency with no observed
primitive. Do not re-run the PFS probes.)

**Capability/authid predicate census — NEGATIVE**
(`research/subagent_capability_census.md`). No WebContent-reachable sub-command
reaches a privileged sink without the gate its siblings use. New structural
facts: `sysent` is in the RO LOAD at `0xffffffff810aa830` (stride 0x30, 735
rows); the dispatcher gate reads `sysent+0x2c` (1=allow for 509 rows, 4=ENOSYS
for 226), so there is no per-process table; 239 rows hit the `0x8076aa20` stub,
188 are stopped at the gate and 51 raise SIGSYS (`si_code=0x10006`) — including
`syscall(0)`, so the indirect-syscall trick is dead; all 20 WebCore authid
predicate call sites are deny/ACL selectors, never grants. Near-misses are not
crossings: `set_chicken_switches` 643 sets `proc+0xa34` bits with no cred check
but only makes the caller's mprotect stricter; `regmgr_call` 532 lets nine
commands through without `cap_check(0x2aa)` but the three writes still hit the
per-entry WebCore ACL. **Run 1569 (probe560): `get_authinfo` ret 0, authid
`0x4800000010000011`, caps `0x2000000000000000` → cap60=0, cap61=1, cap62=0.**
`cred+0x60` bit 62 is **clear**, so the cap-gated census is definitively closed
(budget/APR/dmem/uvd/regmgr/mdbg/a53mmsys are out). Remaining classes: VFS/VM
lifetime deep pass, GPU user IB (hard), hypervisor `hc 0x14` (gated), TCP async
free (race), 0xb1 read oracle, microarch (not modeled).

**Strategic state (late 2026-12-07).** Confirmed assets unchanged (userland
chain; RTM KASLR; page-cache 1-byte editor, asset-only; EVFILT UAF with no
reclaim; AIO exit-unlink DoS). Closed with instruction-level reasons: EVFILT
reclaim, AIO debug/siblings, fchdir sandbox escape, Prolapse same-id, Canvas
`0x2d8`, APNG addrof, notification, UIProcess handlers, `d_kqfilter`, the
saved-uid/credential oracle (run 1560), `ptrace` (cap 0x2a7), the 326-stub
concurrency class (`subagent_concurrency_1422.md`), the non-stub filter map
(run 1561), and the **NKWebKit IPC decoder/framing layer**
(`subagent_nknetwork_ipc_decoder.md`: clean negative; the only renderer-reachable
defect is an OOL `bodySize`/SCM_RIGHTS mismatch that `SIGBUS`es the receiving
peer — DoS only; the binary is *harder* than upstream, with `ud2` on malformed
metadata), and the **cdev `d_mmap`/`d_poll`/`d_read`/`d_write`/open-close
lifetime** surface (`subagent_cdev_mmap_poll_rw.md`: no new bug; only six
jail-visible non-trivial `d_mmap` nodes, all bounded/offset-checked; three real
`d_poll` nodes, all static/interface-lifetime; every read/write fixed-size or
`uio_resid`-bounded; the `hmd2_image` read's missing `≤0x104000` check is a
producer-controlled hardening gap, not attacker-controlled). The reachable
kernel surface on 14.00/14.22 is now exhausted across syscalls, IPC and cdevs.
The console is **unjailbroken and has no BD drive**, so the ps2emu/Luac0re
foothold (game + save) is unavailable; the WebKit host chain is the only entry.
The **service/peer confused-deputy** audit is now **CLOSED**
(`subagent_peer_service_confused_deputy.md`): the module has no system-service
imports (only 16 WebKit/media/TLS libs), NKUIProcess only opens fixed
`/dev/urandom`, OPFS names are validated and storage-root-local, and the only
peer primitive is a read-only 0xb1 blob disclosure. **PFS/DPFS2 is CLOSED**
(probe553-559: max file size is 2⁴⁴, `2⁴⁵+` returns EFBIG 27, and the 4 KiB
wrap at `2⁴⁴−1` survived both pread and pwrite; `statfs` is cap-0x2ab EPERM).
The **capability/authid predicate census is NEGATIVE and CLOSED**
(`subagent_capability_census.md` + probe560, run 1569: authid
`0x4800000010000011`, caps `0x2000000000000000`, **cap62=0**). Remaining classes:
VFS/VM lifetime deep pass, GPU user IB (hard), hypervisor `hc 0x14` (gated),
TCP async free (race), 0xb1 read oracle, microarch (not modeled).
The fix-oracle route is closed:
the local PUP is 14.00
(BLS `0x4B2339D5`), and inner SELF segment data is AES-encrypted with hardware
keys, so a PC cannot turn an official PUP into a plaintext kernel. Not another
WebKit rewrite.

---

## 0. Goal and ambition

- **Goal:** from the confirmed WebContent userland chain, obtain a reliable
  kernel write/control-flow primitive, then uid 0 / sandbox escape / debug menu.
- **Ambition:** the answer exists. A private 14.10 kernel chain is known, and our
  own 14.00 UAF is now confirmed on hardware. "Blocked" is never final: record
  exactly why a lane failed, then find the next surface or bend the current one.
- **Hard limits:** crash, reboot and data loss are acceptable; bricking is not.
  One exploit run per fresh WebContent process; hard power-cycle between serious
  runs. Published as part of this repository; dumps and raw logs stay local.

---

## 1. Where we are (one paragraph)

**The reachable kernel surface is closed; this is a strategic checkpoint
(2026-12-04).** Every direct path from the WebContent chain to kernel memory has
been traced and closed at the instruction level: EVFILT hook-content reclaim
(randomized malloc quarantine), AIO/evf (no free-while-use), /dev HMD
(device-only), dce ring/ctx (leak/DoS; quarantined), CVE-2026-49418
(`MS_INVALIDATE` rejected), mp3 (app-gated), dmem (DoS; privileged mapper
cap62), GC (CP GMC write filter), GIC/SBL (read-only Discid; write families
behind fttrm/sbl_srv/cap62), UMA user-content (disjoint), RTM heap VAs (no
user-page alias), and the AMD-V IOMMU/VMMCALL interface (kernel-internal
bus_dma; the one user-influenced hc 0x14 is gated and EINVAL).

Confirmed primitives remain: userland chain + ROP + arbitrary syscalls, RTM
KASLR/heap leaks, GPU vmid-0 R/W, EVFILT -15 UAF (64/64 knote path, benign).
The missing piece is a content-controlled reclaim or a more privileged context.
The live lead is now **`/dev/notification0`**: 0666, one shared 64 KiB ring per
unit, and the kernel never validates the record type/target/flags/body/icon.
A uid-1 writer can enqueue the same 0xc30 shape as a kernel/system notification
for the out-of-dump SceShellUI consumer, whose parser is the attack surface.
probe442 tests whether that consumer actually drains unit 0. The other remaining
classes are a WebKit/JS bug yielding a privileged process, or the private 14.10
technique.

On 2026-12-05 the harness itself was stabilized (unique-match re-plan plus the
plan-time bias; stage boot/capture and the probe payloads run reliably), but both
remaining lanes closed. The UIProcess lane (0x6a3/0x9a0/0x6b2/0x6a8/0x58d)
yielded only DoS/no-op behavior; the EVFILT -15 reclaim proved the UAF, task
layout, thunk, slide, oracle, helper and allocator-dump model, but no shape kept
a queued victim task alive long enough to reclaim it (forced-dump control:
`hw=1|oracle=0`). No kernel action landed. Hardware is paused; the next step is
a static re-plan of the remaining surfaces.

**Re-plan result (2026-12-05, static only):** the top lane is the
`/dev/notification` **unit expansion**. The driver creates ten units; the jail
exposes 0, 1, 6, 7. Units **6 and 7 are 0666** and have **no kernel producer** in
the 14.00 image (the kernel's 26 `notification_write_from_kernel` callers use
units 0/2/3/4/9 only). Unit 1 is 0600. Probe442/443/444 only tested unit 0. Units
6/7 are therefore userland-facing, 0666 channels with an unknown privileged
consumer — a new surface, not a rerun. Audit:
`research/subagent_notification_units.md`. Probe521 is staged as a benign
one-record drain test.

**External review (2026-12-05, static):** inspected PhantomHEN /
`idntusemodz/14.04-Webkit-Testing`, which runs the PS4 **afterglow** kernel
stage on top of the **slopkit** WebKit primitive. Full note:
`research/phantomhen_afterglow_review.md`; vendor copy in
`research/vendor/phantomhen/` (reference only — AGPL/no-license, not imported).
Three results matter:

1. `core.js` is a fork of **slopkit, a PS5 jailbreak primitive** — a second,
   independent WebKit entry that could be a fallback if our CSSFontFace
   primitive ever becomes the bottleneck. It is calibrated for PS4 14.00
   JSC/heap geometry, so it needs a PS5 14.00 offset/heap check before use.
2. afterglow's bug is a **synchronous** kqueue UAF (`/dev/apm` clone: arm
   `EVFILT_READ`, close one clone fd, reclaim the 104-byte clone with
   `setsockopt`/`bind(104)`, re-arm → `f_event` dereferences the reclaimed
   body). This avoids the queued-task drain that closed our EVFILT -15 lane.
   `/dev/apm` is absent from PS5 14.00, but the shape is portable.
3. Scanned our own image: **28 cdevsw entries have `d_kqfilter`**. `zlib`
   stores a raw `kn_hook=softc` without a reference (but its close does not
   free the softc); `hmd2_*` uses a global wait channel; `devctl` is the only
   direct close→free row but is root-only. The remaining `kn+0x70` writers
   (`deci5_tty_*`, `pass`, `log`, `mp4_dump_*`, `ctrlp`) are the static
   follow-up for a PS5 analogue of the apm clone.

This is static only and does not change the single staged hardware plan
(probe521, HOLD).

---

## 2. Successes (proven on hardware or at instruction level)

- **`/dev/gic` firmware call + heap-tail leak (2026-12-04):** 0666 ioctl
  `0xc0104701` reaches the SBL channel-6/type-2 `GicGetData` service with no
  kernel cap62 branch (the op at `desc+0xc` is never read). Response is
  `02 00 02 00` + `NPXS40087` + 0x30 bytes. The handler copies 0x470 bytes back
  from a non-zeroed `malloc(0x4000)`, exposing up to 0x430 uninitialised heap
  bytes at `resp[0x40..]`.

- **Userland chain:** CSSFontFace UAF + 192-byte reclaim, CFI-valid graph,
  native ROP, arbitrary syscalls; ends in a notification / `VERDICT <pid>`.
- **GPU/AGC `/dev/gc`:** full `/dev` map; PM4 execution in the vmid-0 ring;
  config-register read/write; **GPU memory read and write**
  (`COPY_DATA src_sel=2`, `WRITE_DATA dst_sel=2`) verified at two
  addresses/values (probe355/356). No CPU bridge yet.
- **KASLR/stack/heap leak:** RTM_GET `RTA_AUTHOR` over-read; slide =
  `reply+0x170 - 0xffffffff83b5c310`, cross-checked with `+0x180`; recent boots
  `0x5e220000`.
- **EVFILT -15 UAF:** `close(kq)` frees the 0x68 hook and knote without a
  taskqueue drain; the stale expiry task reads `ta_func`/`ta_context` from the
  freed hook. probe371/372 reached **64/64** reclaimed knotes. The worker reads
  `ta_pending` (+0x50), `ta_func` (+0x58), `ta_context` (+0x60) one task at a
  time; CFI is enforced.
- **Write thunk:** the in-set thunk `0x80472868` →
  `0x80e30f60` = `mov dword [rdi], esi; ret`, with `esi = ta_pending` (u16) and
  `rdi = ta_context`. Gives `write32(ta_context, ta_pending)`.
- **Allocator:** `free` appends to a Sony 125-deep quarantine `cache[0]`;
  `malloc` pops a separate stock bucket `cache[1]` (LIFO within it); the
  quarantine dumps into `cache[1]` in PRNG-random order when full. A single
  free is invisible to the next alloc. A uniform self-draining `bind(120)`
  spray is the order-independent reclaim.
- **Sony AIO:** `aio_submit_cmd` (669) is reachable and its accepting path is
  ungated; count=3 allocates a persistent 120-byte descriptor array (zone 128),
  with qe/reqhdr side objects (0x58). The qe is the carrier of the
  `free_queue_entry` lever (`+0x40` notify → decrement/free).
- **Threading:** `thr_new` param size 0x68; stack size **0x400** works
  (0x200 is rejected); ticklers and holder threads are usable.

---

## 3. Failures and closed lanes (with the reason)

- **`fork` / mp3 / dmem-map:** all gated by cap bit 62
  (`(caps>>62)&1`, predicate `0x80810f20`); fork returns EPERM.
- **Sockets:** hardened. SCM_RIGHTS/fd lifetime CVEs are patched; the only
  reachable defect is an empty-SCM_RIGHTS NULL-page write (panic/DoS). The
  AF_UNIX `UNP_CONNECTING` connect race is code-real but needs a bound
  listener, and every bind/connect in the sandbox is denied.
- **`_umtx_op`:** op 25 is `_usem2` wake, not `UMTX_OP_SHM`; the `umtx_shm`
  registry write side is absent, so CVE-2024-43102 is unreachable by
  construction. Op 26 is ENOSYS.
- **Sony AIO Prolapse ABA:** real but timing-gated on `sx` writer starvation
  across 8 generation wraps; affinity/rtprio are blocked. Not practical.
- **FreeBSD `aio_read`/`aio_write`:** cap-gated (`0x2ab`) and use a dedicated
  kaiocb UMA zone; not a user-controlled zone-128 spray.
- **`free_stack`, blockpool, netcontrol, PFS, namedobj, mdbg/mp3:** closed or
  DoS-only as recorded in the historical roadmap / `research/`.
- **GC CPU bridges:** system/default apertures are not identity windows, and no
  reachable VA maps the vmid-0 page tables.
- **EVFILT reclaim attempts:** 128-byte sprays were zone 256 (wrong); single-free
  LIFO is false (quarantine); AIO single-shot probes 412–418 missed; bind
  sprays 419–422 missed. **The `pollD=0` verdicts for 410/411/417/422 are not
  trustworthy:** those runs slept only 20 ms and then polled non-blocking,
  while probe372 (same trigger) needed BLOCKING polls and still saw the drain
  continue (7 then 57 events). The `poll(129)` canary used by 410–422 is also
  invalid — `poll(2)` only checks `maxfilesperproc` at `nfds >= 0x401`
  (`0x806f716b`). Re-test with a long oracle wait before closing this lane.
- **Aligned EVFILT trigger is a race (2026-12-04).** probe423
  (`a=2326.8 ns`, polls at 20/300/1500 ms) returned `0/0/0` with no crash. The
  aligned common fire instant is `arm_end + BASE + e0 - a_m`, ~100 µs *after*
  the arm returns; `close()` runs next and cancels every callout that has not
  fired yet. probe372's 64/64 was the other side of that coin. The `a` sweeps
  were chasing this race, not a trigger fix. Do not tune `a`.
- **Waiting drains the UAF (2026-12-04).** probe424's control was 8/8, but its
  1 ms wait before `close()` gave oracle 0/0: the worker executed the burst, so
  no task was still queued at close. The trigger window is [last callout fires,
  worker reaches the tail]. probe425's `n0=64`/`n1=64` (poll cap) showed the
  100 µs burst fires *during* the arm, so no unaligned wait can work. The fix is
  probe426: align all 1200 to `T = arm_end + 5 ms`, sleep 5.1 ms, then close.
  `kqueue_close`/`f_event` share the kqueue mutex per knote, so the queue tail
  survives the close; a flush close forces the quarantine dump before armD.
- - **GPU CPU bridge (CLOSED 2026-12-04).** GMC registers (`0x2840`, `0x2985/86`,
  `0x2852..57`) are filtered from ring emission: probe326's `0x2986` and
  probe438's `0x2840` both read back unchanged. The driver writes them from BAR5
  MMIO, which userland cannot map; /dev/gc `d_mmap` exposes BAR2+0x4000 only.
  Every `WRITE_DATA` selector is vmid-translated, so there is no host-PA path.
  The narrow system-aperture test (probe437) also produced only the `0x226e`
  default/fault value. Do not re-run aperture probes.
- **GPU physical bridge (CLOSED operationally 2026-12-04).** The COPY_DATA
  config-write bypass is real (probe447 wrote 0x2985), and context-1 identity is
  programmable. But CONTEXT1_IDENTITY_ACCESS_MODE is bits 20:19 (correct mode 3
  = 0x00180701), and the user IB address is a GPU VA in vmid1, whose PT is a
  separate empty table: a process-VA IB fetch faults and kills the browser's
  vmid1 channel (probe458). vmid0 system-aperture windows crash the console
  (probes453/455/456). The only known PA (DMEM 0xc0288011) is not writable from
  vmid1, and the LOD DMA is fixed engine content. No bootstrappable vmid1 page.
  Constants kept for revisits: 0x00180701, 4KB page aperture, 0x2841=3, 0x3f IB.
- **AMD-V IOMMU/VMMCALL (CLOSED 2026-12-04).** add-entry 0x80704dd0,
  iommu_map 0x807053b0, map_page 0x807014e0 (hc8), unmap 0x80701660 (hc9),
  bus_dma 0x80703fa0; device id is the PCI BDF (0x80702150), PA/len from
  bus_dma_segment_t. VMMCALL table 0x80e3f320: 4/1f/5 context, 7 devid,
  8 map(devid,idx,PA), 9 unmap. dmem 0xc0308020 -> hc 0x14 has a user length but
  fixed id 0x12/kernel KVA and is gated (proc+0x588&4, EINVAL probe251). No
  reachable ioctl chooses device id/PA/index. Do not re-probe.
- **SBL firmware services (CLOSED 2026-12-04).** 190 call sites/119 functions;
  only Discid `GetGicData` (gic) and `DriveGetId2` (duid, `proc+0x468&8` gated)
  are reachable from uid 1, both read-only. FTTM flash/IduFlag/chassis, OTP
  `SetOcf`/`ClearFlag`, and activation writers are behind `/dev/fttrm` (open
  denied), `/dev/sbl_srv` (0600), or cap62. gic's user op is never read;
  probe441's tail is a per-call nonce. Do not re-probe SBL.
- **EVFILT -15 hook-content path (reopened 2026-12-04).** Attach writes
  `+0x30=0x8046daa8`, `+0x38=self`, `+0x50=0`, `+0x58=0x80472120`,
  `+0x60=knote`; the only user input is the 16-byte timespec, so *same-type*
  attach cannot be steered. But the allocator is size-class-only
  (`type_handle+8` is always 0), so bind/AIO 120-byte chunks DO share the hook's
  zone. The earlier "type segregation" closure was wrong. probe430/433 missed
  because closeA's hot tail is trapped in the 125-deep quarantine. The fix is a
  flush close (125 extra frees) immediately after closeA, then the bind spray.
- **Deterministic AIO cancel/delete:** closed by audit. Cancel cannot free a
  blocked (state-2) `qe`; delete's commit is after the aiod's last use; only the
  proc-exit id-table teardown frees in-flight qes, with no single-process path.
- **Deterministic taskqueue/callout lifetime (re-audited 2026-12-04):** the
  earlier 110-site audit's *examples* were misattributed (see §4). The claimed
  "GC" destroy/enqueue/fence addresses are BFS vnops (`0x8095e270` = BFS
  `rename`, `0x8095f2a0` = another BFS vnode op, `0x80960470` = BFS container
  teardown) and cpufreq (`0x80921609`). The "GC ops table `0x82447d20`" lead is
  **disproven**. No user-reachable enqueue-then-free has been re-proven yet;
  EVFILT -15 remains the only *confirmed* free-while-queued shape.

---


## 4. Current work (2026-12-05)

**Calibration unique-match re-plan (implemented; probe516 run).** The
`STAGE_ADDRESS_VALIDATION` path in `run_preplaced_graph` now scans `idx ± 6`
(128 for the 1200-pair variant) and adopts a re-plan only when exactly one
candidate validates all 72 markers; zero or multiple matches still abort before
any write. The carrier `idx` is unchanged. probe516 (run 1443, boot
`keyNonce=0x00100d5a`) had `toff=0x34e0`, dash, `idx=1515`; the unique match was
`planIdx=1513` (`delta=-2`) and `STAGE_VALIDATE` passed. It then failed
`WEAKPTR_SHAPE_FIRST` before the POC load. Reason: the stage strings' contents
were built at thenable time from the pre-shift plan, so their embedded graph
pointers are 4 cells (0x140) above the matched block. Address splicing cannot
repair self-referential contents. The same clean failure reproduced on two more
fresh boots: run 1444 (`toff=0x34e0`, match 1513, delta -2) and run 1445
(`toff=0x33a0`, match 1515, delta -2); no probe load, crash or hang. The
plan-time bias then worked: runs 1446-1447 (`toff=0x34e0`) built the graph at
`planIdx=1513`, passed `PACKED_SELF_READ`, booted the stage, captured the stack
(`c0==c1`, rounds=2), and loaded `payload.probe516.js`. Both died before
`PC_PRE pass=2|mode=pivot` with the console memory banner and a page reload; no
`P516R`/`POC_RESULT` survived. That is the dead window prepare → `poc_run` →
`build_call_sequence` → pivot. `release_spray_memory` was then added before
`boot_native_stage` (drop unused canvas contexts/views/strings, keep
`winner_view`, the properties context and the 12 stage strings, then
`collect_garbage()`). Runs 1448-1449 (`toff=0x37b0`, plan-time bias) logged
`MEM_RELEASE contexts=1699|views=2000|strings=1700` but still died in the same
window with the memory banner, so the release is not sufficient (or `gc()` is
absent/no-op). The four-call chain was then split one call per round. Run 1450
completed rounds 0-1 cleanly: `ctor` (`0x710dc0`) returned `enc+0x10`, String
(`0x708330`) returned `enc+0x20`, and the run ended `VERDICT 104` with no crash,
hang or memory banner. Only two rounds ran because `boot.js` snapshots
`POC_ROUNDS` before `poc_prepare()` and `index.html` still had `2`; it was
raised to `5` for the next run (and to `6` for the native-encoder probe). Run
1451 then ran round 2: UserData (`0x71ad10`) returned `enc+0x24` and
survived; round 3 send (`0x70b210`) killed the renderer. Cause: `0x70b210` is
`sendMessage(conn,&encoder,options,flags)` and the probe passed `flags=0`; the
proven path uses `0x100000002`. Run 1453 repeated ctor/str/ud and still died on
send with the flag fixed; run 1454 was another pre-probe calibration miss
(`idx=1508|match=none`). Two differences from the proven probe510/466 send
remain: the encoder was stage-arena memory (the send moves the unique_ptr and
teardown frees it with the module allocator) and `options=0` instead of `1`.
probe516 is restaged to the proven shape: native `0x325e70(0x240)` encoder,
ctor/String/UserData, `0x70b210(conn,S,1,0x100000002)`, then read `S`
(`POC_ROUNDS=6`). Run 1455 then completed all six rounds: native
`enc=0x1001b22640`, ctor/str/ud returned `enc+0x10/+0x20/+0x24`, `send=0`,
`Sstar=0`, `VERDICT 115`. No crash, hang or browser message. **The 0x6a3 send is
now proven end-to-end (normal enqueue)**: native encoder + options 1 + flags
0x100000002. The earlier deaths were the arena-encoder/zero-options path. Run
1456 then landed on `toff=0x3670`; the unique match was `1511` (`delta=-2`) but
the spliced plan failed `WEAKPTR_SHAPE_FIRST` before the probe. Run 1457, with
`0x3670: -2`, completed the full chain again (`send=0`, `Sstar=0`,
`VERDICT 81`) but **the browser UI hung afterward**: no in-page console results,
no further GET, no crash. Beacons continued through the verdict, so WebContent
finished; a frozen paint with live beacons is consistent with a UIProcess-side
hang after the 0x6a3 send. The no-send control (run 1458, `POC_ROUNDS=4`)
completed cleanly (`VERDICT 80`, no hang), so the hang is in the 0x6a3
send/handler, not the harness. Run 1459 then sent a real "ping" String
(probe512 layout), null UserData; the chain again completed (`send=0`,
`Sstar=0`, `VERDICT 81`) and the UI still hung. So the String body is not the
trigger. The send was passing `options=1`, which sets Encoder header bit0
("fully synchronous testing"); sender RE says plain async is `options=0`.
Run 1460 then tested `options=0` but kept the old 4th arg `0x100000002`; the
send died before returning (memory banner, no UI hang). Run 1461 was a
pre-probe chunk-boundary miss (`victimTable=0x1001bffc60`). Sender RE
(`research/subagent_ipc_sender.md`) says the direct plain call is
`0x70b210(conn,&enc,0,0)`: the generated `0x7144d0` passes `ecx=0`. Runs 1462
then used `0x70b210(conn,S,0,0,0,0)` and still died inside the send; run 1463
was a pre-probe stage-validation miss (`idx=1504|match=none`). The only direct
shape that survives is `options=1` + wake arg `0x100000002`, which enqueues and
hangs the UI. probe516 then used the probe510-proven `0x7144d0(WebPage+0x20,
&enc, 0)` MessageSender path with a WebPage map recon; run 1464 resolved
`pageID=0x13|page=0x1000274000` but the send still died (run 1465 was a
pre-probe miss at idx 1506). That matches `0x70b210`'s sync-wrap: main thread,
`conn+0x5c != 0`, and a `0xa2` table byte or options bit2 -> blocking
`0x70b850`. probe516 now logs the `0x6a3` table byte and `conn+0x5c`, and skips
the send (`P516SYNC`/`P516WAIT`) instead of risking the wrap. Runs 1466-1467
then logged `mbyte=0x8f|wait=0x0` (async message, connection not waiting) and
still died at the options=0 send, so the sync-wrap is not the cause. The only
shape that returns is options=1 + 4th arg `0x100000002`, which enqueues and
hangs the UI. Runs 1468-1469 repeated the same `mbyte=0x8f|wait=0` state and
the options=0 send death; that variant is now 5/5 failed and closed (runs
1470-1471 repeated it). To stop producing identical OOM runs while the audit
finishes, probe516 was staged as a safe no-send encoder dump (`POC_ROUNDS=4`,
`P516DUMP` = `enc[0..0x60]` hex). Run 1472 completed cleanly (`VERDICT 125`,
no send/crash/hang) and captured the frame: String `04 00 00 00|01|"ping"` at
`enc+0x20..0x28`, UserData terminator at `enc+0x2c`. The sync audit
(`research/subagent_sync_9a0.md`) decoded it: wire frame starts at `enc+0x10`,
length `0x20`; raw 0x6a3 frame
`0000a306000000000000000000000000040000000170696e670000000000000000`.
The audit also found that `options=1` sets the encoder's **sync marker** bit,
which is wrong for async 0x6a3 and explains the UI wedge; the options=0
non-return is a lock/CFI-path issue, not the sync-wrap. The one-call sync sender
`0x914810(pagePtr, String*, 0, replyOut)` was then staged as S0, but runs
1474-1475 showed it does not return: no `POC_RESULT`/`P516SYNC9`, page reloaded
with the memory banner. The explicit S1 path then got a valid sync ID (after
fixing a BigInt/Number read and building twice; ID `0x4f`) and passed every
preflight (`conn+0xe8==0`), but `0x70b850` still died. Runs 1489-1490 isolated
the gadget from the call: the `pop_rdi`/`0xcc0a7` gadget returns; `0x70b850`
itself hits `cmpq $0,conn+0xfc` -> `int3; ud2` at `0x70bcfb` when there is no
queued sync reply. **Sync lane closed on 14.00.** The raw async fallback (write
the 32-byte 0x6a3 frame to fd 6) also hung the page in run 1491 before any
`POC_RESULT` (no `P516W6`), so the fd-3/6 framing/endpoint is wrong. The
UIProcess 0x6a3/0x9a0 lane has yielded a reproducible DoS hang but no reply or
memory-corruption primitive. The operator chose **0x6b2 PostMessageToRemote**;
the audit (`research/subagent_postmessagetoremote.md`) closed it: 0x6b2 is a
renderer-to-renderer `postMessage` relay (hard-coded 0x6dd to a
`WebProcessProxy`), not a UIProcess re-dispatch, and shares the same send
blocker. The audit's real `m_pageMap` lead, **0x6a8 DidDestroyFrame**, is DoS-only and
closed (`research/subagent_diddestroyframe.md`): the three attacker u64s reach
`frame->disconnect()`, but the frame is refcounted/WeakPtr-held and the detach
only corrupts the frame tree/kills the page. No dangling-map/raw-holder UAF.
More importantly, `options=1` bit0 is `DispatchMessageWhenWaitingForSyncReply`;
0x6a8 is not AllowedWhenWaitingForSyncReply, so the UIProcess terminates the
WebContent **before** the handler. The active blocker is the async-send gate.
The async-gate audit (`research/subagent_async_send_gate.md`) found the rule:
header bit0 (options=1) is accepted only when the wire record's `+9 & 1`
(`AllowedWhenWaitingForSyncReply`); otherwise the UIProcess terminates the
sender. 0x6a3/0x6a8/0x55a/0x59c/0x6b8/0x6b0 all have `+9=0`; `options=0` is
queued but not dispatched while the UI waits. The one async allowed handler is
**0x58d RegisterEditCommandForUndo** (class 0x8a, `+9=1`): body `u64 commandID
(non-zero) + String label`; options=1 is legal. probe516 was rebuilt for 0x58d.
Run 1492 delivered it: `P516SEND send=0|Sstar=0`, `VERDICT 170`; the UIProcess
did **not** terminate the sender. This proves the allowed-async gate and the
first UIProcess handler path on hardware. The operator saw the page become
unresponsive after that run; the next run (1493, same old commandID because the
page used a pre-edit payload) completed cleanly (`send=0|Sstar=0|VERDICT 171`,
no hang). So delivery is confirmed and the app-side effect is nondeterministic.
The 0x58d audit (`research/subagent_register_edit.md`) closed the lane as
DoS-only: the u64/String decode is bounds-checked, the label is a refcounted
StringImpl, there is no commandID map, and the PageClient vtable `+0x120` slot
is a `ret` (`0x1750`) on this image — so the handler does not reach app code and
the proxy is freed immediately. The run-1492 page hang was the pre-existing UI
sync wait, not the handler. **The UIProcess lane is now closed** (0x6a3/0x9a0
sync+sends, 0x6b2 relay, 0x6a8 DoS, 0x58d no-op). The operator selected the
**EVFILT -15 persistent reclaim**. The audit
(`research/subagent_evfilt_aio_reclaim.md`) found the practical carrier is not
the AIO descriptor (the 0x58 qe objects are M_ZERO landmines) but a
**same-thread, self-draining `bind(120)` spray**: hook and bind chunks share
zone 128; the bind chunk is freed unpoisoned, so its fake task survives.
probe517 was staged: RTM slide leak, K=600 aligned -15 timers, one helper
thread doing `kevent -> close(kqA) -> 140 binds` with no sleep between, and the
`maxfilesperproc`/`poll(0x401)` oracle. Run 1494 reached R0
(`kqA=7|kqC=8|rtm=9|sock=10`) but hung in R1 at the route-socket `recvfrom`
(no reply; page unresponsive, no `P517L`). The recv is now `MSG_DONTWAIT` after
a 50 ms sleep. Run 1495 then had `rtmwrite=-1`, `recv=-1`, `P517L ok=0`; R3
skipped, polls were `0/0`, `VERDICT 182`, but the browser still hung with **no
kernel action**. Runs 1496-1497 then died before the payload (BOOT only, console
OOM), so the session is memory-pressured. The non-essential socketpair/fill was
removed; run 1498 still had `rtmwrite=-1` on both attempts and no slide, so the
trigger was skipped again (polls 0/0, `VERDICT 187`, browser hung with no kernel
action). A leak-only probe518 was staged. Runs 1499-1500 proved the route write/read
work in a light probe (`w1=0x1f0|rd=0x1c8`); the missing `P518L` was a
`poc_done` index bug that read `0x1f0` as an errno pointer and killed the
renderer. Fixed. probe517 was restructured so the heavy `ch/tsArr/pbig/sa`
buffers are allocated **after** the RTM leak. Run 1501 still failed the route
write (`rtmwrite=-1`), so the last difference from the successful light
probe518 was the kqueue/bind socket creation before the leak. probe517 now
creates only the route socket in R0, leaks in R1, and creates kqA/kqC/bsock in
R2. Run 1502 still failed the route write even with only the route socket open,
while the small probe518 succeeds; the remaining variable is payload size /
WebContent memory pressure. Run 1502 also exposed a calibration fd bug: R2 built
`kevent(kqC,...)` before the same round created `kqC`, so `calArm=-1` and
`a=4.95ns` was meaningless. Plan: use probe518 to capture the current-boot
slide, then remove the RTM code from the heavy probe, hardcode the slide, and
split kqueue creation from calibration. Run 1503 captured
`slide=0x529a0000` (`P518L w=496/0|recv=456/0|ok=1`). probe517 is now leak-free
with that slide, kqueue creation in R0 and calibration in R1; a hit is
`poll(0x401) -> -1/err=22`. Run 1504 calibrated cleanly (`a=2157ns`,
`basePoll=0/0`) but the helper build threw `Can't find variable: hH` because
the thread body callback didn't receive `hH`; fixed to `(hb, hH)`. Run 1505 then
built the helper (`helper=0`, `a=2032ns`) but no hit (`post1=0/err=22`); post2/
post3 result indices were wrong (sleep return used as poll return), now fixed.
A socketpair completion marker (`sendto` after the binds, non-blocking
`recvfrom` in R3) now reports `hw=1` if the helper finished the whole chain.
Run 1506 logged `hw=1` with `a=2072.79ns|basePoll=0/0`, so the helper completed
`kevent -> close -> 140 binds -> marker`; the polls still returned 0, so the
spray missed (or the tasks drained before reclaim). Run 1507 with B=200 also
logged `hw=1` and no hit, so the spray count is not the issue; the burst/close
window is. Run 1508 with a 60 us pre-close sleep still missed; the close likely
started before the `arm_end+100us` burst. Run 1509 with 120 us also logged
`hw=1` and no hit. With 0/60/120 us all missing, the spray/timing tweaks are
exhausted: the remaining suspects are the fake-task layout/read path, whether a
stale task survives close at all, and the quarantine reclaim order. The discrepancy audit
(`research/subagent_evfilt_reclaim_discrepancy.md`) proved the task layout,
thunk, target, and oracle are correct; the failures were the burst timing
(60/120us close after the fire; K=600 close too short) and the 600-free reclaim
order. probe517 was rebuilt with deliberately queued callouts: kqD 600 past-due
decoys (never closed) keep the worker busy, kqV 60 past-due victims are all
queued, then the helper does `keventD -> keventV -> 50us -> close(kqV) -> 300
bind(120) -> marker`. Run 1510 completed that flow (`hw=1`) but the write still
missed. Run 1511 used the kqueue rearm oracle (`kqO` 60 long timers after
close): `hw=1|oracle=0|maxf=0/0`. That result is **inconclusive**: the rearm only
allocates from the fast bucket, while the 60 victim frees sit in the 125-deep
quarantine until a dump; the oracle cannot see them. The EVFILT reclaim lane is
at a checkpoint: task layout/thunk/oracle and helper/spray execution are proven,
but the allocator dump/CPU order around the 126th bind (or victim tasks running
before the dump) still blocks the write. The operator chose a focused allocator
dump audit. `research/subagent_evfilt_dump_probe.md` **falsified** the 125-deep
prefill model: `cache[1]` is the 125-entry stock (LIFO), `cache[0]` is a
24-entry freelist (dump at 23, moves 7, trigger not in dump, PRNG order). A
60-free close already dumps; the victims reach `cache[1]`. The blocker is
close→bind CPU identity, worker drain, or a stale slide. probe520 used
the audit's shape: KD=450 decoys, KF=24 far-future primers, KV=24 past victims,
B=96 binds; helper `armD -> armF -> armV -> 200us -> closeF -> closeV -> bind96
-> marker`. Run 1512 completed it (`hw=1`) but the write still missed. The
audit notes the worker range-checks `ta_func`, so a stale slide was the leading
confound. Run 1513 re-leaked it: `slide=0x529a0000|ok=1`, unchanged, so the
stale-slide theory is out. probe520 then ran the **forced-dump control**: after
`closeF/closeV`, rearm `kqO` with 24 long timers instead of binding and poll it.
Run 1514 logged `hw=1|oracle=0|maxf=0/0`: even with forced dumps and a fresh
kqueue rearm, the queued victim tasks did not reuse the freed hooks or execute.
**The EVFILT -15 reclaim lane is closed for this session.** The UAF/task
layout/thunk/target/slide/oracle/helper and allocator dump model are proven, but
no shape leaves a queued victim task alive long enough to reclaim. The remaining
carrier ideas (held sendmsg iovec, other-CPU wake) address the carrier, not the
missing stale task. No kernel action has landed. Full detail in
`research/hardware_results.md` (2026-12-05 runs 1443-1514 + audits).

**Notification unit expansion (2026-12-05 re-plan; probe521 staged).** Static
audit `research/subagent_notification_units.md` re-derived the driver:

- `notification%d` cdevsw `0xffffffff81d19820`; attach loop `0x80787388`, ten
  units, softc `0xffffffff83823c00 + n*0x10040`; ring `+0x38..+0x10038`, read/write
  pointers `+0x28/+0x30`, mutex `+8`.
- `make_dev` mode logic: units **1 and 2 = 0600**; all others **0666**. The jail
  exposes **0, 1, 6, 7**, so **6 and 7 are the new 0666 nodes**; unit 1 should
  fail open with EACCES.
- The ring is safe: write caps the record at `0xfffc`, checks free space, wraps
  and split-copies; read returns `EAGAIN`/sleeps when empty and advances by the
  full record. No userland memory-safety bug in the driver.
- The complete 26-call-site scan of `notification_write_from_kernel`
  (`0xffffffff80787100`) shows kernel producers use units 0/2/3/4/9 only. **No
  kernel producer writes 1/6/7.**
- Unit 0 is the known 0xc30 text-notification channel (type `0x64/0x65`, target
  `+0x10`, flags `+0x2c`, body `+0x2d[0x400]`, icon `+0x42d[0x803]`). Probe444
  showed the body is escaped text and the icon is not fetched.

Probe521 is a **drain test**, not a parser fuzz: for units 0 (control), 6, 7,
and 1 (mode control), open `O_RDWR|O_NONBLOCK`, write one benign 0xc30 type-0x65
record with a unique body marker, sleep 2 s, then nonblocking read 0x2000.
`read == -1/errno 35` means a live consumer drained the unit; a positive read
means no consumer. It uses no kernel pointers and changes no kernel state. The
only risk is an out-of-dump consumer parser hang/crash on a benign text record;
crash/reboot is acceptable, bricking is not. `index.html` selects
`payload.probe521.js`; `index.html` is now staged at `POC_ROUNDS=9` for the full
sweep (open/write per unit, two rounds each). Set it back to `1` for a HOLD that
only opens unit 0. The stage boot is proven (run 1518).

**Run 1515 (2026-12-06) did not reach the probe.** A fresh boot
(`keyNonce=0x001004ca`) landed on `toff=0x36c0` and failed the packed graph with
`PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST` before the POC load: no `P521*`
beacon and no GET for `payload.probe521.js`. The browser hung with no crash and
no browser message. `0x36c0` is another K=13 site (unique-match re-plan found
`planIdx=1510`, `delta=-2`), but it was missing from `PLAN_INDEX_BIAS`, so the
graph was built at 1512 and the re-plan could not repair the self-referential
contents. Fix applied offline: `0x36c0: -2` added to `PLAN_INDEX_BIAS` in
`document/en/ps5/src/webkit/arw.js`. Next run: fresh boot, `POC_ROUNDS=9`; a
`0x36c0` boot should now build at 1510 from the start. This is a harness
calibration result, not a notification-consumer result.

**Runs 1516-1517 (2026-12-06)** both landed on `toff=0x3760` and failed the same
way before the POC: `WINNER idx=35`, `CAL_DERIVED branch=dash|idx=1511`,
`STAGE_REPLAN planIdx=1509|delta=-2`, `STAGE_VALIDATE checks=72`, then
`PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST`. No `P521*`, no probe521 GET; the
browser hung with no crash/message. `0x3760` is another K=13 site; `0x3760: -2`
was added to `PLAN_INDEX_BIAS`. Still no notification result.

**Run 1518 (2026-12-06) reached the probe.** Fresh boot
(`keyNonce=0x00100e40`, `toff=0x3760`) passed `PACKED_SELF_READ`,
`STAGE_READY 1`, loaded `payload.probe521.js`, and logged
`P521O0 fd=5|err=0` + `VERDICT 221`. The `0x3760: -2` bias fixed the stage boot.
Only **round 0** (open unit 0) ran because `index.html` is still on the
`POC_ROUNDS=1` HOLD; `boot.js` snapshots `POC_ROUNDS` before `poc_prepare()`, so
the payload's own `globalThis.POC_ROUNDS = 9` does not take effect. No
`P521U0/U6/U7/U1` write/drain beacons yet. The browser hung after the verdict
(no crash, no message), as before. This is a harness/probe-load success, not a
notification-consumer result.

**Probe521 full sweep (runs 1519-1520, 2026-12-06).** Two fresh boots
(`keyNonce=0x00100cde`, `0x00100fe0`) produced the same result:
`U0: rd=-1/re=35` (control live; on-screen `trc check: galb-unito`),
`U6: rd=3120/re=0` (no consumer; unit 6 closed),
`U7: rd=-1/re=35` (**live, silent consumer**), `U1: open=-1/err=13` (0600
confirmed). Unit 7 is the new surface. `probe522` is staged for a unit-7
field/type matrix (`POC_ROUNDS=9`): types 0x65/0x64/0x00/0x66, target 0,
flags 0, and a safe `%p.%p` format-string body. No unit-6 re-probe.

**Probe522 unit-7 matrix (run 1521, 2026-12-06).** Fresh boot
`keyNonce=0x00100ce4`, `VERDICT 224`. All seven shapes drained:
type 0x65/0x64/0x00/0x66, target 0, flags 0, and a `%p.%p` body — every
`P522T<n>` was `w=3120|rd=-1|re=35`. No unit-7 popup/debug message, no `%p`
output visible, no crash/OOM; the browser hung after the verdict. The unit-7
consumer is a **generic silent sink**, not a steerable parser. **Notification
lane closed for this session:** unit 0 = bounded text renderer, unit 6 = no
consumer, unit 7 = silent sink, unit 1 = 0600/EACCES.

**Canvas v2 follow-up (2026-12-06, static).** `research/subagent_canvas_alias_confusion.md`
closes the `fillStyle`/`strokeStyle`/state-stack lane: the CVE gives one live
`CanvasRenderingContext2D` behind two wrappers, and every style write is a
tag-checked 16-byte `CanvasStyle` (`JSCanvasGradient/Pattern::toWrapped` class
checks, tag dispatch, `bad_variant_access` on impossible tags; state-stack
bounds at `restore()`/`realizeSavesLoop`). **But the allocator is not per-type
TZone:** `CanvasRenderingContext2D::create` (RVA `0x1fdd780`) does
`fastMalloc(0x2c8)` and the deleting dtor (`0x1fdda90`) does `fastFree`, landing
in bmalloc class `0x43` (`0x2c1..0x300`). At least 13 sites share that bucket,
including two `0x2c8` URL/Blob factories. This reopens a **context-slot
type-confusion** lane (stale `CanvasRenderingContext2D*` -> foreign vtable /
`m_canvas` at `+0x20`), not a style lane. A follow-up static audit is running
(`research/subagent_canvas_slot_confusion.md`). The public “TZone blocks
cross-type” wording should be corrected to “same size class + separate JSC
heap,” not a per-type guarantee.

**A53MM/A53IO/PFS lead closed (2026-12-06, static).**
`research/subagent_a53_kernel_lead.md` closes the Telegram kernel-tool lead at
the instruction level:

- `dump/a53_kdump8-1360.elf` is a ps5-payload-dev userland payload (`payload.elf`
  via `elfldr`). Its `main` calls `kernel_copyout` (`0x2ec0`) and `dump_range`;
  the compiled-in A53/MP4 DMA library (`a53_context_init`, `a53_read/write`,
  `a53_single_cmd_exchange`, `a53mm_give_direct_mem_to_mapper`) is **uncalled**.
  The demonstrated primitive is a **loader-provided generic kernel R/W**, not an
  A53MM/A53IO/PFS bug.
- `a53mm_open 0x80a32b40` only looks up a pre-existing pid context and returns
  `EAGAIN 0x10`; the only insert `0x80a2eb10` has no caller, no in-image pointer,
  and no relocation — its only reference is the unreferenced CFI thunk
  `0x8046f430`. `a53mmsys` is cap-62; `a53io` is 0600/absent; `/dev/mp4/dump` is
  absent from the jail devfs and authid-gated (`0x4800000000000007` /
  `0x4800000000010003`). WebContent has no a53mm context and no path to create
  one.
- All a53mm/a53io/mp4-dump/authid code is **instruction-identical** between
  14.00 and Oct-27; there is no security delta there. The Telegram
  `vulns_1422_2.md` “addresses” are rodata string offsets (`0x12a341b` is the
  `a53io_trigger_completion_result` string; `0x137ef5a` is `pfs_verify_size`),
  not function RVAs.
- No hardware probe. If we ever land a kernel write, `/dev/mp4/dump` is a
  post-write escalation surface, but it needs **both** the authid patch and a
  devfs-hide bypass — the older “one 8-byte write unlocks it” note is corrected.

**APNG OOB audit (2026-12-06, static).** `research/subagent_apng_oob.md` proves
the `p572.html` APNG frame OOB read is **real on 14.00** — WebKit bug 321753
(“OOB read in APNG with hidden default image”, fixed upstream 2026-09-01,
commit `56c0a88`), present in the pre-fix `WebKit-7616.1.27.211.1` binary:

- `acTL` before `IDAT` hides the default image; `fcTL` after `IDAT` is a 1×1
  frame in a 512×1 canvas and passes the geometry check at RVA
  `0x106c2ff..0x106c462`.
- `processingStart` (RVA `0x106c610`) builds the sub-stream IHDR from the
  `fcTL` width/height (`0x106c6e0`/`0x106c6e4`), so the libpng row is 1 pixel.
- `rowAvailable` (RVA `0x106cc30`) uses the **canvas** width `[this+0x64]` as
  the write-loop bound (`0x106cfce`), with no `png_get_image_width` clamp. It
  reads 512 (or 64) pixels from a 1-pixel row into the full-size frame buffer.
  The `getImageData` read is in-bounds; the OOB is the native decoder row read.
- RGBA (p572) premultiplies and is lossy; **RGB (colour type 2) is exact**:
  the no-alpha path at RVA `0x106d1b0` forces `0xFF` alpha and stores the RGB
  bytes verbatim. `p572`’s pointer heuristics (`hi32==0`) are wrong for PS5
  addresses.
- No write primitive; the LCMS `cmsDoTransform` write is not compiled in this
  build. This is a WebContent heap OOB read / potential addrof after grooming,
  not a kernel primitive.

A minimal **RGB 64×1** probe is staged at
`document/en/ps5/probe_apng_rgb.html`; `index.html` has
`window.APNG_PROBE = true`, so the next Guide load redirects to it instead of
the base chain. Set `APNG_PROBE=false` to return to `main.js`.

**Run 1522: the APNG probe succeeded.** `P0=ff0000`, `NZ=83`, `UNIQ=34`; the
192-byte RGB result contains real 64-bit pointer-like values at offsets
`0x20/0x80/0x88/0x90/0x98` (`0x0000000800005100`,
`0x0000000880b27820` twice, `0x0000000806972398`, `0x000000080689bcf0`). The
`0xafafafaf` runs are WebKit poison/fill. This is an exact, JS-visible
**WebContent heap/module leak** — no kernel pointer, no write. No crash/OOM;
the Guide showed the green result text.

**Run 1523 (fresh-boot repeat): stable layout, ASLR-shifted pointers.** Same
`P0/NZ/UNIQ`, identical first 64 bytes. The `0x80/0x88` self pointer shifted
by `-0xA2C000` (`0x880b27820` -> `0x8800fb820`); the `0x90/0x98` code-like
pair shifted by `+0x2A3B8000` (`0x806972398/0x80689bcf0` ->
`0x830d2a398/0x830c53cf0`). The code-pair delta is **stable at `0xD66A8`**;
the two regions shift differently, so they are different address spaces. The
leak is a **stable relative heap/module leak**; absolute addresses are ASLR-
randomized. Next static task: identify the leaked object/vtable from the
`0xD66A8` code pair and the surrounding layout, then build the known-pointer
grooming validation. Do not treat the absolute values as a stable addrof yet.

**APNG leak object identified (static, 2026-12-06).**
`research/subagent_apng_leak_object.md`: the leaked structure is a
**freed/nuked JSC `ExecutableBase`-derived cell**, not a WebKit module vtable:

- leak `+0x78` = nuked JSCell header (`StructureID 0x47`, nuked bit,
  `CellType`);
- `+0x80`/`+0x88` = identical `RefPtr<JITCode>` (`m_jitCodeForCall` and
  `m_jitCodeForConstruct` share one `JITCode`);
- `+0x90`/`+0x98` = `m_jitCodeForCallWithArityCheck` /
  `m_jitCodeForConstructWithArityCheck` — **JIT entry points**, not module
  text. The stable `0xD66A8` delta is the call/construct entry offset inside
  one JITCode.
- The module `DT_RELA`/raw-data scan found **no** adjacent pointer pair with
  delta `0xD66A8`; the `0x80` and `0x90` regions shift with different ASLR
  deltas (JSC heap vs JIT executable memory). The `0x20` constant
  `0x0000000800005100` is a valid JSCell header (`StructureID 0x5100`), not a
  size/tagged pointer.

**Addrof consequence:** this is a stale JSC heap/JIT pointer leak and a
heap-grooming oracle, not a direct addrof of a live JS object and not a
WebKit module-base leak.

**ExecutableBase follow-up (static, 2026-12-06).**
`research/subagent_apng_leak_executable.md`:

- No standalone `ExecutableBase` (0x28) is ever allocated. Concrete sizes:
  `NativeExecutable` 0x50, `ScriptExecutable` 0x48, `FunctionExecutable`
  0x80, `ProgramExecutable` 0x68, `EvalExecutable` 0x70,
  `ModuleProgramExecutable` 0x70. The leaked cell is a freed concrete
  subclass, most plausibly `NativeExecutable` or `FunctionExecutable`.
- `0xD66A8` cannot be a legitimate call/construct delta inside one JITCode:
  `entrypointFor` selects the JITCode by kind, `addressForCall` only takes
  arity, and identical JITCode refs give identical entry points. The leak’s
  `+0x08 == +0x10` with `+0x18 != +0x20` is stale/partially overwritten data;
  the delta requires two different JITCode objects.
- JS-reachable live placement is plausible but not deterministic:
  `new Function`/`eval` allocate `FunctionExecutable`/`ProgramExecutable`/
  `EvalExecutable`; `bind` reuses a VM-cached `NativeExecutable`. The
  over-read window is adjacent to a freed JSC IsoHeap page next to libpng’s
  `big_row_buf`; JS cannot control whether a spray reclaims that page before
  the decode.

**Run 1524: grooming validation failed; APNG addrof lane closed.** The
`probe_apng_groom.html` page sprayed 512 `new Function` bodies with a unique
`GALB_MARKER_...0x123456789ABCDEF0` source string, forced JIT, and decoded the
same 64×1 RGB APNG. Result: `P0=ff0000`, `NZ=89`, `UNIQ=26`,
`MARKER=a-1/h-1/b-1/B-1` (no marker), and `HDR` still starts with the nuked
`0x47` JSCell header. The stale `ExecutableBase`-like payload is still there:
identical `0x80/0x88` JITCode refs and `0x90/0x98` entry points with the
`0xD66A8` delta, ASLR-shifted. The spray changed some unrelated heap bytes but
did **not** reclaim the freed JSC IsoHeap page adjacent to libpng’s
`big_row_buf`.

The APNG RGB OOB is real, exact, and stable, but the over-read window is a
freed JSC IsoHeap page that a JS spray does not reclaim deterministically. The
leak remains a stale JSC heap/JIT pointer leak and a heap-grooming oracle, not
a live-object addrof. Do not spend more boots on the same spray without a new
allocator/page-adjacency argument.

**Telegram 14.22 WebKit testkit review (2026-12-05, static only).** Reviewed
`research/Telegram Dump/`; full note in `research/telegram_dump_review.md`.

- **v1 (original nested testkit) is a bogus trigger**: `createImageData(46341,
  46341)`, catch, then a deliberate `while(true)` OOM loop. The 14.00 `ImageData`
  area check at `libSceNKWebKit.sprx` RVA `0x1ea3a30` (file `0x1ea7a30`)
  computes `abs(width)*abs(height)` with a 32-bit `mul`, checks the high half,
  and compares against `0x10000000`; `46341² = 0x80001219` is rejected with
  `"Canvas area exceeds the maximum limit"` before allocating. The v1 files are
  also packaged as `cat << 'EOF'` heredocs, not runnable HTML/Python.
- **v2 (new root `payload.html` / `Testkit_v2.0.tar.gz`) is real
  CVE-2026-43720**, a Canvas `getContext` re-entrancy UAF. The `desynchronized`
  dictionary getter re-enters `getContext('2d')`; the outer `createContext2d`
  overwrites `m_context`, destroying the inner context while its JS wrapper is
  alive. Public on-device research (`ZigZagBoi1/PS5-14.10-Research` issue #97)
  confirms it deterministically on **14.00** (7/7 runs) and 14.10 (2/2), and
  verifies same-type `CanvasRenderingContext2D` alias read/write
  (`lineWidth`/`globalAlpha`/transforms). TZone blocks all cross-type sprays;
  the public write-up explicitly calls it "not memory corruption... a duplicate
  handle to a live object, not a type confusion." The Telegram README's
  "Userland Read/Write" is overstated. The v3 `Testkit_Final_SAN.zip`
  `payload_v3_oracle.html` is a different, weakened/decoy oracle (save +
  ArrayBuffer + `globalAlpha`), not the CVE.
- **Utility:** a second deterministic WebContent UAF and a same-type Canvas
  alias. The unresolved high-value question is whether the alias can corrupt
  `fillStyle`/`strokeStyle` (or the context state stack) into a pointer/type
  confusion; that is a static audit of `dump/libSceNKWebKit.sprx` first. It is
  **not** a kernel primitive and does not solve W^X; our CSSFontFace chain
  already gives native ROP + arbitrary syscalls.
- **Kernel side remains the bigger lead:** `log_3_kdump4/7.txt` and
  `log_fpkgfix.txt` are output from a 14.22/Oct-27 kernel read/write tool
  (`a53_kdump*`, `a53_fpkgfix`) that walks `allproc`, reads via the direct map,
  and attempts a 2-byte `SceShellCore` patch. No exploit source/entry primitive
  is included; `log_fpkgfix` aborted because the target page was not resident.
- The Oct-27 image the logs refer to is **byte-identical to our
  `dump/kernel.elf` / `dump/kernel_1422.elf`** (md5
  `d68c45f39851741129afefe4bae15189`). The accompanying notes point at
  `a53io`, `pfs_verify`, `a53mm_privilege_mode_c1`, and A53MM page tables /
  VMMCALL/TMR. `/dev/a53mm` is still context-gated for WebContent and
  `/dev/a53mmsys` is cap-62-gated, so this is a **static audit lead**, not a
  drop-in WebContent exploit.
- **Version rule:** 14.22 material is not automatically valid on 14.00. The v1
  testkit is a counterexample (14.00 has the area check); the v2 CVE is the
  opposite case (publicly confirmed on 14.00). Diff the actual code before
  assuming either way.
- **2026-12-06 additions:** `hypervisor_14.22.elf` is the **hypervisor**, not the
  kernel (the 14.22 kernel is the 47.6 MB image already local as
  `dump/kernel.elf` / `kernel_1422.elf`). `p572.html` is an APNG frame OOB
  read/capability survey — a new static-audit candidate, not a proven
  primitive. `payload_v3_length_corruption.html` / `Testkit_Final.zip` are not
  real: no `desynchronized` re-entry, no second context, no ArrayBuffer length
  write; `server_final.py` even has a placeholder certificate/private key. The
  "full bidirectional R/W" claim is unsupported; v2 CVE-2026-43720 remains a
  same-type Canvas alias only. The added `kernelkatio.jpg` screenshot shows the
  v2 oracle on a 14.22 UA (`same=false`, `spray[10]`, `WRITE-OK`/`REVERSE-OK`),
  i.e. Canvas-property cross-writes, not arbitrary memory R/W.

**UIProcess IPC (delivery proven; parked for a handler bug).** WebContent has a
live SOCK_STREAM socketpair to the UIProcess (`getpeername` fds 3/6;
getsockopt SO_TYPE=1). The live `WebPage` chain is
`base=targets.ap-0x3145ab0`, `WP=*(base+0x336e268)`, `conn=*(WP+0x20)`,
`map=*(WP+0x78)`, pageID key + WebPage* (vt `base+0x31bc320`). 0x70b190 builds a
real encoder and 0x70b210 enqueues + wakes it; truth for probe464 is
`enc=0x1000...` (S) and `send=0` (normal bit32 wake path), and probe466 showed
`*(u64*)S==0` after the send. So arbitrary WebPageProxy messages are actually
delivered. `0x9a1 LaunchOpenGLServerProcess` is a silent no-op (GL server
already up). The remaining UIProcess route is a handler memory-safety bug
(`SetCursor 0xf8`, find-match 0xb6, text indicator 0x106, `WrapCryptoKey 0x50c`,
`HandleSynchronousMessage 0x9a0`), not delivery.

**GPU vmid1 PT pivot (historical; closed operationally below).** The context-1 identity blocker is
only that a user IB is fetched in vmid1, whose PT base (0x28ed) is 5/empty.
vmid0's PT base is known (0x64de0005). probe467 writes a 6-dword COPY_DATA IB
to the vmid0-mapped scratch 0xf800144000 via WRITE_DATA dst_sel=2, verifies a
sentinel by TC read, then as the **last frame** sets 0x28ed=0x64de0005 and
submits the IB via 0xc0108102 with ib_rec={0xc0023f00,0xf800144000,6}. If the
oracle 0x226e becomes the sentinel 0x12345678, vmid1 shares vmid0's translations
and the identity read is bootstrapped. Risk: the PT change wedges/latches the
CP (probe300/301), so the submit may fault (browser crash).

**GPU vmid1 bootstrap (CLOSED operationally).** The frame path is vmid0
(probe490: a frame COPY of 0x08000000 faulted the console). The user IB is
fetched in vmid1 (probe487: without the SET the renderer crashed). vmid1's
context VA window is empty (probe492: start=end=0), so the PT base alone maps
nothing. SET_CONFIG_REG to the window does not take effect (probe494/496/497/498);
the COPY_DATA memory->register bypass does reach vmid1 (probe499 crashes the
renderer after the submit, probe458 signature) but the mapping is not a valid
clone of vmid0. The remaining unknowns are the PT-base high word 0x28ee, the
window start 0x290d/0x290e, and the end units 0x292d/0x292e. This is a
register-value problem, not a missing primitive. Probe500 read vmid0's exact
window end (0x0fbfffff) and probe501 cloned it with the COPY bypass; the IB
still did not execute and the renderer crashed asynchronously (probe458
signature). The delayed crash shows the vmid1 context changes, but the pre-clone
scratch write and the post-clone fetch resolve the same VA to different physical
pages. Without a vmid0-side write primitive (or a VA whose pre/post PTE PAs
match), the user IB cannot be bootstrapped and the context-1 physical read is
unreachable. GPU lane operationally closed on 14.00.

**UIProcess IPC (delivery proven).** Arbitrary WebPageProxy messages are built
(0x70b190) and delivered (0x70b210 enqueues + wakes; *(u64*)S==0). The sockets
are SOCK_STREAM fds 3/6. The remaining route is a UIProcess handler bug.

**Notification cross-process injection (parked).** `/dev/notification0` is 0666
with a static 64 KiB ring; the kernel checks only the length and copies
`[u32 len][payload]`. Unit 0 is both kernel-produced (0xc30, type 0x64/0x65) and
jail-reachable, so a uid-1 writer can spoof a system notification for the
out-of-dump SceShellUI/logger consumer. The consumer must validate
type/target/flags/body(0x400)/icon URI(0x803); that parser is the surface.
probe442: write a benign 0xc30 record, sleep, nonblocking read. Read returns the
record -> no live consumer; EAGAIN -> a privileged reader drained it and the
injection surface is open. Follow-ups: field matrix, format-string/missing-NUL
body, cxml path traversal, http icon fetch (SSRF/image parser).

**Closed this session:** EVFILT hook content (malloc quarantine), AIO/evf (no
free-while-use), dce ring/ctx, HMD (device-only), CVE-2026-49418 (MS_INVALIDATE
rejected), mp3 (app-gated), dmem (DoS/gated), GC (CP GMC filter), GIC/SBL
(read-only Discid), UMA user-content (disjoint), IOMMU/VMMCALL (kernel-internal,
dmem hc14 gated). Do not re-run those without a new primitive.

**2026-12-06 Project Lead decision: reopen EVFILT -15 with a single-kevent
free+realloc oracle.** EVFILT remains the only confirmed kernel UAF with a
CFI-valid `write32` thunk. The previous failures were not the task layout or
thunk; they were the free→realloc window (separate `close()`/`bind()` syscalls,
per-CPU cache, worker drain). New shape: one `kevent(kqV, changelist, ...)`
processes `EV_DELETE` for the victim knotes and `EV_ADD` for new far-future
timers in the **same syscall/thread/CPU**, so the freed hooks are immediately
reallocated as new hooks. If a queued stale victim task survives the delete, it
reads the new hooks’ legitimate `ta_func`/`ta_context` and activates the new
knotes — a clean, safe oracle that proves task survival **and** hook reuse
before any exploit carrier. Static audit is running
(`research/subagent_evfilt_single_kevent.md`): changelist ordering, delete/add
paths, per-CPU allocator reuse, and sleep/migration. No hardware until it
confirms the shape. If it fails, EVFILT closes with a precise reason and the
next static fallback is the Canvas `0x2d8` helper. APNG addrof is closed;
A53MM, notification, UIProcess and the old EVFILT timing sweeps remain closed.
`index.html` is reset to the base chain (`APNG_PROBE=false`).

**EVFILT single-kevent audit result (2026-12-06).**
`research/subagent_evfilt_single_kevent.md` confirms the shape mechanically, with
two load-bearing corrections:

- `sys_kevent 0x8051b830` walks the changelist in **array order**, in batches
  of 8 (`0x8051bb27/0x8051bb42`), one `kqueue_register` per entry. Deletes first,
  then adds, are processed sequentially in one syscall. With `nevents==0`, the
  first erroring change aborts and discards the tail; every victim ident must
  exist and no entry may set `EV_RECEIPT`.
- **Allocator:** a freed hook goes to the Sony 23/17 freelist (`cache[0]`);
  `malloc` pops the 125-entry LIFO alloc bucket (`cache[1]`). Reuse happens via
  7-item dumps and is reliable for `24 ≲ K ≲ 96`; `K ≥ ~130` overflows
  `cache[1]` and the slow path strands the tail. With `K=48`, ~41–48 of 48
  hooks recycle.
- **Safety:** `EV_DISABLE` on the victims is **mandatory**. An enabled missed
  victim task can re-queue the freed detached knote; `kqueue_scan`'s
  `EV_ONESHOT` branch then calls `knote_drop` on `kn_fop == NULL` — a panic.
  `EV_DISABLE` makes missed tasks inert (`0x8051f980`’s `test al,6`).
- The oracle is slide-independent: a stale task on a reclaimed hook reads the
  new hook’s legitimate `ta_func=0x80472120`/`ta_context=new knote`, sets
  `KN_ACTIVE`, and a nonblocking `kevent(kqV, ..., tsZero)` returns it. The
  primer’s 99 s deadline guarantees its own callout cannot fire first.
- Prior `kqO` rearm failures are explained: the first non-fd `EV_ADD` on a fresh
  kqueue runs `kqueue_expand → hashinit(64, M_KQUEUE, M_WAITOK)` → a
  `malloc(0x200)` between the frees and the first hook malloc. Adding on
  `kqV` avoids that; its hash is already warmed by the victim arm.

**Probe523 staged:** `payload.probe523.js`, `POC_ROUNDS=5`, KV=48
`EV_DISABLE` victims, 200 µs settle, one helper `kevent(kqV, [48 deletes;
48 far-future adds])`, then nonblocking polls of `kqV`. Success = `hw=1` and
`countA` ≥ ~20 with idents `0x9000..0x902f`; weak 1–8 = alias-dominated; 0 =
inconclusive (timing/dumps), not a closure. `probe524` is the follow-up write
shape (same helper, deletes + `bind(120)` ×192, scored by `poll(0x401)` EINVAL)
only if the oracle behaves.

**Run 1525 OOMed before the helper:** KD=900 made `decCh` 0x7080 and round 1
hit `POC_ERR round=1|stage heap exhausted` (`helper=-2`; `P523A hw=-1|
countA=0|diag=0`). Not an oracle result.

**Run 1526 (KD=450) reached the oracle but returned count=0.** `hw=1`,
`helper=0`, `diag=0` (the whole 96-change kevent processed cleanly), but
`countA=0` and `countB=0`: no primer knote activated. Per the audit this is
**inconclusive**, not a closure: either the worker drained the 48 disabled
victims before the single kevent (KD=450 backlog too short / 200 µs settle) or
the 48 frees did not feed the adds through `cache[1]` in this heap state. No
crash, no browser message; browser hung after the verdict.

Tuning applied offline: **KD=900**, settle **100 µs**, helper stack **0x2000**
(the chain is short; the smaller stack frees the stage budget for the larger
decoy array). The single-kevent shape is unchanged. Next run: fresh boot,
`POC_ROUNDS=5`; if count is still 0, try the parallel-armer variant or close
EVFILT with the exact reason.

---

## 5. Key addresses and primitives (carry-forward)

- Kernel text VA `0xffffffff80210000`; file offset = VA − base + `0x10000`.
- EVFILT -15: attach `0x8051f790`, detach `0x8051f8c0`, timer schedule
  `0x80cecc50`, `kqueue_close` `0x8051d5c0`; worker `0x806f3860`; callout is
  `malloc(0x68)` and holds the task at +0x48 (`next` uninitialized by attach,
  `ta_pending` +0x50, `ta_func` +0x58, `ta_context` +0x60). Timespec is 128-bit
  `{u64 sec, u64 frac=2^64*seconds}` with a 100 µs clamp (`2^64/10000`).
- CFI reporter `0x806582d0` ends in `ud2`; thunk table range
  `0x804720d0..0x80472928`. `0x80472868` = `write32(rdi,esi)`;
  `0x80472120` = legitimate expiry thunk.
- `malloc` `0x80e314c0`, `free` `0x80e31770`; zone 128 accepts ~63–126 bytes
  (exact 128 → zone 256). Allocator correction below: per-CPU freelist 4–24,
  125-entry buckets, PRNG spill; `mti_zone` is always 0 (size-class only).
- RTM leak: slide = `reply+0x170 - 0xffffffff83b5c310`; cross-check
  `reply+0x180` (unslid `0xffffffff80d08650`).
- GC: vmid-0 ring `0xf800044000`; `WRITE_DATA {0xc0033700, ctrl=0x200,
  addr_lo, addr_hi, value}`; `COPY_DATA src_sel=2` (TC/L2); GMC `0x2987` =
  `0x1d59`.
- AIO: `aio_submit_cmd` 669 handler `0x805ba970`; `free_queue_entry`
  `0x805bc7c0`; aiod `0x805bd3b0`; qe/reqhdr `malloc(0x58)` zone 128.
- cap62 predicate `0x80810f20`; `is_in_sandbox`/cred checks as in
  `research/`.
- GIC: `/dev/gic` 0666; ioctl `0xc0104701` handler `0x80cdd680`; RPC chain
  `0x8076f4f0 -> 0x8076c9cd -> 0x807acf10 -> 0x809bec10`; arg
  `{u64 buf; u32 op; u32 rc}`; 0x470-byte request; cap62 only sets the
  `0x10000` flag and is never branched on. Response `02 00 02 00` +
  `NPXS40087` + 0x30 bytes.
- Allocator correction: `malloc_type_init 0x80e31a30` writes
  `byte [ks_handle+8]=0`; zone is size-class only. Free uses the slab's zone
  (`[slab->keg+0x50]`), ignores the caller type. Per-CPU freelist is 4/8/16/24,
  buckets are 125-deep and linked globally LIFO; spill victims are PRNG-chosen.

---

## 6. Next steps

**EVFILT -15 CLOSED FOR GOOD (2026-12-06, runs 1526/1527/1528).** Three clean
`hw=1|countA=0|diag=0` results under three shapes: KD=450/200 µs, KD=900/100 µs,
and KD=450 + D=250 `cache[1]` drain. The single 96-change `kevent` processed
every delete and add cleanly each time, yet no primer knote activated. The
drain was the last untested allocator explanation, so both halves are now
falsified in this regime: the freed hooks are not the blocker (malloc/free use
the same type `0x81cdb4b0`, verified at attach `0x8051f824` / detach
`0x8051f92e`), and the expiry target is one global taskqueue
(`0xffffffff83783970` → `taskqueue_enqueue 0x806f3410`). The remaining cause is
the worker draining the victim tasks before the single `kevent`; no
WebContent-reachable worker-hold exists. Do not rerun any EVFILT shape without
a genuinely new taskqueue/worker-hold mechanism. Proven assets retained: the
UAF, task layout, `0x80472868` write32 thunk, `maxfilesperproc` target,
`EV_DISABLE` safety rule, changelist ordering, and the 23/17 vs 125-entry
allocator model.

**Canvas `0x2d8` lane CLOSED (2026-12-06, static audit
`research/subagent_canvas_0x2d8_helper.md`, instructions re-verified against
`dump/libSceNKWebKit.sprx`).** The prior "0x2d8 helper preserves `+0x70/+0x7c`"
premise is **false**:

- The `0x2d8` object is **`WebCore::RenderGrid`** (vtable `0x31ed5a0`,
  `renderName` slot `0x26016d0`); the factory `0x25ae300` switches on
  `[style+8] & 0x1f`, tags 19/20 → `mov edi,0x2d8` @ `0x25ae408` → ctor
  `0x25ef890`.
- The ctor's `0x38`-byte move `0x278d4e0` copies `RenderStyle+0x00..0x30` into
  `obj+0x50..0x88`, so **`obj+0x70 = style+0x20`** and **`obj+0x78 =
  style+0x28`, `obj+0x7c = high32(style+0x28)`**. The stale `self+0x80`/`1`
  never survives.
- `getTransform` (`0x1fe6f70`) therefore computes
  `[obj+0x70] + 0x70 + (N-1)*0x1c0` with `N = [obj+0x7c]`; `N==0` → `int3`,
  otherwise a style-derived wild address (fault/untargeted read). Not
  arbitrary, not controlled.
- Earlier blocker: generated canvas bindings vtable-gate the wrapped object and
  `ud2` on a foreign vtable (`getTransform` `0x11ad5f7..ud2 @ 0x11ad741`;
  `getContextAttributes` `0x11932a6..ud2 @ 0x11933ab`). The old "safe
  `getContextAttributes` discriminator" is invalid.

No safe oracle exists; canvas is closed for reads/leaks. Only a SIGILL/null
fault is observable, which is not useful.

**`d_kqfilter` `kn_hook` lane CLOSED (2026-12-06, static audit
`research/subagent_dkqfilter_kn_hook.md`, load-bearing instructions
re-verified in `dump/kernel_1400/kernel_1400.elf`).** No 14.00 cdevsw entry
satisfies WebContent-openable + free/invalidate-while-knote-live + attacker
offset. Two structural facts close it:

- `kqueue_register` gives the knote an owned file reference:
  `0xffffffff8051ad5b` loads the `fget` result (`[rbp-0x48]`),
  `0xffffffff8051ad66` stores it at `[kn+0x60]`; the error path at
  `0xffffffff8051ae16` does `mov rax,[r12+0x60]`, `lock xadd [rax+0x28],-1`,
  then `fdrop`. A user `close(fd)` drops only the fd's reference, so
  `d_close`/the `cdevpriv` destructor cannot run while the knote lives.
- Every per-open `cdevpriv` filter (`luke`, `auditpipe`, `bt`, `usbdev`, and
  the corrected `hmd2_reloc/track/leddet/image/gen_data/slam_trace`) shares
  that file lifetime; a second fd gets a different `cdevpriv`. Every
  per-unit/global filter (`zlib`, `deci5_tty_out`, `deci5_tty_in` READ,
  `mp4_dump_*`, `pass`, `tty`, `hmd_cmd`, `mbus*`, `devctl`, `log`, `ctrlp`,
  `pltauth*`) points `kn_hook` at static BSS that `d_close` never frees.
- Closest reachable shape is `deci5_tty_in` EVFILT_WRITE
  (`/dev/deci_stdin`, 0666 read): `f_event 0xffffffff808a20a0` loads
  `r15=[kn+0x70]`, locks `[r15+0x30]`, and does `rdi=[r15+8]` → helper
  `0xffffffff80a27500` (a `mov eax,[rdi]; ret` u32 load) — fixed offsets, no
  free, no attacker pointer. Close `0xffffffff808a1970` marks the per-pid slot
  free but does not clear `+8` or free the slot. It is a stale-state/panic
  surface, not a primitive. The prior "`devctl` stores kn_hook" claim is
  unsupported (its f_event is global).
- Residual (explicitly INFERRED, not observed): a
  `devfs_destroy_cdevpriv` path reachable while a file ref survives. No such
  WebContent ioctl/close was found; do not spend a boot on the §5.2
  confirmation oracle, which has no path to a primitive.

**`shm_open`/`shm_unlink` length-wrap lane CLOSED (2026-12-06, static audit
`research/subagent_shm_prefix_reachability.md`, verified here).** The wrap is
not reachable from WebContent:

- `*(cred+0x30)+0x220` is the jail/prison `pr_path`, an inline `char[0x400]`:
  `0x80e13530..40` copies it with size `0x400`, then `0x80e13549..55` copies the
  next field `+0x620` (`pr_hostname`) with size `0x100`. Field extent
  `0x220..0x61f`.
- `prison0->pr_path` is statically `"/"` at `0xffffffff82e37200`; the compare at
  `0x80a1c1ac` is against `"/"` (string at `0xffffffff814df4ef`), and the
  empty/equal branch `0x80a1c24f` sets `len=0`, skipping the vulnerable
  `strlcpy`. `copyinstr` is then bounded to `0x400`.
- No dynamic prison exists (no `malloc(...,M_PRISON,...)` / `uma_zcreate("prison")`),
  and the only `cred+0x30` writers (`crcopy 0x804b32e0`, fork/clone
  `0x80e26474/0x80e2673f`) set/inherit `prison0`. Max reachable prefix length
  is 1.

**AIO process-exit teardown lane CLOSED as a deterministic primitive
(2026-12-06, `research/subagent_aio_completion_uaf.md`, verified here).** The
§6.1 obligation is disproved: the completion direction **never carries the
qe/hdr**:

- Submit passes only the `struct file` and an 8-byte token:
  `0x805bc6fb esi=0x80089169`, `0x805bc703 rdx=&local_50`,
  `0x805bc70a call r9` (`fo_ioctl`).
- Completion is AIO-initiated **polling of the same file**:
  `0x805bf225 call r15` = `fo_ioctl(file, 0x8004916b, &local_3c, cred, td)`
  inside `0x805bf120`, whose only callers are `0x805bc880` and the aiod.
- The `qe`/`hdr` loads the parent report found (`0x805bda30`, `0x805be1da`,
  `0x805be205/09/10`) are the aiod's own finalize, reached only through the
  engine queues under the per-mode mtx (`0x805bd565..805bd9d1`). The finalize
  **does** unlink the qe (`0x805bd974..0x805bd99c`, verified), so the normal
  path is safe.
- Ordering: `fdescfree` invokes the AIO `process_exit` drain at `0x80e0fced`
  (handler `0x805be8e0`, waits on `engine+0x4c0/+0x538`) **before**
  `process_exit_fd_closed` at `0x80e0fe77`; pass 1's unlink (`0x805bcac0`)
  takes the same per-mode lock (`0x805bcaf2`), and `target_aio_procs` makes the
  worker skip state-1 qes (`0x805bd623`).
- qe is `malloc(0x58)` (88 B, zone 128), not 0x78.

Residual, **race-only, not pursued**: pass 1 reads `qe->0x38` unlocked
(`0x805bd00b`/`0x805bd073`), so if the worker's `state 2→3` (`0x805be209`)
lands between that read and the `0x805bcac0` lock, the unlink can be refused
while pass 2 frees — a narrow window, and the owner is terminal
(sys_exit/sigexit/kthread_exit/exec-failure; no per-`close()` path), so no
userspace reclamer fits. Do not spend boots on it without a way to widen the
window.

**Kernel R/W campaign (2026-12-06, operator directive: do not stop until
R/W).** Method change: drive the hunt from oracles and data, not one handler at
a time. Six parallel read-only audits launched, each with a named deliverable:

1. `research/subagent_diff_bughunt.md` — **DONE, one new privilege-gate bypass.**
   Set rebuilt: 307 fuzzy pairs → 218 regalloc noise, 9 literal/offset-only, 80
   real mnemonic changes; 96 non-fuzzy, 35 VT-recovered, 61 unmatched (only real
   removal `dsp_oss_syncstart`). Best new WebContent-reachable candidate:
   `sys_netgetsockinfo 102` (`0x80aa4f40`) skips the `ucred` bit-62 test when
   flag bit `0x10000` is set (`0x80aa4fb3 bextr ecx,r8d,0x110` / `0x80aa4fba
   jne`); 14.22 replaces it with the narrow mask `0x7ffcef9c` (`0x80aa6637`).
   Primitive: unprivileged disclosure of the gated socket record — flag `0x2`
   copies raw `0x20` bytes from `socket+0x4c0` (`0x80aa5a65`), flag `0x20` walks
   the global epoll list. Info leak only (KASLR-grade if that block holds
   pointers). Second: `ajmBatchWait 0x8081b320` copies an uninit 0x20-byte stack
   buffer to user (14.22 adds `memset` at `0x8081bb82`), but no WebContent path.
   Third: `netcontrol 0x10000002` adds two NULL checks → DoS only. No new
   attacker-controlled kernel corruption primitive.
2. `research/subagent_taskq_hold.md` — **DONE, a real hold candidate:
   EVFILT -12.** Sysfilt entry 11 (`0xffffffff81cd9980` → fops
   `0xffffffff81cd9ba8`, attach `0x8051f480`) watches a 16 KiB user page,
   stores a direct-map pointer at node+0x18, and inserts a `0x20` node into the
   global TAILQ `0xffffffff830a9260` (insert `0x8051f575..583`). Its HPET
   callback `0x8051d330` enqueues the static task `0xffffffff830a92b0` onto
   `SceFastTaskq` (`0x8051d334 mov rdi,[0x83783970]` / `0x8051d343 jmp
   taskqueue_enqueue`). The task body `0x8051d230` walks every node, takes
   `kq+0x18`, and calls `knote_activate` (`0x8051d2de..307`) — re-verified.
   `SceFastTaskq` is created once at `0x806f4910`, scheduled via `swi_sched`
   (`0x806f4700 → 0x8098d920`) and drained by the single handler
   `0x806f4980 → 0x806f37f0 → 0x806f3860`. Caveat: it is a **software
   interrupt**, so the walk blocks one CPU/handler for the hold duration; the
   report's shape uses a `-12` sentinel plus 3 helper threads to tolerate the
   SWI preempting one helper. No independent taskqueue bug
   (`ta_pending`/insert/dequeue/busy-list all check out); affinity syscalls are
   no-ops from WebContent. This is the alternate route to the **proven EVFILT
   -15 write32** if the AIO sibling gate fails.
3. `research/subagent_taint_sweep.md` — **DONE, negative.** Swept 799 functions
   from 624 decompiled syscalls: 2,196 sink sites, 429 with tainted dangerous
   arguments, 47 direct-handler candidates; all are bound-checked,
   credential-gated, privileged, or already closed. Best residual (not new):
   `budget_get` 570 object path lacks the `min(count,14)` clamp the BSS path has
   (`0x807b0010…`), so a 15-entry budget object would write past
   `auStack_180[14]` into the canary; `budget_create` 568 clamps `count < 0xf`
   at `0x807af5d4`, so it is latent. The unmeasured fact is the `cred+0x60`
   bit-62 gate: 11 variable-sink handlers sit behind `FUN_80810f20`. Syscall-side
   taint is not the bug.
4. `research/subagent_post1400_advisories.md` — **DONE, one new bug but
   state-confusion only.** Best candidate CVE-2026-127762 / SA-26:102:
   `solisten_proto_check 0xffffffff80710c80` tests `[so+0x10] & 0x0e`, missing
   `SS_ISDISCONNECTED (0x80)`; the fix (2026-12-02) uses `0x8e`. Reachable via
   `listen 106 → solisten 0x80710c10 → TCP pru_listen 0x80ae75b0` (IPv4; inet6
   `0x80ae8c60`), check at `0x80ae763a`; deterministic double `shutdown(SHUT_WR)`
   → FIN_WAIT_2 → `listen`. On 14.00 the FreeBSD-11 `struct socket` layout
   (`so_comp +0x48`, `so_qlimit +0x70`) makes the advisory's socket-union
   corruption sink absent; it is state confusion only. Retained chain bug:
   CVE-2026-127748 page-cache write (`0xffffffff809eb210`).
5. `research/subagent_dev_mmap_phys.md` — every reachable cdevsw `d_mmap`:
   missing `foff`/`size` validation that lets a user mapping reach physical/
   device memory (the explicitly unclosed step in `subagent_vm_mmap.md`).
6. `research/subagent_aio_exit_unlink.md` — **DONE, (a) deterministic
   dangling-list UAF.** `qe+0x04` is a per-mode monotonic sequence from
   `engine+mode*4+0x1d0` (zeroed at init `0x805bbeb1`); submit stores the **old**
   value at `0x805bc5c1` and inserts the qe into the A queue
   (`engine+mode*0x10+0x40`, tail at `+0x48`, insert `0x805bc609..619`). The first
   qe in a fresh mode therefore has `qe+4 = 0` **while on A**. The unlink helper
   `805bcac0` treats `qe+4 == 0` as "on B" (`engine+mode*0x10+0x80`) and searches
   only B (`0x805bcaf7/afc`), so it returns 3 without unlinking. Exit pass 2
   frees the qe unconditionally (`0x805bd0df/0x805bd202`) and never decrements
   `engine+mode*4+0x1c0`, so the aiod gate `0x805bd56d` stays open and
   `0x805bd58f → 0x805bd5d1` dereferences the freed qe. `qe[1..n-1]` are
   nonzero and are unlinked correctly; `+0x80` is an overflow list, not
   in-flight. Trigger: first `aio_submit_cmd` (669) in a fresh mode, keep it
   state 1 (block the aiod with mode-1 reads), exit; reclaim the 0x58/zone-128
   qe from a sibling same-appid process and wake the aiod (cv `0x8370f2f0`).
   The aiod's state-1 target-proc skip is at `0x805bd5ea..623`; the drain
   inserts at `0x805be961..997`. Reclaim with a controlled qe gives
   `[qe+0x18]→common→proc`, `[qe+0x20]→hdr` (lock/dec), `[qe+0x40]→file`
   (`[file+0x28]--` + `fdrop`) — a kernel R/W/call class primitive.
   **Safe oracle CONFIRMED on hardware (run 1530, probe528):** in a fresh
   mode, the first submission (idV 161, seq 0) was **not cancelled** (status
   `0x2`) while the second (idV 162, seq 1) was cancelled (`0x4`); the first
   then completed (`poll 0x3`) and both deleted (`0x0`). The `qe+4` list
   misselection is real. **Remaining gate:** a sibling same-appid process to
   reclaim the freed 0x58 qe after the victim exits. `fork(2)` is
   sandbox-blocked (-1, errno untouched); **probe529** tests `rfork`(251) /
   `vfork`(66) reachability (`payload.probe529.js`, `POC_ROUNDS=3`). If rfork
   works, the next step is the exit/reclaim oracle (victim + sibling blocker +
   zone-128 fake-qe spray + aiod wake); if blocked, AIO is a DoS.

**AIO reclaim design (re-scoped) — Route A closed except one hypothesis.**
- Same-process reclaim: NO. `fork`/`vfork`/`rfork` all hit the
  `cred[0x60]>>62` gate before any flag test (`80edb345`, `80edb9d5`,
  `80edba7b`) and return EPERM; `exit1` is terminal and stops the other threads.
- Second blocker: the same exit body runs `process_exit_vmspace_exited` →
  `0x805becc0`, which removes the proc from `0x837109c0`, sets the aiod stop
  flags, destroys the mode mutexes and `bzero(engine,0x5a8)` at `0x805bee53`.
  So the aiod cannot load the freed qe after teardown without an external
  `cv_broadcast` inside the free→bzero window.
- The state-1 finalize primitive (`dec [hdr+4]`, `xset [file+0x28]`, `fdrop`)
  also needs a live `{td,proc,cred}` common, a lockable hdr, a file/f_ops
  pointer, and a heap address for our zone-128 chunk; KASLR/`netgetsockinfo`
  do not give the latter.
- One revival hypothesis: if WebKit renders a cross-origin iframe in a separate
  same-appid process, that is a controllable sibling without fork. The design
  report proposes an iframe/getpid test before believing it. Treat Route A as
  closed until that test proves different pids.

**Decision (2026-12-06, VP): Route A first.** Run probe529 (`rfork`
reachability). **Run 1531 (repeated): rfork = -1/EPERM** (`P529P
rfork=-1|pid=99|e1`). Process creation is denied; no sibling same-appid
reclaimer exists, so the AIO exit-unlink UAF is a DoS at process exit, not a
controllable primitive. **Route A closed.** Route B (EVFILT `-12` hold + proven
`-15` write32) is now primary; it uses only in-process helper threads.

**probe532 result (run 1535): HOLD CONFIRMED BLOCKING.** `count1=0` during the
hold, `count2=48` after the walk: enabled victims stayed silent while the `-12`
walk ran and all activated afterwards. So the hold genuinely serializes the
SceFastTaskq worker, and probe531's zero was the **allocator** (the freed hooks
were not reclaimed), not a timing artifact. **probe534 (run 1537) still count=0 after the post-hold poll**: the stale task ran but no hook was reclaimed. The likely cause is CPU migration — with a 100 µs settle the timer wheel is still busy, so the 48 `callout_stop` calls block on the global wheel lock and the thread can move CPUs between the frees and the adds. **probe535 (run 1538) still count=0** with an 800 µs settle, so wheel contention is not the whole story. **probe536 (run 1539) still count=0** with the drain immediately before the delete+add, so the same-kevent window does not recycle even on one CPU. **probe537 (run 1540) also count=0** with delete-only → 200 µs gap → separate add. **EVFILT -15 reclaim lane CLOSED**: the Sony per-CPU/deferred free is not visible to the same-thread zone-128 alloc across same-kevent, drained, and separated shapes, and affinity is immutable (probe117). The hold remains proven (probe532) and is a retained asset, but no carrier recycles the freed hooks. **probe538 (run 1541) also count=0** with 48 deletes + 256 primers: the 125-stock crossover does not recycle either. **EVFILT reclaim definitively closed**; the hold is a retained asset with no reachable carrier. **`_umtx_op` PI-mutex vs exiting-thread: fix ABSENT — live kernel UAF (verified).** 14.00 `umtxq_sleep_pi` at `0x8058e0e3` does `cmp [pi],0` then `0x8058e0f0 call 0x8058e640` (`umtx_pi_setowner`) with no P_WEXIT/TDB_EXIT test on `td1`; 14.22 is the same code relocated. The report corrects ws2: the `umtx_q` is a separate 0x80 M_UMTX malloc freed by `thread_fini`, so the stale `umtx_q`/`umtx_pi` are the UAF objects. `sys_thr_exit` cleanup precedes the TDB_EXIT set (`0x80640ec2`), so the race window is real. **probe540 (run 1543) confirms the PI round-trip**: `MUTEX_TRYLOCK` set `m_owner=0x18c2f` (a real TID) and `MUTEX_UNLOCK` cleared it (`own2=0`). The exit-race prerequisite is satisfied. **umtx PI exploitability: (c) DoS/panic only** (`subagent_umtx_pi_exploit.md`). The unchecked store always targets the victim's live `umtx_q` (the exiting thread cannot reach `thread_fini` while the racer holds `p_mtx`), and every post-free use is gated by `QUEUE_MACRO_DEBUG` with the `pi` address undisclosed; the corrected general-malloc uq reclaim only yields a fake-uq read walk with no output. **umtx closed as DoS.** `budget_get` is bit-62 gated (`0x807aff4d call 0x80810f20` → zero path `0x807b00a8` `mov eax,0x4e` ENOSYS), so its stack OOB is privileged-only. **budget closed.** Sony 0666 cdev `d_ioctl` audit: **clean** (`subagent_sony_cdev_ioctl.md`) — camera's variable copy is guarded at `0x80cd5c85`, zlib re-validates the DMEM marker, hmd2 is exact-size copyin/out, deci has no d_ioctl, mp4_dump/ctrlp/pass/log absent. Hypervisor: the only userland-touchable hc with a user length (`0x14/0x15` via `/dev/dmem 0xc0308020`) is DMEM/cap-62 gated; `vmmcall` is ring-0. **Reachable deterministic kernel write/control-flow surface exhausted.** VP decision: pursue all three (iframe sibling, WebKit new-bug hunt, allocator/race reserve).

**Iframe-sibling test staged (Route A revival), now in `index.html`.** The normal
entry `/document/en/ps5/` runs `payload.probe541.js` (native `getpid`) and, when
not already the frame (`?frame=1`), loads the same `index.html` from a **second
origin** `https://manuals.playstation.net:8443/...?frame=1` in a cross-origin
iframe. Operator: start the normal 443 server, then
`python3 host.py --port 8443 --no-dns`, and load the normal guide URL. Host log
shows `P541 role=top|pid=X|href=` and `P541 role=frame|pid=Y|href=8443`.
Different pids => site-isolated sibling (AIO UAF becomes testable with a real
reclaimer); same pid => no sibling. (`probe_frame.html` remains as a duplicate.) Run 1544 hit a harness calibration miss (`toff=0x100`, `PACKED_CLEANUP_UNSAFE|WEAKPTR_SHAPE_FIRST`, replan 1598→1596 `mk=0`) before the POC, so the first iframe attempt did not run; the iframe creation is now an early script *before* the main chain, so the frame fetch no longer depends on the top calibration. Retry on a fresh boot. **Result (runs 1545-1548): the frame document loads (`GET frame_probe.html 200` on 8443) but its JavaScript does not run (no `frame_alive` beacon), and the earlier frame chain never fetched `main.js`. The Guide allows cross-origin frame navigation but blocks frame scripts → iframe-sibling Route A CLOSED.** The top chain also failed calibration repeatedly (`toff=0x100/0x330/0x3f80/0x3d50`, `WEAKPTR_SHAPE_FIRST`/`STAGE_ADDRESS_VALIDATION`), likely reload state; a hard power-cycle is required.

**Last allocator attempt staged: probe542 (free-then-flush).** probe538 never actually armed its drain (the final round omitted the call), so the untested shape is: delete the 48 victims, then free DUM=128 dummy far-future hooks to evict them from any free quarantine, then add NP=192 primers. `P542C` = zero/blk/dum/vic/trig/count. This is the final EVFILT reclaim test; a `count=0` closes the lane for good. Run 1549 reached `STAGE_READY 1` and the probe ran, but `trigger` returned -1 because the 128 dummy deletes targeted the wrong kqueue (dummies armed on kqZ, deleted on kqV), aborting the changelist; `count=0` is meaningless. Fixed: dummies are armed on **kqV** so the single kevent deletes both groups then adds the 192 primers. **Run 1550 (fixed) still `trig=0|count=0`** on a good `STAGE_READY 1` boot. **CORRECTION (2026-12-06): the "EVFILT closed" conclusion was WRONG.** All nine "count" shapes used kevent `-15` primers as the reclaim carrier. A primer is itself an `EVFILT -15` attach, which rewrites the reclaimed hook with the **legitimate** `ta_func 0x80472120` and a fresh knote — so even a *successful* reclaim could never call our write thunk, and `count=0` did not falsify reclaim; it falsified **primers**. The non-zeroing `bind(120)` carrier (`subagent_evfilt_aio_reclaim.md` §4, `subagent_taskq_hold.md` §4.2) preserves the fake task and has **never actually executed**: `probe517`/`probe520` define `B=140/96` but their helpers only re-arm primers (the bind loop is dead code). Staged **probe544**: proven `-12` hold + 48 past-due `EV_DISABLE` victims + delete + 32 same-thread `bind(120)` + dynamic RTM slide + `poll(0x401)` oracle, with late polls. `P544A` = zero/blk/vic/del/bindOk/post. Post `-1/EINVAL` = `maxfilesperproc` hit → reclaim proven. (AIO `count=3` is deliberately NOT used: its 3 `M_ZERO` qes zero `ta_func` and CFI-panic.) Run 1551 executed probe544: **clean miss** (`P544L ok=1 slide=0xabf0000`, `P544A blk=1|vic=0|del=0|bindOk=0/32|post=0/22`). The bind carrier ran for the first time; no write. Static re-verification: the worker calls `ta_func(rdi=ta_context, esi=ta_pending)` (ABI + offsets correct), `sony_timer_cancel` leaves the queued task, and 48 fired deletes cost 48 global-timer locks + 48 `kq hrt` logs. **probe545 staged**: hold doubled to 16384 `-12` nodes (~3.6 ms; 16 KiB wire cap) and settle raised 200 us -> 1.5 ms so the -15 callout fires+enqueues before `EV_DELETE`, with `afterHold` 8 ms. `P545A` = zero/blk/vic/del/bindOk/post. Run 1552: probe545 also **clean miss** (`blk=1|vic=0|del=0|bindOk=0/32|post=0/0`, slide `0xae90000`). Longer settle/hold ruled out the timing explanations. Remaining blocker = allocator: 32 binds can all come from `cache[1]` stock and never reach the victims. **probe546 staged (the audit's real design, never run)**: a helper thread blocks on `read(svR)`, then after the main acquires the `-12` hold it does `arm 48 -> settle 500us -> delete 48 -> bind(120) x200` on its own CPU, then parks; main does `zeroPage -> headBlock -> write(svW) -> sleep 12ms -> poll(0x401)`. 200 binds exhaust `cache[1]` and reach `cache[0]` victims. Run 1553: probe546 `helper=0|rel=1|blk=1|post=0`. But `rel=1` only proves the main's write buffered (socketpair write succeeds with no reader), so it does NOT prove the helper ran. **probe547 staged**: helper writes byte 0x37 to svW after its 200 binds; main reads svR (MSG_DONTWAIT) -> `sb=0x37` completed, `0x42` helper never read the release (didn't run), `0x00` helper faulted mid-chain; settle raised to 2 ms so the -15 callout fires before the delete. `P547A` = zero/blk/rel/sig/sb/post. Run 1554: probe547 `helper=0|rel=1|sig=1|sb=0` — the helper PROVABLY completed `arm 2ms delete bindx200` (it consumed the release 0x42 and wrote its signal), still `post=0`. **probe548 staged (decisive)**: settle 3.5 ms (> the <=3 ms fire bound) + two 16 KiB bulk -12 kqueues (~7.2 ms global walk per probe530's cross-kqueue tail timing), then the verified helper delete+bindx200. If `sb=0x37` and still `post=0`, the fire is ruled out and the freed-hook reclaim/survival is dead. `P548A` = zero(,zero2)/blk/rel/sig/sb/post. Run 1555: probe548 `zero=16384,16384|blk=1|rel=1|sig=1|sb=0x37|post=0`. Fire ruled out (3.5 ms settle > <=3 ms bound), helper verified (200 binds), hold verified (2-kqueue ~7.2 ms), and a static re-check proved malloc selects zones by SIZE CLASS ONLY (type segregation false), so hook and bind(120) share zone 128. Still no write. **The EVFILT -15 free->bind reclaim is falsified on 14.00; do not retry the bind carrier.** **Allocator audit (`subagent_free_reclaim_anomaly.md`): the freelist maths is fine (cache[0] 23-deep, low water 17, 7-dumps => 48 same-CPU frees promote ~28); the miss is CPU split** (process runs on {9,11,13,14,15}, no affinity; delete migrates at kq unlock/relock, the global timer wheel mutex, and the kq-hrt log; the later bind lands elsewhere). No same-syscall free+120B content alloc exists, so a deterministic bind/AIO reclaim is impossible. **probe549 staged = R1 oracle**: one kevent `[48 deletes][32 far-future primers]` (same syscall, no migration) + 3.5 ms settle + 2-kqueue hold, poll primers after. count~32 => same-syscall reclaim works (CPU split is the blocker); count~0 => free/reclaim broken even without migration; small => knote alias. Run 1557: probe549 `blk=1|vic=0|trigRet=0|countRet=0` at the 20 ms poll. Ambiguous between no same-syscall reclaim and a >20 ms walk (worker not yet run). Added a **second poll at +200 ms** (probe549, POC_ROUNDS=131) to disambiguate before concluding. Run 1558: late poll also 0 -> same-syscall reclaim fails.  Run 1559: `sb=0x37|blk=1|rel=1|post=0|late=0` — R2 provably executed and did not reclaim. **EVFILT -15 reclaim CLOSED conclusively.** Device ioctl, double-fetch, taint-length, diff, advisories all negative. The 14.22 kernel was runtime-dumped by a private exploit (KERNELKATIO); that bug is in `dump/kernel.elf` but unnamed. Remaining unmodelled class: concurrency/type-confusion on 14.22 (audit running). The -12 hold and the UAF/ABI remain proven assets, but this lane has no working reclaim. Next: pivot to a different kernel-entry surface (user: 'maybe another entry'). **WebKit second-bug hunt: shape A structurally closed** (`subagent_webkit_second_bug.md`). `libSceNKWebKit.sprx` has **zero `syscall` instructions** and its 106 libkernel_web imports reach no `ioctl`; the only `open` sites are `/dev/urandom` and FileSystem's jail path. So WebKit cannot act as a confused deputy into a kernel syscall/ioctl. Best (moderate) lead: `NetworkConnectionToWebProcess_RegisterInternalBlobURLOptionallyFileBacked` (wire 0xb1, `0x4c7c60`) — the renderer supplies a filesystem path the network process later opens, with no allow-list — a **read-only file disclosure in NKNetworkProcess**, not kernel R/W. No GPU/media peer exists on this build (only NKWebProcess/NKUIProcess/NKNetworkProcess), so no WebKit bug can reach the gated-device authids via a peer. Next static surface if needed: NKNetworkProcess blob/download/temp-blob consumers and its libcurl/libSceLibreSsl3 response parser. An exploitability audit is checking whether the M_UMTX objects can be reclaimed with controlled data or only panic.

**probe533 (run 1536) was an oracle bug**: `blk=1, drain=0, vic=0, trig=0,
count=0`, but it polled *during* the hold. probe532 proved the stale tasks run
only after the walk. **probe534** is the corrected oracle: same hold + D=250
drain + 48 victims + [48 deletes; 48 primers], then a 3 ms `afterHold` sleep
before the count poll. `P534C count>=1` is the allocator fix; `count=0` after
the sleep is a real allocator miss.

**probe531 result (run 1534): hold acquired, count=0.** All 64 chunks armed
(8192 `-12` nodes), `blk=1`, `vic=0`, `trig=0`, `count=0`. The hold is real but
the stale victim task did not reach the primers. Two explanations remain: (1) the
fast taskqueue is a per-CPU SWI and another CPU drained the victims; (2) the
worker was held and the freed hooks did not recycle. **probe532 discriminates:**
same hold, victims **enabled and not deleted**; `count1≈48` means the worker was
not blocked (per-CPU), `count1=0` then `count2≈48` after a 3 ms settle means the
hold blocks the worker and the earlier zero is the allocator. `P532C` carries
zero/blk/vic/count1/count2.


The unified premise: find a deterministic (no allocator-failure, no narrow
timing race) kernel write/UAF/type-confusion reachable from WebContent, then
weaponize with the existing KASLR leak and heap-grooming inventory
(`research/reclaim_inventory.md`). No hardware until an audit names a primitive.

**Strategic state (2026-12-06).** Confirmed assets: userland chain; RTM KASLR
leak; page-cache 1-byte editor (asset-only); EVFILT -15 UAF (no reachable
window); AIO teardown UAF (completion is poll-only, race residual). Closed this
session: notification, APNG addrof, Canvas, A53, UIProcess, `d_kqfilter`,
`shm_open`, EVFILT, page-cache consumer, AIO teardown. The campaign above is
the active work.

**Page-cache managed-IL lane CLOSED (2026-12-06, run 1529).** probe526 read
`<app>/common_ex/lib/Sce.Vsh.dll.sprx`: magic `0xeef51454` = SELF, size fields
`0x56bb2`/`0x52000c`/`0x130006` (the `0x52000c` decompressed-ELF field is ~4.3×
the container), and the `0x1000`/`0x10000` reads are high-entropy — no
`MZ`/`BSJB`/`PE`. The page cache holds a compressed, signature-protected SELF
container, not plaintext IL; the loader maps the executed image into anonymous
memory, so the CVE-2026-127748 byte edit cannot reach the managed code. With
the asset-only tree already inventoried, the page-cache write has no privileged
consumer on 14.00. (Registry/AppDbWrapper were not read because the probe
assumed fds 5/6/7 while the opens returned 5/8/9; they are the same SELF family,
so the closure does not depend on them.)

**Strategic state.** Confirmed assets: userland chain; RTM KASLR leak;
page-cache 1-byte editor (asset-only); EVFILT -15 UAF (no reachable window);
**AIO teardown UAF (candidate, pending completion-path check)**. Confirmed
closed this session: notification, APNG addrof, Canvas `0x2d8`/context-slot,
A53MM/A53IO/PFS, UIProcess, `d_kqfilter` kn_hook, `shm_open`/`shm_unlink` wrap,
EVFILT, and the page-cache consumer. `index.html` is reset to the clean base
`payload.js` at `POC_ROUNDS=1`.

**Notification lane closed (2026-12-06).** Probe521 found unit 7 live but silent;
probe522 (run 1521) showed all seven shapes — type 0x65/0x64/0x00/0x66, target
0, flags 0, `%p.%p` body — drained with no visible output and no type
discrimination. Unit 6 has no consumer; unit 1 is 0600/EACCES; unit 0 remains
the bounded text renderer. **No hardware test is staged**; `index.html` is reset
to the clean base `payload.js` at `POC_ROUNDS=1`. Do not spend more boots on
unit-7 type/field/no-NUL variants without a new observable output channel.

**APNG RGB 64×1 OOB read succeeded (runs 1522-1523).** `P0=ff0000`, `NZ=83`,
`UNIQ=34`; the 192-byte result contains real pointer-like values at offsets
`0x20/0x80/0x88/0x90/0x98`. The repeat on a fresh boot is structurally
identical: same `P0/NZ/UNIQ`, same first 64 bytes; the `0x80/0x88` self
pointer shifted by `-0xA2C000`, the `0x90/0x98` code-like pair shifted by
`+0x2A3B8000`, and the code-pair delta is **stable at `0xD66A8`**. The two
regions shift differently, so they are different address spaces. This is a
chain-free, read-only **stable relative WebContent heap/module leak**; no
kernel pointer, no write, no crash/OOM. The page is still staged at
`document/en/ps5/probe_apng_rgb.html` with `APNG_PROBE=true`.

**The leaked object is identified:** a freed/nuked JSC
`ExecutableBase`-derived cell. `+0x80/+0x88` are `RefPtr<JITCode>` for call
and construct; `+0x90/+0x98` are the two JIT entry points, with the stable
`0xD66A8` call/construct delta. It is **not** a WebKit module vtable and does
not give the module base or a live-object addrof. It is a stale JSC heap/JIT
pointer leak and a heap-grooming oracle.

**APNG addrof lane closed (run 1524).** The grooming spray (512
`new Function` bodies, unique marker, forced JIT) did not reclaim the freed
JSC IsoHeap page: `MARKER=a-1/h-1/b-1/B-1`, the JSCell header is still the
nuked `0x47`, and the stale `0xD66A8` JITCode pair remains. The APNG RGB OOB
is real, exact, and stable, but it is a **stale JSC heap/JIT pointer leak and
heap-grooming oracle**, not a live-object addrof. Do not spend more boots on
the same spray without a new allocator/page-adjacency argument. No hardware
test is staged; set `APNG_PROBE=false` to return to the base chain.

**Canvas context-slot audit (static) is back:** the `fillStyle`/`strokeStyle`
lane is closed; the context-slot type confusion is mechanically proven (untyped
`fastMalloc(0x2c8)`, class `0x43`) but the 14-site census found **no
JS-reachable candidate that stores an attacker-controlled pointer at `+0x20`
or `+0x70/+0x7c`**. Remaining: a clean `getContextAttributes()` discriminator,
a reliable DoS/crash, and a possible 48-byte in-object stale read via
`getTransform()` for the `0x2d8`/`0x300` helpers (INFERRED). Next static
surface: map the `0x2d8` helper (`ctor 0x24a43d0`) for a JS-influenced pointer
at `+0xf0..+0x120` or `+0x70`. No hardware.

**A53MM/A53IO/PFS: closed** — the Telegram kernel tool is a privileged loader
payload with generic kernel R/W; no WebContent-reachable a53mm path and no
14.00-vs-Oct-27 delta. Do not probe. **Hypervisor 14.22: low priority**
(post-14.00, likely contains the NPT fix).

**Runs 1515-1517 (2026-12-06) were pre-probe calibration misses, not probe
results.** Run 1515 hit `toff=0x36c0`; runs 1516-1517 both hit `toff=0x3760`.
All three failed `PACKED_CLEANUP_UNSAFE|WEAKPTR_SHAPE_FIRST` before the POC load
(no `P521*`, no probe521 GET) and hung the browser with no crash/message. The
unique-match re-plan found the real block 2 index units lower in every case
(`planIdx=1510` for 0x36c0, `planIdx=1509` for 0x3760), but the graph contents
had already been built at the unbiased index. `0x36c0: -2` and `0x3760: -2` are
now in `PLAN_INDEX_BIAS`.

**Run 1518 (2026-12-06) reached the probe.** `keyNonce=0x00100e40`,
`toff=0x3760`; `PACKED_SELF_READ` and `STAGE_READY 1` passed,
`payload.probe521.js` loaded, and `P521O0 fd=5|err=0` + `VERDICT 221` were
logged. Only round 0 ran because `index.html` was still `POC_ROUNDS=1` (HOLD).

**Probe521 full sweep (runs 1519-1520, 2026-12-06)** then produced the result:
`U0` live (control; `trc check: galb-unito`), `U6` retained/no consumer
(closed), **`U7` live but silent**, `U1` EACCES (0600). The unit-7 consumer is
the new surface; probe522 is staged for its field/type matrix. If probe522
shows only drains with no visible/logged body, unit 7 is a silent logger and the
next question is whether its parser interprets the body (the `%p.%p` test). If
unit 7 is also inert, close the notification lane: the driver mode map and the
26-call-site producer scan are then exhaustive, and unit 0 remains the bounded
text renderer tested by probe444.

Other lanes:

1. **EVFILT reclaim: closed for this session.** Run 1514's forced-dump control
   returned `hw=1|oracle=0|maxf=0/0`. The proven assets remain (UAF shape, task
   layout, thunk, slide, oracle, allocator/dump model), but there is no reliable
   reclaim path and no pre-reclaim oracle. Reopen only with a new deterministic
   stale-task ordering proof; do not rerun the 0/60/120 us, queued-callout, or
   dump-aware variants.
2. **UIProcess: closed (2026-12-05).** Native ctor/String/UserData and the
   allowed async gate are proven (0x58d delivered with `send=0|Sstar=0`), but
   every handler path is DoS/no-op or blocked: 0x6a3/0x9a0 sync+sends die/assert,
   0x6b2 is a renderer relay, 0x6a8 is a frame-tree DoS, 0x58d is a
   bounds-checked no-op (the PageClient vtable slot is `ret`). Do not rerun
   without a new primitive.
3. **Private 14.10 / WebKit:** no new concrete lead. The 14.00-vs-Oct-27 kernel
   diff's WebContent-adjacent logic changes (netcontrol dedupe, VM wiring loop,
   netgetiflist attribution) are reviewed/closed in `research/`.
4. **Telegram 14.22 kernel lead (static only).** The
   `research/Telegram Dump/log_3_kdump*.txt` / `log_fpkgfix.txt` logs show a
   14.22/Oct-27 kernel R/W tool, but the dump contains no exploit source or
   entry primitive. The Oct-27 image is byte-identical to our
   `dump/kernel.elf` / `kernel_1422.elf`, so the A53MM/A53IO/PFS/privilege-mode
   paths can be audited locally. Our earlier gate results still stand:
   `/dev/a53mm` is context-gated for WebContent, `/dev/a53mmsys` is cap-62.
   This is a **new static-audit candidate**, not a hardware run. Do not treat
   the v1 integer-overflow testkit as an exploit (the 14.00 `ImageData` area
   check rejects `46341²`). The v2 `payload.html` / `Testkit_v2.0` **is** real
   CVE-2026-43720 (Canvas `getContext` re-entrancy UAF), publicly confirmed on
   14.00, but it is a same-type `CanvasRenderingContext2D` alias only, not
   arbitrary R/W. If we pursue it, statically audit `fillStyle`/`strokeStyle`
   / the context state stack in `dump/libSceNKWebKit.sprx` for a pointer/type
   confusion before any boot (`research/telegram_dump_review.md`).
5. **`d_kqfilter` follow-up (static, new from the PhantomHEN review).**
   `research/phantomhen_afterglow_review.md` §T4. 28 PS5 14.00 cdevsw entries
   have `d_kqfilter`; the afterglow shape wants one whose filter stores a raw
   `kn_hook` (`kn+0x70`) and whose close frees that object. `zlib` stores the
   softc but its close does not free it; `hmd2_*` uses a global channel;
   `devctl` is root-only. Resolve the remaining `kn+0x70` writers
   (`deci5_tty_*`, `pass`, `log`, `mp4_dump_*`, `ctrlp`) and their close/free
   helpers before considering a probe. No hardware work until that audit
   produces a reachable free-while-knote-live object.
6. **Harness fix (low priority):** read `POC_ROUNDS` after `poc_prepare()` so
   payloads declare their own round count; for now `index.html` is authoritative.
7. Keep `PROGRESS.md` and `research/hardware_results.md` current.

**Late-session delta (2026-12-06) — read §0.0 first.** The 14.40-diff premise
is downgraded (the scene says 14.40's fix is "just userland, which is WebKit").
`fchdir` cannot bypass the sandbox: `is_in_sandbox` compares `fd_rdir`
(`p_fd+0x10`), and `chdir`/`fchdir` change only `fd_cdir` (`+0x08`). The AIO
debug/sibling lane is a documented negative (`research/subagent_aio_debug_siblings.md`):
726/727 are shared-locked, bounded, and leak only the caller's request fields;
wait/poll/cancel never free; delete is the only identity gap and its same-id
kit is a no-op. **probe551 ran (run 1560): suid=1 and every credential setter
returned EPERM; the saved-uid route is closed** (`research/hardware_results.md`).
The 326-stub `race22` concurrency class is also closed
(`subagent_concurrency_1422.md`), and the full-735-sysent re-root is negative
(`subagent_full_sysent_reachability.md`). **probe552 ran (run 1561): 607/484/709/568
are admitted by the filter but all are handler-gated (607 caller-authid, 484/568
bit-62, 709 appmgr); 704/722/465/359 are EPERM/ambiguous.** The non-stub filter
lane is closed and the syscall surface (stub and non-stub) is exhausted for this
class. The remaining routes are the **14.40/14.23 kernel image**, a **privileged
peer process** (NKUIProcess/NKNetworkProcess), or a **driver path** not covered
by the ioctl audits. Do not re-run the credential family, probe552, the public
Prolapse delete-vs-delete kit, the AIO sibling sweep, 726/727, `ptrace`, or the
EVFILT reclaim without a genuinely new mechanism.

**`race22` triage (14.22, preliminary; class closed).** The graph's top
`sendmsg/sendto` candidate `0xffffffff8073ab60` is a **false positive**: the
`copyin`-failure path frees the temporary name buffer at `0x8073ad30`; the
normal tail does `fdrop` + `free` at `0x8073b0e8`/`0x8073b0fb` after the socket
`unlock` at `0x8073b058`. `select`/`pselect` (`0xffffffff806f6580`),
`poll`/`ppoll` (`0xffffffff806f7600`) and `getsockopt` (`0xffffffff80d2e560`)
are the same shape: the `unlock` precedes the normal `free` of the local
`selfd`/temp buffer, and the buffer is not used after the unlock. The full-sysent
re-root (above) does not change this. Do not treat the graph flags as findings;
the class was already closed by `subagent_concurrency_1422.md` and the re-run
confirms it.

**IPC decoder audit (2026-12-07, `subagent_nknetwork_ipc_decoder.md`).** Clean
negative on the generic `IPC::Decoder`/framing layer in `libSceNKWebKit.sprx`.
The 14.00 receive path is *harder* than the public 7616 tag: `MessageInfo` is
0x18 bytes + 1-byte `AttachmentInfo[]`, `attachmentCount <= 0xfe`, inline body
`<= 0x1000`, fd/OOL indices are bounds-checked (`0x43b401`, `0x43b4a2/0x43b4dc`),
and every malformed-metadata path is `ud2`. `Decoder::create` (`0x710810`) copies
the body and `~Decoder` frees it, so no handler-span UAF was found. The only
renderer-reachable defect is **DoS**: an OOL `bodySize` larger than the real
SCM_RIGHTS object is `mmap`'d (`0x43c4e0`, no `fstat`) and `memcpy`'d →
`SIGBUS` in the receiving peer; needs a raw `sendmsg` (the encoder always
matches sizes). The 0xb1 blob path decodes safely; only the already-known
missing allow-list remains. Do not spend a boot on this layer; the only static
follow-up is the ~5 `DataReference` sites in class 0x8a.

**cdev mmap/poll/read/write audit (2026-12-07, `subagent_cdev_mmap_poll_rw.md`).**
Clean negative. Only six jail-visible nodes have a non-trivial
`d_mmap`/`d_mmap_single` (`hmd2_image`, `hmd2_cmd`, `hmd2_dist`, `camera`,
`gc`, `dmem`); `gc`/`dmem` are closed, `hmd2_cmd`/`hmd2_dist` map one fixed page
and ignore `offset`, `camera` is a bounded RO 32 MiB window, and `hmd2_image`
is a refcounted `[0,0x30c000)` view of a 3 MiB `malloc` whose free waits on the
read-busy byte. Only three real `d_poll` nodes (`random`, `deci5_tty_in`,
`usbdev`), all static/interface-lifetime; `bt` is open-denied. Every reachable
read/write is fixed-size or `uio_resid`-bounded, with the busy-byte/free
ordering verified. The `hmd2_image` read's missing `≤0x104000` check is
producer-controlled, not attacker-controlled. The lane is retired; no boot.
**This exhausts the reachable kernel surface on 14.00/14.22 across syscalls,
IPC and cdevs.**

**Peer service audit (2026-12-07, `subagent_peer_service_confused_deputy.md`).**
Clean negative for a privileged peer action. The module imports only 16 named
WebKit/media/TLS libs — **no** `SceSystemService`/`RegMgr`/`Ipmi`/`SysCore`/
`ShellUI`/`Notification`/`AppContent`/`SaveData`/`MediaFramework` client.
NKUIProcess's only reachable `open` is the fixed `/dev/urandom`. NKNetworkProcess
exposes one read-only primitive: 0xb1 `RegisterInternalBlobURLOptionallyFileBacked`
stores a renderer `fileBackedPath` with no allow-list, later opened read-only by
`FileSystem::openFile` (`0x39b860`). OPFS (class 0x22, `0x4f6ba4`) does reach
`O_RDWR|O_CREAT`/`rename`, but every name handler calls `0x6cabc0`, which rejects
empty/`.`/`..`/`/`; the write is storage-root-local. The only follow-up is the
five callers of `0x6e6cb0` to confirm the 0xb1 item path; no boot.
**Capability/authid census is NEGATIVE** (`subagent_capability_census.md`):
`sysent` is a global RO table (`0xffffffff810aa830`, `+0x2c` 1=allow/4=ENOSYS;
no per-process hooks), 239 rows hit the `0x8076aa20` SIGSYS stub (indirect
`syscall(0)` dead), all 20 WebCore authid predicates are deny/ACL selectors, and
every reachable sub-command is gated. **probe560 ran (run 1569): authid
`0x4800000010000011`, caps `0x2000000000000000`, cap62=0** — the cap-gated
census is definitively closed. **PFS/DPFS2 is CLOSED**
(probe553-559: max 2⁴⁴; `2⁴⁵+` EFBIG 27; the 4 KiB wrap at `2⁴⁴−1` survived
pread and pwrite; statfs EPERM). **VFS/VM lifetime audit (2026-12-07,
`subagent_vfs_vm_lifetime.md`) is a clean negative for deterministic bugs.**
The FreeBSD-11.4 ownership invariants hold: unionfs `vm_mmap_vnode` repairs the
`U`/`L` object-handle mismatch at `0x80cdee19`; `vrecycle 0x80753c00` is gated
on `v_usecount==0`; `pfs_setattr` calls `vnode_pager_setsize` and
`vm_object_page_remove` pmap-tears down before freeing. One race candidate:
`pfs_setattr 0x80c312a0` frees the file's blocks (`truncate_file 0x80b48020` at
`0x80c320b1`) before invalidating the page cache (`vnode_pager_setsize
0x808b3700` at `0x80c320fe`); a second `thr_new` thread faulting/paging out in
that window could instantiate/write a page from a just-freed block — **FS-local
data disclosure/corruption, not kernel R/W**. Follow-up §7: **race OPEN**.
pfs's `vop_getpages` is `pfs_getpages 0x80c39860`; it takes only
`VM_OBJECT_WLOCK`, drops it, and the caller `vnode_pager_getpages 0x808b2f70`
enters the VOP with the vnode unlocked; `pfs_putpages 0x80c39970` is the same.
`truncate_file` frees the block range (`0x80b48128`) before storing `ip->i_size`
(`0x80b4816e`), and `vnode_pager_setsize` runs later, so a concurrent fault can
see the old `vnp_size`. **Stage A ran (run 1570): the single-threaded shrink
invalidation is correct** — 256 KiB file, mmap at `0x200844000`, all pages
touched, `ftruncate(0x4000)`, mincore post = page 0 resident, pages 1..15
non-resident. The race is still **open statically** but needs **Stage B**
(two threads: T `ftruncate(0)`, F `madvise`+read with a SIGBUS handler, a
second file for cross-file disclosure). Stage B is **FS-local data
disclosure/corruption, not kernel R/W**; not built — decision point. Remaining:
GPU user IB (hard), hypervisor `hc 0x14` (gated), TCP async free (race), 0xb1
read oracle, microarch (not modeled). The second foothold is unavailable
(unjailbroken, no BD drive); the fix-oracle route is closed (PUP encrypted).

**Unionfs lane CLOSED (static).** `unionfs_write` forwards to `un_lowervp`,
but `open()` runs `VOP_ACCESS` first; `unionfs_access 0x80cbcca0` returns EROFS
for VWRITE on a `MNT_RDONLY` union (and `pfs_access 0x80c308c0` on a RO pfs
mount). On a writable union `unionfs_open` copies the lower-only file up. No
unlink-then-write bypass. `common`/`common_ex` code is SELF/PRX anyway. See
`research/subagent_unionfs_write_through.md`.

**GPU CPU-bridge is the live path (static).** The vmid0 PT maps only GC
buffers, but the GMC **system aperture** `[0x2985<<18,0x2986<<18)` is a global
identity window (GPU VA = host PA); the driver opens all of DRAM at init and
closes it. The registers are writable from WebContent via `COPY_DATA` mem→reg
(probe452/454), unfiltered. `gbase_alloc_vm_space_internal 0x80bf26d0` fills
the vmid0 PT root with `0x40000000000000`; probe293 read PT base `0x64de0005`
(PA `0x64de0000`). **probe562 ran (run 1571, power-cycled)**: R1 read live PT base `0x64de0005`;
R2 (activation-only chain, open/close, no access) completed all 24 calls with
ret=0, then the console died before `P562A`. Same "after round 2" phase as the
invalid v1 run (which had no aperture), so activation-hang vs second-frame-round
is not yet separated. `POC_ROUNDS=4` version done.

**probe563 ran (run 1572)**: `P563START` POSTed, then the 29-call aperture
chain died before the final `P563` verdict. With probe562 v2 (activation-only
completed, then a delayed die) and the invalid v1 (no aperture, same phase), the
**vmid0 system aperture is operationally closed on 14.00** — it is not a usable
CPU bridge. See `research/subagent_gpu_cpu_bridge.md`.

**probe564 ran (run 1573)**: probe501's clone, now with the `0x40108129` READ
that actually executes each frame, plus `0x2841=3` (global L1/L2 invalidate)
before the submit. All 17 rounds completed, no console crash; submit accepted
(`sub=0`), but `post=0xff00000|exec=0` — the vmid1 IB still did not execute, and
the renderer crashed afterwards (the async vmid1 fetch-fault signature).

**probe565 ran (run 1574)**: readback-only, no submit, no crash.
`ib0=0xc0044000|pt=0x64de0005|ibok=1|ptok=1`. The IB page **is** placed at
`0xf800145000`, and the `COPY_DATA` write to the vmid1 PT base `0x28ed` **is**
committed and reads back as `0x64de0005`. So the clone is not the blocker.

**probe566 ran (run 1575)**: `c0..c3 = 0x1fffe07`, `en0..en3=1`. All vmid
contexts are enabled with the same depth/block-size, so the clone is not blocked
by the context enable. One register the clone never copied is the vmid1 window
**start** (`0x290d/0x290e`); probe564 set only the end.

**probe567 ran (run 1576)**: `s1=0|e1=0xfbfffff000|ibin1=1` — vmid1's window
already matches vmid0's, so the window is not the blocker. Every register-level
prerequisite is now confirmed (IB page, PT clone, window, context enable, global
invalidate), yet the fetch still faults.

**probe568 ran (run 1577)**: `ack=0x2` (the per-engine invalidate for vmid1 was
accepted) but `post=0x2|exec=0` — the IB still did not execute, and the renderer
faulted. With probes 564-567 this closes the vmid1 bootstrap at the **CP/MQD
cached-context layer**. The ring can write every visible GMC register and the
engine ACK confirms the flush, but the CP keeps fetching through its own cached
context.

**probe569 staged — state-aware GC fuzzer (new-bug hunt).** The GPU lane is
closed; the only remaining direction is a state-dependent bug the static pass
cannot see. `payload.probe569.js` (256 seeded rounds, `POC_QUIET`) fuzzes the
live `/dev/gc` kernel-side handlers: resource create/query/destroy
(`0xc0408121`/`0xc010811c`/`0xc00c810e`, kind 2/3, x 0..3, y 0..7, flag<=1,
size-class tail), queue fields (`0xc030811e`), frame open raw/close
(`0xc0488131`/`0xc0088133`) and the harmless read set, plus the orderings
**create->destroy**, **destroy->query** and **open->close**. Each round does a
synchronous `POC` POST with the exact command/args *before* the ioctl, so a
panic names the offending call; the sequence is deterministic. Run and report
the last `FUZZ|...` marker, or `FUZZDONE` if it survives.

**probe569 run 1**: reached round 45/256; the renderer (not the console) died
on `open+close`. That scenario ran the raw frame open then close **without the
`0x40108129` READ** and with a random close queue selector. It is a GPU/renderer
state fault, not a kernel panic. Fuzzer patched: close selector pinned to 0,
and the pair now runs `open -> READ -> close`. Seed unchanged, so round 45 is
safe and 46+ continue.

**probe569 run 2**: reached r=45, then the renderer **hung** in
`0xc0048125` (`FUN_8053bcd0` queue-idle wait) — the frame/queue fuzzing had
wedged the GPU queue. Console alive; no kernel panic. This is a GPU/queue DoS,
not R/W. Conclusion: the single-threaded GC parsers are robust; blind fuzzing
yields GPU wedges. The only untested GC angle left is a **concurrent**
create/destroy/query race (dispatch stubs take no lock; the resource manager may
or may not). That needs a fork/thread race harness — a larger build, uncertain
payoff.

**probe570 race ran (run 1578)**: `thr_new` native query loop + main
create/destroy; after two main rounds the system reported **"there is not
enough free system memory"**; no crash. **Static follow-up corrected the
cause**: the whole query/gate chain is allocation-free (`FUN_80810f80`,
`FUN_807eae00`, `FUN_80cf2190`→`FUN_80cf1fe0`, `FUN_80927cc0`→`FUN_807f7740`,
and the `d_ioctl` wrapper only does a balanced ctx refcount dec). So there is
**no GC leak**; the message is the campaign's known console free-RAM /
stalled-engine artifact, residual from probe569's hung renderer. The concurrent
resource race is still **untested**: rerun probe570 after a **full power-cycle**
(and rate-limit the query loop if it OOMs again). See the static note in
`research/hardware_results.md`.

**probe570 fresh-boot rerun: same OOM at r=2.** `FUN_806cf300` (from the `gc`
`d_ioctl` enter/exit `FUN_8092e7b0`) is a real lock (`lock cmpxchg` + contended
wait), taken on every ioctl. The query thread serializes with the main
create/destroy; the main thread stalls behind it -> the stalled-engine/OOM
message. No leak (query/gate path allocation-free), no UAF (ioctls serialized).

**probe571 staged — two-thread race.** `FUN_806cf300` is a real lock
(`lock cmpxchg` + contended wait) taken by the `gc d_ioctl` enter/exit; probe570
stalled the main thread behind the query thread. `payload.probe571.js` puts
**both** actors in native threads (A: create/destroy loop; B: query loop) and
sleeps the main, so the renderer never contends the lock. `POC_ROUNDS=5`, 500ms
race. If the handlers are unlocked, a query between `destroy`'s free and zero
uses a freed 0x98 object (UAF) -> panic. If not, RACE2DONE. Caveat: no prior
probe validated a resource create; the descriptor uses kind 2/x0/y0, flag 1,
size 0x1000. If the create fails there is no live object and a clean result is
uninformative.

**probe571 ran (run 1580)**: two native threads (create/destroy vs query),
main only sleeps. Both runs OOM'd around the 500ms race ("not enough free
system memory"). With the main thread not touching the GC lock, the OOM is the
contention/slow-path effect (`FUN_806cf3f0` mtx slow path), not a UAF.

**GC lane: definitively closed operationally.** Single-threaded parsers bounded;
concurrent path exhausts memory under the driver lock. No kernel R/W found.

**PFS fault-vs-truncate race: PROVEN.** Timestamped probe572: `d0=501us`
(faulting write 501us after the truncate start), `write=8`, stale
`hex=aaaaaaaaaaaaaaaa`; `t1=0` — the truncate had not returned. Runs 3/4 both
`write=8` then "not enough free system memory": the truncate free loop is left
stuck and repeated runs exhaust console memory. So a concurrent fault during
`pfs_setattr`'s block free resolves a freed block through the stale `vnp_size`.
This is FS-local disclosure/corruption (+ FS DoS), **not kernel R/W**.

Escalation option (Stage C): reclaim the freed A block with a second file B of
a distinct pattern during the window, so the stale read returns B's bytes
(cross-file disclosure) or the writeback corrupts B. Three-way timing; one race
per power-cycle because the truncate hangs/OOMs. Decide whether to pursue.

**probe572 run 2: candidate positive.** 8 MiB file, madvise DONTNEED, native
`ftruncate(fd,0)` @2ms, main `write(outfd, map, 8)` @2.5ms. `write=8`,
`hex=aaaaaaaaaaaaaaaa` — the faulting write succeeded with the stale block
data. Timestamped version now reports `inwin/d0/d1`: `inwin=1` + `write=8`
proves the write landed inside the truncate free window (the stale
`pfs_getpages` read). This is FS-local disclosure/corruption, not kernel R/W.

**probe572 staged — PFS Stage B.** Safe trigger: `write(pipe, map, 8)` makes
the kernel `copyin` fault the page through `pfs_getpages`; a lost race returns
EFAULT instead of SIGBUS. 8 MiB file at
`/user/system/webkit/webbrowser/p6_572`, mmap, MADV_DONTNEED, native
`ftruncate(fd,0)` at 2 ms vs main faulting write at 2.5 ms. `POC_ROUNDS=11`.
`write=8` + `hex=aaaa...` = stale block read; `write=-1` = lost. Timing is
tunable (delays/file size). This is the confirmed static bug; payoff FS-local.

**Next concrete bug we own: PFS page-cache race (Stage B).** `pfs_setattr`
frees the block range before `vnode_pager_setsize`, and `pfs_getpages`/
`pfs_putpages` take only `VM_OBJECT_WLOCK` (no vnode/range lock). Stage A
(single-threaded shrink) was correct. Stage B is the fault-vs-truncate race:
T `ftruncate(fd,0)` on a large mapping, F `madvise`+read with a SIGBUS handler,
second file B for cross-file disclosure. Payoff is FS-local disclosure/
corruption, but it is a real memory-safety bug and the only confirmed one left;
if it can corrupt a privileged consumer's page cache it is a sandbox-escape
step. Decide whether to build Stage B or pursue a new lead. The reachable 14.00
kernel surface is now exhausted for a direct R/W primitive. Remaining owned
bug: the PFS page-cache race (FS-local). A kernel R/W path needs a genuinely
new entry/lead.

**GPU physical bridge: CLOSED on 14.00.** vmid0 GPU R/W of GC `kmem_alloc_contig`
buffers remains proven but reaches no CPU page; the vmid0 system aperture
crashes on activation (562/563); the vmid1 identity path cannot be bootstrapped
(564-568). Constants recorded for future firmware: GC base `0x2000`,
context-1 aperture `0x2851..0x2856`, mode `0x00180701`, invalidate `0x2841=3`
and `0x28a3=0x7c0002`. Remaining wall: hypervisor `hc 0x14` (cap62=0), TCP
async free (no reclaim carrier), 0xb1 read-only, microarch not modeled, PFS
race FS-local. The reachable 14.00 kernel surface is exhausted for a direct
R/W primitive; the next step needs a new bug class (stateful fuzzing or a
14.00/14.22 semantic diff), not another GPU register probe.


---

## 7. Session protocol

- One exploit run per fresh process; hard power-cycle between serious runs
  (helper threads survive reloads).
- Keep the stage under ~62 KB; allocate thread stacks at 0x400 declared /
  0x800+ actual.
- Prefer a static audit before a boot; record every hardware result in
  `research/hardware_results.md` with the probe tag and beacon.
- Publish source, probes and written notes only. Do not add firmware, dumps, keys, or third-party material.
- When a lane closes, write the exact reason here and in the relevant
  `research/` note; "blocked" is a checkpoint, not an ending.
