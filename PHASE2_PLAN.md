# Phase 2 — Kernel Vulnerability Research Plan

**Status:** active — started 2026-11-29  
**Target:** PS5 14.00 (`Neko.1400`)  
**Input:** `PHASE1_REPORT.md`, `SANDBOX_MAP.md`, `KERNEL_ROADMAP.md`  
**End state:** kernel read/write → uid 0 / sandbox escape → full jailbreak.

---

## 1. Objective

Find at least one kernel vulnerability reachable from the sandboxed WebContent
process, produce a minimal trigger, and turn it into a kernel read/write
primitive. Phase 2 succeeds when a candidate has:

- a root-cause writeup,
- a minimal trigger that runs from the current one-call harness,
- crash/panic evidence or a reliable observable effect,
- a credible path to a read/write primitive.

---

## 2. Operating constraints

- **Publication.** Source, probes and written notes are published here; firmware, dumps, keys and third-party material are not.
- **One exploit run per cold boot** for reliability. Guide reloads reuse the
  WebContent process and its spray.
- **Positive returns only.** The raw syscall stub bypasses errno; `-1` is
  unclassified. A candidate must show a positive return/fd or a reliable
  observable effect.
- **Keep probes small.** The one-call chain (`getpid` + one syscall) is the
  reliable shape. Larger batches are memory-sensitive.
- **Document every run.** `host.log`, `BOOT`, `WINNER`, `CTX_SCAN`,
  `POC_RESULT`, `POC_OUT`, `VERDICT`.

---

## 3. Workstreams

### WS1 — Sony-specific objects (highest upside)

**Surfaces:** `namedobj_create=0x22D`, `namedobj_delete=0x22E`,
`osem_create=0x225` … `osem_cancel=0x22C`, `physhm_open=0x275`,
`physhm_unlink=0x276`.

**Why:** the PS4 4.05 “namedobj” exploit is a type confusion in
`sys_namedobj_*`; `physhm_open` (physical shared memory) would be a direct
high-value surface. Retail PS5 may block them, and `mdbg_service` is likely
gone.

**First action:** run `payload.probe10.js` (`namedobj_create("galberik_namedobj",
0, 0)`) as the first cold-boot run. Positive handle = finding.

**Next probes:** `osem_create`, `physhm_open` with valid name strings; capture
returns and any output buffers.

**Kill criterion:** all Sony-specific calls return `-1` across layouts; then
deprioritize WS1 unless a libkernel dump or ABI reference appears.

### WS2 — General `umtx_op`

**Surfaces:** op table (WAKE works; PI mutex, robust lists, CV, semaphores),
plus the unconfirmed `UMTX_OP_SHM` (25).

**Why:** `umtx_op` is confirmed reachable. The PS5 op table is FreeBSD 11+
(`SHM=25`). Known FreeBSD `umtx` bugs include CVE-2024-43102 (SHM race), PI
mutex/robust-list lifetime bugs, and condition-variable races.

**First action:** research the FreeBSD 9/11/12 `umtx` CVEs and the PS5 op table;
design positive-return probes for PI mutex/robust-list operations.

**Blocker:** the full `_umtx_op` wrapper offset is unknown; errno is
unavailable. The SHM CVE remains unconfirmed until a dump provides the wrapper.

### WS3 — Network stack

**Surfaces:** `socket`, `socketpair`, `setsockopt`, `getsockopt`,
`netgetiflist`, `sendto`/`recvfrom`.

**Why:** socket creation and options are reachable. FreeBSD socket/option code
has a history of kernel bugs.

**First action:** research FreeBSD 9/11/12 socket/option CVEs that match the
PS5 kernel; design benign option probes and boundary tests.

**Kill criterion:** no matching CVE or no reachable option path.

### WS4 — devfs character devices

**Surfaces:** `/dev/zero`, `/dev/urandom`, `/dev/random`, `getdents("/dev")`.

**Why:** basic character devices are reachable; ioctl/read/write handlers are
kernel code. `/dev/mem` and `/dev/kmem` are blocked.

**First action:** enumerate the full `/dev` listing and test benign ioctls/reads
on the exposed character devices.

**Kill criterion:** no useful device-specific kernel handler.

### WS5 — Kernel/libkernel dump and symbols

**Goal:** obtain a 14.00 libkernel/kernel dump or the `_umtx_op`/symbol offsets
offline.

**Paths:**
1. Ask the repo author/community for the `Neko.1400` libkernel used to verify
   the offsets.
2. Public PS5 14.00 dumps.
3. A jailbroken second console with a payload dumper.
4. PUP extraction (keys required).
5. Chunked userland data-page dumper (slow, multi-run).

**Why:** an offline dump unblocks the errno classifier and the `UMTX_OP_SHM`
question, and provides symbols for Phase 3 (KASLR/ROP).

### WS6 — Primitive development (after a candidate)

- Turn the trigger into a controlled kernel read/write.
- Defeat KASLR with a leak.
- Validate read/write on safe addresses.
- Patch credentials / sandbox state; keep the console stable.

---

## 4. Milestones and decision gates

| Milestone | Criteria | Decision |
|---|---|---|
| M2.0 | First Sony-specific reachability run | continue WS1 or deprioritize |
| M2.1 | Any positive Sony handle / physhm mapping | prioritize that surface |
| M2.2 | `umtx_op` CVE match + positive trigger | build primitive |
| M2.3 | Network CVE match + reached path | build primitive |
| M2.4 | Kernel dump/symbols acquired | classify SHM; accelerate Phase 3 |
| M2.5 | Reproducible kernel read/write | Phase 3 exit |

---

## 5. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Sony-specific syscalls blocked | WS1 dead | probe quickly, move to WS2/WS3 |
| `UMTX_OP_SHM` unconfirmed | CVE-2024-43102 unavailable | treat as blocked; revisit with dump |
| No kernel dump/symbols | slow Phase 2/3 | WS5, community request |
| Heap/calibration fragility | failed runs | one run per cold boot, one-call probes |
| Memory OOM in stage boot | no probe data | one-call chain, no scans |
| No public 14.00 kernel bug | schedule risk | broad CVE search + dump analysis |

---

## 6. Immediate actions

1. **Run `payload.probe10.js`** (`namedobj_create`) on a cold boot. Record the
   `POC_RESULT` return.
2. **Spawn research subagents** for WS1 (Sony syscalls), WS2 (`umtx`), WS3
   (network), WS5 (dumps/symbols); each writes a local Markdown report under
   `research/`.
3. **Prepare follow-up one-call probes** for `osem_create` and `physhm_open`.
4. **Keep the base chain frozen.** `index.html` returns to `payload.js` after
   each probe session.

---

## 7. Documentation rules

- Keep firmware, dumps and keys out of the repository.
- GitHub-friendly Markdown: headings, tables, code fences.
- Every hardware result cites the probe tag, return, and any output buffer.
- Unclassified `-1` results are recorded as “blocked or invalid”, not as a
  definitive denial.

---

## 8. Research findings — 2026-11-29

### WS1 — Sony surfaces

- `namedobj_create` (`0x22D`) is **reachable** on 14.00: `(name, 0, 0)`
  returned handle `0x9f` (159).
- The PS4 4.05 type-confusion precondition (`0x4000` flag) likely survives,
  but the exploit consumer (`sys_mdbg_service`, `0x259`) is gated/lethal on
  PS5; there is no `namedobj_ctl` (`0x22F` is `set_vm_container`).
- `osem` ABI is `(name, attr, init, max)`; the earlier `(name, 0, 0)` probe
  used the wrong shape. The public Bagagwa chain's AIO `663` root cause is
  probably patched on 14.00.
- `physhm_open` returns an inert fd; reading the mapping is fatal.
- Next WS1 probe: `namedobj_create [name, 0, 0x4000]` to confirm the
  type-confusion precondition.

### WS3 — Network (new top candidate)

- **CVE-2026-49412 / FreeBSD-SA-26:29**: lock-drop UAF in the
  `IPV6_MSFILTER` `setsockopt` handler; unprivileged LPE class; fixed upstream
  2026-06-09 with no FreeBSD 11 backport. Medium odds it survives on 14.00.
- **Hard prerequisite:** a second thread (`thr_new`, `0x1c7`) is not yet
  confirmed on 14.00. The race cannot be built without it.
- Secondary: routing-socket `RTM_GET` stack leak (PS5-specific; likely
  sanitized on 14.00).
- Decisive low-risk probes: `socket(AF_INET6, SOCK_DGRAM, 0)` then
  `IPV6_JOIN_GROUP` (`12`) + `IPV6_MSFILTER` (`74`, `nsrcs=0`) on fd 5.
- `IPV6_2292PKTOPTIONS` (CVE-2020-7457) is patched by 14.00.

### Revised candidate order

1. `IPV6_MSFILTER` UAF (needs `thr_new`).
2. Sony `namedobj` (reachable; consumer gated).
3. General `umtx_op` / SHM (SHM unconfirmed).
4. Routing-socket `RTM_GET` leak.
5. devfs / sysctl hardware.

---

## 9. WS5 update — libkernel 14.00 dump acquired (2026-11-29)

- `dump/libkernel_web.sprx` is the WebContent-mapped variant. Its `close` stub
  at RVA `0x1c500` and `__error` at `0xf890` match the working exploit.
- Full `_umtx_op` stub entry: **RVA `0x1d740`** in `libkernel_web.sprx`.
- The complete syscall stub table (326 entries) is saved at
  `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`.
- This unblocks errno-capable probes for any syscall by calling the full stub
  (`libkernel_base + LIBKERNEL_WEB_STUBS[num]`).
- Next: `payload.probe15.js` classifies `UMTX_OP_SHM`; then re-run the ambiguous
  Phase 1 probes (`dlsym`, `pipe`, `fcntl`, `osem`, `physhm`, `/dev/mem`) with
  full stubs and real errno.

---

## 10. WS2 close-out — `UMTX_OP_SHM` is dead on 14.00

- Full `_umtx_op` stub (`0x1d740`) works; op 25 create returns `-1` with
  `EFAULT` for both a private stage key and a valid MAP_SHARED page.
- Research: op 25 = `UMTX_OP_SHM`, op 26 = `UMTX_OP_ROBUST_LISTS` in FreeBSD
  11/12/13. CVE-2024-43102 was patched in PS5 FW 8.00; 14.00 is not vulnerable.
  The 14.x SHM handler is stubbed/patched; no fd/VM work.
- No other known `umtx` bug in FreeBSD 11-era code yields kernel R/W.
- **Deprioritize WS2.** Keep the full syscall stub table
  (`LIBKERNEL_WEB_STUBS`) for errno-capable probes.
- Critical path moves to **WS3**: `IPV6_MSFILTER` (CVE-2026-49412), contingent
  on `thr_new` and the IPv6 join/msfilter reachability probes.

### WS3 update — IPv6 base confirmed

`socket(AF_INET6, SOCK_DGRAM, 0)` returned fd `5`. Next: `probe14`
(`IPV6_JOIN_GROUP` 12 + `IPV6_MSFILTER` 74, `nsrcs=0`) on fd 5, then `thr_new`.

### WS3 update — IPv6 MSFILTER handler confirmed

`socket(AF_INET6)` → fd 5, `IPV6_JOIN_GROUP` → 0, `IPV6_MSFILTER` (`nsrcs=0`)
→ 0. The vulnerable handler is present. The race now needs `thr_new` (455);
test it through the full stub for a real errno before building the two-thread
harness.

---

## 11. WS3 blocker — no native thread

- `IPV6_JOIN_GROUP` and `IPV6_MSFILTER` (`nsrcs=0`) both return `0`; the
  CVE-2026-49412 handler is present.
- `thr_new` (full stub 455) returns `-1` with errno `0`; a valid
  `thr_param` + `thr_self` start routine left the TID at `0`. No thread ran.
- Without a second native thread, the `IPV6_MSFILTER` race is **blocked**.
- Next no-thread leads: `AF_ROUTE`/`RTM_GET` KASLR leak, network option
  boundary bugs, devfs ioctls, and broader FreeBSD 11-era CVE search.

### WS3 update — RTM_GET leak is ALIVE on 14.00

`probe22` returned a 456-byte reply and a canonical kernel pointer at
`reply[0x198]`:

```
rtm_leak = 0xffffc50d80d54000
```

This contradicts the 14.10 "sanitized" reports. The routing-socket lane is a
confirmed kernel-pointer/KASLR leak on 14.00. Next: dump the reply range and
classify the leaked pointers (text vs stack), then use the leak in Phase 3.

### WS3 route leak — confirmed, pointer set captured

- Reply: `rtm_msglen=0x1c8`, `rtm_addrs=0x843`, 456 bytes.
- Leaked text-like pointers: `0xffffffffc3a63db7`, `0xffffffffc57fd910`,
  `0xffffffffc6bdc310`, `0xffffffffc3d88650`.
- Leaked direct-map/stack pointers: `0xffffc505...`, `0xffffc50d...`,
  `0xffffff806a1a...`.
- Canary-like value: `0x7070523a21b8922b`.
- This is a KASLR/info leak, not yet a memory-corruption primitive.
- Next: determine whether the `sa_len=0xff` copy-in overflows the kernel stack
  (CVE-2026-3038) or only enables the copy-out; if it is a write, the leaked
  canary/return layout is the exploit material.

### WS3 concurrency wall — fork blocked too

`fork` (2) returns `-1` with errno `0`, identical to `thr_new`. The sandbox
filter fakes the failure, so no second thread or process is available.
CVE-2026-49412 (`IPV6_MSFILTER` race) is **blocked**, not just unprobed.

Consequence: Phase 2 must find a **single-threaded** kernel bug. The rtsock
`RTA_AUTHOR` over-read is the one confirmed single-threaded kernel-memory
access; the next step is to determine whether its source is the user-copied
message (no leak), a kernel stack buffer, or uninitialized kernel heap.

### WS3 unblocked — thr_new works

`sys_thr_new` rejects `param_size > sizeof(struct thr_param) = 0x68`; the
earlier `0x80` probes never reached the kernel's struct parse. With
`param_size=0x68`, `thr_new` returns `0` and writes the new TID to
`child_tid`/`parent_tid`. Native threads are available.

`probe27` tests a self-looping thread (ROP chain on the thread's stage stack,
`pop_rax` start to consume the kernel sentinel). Once validated, the same
mechanism drives `IPV6_MSFILTER(nsrcs=1)` in a loop while the main thread calls
`IPV6_LEAVE_GROUP` on a unique multicast group, which is the CVE-2026-49412
race.

---

## 12. Entry state 2026-11-30 — harness restored, deterministic-first

The userland chain is validated end-to-end again on
`rev=...+winscan+linemodel2` (`VERDICT 168`, `PIVOT_POST result=0xa800000000`,
`POC ret=0`). Known-good configuration: bases `1510/1509`, linear tableOff
model, `PAIR_VARIANT='1700'`, `payload.js`.

Phase 2 is re-ranked around what can produce a **deterministic** kernel write.
The known hardware routes are allocation- or privilege-gated, so the next block
of work is static; a console boot is only spent on a concrete candidate.

### A. Deterministic write hunt (active, no boot)

Status: three static audits are running in parallel (subagents):
`ifioctl`/interface ioctls, `mmap2`/`batch_map`/Sony length surfaces, and the
`imo_grow` experiment design. Results land in
`research/subagent_ifioctl_audit.md`, `research/subagent_length_surfaces.md`
and `research/subagent_imo_grow_design.md`; the ioctl first pass is in
`research/ioctl_audit.md`.

1. **Socket `ioctl`** — **mostly gated** (`research/subagent_ifioctl_audit.md`):
   `soo_ioctl = 0xffffffff805fc5f0` evaluates a Sony credential predicate
   (`0x80810f20`, `(cred[0x60] >> 62) & 1`) before the command switch and
   returns `EACCES` for group `'i'` interface ioctls and the `'f'`/`'s'`
   socket queries (`FIONREAD` etc.). `FIONBIO`/`FIOASYNC` are pre-gate in the
   dispatcher. The conditional audit of `SIOCGIFCONF`, `SIOCIFGCLONERS`,
   `SIOCGIFGMEMB`, `SIOCGIFDESCR`, `SIOCGDRVSPEC`, `SIOCGIFMEDIA` found no
   deterministic write. Groups `'P'` (0x50) and `0x93` skip the gate and call
   `pru_control(so, cmd, data, NULL, td)`; `0x50` has no reachable handler
   (`in_control`/`in6_control`/`unp_control` reject it), while `0x93` is a Sony
   unix-socket family (5 commands) handled by `unp_control` (`0x80b9b290`).
   The 0x93 handlers are memory-safe; the only semantic finding is
   `0x80049301` writing bit `0x10` of `unp+0x68` without a privilege check
   (trace in progress). Separately, a `0x50`/`0x93` command on AF_ROUTE or
   AF_UNIX-DGRAM hits a NULL `pru_control`, fails the CFI check and panics
   deterministically — DoS only, do not run. A one-call `FIONREAD` oracle is
   optional; the static gate is conclusive.
2. **`mmap2` (725), `batch_map` (548), `netgetiflist` (125), `netgetsockinfo`
   (102)** — **audited clean** (`research/subagent_length_surfaces.md`):
   64-bit count/stride arithmetic, checked copyout, `memset` before fill;
   `batch_map`'s unbounded `n` remains DoS only. `set_uevt` (640) is a
   `xor eax,eax; ret` stub. `ipmimgr_call`/`cffmgr_call` wrappers are safe;
   the ~50 IPMI RPC backends are the only remaining static lead there.
   Two unreferenced `memcpy`-to-user variants (`0x8088e5a0`, `0x80aa4f20`) are
   diff-watch items for a later firmware, not primitives in this image.
3. **Devfs `ioctl`** — **audited none** (`research/subagent_devfs_ioctl.md`):
   `random_ioctl` is a 10-instruction stub (FIONBIO/FIOASYNC only; no `RND*`
   code in the image), `/dev/null`/`/dev/zero` return ENOTTY for unknown
   commands, and only fixed 4-byte DIOC/FIO paths exist. No length/struct
   mismatch.
4. **`ipmimgr_call` RPC backends** — **no WebContent primitive**
   (`research/subagent_ipmi_backends.md`): 69 commands, but every backend
   starts with `referIpmiCB` and handles are created only by cmds 0/2/4, with
   cmd 0 authid-gated. Without a handle the backends return ENOENT before any
   copy. Two unproven hypotheses (0x201 reply index, 0x201 event 0x40
   over-release) require a handle a non-system process cannot obtain.
5. **`0x93` unix flag** — **closed** (`research/subagent_ifioctl_audit.md`
   §12, `research/hardware_results.md` probe90 runs 1–4). `0x80049301`
   sets/clears `UNP_CONNECTING` without a privilege check and is reachable
   (`i5/i6/i8=0`), but the race needs a writable AF_UNIX directory: `/tmp`,
   `/user`, `/dev/shm`, `/data` and `/user/home` all fail `bind` (-1). The
   unp_connect2 UAF cannot be triggered from the sandbox.
6. **kqueue/kevent + sendmsg/SCM_RIGHTS** — **done**
   (`research/subagent_kqueue_scm.md`). Confirmed: an empty-`SCM_RIGHTS` cmsg
   leaves the control-chain cursor NULL; a following `SCM_TIMESTAMP` cmsg
   writes an mbuf pointer to VA 0 (deterministic panic; page 0 is unmapped,
   `map_at_zero=0`), not a controlled write. Highest-upside hypothesis: Sony
   `EVFILT -15` (`"kq hrt"`) detach calls a Sony timer cancel with no
   `callout_drain`, then frees the 0x68 hook/knote — a queued/running expiry
   task can touch freed memory. **Probe91 result:** `kqueue`/`kevent` are
   reachable (kq=5) and the stock `EVFILT_TIMER` -7 attaches/deletes
   (`ta5=0`, `td5=0`), but filter -15 attaches fail (`ha5=-1`). This is a
   filter/parameter issue, not reachability. `payload.probe93.js`
   tries the likely parameter variants and leaves the baseline add last so
   `POC_ERRNO` classifies it. **Probe93 result:** filter -15 attaches with
   `EV_ADD|EV_ONESHOT` (`v_oneshot=0`, delete 0); plain `EV_ADD` returns
   EINVAL (22); filter -16 is the null filter (accepts anything). So the Sony
   filter is **reachable with EV_ONESHOT**; the UAF lead is alive. The next
   kqueue step is a cautious 1 ms lifecycle probe, then the race (panic risk).
7. **Sep 9 ↔ Oct 27 structural diff** — **done and VT-confirmed**
   (`research/subagent_kernel_diff.md`): 735 syscalls, 0 interface changes;
   98.4% exact hash match, and Auto-VT independently matched 25,464 functions
   (only 10 unpaired 18–34-byte stubs). Real deltas:
   a 32 KiB length cap in a Sony USB/HID path (`0x80b7bd30`, not WebContent),
   `0x8004501d` interface-ioctl removal, PSLINK/timer hardening, and an
   address-identity fix in the **`netcontrol`** path (`0x80738c20` /
   `0x80cf3cc0`). **Corrected by the dedicated analysis**
   (`research/subagent_netcontrol.md`): it is not a dedupe fix; both builds key
   on `file->f_data` (the socket). The real 14.00 defect is reference ownership
   in the notifier (`cmd 0x20000010`): it copies the socket pointer under the
   locks, drops them, then writes/locks/reads the socket with no reference;
   `cmd 7` + a timed `close` frees it in the gap (UAF, race-gated). Benign
   `payload.probe92.js` **result:** netcontrol is reachable (notifier cmd
   `0x20000010` returns 0 for ifindex 1..4, -1/EIO for 5..8), but that run's
   cmd 3 registrations failed. `payload.probe94.js` **result:** every
   registration succeeds — `reg_-1`, `reg_1..4`, `reg_dgram`, `reg_unix`, and
   `base` all return 0, and every release returns 0. So **cmd 3/7 are
   reachable and balanced** and the notifier (`cmd 0x20000010`) is reachable.
   The UAF sequence (register → notifier vs cmd7/close) is buildable, with one
   caveat: **`close()` never drops a slot's reference**, so an unreleased
   registration is pinned until reboot. Probe94 ended with an unreleased
   `base` (ifindex 1); after enough non-rebooted runs ifp1's three slots fill
   and `cmd 3` returns `5` (EIO) forever. **Probe95 result:** every `cmd 3` and
   `cmd 7` returned -1 (EIO), so the socket was never registered and the race
   never ran — the run proved nothing and the console stayed up. `payload.probe97.js`
   runs balanced diagnostics (wrapper form, stub form, global table) then six
   `register → 1 ms sleep → cmd 7 → close(5)` rounds with one notifier thread.
   **Probe97 result:** the chain returned (the page printed the PID, so
   `settle()` ran) but `PIVOT_POST`, every `POC_RESULT` and `VERDICT` never
   reached `host.py`; the beacon path died during the chain. `payload.probe98.js`
   **result:** the control delivered every beacon (`reg*`/`rel*` = 0, `errno=0`),
   so the notifier thread is safe; but `socket()` returned **fd 7** while the
   plan addressed fd 5 — fd 5/6 are WebKit's own sockets. `close(5)` therefore
   killed WebKit's socket and the beacon path, which fully explains probe97's
   lost beacons; it is no evidence about the UAF. **Never hardcode an fd.**
   Post-chain results also print on-screen. `payload.probe99.js` **result:**
   `POC_ERR P99_NO_SOCKET` + `NATIVE_RET value=0x74` — `native_call()` inside
   `poc_prepare()` hits `NATIVE_RETURN_ADDRESS` (same as probe45), so fd
   discovery cannot live there. TCP bridge fixes: a normal socket call's
   result slot (`stage.backing + RESULT_OFF + index*8`) is a valid netcontrol
   `data` pointer, and raw plan entries (`{raw:[...]}`) allow
   `pop rdi,&buf; mov edi,[rdi]; ret; close_stub` for a run-time fd.
   **Deterministic peer UAF:** `cmd 0x20000024`
   (`0xffffffff80738860`) links `A+0x448 = B` and drops both references;
   `sofree` has no `+0x448` cleanup, so after `close(B)` the notifier follows a
   dangling peer and writes `0xa5` to `peer+0x76` / locks `peer+0xf0`.
   `socketpair()` writes `[fd0, fd1]` into user memory, exactly the cmd 0x24
   layout, so no fd enumeration is needed. `payload.probe100.js` **result:**
   `link24=0 regA=0 ntf=0 relA=0`, pair `[B=5,A=8]`; the sequence is valid but
   the `peer+0x76=0xa5` write is silent and only touches a `struct socket`, so
   there is no R/W path without a controlled socket-zone reclaim. **Pivot back
   to kqueue:** the EVFILT -15 attach allocates `hook = malloc(0x68)`; detach
   cancels without drain and frees it. 0x68 is a malloc bucket reachable with
   controlled bytes via `setsockopt(IP_MSFILTER)` source lists, so the reclaim
   is much stronger. `payload.probe101.js` **result:** `kq=5 arm=0 del=0
   errno=0`, so the normal expiry+detach path is clean. FreeBSD 11.4 malloc
   zones are powers of two (16,32,64,128,...) after rounding to 16, so
   `malloc(0x68=104)` → 112 → **zone 128**. `IP_MSFILTER` with `numsrc=1`
   allocates `1*0x80 = 128` bytes of fully user-controlled data in that same
   zone: a real controlled reclaim. The handler struct is 0x98 bytes with
   ifindex at +0, fmode +4, numsrc +8, group sockaddr at +0x10, and a source
   array pointer at +0x90. **Probe102 first run:** `errno=42 (ENOPROTOOPT)` —
   FreeBSD 11.4 `IP_MSFILTER` is **74**, not 41. **Probe102 second run:**
   `errno=49 (EADDRNOTAVAIL)` — IP_MSFILTER only edits an existing
   membership's source filter (`imo_match_group`), it never joins. It also
   needs a valid nonzero ifindex and the membership on that exact ifp.
   `payload.probe103.js` (**selected, benign**) does `MCAST_JOIN_GROUP (80)`
   with `struct group_req {u32 ifindex; sockaddr_storage group}` then
   `IP_MSFILTER (74)` with the same ifindex/group for ifindex 1..4 (group
   232.1.1.1, source 127.0.0.1). **Probe103 result:** join1..4=0 and
   msf1..4=0, `errno=0` — the handler reaches the 128-byte malloc/copyin.
   **Correction:** 11.4 frees the kss after parsing, so it is a *transient*
   reclaim during the setsockopt, not a persistent one. `payload.probe104.js`
   (**selected, panic-prone**) arms 16 decoy hrt timers + 1 victim (1 ms,
   victim last), sleeps 1.2 ms, deletes the victim (frees the hook), then runs
   3 IP_MSFILTER reclaims whose kss holds a fake hook with
   `ta_func = 0xffffffffdeadbeef`. **Probe104 result:** clean return — the
   1.2 ms sleep let the worker drain 16 decoys and run the victim first.
   `payload.probe105.js` **result:** clean again (64 decoys, 1.05 ms). With
   `hz=1000` a 1.05 ms sleep rounds to 2 ticks while the 1 ms timer fires on
   tick 1, so the worker gets ~1 ms to drain. `payload.probe106.js`
   **result:** clean on all three same-tick attempts (64/128/192 decoys), so
   either the delete cancels the timer before the callout fires or the worker
   always runs the victim first. `payload.probe107.js` **result:** `get=1` with
   the returned event's `data=1`, i.e. the timer fired AND the expiry task
   already ran before the 1 ms-mark syscall. **The kqueue EVFILT -15 detach
   race is not practically reachable** (userland cannot free the hook in the
   sub-microsecond callout->task window). The lane is closed for a timing UAF;
   the IP_MSFILTER reclaim stays as a tool if another free path appears.

   **Peer-write oracle:** `shutdown(driver, SHUT_RDWR)` writes `0xa5` into
   `peer+0x76`; `getsockopt(peer, SOL_SOCKET, SO_ERROR)` returns it (the option
   path at `0x80715185` reads/clears `+0x76`). Deterministic and race-free.
   `payload.probe108.js` **result:** `sp=0 link24=0`, `sh1..3=0`, but
   `accept(peer)` returns EINVAL before the `+0x76` read.
   `payload.probe109.js` **result:** `val1=val2=val3=0xa5`, `val0=0` — the
   peer write and SO_ERROR read-back are confirmed and repeatable.
   `payload.probe110.js` (**selected, Stage B**) creates 32 kqueues with
   EVFILT_READ on S (knote fan-out widens the stale-peer window), hammers
   `shutdown(S)`, closes L mid-window and reclaims its 0x568 socket slot with
   `socket()`, then reads SO_ERROR on the new fd. **Probe110 result:**
   `val=0`, `kret=0`, `sockC=8` — setup/reclaim worked but the close phase
   missed. `payload.probe111.js` (**selected**) synchronizes inside the window:
   knlist_add is SLIST_INSERT_HEAD (newest walked first), so 95 buffering
   knotes are attached first and the waiter's kqueue LAST (walked first); the
   waiter blocks in kevent and is woken by knote_activate during T1's loop,
   then closes L and reclaims. **Probe111 result:** `hret=1` (wake inside the
   window worked) but `val=0` (reclaim lost). Likely CPU placement: if T1 and
   T2 share a CPU, T2 cannot run before T1's write. `payload.probe112.js`
   (**selected, benign**) reads `cpuset_getaffinity` for TID/PID to see the
   allowed CPU mask; `cpuset_setaffinity` is cred-gated. **Probe112 result:**
   `ERANGE (34)` — the handler accepts only setsize 8..16
   (`0x80a4c299`), not 32. **Probe113 result:** both calls return 0; mask
   `00 ea ...` = CPUs 9,11,13,14,15. The process is **not** single-CPU
   confined, so the two-thread race is possible. `payload.probe114.js`
   **Probe114 result:** 270 knotes installed (fd 279), `hret=1`, but `val=0`.
   Free model re-checked (socreate so_count=1 -> soclose sorele -> sofree ->
   sodealloc; no peer ref). `payload.probe115.js` (**selected**) uses five
   waiters, each blocked on its own kqueue at the SLIST head after 200
   buffering knotes, so at least one is scheduled on a different CPU (allowed
   set 9/11/13/14/15), closes L and reclaims it before the write.
8. **AIO/kqueueex/budget remaining Sony** — **done, then Prolapse reopened.**
   (`research/subagent_aio_sony.md`, superseded in part by
   `research/subagent_uaf_vm_aio.md`). The Oct 27 image is **14.20** and adds an
   object-identity token to `aio_multi_delete` (`0x805b8bfc` capture,
   `0x805b8c26` compare, abort `0x805b8d51`). 14.00/14.10 have no such check, so
   the **ABA variant is still a live candidate**: phase 1 resolves/validates
   and drops S; phase 2 re-acquires X without comparing the object. A
   single-mode `aio_submit_cmd` object has `count=1/live=1` and pending queue
   entries; eight generation-bit wraps of the same slot (handle =
   `(gen&7)<<13|slot`) can make phase 2 free a live object's `malloc(0x58)`
   queue entries (zone 128) while they remain linked in the engine TAILQ. The
   aiod later uses `qe+0x40` (fdrop), `qe+0x10` (descriptor), `qe+0x20`
   (reqhdr). Reclaim is the 128-byte user-controlled `IP_MSFILTER` allocation.
   The public kit (`dump/prolapse/prolapse.c`, zecoxao gist, Oct 26) is partial:
   it races same-id deletes and marks stages 4–5 `[TUNE]`; the ABA is the
   untested replacement. The old same-id double-delete remains a no-op.
   `kqueueex`/budget conclusions stand.
9. **VM/mmap/POSIX shm** — **done** (`research/subagent_vm_mmap.md`): no new
   confirmed write/UAF. `get_map_statistics` self-deadlocks under the VM lock
   but is cred bit-62 gated; `get_page_table_stats` `arg0=-1` has an unbounded
   `proc[0x5c0]` index but `set_vm_container` restricts it to {0,1}; `mlock`
   lost the `vm_page_max_wired` check (OOM/DoS); `msync`/`batch_map` are
   DoS/error-mapping deviations. `shm_mmap`'s missing `foff` check is present
   in 11.4 too (not a regression). No WebContent primitive.
10. **Systematic syscall scan** — done from the exported call graph
    (`tools/analyze_reach.py`): 721 syscalls resolved, 4,418 rows in
    `dump/ghidra_out/syscall_reach_offline.csv`. First triage:
    `bind`/`connect`/`bindat` are **safe** (reject `namelen > 0xff` or `< 2`,
    `malloc(namelen)` + `copyin(namelen)`, `sa_len = namelen`);
    `ktimer_create` is **safe** (fixed 0x50 `sigevent` copyin into a 0x80 stack
    buffer). Remaining top candidates: `select`/`poll` (user arrays/fdsets),
    `aio_suspend` (AIO subagent), `shm_open` names, `setgroups`/`utrace`
    (privileged), `mdbg_*`/`ipmimgr` (gated). The CodeBrowser
    `ghidra_syscall_reach.py` now uses `toAddr`/string sysmap keys; rerun it
    if a direct CSV is preferred.
10b. **Sony `EVFILT -15` (`kq hrt`) — reopened, probe135 built (2026-11-30).**
    The expiry hook is `malloc(0x68)` and the detach frees it after a
    wheel-only cancel; the queued expiry task is never cancelled. 14.20
    `0x8051fca0` wraps that free in a `retry while sony_timer_cancel() != 0`
    loop, i.e. Sony changed exactly this free path; 14.00 `0x8051f8c0` frees
    immediately. The task takes the kqueue mutex before touching the hook, so
    a delete that wins that mutex makes the task read `ta_func`/`ta_context`
    from freed memory. `payload.probe135.js` builds a past-deadline decoy
    burst on one kqueue (O(1) wheel inserts, immediate expiry), two blocking
    GET ticklers to slow the drain, six victim knotes armed last, and a
    getpid-sled sweep of `{EV_DELETE; EV_ADD 99 s}` pairs that reclaims the
    freed hook with a live knote and oracles the early activation. Details:
    `research/prolapse_build.md` §13.
11. **`free_stack` (0x26c) — NO-GO (2026-11-30).** The gate misread was
    corrected (`type <= OBJT_SWAP(1) && OBJ_ONEMAPPING`, anon/swap not vnode),
    and 16 KiB VM pages confirmed. But hardware says no: probe132 shows the
    two freed-page aliases still read their patterns after a fresh anon fault;
    probe133 then removed the PTE with `mprotect(PROT_NONE)` (→ `pmap_remove` →
    synchronous `invlpg`) and the refault still returned the same page, so the
    gate did not fire in that shape. Independently, `vm_phys_free_pages`
    inserts at the **tail** of a FIFO free list and anon pages live in
    `VM_FREEPOOL_DEFAULT` while PTE pages come from `VM_FREEPOOL_DIRECT` — no
    reachable allocation reuses them. Closed as DoS / non-weaponizable page
    UAF; do not spend more boots.

Exit: one candidate with a root-cause writeup and a minimal trigger plan.

### B. `imo_grow` write-after-free — **no-go** (2026-11-30)

`research/subagent_imo_grow_design.md` corrects the earlier model and kills the
trigger boot:

- **Chain budget:** `build_call_sequence` costs 18 qwords/call and `ROP_LIMIT`
  is 768 qwords → 42 calls incl. `getpid` = **39 joins** in the stock chain.
  probe85 (36 calls) is already at 85%. The `6384` figure came from an
  enlarged-window experiment, not the checked-in `rop.js`.
- **Mechanisms exist if ever needed:** `ROP_LIMIT = ROP_H + 0xA000` /
  `RESULT_OFF = 0xE000` → 284 calls (256 joins, max=255); one compact
  `thr_new` chain at 40 bytes/join → 1024 joins in ~52 KB. 2048 joins needs
  ~98 KB (out of scope).
- **The blocker is the allocator, not the chain:** `kmem_zmax = 65536`, so
  4088/12264 are both UMA zones (4096/16384), not slab-vs-page. Only
  `max=2047→4095` (98280) uses `uma_large_malloc`. A `M_NOWAIT` slab fails
  only on an empty VM free list; the reachable sink (fd/zone-capped socket
  buffers, ~1–2 GB) sits below the free-page baseline plus pagedaemon.
- **No observable:** both-fail and exactly-one both return `ETOOMANYREFS`; the
  first real attempt is win-or-panic.

Do not spend a boot. The `probe87`/`probe88`/`probe89` labels in the design
report are unimplemented placeholders (1024-join capacity, `RLIMIT_NOFILE`,
trigger); the implemented hardware probe is `payload.probe90.js` (AF_UNIX
reachability).

### C. Second-stage assets (keep warm)

- **CVE-2026-127748** page-cache 1-byte shift: confirmed and precise, but needs
  a plain-ELF or privileged consumer. Revisit if a new file appears in the
  sandbox (`common_ex`, `lib`, managed shell set).
- **rtsock `RTA_AUTHOR` leak**: stable kernel pointers; use as the KASLR
  primitive once a write exists.

### D. Fuzzing (later)

Structure-aware ioctl/setsockopt fuzzing only after a static candidate or a
concrete size/struct mismatch. A panic costs a boot and a repair cycle.

### E. Later-build diff (`dump/kernel.elf`, Oct 27 2026)

`dump/kernel.elf` is a second image with the **same segment layout and size**
but a different build root (`J04018345` vs `J03984597`) and build date. Text
bytes differ 77.7%, rodata 67.5%, data 32.3%; the source-file set is the same,
so this is a full rebuild, not a drop-in patch diff. A byte diff is not
usable. Treat it as a Track B workstream only with structural matching
(Ghidra Version Tracking or decompiler-hash matching) and only after the static
audit block; it is not the immediate path.

### Decision gates

| Gate | Criteria | Action |
|---|---|---|
| P2-A1 | One ioctl/mmap2/batch_map case with a confirmed size or count mismatch | build a one-call trigger |
| P2-A2 | No deterministic mismatch after the audit block | reassess; consider new surfaces |
| P2-B1 | Multi-join mechanism drives 256 joins without destabilizing the chain | attempt the 255→511 growth |
| P2-B2 | One realloc fails while the other succeeds | develop the UAF primitive |
| P2-C1 | Plain-ELF/privileged consumer of a corruptible page appears | weaponize the page-cache write |
