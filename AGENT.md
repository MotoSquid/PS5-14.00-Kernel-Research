# AGENT.md — operating notes for AI agents on Galberik Userland

This file is the onboarding and working memory for any agent that picks up this
repository. It records what is **proven on hardware**, what is **static-only**,
what is **dead**, and how to run the next experiment without wasting a console
boot. Read it before touching code or proposing a probe.

**Cross-session status lives in `PROGRESS.md`.** Read it first, and update it at
every session break with successes, failures, current work and next steps. This
is a standing rule (§1). `AGENT.md` = rules/goals; `PROGRESS.md` = cross-session
status; `research/hardware_results.md` = chronological log. `KERNEL_ROADMAP.md`
is historical and no longer maintained.

Last consolidated from the repository state and `host.log` on 2026-12-03.
Sections **§0.5** and **§14** are the current state; older dated sections are
retained as history. Everything below cites a local file; if a claim is not
backed by a file, it is a hypothesis and is labelled as such.

---

## 0. TL;DR

0. **ACTIVE BUILD (2026-12-03): EVFILT -15 "kq hrt" close-based taskqueue UAF,
   confirmed on retail 14.00.** `close(kq)` frees the 0x68 hook and the knote
   with no `taskqueue_cancel`; the stale expiry task reads `ta_func`/`ta_context`
   from the freed hook. probe371/372 reached **64/64** reclaimed knotes. A
   CFI-valid in-set thunk (`0x80472868` = `mov dword [rdi], esi; ret`) gives
   `write32(ta_context, ta_pending)`. The last step is landing a user-controlled
   persistent zone-128 chunk on a pending hook; see §0.5 and §14. The older
   Prolapse/AIO ABA note is superseded (the 14.00 AIO op table / SHM registry is
   absent); keep `research/prolapse_build.md` as history.

1. **The userland chain works on retail PS5 14.00.** It ends in `VERDICT <pid>`
   and a native ROP chain that can issue arbitrary syscalls from the sandboxed
   WebContent process (uid 1). `14.00-winning-calibration.txt` is the older
   proof; `host.log` has later successes, most recently **`VERDICT 168` with
   `PIVOT_POST result=0xa800000000` on `rev=...+winscan+linemodel2`**.
2. **There is no CPU kernel R/W yet.** GPU memory R/W is confirmed (vmid-0
   only) and a kernel UAF + CFI-valid `write32` thunk exist, but the persistent
   zone-128 reclaim is not landed. No credential patch, no sandbox escape, no
   ELF loader. Do not describe the chain as a jailbreak.
3. **The strongest hardware-confirmed kernel bug is the Sony EVFILT -15
   taskqueue UAF** (item 0). CVE-2026-127748 remains a deterministic 1-byte
   page-cache deletion via `tcp_pulloutofband()` + loopback `sendfile(2)`, but is
   **not weaponizable from WebContent yet** because every reachable code
   container is SELF/PRX.
4. **The debug menu is an RCMgr registry feature**, and `regmgr_call(0x214)` is
   `EPERM` for WebContent. Reaching it needs code execution in a more
   privileged process, not just the current ROP harness.
5. **Known-good state:** `rev=packed-winnerview-self-read1+winscan+linemodel2`,
   bases `1510/1509`, `winner_anchor=41`, `POC_SCRIPT='payload.js'`. Calibration
   is tableOff-only (linear `0xA0` model); the carrier index is a lottery and is
   not an input. The `WINNER_SCAN` diagnostic stays, but nothing may allocate in
   the thenable between the model and the pre-placed stage strings (see §10).
   **Footprint limit (2026-12-03):** this calibration tolerates only the
   ~617-byte `payload.js` base. POC scripts of 798/865/952 bytes all crash at
   the POC load — the script's compiled-code allocations reclaim the freed fake
   object before the capture. To carry a probe it must fit the base footprint,
   or the spray must be re-tuned for the larger POC. Combine with the
   deterministic CAL (no `CAL_ADD`; branch = table-cell parity) already in
   `arw.js`.
6. **One exploit run per fresh WebContent process.** Guide reloads reuse the
   process and its spray; a second run in the same process can report
   `WINNER idx=30` and abort calibration. Most "flaky" results are this, not a
   code bug. Helper threads from an aborted probe also survive a page reload;
   hard power-cycle between serious runs.

---

## 0.5 Current state — achievements and crossroads (2026-12-03)

**Goal:** from the confirmed WebContent chain, a reliable kernel write or
control-flow primitive, then uid 0 / sandbox escape / debug menu.

**Ambition:** the answer exists. A private 14.10 kernel chain is known, and our
own 14.00 UAF is now confirmed on hardware. "Blocked" is never final: record
exactly why a lane failed, then find the next surface or bend the current one.
Crash, reboot and data loss are acceptable; bricking is not.

**Achieved:**
- WebKit UAF + ROP + arbitrary syscalls from sandboxed WebContent (the existing
  chain; see §4).
- **GPU memory read+write** in the vmid-0 space via `/dev/gc` (`COPY_DATA
  src_sel=2` and `WRITE_DATA dst_sel=2`), verified at two addresses/values
  (probe355/356). No CPU bridge yet.
- **KASLR/stack/heap leak** via the RTM_GET `RTA_AUTHOR` over-read
  (`reply+0x170/0x180`); the slide has been `0x5e220000` on recent boots, with
  a hardcoded fallback used only for experiments.
- **EVFILT -15 "kq hrt" close-based taskqueue UAF confirmed** on retail 14.00
  (probe371/372: 64/64 reclaimed knotes). The stale task reads
  `ta_func`/`ta_context` from the freed `malloc(0x68)` hook.
- **Kernel write primitive identified:** the CFI-valid in-set thunk
  `0x80472868` does `write32(ta_context, ta_pending)` (16-bit value).

**Current blocker — the reclaim.** We can free the hooks and prove stale tasks
execute, but landing a user-controlled *persistent* zone-128 chunk on a
*pending* hook is order/timing dependent. Zone 128 accepts ~63..126 bytes (128
rounds to zone 256); `bind`/iovec sprays are transient or one-at-a-time. The
measured arm cost drifted from 1681-1897 ns (the 64/64 boots) to 1053-5401 ns,
and an `a` sweep of 0.4-2.5 now gives `pollD=0`. Next: an order-independent
persistent spray (`aio_submit_cmd` count=3, 120-byte arrays) or another
primitive. Full detail is in `research/pivot_findings.md` (top status + final
section); the chronological log is `research/hardware_results.md`.

---

## 0.6 Team roles and delegation (standing, 2026-12-04)

- **The AI agent is the Project Lead.** It owns technical direction, lane
  priorities, static analysis, probe design, and the session record. It decides
  when a lane is exhausted, what the next experiment is, and how to spend a
  console boot. It must justify closures at the instruction/hardware level.
- **The operator is co-owner and vice lead.** They own the hardware, run every
  probe, and hold final say on risk (crash/power-cycle tolerance) and direction.
  The lead proposes; the operator disposes.
- **Delegate whenever it is faster or safer than serial work.** Use subagents
  for independent static audits, disassembly sweeps, and parallel lane analysis.
  The lead remains responsible for synthesizing the results, verifying every
  load-bearing claim at the instruction level, and recording it in `PROGRESS.md`
  and `research/hardware_results.md`.
- **Subagent output stays in the repository.** Every delegated audit writes its
  full report to `research/subagent_<topic>.md` (new file). Do not
  write to `/tmp` or any external directory: if a subagent cannot save, the lead
  must capture the result in the repo before the session ends.
- **Never delegate the hardware.** Only the operator runs probes on the console.
- **A lane closes only with a named mechanism and a named next surface.**
  "Blocked" is a checkpoint, not an ending; the lead must state the missing
  primitive or the next candidate before ending a session.

---

## 1. Mission, scope, and rules of engagement

- **Goal:** from the confirmed WebContent userland chain, obtain kernel
  read/write, then privilege escalation (uid 0 / unsandboxed), and finally
  access to the PS5 debug menu. Current status: `PROGRESS.md`; historical
  definition of done: `KERNEL_ROADMAP.md` §9.
- **Target:** retail PS5, firmware **14.00** (`Neko.1400` WebKit), kernel built
  **Sep 9 2026** (`J03984597` build tree), WebContent sandbox, uid 1.
- **Authorization:** research code, only on hardware you own and are authorised
  to test (`README.md` §Security and legal). No Sony firmware, dumps, or keys
  are committed; `dump/` and `config/` are git-excluded.
- **Operator directive (standing, do not lose this):** the exploit **exists and
  has already been found and exploited**; the public scene simply has no
  released 14.00/14.10 kernel path (a private 14.10 chain is known to exist).
  Our mandate is to find **our own** route in, not to wait for a public release.
  **Nothing is impossible. This will be hard.** The operator fully understands
  that and has appointed the agent as Project Lead. Therefore "blocked" is never
  final: record exactly why a lane failed, then find the next surface or the
  next way to bend the current one. Persistence is the job. The only hard limit
  is the hardware-risk discipline below (crash/reboot/data loss are acceptable;
  bricking is not) — protect the console, but do not stop.
- **Session-continuity rule (standing):** `PROGRESS.md` is the cross-session
  summary of successes, failures, current work and next steps. Read it at the
  start of every session; update it before ending a session or when the chat is
  split. If a lane closes, record the exact reason there (and in the relevant
  `research/` note) so the next session does not repeat it.
- **Publication rule:** this repository is the public research snapshot. Do not
  publish Sony firmware, dumps, SELF/PRX modules, console keys, or third-party
  material. Keep `dump/`, raw beacon logs, and local scratch out of the repo.
  Check `git status`/`git log` before any commit.
- **Editing rule:** the upstream public README describes only the validated
  userland chain. It is not a status board for the current research. Keep it
  accurate if you change user-visible behaviour, but do not treat it as the
  source of truth for Phase 2.

---

## 2. Target facts (verified from local dumps)

| Fact | Value | Evidence |
|---|---|---|
| Kernel image used for 14.00 analysis | `dump/kernel_1400/kernel_1400.elf`, build string `Sep  9 2026`, build root `J03984597` | `strings`, ELF headers |
| Kernel text VA / file offset | `VA 0xffffffff80210000` at file offset `0x10000`; **file offset = VA − 0xffffffff80210000 + 0x10000** for every segment | ELF program headers |
| Other kernel image | `dump/kernel.elf` is a **different, later (Oct 27) build**. Do not mix addresses between the two | `md5sum` differs; `research/hardware_results.md` 2026-11-30 |
| Syscall table | `dump/sysent_1400.csv` (`num,num_hex,narg,name,thunk,handler,is_text`) | local extraction |
| WebContent libkernel | `dump/libkernel_web.sprx`; **file offset = RVA + 0x4000** | stub bytes verified |
| Full stub table | `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` (326 entries) | generated from the dump |
| WebKit | `Neko.1400`, offsets shared with 14.10; `document/en/ps5/src/firmware/offsets/14.00.js` | diffed and device-tested |
| Kernel base | FreeBSD 11.0-era (`__FreeBSD_version 1100122`) with Sony cherry-picks; merge horizon roughly mid-2026 | `research/kernel_landscape_1400.md` §0.1 |
| Sandbox | uid 1, `is_in_sandbox = 1`; no kernel-side syscall filter was identified — verdicts are per-syscall `EPERM`/`ENOSYS`/bad-argument results | `PHASE1_REPORT.md`, `research/free_stack_analysis.md` §3 |

**Verified handler addresses (14.00 image):**

| Function | Address | Note |
|---|---:|---|
| `tcp_pulloutofband` | `0xffffffff809eb210` | vulnerable shift, no `M_WRITABLE` |
| `free_stack` (0x26c) | `0xffffffff80ce2980` | sysent row 620, narg 0 |
| `IPV6_MSFILTER` handler | `0xffffffff80b0f490` | **fixed shape** (malloc/copyin before lookup) |
| `im6o_grow` / `imo_grow` | `0xffffffff80b0f8b0` / `0xffffffff80b1e460` | partial-`realloc` write-after-free |
| `blockpool_map` | `0xffffffff80bb7700` | OOB gated by `mmap_dmem` authid |
| `mmap_dmem` | `0xffffffff80ce2a90` | rejects nonsecure WebCore |
| `regmgr_call` (0x214) | `0xffffffff80d15a70` | EPERM for WebContent |
| `route_output` (rtsock) | `0xffffffff80d079d0` | bounded `sa_len`; leak only |

**libkernel_web RVAs used by the exploit:** `lk_errno=0xf890` (`__error`),
`lk_close=0x1c500` (stub → `lk_close+7` is the raw syscall wrapper),
`lk_umtx_op=0x1d740`, `lk_notify=0x49a0`, `thr_exit` stub `0x1b6d0`,
`free_stack` stub `0x1b5b0`.

---

## 3. Repository map and source-of-truth order

```
host.py                     HTTPS host + beacon receiver + fake DNS launcher
scripts/fakedns.py          DNS responder for manuals.playstation.net
certs/                      local TLS material (self-signed, dev only)
document/en/ps5/            served User's Guide page and exploit source
  index.html                selects PAIR_VARIANT and POC_SCRIPT
  src/core.js               logger, beacons, SYSCALL table, native_syscall()
  src/main.js               bootstrap + post-chain hooks
  src/webkit/arw.js         CSSFontFace UAF, reclaim, calibration, packed graph
  src/native/boot.js        stage locate, CFI graph, resolve_kernel, pivot
  src/native/rop.js         ROP chain builder
  src/native/call.js        native_call(): capture, chain, restore
  src/native/arena.js       stage arena allocator
  src/userland.js           file/module/sysctl helpers
  src/poc/payload*.js       POC plans (see §10 and Appendix A for the live ones)
  src/firmware/offsets/     per-firmware RVAs + generated libkernel stubs
  src/firmware/calibration/ per-firmware heap geometry
dump/                       kernel/libkernel/WebKit dumps, Ghidra exports, tooling (git-excluded)
research/                   Phase 2 notes and audits
tools/                      offline probe parser / sanity test
```

**Source-of-truth order when documents disagree:**

1. Bytes in `dump/kernel_1400/kernel_1400.elf` / `dump/libkernel_web.sprx`
   (re-derive; do not trust a quoted address without checking).
2. `host.log` beacons from a specific run (append-only; find the `BOOT` tag).
3. `research/hardware_results.md` (chronological, dated entries).
4. The dedicated analysis file (`research/free_stack_analysis.md`,
   `research/blockpool_analysis.md`, `research/audit_*.md`).
5. `PHASE1_REPORT.md` / `PHASE2_PLAN.md` / `KERNEL_ROADMAP.md`.
6. `README.md` — public description of the userland chain only.

Known staleness: `research/audit_sony_objects.md` §3.1 (`free_stack`) is
superseded by `research/free_stack_analysis.md`, and §3.2 (`blockpool`) is
superseded by `research/blockpool_analysis.md` (page unit is 64 KiB, not
16 KiB). `CALIBRATION_ATTEMPT_LOGS.md` predates the libkernel dump and WS5.

---

## 4. Capability matrix (what the chain can and cannot do)

| Capability | Status | Where / note |
|---|---|---|
| WebKit UAF + 192-byte reclaim | confirmed on device | `src/webkit/arw.js` |
| Arbitrary **userland** read | confirmed | `read_memory()`, max 0x10000 per call |
| CFI-valid native callback | confirmed | `pack_callback_graph()` |
| Arbitrary native call / ROP (≤6 args) | confirmed | synchronous, in the WebContent process |
| Raw syscall with arbitrary args | confirmed | `targets.syscall_wrapper` = `lk_close + 7` |
| GPU memory read/write (vmid-0) | confirmed | `/dev/gc` PM4: `COPY_DATA src_sel=2`, `WRITE_DATA dst_sel=2` (probe355/356); GPU VA only, no CPU bridge |
| Kernel KASLR/stack/heap leak | confirmed | RTM_GET over-read, `reply+0x170/0x180`; slide varies per boot (0x5e220000 on recent runs) |
| Kernel UAF (taskqueue) | confirmed | EVFILT -15 close trigger, 64/64 reclaimed knotes (probe371/372) |
| Kernel write | **not landed** | CFI-valid thunk `0x80472868` = `write32(rdi,esi)`; persistent zone-128 reclaim is the blocker |
| Errno-capable syscall | confirmed | call `LIBKERNEL_WEB_STUBS[n]` or `OFFSETS.lk_umtx_op`; `POC_ERRNO` |
| Native threads (`thr_new`) | confirmed | `param_size` must be `0x68`, not `0x80` |
| Second process (`fork`) | blocked | returns `-1`, sandbox fakes failure |
| Kernel read / write | **not achieved** | no candidate primitive yet |
| Sandbox escape | **not achieved** | page-cache write is a lead, not code exec |
| Debug menu / RCMgr | blocked | `regmgr_call` EPERM |

Paths/fds observed in WebContent: `/dev/{null,zero,urandom,random}`, AF_INET,
AF_INET6, AF_ROUTE and `socketpair` sockets, font/app-data files. Blocked:
`dlsym`, `jitshm_*`, `KERN_PROC_*` sysctls, `/dev/mem`, `/dev/kmem`, `/dev/bpf`,
`/dev/dri/*`, `/dev/ion`, `/dev/gpu`, `mdbg_service`.

---

## 5. Confirmed bugs and primitives (not yet kernel R/W)

### 5.1 CVE-2026-127748 — page-cache 1-byte shift (CONFIRMED on hardware)

`tcp_pulloutofband()` shifts the receive mbuf left by one byte without checking
`M_WRITABLE`. With loopback TCP + `sendfile(2)`, the mbuf backs onto the file's
page cache, so WebContent can delete one byte at an attacker-chosen offset in a
file it can only read; the rest of the mbuf shifts left, and the page cache is
shared with `mmap`.

- Repro: `payload.probe64.js` / `payload.probe65.js`; writeup in
  `PAGE_CACHE_WRITE_CONFIRMED.md`.
- Formula (as measured): `target_offset = sendfile_offset + (sbytes & 0xffff)`;
  pages below `0x5000` are not `sf_buf`-backed in the tested font. (The write-up
  also phrases this as `(nbytes + 1) & 0xffff - 1`, which is the same value only
  when the low 16 bits do not wrap; use the `sbytes & 0xffff` form.)
- Limits: every reachable code container (`libSceAgc`, `citroncore`,
  shell managed DLLs) is **SELF/PRX** (`54 14 f5 ee`), decrypted by the loader,
  so corrupting the container does not change mapped code. `common_ex` is empty
  and `libSceNKWebKit.sprx` is not visible in the sandbox.
- Status: keep as a second-stage primitive. It becomes useful with a plain-ELF
  consumer, a privileged consumer of a shifted config page, or a parser bug.
  Do not spend boots re-confirming it.

### 5.2 rtsock `RTA_AUTHOR` over-read (CONFIRMED, leak only)

`RTM_GET` with `RTA_AUTHOR` (`sa_len=0xff`, `AF_INET6`) copies 28 user bytes into
a stack `sockaddr_in6`, then `bcopy(sa, cp, 256)` reads 128 bytes past a
128-byte `sockaddr_storage`. The reply contains stable text/data pointers
(`0xffffffffc3a63db7`, `0xffffffffc57fd910`, `0xffffffffc6bdc310`,
`0xffffffffc3d88650`) and the constant `0x7070523a21b8922b`. This is a
deterministic KASLR/ROP input, **not a write**. Details:
`research/hardware_results.md` 2026-11-30.

### 5.3 `setsockopt` sandbox-filter bypass via option-name bit 23 (CONFIRMED)

Passing `name | 0x800000` sets the "trusted" flag in Sony's policy hook, skips
the option block-list and the audit, and clears the bit before the real handler
runs. `probe81` proved it on IPv6: a normal `IPV6_JOIN_GROUP` returned `0`
without joining, while the bypassed call reached the real handler and returned
`EADDRNOTAVAIL` for a non-multicast group / missing interface. Not memory
corruption by itself; it is a reachability multiplier.

IPv4 observations (`probe82`–`probe85`): `IP_ADD_MEMBERSHIP` on `lo0` returns
`0`, a repeat returns `EADDRINUSE` (48), and 32 consecutive distinct joins
(31→63 membership-array growth) all return `0` with errno `0`. **Open:** because
the probes join normally first, the first bypassed join is already a duplicate;
it is not yet settled whether IPv4 joins need the bypass at all. Do not restate
"the bypass re-enables IP_ADD_MEMBERSHIP" as proven.

### 5.4 `im6o_grow` / `imo_grow` write-after-free (static, **no-go** on this console)

When one of the two `M_NOWAIT` `realloc()`s in the growth helper succeeds and the
other fails, the error path frees the new block while the socket still holds the
old pointer; the next join/leave writes through freed memory. Needs ~2047
memberships and a targeted allocator failure. Audit:
`research/audit_socket_options.md` §2.1. `probe85` confirmed 32 distinct IPv4
joins on one socket (`j0..j31` all `0`, `leave0` `0`, `VERDICT 101`), i.e. the
31→63 growth runs clean; the failure path has not been provoked. `probe86`
attempts memory pressure with 384 sockets × 63 groups but is wired through the
dead post-boot path (see §10).

**No-go (2026-11-30, `research/subagent_imo_grow_design.md`):** the stock chain
carries only 39 joins (18 qwords/call, `ROP_LIMIT` 768); an enlarged window
reaches 256 joins and one compact thread chain 1024. But `kmem_zmax = 65536`
means the 4088/12264 reallocs are UMA-zone allocations, and a `M_NOWAIT` slab
fails only on an empty VM free list. The reachable socket-buffer sink
(~1–2 GB, fd/zone-capped) cannot empty it, and both-fail vs exactly-one both
return `ETOOMANYREFS`. Do not spend a boot; `probe89` is do-not-run.

---

## 6. Dead ends — do not spend boots or audit time

| Target | Why dead |
|---|---|
| `IPV6_MSFILTER` / CVE-2026-49412 | 14.00 handler does malloc+copyin before the lookup; upstream fix present |
| `UMTX_OP_SHM` / CVE-2024-43102 | op 25 returns `-1`/`EFAULT`; patched since PS5 8.00 |
| `free_stack` (0x26c) | **CLOSED for R/W (2026-11-30)**. Gate is `type <= OBJT_SWAP(1) && OBJ_ONEMAPPING` (anon/swap, not vnode), but probe132/133 show the page is not freed in the private-anon shape and, more decisively, freed anon pages go to the **tail** of the DEFAULT-pool FIFO free list while PTE pages allocate from DIRECT. No reachable allocator reuses them. DoS / non-weaponizable page UAF. Do not re-run |
| `blockpool_map/unmap/batch/move` OOB | needs a type-`0x0b` entry; only `mmap_dmem` creates one and it rejects nonsecure WebCore authid |
| `namedobj` type confusion | create is reachable, but the PS4 consumer `mdbg_service` is gated/lethal; no `namedobj_ctl` |
| `regmgr_call` / debug-menu keys | EPERM through the full stub |
| `jitshm_*`, `physhm_*` mapping, `dlsym` | EPERM/inert/lethal; no memory primitive |
| Relapse / Bagagwa (Sony AIO 663) | patched on 14.00 (waiter nodes moved to the caller stack) |
| Prolapse (Sony AIO 662 ABA) | **closed on 14.00**: op 25 is `_usem2`, not `UMTX_OP_SHM`; the `umtx_shm` registry write side is absent from the image. CVE-2024-43102 is unreachable by construction. Keep `research/prolapse_build.md` as history |
| Sony `EVFILT -15` "kq hrt" hook | **CONFIRMED on hardware (2026-12-03)**: 14.00 detach frees the `malloc(0x68)` hook and knote without `taskqueue_drain`; the queued expiry task reads `ta_func`/`ta_context` from freed memory. `EV_DELETE` is sub-µs; `close(kq)` is the reachable trigger (probe371/372, 64/64). The old `IP_MSFILTER` 128-byte reclaim was the wrong zone (256). See §0.5 and §14 |
| `netcontrol` double-`fdrop` | patched 12.02 |
| SysV IPC CVEs | all SysV entries route to one 10-byte stub |
| `/dev/mem`, `/dev/kmem`, `/dev/bpf`, GPU devices, `KERN_PROC_*` | absent or denied |
| `fork` | blocked; use `thr_new` (`param_size=0x68`) |

---

## 7. Toolchain and commands

Everything runs from the repository root.

```sh
# Serve the chain to the console (needs 443/53; sudo on Linux/macOS)
sudo python3 host.py

# Offline: syntax-check the exploit sources
node --check document/en/ps5/src/webkit/arw.js
node --check document/en/ps5/src/native/boot.js

# Offline: probe-plan sanity test (no console)
node tools/test_probe_plan.js

# Offline: WINNER_SCAN diagnostic test (no console)
node tools/test_winner_scan.js

# Offline: calibration model regression test (no console)
node tools/test_calibration_model.js

# Summarize POC results from a log
python3 tools/parse_probe_log.py host.log
python3 tools/parse_probe_log.py host.log --run 2
```

Dump analysis:

```sh
# Kernel text slice: VA -> file offset
#   off = VA - 0xffffffff80210000 + 0x10000
python3 - <<'EOF'
d = open('dump/kernel_1400/kernel_1400.elf','rb').read()
va = 0xffffffff809eb210
off = va - 0xffffffff80210000 + 0x10000
print(d[off:off+64].hex(' '))
EOF

# libkernel_web stub bytes: off = RVA + 0x4000
python3 - <<'EOF'
d = open('dump/libkernel_web.sprx','rb').read()
rva = 0x1c500
print(d[rva+0x4000:rva+0x4000+16].hex(' '))
EOF

# syscall lookup
grep ',0x26c,' dump/sysent_1400.csv
```

Ghidra: `dump/ghidra_export.py`, `dump/ghidra_audit.py`,
`dump/ghidra_follow.py`; exports land in `dump/ghidra_out/`. A project lock can
be held by the GUI — use `dump/tmp_audit/` or a read-only copy. PyGhidra
scripts need `#@runtime PyGhidra`.

**Beacon handling:** `beacon(tag, data)` buffers; `flush_beacons()` sends. Do not
add flushes in the middle of `STAGE_LOCATED`/`resolve_kernel` — the allocation
causes OOM (documented in `CALIBRATION_ATTEMPT_LOGS.md`).

---

## 8. Hardware workflow and safety

### Run loop

1. Full cold boot (or fully close the User's Guide so WebContent exits).
2. Start `sudo python3 host.py`; confirm DNS and 443 bind.
3. Console: Settings → User's Guide; accept the certificate once per profile.
4. Watch `host.log`. The run is only meaningful if `BOOT` shows a fresh
   `keyNonce` and `WINNER` shows `idx=40` (the `tableOff` varies between
   `0x33f0`, `0x3440` and `0x36c0`; see §10).
5. Record the outcome before reloading the page. A reload is **not** a fresh
   process.

### Probe shape

- POC scripts live in `document/en/ps5/src/poc/`; select with
  `window.POC_SCRIPT` in `index.html`.
- The stage always prepends `getpid`; `poc_run()` returns the extra calls as
  `{ rax?, address, args, tag }`.
- Keep the plan small. The reliable shape is one syscall plus `errno()`; larger
  batches OOM the stage boot. `poc_prepare()` runs after the stack-capture
  passes and before the pivot; it resets `adjust_toggle`.
- `poc_run()` output is executed in the pivot pass, inside the sandboxed
  process; results come back as `POC_RESULT`, `POC_OUT`, `POC_ERRNO`.
- **After the stage boot completes** (e.g. from `main.js`, `poc_finish`, or
  `poc_prepare`), `native_call()` is not reliable: it re-captures the stack,
  gets a JS address (`0x74`) as the saved return, and throws
  `NATIVE_RETURN_ADDRESS` (confirmed by probe45 and probe99). Keep syscalls in
  the main chain. For a run-time fd, use the result slot: a normal socket call
  stores rax at `stage.backing + RESULT_OFF + index*8`, and that address works
  as a netcontrol `data` pointer. For value arguments like `close(fd)`, use a
  raw plan entry (`{raw:[...]}`) with `pop rdi,&buf; mov edi,[rdi]; ret`
  (WebKit RVA `0x25b5a51`) before the close stub.

### Safety

- One exploit run per cold boot; do not loop the chain in one process.
- `free_stack` is closed for exploit work (probe132/133): the gate does not
  fire in the private-anon shape and the allocator (FIFO + pool split) blocks
  reclaim anyway. Do not re-run. `physhm` mapping probes remain lethal.
- A page-cache shift persists for the boot even on a read-only mount. Use a
  different font page after a test, and confirm the randomized app directory
  (`/RY4BD8rpuW/...`) per cold boot.
- A kernel panic reboots the console and may trigger repair. Treat the console
  as a dedicated test unit; keep notes before the next attempt.

---

## 9. Beacon and failure map

| Beacon | Meaning |
|---|---|
| `BOOT` | geometry, variant, nonce; proves a fresh process |
| `WINNER idx=…` | the carrier reclaim site; **not** a pair-index predictor. `shift` is the model input |
| `WINNER_SCAN` | diagnostic census of every carrier matching the winner test (`tag=EARLY|LATE`, `n`, per-candidate `i/id/w/t/toff`); see §10 |
| `STRING_SCAN` / `CTX_SCAN` | measured carrier index; compared with the prediction |
| `CAL_*` / `SPLIT_TARGET` | calibration target, branch (`string`/`dash`), chunk |
| `PACKED_SELF_READ` | packed CSS graph round-trip self-read passed |
| `STAGE_READY` / `STAGE_LOCATED` / `READER` | native stage located and readable |
| `ROUNDTRIP_GATE` | CFI graph / gadget round-trip exact |
| `PC_PRE` / `SETTER_RETURN` / `PIVOT_POST` | capture passes and pivot |
| `POC_RESULT` | one per extra call: `idx, tag, rax, ret` |
| `POC_OUT` | first 64 bytes of a registered output buffer |
| `POC_ERRNO` | thread-local errno after the final `errno()` call (later syscalls overwrite it) |
| `VERDICT` | final result; `<number>` is `getpid()`, anything else is a failure code |

Common aborts: `INCONCLUSIVE_CAL_INDEX_DRIFT`,
`INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT`, `CAL_GEOMETRY_MISMATCH`,
`THENABLE_STAGE_BOUNDS`, `STAGE_SIGNATURE_MISMATCH`, `OOM`/no beacon after
`STAGE_LOCATED`. The first two mean the measured index disagrees with the
prediction — do **not** loosen the check; fix the geometry or use a fresh
process.

---

## 10. Current working-tree state (important)

- `main` is 2 commits ahead of `origin/main` at `3fa8178` ("Document 14.00 as
  tested and validated"). The current research work is uncommitted: ~11
  modified files and ~100 untracked probe and report files.
- The live chain is
  **`rev=packed-winnerview-self-read1+winscan+linemodel2`**, **validated
  end-to-end on 2026-11-30**: `WINNER idx=31|tableOff=0x36c0|shift=3`,
  `STAGE_VALIDATE branch=dash|checks=72`, `ROUNDTRIP_GATE exact=1`,
  `VERDICT 168`, `PIVOT_POST result=0xa800000000`, `POC ret=0`. That run also
  proves the allocation-neutral fix: the same winner 31 failed
  `STAGE_ADDRESS_VALIDATION` on the previous build.
  `PAIR_VARIANT='1700'`, `FACE_CARRIER_COUNT=2000`, `STREAM_PAIR_COUNT=1700`,
  stage `0x20000`.
- `calibration/14.00.js` is `early_string_index=1510`, `early_dash_index=1509`,
  `stage_bias_cells=11`, `winner_anchor=41`. `14.00-winning-calibration.txt`
  records the older chain (`1510/1510`, runtime index 1517); treat it as
  historical, not as the current geometry.
- **Resolved (2026-11-30): the measured pair index is linear in `tableOff`.**
  One pair = 2 ordinal cells = `0xA0` bytes, so
  `shift = round((0x3850 - tableOff) / 0xA0)` and
  `predict_indices = EARLY_* + shift`. Validated against **630 runs / 19
  distinct tableOff-branch pairs: 628 exact**; the two misses are documented
  outliers from distinct heap states (`idx=45/0x1e10`, `idx=14/0x2130`).
- **Superseded:** the `winner_delta` term, the `0x140`/`*2` bucket formula, the
  ±8 clamp and `TABLE_DRIFT` are all gone. They were approximations of the
  `0xA0` line; `0x3940:2` was the provisional entry that exposed it.
- **Allocation rule (hard-won):** nothing may allocate between
  `find_winner()`/the model and the 12 pre-placed stage strings. The stage
  strings land at `plan.all_bases` only if the allocation sequence matches the
  known-good build. `predict_indices()` was removed (object), the bounds object
  became booleans, and the `WINNER_SCAN` collect moved to the end of the
  thenable for exactly this reason. Do not add objects/strings there.
- `WINNER` logs `shift` only. On a `THENABLE_BOUNDS` failure read the beacon
  (`toff|shift|page0|chunk|s_slot|d_slot|...|bad`): if `slot + 11 > 203`, that
  offset's true placement crosses a page and is unusable with the current
  12-cell layout, regardless of model.
- `index.html` selects **`payload.js`** for the model-validation run. If you
  deliberately run probe86, note that `main.js` calls `uaf_exhaust()` after a
  successful chain; that path uses post-boot `native_syscall()` and dies at
  `NATIVE_RETURN_ADDRESS` (`rsp=…|value=0x74`), so its pressure loop belongs in
  `poc_run()` or a pre-staged thread chain.
- `boot.js` contains `find_libkernel_symbol()` (ELF dynsym parser). It is dead
  code kept for reference; it OOMs if used during the stage boot. `lk_umtx_op`
  is in `offsets/14.00.js` and exposed as `targets.umtx_op_fn` (used by
  `payload.probe15/16`); the base chain uses the generated stub table instead.
- Comment drift: `STAGE_SIZE` is `0x20000` while the comment above it says
  "0x12000". Trust the value, not the comment.

---

## 11. Next actions, ranked

> **Superseded by §14 (2026-12-03).** The list below is the 2026-11-30 state and
> is retained as history. The current blockers and next actions are in §14.

1. **Freeze this known-good snapshot.** The operator does not want commits;
   record the rev, calibration, winning `host.log` run and console state in a
   dated note. Re-verify with one cold-boot run before any further geometry
   change.
2. **AF_UNIX `0x93` race is closed.** `0x80049301` (clear `UNP_CONNECTING`)
   is reachable (`i5/i6/i8=0`), but the unp_connect2 race needs a writable
   AF_UNIX directory and every candidate (`/tmp`, `/user`, `/dev/shm`, `/data`,
   `/user/home`) fails `bind` (-1) on the real socket. Do not spend more boots.
   The static block is exhausted: ioctl gated, devfs/random stub, IPMI
   handle/authid-gated, length surfaces clean, `imo_grow` no-go.
3. **Systematic syscall map is in hand.** `tools/analyze_reach.py` BFSes the
   exported call graph: 721 syscalls, 4,418 rows. `bind`/`connect`/`bindat`
   are safe (`namelen <= 0xff`, `malloc(namelen)` + `copyin(namelen)`);
   `ktimer_create` is safe (fixed 0x50 copyin into 0x80 stack). Remaining
   triage: `select`/`poll`, `aio_suspend`, `shm_open`, privileged/gated paths.
4. **kqueue lead (active).** `research/subagent_kqueue_scm.md`: confirmed
   SCM_RIGHTS NULL-page write (DoS; page 0 unmapped) and a Sony `EVFILT -15`
   (`"kq hrt"`) attach/detach that cancels a timer without `callout_drain` and
   frees the 0x68 hook/knote — possible UAF. Probe91: `kqueue`/`kevent` work,
   stock `EVFILT_TIMER -7` attaches, filter -15 fails. Probe93: filter -15
   attaches with `EV_ADD|EV_ONESHOT` (plain EV_ADD = EINVAL); so the UAF lead is
   reachable. Next kqueue step is a 1 ms lifecycle probe, then the race (panic
   risk). Reset `POC_SCRIPT` to `payload.js` after each probe run.
5. **netcontrol is not a dedupe fix.** `research/subagent_netcontrol.md`:
   both builds key on `file->f_data` (the socket); the real 14.00 defect is
   reference ownership in the notifier (`cmd 0x20000010`) — locks dropped, then
   the socket is written/locked/read without a reference; `cmd 7` + a timed
   `close` frees it in the gap (UAF, race-gated, panic-prone). Probe94:
   cmd 3/7 and the notifier are all reachable (`reg_*`/`rel_*` = 0), so the UAF
   sequence is buildable, but `close()` never drops a slot's reference: an
   unreleased registration stays pinned until **reboot**. Probe94 leaks one
   `base` slot on ifindex 1; enough non-rebooted runs fill the three slots and
   `cmd 3` returns `5` (EIO) forever. **Probe95 result:** all `cmd 3`/`cmd 7`
   returned -1 (EIO), so nothing registered and the race never ran (console
   fine). `payload.probe97.js`: balanced diagnostics (wrapper/stub/global) then
   six `register → 1 ms sleep → cmd 7 → close(5)` rounds with one notifier
   thread. **Probe97 result:** the chain returned (PID printed, so `settle()`
   ran) but all beacons after `PC_PRE pass=2` were lost — the beacon path died
   mid-chain. Probe98 (control): every beacon arrived, `reg*`/`rel*`=0, so the
   thread is safe — but `socket()` returned **fd 7** and the plan addressed
   **fd 5**, which is WebKit's own socket. `close(5)` killed WebKit's socket
   and the beacon path; probe97's loss is fully explained by the hardcoded fd
   and is no evidence about the UAF. **Never hardcode an fd.** Post-chain
   results are also printed on-screen (`poc_screen` in `boot.js`).
   `payload.probe99.js` (selected→failed): `poc_prepare` socket discovery hit
   `NATIVE_RETURN_ADDRESS` (`0x74`), confirming native_call cannot run there.
   In-chain fd source: the result slot of a normal socket call; raw plan
   entries close a run-time fd. **Peer UAF (corrected):** `cmd 0x20000024`
   sets `A+0x448=B` and drops both refs, but `sodealloc` *does* clear the peer
   (`0x807108ea mov [peer+0x448],0`) and stops/drains the callouts, so a
   quiescent link cannot dangle. The UAF is only for an **in-flight** callback
   or state-machine pass that captured the peer before teardown. The wide
   window is in `0x80715b40` (shutdown/netabort): peer captured at
   `0x80715c94`, a full `0x80b2d650` call at `0x80715cc1`, use at
   `0x80715d3c` — see `research/subagent_netcontrol_siblings.md`. `socketpair()` writes `[fdB, fdA]` into user memory, matching
   the cmd 0x24 layout. `payload.probe100.js` **result:** `link24=0 regA=0
   ntf=0 relA=0`, pair `[B=5,A=8]`; valid but silent, and the write only hits
   a `struct socket`. Full reboot required. **Pivot to kqueue EVFILT -15:**
   attach allocates `hook=malloc(0x68)`, detach cancels without drain and frees
   it. `malloc(0x68=104)` → 112 → **zone 128** (zones are 16,32,64,128,...),
   and `IP_MSFILTER(numsrc=1)` allocates 128 user-controlled bytes in that same
   zone → a real controlled reclaim. Handler struct: ifindex +0, fmode +4,
   numsrc +8, group sockaddr +0x10, source-array pointer +0x90.
   `payload.probe101.js` result: `arm=0 del=0 errno=0` (lifecycle clean).
   `payload.probe102.js` result: `errno=49 (EADDRNOTAVAIL)` — IP_MSFILTER
   (74) edits an existing membership's source filter, it does not join.
   `payload.probe103.js` result: join1..4=0, msf1..4=0 — the 128-byte
   malloc/copyin is reached. But 11.4 frees the kss after parsing: it is a
   transient reclaim during the setsockopt, not persistent.
   `payload.probe104.js` result: clean (16 decoys, 1.2 ms — the worker ran the
   victim before the delete). `payload.probe105.js` result: clean (64 decoys,
   1.05 ms rounds to 2 ticks while the timer fires on tick 1, so the worker
   drains). `payload.probe106.js` result: clean on all three same-tick attempts
   (64/128/192 decoys) — either the delete cancels before the callout or the
   worker always wins. `payload.probe107.js` result: non-blocking GET at 1 ms
   returns the event with `data=1`, so the timer fired AND the expiry task
   already ran. **The EVFILT -15 detach race is not practically reachable**
   (the callout->task window is sub-microsecond). Kqueue lane closed for a
   timing UAF; keep the transient IP_MSFILTER 128-byte reclaim as a tool.
   **Peer-write oracle:** `shutdown(driver, SHUT_RDWR)` writes `0xa5` into
   `peer+0x76`; `getsockopt(peer, SOL_SOCKET, SO_ERROR)` returns it.
   `payload.probe108.js` result: link+shutdown succeed, but accept returns
   EINVAL before the +0x76 read. `payload.probe109.js` result:
   `val1=val2=val3=0xa5` — peer write + SO_ERROR read-back confirmed and
   repeatable. `payload.probe110.js` (selected, Stage B): 32 EVFILT_READ
   kqueues on S widen the stale-peer window; hammer shutdown(S), close L
   mid-window, reclaim with socket(), read SO_ERROR. Probe110 result:
   `val=0` (phase missed). `payload.probe111.js` (selected) synchronizes:
   95 buffering knotes first, waiter kqueue LAST (SLIST head -> walked first),
   waiter blocks in kevent and is woken inside T1's loop, then closes L and
   reclaims. Probe111: `hret=1` (wake worked) but `val=0`; likely T1/T2 share a
   CPU. cpuset_getaffinity works (setsize 8..16): mask 00ea.. = CPUs
   9,11,13,14,15, so not single-CPU. probe114: 270 knotes, `hret=1`, `val=0`.
   Free model re-checked (socreate so_count=1 -> soclose/sorele -> sofree ->
   sodealloc; no peer ref). `payload.probe115.js` (selected): five waiters on
   separate head kqueues after 200 buffering knotes, so at least one runs off
   T1's CPU, closes L and reclaims.
6. **AIO/Sony and VM/mmap are closed — with two live hypotheses reopened.**
   AIO: Relapse/Bagagwa `aio_multi_wait` is patched in 14.00 (waiter nodes are
   on the caller stack). **Prolapse `aio_multi_delete` (662) is a live
   hypothesis on 14.00/14.10**: phase 2 re-acquires the entry exclusively but
   never compares the object to phase 1's; a single-mode `aio_submit_cmd`
   object has `count=1, live=1` and pending queue entries, and eight
   generation-bit wraps of the same slot can make phase 2 free a live object's
   `malloc(0x58)` queue entries (zone 128, reclaimable by 128-byte
   `IP_MSFILTER`). The Oct 27 image is **14.20** and adds exactly the identity
   token. Public kit: `dump/prolapse/prolapse.c` (zecoxao gist, partial; stages
   4–5 need on-console tuning). VM/mmap: no new write/UAF. Remaining live leads:
   Prolapse ABA and Sony `EVFILT -15` (the earlier closure was unsound; the
   0x68 hook is a 128-byte general-malloc object freed without
   `taskqueue_cancel`). See `PHASE2_PLAN.md` §12 and
   `research/subagent_uaf_vm_aio.md`, `research/subagent_uaf_network.md`.
3. **`imo_grow` is on hold — no-go (2026-11-30).** The chain can be extended
   (256 joins via an enlarged window; 1024 via one compact thread chain), but
   the allocator model kills the trigger: `kmem_zmax = 65536` makes the relevant
   reallocs UMA-zone allocations, and the reachable socket-buffer sink cannot
   empty the VM free list on this console. Both-fail and exactly-one also
   return the same `ETOOMANYREFS`. See `research/subagent_imo_grow_design.md`;
   `probe89` is do-not-run.
4. **Audit the unaudited P1 surfaces** from `research/unaudited_surface.md` §3:
   `ioctl` on inherited fds, `evf_*`, `thr_set_ucontext`, `mmap2`,
   `batch_map`, and the rest of the `setsockopt` option switch. Prefer static
   work; each hardware confirmation costs a boot.
5. **Evaluate CVE-2019-5607 (SCM_RIGHTS `f_count` leak)** as the strongest
   memory-corruption candidate: `socketpair` and `sendmsg` are confirmed
   reachable, and the 2019 fix may never have been merged. Design a
   non-destructive leak/refcount detector first.
6. **Keep the rtsock leak as the KASLR primitive** for Phase 3; classify the
   four stable pointers against the 14.00 kernel/module layout offline.
7. **Only after a kernel R/W primitive:** patch credentials/sandbox state, then
   consider the RCMgr debug-menu keys or an ELF loader. Do not design the debug
   menu path around `regmgr_call` from WebContent; it is EPERM.

Kill criteria: if a surface returns `EPERM`/`ENOSYS` through the full stub, mark
it blocked and move on. If a probe produces no beacon after `STAGE_LOCATED`,
treat it as OOM/geometry, not as a kernel result.

---

## 12. Evidence and documentation rules

- Every hardware claim cites a run: `BOOT` nonce, probe tag, return value, and
  any `POC_OUT`/`POC_ERRNO`. `research/hardware_results.md` is the running log.
- Distinguish **confirmed on hardware**, **static analysis**, and
  **hypothesis**. Use those words. A `-1` is "blocked or invalid", never proof
  of absence unless the errno is classified through a full stub.
- When new analysis contradicts an older note, say which file supersedes which
  (e.g. `free_stack_analysis.md` supersedes `audit_sony_objects.md` §3.1).
- Keep probes in `document/en/ps5/src/poc/` with the next number; one idea per
  probe; keep the base chain intact. Reset `POC_SCRIPT` to `payload.js` when a
  probe session ends.
- **Session continuity:** update `PROGRESS.md` at every session break with
  successes, failures, current work and next steps. It is the first file the
  next session reads; `AGENT.md` is the rules and `research/hardware_results.md`
  the chronological log.
- Publication is limited to this repository's source, probes, and written
  notes. Never add firmware, dumps, keys, or third-party material.

---

## 13. Pitfalls that have already cost time

- **Reloading the Guide instead of restarting** — the second run in the same
  process shifts the spray and fails calibration (see §10).
- **Adding beacons/flushes during stage boot** — the allocation OOMs
  `resolve_kernel`; beacons are buffered on purpose.
- **Assuming the raw `lk_close+7` stub sets errno** — it does not. Use a full
  stub when the result matters.
- **Assuming `thr_new` param size 0x80** — it is rejected; `0x68` is correct.
- **Using the carrier winner index as a pair-index predictor** — the census
  showed it varies (30/31/34/40) without moving the measured index; use the
  `0xA0` table-offset relation.
- **Patching a ±1 calibration residual with a per-offset table** — the old
  drift entries were an artifact of the coarse `0x140` bucket formula; the
  measured index is `round((0x3850 - tableOff)/0xA0)` and needs no table.
- **Adding an allocation in the thenable's pre-placement window** — it shifts
  the 12 stage strings off `plan.all_bases` and yields
  `PACKED_CLEANUP_UNSAFE|STAGE_ADDRESS_VALIDATION|mi=0`.
- **Using the wrong kernel image** — `dump/kernel.elf` and
  `dump/kernel_1400/kernel_1400.elf` are different builds.
- **Treating a vnode as the `free_stack` target** — the gate is
  `type <= OBJT_SWAP(1) && OBJ_ONEMAPPING(0x2000)`, i.e. **anonymous/swap
  objects only**; the vnode path (type 2) is a no-op. But the corrected lane is
  also closed: probe132/133 show no free in the private-anon shape, and freed
  anon pages sit at the **tail** of the DEFAULT-pool FIFO while PTE pages come
  from DIRECT. `free_stack` is a DoS, not R/W.
- **Trusting a quoted address without re-deriving it** — the Ghidra exports are
  hints; the disassembly is the evidence.
- **Post-boot `native_syscall()`** — `NATIVE_RETURN_ADDRESS`; keep calls in the
  chain.

---

## Appendix A — offsets and addresses quick reference

WebKit 14.00 (`offsets/14.00.js`, shared with 14.10): `wk_client_ap=0x324db28`,
`wk_function_ap=0x3145ab0`, `wk_function_slot2=0x7e0b60`,
`wk_fake_client_vtable=0x324d8a0`, `wk_pivot=0x2ab821e`,
`wk_capture=0x2ab81fb`, `wk_ret=0x1750`, `wk_pop_rax_ret=0x3c71e`,
`wk_pop_rdi_ret=0x288b2`, `wk_pop_rsi_ret=0x1ee7a`,
`wk_pop_rdx_ret=0x29420c`, `wk_pop_rcx_ret=0x80537`,
`wk_pop_r8_ret=0x8ce1c`, `wk_pop_r9_ret=0x80536`,
`wk_store_rax_ret=0x385af`, `wk_pop_rsp_ret=0xa1488`,
`wk_errno_got=0x3352240`, `wk_strerror_got=0x3352260`.

libkernel_web 14.00: `lk_errno=0xf890`, `lk_close=0x1c500`,
`lk_umtx_op=0x1d740`, `lk_notify=0x49a0`.

Probes worth keeping: `payload.js` (base), `payload.probe64/65` (page cache),
`payload.probe81–85` (sockopt bypass / membership growth),
`payload.probe86` (pressure attempt, currently wired wrong),
`payload.probe75/80` (do not rerun: free_stack crashes).

Reports: `PROGRESS.md` (status), `research/hardware_results.md` (log),
`KERNEL_ROADMAP.md` (historical plan), `PHASE1_REPORT.md` (sandbox map),
`PHASE2_PLAN.md` (workstreams and dated findings), `SANDBOX_MAP.md` (raw
probes), `PAGE_CACHE_WRITE_CONFIRMED.md` (CVE-2026-127748),
`research/kernel_landscape_1400.md` (CVE/merge-window analysis),
`research/unaudited_surface.md` (next audit targets),
`research/audit_socket_options.md`, `research/audit_sony_objects.md`,
`research/audit_sony_buffers.md`, `research/free_stack_analysis.md`,
`research/blockpool_analysis.md`, `research/hardware_results.md`.

## Scratch / artifact policy (2026-12-03)

All analysis scratch - disassembly byte extracts, scans, agent output, logs -
lives under `research/scratch/` **inside this project**. Do not write project
artifacts to `/tmp` or `/tmp/opencode`; that tree is volatile and held 3.6 GB of
research that almost got lost. `research/scratch/README.md` explains the layout
(including the preserved Ghidra decompilation) and how to regenerate the large
Ghidra projects. The tree is gitignored (derived data), like `dump/`.
Canonical conclusions still go in `research/*.md`.

---

## 14. Current state detail and next actions (2026-12-03)

This section supersedes §11. Read §0.5 first for the one-paragraph version.

### 14.1 What is new since 2026-11-30

- **GC/AGC `/dev/gc` is open and the ring is usable.** GPU memory **read**
  (`COPY_DATA src_sel=2`, TC/L2) and **write** (`WRITE_DATA dst_sel=2`) are
  hardware-confirmed at two addresses/values (probe355/356). Config-register
  read/write and raw PM4 execution in the vmid-0 ring also work. GPU R/W is
  solved; there is **no CPU bridge** (system/default apertures are not identity
  windows; no reachable VA maps the vmid-0 page tables).
- **RTM_GET KASLR leak.** The `RTA_AUTHOR` over-read returns stable
  text/data pointers; slide = `reply+0x170 - 0xffffffff83b5c310`, cross-checked
  by `reply+0x180`. It also leaks a stack pointer, the canary, and heap
  pointers. Slide varied historically; recent boots are `0x5e220000`.
- **EVFILT -15 UAF confirmed (the live lead).** See §14.2.
- **Closed by evidence:** `fork`/mp3/dmem all require cap bit 62
  (`(caps>>62)&1`); the socket layer is hardened (known SCM_RIGHTS/fd CVEs
  patched; only an empty-SCM_RIGHTS NULL-page DoS; the AF_UNIX connect race
  needs a bind, denied); `_umtx_op` op 25 is `_usem2` (not SHM) and the
  `umtx_shm` registry write side is absent; AIO/Sony-table, netcontrol, PFS,
  blockpool, `free_stack` are closed or DoS-only.

### 14.2 EVFILT -15: the confirmed UAF and the write thunk

- `0x8051f8c0` (14.00 detach) calls `sony_timer_cancel`, sets `KN_DETACHED`,
  and frees the `malloc(0x68)` hook and the knote with **no**
  `taskqueue_cancel`/`taskqueue_drain`. 14.20 adds the retry loop around the
  cancel, i.e. Sony's own fix.
- Filter -15 timespec is a **128-bit fixed point** `{u64 sec, u64 frac}` with
  `frac = 2^64*seconds`; `0x8051f790` clamps to a 100 us floor
  (`2^64/10000`). `sony_timer_schedule` `0x80cecc50` adds it to the current
  128-bit time.
- The `EV_DELETE` window is sub-microsecond (probe104-107). The reachable
  trigger is `close(kq)` after arming K timers; probe371/372 reached 64/64
  reclaimed knotes (poll 5 then 59). A third poll stalled the ROP pivot.
- Worker order (`0x806f3860`): STAILQ dequeue (`task = hook+0x48`) ->
  `ta_pending` (hook+0x50) -> `ta_func` (hook+0x58) -> `ta_context`
  (hook+0x60) -> `call`. CFI is **enforced**; the reporter ends in `ud2`.
- The in-set thunk `0x80472868` jumps to `0x80e30f60`
  (`mov dword [rdi], esi; ret`), with `esi = ta_pending` (u16) and
  `rdi = ta_context`. This is the write primitive. `0x80472120` is the
  legitimate expiry task.

### 14.3 Reclaim facts and hard-won pitfalls

- **Zone 128 accepts ~63..126 bytes**; exact powers of two round up. A 128-byte
  `bind`/`IP_MSFILTER` is **zone 256** and can never reclaim the hook. Use
  104-120.
- `bind` namelen 104-120: `getsockaddr` does `malloc(namelen)+copyin`; transient.
- A 7-iovec `sendmsg` array is `malloc(112)` in zone 128. The main-thread
  sendmsg honours `SO_SNDTIMEO`; a raw helper-thread sendmsg **blocks forever**
  (does not return through the timeout) and therefore holds its chunk.
- `thr_new` rejects `stack_size=0x200`; **0x400 works**, with the stack buffer
  allocated at `0x800`. The original thread probes (394-403) created no threads
  and their zeros were meaningless.
- Thread budget is ~8: use 7 holders + 1 diagnostic, and create the diagnostic
  first.
- `kevent` GET with a NULL timeout **blocks** when there are no events; pass a
  zero `timespec` pointer for a non-blocking poll.
- The knote oracle is confounded by allocator order: `armD` must reuse the
  burst's freed knotes for an event, so `pollD=0` can mean "no backlog" or
  "reclaimed the wrong end". Do not treat it as a clean hook-state measure.
- Main-thread `armC -> close -> armD` completes (probe372/377) but hung when
  followed by `sendmsg`/binds (386/387/391). The helper context completes but
  produced `pollD=0` (405/406).
- `a` sweep 0.4/0.7/1.0/2.5 with K 700-1200 all gave `pollD=0` in the current
  regime; the measured arm cost drifted from 1681-1897 ns to 1053-5401 ns.
  Stop blind sweeps.
- Userland OOM at round 0 after many boots = stale helper threads surviving a
  reload. Hard power-cycle; the 617-byte base payload then boots cleanly.
- The ROP chain limit is `0x1800` bytes (768 qwords). 40 tiny `sendto` calls
  overflow it; use one large non-blocking send to fill a socket buffer.

### 14.4 Next actions (ranked)

1. **Order-independent persistent zone-128 spray.** `aio_submit_cmd`
   (syscall 669, `0x805ba970`) count=3 allocates a persistent 120-byte
   descriptor array. Verify the app-ctx gate, the array lifetime, and the
   qe/reqhdr side allocations before building. Fallback: the next reachable
   persistent user-controlled zone-128 allocation.
2. **Non-fatal write oracle.** Write 128 to `maxfilesperproc`
   (`0xffffffff83b60428 + slide`); then `poll(129)` must return `EINVAL` while
   `poll(128)` returns 0. This proves `write32` from the UAF without a panic.
   Then target a gate/cred field with the same thunk.
3. **If the reclaim stays out of reach:** the GC CPU bridge (map the vmid-0
   page-table page, or a GPU-buffer UAF via a spoofed fence) is the alternative.
4. Keep the RTM leak for the slide. A hardcoded `0x5e220000` is a test fallback
   only; a wrong slide fails CFI and panics with
   `cfi_check_fail callee=...`, which leaks the real slide.

### 14.5 Probe files worth keeping

- `payload.probe371/372` — EVFILT close-burst and the 64/64 confirmation.
- `payload.probe355/356` — GPU memory read/write verification.
- `payload.probe381` — non-fatal `maxfilesperproc` write oracle (main-thread).
- `payload.probe394-411` — thread/holder/reclaim attempts and the timing sweep.
- `payload.base.js` — the 617-byte minimal payload; also the environment
  isolation test (if this OOMs at round 0, the console/browser is at fault).
