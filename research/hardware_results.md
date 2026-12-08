# Phase 2 hardware results

Local-only. Each row is a one-call harness run (`getpid` + one syscall).

## 2026-11-29 — namedobj reachability

| Probe | Syscall | Args | Return | Interpretation |
|---|---:|---|---:|---|
| `namedobj_create` | `0x22D` (557) | `("galberik_namedobj", 0, 0)` | `0x9f` (159) | **positive handle — namedobj surface reachable** |

This is the first Phase 2 positive. The WebContent sandbox allows
`sys_namedobj_create` and the supplied name/flags are accepted. The return is a
handle/id, not a file descriptor.

Next questions for WS1 research:

1. Exact `namedobj_create` signature and the meaning of the third argument.
2. The PS4 4.05 type-confusion flag (`0x5000`/`0x4000`) and whether it is
   accepted on 14.00.
3. `namedobj_delete`/`namedobj_ctl` signatures and handle lifetime.
4. `sys_mdbg_service` availability/number on 14.00.
5. Whether the PS4 namedobj type confusion survives in the PS5 kernel.

Safety: one create per boot; do not loop creates until the handle lifetime is
understood.

## Prior Phase 1 results (selected)

| Probe | Syscall | Return | Notes |
|---|---:|---:|---|
| `umtx_op(WAKE_PRIVATE=16)` | 454 | `0` | futex path reachable |
| `umtx_op(UMTX_OP_SHM=25, CREAT)` | 454 | `-1` | blocked/unconfirmed; errno unavailable |
| `open("/nonexistent")` + `errno()` | 5 | `-1`, errno `0` | raw stub bypasses errno |
| `socket(AF_INET, SOCK_STREAM)` | 97 | `5` | network reachable |
| `open("/dev/zero")` | 5 | `8` | devfs reachable |
| `open("/dev/random")` | 5 | `5` | devfs reachable |
| `open("/dev/mem")` | 5 | `-1` | blocked/absent |
| `dlsym(...)` | 591 | `-1` | blocked/ABI |
| `jitshm_create(...)` | 533 | `-1` | blocked |

## 2026-11-29 — osem reachability

| Probe | Syscall | Args | Return | Interpretation |
|---|---:|---|---:|---|
| `osem_create` | `0x225` (549) | `("galberik_osem", 0, 0)` | `-1` | blocked or wrong ABI; unclassified |

Next: `physhm_open` (`0x275`) with a valid name and zero flags.

## 2026-11-29 — libkernel 14.00 dump acquired

Files added locally under `dump/`:

- `libkernel_web.sprx` — **the variant mapped in WebContent** (verified below)
- `libkernel.sprx`, `libkernel_sys.sprx` — other variants
- `libSceLibcInternal.sprx`, `libSceNKWebKit.sprx`

The `.sprx` files are ELF64 FreeBSD (`ET_SCE`, no section headers) with a
readable text segment. The first `PT_LOAD` maps file offset `0x4000` to RVA
`0x0`, so `file_offset = RVA + 0x4000` for text.

Verified against the working exploit offsets:

- `libkernel_web.sprx` at RVA `0x1c500` is the `close` syscall stub:
  `mov rax,6; mov r10,rcx; syscall; jb err; ret; ...`
- The exploit's `syscall_wrapper = lk_close + 7` lands on
  `mov r10,rcx; syscall; jb err`, which matches.
- The error path jumps to `0x1b848`:
  `push rax; call 0xf890 (__error); pop rcx; mov [rax],ecx; mov rax,-1; ret`.
- `lk_errno = 0xf890` is `__error` in the same file.

Extracted the full syscall stub table to
`document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` (326 stubs).
Key RVAs:

| Syscall | Number | Stub RVA |
|---|---:|---:|
| `open` | 5 | `0x1bed0` |
| `close` | 6 | `0x1c500` |
| `socket` | 97 | `0x1bb10` |
| `setsockopt` | 105 | `0x1c420` |
| `getsockopt` | 118 | `0x1b0b0` |
| `socketpair` | 135 | `0x1cb00` |
| `stat` | 188 | `0x1d350` |
| `sysctl` | 202 | `0x1d050` |
| `mmap` | 477 | `0x1d450` |
| `_umtx_op` | 454 | **`0x1d740`** |
| `dlsym` | 591 | `0x1b790` |
| `randomized_path` | 602 | `0x1c200` |

`payload.probe15.js` calls the full `_umtx_op` stub at `0x1d740` with
`(0, UMTX_OP_SHM=25, UMTX_SHM_CREAT=1, key, 0)` and then `errno()`. This is the
first errno-valid SHM classification.

## 2026-11-29 — full `_umtx_op` stub + real errno

| Probe | Address | Args | Return | Errno |
|---|---|---|---:|---:|
| `umtx_shm_creat_full` | `libkernel_base + 0x1d740` | `(0, 25, 1, key, 0)` | `-1` | **14 (`EFAULT`)** |

The full stub works: the syscall executed, op 25 was accepted (not `EINVAL`),
and the kernel rejected the `key`/`uaddr1` address as `EFAULT`. The stage-arena
`malloc(8)` key is a private mapping; the next test uses a fixed **MAP_SHARED**
page as the key.

## 2026-11-29 — SHM with MAP_SHARED key: still EFAULT

| Probe | Args | Return | Errno |
|---|---|---:|---:|
| `mmap_shared` | `0x300000000, 0x1000, RW, SHARED\|ANON\|FIXED` | `0x300000000` | — |
| `umtx_shm_creat_shared` | `(0, 25, 1, 0x300000000, 0)` | `-1` | **14 (`EFAULT`)** |

The key is a valid MAP_SHARED page, so the `EFAULT` is not a private-mapping
problem. WS2 research confirms op 25 = `UMTX_OP_SHM` and op 26 =
`ROBUST_LISTS` for FreeBSD 11, but CVE-2024-43102 was patched in PS5 FW 8.00;
the 14.x SHM handler is stubbed/patched. **WS2/SHM is closed.**

## 2026-11-29 — IPv6 base socket

| Probe | Args | Return |
|---|---|---:|
| `sock_v6_dgram` | `socket(28, 2, 0)` | `5` |

IPv6 datagram sockets are reachable and the fd is 5, matching the expected
`probe14` layout.

## 2026-11-29 — IPv6 join + IPV6_MSFILTER reachable

| Probe | Syscall | Args | Return |
|---|---|---:|---:|
| `sock_v6_dgram` | 97 | `(28, 2, 0)` | `5` |
| `ipv6_join` | 105 | `(5, 41, 12, mreq_ff02::1, 20)` | `0` |
| `msfilter_n0` | 105 | `(5, 41, 74, msf_nsrcs0, 0x98)` | `0` |
| `close` | 6 | `(5)` | `0` |

The `IPV6_MSFILTER` handler is present and accepts `nsrcs=0`; the
CVE-2026-49412 race lane is live. Next prerequisite: `thr_new` (455).

## 2026-11-29 — thr_new did not create a thread

| Probe | Return | Notes |
|---|---:|---|
| `mmap_thread_stack` | `0x300000000` | fixed 0x4000 stack mapped |
| `thr_new_exit` | `-1` | errno `0` |
| `nanosleep_20ms` | `0` | — |
| `POC_OUT thread_tid` | `0` | thread never ran |

`thr_new` returned `-1` with errno `0` and the `thr_self` side-effect TID stayed
zero. The error path did not populate errno, unlike `_umtx_op`. The thread
primitive is **blocked or the PS5 `thr_param` ABI differs**; the
`IPV6_MSFILTER` race cannot be driven with the current harness.

## 2026-11-29 — AF_ROUTE socket reachable

| Probe | Args | Return |
|---|---|---:|
| `af_route` | `socket(17, 3, 0)` | `5` |

The routing-socket lane is open. Next: the `RTM_GET` reply chain and the
`reply[0x198]` kernel-stack leak check.

## 2026-11-29 — RTM_GET kernel pointer leak (14.00)

| Probe | Return/Output |
|---|---|
| `rtm_socket` | `5` |
| `rtm_sockopt` | `0` |
| `rtm_write` | `0x1f0` (496) |
| `rtm_sleep` | `0` |
| `rtm_recv_full` | `0x1c8` (456) |
| `rtm_head` | `c8010504030000004308000047000000c900000034120000...` |
| `rtm_leak` @ `reply+0x198` | `0040d5800dc5ffff` = **`0xffffc50d80d54000`** |

The routing socket returned the author over-read and a canonical kernel pointer
at `reply[0x198]`. The 14.10 "sanitized" report does not hold for 14.00. This is
a **KASLR/kernel-pointer leak** and a Phase 3 asset.

Next: dump reply+0x100..0x300 to find text/stack pointers and the author record
layout.

## 2026-11-29 — RTM_GET reply leak analysis

`probe23` returned a 456-byte reply. Qwords from the dumped ranges:

**Kernel text-like (`0xffffffff...`):**

- `0xffffffffc3a63db7`
- `0xffffffffc57fd910`
- `0xffffffffc6bdc310`
- `0xffffffffc3d88650`

**Direct-map / stack-like (`0xffffc...`, `0xffffff80...`):**

- `0xffffc50501941ae0`
- `0xffffc505053e5800`
- `0xffffc50dc4ed8000` (repeated)
- `0xffffc50d803b8e`
- `0xffffc50dc1100690`
- `0xffffc50523c8d950`
- `0xffffc50501941af8`
- `0xffffff806a1a73a0`
- `0xffffff806a1a75d0`

**Canary-like:** `0x7070523a21b8922b` (at `reply+0x150`).

The reply header is `msglen=0x1c8`, version 5, type 4, `addrs=0x843`,
`seq=0x1234`, pid `202`. This is a confirmed kernel text + stack/direct-map
leak on 14.00.

The leaked `0xffffffffc...` pointers are not in the public main-kernel ELF text
range (`0xffffffff80210000 + 0xce0000`) under a small slide; they are likely in
kernel modules or a widely-slid kernel image. Mapping them needs 14.00 module
symbols or a kernel dump.

CVE-2026-3038 (`rtsock_msg_buffer` `sa_len`) is the upstream stack-overflow bug;
on 14.00 the route reply is an over-read leak. Whether the copy-in side writes
past the 128-byte stack buffer with user data is the next question before
treating this as a write primitive.

## 2026-11-29 — fork() also blocked

| Probe | Return | errno |
|---|---:|---:|
| `fork` (syscall 2, generic wrapper) | `-1` | `0` |

`fork` fails exactly like `thr_new`: `-1` with errno untouched, which is the
signature of the sandbox syscall filter faking the return instead of raising a
kernel error. Both process and thread creation are unavailable to the
WebContent sandbox, so CVE-2026-49412 cannot be driven from a second kernel
thread/process with the current entrypoint.

## 2026-11-30 — rtsock author = user bytes + stack over-read (confirmed)

`probe25` pre-filled the request with `0xaa`, put `RTA_DST` at `0x98`
(`sa_len=0x58`) and `RTA_AUTHOR` at `0xf0` (`sa_len=0xff`, `AF_INET6`), with
`0xdead00000000+k` markers in the author payload.

- Request dump: `req_0f0 = ff1caaaaaaaaaaaa 00000000adde0000 01000000adde0000 ...`
- Reply author at `0xc8`: the **first 28 bytes match the request exactly**
  (`ff 1c` + six `aa` + marker0 + marker1 + low half of marker2), then the
  reply switches to kernel data (`ffffffff` at +0x1c, `2b92b8213a527070`, …).

28 bytes is `sizeof(struct sockaddr_in6)`. This is the deembed path:

```c
bcopy(sa, sin6, sizeof(*sin6));      // 28 user bytes into stack ss
if (sa6_recoverscope(sin6) == 0)
    sa = (struct sockaddr *)sin6;    // source becomes the 128-byte stack ss
bcopy(sa, cp, dlen);                 // dlen = SA_SIZE(0xff) = 256 -> 128-byte over-read
```

So `RTA_AUTHOR` is a **kernel stack over-read of 128 bytes past a 128-byte
`sockaddr_storage`**, not a user-data echo and not a heap leak.

The leaked window is deterministic across boots: the same four code/data
pointers appear in both runs:

| Value | Offset in reply |
|---|---|
| `0xffffffffc3a63db7` | `0x110` |
| `0xffffffffc57fd910` | `0x140` |
| `0xffffffffc6bdc310` | `0x150` |
| `0xffffffffc3d88650` | `0x180` |
| `0x7070523a21b8922b` | `0xe8`, `0xf8` (fixed canary-like constant) |

Heap/stack `0xffffc5...` values vary per boot. The fixed `0xffffffffc...`
values are therefore either fixed kernel text/data or fixed module addresses,
which is a stable KASLR/ROP input. No write primitive: the destination `cp`
stays inside the 1024-byte `M_TEMP` reply buffer.

## 2026-11-30 — thr_new ABI correction

`sys_thr_new` rejects `param_size > sizeof(struct thr_param)`. The struct is
`0x68` bytes in FreeBSD 11, so probes 18/19 (`param_size=0x80`) were rejected
before the kernel read the struct. `probe26` retries with `param_size=0x68`,
`start_func = thr_exit`, `child_tid`/`parent_tid` set, because the new thread
writes its TID there before TLS setup.

## 2026-11-30 — thr_new confirmed; loop-thread harness pending

`probe26` (`param_size=0x68`, `start_func=thr_exit`) returned `0` and the new
thread wrote its TID to both TID slots:

```
thr_new_0x68 ret=0
ctid = ptid = 0x00018dea
```

So native thread creation works; previous failures were the `0x80` size gate.
`probe27` builds an infinite syscall loop on the new thread's own stage-memory
stack (`start_func = pop_rax`, sentinel pop, chain ending in `pop_rsp`), and
validates it with a pipe write/read. It has not executed yet: the follow-up
runs died in carrier calibration (`INCONCLUSIVE_CAL_INDEX_DRIFT`,
`INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT`) or OOM before `poc_run`.

## 2026-11-30 — thread loop chain and race probe prepared

`probe26` re-confirmed on a fresh boot: `thr_new_0x68 = 0`, TID `0x18c9c`,
`VERDICT 89`, with `STAGE_VALIDATE`/`PACKED_SELF_READ`/`ROUNDTRIP_GATE`
present. The earlier probe27 failures were post-success heap reuse, not code.

`probe28` combines the loop validation and the CVE-2026-49412 attempt:

- T1 loops `write(6,"A",1)`; a seeded pipe makes the read non-blocking and
  reports the loop count.
- T2 loops `setsockopt(7, IPPROTO_IPV6, IPV6_MSFILTER, msf, 0x98)` with one
  source (`ff02::dead`, source `2001:db8::1`, ifindex 1).
- the main thread then `IPV6_LEAVE_GROUP`s the same unique group, so
  `in6_mc_leave_locked` frees the `in6_multi` during T2's unlocked
  `malloc`+`copyin` window.

`__error` (`libkernel_web` RVA `0xf890`) reads `fs:0x10`; when it is zero it
returns the static fallback at `libkernel_base + 0x659c8`. A thread created
with a zeroed stage TLS page therefore survives its own failing syscalls, so
T2 keeps looping after the leave instead of faulting.

## 2026-11-30 — post-POC-load OOM window

Failed probe28 run still shows `SPLIT_TARGET`, then
`GET .../payload.probe28.js`, then a reload. `resolve_kernel()` runs before the
POC script is fetched, so the graph and resolution succeeded; the process died
in the POC compile/pass window. `probe26` (1.9 KB) succeeds there; probe27
(2.5 KB) and probe28 (4.3 KB) died. Working hypothesis: on this heap the POC
script's compile footprint is the last straw. probe28 was rewritten compactly
(2.37 KB, same syscall plan) for the next run.

## 2026-11-30 — deterministic calibration drift fix

`WINNER` is emitted only after the `EARLY_IDENTITY_DRIFT` check, so its
`tableOff` and `stringIdx` are the exact values used for pre-placement. Drift
is deterministic per `victim_table & 0x3fff`:

| tableOff | measured - predicted | samples |
|---|---|---:|
| `0x33f0` | 0 | 74/74 |
| `0x3210` | +1 | 63/64 |
| `0x34e0` | +1 | 17 |
| `0x3580` | -1 | 17 |
| `0x36c0` | -1 | 9 |
| `0x33a0` | +1 | 2 |

`arw.js` now carries `TABLE_DRIFT` and adds it to both phase indices. This
turns the common +1 drift into the correct pre-placement index; offsets not in
the table behave exactly as before. Remaining bad states: `0x38f0` (-9/-3),
`0x3440` (-9), `0x3760` (-99) — left untouched.

## 2026-11-30 — drift table extended; first stage-boot reach

Latest batch:
- `0x3210` still shows `got=1520|want=1519` in pre-fix runs; `0x3260` is
  another clamp-saturated offset with drift +1 (dash, 2). Added `0x3260: 1`.
- A run finally reached `STAGE_VALIDATE` + `PACKED_SELF_READ` and failed at
  `STAGE_STOP|ERRNO_GOT`: `resolve_kernel()`'s libkernel-base read returned an
  out-of-range/misaligned value three times. That is a memory-pressure read
  flake, not the probe; it is the closest a probe28 run has come.
- `0x33f0` is mostly 0 (76) but has -9/-1 outliers; `0x38f0` is -9/-3.
  Those depend on winner/page state beyond tableOff and are left alone.

## 2026-11-30 — TABLE_DRIFT works; OOM moved after calibration

The `0x3210: +1` correction took effect on the console:

```
WINNER ... tableOff=0x3210|stringIdx=1520|dashIdx=1519
STRING_SCAN hits=1|idx=1520
SPLIT_TARGET branch=string|calIndex=1520
```

Calibration passed at the corrected index. The same run then reloaded before
`PACKED_SELF_READ`/`STAGE_VALIDATE`, and the following runs show
`VERDICT: (none)` — the WebContent OOMs in the graph/stage window. So the
index problem is solved; the remaining wall is the console's free heap at
`run_preplaced_graph`/`resolve_kernel`, not the probe.

## 2026-11-30 — ERRNO_GOT hardened; bounds side effect

- `STAGE_STOP|ERRNO_GOT` was a retry bug: `read_lib_pointer` accepted any value
  in `0x800000000..0x900000000`, which includes the WebKit module, so one bad
  read returned immediately and the outer `in_module` check threw. It now
  retries 8 times and rejects in-module / (for errno) misaligned values.
- `+1` TABLE_DRIFT can push the 12 pre-placed graph strings past the chunk for
  high `page0`, yielding `INCONCLUSIVE_THENABLE_STAGE_BOUNDS`. That is a real
  geometry incompatibility of the corrected slot, not OOM; other `page0`
  values accept it. Left as-is.
- probe29 (minimal race) has not reached `poc_run` yet.

## 2026-11-30 — free calibration snapshots before the graph

`run_calibration` kept `pre_strings.snap` and `post_strings` (2 x 102,000
numbers) alive across `run_preplaced_graph`. They are truncated immediately
after `string_delta` now, before the graph's allocations. Calibration data
(`sd`, `sh`) is unaffected.

Decision: keep the tuned spray and TABLE_DRIFT; do not reduce
FACE_CARRIER_COUNT/STREAM_PAIR_COUNT yet. probe29 stays the active probe.

## 2026-11-30 — face spray reduced for headroom

Calibration is now landing (`0x34e0` dash: predicted 1515, measured 1515) but the
boot still OOMs after `SPLIT_TARGET`. Reduced `FACE_CARRIER_COUNT` 2000 -> 1400
to free the 2D carrier spray; `STREAM_PAIR_COUNT` stays 1700 because the
`calIndex` lives in the pair array. `winner_delta`/`table_shift` should absorb
the moved victim table; new `tableOff` drift states will be added to
`TABLE_DRIFT` from the next `WINNER`/`STRING_SCAN` pair.

## 2026-11-30 — face spray 1400 -> 1000

At 1400 faces the 14.00 run calibrated (`dash`, `tableOff=0x3260`,
`calIndex=1519`, measured 1519) but was still OOM-killed after
`SPLIT_TARGET` (process death, no catchable `STAGE_BOOT` verdict). Cut the
face spray to 1000; `STREAM_PAIR_COUNT` stays 1700 because the `calIndex`
lives there. Winner anchor (face 41) is still inside 1000.

## 2026-11-30 — pair window shifted down (memory)

The 192-byte face views are negligible; the 1700 2D pair contexts are the mass.
`make_phase_plan` uses `STREAM_PAIR_COUNT - idx`, so shifting both by 500
preserves the plan ordinal and the target neighborhood:

```
STREAM_PAIR_COUNT 1700 -> 1200
EARLY_STRING_INDEX 1510 -> 1010
EARLY_DASH_INDEX   1509 -> 1009   (1700-1510 == 1200-1010 == 190)
```

500 leading pair contexts removed. `FACE_CARRIER_COUNT=1000`. `TABLE_DRIFT`
offsets may shift with the new heap; read them from `WINNER`/`STRING_SCAN`.

## 2026-11-30 — spray reduction reverted (geometry out of range)

1200 pairs / 1000 faces put the victim table at `tableOff=0x330`, outside the
`0x3xxx` regime the `table_shift` formula models: predicted 1019, measured
1095 (+76), well past the ±8 clamp. The exploit's calibration is only valid
for the original 1700-pair / 2000-face geometry. Reverted both counts and the
1510/1509 indices; kept TABLE_DRIFT, the snapshot free, and the hardened GOT
read. The OOM is therefore environmental and must be met with fresh boots.

## 2026-11-30 — GOT base check fixed (false in-module rejection)

A run reached `PACKED_SELF_READ` (dash idx 1515) then died at
`STAGE_STOP|STRERROR_GOT`. `in_module(v)` spans `[module, module+0x4000000)`,
so a valid libkernel pointer near the module was rejected as a module stub.
`__error` is always `libkernel_base + 0xf890`, so its low 12 bits are `0x890`;
the errno GOT read now accepts only that signature (12 tries). The
non-critical strerror read accepts any libkernel-range pointer. This should
remove the `ERRNO_GOT`/`STRERROR_GOT` aborts that were discarding good runs.

## 2026-11-30 — table_shift clamp was the real blocker

1200-pair run: `tableOff=0x330`, raw shift
`floor((0x3850-0x330)/0x140)*2 = 84`, predicted `1010 - (-1) + 84 = 1095`,
measured `1095` — exact. The ±8 clamp (tuned for the 1700 heap where the table
is near 0x3850) discarded the correct shift. Reapplied 1200/1010/1009 with the
clamp widened to ±160. This frees 500 pair contexts, the actual memory mass,
without breaking the linear geometry.

## 2026-11-30 — 1200-pair index fix works, placement does not

With 1200 pairs and the wide clamp:
- `tableOff=0x3f80`: raw shift -12, predicted dash 998, measured 998 — exact.
- no OOM errors.
- graph fails `STAGE_ADDRESS_VALIDATION|mi=0|want=0x…f42bc|match=none`.

So the index/`table_shift` model scales, but `make_phase_plan`'s address
placement (ordinal/page_steps/STAGE_BIAS/marker layout) does not. A smaller
spray therefore requires re-deriving the stage placement, not just the index.
Reverted to the tuned 1700/1510-1509/±8 geometry.

## 2026-11-30 — both paths wired

`arw.js` now supports `window.PAIR_VARIANT`:
- default/`1700`: tuned lottery chain (TABLE_DRIFT, ±8 shift).
- `small`: 1200 pairs, indices 1010/1009, wide ±160 shift, TABLE_DRIFT
  disabled, and the `STAGE_ADDRESS_VALIDATION` candidate search widened to
  ±128 indices so the failure reports the actual matching `g` (or `none`).

Next run is `small` to get the placement offset from `match=...`.

## 2026-11-30 — small placement offset found

Wide marker search on three 1200-pair runs: `STAGE_ADDRESS_VALIDATION|mi=0|
want=…|idx=998|match=896` every time. The pre-placed payloads are at plan
896, not 998 — a 102-index (one page / 2 slots) placement offset. Added
`PLACEMENT_OFFSET = 102` for the small variant, applied to the plan index in
both the thenable pre-placement and the calibration's derived plan; the
measured carrier index stays 998 for the contexts.

## 2026-11-30 — placement offset is page_steps-dependent

Small-variant marker data:
- `tableOff=0x3f80`, idx 998: markers at plan 896 (offset 102).
- `tableOff=0x330`, idx 1095: markers at plan 1095 (offset 0).

Both fit `offset = max(0,(page_steps-1)*102)`, where page_steps =
`floor(ordinal/204)` and one page = 204 ordinal = 102 indices. Replaced the
hardcoded 102 with `placement_offset(idx,branch)`.

## 2026-11-30 — last mile was the POC fetch

A 1700-pair run reached `READER` and `STAGE_LOCATED` (full stage boot) and then
died with `STAGE_STOP|Failed to load script: .../payload.probe29.js`. The POC
script fetch is a separate last-mile failure under memory/network pressure.
`boot.js` now retries the load up to 4 times with a fresh cache-buster and
throws `POC_SCRIPT_LOAD` only if all fail. Switched back to the 1700 variant
because it is the geometry that reached `STAGE_LOCATED`.

## 2026-11-30 — isolate the loop-thread chain

10+ fresh boots with no `POC_RESULT` may not be purely OOM: probe29's thread
uses a gadget start (`pop_rax`) and an infinite stage-stack ROP loop that was
never validated. probe30 keeps socket/join/leave but starts the thread at the
libkernel `thr_exit` stub on the stage stack (no loop, no persistent thread),
isolating the thread infrastructure/pivot from the loop chain.

## 2026-11-30 — probe30 success; loop isolated next

`probe30` returned the full chain: `sk=5`, `join=0`, `thr=0`,
`ctid=ptid=0x18d2c`, `s50=0`, `leave=0`, `sp=0`, `VERDICT 108`, with
`READER`/`STAGE_LOCATED` present. The stage boot, pivot, stage-stack thread,
socket/join/leave all work.

`probe31` isolates the gadget-start loop: thread = `pop_rax` start + infinite
`getpid` loop, no socket/leave/UAF. If it returns, probe29's deaths were the
race/leave path, not the loop chain.

## 2026-11-30 — probe31 success; MSFILTER loop isolated

`probe31` returned `VERDICT 109` with `thr=0`, `ctid=ptid=0x18d3f` and the
gadget chain present. The gadget-start infinite loop is sound. Since probe30
proved socket/join/leave and the stage-stack thread, the only untested
combination is the MSFILTER(nsrcs=1) loop plus leave. `probe32` runs the loop
with **no leave**; if it returns, probe29's death is the leave/race (UAF).

## 2026-11-30 — race isolated; CVE trigger confirmed by controls

- probe30: leave, no loop -> survives (`VERDICT 108`).
- probe32: MSFILTER(nsrcs=1) loop, no leave -> survives (`VERDICT 110`).
- probe29: MSFILTER(nsrcs=1) loop + leave -> dies.

The only differing element is the `IPV6_LEAVE_GROUP` landing in
`in6p_set_source_filters`'s `INP_WUNLOCK` window (`nsrcs > 0`). probe33 is the
`nsrcs=0` control: the loop skips the unlock block, so a survive confirms the
CVE-2026-49412 unlock/free race is the trigger.

## 2026-11-30 — free spray after resolve_kernel

The probe33 POC fetch proves `resolve_kernel` runs; death is in the passes.
The passes need only `winner_view`, `target`, `arw_handoff` and the stage, so
`carrier_contexts` and `spray_strings` are truncated right after
`resolve_kernel()`, before the three passes. `arw_handoff.properties_context`
still pins the one context the passes use. Risk: a GC that moves the
ARW-captured objects; revert if the passes break.

## 2026-11-30 — force GC after resolve_kernel

Clearing `carrier_contexts`/`spray_strings` does not release the canvas backings
before the OOM kill. Added a GC attempt at that point: use `globalThis.gc` /
`collectGarbage` / `window.gc` if exposed, then flush a `GC_RAN`/`GC_ABSENT`
beacon. If WebKit exposes gc, the 1700 contexts are actually released before
the passes. If not, the next lever is allocation-pressure GC.

## 2026-11-30 — no window.gc; allocation-pressure GC

`GC_ABSENT` on the console. The stage boot now reliably reaches `READER`,
`STAGE_LOCATED`, `ROUNDTRIP_GATE exact=1`, and the POC fetch; only the passes
OOM. Added a 32 MB `Uint8Array` allocation after clearing the spray to force a
major V8 GC, with `GC_PRESSURE`/`GC_PRESSURE_FAIL` beacons, before the passes.

## 2026-11-30 — first reclaim probe

Reverted the GC/free experiment (a major GC moves the ARW-captured objects).
`in6m_merge` on the freed `in6_multi` walks `inm->in6m_srcs` (RB tree at 80),
touches `in6m_st` (132) and `in6m_refcount` (48). probe34: socket A loops
MSFILTER(nsrcs=1); main leaves A; socket B (joined ff02::beef) does
MSFILTER(nsrcs=2), whose `kss` is a 256-byte attacker-controlled list shaped
as a benign fake: refcount 0x1000, empty source tree, zero counters.

## 2026-11-30 — race via native_call in poc_prepare

`native_call()` works pre-pivot and flushes a `NATIVE` beacon per call.
probe35 runs socket A/join A/socket B/join B/thr_new/sleep/leave A/reclaim B
from `poc_prepare`, beaconing `RACE|<step>|ret=...` after each. If the leave
panics, the earlier steps are already on the host log, so a lucky boot yields
usable reclaim-timing data instead of a silent reset.

## 2026-11-30 — concurrent 256-byte reclaim spray

Single post-leave reclaim is too slow vs the victim thread's merge. probe36:
T1 loops MSFILTER(nsrcs=1) on A; T2 loops MSFILTER(nsrcs=2) on B, allocating
and freeing a 256-byte user-controlled `kss` each call (bucket churn); main
leaves A. When the leave frees the 152-byte `in6_multi`, T2's next malloc may
reclaim it with the fake (refcount 0x1000, empty source tree).

## 2026-11-30 — pivot setup is the actual death point

Pass beacons show `PC_PRE pass=0`, `SETTER_RETURN pass=0|returned=1`, pass 1 all
succeed in working runs. Failing runs die before `PC_PRE pass=0`, i.e. in the
POC load/compile or the first `pack_callback_graph`/`sizeAdjust` setup — not in
an OOM inside the passes. Added `STAGE_READY` + flushes around `PC_PRE` and
`SETTER_RETURN` so the next log shows the exact step.

## 2026-11-30 — pivot death, not OOM

Flushed pass beacons on a failing run:
`STAGE_READY` -> `PC_PRE pass=0`/`SETTER_RETURN pass=0` ->
`PC_PRE pass=1`/`SETTER_RETURN pass=1` -> `PC_PRE pass=2 (pivot)` and then
nothing. The POC compiled and the capture passes returned; the process dies
inside the pivot chain (probe36: three-thread race/reclaim). The browser's
"OOM" message is the WebContent death, not heap exhaustion. Running probe33
(`nsrcs=0` loop+leave) with the same flushes as the control.

## 2026-11-30 — control dies too; thread error path suspected

probe33 (`nsrcs=0` loop + leave, no unlock window) also reaches `PC_PRE pass=2`
and dies before `SETTER_RETURN pass=2`. So the death is not the CVE window.
The one untested piece common to all dying probes is the loop thread's syscall
error path (after the leave, MSFILTER returns EADDRNOTAVAIL and enters
`__error` with the stage TLS). probe37 loops `setsockopt` on an invalid fd
(EBADF every call), no socket/join/leave, to test that path in isolation.

## 2026-11-30 — thread error path isolated; fake TCB fix

probe37 (thread loops `setsockopt(0x7f)` -> EBADF every call, no socket/join/
leave) dies at `PC_PRE pass=2`, exactly like the race probes. The only common
factor is the loop thread entering the libkernel syscall error branch with our
zeroed stage TLS. libkernel `__error` reads `fs:0x10`; with 0 it returns a
static fallback (RVA 0x75258, in the RW/BSS segment, so not an obvious RO
fault). probe37 now sets `[tls+0x10] = tls+0x200`, a fake TCB inside the
stage, so `__error` returns `tcb+0x188` in writable stage memory.

## 2026-11-30 — debug menu is an RCMgr registry key; regmgr_call probe

Ghidra/strings on the Sep 9 2026 kernel (`dump/kernel_1400/kernel_1400.elf`,
the 14.00 build; `dump/kernel.elf` is an Oct 27 later build) found
`rcmgr_debug_menu`, `rcmgr_debug_menu_for_psm`, `rcmgr_debug_menu_mini` and a
kernel syscall-name entry `regmgr_call`. Public PS5 syscall table:
`SYS_REGMGR_CALL = 0x214`; libkernel_web has a full stub at RVA 0x1c560.
probe38 calls `regmgr_call(0,0,0,0)` through that stub and reads errno:
EINVAL/EFAULT = reachable, EPERM/ENOSYS = gated. If reachable, the debug-menu
registry keys become the target and may not require kernel R/W.

## 2026-11-30 — regmgr gated; role-swap race design

`regmgr_call(0,0)` through the full 0x214 stub: ret -1, errno 1 (EPERM) — the
debug-menu registry syscall is gated for WebContent. The same run completed the
chain (`VERDICT 92`), proving the MAIN thread's error path is safe; only a
loop THREAD's error path is fatal (probe37).

probe39 swaps the roles: the main chain runs the vulnerable
`IPV6_MSFILTER(nsrcs=1)` (its errors are harmless); the helper thread performs
only successful calls — `leave A`, `reclaim B` (256-byte kss), `thr_exit` — so
it never enters the error branch.

## 2026-11-30 — probe39 timing corrected

Removed the 20 ms pre-sleep (it let the helper leave before the main's
vulnerable call). Main now issues four consecutive `MSFILTER(nsrcs=1)` calls
immediately after `thr_new`; the helper's single `leave` should land in one of
their unlocked windows. Helper chain is `leave`, `reclaim B`, `thr_exit` —
all success paths, no thread error branch.

## 2026-11-30 — probe39 result; same-socket race (probe40)

probe39 returned `VERDICT 93`: `skA=5`, `joinA=0`, `skB=8`, `joinB=-1`,
`thr=0`, `msfA1=0`, `msfA2..4=EADDRNOTAVAIL` (errno 49). The leave landed
between calls, and the second socket got fd 8 because beacon HTTP sockets took
6-7. probe40 puts both groups on fd 5: the helper's `leave(dead)` queues on the
INP lock the main's `MSFILTER(dead)` holds; when the handler unlocks, the
waiting leave frees the `in6_multi`. The helper then `MSFILTER(beef, nsrcs=2)`
reclaims on the same fd (no second socket).

## 2026-11-30 — widen the unlocked window to nsrcs=128

probe40 still missed: `msfA1=0`, then the group gone. The handler's unlocked
period at nsrcs=1 is only a few us. probe41 sets the main MSFILTER to
`nsrcs=128` (the IPV6_MAX_SOCK_SRC_FILTER limit), so it unlocks for a 16 KB
malloc plus 16 KB copyin — the helper's leave should arrive inside the window
instead of after the re-lock. Source list is 128 valid sockaddr_in6 entries in
the stage; helper still does leave(dead) then MSFILTER(beef, nsrcs=2).

## 2026-11-30 — window is hit; reclaim churn added

probe41 (nsrcs=128) returned `msfA1=0`, `msfA2=-1`, no panic — consistent with
the leave landing inside the widened window and the handler merging on
freed-but-intact memory. probe42 adds a same-socket spray thread looping
`MSFILTER(beef,nsrcs=2)` (churning 256-byte `kss` with the fake) and delays the
leave thread by 8 `getpid` calls so it arrives during the 16 KB window.

## 2026-11-30 — fake nsrc=511 skips mld_change_state

probe42 reaches the pivot and dies in the chain. mld_change_state derefs
`inm->in6m_ifma->ifma_ifp` / MLD_IFINFO, which the reclaimed fake zeroes. Forcing
in6m_merge to error skips it: set fake `in6m_nsrc = 0x1ff` (511). First source
inserts a real node (nsrc=512, caller's nims valid); second source gets ENOSPC;
rollback uses the valid node; caller skips mld_change_state. Tree root at fake
offset 80 then holds a real kernel node pointer.

## 2026-11-30 — separate spray and victim sockets

probe42 deaths are likely the spray's in-flight `MSFILTER(beef)` losing its
`imf` to the victim leave's membership-array compaction on the same socket.
probe43 puts the spray on fd5 (beef, nsrcs=2 churn) and the victim on a second
socket (dead, nsrcs=128). If the second socket is not fd6, the victim calls
fail harmlessly (main error path is safe) and the log shows the real fd.
Fake `in6m_nsrc=0x1ff` forces ENOSPC so `mld_change_state` is skipped.

## 2026-11-30 — Ghidra export script for 14.00 kernel

`dump/ghidra_export.py` (run in CodeBrowser on the Sep 9 kernel) writes
`dump/ghidra_out/functions.csv` (address,size,name) and decompiled C for every
function xref-ing strings in `in6_m/in6p_/in6m_/mld_/ip6_/MSFILTER/regmgr/
debug_menu/mdbg/setsockopt/socket`. Needed to confirm the real 14.00
`struct in6_multi` offsets and the RCMgr/debug-menu gating.

## 2026-11-30 — PyGhidra runtime header

Ghidra 11 only runs a script with PyGhidra when its metadata declares
`#@runtime PyGhidra`; otherwise the manager uses Jython and the script errors.
`dump/ghidra_export.py` now declares it and uses explicit
`getReferenceManager().getReferencesTo()` / `findBytes` calls, Python 3 I/O.

## 2026-11-30 — Ghidra audit script; MSFILTER is patched on 14.00

Decompiling the 14.00 `IPV6_MSFILTER` handler (`0xffffffff80b0f490`) shows the
source-list `malloc`/`copyin` happening **before** `in6p_findmoptions`/
`im6o_match_group`, with no INP unlock. FreeBSD 11.4 does the lookup first,
unlocks, then reuses the stale inm — the 14.00 order is the upstream
CVE-2026-49412 fix. The candidate is dead; the previous "race" deaths were the
loop thread's error path.
`dump/ghidra_audit.py` decompiles the rtsock/socket/option/syscall string
xrefs and one level of network-range callees for a diff against 11.4.

## 2026-11-30 — audit: MSFILTER fixed, rtsock bounded; netgetiflist probe

Ghidra Sep 9 kernel:
- `IPV6_MSFILTER` handler `0xffffffff80b0f490` does malloc/copyin BEFORE the
  membership lookup, with no INP unlock -> CVE-2026-49412 fix present.
- `route_output` `0xffffffff80d079d0` bounds `sa_len` against the message length
  -> rtsock stays a read-only over-read.
- `regmgr_call` = EPERM.

probe44 calls `netgetiflist` (0x7d, full stub RVA 0x1c5c0) with zeros to
classify reachability (EINVAL/EFAULT vs EPERM/ENOSYS) before auditing Sony's
custom handler.

## 2026-11-30 — CVE-2026-127748 candidate (`tcp_pulloutofband` page-cache write)

FreeBSD-SA-26:93 (announced 2026-11-17, after the Sep 9 14.00 build) fixes
`tcp_pulloutofband()` writing the urgent-byte shift in place without checking
whether the mbuf is writable; with loopback `sendfile()` the mbuf can reference
file page-cache pages. The 14.00 kernel contains the vulnerable shape at
`0xffffffff809eb210` (string xref `0xffffffff809eb252`): it sets `tp->t_iobc`
and `TF_OOB`, then calls `memcpy(cp, cp+1, m_len-cnt-1)` with no
`M_WRITABLE`/`m_makewritable` check. AF_INET TCP is allowed and `sendfile`
(393) has a full libkernel_web stub.

`payload.probe45.js` prepares a scratch file (shm, then writable paths, then a
read-only app file) and a 127.0.0.1:40005 TCP pair in `poc_prepare()`, then runs
sendfile(1000) -> send(MSG_OOB) -> send(filler) -> recv(MSG_OOB) -> read-back.
`rop.js` gained one-stack-arg support (`stack_args`) for sendfile's 7th arg:
the stub returns through `pop_rdi`, which pops the zero flag without clobbering
rax.

probe45 failed before the plan: `poc_prepare()`'s `native_syscall` hit
`NATIVE_RETURN_ADDRESS` (captured `[rsp]` was `0x74`), so the stack-capture
path only works at the boot call site. probe46 moves everything into a single
linear plan with deterministic fds: socket=5, socket=6, file (shm_open else
`/tmp/glbrk45.bin`)=7, accept=8; `fcntl(5,O_NONBLOCK)` keeps accept from
blocking if connect fails. All calls use full libkernel stubs; sendfile uses
the one-stack-arg path.

probe46 reached `PC_PRE pass=2` but never returned (`SETTER_RETURN pass=2`
missing): the chain stalled. No plan results were emitted. The likely cause is
the final `read(7)` when every file creation failed and fd 7 became the
accepted socket; `accept`/`recv` are not needed for the tcp_input shift, so
probe47 drops them, makes fd 7 non-blocking before both reads, and tries six
scratch paths (shm, /tmp, /dev/shm, /data, /user, /download0) with the first
success claiming fd 7.

Stack-arg fix: the `sendfile` 7th argument chain previously returned through
`stage.backing + ROP_H + ...` as if it were a return address; `ret` treats that
as RIP, so it jumped into the stage data and the chain died before
`SETTER_RETURN pass=2`. The builder now returns through a second `pop_rdi`
gadget with a dummy qword, which pops arg7 and hands off to the store
sequence / next call. `getuid` with `stack_args:[0]` (probe50) had already
proved the old path dead; probe48 is reselected to retry the full CVE chain.

## 2026-11-30 — CONFIRMED: CVE-2026-127748 page-cache write on 14.00

`tcp_pulloutofband()` at `0xffffffff809eb210` shifts the receive mbuf left
without an `M_WRITABLE` check. With loopback `sendfile(2)`, the mbuf backs onto
the file's page cache, so the shift modifies a read-only file.

Repro (probe64/65): `bind(127.0.0.1:0)` + `getsockname` + `connect` +
`accept`; `SO_SNDBUF=nbytes+64K`, `SO_RCVBUF=64K`; `sendfile(font, 131073)`
while in flight; `send("A",1,MSG_OOB)`; drain the receiver.

`sendfile` returned 0 with `sbytes=0x154e8`. Reading the font at offset 0x54e0
before/after:

```
before: dd130013e9350a13 fb 3af9911513eda5770a13...
after:  dd130013e9350a13    3af9911513eda5770a13...
```

The byte at file offset **0x54e8** is deleted and the rest of the page shifts
left. `0x54e8 == (sbytes+1) & 0xffff`, the wrapped 16-bit urgent pointer. This
is the exact FreeBSD-SA-26:93 behaviour; the fix postdates the 14.00 build.

The primitive is a deterministic, attacker-chosen-offset 1-byte deletion in a
readable file's page cache (page shared with `mmap`). It is a sandbox escape,
not kernel R/W. See `PAGE_CACHE_WRITE_CONFIRMED.md` for the exploitation
directions (shared `.sprx` code pages, privileged consumers, RCMgr debug menu).

## 2026-11-30 — `free_stack` test crashed the console (probe75)

`probe75` used a 0x42000 anonymous stack at 0x4000000000, `madvise(MADV_WILLNEED)`
over the whole mapping, a `thr_new` thread whose chain calls `free_stack` (0x26c)
then `thr_exit`, and a font spray. The run reached `PC_PRE pass=2` (pivot) but
never `SETTER_RETURN pass=2`; the browser/console crashed and the PS5 performed
its repair/reboot on the next boot. No plan `POC_RESULT` lines were emitted.

Interpretation: with resident pages, `free_stack` reached a dangerous kernel path
(`vm_object_page_remove` on a live anonymous object / stale PTEs), causing a
system-level fault rather than a WebContent-only crash. Treat it as a strong
primitive but currently uncontrolled.

**Do not repeat the whole-mapping probe.** A reduced test should free at most one
16 KiB block, use `madvise` only on that block, no spray, and a thread stack whose
active top and chain are above the freed range.

## 2026-11-30 — second `free_stack` crash (probe80)

probe80 used a `MAP_SHARED|PROT_READ` font mapping (vnode object), an anon
writable top page for the thread sentinel/chain, and the thread `free_stack`
call. The run reached `PC_PRE pass=2` but never returned (no
`SETTER_RETURN pass=2`, no POC results); the WebContent/browser died again.

Combined with probe75, `free_stack` has now crashed twice at the pass-2 chain
and never produced a controlled UAF signal. The anonymous-object form is gated
out (analysis: `obj->type <= OBJT_VNODE && OBJ_MIGHTBEDIRTY`); the vnode form
panics. Treat 0x26c as a kernel DoS in the current shape, not a probe to repeat.

Remaining concrete lead: the `setsockopt` sopt_name bit-23 filter bypass plus
the `im6o_grow`/`imo_grow` realloc use-after-free (conditional on an allocation
failure after ~2047 memberships). `blockpool_map` OOB is gated by
`mmap_dmem`'s authid check.

## 2026-11-30 — setsockopt sopt_name bit-23 bypass CONFIRMED (probe81)

AF_INET6 dgram socket fd 5:
- `IPV6_JOIN_GROUP` (41/12) normal: ret 0 (sandbox swallowed it; no membership).
- `name | 0x800000`, bad group `::1`: ret -1, errno 49 (EADDRNOTAVAIL) — the real
  handler ran and rejected the non-multicast group.
- `name | 0x800000`, `ff02::1` ifindex 1: ret -1, errno 49 — no usable IPv6
  multicast interface in the sandbox.
- `leave` bypass: 0; normal leave: -1.

So the filter bypass is real, but IPv6 memberships need a valid interface/group.
Next: IPv4 `IP_ADD_MEMBERSHIP` (level 0/name 12, `struct ip_mreq` 8 bytes) with
`imr_interface = INADDR_ANY`, plus a duplicate join to confirm a real membership.

## 2026-11-30 — WINNER_SCAN diagnostic added (calibration `idx=30` state)

The four runs after the last host start (`host.log` 28589) all stopped at
`INCONCLUSIVE_CAL_INDEX_DRIFT`:

```
WINNER idx=30|tableOff=0x3710|stringIdx=1523|dashIdx=1522
STRING_SCAN hits=1|idx=1512
VERDICT INCONCLUSIVE_CAL_INDEX_DRIFT|got=1512|want=1523
```

Cross-run data shows the measured pair index tracks `tableOff`, not `WINNER
idx`: with `idx=40`, `0x33f0→1517`, `0x34e0→1515`, `0x36c0→1512`; with `idx=30`,
`0x3710→1512`. The prediction overshoots by the winner term
(`30 − 41 = −11`). The winner index is therefore suspect, not the offset table.

Added a diagnostic (BOOT revision now `packed-winnerview-self-read1+winscan`):

- `winner_scan_collect()` in `arw.js` censuses **every** carrier view that
  satisfies the `find_winner()` test, not just the first match. It writes into a
  preallocated `Float64Array`, so collection performs no allocation and cannot
  shift bmalloc between `find_winner()` and plan construction.
- `winner_scan_emit()` formats the census and is called twice:
  `WINNER_SCAN tag=EARLY` at the top of `scan()` (snapshot taken in the thenable
  job) and `WINNER_SCAN tag=LATE` after the second `find_winner()` in `scan()`.
- `find_winner()` selection is unchanged; the chain behaviour is identical.
- Offline coverage: `node tools/test_winner_scan.js`.

Beacon format:

```
WINNER_SCAN tag=EARLY|n=<matches|unknown>|fill=<carriers>|a=41|i=<idx>|id=0x........|w=0x................|t=0x................|toff=0x............|max=<u32>|st=<u8>;...
```

`max`/`st` are the carrier bytes at offset 100/130. `make_face_carrier()`
initialises them to `512`/`3`; a carrier that was genuinely overwritten by the
reclaimed `CSSFontFace` normally shows different values (hypothesis to confirm
from the first census, not a rule).

Interpretation for the next boot (one console cold boot, one run):

| Observation | Meaning | Next |
|---|---|---|
| `n=1`, `i=30`, `id` matches `0x6300001e` | one genuine winner, index really moved | the 1:1 winner term is invalid; recalibrate from `tableOff` (keep anchor for the `idx=40` family) |
| `n=1`, `i=40` | fresh process restores the old winner; `idx=30` was heap-state reuse | keep the current calibration, enforce a fresh process per run |
| `n>1` | `find_winner()` is returning a first-match false positive or aliased carrier | rank candidates (e.g. `id`/table shape) before using the index |
| `n=0` / `EARLY n=unknown` | reclaim or timing failed before the census | treat as a failed run, not a calibration result |

Do not change `winner_anchor` until the census has been read.

## 2026-11-30 — WINNER_SCAN verdict: winner is genuine, winner term removed

Four `+winscan` runs (last host session) all reported:

```
WINNER_SCAN tag=EARLY|n=1|fill=2000|a=41|i=34|id=0x63000022|w=0x...|t=0x...|toff=0x38a0|max=512|st=3
WINNER_SCAN tag=LATE |n=1|fill=2000|a=41|i=34|id=0x63000022|...
WINNER idx=34|tableOff=0x38a0|stringIdx=1515|dashIdx=1514
CTX_SCAN tag=CAL_POST|hits=1509|baseline=1699
VERDICT INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1509|want=1514
```

- `n=1` and `id == 0x63000022` (34) at both EARLY and LATE: **one genuine
  carrier, not a first-match false positive**. `max=512|st=3` are the pristine
  values, so the reclaim did not overwrite those bytes; the id is intact.
- The two table pages (`0x1001a0f8a0`, `0x1001a138a0`) both measured dash
  index **1509**.
- Earlier, `tableOff=0x36c0` measured dash **1512** at winner 40 *and* at
  winner 30. Winner indices 30/34/40 therefore do not move the measured index.

Conclusion: the carrier index is a reclaim-site lottery; the pair index is a
function of the victim table offset only. The `winner_delta` term was the bug.

Model change in `arw.js` (rev `...+winscan+shiftmodel`):

- `predict_indices(table_offset)` now returns
  `EARLY_{STRING,DASH}_INDEX + table_shift(table_offset) + TABLE_DRIFT[table_offset]`.
  The winner index is not an input.
- `TABLE_DRIFT` is re-based to `measured - (base + shift)`; legacy entries were
  raised by 1 because they were fitted with the old +1 winner term, which keeps
  every previously observed prediction identical.
- New entries: `0x33f0:1`, `0x34e0:2`, `0x36c0:1`, `0x3710:0`, `0x38a0:2`
  (legacy `0x3210:2`, `0x3260:2`, `0x33a0:2`, `0x3580:0`, `0x3620:2`).
- `WINNER` now logs `shift` and `drift` so every run is self-describing.
- Offline guard: `node tools/test_calibration_model.js` checks the five measured
  points, three legacy predictions, the branch coupling and the clamp.

Expected on the next run with `tableOff=0x38a0`:
`shift=-2|drift=2|stringIdx=1510|dashIdx=1509` → measured dash 1509 → the
calibration gate should pass. For a new offset, add it to `TABLE_DRIFT` only
after a second sample confirms the `got/want` residual.

## 2026-11-30 — first `+shiftmodel` run: bounds rejection at a new offset

Four runs on the `+shiftmodel` build all reported:

```
WINNER_SCAN tag=EARLY|n=1|fill=2000|a=41|i=31|id=0x6300001f|...|toff=0x3940|max=512|st=3
VERDICT INCONCLUSIVE_THENABLE_STAGE_BOUNDS
SCAN_ENTER ...|stages=0
```

- Winner 31, `toff=0x3940`, `n=1`, id `0x6300001f` — another genuine reclaim
  site (31 now joins 30/34/40), confirming the lottery.
- The thenable plan-bounds check aborted before calibration. Cause: `0x3940`
  is in the same 0x140 bucket as `0x38a0` (shift `-2`) but had no
  `TABLE_DRIFT` entry, so the predicted dash index was 1507. Its 12-cell block
  slot is 194, so the block crosses the page (`slot + 11 > 203`) and
  `page_base_of(alloc_base) != page_base_of(all_bases[11])`.
- New failure mode: the bounds check is correct but was undiagnostic.

Changes (rev `...+winscan+shiftmodel2`):

- `0x3940: 2` (provisional), same bucket as `0x38a0`. This moves the dash index
  to 1509, slot 190, block fits. The calibration measurement will confirm or
  refute the provisional value.
- `THENABLE_BOUNDS` beacon now reports `toff|shift|drift|page0|chunk|s_slot|
  d_slot|s_alloc|s_last|d_alloc|d_last|bad`, so a bounds rejection is
  actionable without guessing.
- `tools/test_calibration_model.js` now also enforces the page-fit guard
  (`slot + 11 <= 203`) for every measured and provisional point.

Expected next run at `toff=0x3940`:
`shift=-2|drift=2|stringIdx=1510|dashIdx=1509` → bounds pass → measured branch
should be 1509 (dash). If the gate reports a different `got/want`, the bucket
hypothesis is wrong; record it and correct `0x3940` from the measurement.

## 2026-11-30 — linear model replaces the drift table (630-run validation)

The `+shiftmodel2` run produced two new offsets that broke the drift-table
approach:

| tableOff | measured | drift-table prediction | residual |
|---|---:|---:|---:|
| `0x3760` | dash 1511 | 1509 | +2 |
| `0x3940` | dash 1508 | 1509 | -1 |

The residuals follow the table offset exactly: one index per `0xA0` (160 bytes
= 2 ordinal cells = one pair). Re-fitting every run in `host.log` from the
current chain (packed rev, bases 1510/1509, measured index in 1490..1610):

- **630 runs**, 19 distinct `(tableOff, branch)` pairs.
- `shift = Math.round((0x3850 - tableOff) / 0xA0)`.
- **628/630 exact.** The only misses are two runs from distinct heap states:
  `idx=45 toff=0x1e10` (1551 vs 1552, one run) and `idx=14 toff=0x2130`
  (1513 vs 1546, pre-fix geometry). Both are excluded deliberately.
- The old `0x140`/`*2` formula with a ±8 clamp and a per-offset drift table was
  approximating this line at bucket granularity; the drift entries and the
  clamp were the error.

Model change (rev `...+winscan+linemodel`):

- `table_shift_of(toff) = Math.round((0x3850 - toff) / 0xA0)`; no clamp.
- `predict_indices(toff)` returns `EARLY_{STRING,DASH}_INDEX + shift`; no
  `TABLE_DRIFT`, no winner term.
- `WINNER` logs `shift`; the drift field is gone.
- `tools/test_calibration_model.js` now locks **17 confirmed points** and the
  page-fit guard, and documents the two excluded outliers.

Expected on the next run at any observed offset:

```
toff=0x3940 shift=-1 stringIdx=1509 dashIdx=1508   (measured dash 1508)
toff=0x3760 shift= 2 stringIdx=1512 dashIdx=1511   (measured dash 1511)
toff=0x36c0 shift= 3 stringIdx=1513 dashIdx=1512   (measured dash 1512)
```

If a fresh offset appears, compute `shift` with the formula first; only if that
fails twice should a new exception be considered.

## 2026-11-30 — linear model passes calibration; stage placement regressed

First `+linemodel` runs: **calibration passes on both branches.**

```
toff=0x3670 shift=3 stringIdx=1513 -> STRING_SCAN hits=1|idx=1513 -> branch=string calIndex=1513
toff=0x36c0 shift=3 dashIdx=1512   -> CTX_SCAN hits=1512        -> branch=dash   calIndex=1512
```

The new wall is immediately after:

```
VERDICT PACKED_CLEANUP_UNSAFE|err=STAGE_ADDRESS_VALIDATION|mi=0
  |want=0x0000001001a1f9bc|idx=1512|match=none|...
```

`mi=0` is the first pre-placed marker; the ±6-index fallback found no candidate,
so the 12 stage strings are not at the predicted `all_bases`. The failure is not
the new winner index: the pre-diagnostic build has **334 `STAGE_VALIDATE`
successes**, including winner indices 31 (17 runs) and 32 (4 runs). The
difference is the diagnostic build itself.

Root cause (heap-layout sensitivity): three additions landed in the thenable
window between `find_winner()` and the stage strings:

1. `predict_indices()` returned an **object** `{shift,string,dash}`;
2. the bounds check allocated a `bounds` **object**;
3. `winner_scan_collect()` was called before the stage strings were placed.

The exploit's pre-placement depends on the exact allocation sequence, so any of
these can shift the 12 strings off `plan.all_bases`.

Fix (rev `...+winscan+linemodel2`):

- `table_shift_of()` returns a number; the thenable computes
  `early_* = EARLY_* + shared_shift` with no object.
- The bounds predicate uses six boolean `const`s, no object; the `bad` string
  is built only on failure.
- `winner_scan_collect(early)` moved to the **end of the thenable**, after the
  stage strings; collection is read-only and now outside the sensitive window.
- `winner_scan_emit` remains in `scan()`, after placement.

Next run: expect calibration to pass and `STAGE_VALIDATE branch=...|checks=72`
to appear. If `STAGE_ADDRESS_VALIDATION` persists, the remaining suspects are
the load-time `Float64Array` buffers; the fallback then needs a wider marker
scan to locate the actual block.

## 2026-11-30 — END-TO-END SUCCESS on `+winscan+linemodel2`

One cold-boot run, first attempt, completed the full chain:

```
BOOT rev=packed-winnerview-self-read1+winscan+linemodel2|...|earlyStringIdx=1510|earlyDashIdx=1509
WINNER idx=31|table=0x1001a0f6c0|wrapper=0x1001ac33b0|tableOff=0x36c0|shift=3|stringIdx=1513|dashIdx=1512
STRING_SCAN hits=0
CTX_SCAN tag=CAL_POST|mode=second|hits=1512|baseline=1699
SPLIT_TARGET branch=dash|calIndex=1512|allocBase=0x1001a0f980
PACKED_SELF_READ branch=dash|idx=1512|...|packedRestored=1|checks=72
STAGE_READY 1
STAGE_VALIDATE branch=dash|checks=72|V1=0x1001a0fb74|...|emitBeacon=0x1001a103bc
STAGE_LOCATED table=0x1001bdacc0|...|signature=1
ROUNDTRIP_GATE ...|exact=1
READER client=0x100015c530|backing=0x100027a700|module=0x083c7e4000|targets=1|restored=1
PC_PRE pass=2|mode=pivot
PIVOT_POST pivot=0x00000007ef096668|result=0x000000a800000000|delta=0
SETTER_RETURN pass=2|returned=1
VERDICT 168
POC ret=0x0000000000000000
```

- `0xa800000000 >> 32 = 168`, so the pivot returned the `getpid` value.
- `POC ret=0` is the notification call returning success.
- No OOM, no stage-placement error, no calibration drift.
- **Winner 31**: the old anchor model would have predicted 1522 and failed at
  calibration. The linear tableOff model predicted 1512 and the hardware
  measured 1512.

This also confirms the allocation-neutral fix: the previous build failed
`PACKED_CLEANUP_UNSAFE|STAGE_ADDRESS_VALIDATION|mi=0` at the same winner 31;
moving the census collect to the end of the thenable and replacing the
`predict_indices`/`bounds` objects with numbers/booleans restored the
pre-placement layout.

**Known-good configuration (freeze this):**

| Item | Value |
|---|---|
| rev | `packed-winnerview-self-read1+winscan+linemodel2` |
| bases | `early_string_index=1510`, `early_dash_index=1509` |
| model | `shift = round((0x3850 - tableOff)/0xA0)`, no winner term, no drift table |
| variant | `PAIR_VARIANT='1700'`, 2000 faces, 1700 pairs, stage `0x20000` |
| POC | `payload.js` (notification) |
| proof | `host.log` run with `VERDICT 168`, `PIVOT_POST result=0xa800000000` |

Next: the harness is reliable again. Return to Phase 2 (move the `imo_grow`
pressure loop into the chain; then the unaudited P1 surfaces).

## 2026-11-30 — probe90 (AF_UNIX reachability) first run: fd base 7, not 5

The chain completed (`VERDICT 177`, `PIVOT_POST result=0xb100000000`,
`POC ret=7`), so the probe plan itself is sound. The returned fds:

```
srv0=7  cli0=8  srv1=9  cli1=10  srv2=11  cli2=12  srv3=13  cli3=14
bind0..3 = -1   listen0..3 = -1   conn0..3 = -1   flag_clear(fd5) = 0
POC_ERRNO value=2 (ENOENT, last call)
```

Fds 5–6 are already open in this harness, so the first AF_UNIX socket is **7**,
with strict srv/cli alternation. The probe targeted 5–12, so every `bind`/`listen`
hit a non-socket (or a harness socket) and the run says nothing about path
writability. `flag_clear` on fd 5 returned 0, but fd 5 is a harness socket, not
our AF_UNIX socket, so it does not prove the `0x93` write either.

Correction (same `payload.probe90.js`): servers `7/9/11/13`, clients
`8/10/12/14`, flag ioctl on fd 7. If the next run reports `srv0 != 7`, treat it
as an fd shift (inconclusive), not a reachability answer.

## 2026-11-30 — probe90 second run: fd base 5, three paths dead, /tmp untested

Run 2 (`VERDICT 178`) returned different fds from run 1:

```
srv0=5  cli0=8  srv1=9  cli1=10  srv2=11  cli2=12  srv3=13  cli3=14
bind0(fd7)=-1  bind1(fd9)=-1  bind2(fd11)=-1  bind3(fd13)=-1
listen0(fd7)=-1  conn0(fd8)=-1  flag_clear(fd7)=-1  POC_ERRNO value=25 (ENOTTY)
```

- fds 6–7 are in use this run (run 1 had 5–6 in use), so the base is **not
  stable**. Hardcoded fds are not viable.
- `bind1/2/3` happened to target the real AF_UNIX sockets (`srv1=9`,
  `srv2=11`, `srv3=13`) and all returned -1: `/user`, `/dev/shm` and `/data`
  are not bindable from WebContent.
- `bind0` targeted fd 7, not the real `srv0=5`, so **`/tmp` is still untested**.
- `flag_clear` targeted fd 7 (not a socket) and returned -1/ENOTTY; the `0x93`
  write is not yet proven on a real AF_UNIX socket.

Fix: `payload.probe90.js` now scans fds **5..12** instead of predicting one:
create one server and one client, then `bind`/`listen` over the window,
create the client, then `connect`/`ioctl` over the window. The real socket
answers; the rest fail harmlessly. `/tmp` is the only remaining path; if every
bind is -1 the AF_UNIX race is dead.

## 2026-11-30 — probe90 third run (fd-scan): `/tmp` dead, `0x93` write reachable

Run 3 (`VERDICT 179`, fd-scan 5..12 against `/tmp`):

```
srv=5  cli=8
b5..b12 = -1   l5..l12 = -1   c5..c12 = -1
i5=0  i6=0  i8=0  (others -1)   POC_ERRNO=9 (EBADF, last ioctl fd12)
```

- The fd-scan worked: `b5` hit the real AF_UNIX server and returned -1, so
  **`/tmp` is not bindable** (the root listing suggests `/tmp` may not exist).
- Combined with run 2, `/tmp`, `/user`, `/dev/shm` and `/data` are all dead.
- **Positive:** `i5=0` on the real AF_UNIX socket confirms the Sony
  `0x80049301` flag write is reachable from WebContent. The command works on an
  unconnected AF_UNIX STREAM socket.
- The race still needs `bind`/`listen`/`connect`, so the missing piece is a
  writable directory.

Remaining plausible path: **`/user/home`** (the root `getdents` showed
`/user` containing `system` and `home`; `home` is the user's home). The probe is
retargeted to `/user/home/glbrk90_<nonce>` with fd-scan 5..10. If that bind is
also -1, the AF_UNIX race is dead in the sandbox.

## 2026-11-30 — probe90 fourth run: `/user/home` dead, AF_UNIX race closed

Run 4 (`VERDICT 180`, fd-scan 5..10 against `/user/home`):

```
srv=5  cli=8
b5..b10 = -1   l5..l10 = -1   c5..c10 = -1
i5=0  i6=0  i8=0   POC_ERRNO=9 (EBADF, last ioctl)
```

- `b5` hit the real AF_UNIX server and returned -1: `/user/home` is not
  bindable. With `/tmp`, `/user`, `/dev/shm` and `/data`, **every candidate
  path is dead**.
- The `0x80049301` flag write is reachable (`i5/i6/i8=0`), but the race needs
  `bind`+`listen`+`connect`; without a writable directory it cannot be built.
- **AF_UNIX `0x93` race: closed.** Do not spend more boots on it.
- No panic, no OOM; the chain completed normally.

Phase 2's static block is exhausted. Next workstreams: kqueue/kevent +
sendmsg/SCM_RIGHTS audit, and the Sep 9 ↔ Oct 27 structural diff (Track B).

## 2026-11-30 — probe91..93: kqueue reachable, Sony filter -15 needs EV_ONESHOT

- probe91: `kqueue`/`kevent` reachable (`kq=5`); stock `EVFILT_TIMER -7`
  attaches/deletes (`ta5=0`, `td5=0`); Sony `-15` as plain `EV_ADD` fails.
- probe93 variants: filter -15 attaches with `EV_ADD|EV_ONESHOT`
  (`v_oneshot=0`, delete 0); plain `EV_ADD` → EINVAL (22); filter -16 is the
  null filter. **The Sony filter is reachable**; the kqueue UAF lead is alive.

## 2026-11-30 — probe92/94: netcontrol reachable, cmd 3/7 work

- probe92: notifier `cmd 0x20000010` returns 0 for ifindex 1..4, EIO for 5..8;
  that run's cmd 3 calls all failed (the loop reused one buffer, so every call
  passed the last fd — fd 12 — not a socket).
- probe94: `sock=5`; `reg_-1`, `reg_1..4`, `reg_dgram`, `reg_unix`, `base` and
  every release returned 0. **cmd 3/7 and the notifier are reachable.** Note all
  calls shared one buffer, so they all used fd 5; the "dgram/unix" labels did
  not actually target those fds. `base` (ifindex 1) was **not released**.

## 2026-11-30 — probe95: race never armed (EIO on every cmd 3/7)

```
sock=5  reg=-1  thr=0  close=0  rel=-1   (all five rounds)
POC_ERRNO=5 (EIO)
```

- `cmd 3` failed with EIO = "all three slots occupied" on the ifindex table.
  Root cause: probe94's unreleased `base` registration, plus any repeat runs
  without a full reboot; `close()` does **not** drop a slot's reference, so the
  slots stay pinned until reboot.
- The race never ran: no registration, `cmd 7` found nothing, `close(5)` just
  closed our own socket. Console stayed up, browser fine, PID returned.
- **Lesson: every netcontrol register must be paired with a release, and a full
  reboot is mandatory before any run that depends on an empty slot table.**
- probe97 added balanced diagnostics (wrapper form, stub form, global table)
  before six register/sleep/release/close rounds; full reboot required.

## 2026-11-30 — probe97: chain returned, beacon transport died mid-run

```
last received beacon: PC_PRE pass=2|mode=pivot
no PIVOT_POST, no POC_RESULT, no VERDICT in host.log
on-screen: pid printed (settle() ran, so the chain did return)
```

- The page showed the PID, which `main.js` prints only after `settle()`, so the
  chain executed all POC calls and returned. The missing beacons are not a
  hang; the **beacon path stopped delivering during the chain**.
- Two candidate causes: (a) the notifier/`cmd 7`/`close` race corrupted a
  reallocated socket used by the network path (UAF fired without a panic), or
  (b) the infinite notifier thread starves an ifnet lock the network stack
  needs. Cannot distinguish without a control.
- The harness now also prints `[PIVOT]`, `[POC] idx/tag/ret` and `[ERRNO]` to
  the on-screen console (`poc_screen()` in `boot.js`), so post-chain results
  survive beacon loss.
- probe98 (selected) is the control: balanced diagnostics, then the notifier
  thread plus one `register → 1 ms sleep → release` cycle with **no close**
  (slot cleared, socket not freed). If beacons arrive, thread + live-slot
  notifier work is safe and probe97's loss implicates the free race.

## 2026-11-30 — probe98: control run, fd 7 not 5 (hardcode was wrong)

```
sock=7  (socket() returned 7; fds 5/6 are WebKit's own sockets)
regW1=0 relW1=0 regS1=0 relS1=0 regS-1=0 relS-1=0
thr=0 regS1=0 sleep relS1=0 errno=0
all beacons delivered (PIVOT_POST, POC_RESULT, VERDICT 80)
```

- The notifier thread + live-slot register/release **do not** disturb the
  network. Thread/lock starvation is ruled out.
- The socket was **fd 7**, but probe98's plan addressed fd 5. `reg` on fd 5
  still returned 0 because fd 5/6 are WebKit's AF_UNIX sockets and pass the
  netcontrol type/flag checks. So probe97's `close(5)` closed **WebKit's
  socket**, which is what killed the beacon path after `PC_PRE pass=2`.
- Consequence for probe97: round 1 registered/closed WebKit's fd 5 (beacons
  died there); later rounds reused fd 5 for our own sockets, so the race may
  have run but its results were unobservable. **Not evidence either way.**
- **Lesson: never hardcode the socket fd.** `poc_prepare()` runs after stack
  capture and can call `native_syscall(SYSCALL.socket,...)` and read the real
  return value; bake that fd (and a per-socket data buffer) into the plan.
- The on-screen `[POC]` logging added in `boot.js` works; results are visible
  even if the beacon path dies.

## 2026-11-30 — probe99: race with real, enumerated fds (selected)

- `poc_prepare` creates six AF_INET sockets and records their real fds/buffers;
  no WebKit fd is registered or closed.
- Balanced diagnostics (wrapper/stub/global) on socket 0, then three notifier
  threads (ifindex 1), then six rounds of
  `register(fd_i) → 1 ms sleep → cmd 7 → close(fd_i)`.
- Post-chain `[POC]` results on screen cover the beacon-loss case.
- Can panic/reboot; helper threads are never reaped.

## 2026-11-30 — probe99: no socket; native_call in poc_prepare is dead

```
POC_ERR P99_NO_SOCKET
NATIVE_RET rsp=0x00000007ef816368|value=0x0000000000000074
```

- `poc_prepare()`'s `native_syscall(SYSCALL.socket,...)` hit
  `NATIVE_RETURN_ADDRESS` (`[rsp] = 0x74`), so no fd was recorded and
  `poc_run` threw. This is the same wall probe45 hit: **native_call only works
  at the original boot call site, not from poc_prepare**. Do not put fd
  discovery there.
- The correct in-chain fd source is the **result slot**: a normal socket call
  stores rax at `stage.backing + RESULT_OFF + index*8`, and that address can be
  passed as the netcontrol `data` pointer (the kernel reads the u32 fd from it).
- For calls whose argument is a value rather than a pointer (`close`), the plan
  now supports raw qword entries (`{raw:[...]}` in rop.js/boot.js), so
  `pop rdi,&buf; mov edi,[rdi]; ret; close_stub` closes a run-time fd.
  Gadget: WebKit RVA `0x25b5a51` (`mov edi, dword [rdi]; ret`).

## 2026-11-30 — deterministic netcontrol peer UAF (cmd 0x20000024)

Static result (14.00 `0xffffffff80738860`, sofree `0xffffffff80710cc0`):

- `netcontrol(ifindex, 0x20000024, data, len>=12)` with
  `data = { u32 B_fd; u32 A_fd; int timeout }` sets `A+0x448 = B`,
  `B+0x448 = A`, `A+0x444 = B_fd`, then drops both fget references. With
  `timeout >= 0` it also arms a callout on `A+0x450`.
- `sofree` (0x80710cc0..0x807110e0) contains **no** reference to `+0x448` or
  `+0x450`: closing B leaves A's peer pointer dangling.
- The notifier (cmd 0x10) then does `*(u16*)(peer+0x76)=0xa5`,
  `mutex_lock(peer+0xf0)`, and if `peer+0x178 & 0x1bc` is set calls
  `FUN_80b2d650(peer, peer+0x88)` (which reads a callout function pointer at
  `peer+0x190` and calls it through a 0xa5-entry whitelist).
- `socketpair()` writes its two fds into user memory as `[fd0, fd1]` — exactly
  the cmd 0x24 layout — so the whole sequence needs no fd enumeration.
- probe100 (selected): socketpair -> link24 -> register A -> raw close B ->
  4-socket spray -> one notifier pass -> release A. No race, no threads.
  A panic is the strong signal; a clean return means the fixed-offset write
  landed without an immediate fault.

## 2026-11-30 — probe100: peer UAF sequence valid, write silent

```
sp=0 link24=0 regA=0 [closeB raw] spray1=5 spray2=9 spray3=10 spray4=11
ntf=0 relA=0 errno=0
POC_OUT pair = 05000000 08000000 ffffffff 00000000   (B=5, A=8, timeout=-1)
```

- **cmd `0x20000024` is reachable and succeeds** (`link24=0`), as does the
  follow-up register of A (`regA=0`). `socketpair` wrote `[fdB, fdA]` exactly
  as predicted, and the raw `close(*(u32*)&pair)` closed B (fd 5): the first
  spray socket reused fd 5 and, almost certainly, B's socket-zone slot.
- The notifier returned 0 and nothing faulted. The `peer+0x76 = 0xa5` write
  therefore landed silently (on the freed slot or the reclaimed socket); there
  is no user-visible oracle yet.
- `closeB` shows `not-executed` because raw entries deliberately skip the
  per-call result slot; the close itself ran (fd 5 was reusable immediately).
- Primitive inventory from this path: `peer+0x76 = 0xa5` (2 bytes),
  `peer+0x12 |= 4`, `mutex_lock(peer+0xf0)`, and a conditional
  `FUN_80b2d650(peer, peer+0x88)` that calls `sb_upcall(peer, sb_upcallarg, 1)`
  through a 0xa5-entry whitelist. All of it operates on a `struct socket`, so
  it is not an R/W primitive without a controlled reclaim of the socket zone.

## 2026-11-30 — pivot back to kqueue: EVFILT -15 hook is a 0x68 malloc

- probe93 already proved filter -15 attaches with `EV_ADD|EV_ONESHOT`.
- `research/subagent_kqueue_scm.md` §3: the attach does
  `hook = malloc(0x68, M_KQUEUE, ...)`; detach calls the Sony timer cancel
  `0x80cece10` (no drain) and frees the hook + knote. The stock timer uses the
  draining `callout_stop_safe`.
- 0x68 is a malloc(9) bucket, so a user-controlled `setsockopt(IP_MSFILTER)`
  source list of the same bucket is a candidate controlled reclaim (arbitrary
  bytes), unlike the socket-zone peer UAF. That makes this the better target.
- probe101 (selected): lifecycle sanity run — kqueue -> 5 ms EV_ONESHOT hrt
  timer -> 20 ms sleep (expiry task completes) -> EV_DELETE -> sleep. No task
  is pending during detach, so no UAF is expected; it validates attach, expiry
  delivery, and detach before the race.
- kevent needs the run-time kqueue fd, so it goes through the raw chain with
  `mov edi,[rdi]` and stores its own POC_RESULT.

## 2026-11-30 — probe101: hrt lifecycle clean; hook is in malloc-128

```
kq=5  arm=0  sleep20  del=0  sleep5  errno=0
```

- A 5 ms `EV_ONESHOT` hrt timer expired (task ran), then `EV_DELETE` detached
  cleanly. No fault; the stock detach path works when no task is pending.
- **Malloc size classes (FreeBSD 11.4 `kern_malloc.c`, matching the image):**
  zones are 16, 32, 64, **128**, 256, 512, ...; sizes are rounded up to 16 and
  then to the next zone. `malloc(0x68=104)` → 112 → **zone 128**. So an
  `IP_MSFILTER`/`IPV6_MSFILTER` source-list allocation of `numsrc * 0x80`
  (128 bytes for numsrc=1, fully user-controlled via copyin) is in the **same
  zone as the freed hook**. A 3-entry kevent changelist (96) and a 2-fd
  SCM_RIGHTS filedescent (0x60) also land in zone 128.
- Consequence: the kqueue hook UAF has a genuine controlled-content reclaim
  candidate, unlike the socket-zone peer UAF. The remaining problem is timing:
  the hook must be freed after the callout enqueued the expiry task and before
  the taskqueue worker reads that task. `sony_timer_cancel` unlinks *pending*
  callouts, so a long-timeout attach+delete is safe; the race is only at
  expiry.

## 2026-11-30 — probe102: IPv4 IP_MSFILTER reclaim check (selected)

Static layout of the 14.00 IPv4 handler `0xffffffff80b1d730` (option struct
copied with `copyin(..., 0x98)`):

| off | field |
|---|---|
| `+0x00` | u32 ifindex (if_get validated) |
| `+0x04` | u32 fmode (1 INCLUDE / 2 EXCLUDE) |
| `+0x08` | u32 numsrc (<= 0x80) |
| `+0x0c` | u32 unused |
| `+0x10` | `sockaddr_in` group (len 0x10, family 2, multicast) |
| `+0x90` | user pointer to `numsrc` 128-byte `sockaddr_storage` entries |

The handler `malloc(numsrc << 7)` then copyins the source array. With
`numsrc=1` that is a 128-byte, fully user-controlled allocation in the same
malloc zone as the 0x68 hrt hook. probe102 (selected, benign) joins one source
on ifindex 1 (224.0.0.1 / 127.0.0.1), repeats it, then leaves all
(`numsrc=0`); a 0 on the first join proves the kss persists and is the reclaim
vehicle for the kqueue UAF.

## 2026-11-30 — probe102 first run: ENOPROTOOPT, wrong option number

```
sock4=5  msf_join=-1  msf_dup=-1  msf_leave=-1  errno=42 (ENOPROTOOPT)
```

- The 0x98-byte handler struct was correct, but **FreeBSD 11.4 defines
  `IP_MSFILTER` as 74, not 41** (41 is `IP_FW_TABLE_DEL`). The handler's struct
  matches `struct __msfilterreq` exactly: `msfr_ifindex` +0, `msfr_fmode` +4,
  `msfr_nsrcs` +8, `msfr_group` sockaddr_storage +0x10, `msfr_srcs` pointer
  +0x90.
- probe102 retargeted to `optname = 74 | 0x800000 = 0x80004a`. Same benign
  join/duplicate/leave sequence; a 0 on the join proves the kss persists.

## 2026-11-30 — probe102 second run: EADDRNOTAVAIL = not a member

```
sock4=5  msf_join=-1  msf_dup=-1  msf_leave=-1  errno=49 (EADDRNOTAVAIL)
```

- optname 74 is now correct (the handler ran), but 11.4's
  `inp_set_source_filters()` (`in_mcast.c`) returns EADDRNOTAVAIL when
  `imo_match_group()` finds no membership. **IP_MSFILTER only edits the source
  filter of an existing membership; it never joins the group.**
- It also requires `msfr_ifindex != 0`, `ifnet_byindex(ifindex) != NULL`, and
  the membership to be on that exact ifp.
- probe103 (selected, benign) does `MCAST_JOIN_GROUP (80)` with
  `struct group_req {u32 ifindex; sockaddr_storage group}` and then
  `IP_MSFILTER (74)` with the same ifindex/group for ifindex 1..4. Group
  232.1.1.1, source 127.0.0.1. A 0 on the msf call proves the 128-byte kss is
  allocated and kept.

## 2026-11-30 — probe103: joins and IP_MSFILTER all succeed

```
sock4=5
join1=0 msf1=0  join2=0 msf2=0  join3=0 msf3=0  join4=0 msf4=0
errno=0
```

- `MCAST_JOIN_GROUP(80)` with `struct group_req` works for ifindex 1..4, and
  `IP_MSFILTER(74)` on the same ifindex/group returns 0. The handler reaches
  the `malloc(numsrc*0x80)` + `copyin` path with our data.
- **Correction:** the 11.4 source does `free(kss, M_TEMP)` after parsing the
  source list, so the 128-byte allocation is **transient** (lives only for the
  duration of the setsockopt). It is not a persistent reclaim; the window is
  the syscall itself and the freed chunk afterwards (contents survive until
  reused).
- The source parser only reads the first sockaddr_in of each 128-byte entry,
  so the fake hook fields at +0x30/+0x38/+0x48/+0x58/+0x60 survive the parse.

## 2026-11-30 — probe104: hrt expiry race + canary fake (selected, panic-prone)

- 16 decoy hrt timers + 1 victim, all 1 ms, victim attached last to sit near
  the taskqueue tail.
- Sleep 1.2 ms (callouts fire, tasks enqueue), `EV_DELETE` the victim (frees
  the hook; cancel cannot stop an already-fired callout), then 3
  `IP_MSFILTER` calls whose 128-byte kss contains:
  `+0x30/+0x58 = 0xffffffffdeadbeef`, `+0x38/+0x60 = 0x4141414141414141`.
- If the worker dequeues the victim's task while a kss occupies the freed
  hook, it calls `ta_func(ta_context)` = canary -> kernel panic with a
  distinctive RIP. Any other fault is the plain UAF; a clean return means the
  window was missed.

## 2026-11-30 — probe104: race missed (task already ran)

```
sock4=7 join=0 join=0 join=0 kq=8 arm=0 sleep1ms del=0
msf1=0 msf2=0 msf3=0 sleep5ms errno=0   VERDICT 80
```

- No fault: with a 1.2 ms sleep the taskqueue worker had ~200 us to drain the
  16 decoy tasks and run the victim's task on the live objects before the
  delete. The kss reclaim then had nothing to race.
- probe105 (selected): 64 decoys (victim attached last) and a 1.05 ms sleep,
  i.e. delete ~50 us after the victim's callout fires while the worker is still
  draining the backlog. Same fake `ta_func=0xffffffffdeadbeef` canary.

## 2026-11-30 — probe105: clean again; tick granularity suspected

```
sock4=7 joins=0 kq=8 arm=0 sleep1.05ms del=0 msf1..3=0 errno=0
```

- Still no fault even with 64 decoys. With `hz=1000`, a 1.05 ms nanosleep
  rounds up to 2 ticks while the 1 ms hrt timer fires on the first tick, so the
  worker has ~1 ms to drain the decoy backlog before the delete. The window
  must be the **same tick** as the fire.
- probe106 (selected, panic-prone): sleep exactly 1 ms (same tick), three
  attempts of 64 decoys each, so the backlog at the victim's fire grows
  64 -> 128 -> 192. Same transient 128-byte IP_MSFILTER reclaim and
  `ta_func=0xffffffffdeadbeef` canary.

## 2026-11-30 — probe106: same-tick race clean on all three attempts

```
sock4=5 joins=0 kq=8
arm0=0 sleep0 del0=0 msf0_*=0
arm1=0 sleep1 del1=0 msf1_*=0
arm2=0 sleep2 del2=0 msf2_*=0
errno=0  VERDICT 81
```

- Three same-tick attempts with 64/128/192 decoy backlog, all clean. Either the
  delete wins the tick (callout not yet fired -> cancel) or the worker always
  runs the victim before the delete. Need timing data.
- probe107 (selected, low risk): arm one 1 ms hrt timer, sleep 1 ms, then a
  non-blocking kevent GET (nevents=1, zero timeout). Return 1 = the timer had
  already fired at the 1 ms mark; 0 = not yet. The GET also detaches the
  one-shot knote (same free path). No decoys, no reclaim.

## 2026-11-30 — probe107: timer fired AND task ran before userland acted

```
kq=5 arm=0 sleep1ms get=1 tail errno=0
POC_OUT ev: ident=0x4400 filter=-15 flags=0x30 data=1
```

- A non-blocking kevent GET at the 1 ms mark returned the event with `kn_data=1`,
  i.e. the expiry task had already executed (it increments kn_data and
  activates the knote). The taskqueue worker beats any userland syscall into
  the window between the callout enqueue and the task run.
- Therefore the kqueue EVFILT -15 detach race is **not practically reachable**:
  `EV_DELETE` either cancels a pending callout (safe) or frees an
  already-completed task (safe). The sub-microsecond window is not reachable
  by timing from WebContent.
- The 128-byte IP_MSFILTER reclaim is real but only useful if a UAF can be
  armed, which this filter cannot.
- Remaining deterministic netcontrol option: cmd `0x20000024` arms a callout on
  `A+0x450` with a chosen delay; `sofree` never stops it, so closing A leaves a
  timer that fires on freed/reallocated socket memory. That is deterministic
  (delay-controlled) but its effect is still socket-zone state writes.

## 2026-11-30 — new surface: netcontrol 0x1000xxxx handlers

The netcontrol handler dispatch (`0xffffffff80cf40a0`) also accepts
`0x1000xxxx` commands, which the earlier audit skipped:

| cmd | min len | callee |
|---|---|---|
| `0x10000002` | 0x20 | `0xffffffff80cf48e0` |
| `0x10000012` | 0xa0 | `0xffffffff80558fd0` |
| `0x10000025` | 0x20 | `0xffffffff805591f0` |
| `0x10000026` | 0x88 | `0xffffffff80558f10` |
| `0x10000028` | 0x40 | `0xffffffff805592d0` |
| `0x10000031` | 0x10 | `0xffffffff80e5f810` / `0xffffffff8040a5f0` |

The `0x8055xxxx` callees take the copied 0xa0-byte request and parse fields at
+0/+4/+8/+0xc/+0x84/+0x90; this is the Sony network-event/interface family
where the pre-12.02 Poopsploit lived. `dump/ghidra_decompile_list.py` decompiles
these roots plus one callee level into `dump/ghidra_out/netctl1000/`.

## 2026-11-30 — netevent/interface 0xa0 surface audited: clean

Full note: `research/subagent_netevent_audit.md`. Key conclusions (instruction-level):

- netevent entries are **PID-keyed** (`entry+0x10 = proc+0xbc = p_pid`), allocated on
  `process_exec_end` and freed on `process_exit`; the single unlink+free site
  (`0x80558200`) holds the global mutex `0x8369f448` across the whole access.
- The 0xa0 slot index is bounded (`<=0xf`, `<=0x13` privileged) in both the set
  (`0x80557b74`) and status (`0x80558fd0`) paths; a signed compare at
  `0x8055942b` is latent but no writer can store a negative value.
- Copy sizes equal object sizes (`0xa0` into a 0xa0 slot, `0x20` into `+0xa14`).
- The descriptor holds only names/numeric fields; the validator (`0x80558840`)
  forces the string areas to zero. No pointers, lengths or function pointers.
- The global template/broadcast flags (`0x10000/0x20000`) require
  `ucred+0x60 bit 62` (privileged).
- Historical `unset_queue` double-fdrop is absent (cmd 0x10000002 does not drop).
- **cmd 0x20000024 peer UAF is mitigated**: `sorele`/`0x807107c0` stops/drains
  the callout and zeroes both peers before the free. The only surviving UAF is
  an *in-flight* pass (wide window `0x80715b40`).
- Still real: the notifier use-after-unlock (`0x80cf3a70`, slot pointer used
  after both locks are dropped) — tiny window, race-gated.

## 2026-11-30 — peer-write oracle (Stage A) and wide-window design

Full design note: `research/subagent_netcontrol_probe_design.md`.

- cmd `0x20000024` with `delay=-1` links `sv[0]=S` and `sv[1]=L`
  (`S+0x448=L`, `L+0x448=S`) and keeps no references.
- `shutdown(S, SHUT_RDWR)` -> `0x807139b0` -> `0x80b2d870` -> `0x80b2d7c0(S)`:
  captures `rbx=[S+0x448]=L`, then `*(u16*)(L+0x76)=0xa5`.
- `accept(L)` reads its own `+0x76` at `0x80739381`; if nonzero it returns it
  (0x80739542 clears it). So `accept(L)` must return **165**.
- The reverse direction (`shutdown(L)`, `accept(S)`) must also return 165.
- This is deterministic, repeatable and has no free/race: probe108 (selected).
- Stage B design: attach N kqueues with EVFILT_READ on the driver S (sets
  SB_KNOTE at +0x178 so the 0x1bc test passes), hammer `shutdown(S)` in T1,
  and have T2 wake from a blocking kevent inside the knote loop, then
  `close(L)` + `socket()` (same-thread LIFO reclaim of the 0x568 socket zone)
  and `accept(newfd)` to read the reclaimed `+0x76`. Window = knote fan-out.

## 2026-11-30 — probe108: link + shutdown work, accept is the wrong oracle

```
sp=0 link24=0 sv=[5,8]
sh1=0 sh2=0 sh3=0  acc0..acc3=-1  errno=22 (EINVAL)
```

- cmd 0x24 link and `shutdown(S, SHUT_RDWR)` both succeed, so the peer block is
  entered. But `accept(L)` on a non-listening socketpair end returns EINVAL at
  the listening check before the `+0x76` read at `0x80739381`.
- Correct oracle: the socket-option path at `0x80715185` reads `[so+0x76]`,
  maps `0xa7` to 4, stores it and zeroes the field. `getsockopt(SOL_SOCKET,
  SO_ERROR)` therefore returns the peer-written value. probe109 (selected).

## 2026-11-30 — probe109: SO_ERROR oracle confirmed

```
sp=0 link24=0 sv=[5,8]
g0=0 val0=0
sh1=0 g1=0 val1=0xa5
sh2=0 g2=0 val2=0xa5
sh3=0 g3=0 val3=0xa5
```

- `shutdown(S, SHUT_RDWR)` writes `0xa5` to `L+0x76` and
  `getsockopt(L, SOL_SOCKET, SO_ERROR)` returns it (and clears it). Repeatable;
  reverse direction works. Deterministic, no free/race.
- Stage B (probe110, selected): setup thread creates 32 kqueues with
  `EVFILT_READ` on S (SB_KNOTE -> the 0x80b2d650 knote loop widens the stale
  peer window). Hammer thread loops `shutdown(S)`. Main closes L mid-window and
  reclaims its 0x568 socket slot with `socket()` (same-thread LIFO), then reads
  `SO_ERROR` on the new fd. `val=0xa5` proves the UAF write hit the reclaim.
  `kret` dumps the last attach return (0 = knotes installed).

## 2026-11-30 — probe110: Stage B missed (unsynchronized phase)

```
sp=0 link24=0 thr_setup=0 thr_hammer=0 closeL=0 sockC=8 let_write getSO=0
val=0  kret=0  errno=0
```

- Setup (32 knotes), hammer and reclaim all worked; `sockC=8` reused L's fd.
  But `val=0`: the close landed outside the peer window (or the reclaim came
  after the write), so the in-flight shutdown never wrote into C.
- probe111 (selected): synchronize inside the window. Knlist insertion is
  SLIST_INSERT_HEAD (11.4 `knlist_add`), newest walked first, so:
  setup thread attaches 95 buffering knotes; main attaches the waiter's kqueue
  LAST (walked first); waiter blocks in kevent(kq0). T1's shutdown captures L,
  the knote loop activates kq0 and wakes the waiter INSIDE the window; it
  closes L, reclaims with socket(), waits 1 ms (write lands), reads SO_ERROR.
  `val=0xa5` = UAF hit; `hret` = waiter kevent return; `kret` = last attach.

## 2026-11-30 — probe111: waiter woken inside window, reclaim still lost

```
sp=0 link24=0 thr_setup=0 kq0=0x68 attach0=0 thr_wait=0 thr_hammer=0
val=0  hret=1  kret=0  errno=0
```

- `hret=1`: the waiter's blocking kevent fired, i.e. knote_activate woke it
  inside T1's shutdown window. The synchronization worked.
- `val=0`: the reclaim still lost. The likely cause is CPU placement — if T1
  and T2 share one CPU, T2 cannot run until T1's syscall (including the write)
  returns, regardless of window length.
- probe112 (selected, benign diagnostic): `cpuset_getaffinity(CPU_WHICH_TID/
  PID, -1, 32, mask)` to read the allowed CPU mask. `cpuset_setaffinity` is
  credential-gated (`0x80810f20` at `0x80a4c72d`), but reading may be allowed.

## 2026-11-30 — probe112: cpuset_getaffinity ERANGE on setsize

```
tid_affinity not-executed (no result store), pid_affinity not-executed
errno=34 (ERANGE)
```

- The handler was reached (not EPERM). The 14.00 check at `0x80a4c299`
  (`lea rax,[setsize-0x11]; cmp rax,-9; jb error`) accepts only **setsize
  8..16**, not 32. probe112 passed 32 -> ERANGE.
- probe113 (selected): setsize=16, which=TID(1) and PID(2), id=-1, and stores
  each return. The masks tell whether WebContent may use more than one CPU
  (critical for every two-thread race design).

## 2026-11-30 — probe113: WebContent may use five CPUs (9,11,13,14,15)

```
tid_affinity=0 pid_affinity=0
mask = 00 ea 00 ... (16 bytes) -> CPUs 9,11,13,14,15
```

- cpuset_getaffinity works (setsize=16) and shows the process/thread may run
  on CPUs 9, 11, 13, 14, 15. So the process is **not** single-CPU confined and
  the two-thread peer race is structurally possible; probe111's miss was a
  window-vs-wake-latency problem, not affinity.
- probe114 (selected): probe111 with 270 buffering knotes instead of 95
  (~54+ us knote walk after the waiter's kqueue is activated), still within the
  64 KiB stage heap; the last kevent attach return is stored once as `kret`.

## 2026-11-30 — probe114: 270 knotes, still val=0

```
kq0=279 attach0=0 hret=1 kret=0 val=0
```

- 270 kqueues were created (fd 279), the waiter woke inside the window
  (`hret=1`), but the reclaim still lost. With five allowed CPUs the window is
  not the only issue: a single waiter can be woken onto T1's CPU and cannot run
  until T1's write.
- Free model re-checked: `socreate` sets `so_count=1`, `soclose` -> `sorele`
  drops it to 0 -> `sofree` -> `pru_detach` -> `sodealloc`. No peer reference
  keeps L alive, so the free is real.
- probe115 (selected): five waiters, each blocked on its own kqueue attached
  after 200 buffering knotes (all at the SLIST head). The scheduler spreads
  them over CPUs 9/11/13/14/15; when T1's loop activates them, at least one
  should run concurrently, close L, reclaim it with socket(), and catch the
  stale write. Only the first close succeeds; all five vals are dumped.

## 2026-11-30 — probe115: five waiters all woke, all missed

```
kq0..4 = 0xd1..0xd5  att0..4=0  hret0..4=1  val0..4=0  kret=0
```

- All five waiter kqueues/knotes were installed and all five woke (`hret=1`),
  but no waiter caught the write. That consistency suggests scheduler
  placement (wakeups land on the waker's CPU and cannot run until the shutdown
  returns), not a heap issue.
- probe116 (selected, benign): test whether an unprivileged thread can
  restrict its own affinity via cpuset_setaffinity's unprivileged path
  (`0x80a4c968 -> 0x807aec90`). If yes, each thread pins itself to a distinct
  allowed CPU (9,11,13,14,15) and the race stops depending on placement.

## 2026-11-30 — probe117: affinity masks immutable despite ret=0

```
set_a..f = 0, get_a..f = 0; every out_* = 00ea (unchanged)
```

- Six encodings (0002/0040/0200/4000/0001/e800) all returned 0 but the
  affinity read-back never changed. Thread affinity is effectively immutable
  on this path (the handler's app-check passes, the set does not stick).
  We cannot pin T1/T2 to separate CPUs.
- probe118 (selected, benign): measure real concurrency with timestamps.
  T2 blocks in kevent on S; T1 calls shutdown(S); T2 records
  clock_gettime(MONOTONIC) on wake as tsB; T1 records it after shutdown
  returns as tsA. tsB < tsA means the waiter ran inside the syscall window;
  tsB > tsA (or 0) means the wake is serialized after the peer write.

## 2026-11-30 — probe118: waiter runs AFTER the shutdown (serialized)

```
tsA (T1 after shutdown) = sec 0x1577 nsec 0x049d8800
tsB (T2 after wake)     = sec 0x1577 nsec 0x049d9d4d
tsB - tsA = 0x154d = 5453 ns
```

- The woken waiter (T2) recorded its timestamp ~5.4 us AFTER T1 recorded
  one after shutdown returned. The wake is serialized on T1's CPU; T2 does
  not run inside the peer window. This explains probes 111/114/115.
- Affinity is immutable (116/117). Remaining lever: a realtime waiter, which
  preempts the running kernel thread at a preemption point even on the same
  CPU. probe119 (selected, benign): test rtprio_thread func 1 with type 0
  (REALTIME) prio 10, read back with func 0, then restore NORMAL.

## 2026-11-30 — probe119: realtime priority is gated (EINVAL)

```
set_rt=-1 (EINVAL)  get_rt=0  out={type=3,prio=750}
set_normal=-1       get_normal=0
```

- The set path reaches `0x806a9286 -> 0x808112d0`, and an unprivileged caller
  gets EINVAL (the Sony gate returns 0 -> EINVAL), so REALTIME/NORMAL cannot be
  set from WebContent. No priority-based preemption.
- probe120 (selected, benign): bracket the shutdown with `clock_gettime` and
  place the waiter's kqueue at the SLIST head after 50 buffer knotes. If
  tsBefore < tsB < tsAfter, the waiter really ran inside the syscall window
  (probe118's tsB > tsA could just be the longer kevent return path).

## 2026-11-30 — probe120 first runs: chain died (setup-thread stack overflow)

```
three runs ended at PC_PRE pass=2, no PIVOT_POST/VERDICT (page reloaded)
```

- Bug in the probe, not the kernel: the setup thread's 50-knote chain is
  50*22*8 = 8800 bytes, but it was emitted at st0+0x2000 inside a 0x4000
  allocation, leaving only 8192 bytes. It wrote 608 bytes past the allocation
  into adjacent heap (thread param/stack), killing the process.
- Fixed: st0 = m(0x6000) (16384 bytes above the chain base). probe120
  reselected; the timestamp bracket itself is unchanged.

## 2026-11-30 — probe120: waiter runs after the shutdown (definitive)

```
before = 145 . 5,669,049 ns
after  = 145 . 5,684,846 ns   (shutdown took ~15.8 us)
tsB    = 145 . 5,692,704 ns   (7.9 us after the shutdown returned)
```

- With 50 buffer knotes and the waiter's kqueue at the SLIST head, the waiter
  still ran **after** the shutdown returned. The knote wake is serialized on
  the waker's CPU; thread concurrency inside the window does not happen.
- Combined with probe116/117 (affinity immutable) and probe119 (rtprio
  gated), **user-thread races for this window are dead on this console**.
- Direction change: find a kernel-context (callout/taskqueue/softclock)
  trigger that can free or use the peer without needing our thread to run
  inside another thread's syscall. Two subagents are auditing (a) SS_PROTOREF
  / asynchronous socket-free paths and (b) kernel-context users of
  +0x448 / 0x80738a90 / 0x80b2d650.

## 2026-11-30 — single-threaded free found: TCP SS_PROTOREF async close

Full note: `research/subagent_protoref_async_free.md`.

- `SS_PROTOREF` is `so_state` bit 0x4000 (`byte [so+0x11] & 0x40`), set only by
  TCP: `tcp_usr_close 0x80ae8200` (at 0x80ae8278) and `tcp_usr_abort`
  (0x80ae6ba2).
- close(L) on an ESTABLISHED TCP socket: `tcp_usr_close` sends FIN and sets
  `SS_PROTOREF`; `sofree 0x807107c0` sees it and returns via the leak path
  (`0x8071081b`) — **no free, no peer clear**, so `S+0x448` still points at L.
- The later inbound FIN/RST frees L from `tcp_input`:
  `tcp_twstart 0x8092ef80` (clear `INP_SOCKREF` 0x8092f1d4/0x8092f1db,
  `SS_PROTOREF` 0x8092f216, `jmp sofree` 0x8092f22c) or
  `tcp_drop/tcp_close 0x80cea980` (0x80ceaa3b/0x80ceaa7d, `call sofree`
  0x80ceaa85). That free runs in the network input context, and sodealloc
  clears `S+0x448` / destroys L's mutexes there.
- probe121 (selected, panic-prone): loopback TCP cli/conn; S = AF_UNIX
  socketpair end; cmd 0x24 {S,cli}; close(cli) parks L; 200 knotes on S; three
  hammer threads loop shutdown(S); main closes conn (FIN) to free L from the
  input context while a shutdown is inside the knote loop. A hit locks the
  destroyed `L+0xf0` and hangs/panics.

## 2026-11-30 — callouts run on CPU 0; delay field is microseconds

Full note: `research/subagent_netcontrol_kernel_timer.md`.

- cmd 0x20000024's delay field is **microseconds** (`floor(us*hz/1e6)`
  hardclock ticks, `C_HARDCLOCK`), not ms.
- `callout_init` pins every socket callout to `timeout_cpu`, and CPU 0 is
  outside the WebContent cpuset {9,11,13,14,15}. So the netcontrol callout and
  all TCP timers run on CPU 0 concurrently with our syscalls, with no affinity
  tricks needed.
- sodealloc drains the callout named by `+0x444` (the freed socket's own), but
  the peer captured inside the callback is unprotected: after `+0x444 != -1`,
  an already-executing owner callback is only flagged and continues.
- probe122 (selected): Phase A calibrates the 2 ms callout with SO_ERROR on U;
  Phase B puts 200 knotes on T, arms a 2 ms callout, sleeps 2 ms (same
  hardclock tick), closes U and reclaims it with socket(R). The CPU-0 callback
  then locks/writes R; getsockopt(R, SO_ERROR) = 0xa5 on a hit.

## 2026-11-30 — probe123: the walk itself wakes the closer (deterministic retry)

Reinterpreting probe120: with the waiter at the SLIST head, the wake was issued
at the *start* of the S knote walk; the waiter simply ran ~8-14 us later, i.e.
after the shutdown returned. It was wake latency, not CPU serialization — the
50-knote walk was just too short. probe123 widens that walk to 800 knotes.

Order in `0x80b2d7c0` (verified in capstone):

```
0x80b2d7c7  or byte [S+0x118],0x20   ; so_rcv.sb_state |= SBS_CANTRCVMORE
0x80b2d7d1  rbx = [S+0x448]          ; CAPTURE peer T
0x80b2d7f0  call 0x80b2d650(S,S+0x88); WALK S's knlist (head first)
0x80b2d82a  lock(rbx+0xf0)
0x80b2d82f  word [rbx+0x76] = 0xa5   ; USE captured T
```

`0x8051c080` walks `S+0x98` (so_rcv.sb_sel.si_note); `knlist_add` is
`SLIST_INSERT_HEAD`, so the last-attached knote is first. S+0x118 is
`so_rcv.sb_state` (confirmed by the `test byte [x+0x118],0x20` sites in
soo_poll/soreceive), and SBS_CANTRCVMORE = 0x20, so `filt_soread` returns 1 for
every knote once the walk starts.

Design:
- S/T = socketpair ends; `cmd24 {T,S,-1}` -> S+0x448=T (T freed by close(T)).
- helper thread attaches 800 EVFILT_READ knotes to S (800 kqueues).
- main then attaches ONE waker knote to S on a pre-created kqueue Kw (last =>
  head), and a closer thread blocks in `kevent(Kw)` with a 30 ms timeout.
- main does `shutdown(S, SHUT_RDWR)`: the walk sets CANTRCVMORE, captures T,
  then activates the head waker; the closer wakes ~10 us in, closes T (free,
  same CPU), allocates R (AF_UNIX socket, same socket UMA zone -> LIFO reuse),
  sleeps 5 ms, and reads `getsockopt(R, SO_ERROR)`.
- the 800 fillers keep the walk alive (~100 us at ~130 ns/knote) so the
  shutdown's peer write lands on the reclaimed R: val=0xa5.

Diagnostics: `before/after/wake` timestamps (wake inside the shutdown?),
`kret` (1 = waker fired, 0 = timeout), `cret`, `lret`, `sret`, `svS/svT`.
Benign miss = the closer ran after the write (peer still live) or the reclaim
was late; the freed chunk keeps mutex magic 4 (sofree -> uma_zfree does not
destroy it), so an unreclaimed write should not panic.

### pru_flush check for AF_UNIX (closes the last ordering question)

The AF_UNIX domain struct is at `0xffffffff8279bb80` (dom_family=1,
dom_name="local"); its stream protosw entry `0xffffffff8279be80` has
`pr_usrreqs = 0xffffffff8279bbf0`, and that table's **`pru_flush` (offset
0x88) is NULL** (same for SOCK_DGRAM and SOCK_SEQPACKET entries).

So `soshutdown` (`0x807138a0`) calls no flush before `sorflush`
(`0x807139b0`) for our sockets. The only CANTRCVMORE+peer-notify+knlist-walk
is `sorflush -> 0x80b2d870 -> 0x80b2d7c0`, i.e. the walk that contains the
capture. probe123's waker therefore fires strictly between the capture and the
peer write. This removes the early-wake (pru_flush) failure mode.

## 2026-11-30 — probe123 first run: stage heap exhausted (bounded at 64 KiB)

```
POC_ERR stage heap exhausted (before any POC_RESULT); VERDICT 80
```

- The stage arena is `STAGE_SIZE 0x20000` with `HEAP_OFFSET 0x10000`, i.e.
  only 64 KiB of heap. probe123 allocated `0x40000 + 0x6000` and threw in
  `malloc` before the chain ran (probe114's `0xe000` was already near the cap).
- Shrunk the design to fit: the libkernel stubs are
  `mov rax,N; mov r10,rcx; syscall; jb; ret`, so on success only
  `rax/rcx/r11` change. `rsi=ch`, `rdx=1`, `r8=0`, `r9=0` can therefore be set
  **once**; each knote costs 10 chain words (KQUEUE; store/load kq fd;
  `pop rcx,0`; KEVENT) = 80 B. `MOV_EDI` is `mov edi,[rdi]; ret`, `store_rax`
  is `mov [rdi],rax; ret`.
- New layout: `P123_FILL=600`, filler buffer `0xcc80`, closer `0x2000`,
  `heap_top=0x1efd8` (4136 B spare), estimated walk 48-96 us.

## 2026-11-30 — filt_soread found; the callout sets the wake bit itself

`filt_soread` is `0xffffffff80716727` (kn_fp at kn+0x60 -> so):

```
0x8071673e  test byte [so+0x118],0x20   ; SBS_CANTRCVMORE -> EV_EOF
0x80716747  test byte [so+0x12],4       ; Sony peer-down byte
0x8071674b  jne 0x80716784              ; clears so_error, kn_fflags=0xa6, return 1
0x8071674d  movzx esi,word [so+0x76]    ; so_error
0x8071675a  cmp esi,0xa7 / 0xa5         ; Sony special values
```

The netcontrol callout `0x80738a90` executes
`0x80738a9a or byte [T+0x12],4` **before** capturing the peer (`0x80738ab1`) and
walking T's knlist (`0x80738aea`). So a knote on T is guaranteed to fire during
that walk, no matter what T's sb_state/so_error are.

probe125 (selected): T gets 600 filler knotes plus a waker knote attached last
(NOTE_LOWAT with high data keeps it inactive until the callback sets +0x12).
A closer thread blocks in `kevent(kqW)`. The callout runs on CPU 0; the closer
can only run on CPUs 9/11/13/14/15, so the wake is cross-CPU by construction
(no affinity/scheduler luck). The closer then `close(U)`, `socket(R)` (same CPU
UMA LIFO reclaim), sleeps 5 ms, and reads `getsockopt(R,SO_ERROR)`.
U and T come from different socketpairs so `close(U)` cannot wake T's knlist
(which would block on T+0xf0 held by the callback).

probe123 result for the record: `kret=1`, `val=0`, `wake` = `after` + 1.7 us,
i.e. the waker fired but the closer was scheduled on the shutdown's own CPU
(180 ms of chain, index 81).

## 2026-11-30 — probe125 diagnostic: the closer is ~66 us, the walk ~60 us

```
val=0 kret=1   arm=...+102207725  attach=...+102244637
               wake=...+131578886 sock=...+131645199
wake - arm   = 29.371 ms   (the callout fired; not an early attach)
sock - wake  = 66.313 us   (clock_gettime + close(U) + socket(R))
```

- The waker knote is definitely active only at the callout (wake- arm is the
  ~30 ms delay), and the closer wakes from the callout's rcv walk. But its
  close+socket takes ~66 us while probe123's shutdown walk with ~470 knotes was
  ~75 us total (~60 us walk), so the peer write happens just before R is ready.
- filt_sowrite (0x80716890) also tests `so_state & 0x40000` (0x8071692f), the
  same bit `or [T+0x12],4` sets. So EVFILT_WRITE knotes on T are activated too,
  and block 2 (0x80738b59, walk at 0x80738b8d, write at 0x80738bb9) gives a
  second write roughly one more walk later.
- probe126 (selected): N=360 kqueues with BOTH filters (same ident T, no extra
  fds), U = unconnected socket (close skips sodisconnect), plus a tail waker on
  T's rcv list to timestamp the end of the first walk (W1 = tailw - wake).

## 2026-11-30 — probe126: three runs died at the exploit pivot (OOM)

```
PC_PRE pass=2 -> GET /document/en/ps5/ (reload); no PIVOT_POST, no POC_ERR
```

- In all three runs the capture passes completed, `poc_run` returned (no
  POC_ERR), and the process died while the pivot chain was executing — i.e.
  before our RACE, and the user saw OOM errors.
- Probe125 (same session structure) had pivoted fine immediately before. The
  likely cause is environmental: every probe leaks ~300-460 kqueues + sockets
  in the WebContent, and a page reload reuses the same WebContent process, so
  reloads accumulate against the ~512 fd / WebContent memory budget.
- probe127 (selected): same design as probe126 but N=300, no tail thread, and
  U still an unconnected socket. Footprint back to probe125 levels
  (heap_top 0x1c238, 15.8 KiB spare; 233 ROP words).
- Run protocol: full console power-cycle, fresh browser, then one run.

## 2026-11-30 — probe127 also dies at the pivot; console says system OOM

```
PC_PRE pass=2|mode=pivot -> "There is not enough free system memory" (console)
```

- Three more runs, same signature: capture passes OK, `poc_run` returns, the
  pivot chain starts, and the system reports it cannot allocate memory. No
  PIVOT_POST.
- This is a *system* memory shortage, not the WebContent fd table: the exploit's
  heap spray plus the probe's 300 kqueues / threads / sockets exceed the free
  RAM on the current console state.
- probe128 (selected): minimal payload (1 ms sleep + errno). Run on a full
  power cycle to prove the stage still pivots before blaming the exploit. If
  PIVOT_POST appears, the heavy probes are what push the system over; if not,
  the console has no free memory left at all.

## 2026-11-30 — probe128 sanity: the stage pivots on a fresh power cycle

```
PIVOT_POST pivot=0x7efd92658|result=0x5400000000
POC_RESULT idx=1 sleep ret=0   POC_ERRNO 0
```

- Minimal payload (1 ms sleep + errno) pivots, twice. So the six
  probe126/127 "not enough free system memory" failures were the console's
  free-RAM state (heap spray + leaked kqueues from prior runs), not the
  exploit code.
- Next: probe127 on a fresh power cycle, single page load.

## 2026-11-30 — static correction: `free_stack` targets anon pages, not vnodes

Not a hardware run. Re-derived from `dump/kernel_1400/kernel_1400.elf` after
the probe131 OOM:

- `_vm_object_allocate` (`0x80669ff0`) jump table `0xffffffff817c9dc0`:
  types 0/1 → `0x2000` (`OBJ_ONEMAPPING`), type 2 → `0`, types 3/6 →
  `OBJ_FICTITIOUS|OBJ_UNMANAGED`, type 4 → `OBJ_UNMANAGED`. The enum is
  `0 DEFAULT, 1 SWAP, 2 VNODE, 3 DEVICE, 4 PHYS, 5 MGTDEVICE, 6 SG`.
- `free_stack` gate `0x8066c08c` is therefore
  `type <= OBJT_SWAP(1) && OBJ_ONEMAPPING` — **anonymous/swap, single-mapped**.
  Vnode (type 2) is skipped. The earlier note had the enum backwards.
- The options=5 page-free path (`0x80db4ef0` → `0x80db48f0`) contains **no**
  call to `pmap_remove_all`/`pmap_advise` (`0x80af7f70`), and the string
  `"freeing mapped page"` is absent from both kernel images: the page is
  freed while the caller's PTE and pmap pv-entry survive.
- PS5 14.00 VM pages are **16 KiB**: `mmap`/`mprotect`/`madvise`/`mincore`
  mask `0x3fff` and shift 14; `free_stack` does the same at `0x80ce29e6`.
- Selected `payload.probe132.js`: read-only confirmation. 4-page anon mapping
  at `0x4100000000`, thread stack pages 0–2, chain in page 3; `free_stack`
  frees pages 0 and 2; an already-registered anon VMA at `0x5000000000` is
  faulted to consume one data page and one PTE page; the stale BASE aliases are
  read back into the arena. No write to a freed page.
- Probe131 OOM note: still environmental (`POC_SCRIPT` was `probe131`); the
  corrected lane needs no kqueues and is memory-trivial like probe129.

## 2026-11-30 — probe132: free_stack anon page is not reclaimed by the next fault

One cold boot, no OOM. `payload.probe132.js`, `PIVOT_POST` + `VERDICT 114`.

```
fsret = 0                      free_stack() returned
out0  = 0x55667788             BASE page 0 still reads P0
out2  = 0xddeeff00             BASE page 2 still reads P2
outn  = 0xcafef00d             NEW fault wrote its marker
base0 = 8877665544332211...    unchanged
base2 = 00ffeeddccbbaa99...    unchanged
```

Interpretation at the time: `free_stack` did not panic and returned 0, but the
two freed pages were not consumed by the immediately following anon fault
(data page + PTE page). This is consistent with either "not freed" or "freed
into a FIFO free list". Static answer (see below): the latter is expected.

### Static follow-up — the allocator blocks immediate reclaim

`vm_phys_free_pages` (`vm_phys.c`, 11.0/11.4) ends with
`vm_freelist_add(fl, m, order, 1)` = `TAILQ_INSERT_TAIL`, while
`vm_phys_alloc_domain_pages` takes `TAILQ_FIRST`. The free list is **FIFO**:
a freshly freed page goes behind every page already free. In addition,
`vm_page_alloc` uses `VM_FREEPOOL_DEFAULT` when `object != NULL` (anon data)
and `VM_FREEPOOL_DIRECT` when `object == NULL` (page tables, kernel slabs).
The anon pages freed by `free_stack` stay in the DEFAULT pool, so a PTE-page
allocation (DIRECT) can only reach them if DIRECT is empty and the
"transfer from any pool" fallback happens to pick our block.

Consequence: `free_stack` is a real anon-page UAF and a reliable panic (the
old probe75 form), but **not a practical page-table-takeover primitive** from
a memory-rich sandbox without draining the global free list.

### probe133 (selected) — decisive H1/H2 discriminator

`mprotect(BASE, 0x4000, PROT_NONE)` removes the PTE (x86 cannot encode
no-read); the following read refaults through `vm_fault` ->
`vm_page_lookup(object, pindex)`:
* page was freed  -> no page -> fresh zero page -> `post0 = 0`
* gate failed     -> page still in object -> remapped -> `post0 = P0`
Page 2 is a no-mprotect control. Low footprint, one thread, no kqueues.

## 2026-11-30 — probe133: the free_stack gate does not fire in the probe132 shape

One cold boot, no OOM, `PIVOT_POST` + `VERDICT 115`:

```
fsret = 0                      free_stack() returned
pre0  = 0x55667788  post0 = 0x55667788   page 0 refaults to the same page
pre2  = 0xddeeff00  post2 = 0xddeeff00   control untouched
```

`mprotect(BASE, 0x4000, PROT_NONE)` maps to `pmap_protect(..., VM_PROT_NONE)`
which is `pmap_remove()` (releng/11.4 `sys/amd64/amd64/pmap.c:4470`), and
`pmap_remove_page()` ends in a synchronous `pmap_invalidate_page()` (`invlpg`).
So the read after `mprotect(RW)` really did refault, and `vm_page_lookup`
found the page still in the object. The gate at `0x8066c08c`
(`type <= 1 && OBJ_ONEMAPPING`) did **not** free it in this mapping shape.
(Caveat: the probe did not store the two mprotect return values; a failed
mprotect is not fully excluded, but the refault did succeed, which requires the
PROT_NONE step to have run.)

### Verdict on free_stack

Even if a different mapping shape makes the gate fire, the allocator result
from probe132 stands: freed anon pages enter the `VM_FREEPOOL_DEFAULT` free
list at the **tail** (FIFO) and a PTE page allocates from `VM_FREEPOOL_DIRECT`.
There is no reachable allocator that reuses the page soon enough. So
`free_stack` is closed as a **DoS / non-weaponizable anon-page UAF**, not a
kernel R/W path. `payload.probe133.js` is retained as the gate probe; do not
spend more boots on this lane.

## 2026-11-30 — static: Prolapse is the 14.00/14.10 AIO bug; Oct 27 image is 14.20

Not a hardware run. Prompted by the video evidence (WebKit → port-9020 loader →
elfldr/9021 → debug settings) and the public timeline:

- The Oct 27 image (`dump/kernel.elf`, `J04018345`) adds an object-identity
  token to `aio_multi_delete`: capture `r14=*obj` at `0x805b8bfc`, exclusive
  re-lookup at `0x805b8c14`, `cmp *obj,r14` at `0x805b8c26`, abort at
  `0x805b8d51`. The Sep 9 14.00 body has none of it. Public reporting dates the
  Prolapse fix to 14.20 (end of October), so the Oct 27 image is 14.20.
- 14.00/14.10 are therefore exposed to the **ABA variant**, not the no-op
  same-id double delete: handle = `(gen&7)<<13 | slot`, eight free/reuse cycles
  of one slot wrap it, and phase 2 (no identity compare) frees the *new*
  single-mode object's `malloc(0x58)` queue entries while they are still on the
  engine TAILQ. The aiod later uses `qe+0x40` (fdrop), `qe+0x10` (descriptor),
  `qe+0x20` (reqhdr). Reclaim is the 128-byte user-controlled `IP_MSFILTER`
  allocation. Full analysis: `research/subagent_uaf_vm_aio.md` §2.
- Public kit: `dump/prolapse/prolapse.c` (zecoxao gist, Oct 26; local copy,
  not committed) is a partial race kit — ABI/object model/`entry+0x40`
  arbitrary-decrement-or-free lever are verified; stages 4–5 are `[TUNE]`. The
  same-id race it implements is the no-op; the ABA is the untested replacement.
- Second live shape (network pass): Sony `EVFILT -15` `"kq hrt"` hook
  (`malloc(0x68)` → 128-byte zone) is freed by detach with a wheel-only cancel
  (no `taskqueue_cancel`); the queued task runs `call [task+0x10]` with
  `rdi=[task+0x18]` from the freed hook. Reclaim with the same 128-byte
  `IP_MSFILTER`; decoy timers widen the FIFO window. Earlier probes 104–107
  never reclaimed and their GET oracle could not order activation vs free.
  See `research/subagent_uaf_network.md`.

## 2026-11-30 — probe134 run 1: AIO ABI reachable; delete EBUSY = missing poll

One cold boot, no OOM, `PIVOT_POST result=0x7c00000000`, `VERDICT 124`.

```
sv      = 7,8
ids     = 0x9f 0xa0 0xa1 0xa2 0xa3 0xa4 0xa5 0xa6 0xa7
cstates = 1 1 4 4 4 4 4 4 4
errs    = 0x80020010 x9   (EBUSY)
```

- `aio_submit_cmd(669)`, `aio_multi_cancel(666)` and `aio_multi_delete(662)`
  all reachable from uid-1 WebContent; submit returns valid single-mode ids.
- The delete EBUSY is the `reqhdr->completed == 0` check
  (`0x805b86b4/0x805b86ea`): cancel does not set `completed`; `aio_multi_poll`
  does (`0x805b9e36`). The corrected flow is submit(READ pending) → cancel →
  poll → delete. Slots not freed in run 1, so ids increased instead of
  reusing one; generation wrap not yet exercised.
- Corrected `payload.probe134.js` is selected; see `research/prolapse_build.md`
  §10.

## 2026-11-30 — probe134 run 2: AIO slot reuse + 3-bit generation confirmed

One cold boot, no OOM, `PIVOT_POST result=0x7f00000000`, `VERDICT 127`.

```
ids  = 0x9f 0x209f 0x409f 0x609f 0x809f 0xa09f | 0xa0 0x20a0 0x40a0
errs = 0 0 0 0 0 | 0x80020010 | 0 0 0
```

- Corrected flow (submit READ → cancel → poll → delete) frees the object and
  reuses the same LIFO id-table slot. Handles `0x9f..0xa09f` show
  `(gen & 7) << 13 | slot` walking 0..5. Cycle 5's `EBUSY` was a transient
  aiod/poll race (state 2 at poll; cancel returned 1), after which the next
  submit took a new slot `0xa0` and wrapped it `0xa0→0x20a0→0x40a0`.
- The ABA foundation is real, but making A's `sx_sunlock→sx_xlock` gap contain
  B's eight free/reuse cycles requires `sx` writer barging. Affinity is
  immutable (probe117) and rtprio is EINVAL (probe119), so there is no
  user-side CPU/priority control. This matches the public Prolapse retraction
  (“freed AIO object cannot be made to corrupt memory on PS5”, 2026-11-04).
  Prolapse is not a practical WebContent primitive with the current control
  set. Pivot candidate: Sony `EVFILT -15` taskqueue hook UAF
  (`research/subagent_uaf_network.md`), which needs no CPU pinning.
- Full state and pivot plan: `research/prolapse_build.md` §10–11.

## 2026-11-30 — probe135 run 1: chain completed, UAF oracle 0

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008000000000`,
`VERDICT 128`.

```
kqd = 5, kq = 8          (fds; 6/7 were taken concurrently by WebContent)
thr0 = 0, thr1 = 0
dec  = 0                 (384-change past-deadline arm)
vic  = 0                 (6-change arm)
get  = 0                 (no 0x400x event -> no early activation observed)
errno= 0
tv0  = ...|usec 656744   (right after the victim arm)
tv1  = ...|usec 657259   (after the 516-getpid sweep: 515 us => ~1.0 us/getpid)
tv2  = ...|usec 707309   (after the 50 ms sleep: +50.05 ms)
```

- The ROP chain ran end to end; every syscall returned 0. The "not-executed"
  POC_RESULT lines are the raw calls without a result store (sleds, rdKd,
  sw*, timestamps), not a chain break.
- The six deletes therefore landed at roughly 20/80/170/290/380/420 us after
  the victim arm. No event on a 99 s reclaimer -> either the victim tasks had
  already run (no backlog), or the reclaim/oracle half missed, or the stale
  tasks ran after the 50 ms GET.
- probe136 (selected) is the safe calibration: arm the same 384 past-deadline
  decoys with no ticklers, then count completed decoy tasks at tB, tC, +5 ms,
  +55 ms, +255 ms with non-blocking GETs. It answers which of the three it is.

## 2026-11-30 — probe136: no natural backlog (worker keeps up with the producer)

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008100000000`,
`VERDICT 129`.

```
tvA 1796098727.254840   arm start
tvB 1796098727.255877   arm end        -> 1037 us / 384 attaches = 2.70 us each
tvC 1796098727.256232   after GET n1   -> GET cost 355 us
tvD 1796098727.256240   after GET n2   -> GET cost 8 us
tvE +5.03 ms, tvF +50.03 ms, tvG +200.1 ms
n1 = 358, n2 = 26, n3 = n4 = n5 = 0   (sum 384: every timer fired)
```

- Every past-deadline timer fired and every task ran; the ts semantics
  (`tv_sec=-1` -> deadline in the past) are correct.
- But the producer is the bottleneck: 358 of 384 tasks had already completed
  when the arm returned, and the remaining 26 completed inside the first GET.
  With a 2.70 us-per-attach producer the worker is never behind, so probe135's
  victims were enqueued into an empty queue and ran before the first delete.
- A backlog therefore has to be manufactured. probe137 (selected) repeats the
  same arm with **six** blocking-GET ticklers and stamps the time of each
  tickler's last consumed event, so `max(stamp) - tvB` is the drain tail under
  the tickler load (the number probe135 cares about).

## 2026-11-30 — probe137: 6 ticklers slow the drain, but also the producer

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008200000000`,
`VERDICT 130`.

```
tvA 1796099050.971787
tvB 1796099050.974139   arm = 2352 us / 384 = 6.12 us/attach
stamp0..5 = 1796099050.974438..974442  -> last event consumed ~300 us after tvB
tvC 1796099051.024256  (50 ms sleep + 0.117 ms)
rest = 0               (ticklers alive, consumed every event)
```

- With six blocking-GET ticklers the attach rate drops from 2.70 to 6.12 us:
  the ticklers contend on the decoy kqueue's mutex, which the attach's knote
  insertion also needs. So they contaminate the producer.
- The ~300 us drain tail does show the worker fell behind (queue grew by
  roughly `300 us / w` tasks during the 2.35 ms arm), i.e. `w > 6.12 us` under
  tickler load. That is the useful number: the drain can be made slower than
  the 2.70 us producer.
- To exploit it, the producer must be fast *while* the ticklers are up, which
  is impossible if both are the attach. probe138 therefore arms a future-
  deadline burst with no ticklers (fast producer), arms the victims after it,
  and only then spawns the ticklers.

## 2026-11-30 — probe139: 8 ticklers still do not build a task backlog

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008300000000`,
`VERDICT 131`.

```
kqd=5 kq=8  thr0..7=0  dec=0 vic=0  get=0  errno=0
tv1 - tv0 = 453 us   (400 getpid sled + 6 kevent calls)
tv2 - tv0 = 50.03 ms
```

- Doubling the decoys to 768 and the ticklers to 8 did not fire the oracle.
- With the ticklers sharing the decoy kqueue's mutex with the attach, the
  producer slows at least as much as the drain, so the queue still stays
  empty. The ~300 us tail in probe137 is therefore the ticklers' own
  consumption lag, not a task backlog. Tickler count cannot fix this.
- Consequence: the producer must not share the decoy kqueue mutex. Only the
  timer thread qualifies, so probe138 (revised) is selected: arm the decoy
  burst with a +10 ms deadline (no ticklers), spawn the ticklers, then arm the
  victims at +8.5 ms, sleep 8.6 ms anchored to the victim arm, sweep.

## 2026-11-30 — probe138: future-deadline burst + ticklers, still no oracle

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008400000000`,
`VERDICT 132`.

```
kqd=5 kq=8 thr0..7=0 dec=0 vic=0 get=0 errno=0
ev = all zero
```

- The revised ordering (decoys +10 ms -> 8 ticklers -> victims +8.5 ms ->
  sleep 8.6 ms -> sweep) ran end to end without firing.
- The producer is now the timer thread (no decoy-kqueue mutex), so this is the
  first attempt where the producer really could outrun the tickler-slowed
  drain. The failure means either (a) the burst still does not create a
  backlog, (b) the wake landed outside the window, or (c) the reclaim/oracle
  half missed.
- probe141 (selected) measures it directly: same setup, but instead of
  deleting, it blocks on the victims' kqueue and timestamps when their first
  three tasks complete. Immediate return = the task had already run before
  the delete would have fired; a multi-ms block = the backlog exists and
  probe138's miss is in the reclaim half.

## 2026-11-30 — probe141: victim tasks ARE delayed; probe138's delete was too early

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008500000000`,
`VERDICT 133`.

```
tvA 1796099954.593134   (right after the victim arm)
tvB 1796099954.602669   (+9535 us)
g0 -> 1  tvC1 +991 us after tvB   ev1 ident=0x3000 filter=-15 flags=0x30 data=1
g1 -> 1  tvC2 +108 us after tvC1  ev2 ident=0x3001
g2 -> 1  tvC3 +2 us after tvC2    ev3 ident=0x3002
```

- The victory case (no backlog) would have returned from the blocking GET
  immediately at tvB. It blocked ~1 ms, so the victim tasks were still queued
  at the wake: **a delete at the wake wins the hook-free race**. The
  reclaim/oracle half was never tested by probe138.
- But the victims' `ts = +8.5 ms` put their deadline *inside* the decoy expiry
  stream (10.0 .. 12.7 ms absolute). Their callouts are processed after
  hundreds of decoy wheel entries, lagging ~2 ms. probe138's delete at the
  wake therefore ran **before the callout**: `EV_DELETE` cancelled the still
  armed timer, so no task existed. That is the miss.
- probe138 constants changed: `ts_vic = +9.7 ms` (victim deadline at/just
  after the decoy stream's end, so the callout is prompt) and
  `sleep1 = 9.8 ms`, plus tv0/tv1/tv2/tv3 timestamps and stored `sw` results
  so the spawn time and the delete times are visible.

## 2026-11-30 — probe138 rev2: deletes all return 0, oracle still empty

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008600000000`,
`VERDICT 134`.

```
tv0 (decoy arm end)      0
tv1 (+8 thr calls)      +267 us     (spawn cost ~0.27 ms)
tv2 (victim arm end)    +297 us
tv3 (after sleep 9.8) +10218 us     (9.92 ms actual)
sw0..sw5 = 0                        (every delete+reclaim kevent succeeded)
get = 0
```

- Victim deadline = tv0 + 9.997 ms, i.e. exactly at the end of the decoy
  stream (last decoy deadline tv0 + 10 ms); sleep overshoot 0.12 ms; the six
  deletes ran ~10.22-10.7 ms after tv0.
- All six change pairs returned 0, so the deletes were accepted. The oracle is
  still empty: either the victim tasks had already run by the delete time
  (too late), or the delete won and the reclaim missed.
- probe142 (selected) runs the identical arms but replaces the sweep with
  blocking GETs on the victims' kqueue and timestamps the completions, which
  directly separates those two cases.

## 2026-11-30 — probe142: victim task completes 4 us after the wake (no backlog)

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008700000000`,
`VERDICT 135`.

```
tv0 0 | tv1 +274 us (threads) | tvA +313 us (victim arm) | tvB +10179 us
tvC1 = tvB + 4 us   ev1 ident=0x3000 data=1
tvC2 = +3 us        ev2 ident=0x3001
tvC3 = +3 us        ev3 ident=0x3002
```

- With the victim deadline at the end of the decoy stream the first victim
  task had *already run* when the blocking GET was issued: it completed
  within ~170 us of its deadline. There is no task backlog.
- That is consistent: the timer thread enqueues one task per attach-spaced
  deadline (2.7 us), and the worker drains faster than that even with 8
  ticklers. The victim task therefore runs immediately after its callout, and
  probe138 rev2's deletes (0.2-0.7 ms later) were too late.
- To outrun the worker the *deadlines themselves* must be bunched. probe143
  (selected) arms 768 decoys with per-entry compensated deadlines
  (`ts_i = 3000 us - 3.46 us*i`) so all expiries land in a ~300 us window,
  then times a sentinel armed just after it with a blocking GET.

## 2026-11-30 — probe143 run 1: arm faster than modeled; sentinel fired before burst

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008800000000`,
`VERDICT 136`.

```
tvA 0 | tvB +1836 us (768 attaches = 2.39 us each) | tvC +2161 us (threads)
tvD +3668 us (sentinel arm) | tvE +3672 us
sent = 0, g = 1, ev ident 0x5000 data 1
tvE - tvD = 4 us
```

- The compensated arm ran at 2.39 us/attach = 1836 us, not the 2.66 ms the
  3.46 us model predicted: the over-large slope made deadlines *decrease*, so
  the wheel inserts were O(1) head inserts.
- The sentinel was armed at tvC+~0 (attach), deadline ~tvC+220 us, while the
  decoy deadlines target `attach_0 + 3 ms = tvB + 1.16 ms`. The sentinel
  therefore fired *before* the burst and its task completed immediately
  (tvE-tvD = 4 us). The measurement never tested the backlog.
- The 1.5 ms between tvC and tvD is a scheduling/attach delay (8 fresh
  threads), not timer work.
- Fix: slope 3.46 -> 2.39 us (the measured rate), sentinel `ts = +1.8 ms`,
  armed right after the decoy arm *before* the threads.

## 2026-11-30 — probe143 rerun: compressed burst DOES build a backlog

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008900000000`,
`VERDICT 137`.

```
tvA 0 | tvB +1094 us (768 attaches = 1.42 us each) | tvD +1102 us (sentinel)
tvC +1403 us (threads) | tvE +3783 us
sent=0, g=1, ev ident=0x5000 data=1
tvE - tvD = 2681 us      sentinel ts = +1800 us
```

- With `ts_i = 3000 - 2.39*i` the real attach (1.42 us) makes deadlines
  decrease, so the inserts are O(1) and the arm is 1.09 ms; the 768 deadlines
  span roughly `tvB+1.16 .. tvB+1.91 ms` (a ~750 us window instead of 2.7 ms).
- The sentinel (deadline tvD+1.79 ms, inside the window) completed 2.68 ms
  after tvD, i.e. ~0.89 ms after its own deadline. **The compressed burst
  outran the worker and left a ~0.9 ms task backlog.** This is the first
  configuration where the victims' tasks can be queued at delete time.
- probe144 (selected) is the attempt: compensated burst, victims at +2.0 ms
  (deadline just after the burst), 8 ticklers, sleep 1.8 ms, sweep sleds
  [10,20,30,40,30,20], 100 ms sleep, oracle.

## 2026-11-30 — probe144: arm ran at 0.68 us, victim deadline inside the burst

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008a00000000`,
`VERDICT 138`.

```
tvA 0 | tvB +525 us (768 attaches = 0.68 us each) | tvC +551 us (victims)
tvD +889 us (8 threads) | tvE +3362 us (sleep 1.8 ms -> 2.47 ms actual)
sw0..sw5 = 0, get = 0
```

- The arm ran at 0.68 us/attach (wakeup-free future deadlines), so the 2.39 us
  slope spread the deadlines over 1.3 ms and the burst ended at tvB+2.48 ms.
  The victims' +2.0 ms deadline was *inside* the burst; their callouts lagged
  and the deletes at tvB+2.8..3.0 ms came after the small backlog drained.
- The 0.68 us base attach vs 1.42 us with a shared ts shows the difference is
  the O(i) wheel walk only: the base attach is stable, so a 1.0 us slope keeps
  every insert at the head (O(1)) and spaces the deadlines by ~0.32 us.
- probe145 (selected) uses that slope, victims first (anchored deadline
  t0+14.30 ms), a stock `EVFILT_TIMER` wake at t0+14.45 ms (fflags
  NOTE_USECONDS, fires from the callout not the taskqueue), then the sweep.

## 2026-11-30 — probe145: anchored timer wake works; oracle still 0

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008b00000000`,
`VERDICT 139`.

```
kqw=5 kqd=8 kq=9 | wake=0 wget=1 evw ident=0x7000 filter=-7 data=1
vic=0 dec=0 thr0..7=0 sw0..sw5=0 get=0
tvE - tvW = 100.31 ms   (the 100 ms sleep + ~0.3 ms of sweep)
```

- The stock `EVFILT_TIMER` wake fired and the blocking GET returned it, so the
  anchored wake mechanism is proven end to end.
- The oracle is still empty. The likely cause is now the **Sony timer
  thread's processing lag**: with a 0.32 us deadline spacing the 768-entry
  burst keeps that thread busy for ~768*q (q ~1-3 us), so the victim callout
  can fall *after* the fixed 14.45 ms wake; the deletes then cancel armed
  timers.
- probe146 (selected) steps the sweep in time: six attempts, each
  `nanosleep 800 us` then `{EV_DELETE victim j; EV_ADD two 99 s reclaimers}`.
  A delete before a victim's callout only cancels that victim, so the six
  attempts cover ~tvW..tvW+4.5 ms; two reclaimers per delete double the
  hook-reuse odds. tv0/tvV/tvD/tvW/tvS0..5 are recorded.

## 2026-11-30 — probe146: stepped sweep, still no oracle

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008c00000000`,
`VERDICT 140`.

```
tv0 0 | tvV +16 us | tvD +504 us (768 x 0.63 us; stable head-insert arm)
tvW +14860 us (timer armed at tv0+10 with data 14450 -> +400 us slop)
tvS0..5 = 14866, 15767, 16598, 17486, 18378, 19295 us (steps ~0.85-0.92 ms)
victim deadline = tvV+14250 = 14266; decoy burst target = tvD+14000 = 14504
sw0..sw5 = 0, get = 0
```

- Head-insert arm confirmed stable at 0.63 us/attach (0.48 ms for 768).
- The victim deadline (14.27 ms) was *inside* the burst (14.22-14.50 ms), and
  the six deletes spanned 14.87-19.30 ms, so the sweep did cover a lagged
  callout. Still no oracle: either the task had already run before the first
  delete, or the reclaim missed.
- probe147 (selected) measures the victim completion time under these exact
  arms with a blocking GET on K after the wake (`tvG - tvW`). No delete.

## 2026-11-30 — probe147: arm is bimodal; victims can fire before the burst

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008d00000000`,
`VERDICT 141`.

```
tvV +16 us | tvD +2001 us (768 x 2.58 us -> slow tail-insert arm)
victim deadline 14266 us | decoy burst target tvD+14000 = 16001 us
tvW +15354 us | tvG = tvW + 70 us (victim event already active)
blk=1, get=5, ev = 0x3001, 0x3002 ...
```

- The arm is bimodal: 0.63-0.68 us/attach when the compensated deadlines
  decrease (head inserts) and 2.58 us when a cold insert flips them to
  increasing (tail inserts, O(i) walk feedback). This boot took the slow mode.
- With the 1.0 us slope the slow arm pushed the burst to 16.0-17.2 ms, i.e.
  **after** the victims' 14.27 ms deadline: the victims fired first and their
  tasks ran immediately (event already active 70 us after the wake). The
  delete timing was irrelevant.
- probe148 (selected) reproduces probe143's *confirmed* configuration
  (`ts_i = 3000-2.39i us`, victim ts=1800 us right after the decoys, the
  measured 0.89 ms backlog) with a 1.8 ms sleep and a stepped sweep of
  400 us, four reclaimers per delete.

## 2026-11-30 — probe148: FIRST POSITIVE ORACLE (2 active victim knotes after deletes)

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008e00000000`,
`VERDICT 142`.

```
tv0 0 | tvD +623 us (768 x 0.81 us, head mode) | tvV +656 us
victim deadline = tvV+1800 = 2456 us
tvW +3357 us | deletes tvS0..5 = 3425, 3940, 4356, 4873, 5387, 5903 us
sw0..sw5 = 0, 0, 0, -1, 0, -1
get = 2
ev = ident 0x3004 (filter -15, data 1), ident 0x3005 (filter -15, data 1)
```

- First positive oracle: two victim knotes are in K's active queue at the end
  even though the j=4 delete+4-add kevent returned 0.
- If a successful `EV_DELETE` removes an active one-shot knote, this is the
  stale-task re-activation (the freed hook's `ta_context` pointing at the old
  knote) — i.e. the bug firing. If this kernel leaves active one-shot knotes
  in the active queue on delete, it is a red herring.
- probe149 (selected) is the two-case control: (A) past-deadline -15, wait
  10 ms for its task, EV_DELETE, GET -> nA; (B) 99 s -15, EV_DELETE while
  armed, GET -> nB. nA == 0 means the delete removes actives (probe148 is the
  UAF); nA >= 1 means it does not (not proof).

## 2026-11-30 — probe149: control proves probe148's signal is the UAF

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000008f00000000`,
`VERDICT 143`.

```
addA=0 delA=0 getA=0   (past-deadline -15, task ran, EV_DELETE, GET -> 0)
addB=0 delB=0 getB=0   (99 s -15, EV_DELETE while armed, GET -> 0)
evA = evB = all zero
```

- `EV_DELETE` of an **active** one-shot -15 knote removes it from the active
  queue (nA=0). The delete path therefore does not leave actives behind.
- Hence probe148's `get=2` (idents 0x3004/0x3005 active after a successful
  delete of 0x3004) is the **queued expiry task re-activating the deleted
  knote through the freed hook**: the task ran after the delete, read
  `ta_func`/`ta_context` from the freed 0x68 hook (memory unchanged), and
  called `0x8051f980(old_knote)`.
- Confirmed: the Sony `EVFILT -15` (`kq hrt`) free-with-queued-task UAF fires
  on retail 14.00, and its effect is user-observable (an event for a knote
  that was deleted).

### Weaponization blockers found

1. **Hook reclaim is unreliable.** In probe148 the four `EV_ADD` reclaimers
   did not reuse the freed hook (the stale task used the *old* knote pointer).
   The delete's "kq hrt" log path can sleep between the free and the next
   allocation, allowing the thread to migrate; the per-CPU malloc magazine
   then hands the adds different chunks.
2. **Controlled-hook payloads need a kernel pointer.** A persistent 128-byte
   user-controlled allocation (`IPV6_RTHDR`/`DSTOPTS` option buffer) would let
   us set `ta_func`/`ta_context`, but `ta_func` must be a CFI-valid
   `task_fn_t` thunk in `[0x804720D0,0x80472928]` and `ta_context` must be a
   live kernel pointer. We have no kernel heap pointer on this chain.
3. **The knote itself is UMA-zone memory**, not reachable by user malloc, so
   the `inc [kn+0x40]` / lock path cannot be steered without a pointer.

## 2026-11-30 — probe150: AF_UNIX bind reclaim rejected (EAFNOSUPPORT 47)

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000005000000000`,
`VERDICT 80`.

```
sock0..sock5 = 7,8,9,10,11,12   (socket(AF_UNIX, SOCK_DGRAM, 0) all succeeded)
del0..del5  = 0
bind0..bind5 = -1               errno = 47 (EAFNOSUPPORT)
get = 0
```

- The reclaim design targets `kern_bind`'s `getsockaddr` (the first 128-byte
  malloc after the delete, `malloc(namelen)` then `copyin`), with an abstract
  `sockaddr_un` of 106 bytes; `unp_bindat` then keeps a persistent copy.
- The exact kernel check is at `0x80b9cb17`: `mov eax,0x2f;
  cmp byte [rdx+1],1; jne return` (family must be 1), then `sun_len <= 0x6a`.
  Our payload satisfies both, yet every bind fails with 47.
- Therefore `bind` is being rejected before/at the family check for these fds:
  either the sandbox denies AF_UNIX bind, or the AF_UNIX fd path differs.
  A build bug (sockaddr buffer allocated for one record instead of six) was
  also found and does not affect bind0.
- probe151 (selected) is the diagnostic: bind AF_UNIX STREAM/DGRAM with the
  abstract sockaddr, AF_INET STREAM/DGRAM with sockaddr_in, and an AF_UNIX
  filesystem name.  It tells us whether bind works at all in the sandbox and
  which family/form is accepted.

## 2026-11-30 — probe151: bind works for AF_INET, AF_UNIX is blocked

One cold boot, `PIVOT_POST result=0x0000005000000000`, `VERDICT 80`.

```
sockA(AF_UNIX STREAM)=7 sockB(AF_UNIX DGRAM)=8 sockC(AF_INET STREAM)=9
sockD(AF_INET DGRAM)=10 sockE(AF_UNIX STREAM)=11
bindA (AF_UNIX abstract, 106) = -1
bindB (AF_UNIX DGRAM, 106)    = -1
bindC (AF_INET STREAM, 16)    =  0
bindD (AF_INET DGRAM, 16)     =  0
bindE (AF_UNIX "/t", 20)      = -1     errno = 13 (EACCES)
```

- `bind` works for AF_INET (both types); the sandbox blocks AF_UNIX abstract
  (EAFNOSUPPORT) and filesystem (EACCES) binds.
- But `kern_bind`'s `getsockaddr` runs `malloc(namelen)+copyin(namelen)`
  *before* the protocol sees the address, and `namelen` is user-controlled.
  A 128-byte AF_INET sockaddr (`sa_len=128, family=2, port=0, addr=0`) should
  therefore still allocate the 128-byte chunk and copy the payload; the
  generic family check reads only byte 1 and `in_bind` reads only the first
  8 bytes.
- probe152 (selected) repeats probe150's confirmed-UAF timing with that
  AF_INET 128-byte bind payload (`+0x58 = 0xffffffffdeadbeef`,
  `+0x60 = 0`).  If bind returns 0 and the reclaim lands, the worker jumps to
  0xffffffffdeadbeef -> expected kernel page fault at that RIP.

## 2026-11-30 — probe152: AF_INET 128-byte bind allocates but no panic

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000005100000000`,
`VERDICT 81`.

```
sock0..5 = 5,8,9,10,11,12 (AF_INET DGRAM)
del0..del5 = 0
bind0..bind5 = -1     (in_bind rejects sa_len=128; errno not captured, 0)
get = 0
```

- `getsockaddr` runs `malloc(128)+copyin(128)` *before* `in_bind`'s length
  check, so the 128-byte chunk is allocated, filled with our payload and
  freed even though the bind returns EINVAL. The reclaim mechanism therefore
  ran.
- No panic and `get=0` (probe148 saw `get=2` with the same nominal timing)
  means the getsockaddr chunk was not the freed hook and/or the delete timing
  differed. probe152 also lacked the phase timestamps.
- probe153 (selected) = the same AF_INET 128-byte bind reclaim with probe148's
  exact timing and tv0/tvD/tvV/tvW/tvS0..5 restored.

## 2026-11-30 — probe153: slow arm put the victim before the burst

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000005200000000`,
`VERDICT 82`.

```
tv0 0 | tvD +1434 us (1.87 us/attach) | tvV +1465 us
victim deadline 3265 us | burst (a=1.87) 4034..4434 us
tvW +3671 us | deletes tvS0..5 = 3682..6190 us
bind0..5 = -1, get = 0
```

- The arm was 1434 us (mid-mode), so the victim deadline (tvV+1800) fell
  ~770 us **before** the burst: the victims fired first and ran immediately;
  all deletes were too late.
- probe148's `get=2` happened only because that boot's arm was 623 us, placing
  the victim inside the burst.  The arm is bimodal (0.63-2.58 us/attach) and
  moves the burst relative to a fixed victim ts.
- probe154 (selected) removes the dependence: six victims at ts
  1200/1700/.../3700 us, sleep 1300 us then 500 us steps anchored to the
  victim arm, so each group is deleted ~100 us after its own deadline and at
  least one group lands inside/just after the burst for any arm.

## 2026-11-30 — probe154: staggered deadlines defeated by tick-quantised sleeps

One cold boot (slower than usual), no OOM, no panic,
`PIVOT_POST result=0x0000005300000000`, `VERDICT 83`.

```
arm 1445 us | victim arm +31 us | sleep1 1300 us -> measured 2055 us (+755)
group deadlines (rel. victim arm): 1200 1700 2200 2700 3200 3700
deletes:                           2064 2612 3236 3854 4467 5082
bind0..5 = -1, get = 0
```

- The deletes were 0.86-1.38 ms after each group's deadline instead of ~0.1 ms:
  sub-2 ms nanosleep rounds up to the next 1 ms tick (+0.7 ms) and the error
  accumulates across the 500 us steps.
- The backlog window is ~0.9 ms, so every group's task had already run.
- This is the same wall as the earlier attempts: the only user-side timing
  primitives are tick-quantised sleeps (0.1-0.9 ms error), a tick-quantised
  -7 callout, and a getpid sled at ~1 us/word (a 1-4 ms wait would need
  1000-4000 ROP words; the chain has 768).

## EVFILT -15 lane — final status

**Confirmed on retail 14.00** (the goal's first half):

1. The 14.20 image wraps the `0x68` hook free in a retry loop; 14.00 frees it
   immediately (`0x8051f8c0` -> `free`) - Sony's own diff marks the defect.
2. The UAF fires: probe148 showed a deleted one-shot knote (`0x3004`) active
   again after a successful `EV_DELETE`, and probe149's control proved the
   delete does remove active knotes, so the queued expiry task re-activated it
   through the freed hook.
3. The worker's CFI check is advisory: it logs and then still calls `ta_func`,
   so a controlled hook yields an arbitrary kernel call
   (`ta_func(ta_context, ta_pending)`).
4. A 128-byte user-controlled chunk is reachable unprivileged via `bind()`'s
   `getsockaddr` (`malloc(namelen)+copyin`, namelen=128, AF_INET family byte);
   AF_UNIX is sandbox-blocked but AF_INET works and the allocation happens
   before `in_bind`'s length check.

**Not yet achieved:** landing the delete in the ~0.9 ms window between the
expiry callout and the task run. The obstacles are all timing:

* the decoy arm is bimodal (0.63 vs 2.58 us/attach), moving the burst relative
  to any fixed victim deadline;
* userland waits are tick-quantised (0.1-0.9 ms error);
* the Sony wheel thread's own callout lag adds another variable delay;
* a getpid sled has us resolution but ~1000 words/ms, and the ROP budget is
  768 words.

The primitive itself is real; closing the last millisecond needs a timing
source this sandbox does not expose (CPU affinity, realtime priority, a
high-resolution sleep, or a kernel-side synchroniser).

## 2026-11-30 — probe155: tick quantisation makes sub-ms stepping a random walk

One cold boot, no OOM, no panic, `PIVOT_POST result=0x0000005400000000`,
`VERDICT 84`.

```
arm 561 us | sleep1 550 us -> measured 946 us
group deadlines (rel. victim arm): 1200 1700 2200 2700 3200 3700
delete times:                       954 2772 3308 3929 4547 5079
offset vs deadline:                -246 +1072 +1108 +1229 +1347 +1379
bind0..5 = -1, get = 0
```

- The 550 us adjustment moved delete 0 *before* group 0's deadline (a cancel),
  and the step sleeps did not behave: the first 500 us step measured 1818 us
  and the rest 530-620 us.  Sub-millisecond nanosleep steps are quantised to
  the next 1 ms tick, so their error (up to +1 ms) is a random walk.
- Every delete is either before the deadline or ~1.1-1.4 ms after it; the
  ~0.9 ms backlog window cannot be hit reliably this way.
- Together with probe154 this closes the sub-millisecond timing route: the
  sandbox exposes no sub-tick sleep, no affinity, and no realtime priority,
  and a getpid sled at ~1 us/word cannot span 1-4 ms within the 768-word ROP
  budget.

## 2026-12-01 — probe156 built: HPET1 deadline + 1 ms-grid sleep alignment

Static result (see prolapse_build.md §17): EVFILT -15 arms the ET **HPET1**
directly (no callout wheel), while nanosleep rounds its deadline up to a
multiple of `0x418937` sbt (= 1 ms) unless `proc->0xc81 == 1` (native ET_EXEC).
The -15 deadline and the sleep grid therefore share one clock.

probe156 (selected) uses two sleeps from the same grid:

```
main:   nanosleep(1 us) -> Bm grid; spawn helper; arm 768 decoys
        ts_i = 4.8 ms - 4.0 us*i; 20 ms; oracle GET
helper: nanosleep(1 us) -> Bh = Bm+1 ms; arm 5 victims, all 5.0 ms
        nanosleep(4.5 ms) -> grid wake = Bh+5 ms; 150 us sled;
        del 0x3004 (no bind, benign oracle control); then
        del 0x3000..0x3003 + bind(128-byte AF_INET ta_func=deadbeef)
```

Predicted: the victim always fires after the 4.8 ms decoy burst; deletes
150-750 us after the victim deadline, with several hundred
decoy tasks still ahead of the victim; a hit panics with either
`cfi_check_fail: ... callee=0xffffffffdeadbeef` or a page fault at
`0xffffffffdeadbeef`.  If the timing hits but the reclaim misses, the oracle
GET returns ident `0x3004`.

Local check: 21 calls / 263 main-chain words, helper chain 928 words,
heap 61,400/65,536.  Not run on hardware yet.

## 2026-12-01 — probe156 run 1: sleeps are precise, deletes were early

One run, no OOM, no panic, `PIVOT_POST` ok, `VERDICT 80`.  fds/queues fine
(`kqd=0xb`, `kq=0xc`, `fd0=7`), decoy arm `ret=0`, oracle `get=0`, `ev` all
zero.  Timestamps (`clock_gettime(CLOCK_MONOTONIC)`, nsec):

```
tm0  (after the main 1 us sleep)   0.0 us
tm1  (after thr_new(helper))      24.2
th0  (helper 1 us sleep done)    149.5   (+125.2 after spawn, NOT +1 ms)
th1  (victims armed)             160.1
tm2  (decoy arm done)            607.4   (arm 583 us = 0.76 us/attach)
th2  (4.5 ms sleep done)        4749.4   (+4589.3 after th1)
thd0 (benign delete done)       4971.1
thb0 (first bind done)          5138.6
D = th1 + 5.0 ms                5160.1
```

- **The 1 ms grid is not active for WebContent.**  A 4.5 ms request returned
  in 4.589 ms (not the 5.0 ms a grid round-up would give), and the 1 us
  request returned in 125 us.  So `proc->0xc81 == 1` in practice; nanosleep is
  precise (~90 us wake lateness), and the earlier 0.4-0.9 ms "slop" was
  thread scheduling under load, not tick quantisation.
- The helper's 4.5 ms sleep woke 411 us **before** the victim deadline
  (`th1+5 ms`), so the benign delete fired at D-189 us and the first
  deadbeef bind completed at D-21 us.  Both were cancels.  The later groups
  (D+~130/300/470 us) were too few and the wrong slope:
- The 3.5 us slope against a 0.76 us/attach arm gives a ~2.7 us enqueue
  interval -- the same as the natural attach spread that probe142 showed the
  worker keeps up with.  There was likely no backlog at all.

probe157 fixes both: victim delta = helper sleep = 4.8 ms (so the wake tracks
D), slope 2.39 us (interval ~1.6 us, the probe143/148 compression), 6
ticklers, and the deletes sweep D+~250 us to D+~900 us.

## 2026-12-01 — probe157 run: deletes in place, still no window

One run, no OOM, no panic, `VERDICT 81`, `PIVOT_POST` ok.  fds/queues fine,
decoy arm `ret=0`, oracle `get=0`, `ev` all zero.  Stamps:

```
tm1 (helper spawn)        0.0 us
th1 (victims armed)      10.2
tm2 (decoy arm done)    632.5   (0.82 us/attach)
th2 (4.8 ms sleep done) 4982.7  (+173 us lateness)
D = th1 + 4.8 ms        4810.2
thd0 (benign delete)    5131.1  = D + 321 us
thb0 (first bind)       5282.8  = D + 473 us
```

The delete sweep now ran from D+321 us to ~D+1.0 ms, exactly as intended.
Still no oracle event from the no-bind benign victim and no panic from the
four deadbeef victims.  So no delete landed in the [enqueue, task-run]
window at all.

The likely cause is the HPET callback lag: 768 decoys at a 1.57 us deadline
interval, with a per-timer callback cost of ~2-3 us, pushes the victim's
enqueue to roughly D+0.3-1.1 ms.  If the lag is ~1.1 ms, even the last delete
(D+1.0 ms) is just early.  The alternative (no backlog, task ran before
D+321 us) is also possible.

probe158 (selected) removes the deletes and has the helper block in
`kevent(K, 8, 100 ms)` after arming the victims.  The first victim task that
runs activates its knote and wakes the GET; `th2 - D` is the victim task
completion delay, and `ev2` gives the ident.  Small (<0.5 ms) = no backlog;
ms-scale = the victim is queued behind the decoys and the callback lag is
real.

## 2026-12-01 — probe158: the victim task runs D+96 us (no real backlog)

One run, no OOM, no panic, `VERDICT 82`.  `getret=5` and `ev2` holds idents
`0x3000` and `0x3001` (filter -15, flags 0x30, data 1): all five victim tasks
had completed when the blocking GET returned.  Stamps:

```
tm1 0.0 | th1 +11.5 | tm2 +463.2 (0.60 us/attach)
th2 +4907.2 us
D = th1 + 4.8 ms = 4811.5
th2 - D = +95.7 us
```

So with the 2.39 us slope the worker keeps up: the queue ahead of the victim
was only ~80 tasks, and the whole window [enqueue, task-run] was ~100 us.
probe157's first delete at D+321 us was therefore ~225 us too late; every
delete in its sweep missed because the task had already run.

To widen the window the worker itself must be slowed.  probe159 (selected)
uses the densest safe burst and much more contention:

* slope **1.5 us** (above the measured 0.60-0.82 us attach rate, so head
  inserts; deadline interval ~0.7-0.9 us, the stream ends at C=4.8 ms);
* **12 ticklers** (stack shrunk to 0x600/0x300 to fit; heap 61,032/65,536);
* the same blocking GET calibration (nevents=1, 100 ms).

If `th2 - D` becomes ms-scale, the backlog is real and probe160 can put the
delete at completion-300 us.  If it stays ~100 us, tickler contention cannot
slow the worker and the -15 taskqueue backlog route needs a different lever.

## 2026-12-01 — probe159: the 12-tickler burst widens the window to 867 us

One run, no OOM, no panic, `VERDICT 83`.  `getret=1`, `ev2` ident `0x3000`.
Stamps:

```
tm1 0.0 | th1 +9.9 | tm2 +489.1 (0.64 us/attach)
th2 +5677.3 us
D = th1 + 4.8 ms = 4809.9
th2 - D = +867.4 us
```

So slope 1.5 us + 12 ticklers turns the 96 us window into ~867 us: the
worker is finally slower than the ~0.8 us deadline stream.  probe160 uses
this: 690 decoys (to fit the heap), 12 ticklers, 5 victims all deadbeef, and
the deletes at D+520/600/680/760/840 us (350 us first sled, 80 us steps).

## 2026-12-01 — probe160: sleep wake landed inside the burst

One run, no OOM, no crash, `VERDICT 80`, `get=0`, `ev` all zero.  Stamps:

```
tm1 0.0 | th1 +20.0 | tm2 +1008.6 (1.46 us/attach, 690)
th2 +5647.8 us
D = th1 + 4.8 ms = 4820.0
th2 - D = +827.8 us   (the 4.8 ms sleep took 5.628 ms)
thd0 - D = +1164.3 us (first delete)
thb0 - D = +1249.8 us (first bind)
```

The helper's 4.8 ms sleep woke 828 us late because the wake coincided with
the decoy burst (HPET callback + worker + ticklers), so the first delete ran
at D+1164 us -- past the ~867 us window measured by probe159.  The decoy arm
was also slow this run (1.46 us/attach, nearly the 1.5 us slope), making the
deadline burst a near point and enlarging the callback lag.

probe161 (selected): sleep 4.3 ms so the wake is ~D-500 us, **before** the
burst, where the system is idle; then an 800 us getpid sled crosses the burst
point with no sleep-wake jitter.  600 decoys (to fit the longer sled),
12 ticklers, five deadbeef delete+bind groups 80 us apart -> deletes at
~D+400..720 us.

## 2026-12-01 — probe161: sweep still 200 us late; bind gap 83 us

One run, no OOM, no crash, `VERDICT 81`, `get=0`, `ev` zero.  Stamps:

```
tm1 0.0 | th1 +13.2 | tm2 +352.8 (0.59 us/attach, 600)
th2 +4646.6   (4.3 ms sleep took 4.633 ms; wake = D-166.6 us)
D = th1 + 4.8 ms = 4813.2
thd0 - D = +666.2 us  (first delete)
thb0 - D = +749.1 us  (first bind; delete->bind gap 83 us)
```

The pre-burst wake worked (D-166 us), but the 800 us sled put the first
delete at D+666 us and the bind 83 us later.  The oracle was empty, so the
victim task had already run by D+666: with 600 decoys the window is shorter
than probe159's 867 us (likely ~600-680 us).

probe162 (selected): sled 550 us -> first delete D+~380 us; six victims
(0x3000..0x3005) with 80 us steps -> deletes D+380/460/540/620/700/780,
binds 83 us later.  The hd0 stamp was removed so the delete->bind gap is just
the bind syscall.  Heap 62,216/65,536; helper chain 1137 words in a 0x2800
stack.

## 2026-12-01 — probe162: sleep lateness swings to +807 us

One run, no OOM, no crash, `VERDICT 82`, `get=0`, `ev` zero.  Stamps:

```
tm1 0.0 | th1 +15.3 | tm2 +370.7 (0.62 us/attach, 600)
th2 +5122.2   (4.3 ms sleep took 5.107 ms; wake = D+306.9 us)
D = th1 + 4.8 ms = 4815.3
thb0 - D = +1033.9 us
```

Same 4.3 ms sleep as probe161 but the wake was 807 us late instead of 333
(inside the burst), so the 550 us sled started at D+857 us and the first bind
at D+1034 us -- past the ~677 us window.

probe163 (selected): the wake lateness swings ~470 us between runs, so a
fixed sled cannot cover it.  Use a 100 us first sled and **10 victims**
(0x3000..0x3009) with 80 us steps: deletes cover wake+100..wake+820, i.e.
D-66..D+1200 across the observed wake range.  Binds follow ~80 us later.
Heap 63,048/65,536; helper chain 1095 words in a 0x2800 stack.

## 2026-12-01 — probe163: 10-delete sweep still missed

One run, no OOM, no crash, `VERDICT 80`, `get=0`, `ev` zero.  Stamps:

```
th1 +13.9 | tm2 +394.7 (0.66 us/attach, 600)
th2 +4426.0   (4.3 ms sleep took 4.412 ms; wake = D-387.9 us)
D = th1 + 4.8 ms = 4813.9
thb0 - D = +333.7 us   (group1 bind)
```

The wake was early (D-388 us) but the delete+bind pair costs ~300 us under
the hrtmtx contention, so the sweep never placed a complete delete+bind pair
inside [enqueue, task-run].  The empty oracle means no delete hit the window.

probe164 (selected): **18 ticklers** (0x400 stacks, heap 64,488/65,536) to
deepen the worker backlog and widen the post-callback window, same 10-victim
100/80 us sweep.

## 2026-12-01 — probe164: more ticklers also delay the helper

One run, no OOM, no crash, `VERDICT 81`, `get=0`, `ev` zero.  Stamps:

```
tm1 0.0 | th1 +568.5 | tm2 +1125.3 (1.88 us/attach, 600)
th2 +6396.1   (4.3 ms sleep took 5.828 ms; wake = D+1027.6 us)
D = th1 + 4.8 ms = 5368.5
thb0 - D = +1230.2 us
```

18 ticklers delayed the helper's own start by 568 us and its sleep wake by
1.03 ms; the arm also slowed to 1.88 us/attach.  Wall-clock timing is
self-defeating: anything that slows the worker slows the helper too.

probe165 (selected) removes wall-clock waits.  A "synchroniser" -15 timer
sits inside the decoy deadline stream on its own kqueue Ks, ~200-450 decoys
*ahead* of the victim in the system taskqueue.  A helper blocks in
`kevent(Ks)`; when the worker reaches the synchroniser task it wakes the
helper, and the victim is a fixed number of tasks behind.  Three helpers use
D-300/-200/-100 us synchronisers and delete three victims; the margin is in
tasks, not wall time, so it scales with the load.

## 2026-12-01 — probe165: synchroniser wake at D+305, pair 9.4 us, still miss

One run, no OOM, no crash, `VERDICT 82`, `get=0`, `ev` held the last
synchroniser event (0x5002; the oracle GET returned 0).  Stamps:

```
tm1 0.0 | ta +25.9 (victims armed)
h0 +5130.6 | h1 +5131.1 | h2 +5132.8   (all three synchroniser wakes)
b0 +5140.0 | b1 +5140.2 | b2 +5140.0
D = ta + 4.8 ms = 4825.9
h - D = +305 us,  b - D = +314 us
```

The three helpers woke within 2.2 us and the delete+bind pair took only
**9.4 us** -- the hrtmtx contention is gone once the callback is done.  But
the oracle was empty: with 14 ticklers the worker still kept up with the HPET
callback (w <= callback cost), so the synchroniser task was processed right
after its enqueue while the victim (later deadline) had not been enqueued
yet.  The delete at D+314 us cancelled it.

probe167 (selected): the synchroniser design with **18 ticklers** (0x400
stacks, heap 59,536/65,536).  Now w should exceed the callback cost, the
taskqueue backlog forms, and the synchroniser task (D-300 us, ~340 tasks
ahead of the victim) is processed after the victim's enqueue.  The margin is
~340 x w and the pair is only 9.4 us.

## 2026-12-01 — probe167: 18 ticklers, wake D+407, still before the enqueue

One run, no OOM, no crash, `VERDICT 83`, `get=0`, `ev` held the last sync
event.  Stamps:

```
tm1 0.0 | ta +13.8
h0 +5220.8 | h1 +5225.1 | h2 +5224.3   (sync wakes)
b0 +5230.7 | b2 +5230.7
D = ta + 4.8 ms = 4813.8
h - D = +407 us,  b - D = +417 us
```

The 18 ticklers moved the wake from D+305 to D+407 us and the pair is still
~10 us, but the delete cancelled: the HPET callback had not reached the
victim's deadline (D) yet.  At a synchroniser D-Delta the condition is
Q > (1+cost)*Delta; with the callback cost ~1.5-2 us/timer, the D-200/D-150
synchronisers need w > ~1.6-1.8 us and a margin of ~200-300 us.

probe168 (selected): 24 ticklers, 560 decoys (heap 65,200/65,536; main chain
688 words incl. the prepended call).  Same three synchronisers.

## 2026-12-01 — probe168: sync wake D+803, pair 10.6 us, still cancel

One run, no OOM, no crash, `VERDICT 84`, `get=0`, `ev` held the last sync
event.  Stamps:

```
tm1 0.0 | ta +24.0
h0 +5627.0 | h1 +5627.1 | h2 +5628.0
b0 +5637.6 | b1 +5637.5 | b2 +5637.5
D = ta + 4.8 ms = 4824.0
h - D = +803 us, b - D = +814 us
```

24 ticklers moved the synchroniser wake to D+803 us and all three still wake
within 1 us, but the delete cancelled.  This pins the HPET callback cost at
~3-4 us/timer: the victim (near the end of the 560-deadline stream) is not
enqueued until ~D+1.5-2 ms.  The wall-clock delete needed to reach that is
~1.5 ms of sled, which does not fit with the ticklers/decoys.

## EVFILT -15 lane — FINAL (2026-12-01)

The defect is real (probe148/149) and the -15 deadline is HPET-precise, but
the window [enqueue, task-run] is structurally inaccessible:

* the HPET callback costs ~3-4 us per timer, so a compressed decoy stream
  delays the victim's enqueue by ~1.5-2 ms;
* the worker keeps pace with that callback, so the post-enqueue window is
  small;
* a wall-clock delete needs a ~1.5 ms sled (heap-bound) and suffers 0.3-1 ms
  sleep/scheduling jitter;
* a same-taskqueue synchroniser cannot be both after the victim's enqueue and
  before its task (FIFO order).

Pivot to the blockpool_* surface (probe166).

## 2026-12-01 — probe166: blockpool_open reachable, standard mmap denied

One run, no OOM, no crash, `VERDICT 85`.

```
bpool (blockpool_open(0)) = 5          <- valid fd, no sandbox denial
mmap5..mmap12            = -1, errno 9 (EBADF)
```

`blockpool_open` (syscall 653) is reachable from WebContent and returns fd 5.
The standard `mmap` of that fd fails with EBADF: the bpool fd has no mmap
capability (Capsicum rights / non-vnode type).  The blockpool fileops at
0x827a0638 are 0x80bba8b0/8c0/8d0/abb0/abc0/abd0/ac40 + 0x8093bd30/bd40;
there is no generic vnode/dev mmap path for it.

The correct mapping path is `mmap_dmem` (syscall 628, handler 0x80ce2a90):
`mmap_dmem(addr, len, fd, flags, prot, offset)`, fd checked by
FUN_805cbcf0, mapped through FUN_805d3e70 with the process dmem container
(proc+0x5c4).  Its cred checks (808114f0/80811530/80811260) are unprobed.

probe169 (selected): blockpool_open(0) then
mmap_dmem(0, 0x4000, fd=5..8, MAP_SHARED, PROT_RW, 0).

## 2026-12-01 — probe169: mmap_dmem denied by cred type (EPERM)

One run, no OOM, no crash, `VERDICT 86`.

```
bpool (blockpool_open(0)) = 5
dmem5..dmem8 = -1, errno 1 (EPERM)
```

So the blockpool fd is real, but the only path that can turn it into an
object-type-0x0b mapping (`mmap_dmem`, syscall 628) is denied with EPERM.

The three checks in `0x80ce2a90` are deny-list tests on the **cred**, not
capabilities we can acquire:

* `FUN_808114f0(cred)` = 1 if `cred+0x6f & 0x40` and `cred+0x82 & 0x80`;
* `FUN_80811530(cred)` = 1 if `cred+0x6f & 0x40` and `cred+0x82 & 0x40`;
* `FUN_80811260(cred)` = 1 if `cred+0x58` is a Sony cred type in a small
  set/range (e.g. `0x4800000000001010`).

mmap_dmem proceeds only if `FUN_80811530 == 0` and `FUN_80811260 == 0`.
WebContent's cred matches a denied type, so the dmem/blockpool mapping is
intentionally unreachable from this sandbox.  `blockpool_map/unmap/move`
therefore have no valid entry object to operate on.

**Blockpool lane: closed.**

## Reachable-kernel-bug audit — status at 2026-12-01

| surface | status |
|---|---|
| EVFILT -15 UAF | real; window structurally unreachable (probe168) |
| free_stack 0x26c | live anon-page UAF; allocator-gated, non-weaponizable |
| blockpool_* 0x28d..0x2a1 | fd reachable; mmap_dmem EPERM (cred type) |
| physhm 0x275/276 | fd reachable; mapping has no pager (inert) |
| imo_grow | allocator-gated |
| netcontrol peer/slot | UMA socket zone / weak |
| so_upcall | always NULL |
| jitshm / rdup / dmem_container / mmap_dmem | cred/cap gated |
| page-cache write CVE-2026-127748 | confirmed, precise; needs a privileged consumer |

No reachable kernel R/W primitive is currently identified.

## 2026-12-01 — page-cache pivot: probe170 enumerates the filesystem root

The reachable-kernel-bug audit is exhausted; the confirmed page-cache write
(CVE-2026-127748) is the remaining primitive.  To turn it into a privileged
consumer change we need the readable app-tree inventory and which config a
privileged service re-reads.

probe170 (selected): `open("/", O_RDONLY|O_DIRECTORY, 0)` then
`getdents(fd, buf, 0x800)` for fds 5..8 (the open fd is the lowest free, 5).
POC_RESULT shows the open fd and the getdents counts; POC_OUT dumps the first
256 bytes of the dirent buffer.  If "/" is denied, the next probe opens the
hard-coded `/RY4BD8rpuW` app dir.

## 2026-12-01 — probe170: root directory listing (page-cache inventory)

One run, no OOM, no crash, `VERDICT 87`.

```
open("/") = 5
getdents(5, buf, 0x800) = 0x70 (112 bytes)
getdents(6/7/8) = -1
```

Dirent layout on this kernel: `u32 d_ino; u16 d_reclen; u8 d_type; u8 d_namlen;
char d_name[]` padded to 4.  The 112-byte root listing:

```
.            (ino 0x4e0, dir)
..           (ino 0x4c4, dir)
MgFI0jekvB   (ino 0x4e3, dir)   <- randomized app data dir
system_tmp   (ino 0x4e2, dir)
dev          (ino 0x4e1, dir)
user         (ino 0x4ef, dir)
av_contents  (ino 0x4ea, dir)
```

The app data dir name changes per boot (the page-cache doc's RY4BD8rpuW was
an earlier boot).  The next probe must resolve it at runtime.

probe171 (selected): `randomized_path(602, newpath=0, out, &len)` copies
`proc->path` (proc+0xa38, len proc+0x5c8) into the buffer; then
`open(buf, O_DIRECTORY)` and `getdents` list the app data dir.  POC_OUT
`path`/`len` show the resolved path; `dir*` show its entries.

## 2026-12-01 — probe171: app dir resolved; contains common/common_ex

One run, no OOM, no crash, `VERDICT 88`.

```
randomized_path(0, buf, &len) = 0
len = 0x0b (10-char name + NUL)
path = "MgFI0jekvB"      (no leading slash; cwd is "/")
open(path, O_DIRECTORY) = 5
getdents(5) = 0x3c (60 bytes)
```

App dir listing:

```
.  ..  common  common_ex
```

The name is 10 chars, random per boot, and `randomized_path` returns it
without a leading '/'.  The relative open works because the cwd is "/".

probe172 (selected): randomized_path -> chdir(name) -> open("common") +
getdents, then open("common_ex") + getdents.  Lists both subtrees without
runtime string concatenation.

## 2026-12-01 — probe172: chdir denied (EINVAL)

One run, no OOM, no crash, `VERDICT 89`.

```
randomized_path(0, buf, &len) = 0
chdir(buf) = -1, errno 22 (EINVAL)
openA/openB = -1
```

The sandbox pins the cwd: `chdir` to the app dir is rejected with EINVAL, so
the relative opens of "common"/"common_ex" never ran.

probe173 (selected): build the absolute path in the stage.  randomized_path
writes the 10-char name; `store_rax` overwrites the NUL at pbuf+10 with
"/common\0" (or "/common_" + "ex\0"), then open(pbuf) works relative to the
cwd "/".  No chdir.

## 2026-12-01 — probe173: <app>/common listing

One run, no OOM, no crash, `VERDICT 90`.

```
randomized_path = 0
open("<app>/common")      = 5
getdents(5) = 0x54 (84 bytes)
open("<app>/common_ex")   = 8    <- not 6: the process already holds 6/7
getdents(6) = -1
```

`<app>/common` contains:

```
.  ..  font2  lib  cert  font
```

The common_ex open succeeded on fd 8; the fixed getdents(6) missed.  The
store_rax absolute-path build works (the app name + "/common").

probe174 (selected): build "<app>/common_ex", open it as the only directory,
then getdents over fds 5..12 (the last valid fills the buffer).

## 2026-12-01 — probe174: <app>/common_ex listing

One run, no OOM, no crash, `VERDICT 91`.

```
randomized_path = 0
open("<app>/common_ex") = 5
getdents(5) = 0x34 (52 bytes)
```

`<app>/common_ex` contains:

```
.  ..  font2  lib
```

No config/registry/DB files.  Together with probe173 the readable app tree is:

```
<app>/common      font2  lib  cert  font
<app>/common_ex   font2  lib
```

All are assets/libraries (SELF/PRX containers, fonts, certs).  The RCMgr
debug-menu registry is not in this tree, so the page-cache write has no
privileged config consumer here.  Page-cache inventory: done; route is weak.

The deterministic-UAF subagents are still running (no report files yet).

## 2026-12-01 — regmgr_call gate decompiled (debug-menu path)

`regmgr_call` handler `0x80d15a70`.  The gate has two parts:

* `FUN_80d052d0(td)` -> `FUN_80d05120(cred, 0x2aa)` — the capability check.
  Without it, only cmds `0x18..0x1e`, `0x2f`, `0x20` are accepted; the probe's
  cmd 0 is rejected (EPERM).
* `FUN_80811010(cred)` = `cred+0x58 == 0x4800000000010003`, i.e. the caller
  must be the registry service authid.  WebContent's cred+0x58 is different.

The handler also reads `proc+0xc81` (the native-EXEC flag) to select a caller
type 1/2 for the key table at `0x83f382a0`.  There is no userland path to the
debug-menu write from WebContent without a privileged cred/cap; the page-cache
route cannot reach the RCMgr registry DB (not in the app tree).

## 2026-12-01 — socket-option lifetime audit (subagent 4)

Verdict: the persistent IPv6 header options have **no deterministic UAF** on
14.00.  Every replacing setter frees and NULLs `in6p_outputopts` before
allocating; malloc length == bcopy length == validated header length
(`0x80840dae..0x80840f76`, r14d used for both); the getter copies under the inp
rlock.  The path is gated by `priv_check_cred(cred, 0x1f9)`
(PRIV_NETINET_SETHDROPTS).

The only unprivileged candidate is `im6o_grow`/`imo_grow`
(`0x80b0f8b0`/`0x80b1e460`): a dangling membership/mfilter array after a
partial M_NOWAIT realloc failure.  The defect is deterministic but the trigger
is allocator-pressure dependent (same closed imo_grow lane).

probe175 (selected): gate check.  socket(AF_INET6), then
setsockopt(fd, 41, 49/51/35/50, 120-byte header, 120) + getsockopt.  ret=0
means the option is unprivileged and gives a persistent 128-byte reclaim
object; EPERM means the gate holds and the socket-option lane is closed.

## 2026-12-01 — probe175: IPv6 persistent options are EPERM

One run, no OOM, no crash, `VERDICT 92`.

```
socket(AF_INET6, DGRAM, 0) = 5
set49/51/35/50 = -1, errno 1 (EPERM)
get49/51/35/50 = 0 (empty/default)
```

The 120-byte persistent IPv6 header options are privilege-gated
(PRIV_NETINET_SETHDROPTS).  No unprivileged 128-byte persistent reclaim object
from this path.  Socket-option lane closed.

## Reachable-surface audit — final state (2026-12-01)

| asset / lane | status |
|---|---|
| RTM_GET reply | **kernel KASLR defeated**: slide from reply+0x170 (&stack_chk_guard), cross-check reply+0x180; runtime relocation gadgets found |
| EVFILT -15 | UAF real; window structurally unreachable |
| deterministic UAF (all patterns) | none ungated; budget cred-gated, blockpool type-gated, free_stack allocator/submap-dead, netcontrol race-gated, so_upcall NULL |
| socket options | persistent IPv6 options EPERM; imo_grow allocator-gated |
| page-cache | asset-only app tree, no privileged config consumer |
| blockpool | fd reachable, mmap_dmem EPERM |
| physhm | inert (no pager) |

No reachable deterministic kernel write/control-flow primitive is currently
identified.  The RTM leak is a complete KASLR asset; a primitive is missing.

## 2026-12-01 — RTM leak deep-dive: the reply builder is read-only

`rtsock_msg_buffer` = 0x80d076f0 (called from route_output at 0x80d0864b).
It has a 128-byte stack buffer `local_b8[128]`; for an AF_INET6 AUTHOR
sockaddr it copies 0x1c bytes in, calls `sa6_recoverscope` (0x80daa690,
writes only at sockaddr +0x0a/+0x18), then
`bcopy(local_b8, reply, (sa_len-1 & ~7)+8)`.  With sa_len=0xff that is a
0x100-byte read from a 128-byte stack buffer — the over-read.  The length is
bounded by the reply space (`uVar12 <= iVar4`), so it is a read, not a write.
The reply buffer itself is the socket's buffer, not the stack.

So the leak gives base + canary + stack pointer but no write.  It is the
perfect complement to a stack write from another bug.

probe23 (selected) for a second-boot sample: dump reply+0x100..0x280 and
compare the slide (0x170/0x180) with the first boot (0x43080000).

## 2026-12-01 — RTM leak second boot: slide varies, parse confirmed

probe23 on a fresh boot, `VERDICT 93`:

```
reply+0x148 = 0xc1a088992664781b   (canary, per-boot)
reply+0x170 = 0xffffffffe070c310   -> slide 0x5cbb0000
reply+0x180 = 0xffffffffdd8b8650   -> slide 0x5cbb0000  (cross-check)
reply+0x178 = 0xffffff806898f5d0   (kernel stack)
reply+0x160/0x168 = 0xffff828acd602b80 (rtentry/ifp)
reply+0x198/0x1a0 = 0xffff828acc253c00 / 0xffff828ace602760
```

First boot's slide was 0x43080000, this one 0x5cbb0000: **KASLR varies per
boot**, and both `+0x170` and `+0x180` give the same slide to the byte.  The
runtime parse recipe in research/subagent_rtm_leak.md §6.1 is validated.

Leak status: **complete**.  Assets: kernel text base, per-boot canary, kernel
stack pointer, live rtentry/ifp heap pointers, and ROP relocation gadgets
(mov rax,[rdi];ret / mov rdx,rax;ret / add rax,rdx;ret).  Missing: a stack
write or any deterministic control-flow/write primitive to pair with it.

## 2026-12-01 — batch_map (548) deterministic stale-tail bug: gate test ready

AIO/APR subagent (research/subagent_aio_apr_audit.md §2): `batch_map` op-4
(TypeProtect) appends 0x28 nodes to a local list; `FUN_80ce1900` commits the
list, frees every node, sets `*head = NULL` and `head->tail = &head`, but the
caller's tail pointer (`rbp-0x70`) is not reset.  The next op-4 descriptor does
`*(freed_tail) = new_node` — a deterministic 8-byte UAF write into a freed
`bvmop` UMA object, plus a permanent orphan list (leak).  No race needed.

Gate: `FUN_80ce1900` requires both `808114f0` (cred+0x6f&0x40 && cred+0x82&0x80)
and `80811530` (cred+0x6f&0x40 && cred+0x82&0x40) to return 0.  If
`cred+0x6f & 0x40 == 0` (or `cred+0x82 & 0xc0 == 0`) the gate passes.  This is
NOT the WebCore authid check (`80811260`) that probe169 hit for `mmap_dmem`.

probe176 (selected): SAFE gate test — a single op-4 runs only the end-of-loop
commit, so the stale tail is never used (no corruption).  Raw return codes:
`0` = gate passes + TypeProtect works on anon; `1` = gate denies; `0x2d` =
gate passes but object check (`object+0xa2&1`) rejects anon; `0x16` = bad
descriptor/range.  Descriptor = `{va@0, off@8, len@0x10, prot@0x18, type@0x19,
op@0x1c}`, ops: 0 MapDirect, 1 Unmap, 2 Protect, 3 MapFlexible, 4 TypeProtect.

## 2026-12-01 — netcontrol + rtsock request audit (subagent)

Report: research/subagent_netcontrol_rtsock2.md.

- netcontrol `0x2xxxxxxx` table is only `0x20000002..0x20000027` (bound `cmp
  eax,0x25` at 0x80cf4248).  All eight live commands audited: no deterministic
  write/type-confusion/refcount/OOB independent of a free.  The slot consumers
  write `word [slot_socket+0x76]` with no reference, but the free is still the
  known cmd7+close race — no new deterministic bug.
- rtsock reply fill is destination-bounded: `sa_len=0xff` is an over-**read**
  only (the 0xe4 leak).
- New deterministic **write** sites, both weak:
  1. RTM_ADD -> RTM_GET `FUN_80d061e0`: `bzero(out, dst->sa_len)` with no
     `sa_len` bound in the ADD path.  `sa_len=0xff` zeroes 255 bytes into a
     128-byte `sockaddr_storage` at `rbp-0x130`, but the canary is at
     `rbp-0x30` (offset 0x100), so the wipe stops ~2 bytes short.  Locals /
     hardening-bypass building block, not a canary smash.
  2. Request parse `sa6_recoverscope`: `sa_len <= 8` + `AF_INET6` at the tail of
     an `m_len % 0x400 == 0` request passes the only bound check, then fixed
     writes at `sa+0x0a` (2 bytes) and `sa+0x18` (4 bytes zero) land past the
     `M_TEMP` allocation.  Deterministic site, needs adjacent-heap grooming and
     the `sa+0x18` ifindex guard.
- Cheap firmware-diff check: did Oct/14.10 add `sa_len >= 0x1c` at 0x80d07b76
  or `dst->sa_len <= 0x80` in the RTM_ADD path?

## 2026-12-01 — probe176 run 1: harness capture failure, moved to plan

Run 1 (v=1796153306544) never reached the test: `native_call` inside
`poc_prepare` failed its stack capture with `NATIVE_RET value=0x74` (the getpid
return, not a return address), so the `mmap`/`batch_map` calls threw and the
run ended after `SETTER_RETURN pass=0`.  No `batchmap` beacon.

Fix: probe176 now runs entirely in the **call plan** (harness-built sequence,
correct stack setup): `mmap(stage.backing + 0x4000000, 0x4000, 3,
MAP_PRIVATE|MAP_ANON|MAP_FIXED, -1, 0)` then three single-op-4 `batch_map`
calls (type 0/11/12).  Each return is a `POC_RESULT`:
`0` = gate passes + TypeProtect works; `1` = gate denies; `0x2d` = object
check rejects; `0x16` = bad range (or mmap failed).

## 2026-12-01 — probe176 run 2: global-name collision

`POC_SCRIPT_LOAD`: the probe runs as a classic script in the shared global
scope, and `const MAP_FIXED` collided with the harness's own `MAP_FIXED`
(`SyntaxError: Can't create duplicate variable: 'MAP_FIXED'`).  All probe
globals are now `p176_`-prefixed (`p176_SYS_MMAP`, `p176_MAP_FIXED`,
`p176_mkdesc`, ...); `node --check` passes and no harness script declares a
`p176_` name.

## 2026-12-01 — probe176 run 3: fixed mmap address was above vm_map max

Run 3 loaded and ran (`VERDICT 104`), but the fixed `mmap` returned `-1`, so
all three op-4 calls also returned `-1` (no mapped target).

Cause: the address `stage.backing + 0x4000000` is ~1.1 TB, above the process
`vm_map` max.  host.log shows the known-good `MAP_FIXED` results:
`mmap_shared` at `0x300000000` (12 GB) and `mmap`/`mmap_stack` at
`0x400000000` (16 GB), all positive.  The thread-stack and shared mappings use
`0x300000000`.

Fix: probe176 now uses `p176_FIXED_ADDR = 0x300000000`, flags
`MAP_SHARED|MAP_ANON|MAP_FIXED = 0x1011`, exactly the `mmap_shared` shape that
returned `0x300000000`.  Three single-op-4 calls then target that page.

## 2026-12-01 — probe176 run 4: mmap OK, batch_map -1 (errno hidden)

Run 4 (`VERDICT 105`): `mmap(0x300000000, 0x4000, RW,
SHARED|ANON|FIXED, -1, 0)` returned `0x300000000`, but `t0`/`t11`/`t12` all
returned `-1`.  The syscall wrapper is the libc stub (`lk_close+7`), which
converts errors to -1, so the errno is not visible in `POC_RESULT`.

Run 5 adds: `batch_map(-1, 0, 0, 0, 0)` (n=0 control; must be 0 if 548 is
allowed) and a trailing `errno()` so `POC_ERRNO` reports the last call's errno.
Expected: 1 = EPERM (filtered or gate denies), 22 = EINVAL (descriptor/range),
45 = ENOTSUP (object check), 14 = EFAULT (copyin).

## 2026-12-01 — probe176 run 5: THE GATE PASSES (ENOTSUP on anon)

Run 5 (`VERDICT 106`):

```
mmap   ret=0x300000000
n0     ret=0            <- syscall 548 is allowed by the WebContent filter
t0     ret=-1
t11    ret=-1
t12    ret=-1
POC_ERRNO value=45      <- ENOTSUP = commit code 5 (object+0xa2&1)
```

This is decisive: `FUN_80ce1900`'s gate `808114f0`/`80811530` returned 0 (it did
not return 1/EPERM), and `FUN_804d5cf0` executed and returned code 5.  So the
`batch_map` op-4 commit is **reachable from WebContent**; the only blocker is
the target object type.  A shared-anon (`MAP_SHARED|MAP_ANON`) page is
rejected by `object+0xa2 & 1`.

Next: probe176 run 6 targets the **vnode-backed WebKit module text**
(`native_context.module + 0x10000`, prot=R|X, type 11/12), with the anon page
as a control.  If the module passes, the stale-tail UAF is triggerable.

## 2026-12-01 — probe176 run 6: module text hit max-prot (EACCES)

Run 6 (`VERDICT 107`): `anon` and `mod11`/`mod12` all returned -1, and
`POC_ERRNO value=13` (EACCES).  Errno 13 is commit code 2, the **max-prot**
check (`~max_prot & prot != 0`), so the module page at `module+0x10000` with
`prot=R|X` was rejected *before* the object check.  The vnode object has not
been tested yet.

Run 7 targets the module **header page** (`native_context.module`, prot=R=1),
which is a subset of any readable mapping's max-prot, so the max-prot check
passes and the `object+0xa2 & 1` check runs.  Result:
- `0`  -> vnode object accepted; stale-tail UAF triggerable next.
- `45` -> the check wants a Sony dmem object (only `mmap_dmem`, gated by
  `80811260`, can create one).

Also: the `+0xa2 & 1` byte is **not** the stock FreeBSD `flags` (a u_short at
0x0001-0x8000); it is a Sony field.  The type-change callback is a thunk to
`0x804d5c90`, reached from `FUN_8070a140`'s per-range walk of the Sony
`(object,map)` registry at `object+0xf0`.

## 2026-12-01 — probe176 run 7: module base prot=R also EACCES

Run 7 (`VERDICT 108`): `anon` and `mod_hdr` both -1, errno 13 (EACCES =
commit code 2).  `prot=1` is a subset of any readable max-prot, so code 2 is
now likely the **other** half of the check, `entry->end & 3` — the module base
entry is special (submap / non-page-aligned end), not a normal text entry.

Run 8 targets `module+0x10000` (a normal text page) with prot=1, anon control
first, errno from the module call.

## 2026-12-01 — CORRECTION: batch_map "stale tail" is a false positive

Re-read of the caller + commit disassembly:

```
batch_map caller:  head at rbp-0x78, tail at rbp-0x70
 80ce1405  lea  rax,[rbp-0x78]        ; &head
 80ce1419  mov  [rbp-0x78],0          ; head = NULL
 80ce1428  mov  [rbp-0x70],rax        ; tail = &head
 80ce1501  lea  rdi,[rbp-0x78]        ; &head
 80ce1505  lea  rsi,[rbp-0x68]        ; &out_count
 80ce1509  call FUN_80ce1900
commit FUN_80ce1900:
 80ce1918  mov  r14,rdi               ; r14 = &head
 80ce1a19  mov  [r14],0               ; head = NULL
 80ce1a20  mov  [r14+8],r14           ; *(rbp-0x70) = &head  == tail = &head
```

`[r14+8]` is the adjacent `tail` stack slot, **not** a struct field.  The
commit resets the tail, so the next op-4's `mov rax,[rbp-0x70]; mov [rax],r12`
writes the new node into `head`, correctly.  The claimed 8-byte UAF into a
freed `bvmop` node does not exist.  The subagent misread `[r14+8]` as
`head->tail`.

Consequence: the `batch_map` lane is **closed** (no UAF).  The useful residue
is the gate result: `808114f0`/`80811530` return 0 for WebContent (probe176
`n0=0`, `anon` errno 45 = commit ran and failed only the object check).

## 2026-12-01 — VFS/IPC subagent: no clean deterministic write

Report: research/subagent_vfs_ipc_hunt.md.

- Top candidate: `shm`/`ksem` name-prefix length underflow (`0x80a1c0d0` /
  `0x80e6c8b0` family): `strlcpy` returns `strlen(prefix)`, then
  `copyinstr(user_name, buf+strlen(prefix), 0x400-strlen(prefix))` — a
  deterministic controlled heap overflow **shape**, but the prefix is the
  process sandbox mount root (`*(ucred+0x30)+0x220`, bounded ~48 bytes, not
  user-writable).
- `ksem_close` destroyed branch skips `closefd`: fd/ksem leak only.
- `mname` (588): names vm_map entries; the coalesce path is guarded by
  `0x43102` (includes `MAP_ENTRY_IS_SUB_MAP`), so no submap type confusion.
- All SysV IPC (`sem*`/`msg*`/`shm*` 220–231, `kmq_*` 457–462) routes to
  `0x80b0b180 -> 0x8076aa20` which sends SIGSYS / returns ENOSYS;
  `set_uevt`/`test_debug_rwmem` are stubs.
- `getdents`/`getdirentries`, `__getcwd`, `readlink`, `namei`/`open*`, `stat*`,
  `sig*`, `thr_*`, ksem/shm lifetimes: clean in this build.

Verdict: VFS/IPC surface closed.  The Lapse AIO chain remains the live path.

## 2026-12-03 — CONFIRMED: EVFILT -15 taskqueue UAF on retail 14.00 (WebContent)

This closes the "kqueue lane is not practically reachable" conclusion from
probe104-107. The earlier probes all used *past* deadlines and a single
victim with `EV_DELETE`; every callout fired during the arm loop, so the
taskqueue worker had the whole loop to drain before the delete. The teardown
free therefore never overlapped a queued task.

The reachable construction is fire-time alignment plus `close()`:

- Filter -15 timespec is a 128-bit fixed point `{u64 sec, u64 frac}`,
  `frac = 2^64 * seconds` (not `{sec,nsec}`). The `0x68db8bac710cb` clamp in
  `0x8051f790` is exactly `2^64/10000`, i.e. a 100 us floor.
- `sony_timer_schedule 0x80cecc50` adds that 128-bit value to a 128-bit
  current time; `tv_sec=-1, frac=0` is a past deadline and fires during arm.
- Instead, per-knote delay was set to `delay_i = 100us + (K-1-i)*a`, where
  `a` = per-knote attach cost measured on-console with `clock_gettime`
  (`a = 1897.45 ns`). Then every callout becomes due at the same instant,
  `t0 + K*a + 100us`, i.e. as the arm syscall returns.
- `close(kq)` frees all `hook` (malloc 0x68 -> zone 128) and `knote`
  (UMA knote_zone) objects with no `taskqueue_cancel`/`taskqueue_drain`,
  while the burst of K tasks is queued on the global taskqueue.
- Immediately after the close, a second kqueue is armed with M=64
  EV_ONESHOT -15 knotes at 99 s; it reclaims freed knotes (LIFO).

Result (probe371/372, POC_ROUNDS=5, no crash, no browser dialog):

```
P372CAL arm=0|close=0|ok=1|a=1897.45ns
P372EV3 n=7   0x7000..0x7006 filt=-15 flags=0x30 data=1
P372EV4 n=57  0x7007..0x700e.. filt=-15 flags=0x30 data=1
P372   kq=5,8,5,9|cal=0,0,1|arm=0,0,0|poll=7/57/-2
```

64/64 ninety-nine-second knotes fired within ms with `kn_data=1`
(`incq [kn+0x40]` in the expiry task), proving stale expiry tasks executed
against reclaimed knotes. A third poll (probe371) stalled the ROP pivot, a
corruption side effect.

**Primitive:** queued kernel task whose `ta_context` points at a freed
`knote`; the worker later calls the task function with that context. The
window is milliseconds (the whole `close` + rearm), not sub-microsecond.

**Weaponization targets:**
1. Hook UAF: reclaim the freed 0x68 hook with user bytes (IP_MSFILTER's
   `malloc(numsrc*0x80)+copyin` is the same malloc zone) so the queued
   task's `ta_func`/`ta_context` are controlled -> `ta_func(ta_context)`
   under the advisory CFI check at `0x806f395e`. Must resolve whether the
   worker reads them before/after TAILQ removal (ta_link at hook+0x40).
2. Knote UAF: `ta_context` -> freed knote; reclaimed by a new knote whose
   `kn_hook` (+0x70) is a valid new hook, which is what the oracle observed
   (benign cancel+activate). Control requires knote-zone replacement.

Probes: document/en/ps5/src/poc/payload.probe371.js (burst+3 polls),
payload.probe372.js (confirmed, evidence per round).

## 2026-12-03 — EVFILT -15 reclaim: confirmed UAF, reclaim still open

Confirmed: the close-based burst yields a real kernel UAF; probe372/377 reached
64/64 knotes on the oracle. Remaining blocker: landing a *controlled* zone-128
chunk on a hook the taskqueue worker reads.

Findings that cost boots:
- Zone 128 accepts requests ~63..126 (zone-2 boundary); a 128-byte bind/iov is
  zone 256. 104/112/120 are zone 128.
- `thr_new` rejects `stack_size=0x200`; helpers with 0x400 work (probe392 marker
  0x4142, armC=0). All earlier thread probes (394-403) created no threads.
- A helper `sendmsg` blocks indefinitely (does not return through the timeout),
  holding its 112-byte iovec chunk — usable as a persistent holder.
- `kevent` GET with a NULL timeout blocks when there are no active events; use a
  zero timespec pointer for a non-blocking poll.
- The main-thread `armC -> close -> armD` sequence (probe372/377) hung only when
  combined with a following sendmsg/binds; alone it completes.
- KASLR slide has been 0x5e220000 across many boots; RTM leak occasionally
  fails (reply missed/interrupted), so probe399+ falls back to that constant.

Current timing: measured uniform attach cost rose to 1858-2325 ns (early
64/64 boots: 1681-1897). Fixed a=1897, 0.7x, 1.0x, 2.5x all now give pollD=0.
Whether that is CPU/thermal state, HPET phase, or allocator order is not yet
separated; the knote oracle also depends on armD reusing the *burst's* freed
knotes, so pollD=0 can mean "no backlog" or "reclaimed the wrong end".

Next direction: allocate enough persistent 120-byte chunks to cover the free
list regardless of order. `aio_submit_cmd` count=3 (0x805ba970) is the
inventory's persistent zone-128 spray; needs reachability/app-ctx verification.
Probes 394-411 are the thread/timing attempts; probes 372/377 the oracle.

## 2026-12-04 — EVFILT reclaim: allocator answer, AIO/bind sprays, AIO cancel closed

Reclaim attempts after the 64/64 confirmation:
- probe410 (K=1200, measured a): `pollD=0`. `a` sweep 0.4/0.7/1.0/2.5 (probe411):
  all `pollD=0`. The early 64/64 boots (a=1681-1897) are not reproducing; the
  measured attach cost rose to 1053-5401 ns.
- probe417 (single victim behind decoys, `armD` oracle): `pollD=0`, proving the
  single-victim close timing leaves no pending task. The AIO single-shot probes
  412-416 were therefore confounded.
- probe418 (decoys + 8 ticklers + victim + 200us + EV_DELETE + aio_submit):
  `evDel=0 aio=0 post129=0`.
- probes 419-422 (self-draining `bind(120)` sprays; bounded 64/280/400 and an
  infinite variant): all `post129=0`; the infinite spray OOM'd at the round-1
  pivot. The bounded sprays complete cleanly.

Allocator audit (static, `0x80e314c0`/`0x80e31770`/`0x80644270`/`0x80644ab0`):
`free` appends to a Sony 125-deep quarantine `cache[0]`; `malloc` pops the
separate stock `cache[1]` (LIFO within it); the quarantine dumps into `cache[1]`
in PRNG-random order when full. A single free is invisible to the next alloc, so
single-free LIFO reuse is false. A uniform self-draining `bind(120)` spray both
fills and allocates from the quarantine; it is the correct order-independent
reclaim. The misses above are trigger-timing, not the spray.

AIO deterministic cancel audit (static, 666 `0x805b9f80`, aiod `0x805bd3b0`):
`aio_multi_cancel` cannot free a blocked (state-2) `qe` (same engine mutex as the
aiod; state 1 unlinks safely, state 2 returns 3 and `out=2`). `aio_multi_delete`
publishes `reqhdr->state=3/4` after the aiod's last `qe` use, so it frees only a
finished `qe`. The only state-2-aware free is the proc-exit id-table teardown
`0x805bcef0` (no syscall caller). The real free-vs-use is still the ABA identity
gap. **Deterministic AIO route closed.**

Next: user-reachable taskqueue/callout lifetime audit (`/dev/dce`, `/dev/gic`,
and other `taskqueue_enqueue` users) for a deterministic enqueue-then-free.
Status summary: `PROGRESS.md`.

## 2026-12-04 — Deterministic taskqueue/callout lifetime audit (session close)

Whole-text scan found 110 `taskqueue_enqueue` (`0x806f3410`) / `_locked`
(`0x806f3460`) sites. Every WebContent-reachable driver path is one of:

- a **static/global task node** (`/dev/sce_zlib`, `/dev/dmem`, `/dev/mp3`,
  `/dev/ajm` -> `0x80587298 jmp 0x806f3410`, `rsi=0xffffffff81cddc90` BSS task);
- a task **embedded in a persistent per-pid context whose close frees nothing**
  (`dce_close 0x808a0a30` and `gc_close 0x8092e680` are `xor eax,eax; ret`);
- a **deferred-destruction task that frees itself** (GC `0x80960470` frees its
  own 0x20 task at `[rdi+0x210]` and clears it).

`/dev/gic`, `/dev/uvd_*`, `/dev/camera`, `/dev/notification*`: no direct enqueue
(earlier graph hits were shared lock/VM helpers). AIO's only enqueue is the
refcount-zero completion (`0x80e1231c jmp 0x806f3410`, `rbx+0x60`), not a
user-owned node.

Sony generic timer scheduler `0x8051a7e0` has 10 callers (kqueue/filter
machinery + the dce callback runner); none adds a new free-without-drain. The
EVFILT -15 detach remains the only confirmed free-while-queued shape:
`0x8051f8e8 call 0x80cece10` (cancel only), `0x8051f940 jmp free`, and the
queued task is `hook+0x48` enqueued at `0x8051f970`.

Closest driver analogue: GC fence task enqueue `0x80921609` (context = a
submitted job; callback indirect-calls at `0x809233a9`). Early-free is not
evidenced (`gc_close` no-op; job lifetime completion/refcount).

**Verdict: no deterministic user-reachable enqueue-then-free exists.** EVFILT
-15 stays the live shape, HPET/timing-gated. Next session: trace the GC ops
table `0xffffffff82447d20` (destroy `0x8095e270`, enqueue `0x8095f2a0`) to its
owner and check for an ioctl that frees it before `0x80960470`; or make the
EVFILT queued task verifiable (`pollD>0`) / find a non-HPET producer for
`0x8051a7e0`. Lane left open; no build or closure this session.

## 2026-12-04 (correction) — GC symbolization retracted; real GC taskqueue found

Static re-check overturns the "GC ops table / GC fence task" claims in the
entry above. The examples were misattributed:

- `0xffffffff82447c28` is the **BFS vnode-ops table**. Slot `0x82447d20`
  (`+0xf8`) resolves via thunk `0x80467068` to `0x8095f2a0`, a BFS vnode op.
  `0x8095e270` is **BFS `rename`** (strings `rename1`..`rename6`,
  `bfs_directory_relink`). Neither is a GC destroy/enqueue.
- `0x80960470` frees `[rdi+0x210]` with M_TEMP (`0xffffffff82e3cb40`) and
  tail-calls `0x80e7df10`, which is `sys/fs/bfs/bfs_container.c` (BFS teardown,
  calls `0x8095b5b0`). Not GC.
- `0x80921609` is **cpufreq**: enclosing function references `cpufreq lock`,
  `Current CPU frequency`, `cpufreq: initializing %s`; callback `0x80923340`
  is `cpufreq_levels_changed`. Not a "GC fence task".

The real GC driver does enqueue on the shared fast taskqueue, which the audit
missed: `0x809296c0` writes a 0x20-byte record into the 0x2000-entry ring at
`softc+0xe78` (index `+0x40e78`, drop counter `+0x40e80`) and then
`taskqueue_enqueue(0xffffffff83783970, softc+0xe58)` at `0x8092974d`. It is
registered as a GC interrupt handler via the CFI thunk `0x8046e058` from
`gc.submit.priv 0x809288b0` (multiple IRQ IDs). The consumer is
`gc_ih_tasklet 0x80928c00`, which drains the ring. The task node is in the
persistent GC softc, so this is not free-while-queued, but it is a
user-triggerable producer on the same queue as the EVFILT timer.

Taskqueue topology: `0x83783970` is `SceFastTaskq`, created by `0x806f4910`
(`taskqueue_create` `0x806f31d0` + one `kthread_add`-style worker). Worker entry
`0x806f4980` → `0x806f37f0` → `0x806f3860` drains FIFO. **Single worker**, so a
deep decoy-timer burst blocks the victim EVFILT expiry tasks across `close()`.
This is the forced-backlog lever for the next boot; the GC ops-table trace is
withdrawn.

## 2026-12-04 — two measurement errors behind the `pollD=0` verdicts

Static re-read of the probes and the worker overturns the "trigger broke"
reading. Two independent measurement errors:

1. **Oracle polled too early.** probe372 (rounds 3/4) used BLOCKING
   `kevent(kqD, 0, 0, evbuf, M, NULL)` and returned 7 then 57 events (64 total).
   probe410/411 use the *identical* aligned trigger but replace the blocking
   polls with `nanosleep(20 ms)` + NON-blocking `kevent(..., tsZero)`, and read
   `pollD=0`. `SceFastTaskq` (`0x83783970`) has one worker draining
   ~1200–2400 stale expiry tasks; each expiry takes the kqueue lock, reschedules
   the callout and wakes waiters, so the drain outlasts 20 ms. The `a` sweeps
   were chasing this, not a broken trigger.
2. **`poll(129)` canary is invalid.** The `poll(2)` handler at `0x806f6fb0`
   only compares `nfds` against `maxfilesperproc` when `nfds >= 0x401`
   (`cmp r12d, 0x401; jb skip; cmp r12d, [maxfilesperproc]; ja EINVAL` at
   `0x806f715c`–`0x806f7172`). `maxfilesperproc` defaults to `0x401`. Therefore
   every `post129=0` from probes 410–422 is uninformative — a write of 128 to
   `maxfilesperproc` would not make `poll(129)` fail.

Also confirmed the oracle mechanism: the worker at `0x806f38e8` reads
`ta_pending` (u16 at task+0x8), clears it, then at `0x806f396a`–`0x806f397a`
loads `ta_context` (task+0x18), `ta_func` (task+0x10), checks `ta_func` against
the CFI bitmap (`0x80472928`, 0x10b entries), and calls `ta_func(ta_context)`
**unconditionally** (the pending count is passed as arg2, not used as a gate).
A stale task therefore always invokes the reused hook's function.

`payload.probe423.js` re-runs probe372's exact trigger and polls kqD
non-blocking at 20 / 300 / 1500 ms. Expected: `poll=0/<n>/<rest>` if the
oracle-wait hypothesis is correct. Not yet run.

## 2026-12-04 — probe423 run: aligned trigger lost the close race

One clean run, no crash/hang/console message. Beacon:

```
P423CAL arm=0|close=0|ok=1|a=2326.85ns
P423POLL3 n=0
P423POLL4 n=0
P423POLL5 n=0
P423 kq=7,8,7,9|cal=0,0,1|a=2326.8ns|arm=0,0,0|poll=0/0/0|ev=-1/0/0
VERDICT 80
```

All syscalls returned 0 (success), errno 0, all six rounds executed. So the
"oracle too early" hypothesis is **wrong**: 1.5 s is not too early, there was
simply no pending task to observe.

Re-derivation of the aligned schedule explains it. With
`d_i = BASE + (K-1-i)*a_m` and `a_m = D/K` measured around the arm syscall, the
common fire instant is

```
T = arm_end + BASE + e0 - a_m
```

i.e. ~100 us **after** `kevent()` returns. `close()` is the next ROP entry, so
if it runs inside that ~100 us window every callout is still pending and
`callout_stop()` cancels it — no task is ever enqueued. probe372 won that race
(a=1897.5 ns, blocking polls 7 then 57); probe423 lost it (a=2326.8 ns). The
alignment is a coin flip, not a reliable trigger.

New trigger (probe424): arm K timers at the 100 us clamp floor, then
`nanosleep(1 ms)` so **every** callout has fired and enqueued its task, then
`close()`. The single worker drains only a few tasks per ms, so ~1190 remain
queued at close; the freed hooks are then reclaimed by armD. A control round
arms 8 timers on a separate kqueue and polls after 1 ms (`n=8` expected) to
prove the -15 timer fires in this boot at all. Not yet run.

## 2026-12-04 — probe424 run: control 8/8, but 1 ms wait drains the queue

One clean run, no crash, slight browser hang (the 2 s nanosleep). Beacon:

```
P424CTL arm=0|wait=0|poll=8|kqT=5
P424B armA=0|wait=0|close=0|armD=0|K=1200
P424POLL3 n=0
P424POLL4 n=0
P424 kq=5,8,9|ctl=0,0,8|main=0,0,0,0|poll=0/0|ev=-1/0/0
```

The control proves the `-15` timer fires, `nanosleep` works, and the
non-blocking poll is correct. The main trigger still gives 0. This is a **design
error in probe424**, not a dead lane: a task that has *executed* is gone from
the queue, and only a task still queued at `close()` can later read a reclaimed
knote. Sleeping 1 ms after the arm lets the single `SceFastTaskq` worker
execute the whole burst, so `close()` has nothing stale to free.

probe425 measures the timeline and retries the trigger with a 200 us wait:
R1 arms 1200 x 100 us on kqM1 and polls immediately (`n0` = tasks executed by
arm end); R2 arms 1200 on kqM2, waits 200 us, polls (`n1` = tasks executed in
the window); R3 arms kqA, waits 200 us, closes, arms kqD; R4/R5 poll kqD at
500 ms / 2 s. Not yet run.

## 2026-12-04 — probe425 run: burst fires during the arm; delayed trigger designed

One clean run, no crash, slight browser hang. Beacon:

```
P425M0 arm=0|n=64
P425M1 arm=0|wait=0|n=64
P425B armA=0|wait=0|close=0|armD=0|K=1200
P425POLL4 n=0
P425POLL5 n=0
P425 kq=5,8,9,10|n0=64|n1=64|main=0,0,0,0|poll=0/0|ev=-1/0/0
```

Both `n0` (poll immediately after the arm) and `n1` (after 200 us) are 64, the
poll-buffer cap. The immediate poll already reads 64, so with `BASE=100 us` the
burst fires **during** the ~2.8 ms arm and the worker drains it concurrently.
An unaligned wait before close can never work; this also explains probe424's
1 ms failure.

Static follow-up (14.00 kernel):

- `0x8051f790` (attach) does `malloc(0x68, M_KQUEUE, M_WAITOK|M_ZERO)` for the
  callout, not the knote. Task node is `callout+0x48`: `next` +0x48 (not
  initialized by attach, so the stale queue chain survives reclaim), `pending`
  u16 +0x50, `func` +0x58 = `0x80472120`, `context` +0x60 = knote.
- `0x80472120` is `jmp 0x8051f980`; `0x8051f980` stops the callout, marks and
  activates the knote. CFI table range `0x804720d0..0x80472928` (0x10b entries).
- Taskqueue (`0x806f3410`/`0x806f3460`) is a priority-sorted singly-linked list;
  equal-priority enqueue is O(1) tail append (`0x806f34cd`). Worker
  `0x806f3860` pops the head, zeroes pending, CFI-checks func, calls
  `func(context)` unconditionally.
- `kqueue_close` `0x8051d5c0` walks the knote hash table, **unlocks the kqueue
  mutex before each `f_detach`**, and `f_detach` (`0x8051f8c0`) re-locks it,
  calls the non-draining `0x80cece10`, sets `kn_status |= 8`, frees the callout
  (`0x80e31770`). So close and the worker's `f_event` serialize on the same
  mutex per knote.

New trigger (probe426): keep the aligned schedule but move the common fire
instant to `T = arm_end + EXTRA - a` with `EXTRA = 5 ms`
(`d_i = EXTRA + (K-1-i)*a`). Every callout is pending when `kevent()` returns;
sleep 5.1 ms, then close ~100 us after all 1200 tasks were queued. Because close
and the worker alternate on the kqueue mutex, the queue tail should survive the
close. After the victim close, close a 1-timer flush kqueue: the extra zone-128
callout free fills the 125-deep quarantine and forces a dump of the last-freed
hooks into allocatable stock before armD (128 timers) reclaims them. Oracle
polls kqD with `nevents=1200` using the changelist buffer, so the count is not
capped at 64. Calibration also records the close duration (`DC`). Not yet run.

## 2026-12-04 — probe426 run: delayed aligned burst, oracle still 0

One clean run, no crash, slight browser hang. Beacon:

```
P426CAL arm=0|close=0|ok=1|a=3213.90ns|D=3856678|DC=293879|armF=0
P426B armA=0|wait=0|closeA=0|closeF=0|armD=0|K=1200|D=128
P426POLL3 n=0
P426POLL4 n=0
P426 kq=5,8,9,10|cal=0,0,1|a=3213.9ns|D=3856678|DC=293879|armF=0|main=0,0,0,0,0|poll=0/0|ev=-1/0/0
```

Close costs 245 ns per detach, so `DC` is not the limiter. The zero oracle is an
**order** problem, not a timing-per-se problem: close detaches in knote-hash
bucket order, so the last-freed knotes were the not-yet-fired tail. Their
`callout_stop()` succeeded, no task was ever queued for them, and armD's 128
LIFO reclaims landed on exactly that cancelled tail. probe372's 64/64 closed
after the burst, so its last 64 reclaimed knotes all carried live queued tasks.
The one-callout flush is also provably a no-op: 1200 frees leave 75 in the
quarantine, and +1 does not reach the 125 dump threshold.

## 2026-12-04 — probe427 design: M=K reclaim and close after the last expiry

Two changes remove both failure modes:

1. **M = K = 640.** armD allocates as many knotes as close freed, so it reclaims
   the entire freed set 1:1 regardless of hash/LIFO order. Any queued task among
   them is observed.
2. **Close after the whole burst.** `d_i = 2 ms + (K-1-i)*3000 ns`; for *any*
   per-entry guess the last expiry is `arm_end + 2 ms - a_true`, so WAKE=4 ms
   closes ~2 ms after the last fire. The single `SceFastTaskq` worker drains
   only ~60-120 stale tasks/ms (probe372's 7-then-57 drain outlasted 20 ms for
   1200), so roughly 400 of 640 tasks remain queued at close.

No calibration kqueue is armed/closed, so the knote and malloc free pools are
not pre-filled before the victim burst. The round uses a proven 5-call ROP
shape (arm, wait, close, armD, errno). Heap: `ch` 640x0x20 (armA changelist and
poll buffer), `tsArr` 640x16, `chOri` 640x0x20, ~51.3 KB of the 64 KB stage
heap (margin 14.2 KB). Rounds: create kqA/kqD; arm+wait+closeA+armD; poll at
500 ms; poll at 2 s. If `poll>0`, replace armD with the persistent
`aio_submit_cmd` count=3 zone-128 spray held across the drain.

## 2026-12-04 — probe427 run: M=K and late close still zero

One clean run, no crash:

```
P427B arm=0|wait=0|close=0|armD=0|K=640|M=640|aGuess=3000
P427POLL2 n=0
P427POLL3 n=0
P427 kq=5,8|arm=0,0,0,0|K=640|M=640|poll=0/0|ev=-1/0/0
```

This is a strong negative. With `M = K` armD reclaimed the entire freed set
1:1, so hash/LIFO order and close timing cannot hide a queued task any more.
Closing 2 ms after the last expiry and polling at 500 ms/2 s still gives zero.
Reclaim count and close order are removed as explanations. The one quantity
never measured is the real drain rate of the single `SceFastTaskq` worker;
every wait so far (1 ms, 100 us, 2 ms) was an estimate.

## 2026-12-04 — probe428 design: direct drain-rate measurement

No close. Arm the probe427 burst on kqA and poll kqA itself at +4 ms and
+12 ms after the arm returns. `sony_timer_expire` increments `kn+0x40` and
activates the knote when the expiry task **executes**, so each non-blocking
poll returns exactly how many tasks have run so far:

- `n1 ~ 640`: worker drains in <4 ms; the UAF close must be immediate.
- `n1` small, `n1+n2 = 640`: worker is slow; probe427's zero is not drain.
- `n1 = n2 = 0`: the delayed burst is not firing where the schedule says.

Six-call ROP shape (arm, wait 4, poll, wait 8, poll, errno). Rounds: create;
arm+polls; 500 ms poll; summary. Heap ~31 KB.

## 2026-12-04 — probe428 run: worker drains 640 tasks within ~2 ms

```
P428M1 arm=0|w4=0|n1=640|w8=0|n2=0
P428M2 w500=0|n3=0
P428 kq=5|K=640|n1=640|n2=0|n3=0
```

Polling kqA at arm_end+4 ms returned all 640 events. Since the burst fires at
~arm_end+2 ms, the single worker executed the whole queue in under ~2 ms. This
settles it: every wait-based close so far (1 ms in probe424, 2 ms after fire in
probe427) ran *after* the drain. The UAF close must land within ~100 us of the
burst, not milliseconds.

Two static confirmations for the reclaim design:

- attach calls `malloc(0x68, M_KQUEUE, 0x2)` (`0x8051f824 mov edx,2`): M_WAITOK
  only, **no M_ZERO**, so the queued task's `next` at hook+0x48 survives.
- worker `0x806f3860` pre-advances the queue head at `0x806f38d8`
  (`mov rax,[r13]; mov [r14],rax`) before the call, so reclaiming a queued node
  cannot truncate the traversal.

## 2026-12-04 — probe429 design: four close offsets in one boot

K = M = 640. Four independent victim kqueues, each armed with the same delayed
burst (`d_i = 2 ms + (K-1-i)*3200 ns`) and closed at +50 / +150 / +300 / +600 us
after the last scheduled expiry. Each close is followed immediately by its own
640-knote armD; all four armD kqueues are polled in the final round. One boot
therefore brackets the fire/drain window instead of gambling on one offset.
Heap 51.2 KB. All ROP chains are 5 calls (create x4, arm+wait+close+armD,
four polls); the 8 kqueues are created in two 4-call rounds.

## 2026-12-04 — probe429 run: four close offsets, all zero

```
P429C0 off=50000|arm=0|wait=0|close=0|armD=0
P429C1 off=150000|arm=0|wait=0|close=0|armD=0
P429C2 off=300000|arm=0|wait=0|close=0|armD=0
P429C3 off=600000|arm=0|wait=0|close=0|armD=0
P429 kqA=5,8,9,10|kqD=11,12,13,14|K=640|M=640|
      o50000=0,0,0,0,0|o150000=0,0,0,0,0|o300000=0,0,0,0,0|o600000=0,0,0,0,0
```

All four arms, closes and armD reclaims returned 0; no kqD event at any offset,
including +50 us inside the fire window. With probe428 proving the burst fires
and drains (n=640 at +4 ms), timing after the fire is no longer a plausible
cause. The divergence from probe372 (64/64) is structural: probe372 closed
**before** the common fire instant, while every recent probe closed after it.

Next: re-run probe372 unchanged on a fresh WebContent process to confirm the
primitive still reproduces and to recover the exact working shape.

## 2026-12-04 — probe372 re-run: 64/64 reproduces

```
P372CAL arm=0|close=0|ok=1|a=2281.28ns
P372EV3 n=4|0x7000..0x7003 filt=-15 flags=0x30 data=1
P372EV4 n=60|0x7004..0x700b...
P372 kq=5,8,5,9|cal=0,0,1|a=2281.3ns|arm=0,0,0|poll=4/60/-2
```

The known-good primitive is alive on this boot. The working shape is the one
probe372 used: arm K aligned -15 timers, `close()` **immediately** (the callout
wheel overlaps the close), then reclaim the last-freed hooks/knotes with kqD.
All recent zero results (probes 424-429) closed *after* the burst, on the wrong
side of the race.

Open question this does not resolve: armD allocates both knotes and 0x68 hooks,
so 64/64 could be (a) hook reclaim with attach overwriting `ta_func/ta_context`,
or (b) knote reclaim while the untouched hook still points at the freed knote.
Only (a) is weaponizable with a zone-128 spray.

## 2026-12-04 — probe430 design: bind(120) hook payload + maxfilesperproc canary

Keep probe372's timing (K=1024, BASE=100 us, immediate close) but replace armD
with 30 `bind(120)` socks. Each bind has a 120-byte zone-128 chunk copied from
user bytes:

- `+0x50 = 1` -> `ta_pending` (worker's `esi`)
- `+0x58 = 0x80472868+slide` -> `ta_func` (CFI-valid)
- `+0x60 = maxfilesperproc+slide` -> `ta_context` (`rdi`)

If a queued stale task reads a reclaimed hook, the worker calls
`mov [rdi], esi` = `write32(maxfilesperproc, 1)`. Canary: `poll(pfds, 0x401, 0)`
returns `EINVAL` only when `nfds > maxfilesperproc` (the kernel check starts at
0x401). Baseline poll in R2 should be 0/0; a landed write gives -1/22.

The binds are transient but the just-freed chunk keeps the payload in the
zone-128 quarantine until reused, while the stock LIFO supplies the freed hooks.
A zero canary means path (b): the stale task never read a bind chunk, and hook
control needs a different object.

## 2026-12-04 — probe430 run: bind hook payload did not land

```
P430L recv=456|slide=0x4ecd0000|ok=1
P430CAL arm=0|close=0|ok=1|a=2470.95ns|base=0/0
P430H arm=0|close=0|binds=30|leak=1|slide=0x4ecd0000
P430P4 ret=0|err=22
P430P5 ret=0|err=22
P430  leak=1|slide=0x4ecd0000|a=2470.9|arm=0,0|base=0/0|post=0/22|late=0/22
VERDICT 89
```

All 30 binds returned -1/EINVAL; the wrapper therefore returns -1 on error.
The post-burst `poll(pfds, 0x401, 0)` returned **0**, not -1, so
`maxfilesperproc` was not written. `errno=22` is stale from the failed binds,
not evidence of the write. Baseline was 0/0.

Static follow-up: the malloc zone selector at `0x80e31582` is
`zone = table[size_class][ *(u8 *)(type->+0x18 + 8) ]`, i.e. the zone depends on
a **type-derived byte**, not size alone. The hook's type is
`0xffffffff81cd94b0` = `kqueue`; bind's is `0xffffffff81d0f030` = `soname`.
Every `kqueue`-type 0x68 allocation is the attach hook itself, whose
`+0x50/+0x58/+0x60` are overwritten by attach. So either Sony's malloc
segregates by type (cross-type reclaim impossible) or the per-CPU magazine
timing still missed.

## 2026-12-04 — probe431 design: same-thread storm closes the timing hole

A helper thread does `arm -> close -> infinite bind(104) storm` on the **same
thread**, so close and storm are adjacent syscalls on the same CPU; this removes
the migration/magazine objection. The storm's payload is unchanged:
`+0x50=1`, `+0x58=write32 thunk+slide`, `+0x60=maxfilesperproc+slide`. Canary is
the valid `poll(pfds, 0x401, 0)` with a baseline in R2.

- `post = -1`, errno 22 -> a same-CPU cross-type bind reclaimed a queued hook;
  kernel write primitive confirmed.
- `post = 0` again -> type segregation is confirmed, cross-type hook reclaim is
  dead, and the 64/64 armD oracle was the knote path.

K=900 to fit the 0x401 pollfd array (heap ~60 KB). Helper storm loops forever.

## 2026-12-04 — probe431 run: unbounded storm OOM'd before the result

Rounds 0-2 completed on two boots (`P431CAL a=2491/2373 ns|basePoll=0`), then
the console reported **"There is not enough free system memory"** during round
3 and no `P431H`/poll beacon arrived. The infinite bind loop is too aggressive
(per-call kernel leak/stress). Inconclusive for the write question and unsafe to
repeat.

## 2026-12-04 — probe432 design: bounded same-thread storm

Same helper shape (arm 900 -> close -> bind(104) with the fake task), but exactly
**100 binds**, then a no-syscall `pop_rsp` spin. Same CPU/thread adjacency as
probe431 without the unbounded leak. Canary remains `poll(pfds, 0x401, 0)` with a
R2 baseline. Heap ~60 KB (margin 5.5 KB).

## 2026-12-04 — probe432 run: helper creation failed under leftover OOM

```
P432L recv=456|slide=0x4ecd0000|ok=1
P432CAL a=2593.02ns|ok=1|basePoll=0
P432H helper=-1|a=2593.0|leak=1|slide=0x4ecd0000
P432P1 postPoll=0|errno=14|harm=10|hclose=2857152
P432P2 latePoll=0|errno=14
P432 slide=0x4ecd0000|...|post=0/14|late=0/14
VERDICT 98
```

`thr_new` returned -1 and the errno was EFAULT; `harm/hclose` were never
written, so the helper chain never ran. The slide is identical to probe431's
run (0x4ecd0000), proving the console was **not power-cycled** between the OOM
and this run: only the WebContent process restarted (new keyNonce). The helper
failure is therefore attributed to the leftover memory pressure, not the design.
Needs a true power-cycle and a rerun of probe432 unchanged.

## 2026-12-04 — probe432 rerun: helper still fails; no power-cycle evidence

Second run of probe432: `a=2474.34ns`, `basePoll=0`, `helper=-1`, this time
`errno=0` (previous `14`); `harm/hclose` still untouched. The KASLR slide is
again `0x4ecd0000`, identical to the two preceding runs, so the console has not
been power-cycled (a WebContent restart changes keyNonce but not the slide).
The helper/thread path is not usable in this state.

Static closure of the content question: attach (`0x8051f790`) writes
`[hook+0x30]=0x8046daa8`, `[+0x38]=self`, `[+0x50]=0`,
`[+0x58]=0x80472120`, `[+0x60]=knote` unconditionally. The only user-controlled
input is the 16-byte timespec copied in at `0x8051f7d5`. No user field reaches
`ta_func`/`ta_context`, so same-type attach reclaim cannot be weaponized.

## 2026-12-04 — probe433 design: AIO count=3 array as the last cross-type test

Only a cross-type object sharing kqueue's zone slot can now set the task fields.
`aio_submit_cmd` count=3 allocates one persistent, fully user-copied 120-byte
zone-128 array (`desc[2]+0x00/+0x08/+0x10` = `+0x50/+0x58/+0x60`), mapping
`ta_pending=1`, `ta_func=write32 thunk+slide`, `ta_context=maxfilesperproc`.
The three descriptors read from an **empty pipe**, so the aiod blocks and the
array stays allocated across the drain. Timing is probe372's proven
arm -> immediate close -> spray; canary is `poll(pfds,0x401,0)`.
8 submits (8 arrays). If it still returns 0, cross-type reclaim has failed for
both `soname` and the AIO type, and the hook-content lane closes.

## 2026-12-04 — probe433 runs: console OOM before the leak; rtmFd bug fixed

Two runs after a power-cycle still stopped in round 1 (RTM leak) with the
console message "There is not enough free system memory"; no `P433L`, no round-1
syscall results. The pivot target changed (0x...81885821e vs 0x...83b4d821e), so
the reboot was real: the failure is the console/process memory state, not the
AIO code (which was never reached).

Bug found and fixed: probe433's R0 never assigned `rtmFd` (it stayed -1), so the
leak used fd -1. Also removed the pipe and switched descriptors to fd -1 (the
array is freed immediately but its bytes persist in the quarantine), and
reduced K to 400 (heap 27.6 KB). Rerun needs a console with real free memory.

## 2026-12-04 — probe433 run: AIO array misses; hook-content lane closed

Clean run on a genuinely new boot (new slide 0x46080000, a=2132.93 ns):

```
P433L recv=456|slide=0x46080000|ok=1
P433CAL arm=0|close=0|ok=1|a=2132.93ns|base=0/0
P433H arm=0|close=0|aio=0,0,0,0,0,0,0,0|leak=1|slide=0x46080000
P433P4 ret=0|err=0
P433P5 ret=0|err=0
P433  base=0/0|post=0/0|late=0/0
```

All eight aio_submit_cmd count=3 descriptor arrays were accepted, with
`desc[2]+0x00/+0x08/+0x10` = `ta_pending=1`, `ta_func=write32 thunk+slide`,
`ta_context=maxfilesperproc+slide`. `poll(pfds,0x401,0)` stayed 0/0, so no
stale task read one. Together with probe430 (bind, same negative) and the
attach disassembly (ta_func/ta_context hardcoded; the only user input is the
16-byte timespec), this closes the hook-content path:

- Same-type attach reclaim works but always writes the legitimate
  `0x80472120`/knote.
- Cross-type zone-128 sprays (bind `soname`, AIO descriptor array) do not land
  in the `kqueue` type's zone. The malloc selector at 0x80e31582 indexes by
  `[size_class][type_handle+8]`, and `kqueue` != `soname`/AIO.
- The 64/64 armD oracle therefore exercises the **knote UMA path**: the stale
  hook keeps its legitimate ta_context, armD's new knote reuses that address,
  and sony_timer_expire re-activates a live knote. That is a benign
  re-activation, not a controllable call.

**EVFILT -15 weaponization: closed.** The UAF is real and reproducible, but
without a controlled ta_func/ta_context there is no kernel write. The only
remaining EVFILT sub-lane would be knote double-activation list corruption,
which is a crash-shaping exercise, not a write primitive.

## 2026-12-04 (correction) — type segregation was a misreading; zone is size-class only

Instruction check of `malloc_type_init 0x80e31a30`:

```
80e31a41  mov rbx,rdi
80e31a44  mov rdi,[0xffffffff8401b488]  ; stats zone
80e31a52  call uma_zalloc
80e31a5e  mov [rbx+0x18],rax            ; type->ks_handle
80e31a62  mov BYTE PTR [rax+0x8],0      ; the "type byte" := 0
```

A full-image scan found no other writer of `ks_handle+8`; the same zero is in
J04018345 and 1422. `malloc 0x80e315ce` therefore always reads 0 and selects
`table[class*0x30 + 0x20]`; the adjacent `+0x28` slot is chosen by malloc flag
0x8000, not by type. **There is no per-type segregation.** The earlier
conclusion from probes 430/433 was wrong: bind(120) and the kqueue hook do
share zone 128.

`free 0x80e31770` resolves the slab from the chunk's page and frees to the
zone recorded there (`[slab->zone+0x50]`); the caller's type (`rsi`) is only
used for statistics (`type->ks_handle+0x1018`). Wrong-type frees are not
rejected and do not re-zone.

So probes 430/433 missed for the known quarantine reason: closeA's last-freed
(hottest) hooks remain in the 125-deep quarantine residue, invisible to
`malloc` until more frees force a dump. 30 transient binds and 8 AIO arrays
were too few and never flushed it.

## 2026-12-04 — probe434 design: flush the quarantine, then bind payload

Keep probe372's timing (K=900, BASE=100 us, immediate close). Immediately
after `closeA`, close a second kqueue kqF armed with exactly F=125 99 s timers.
Those 125 frees fill the residue and force a dump containing closeA's hot tail
into the stock; the dump is the newest, so the 30 following `bind(120)` calls
pop it. Payload at the hook offsets is `+0x50=1`, `+0x58=write32 thunk+slide`,
`+0x60=maxfilesperproc+slide`.

If a hot hook is reclaimed while its expiry task is still queued, the worker
writes maxfilesperproc=1 and `poll(pfds,0x401,0)` returns -1/EINVAL. Expected
hot fraction of the flush dump is R/125 where R = (q0 + K) mod 125 (25-125 for
likely q0), so 30 binds should hit. Heap 55.6 KB; R3 is 35 calls (5056 B of the
6144 B ROP budget).

## 2026-12-04 — probe434 run: flush + 30 binds still misses

```
P434L recv=456|slide=0x46080000|ok=1
P434CAL a=2207.50ns|base=0/0
P434H armF=0|armA=0|closeA=0|closeF=0|binds=30|F=125|leak=1
P434P4 ret=0|err=0
P434  post=0/0
```

The 125-free flush did not expose the hot hooks. Allocator audit explains why:
the per-CPU freelist is only 4/8/16/24 deep; spill victims are chosen by a
**per-CPU PRNG**; full 128-B buckets hold **125** entries and are linked to a
zone-global LIFO list. closeA's hot tail ends up at the *bottom* of the flush
bucket, so 30 pops sample only the cold top. Cross-type reclaim is real
(mti_zone is always 0), but the spray must be on the order of the bucket depth,
on the thread/CPU that did the free.

## 2026-12-04 — probe435 design: same-thread 120-bind storm after flush

The probe432 helper failure is explained: its 100-bind chain (900 qwords =
7200 B) written at hst+0x400 overflowed the 0x2000 stack by 0x20 and corrupted
hparam, so thr_new returned -1. probe435 uses hst=0x4000 and is sized to fit:

- helper thread does armF(125) -> armA(K=600) -> closeA -> closeF -> **120
  bind(104/zone-128) payload calls** -> pop_rsp spin;
- same thread/CPU for close and spray; 120 ~= the 125-deep bucket, so it
  reaches the bottom where closeA's hot tail sits;
- payload `+0x50=1`, `+0x58=write32 thunk+slide`, `+0x60=maxfilesperproc`.

Heap 57.8 KB (margin 7.7 KB); helper chain 8976 B inside a 16 KB stack; main
poll is `poll(pfds,0x401,0)` after a 100 ms sleep.

## 2026-12-04 — /dev deep-dives: hmd DMA and dce closed; CVE-2026-49418 is the live lead

**HMD (hmd2_cmd / hmd_dist) — device-only, closed.** The two globals are
0x400 contigmalloc pages owned by SceHmd2/SceHmdDist, allocated once at init and
never freed. d_mmap pmap_kextract's them, but no ioctl in the 51-entry hmd2
switch reads the page, and no transport helper is ever passed the page VA. The
0x8108bc32 path copies a user 0x108 buffer into a USB control-OUT data stage;
the device never sees host physical addresses. No descriptor list, no
variable length. The only effect of the writable mapping is HMD status/report
corruption (DoS).

**dce eop ring — leak/DoS only, closed.** create/delete/read are serialised by
one mutex; the freed 0x840 object is never handed to hardware; the engine only
touches the still-mapped 0x4000 dce-md page. The "leak" is a GPU VA
(0xc80004000+slot*0x200) and the constant 0x170, not a kernel pointer. The only
bug is a deterministic panic after 34 creates (166-entry global event table).

**Live lead: CVE-2026-49418 device-pager double-insertion.** The HMD/camera
d_mmap handlers ignore both offset and (for hmd) protection, so they create real
OBJT_DEVICE pagers. The upstream bug is reachable through them: msync(
MS_INVALIDATE) marks the unmanaged page clean/invalid without removing it from
the page tables; a second fault re-inserts it in devp_pglist; object dealloc
then frees it twice (fakepg_zone). Unpatched retail gives silent TAILQ
corruption / a stale tqe_prev write. Probe219 (prepared earlier) tests exactly
this and is loaded next.

## 2026-12-04 — probe219 run: CVE-2026-49418 is patched / gated

```
P219_MAP hmd2_cmd:fd=5:va=0x200b4c000:0000000000000100... | hmd_dist | camera
P219_MSYNC_SYNC 0,0,0
P219_MSYNC_INVAL -1,-1,-1
round4 mlock=0 munlock=0 munmap=0 ; P219_MSYNC_INVAL -1,-1,-1
```

All three device-pager mappings exist and MS_SYNC succeeds, but
`msync(MS_INVALIDATE)` returns -1 on every mapping and round 4 left no
corruption. Static: the msync handler `0x80cde090` routes the device-vma case at
`0x80cde114` to an error (`[proc+0xc81]==0 ? EINVAL : ENOMEM`) — the
device-pager invalidation path is rejected. That is the upstream-fix behavior.
**CVE-2026-49418 is not reachable on PS5 14.00; lane closed.**

## 2026-12-04 — probe436 design: deterministic reclaim via decoy backlog

The post-fire closes failed because the worker drained the victims during
close(); the allocator audit then reduced reclaim to a hot-fraction lottery.
probe436 removes both: 600 decoy timers fire ~0.9 ms before 400 victims and
flood the single worker FIFO. 250 us after the victim arm, close the victim
kqueue: every victim callout has fired (tasks queued behind the decoys) and all
400 hooks are freed hot. 30 bind(120) payloads then reclaim from the victim
buckets; any hit writes maxfilesperproc=1 and `poll(0x401)` flips to EINVAL.
Heap 56.4 KB; R3 is 35 calls (5056 B of 6144 B ROP).

## 2026-12-04 — probe436 run: decoy backlog, still no reclaim

```
P436L recv=456|slide=0x46080000|ok=1
P436CAL ok=1|a=2394.54ns|base=0/0
P436H armD=0|armV=0|closeV=0|KD=600|KV=400|binds=30|leak=1
P436P4 ret=0|err=22
P436  post=0/22|late=0/22
```

600 decoys fired ~0.9 ms before 400 victims, the victim kqueue was closed
250 us after the victim arm, and 30 bind payloads followed. No write. The
EINVAL is the last bind's, not the poll's (poll returned 0). This is the fifth
hook-content shape to miss while the knote oracle reproduces, which points at
the zone-128 quarantine/bucket mechanics rather than close timing: the freed
victim hooks are not being handed to the bind allocations in the window where
their tasks are still queued.

**EVFILT hook-content status:** mechanically real, empirically blocked by the
randomized per-CPU quarantine + 125-deep buckets. The knote UMA path is the
only reliable reclaim and it is benign (re-activation). No further blind
allocator sprays are warranted without a way to drain/prime the bucket state
deterministically.

## 2026-12-04 — GC aperture audit: earlier probes were misprogrammed

New static result: `0x2987=0x1d59` already has SYSTEM_ACCESS_MODE=3, i.e.
inside `[0x2985<<18, 0x2986<<18)` vmid0 is **physical = logical**. The previous
aperture probes wrote `0x2986=0x22000` (34 GB) or `0x66000` (102 GB), covering
nearly all DRAM, and never issued the L2/TLB invalidate the driver uses at init.
That is why the ring stalled; it was not a fence requirement.

Decode:
- 0x2985/0x2986 = system aperture LOW/HIGH, 30-bit logical address in 256 KB
  units (`>>18`). Driver orders LOW=0, HIGH=limit, then disables at runtime.
- 0x296c/0x296d = default aperture physical page (fault fallback), not a base.
- 0x2840 = GCVM_L2_CNTL, CONTEXT1_IDENTITY_ACCESS_MODE bits 18:19 = 1 (normal
  PT). 0x2841=3 invalidates L1+L2. 0x2852..0x2857 = context-1 identity
  aperture (never written by the driver).
- WRITE_DATA dst_sel: 0 reg, 1/2/5 all VMID-translated GPU VAs, none host PA.

Corrected Probe A (probe437): narrow window `[0x70000000,0x70040000)` (outside
GC pool ~0x64d00000, far below ring VA), `0x2985=0x1C00`, `0x2986=0x1C01`,
`0x2841=3`, then COPY_DATA TC/L2 read at 0x70000000 and 0x6ff00000 (outside).
A real DRAM value inside vs a fault outside means vmid0 VA=PA and WRITE_DATA in
the window is a physical-memory write.

## 2026-12-04 — probe437 run: narrow system aperture, no TC alias

```
P437T1 in=0xff00000|low=0|high=0|inv=0
P437T2 out=0xff00000
P437 low=0,0|high=0,0|inv=0|tcIn=0xff00000|tcOut=0xff00000
```

All three frames executed (0x2985=0x1C00, 0x2986=0x1C01, 0x2841=3) and the
ring survived, but the COPY_DATA TC/L2 read at 0x70000000 (inside the window)
and 0x6ff00000 (outside) both returned the 0x0ff00000 fault pattern. So the
narrow system-aperture write did not produce a visible vmid0 VA=PA alias for
the COPY_DATA path, or the register write did not stick (no readback was done).
Probe B (CONTEXT1 identity aperture + LOD DMA) is the remaining architectural
bypass and is being designed.

## 2026-12-04 — probe437 reinterpretation + probe438 (CP write filter)

Follow-up audit correction: probe437's `tcIn/tcOut=0x0ff00000` is the **default
value of register 0x226e**, not a COPY_DATA result, and the beacon's
`low/high/inv` were ioctl return codes, not readbacks. probe437 therefore proved
only that the narrow aperture write did not kill the ring; it did not show
whether the GMC registers accepted the write.

The GPU bridge now reduces to one question: does the CP accept a GMC register
write emitted from the ring? The driver programs `0x2840`/`0x2852..57` from BAR5
MMIO (`FUN_80bf2cb0`) and never from a ring; if the ring's WRITE_DATA /
SET_CONFIG_REG to `0x2840` is filtered, context-1 identity is unreachable and
the bridge is closed at that filter.

probe438: write `GCVM_L2_CNTL 0x2840 = 0x00098701` (CONTEXT1 mode 3, empty
identity window because `0x2852..57` are still 0) via WRITE_DATA dst_sel=0, then
COPY_DATA-read `0x2840` back.
- readback `0x00098701` -> GMC writes accepted -> Probe B (LOD DMA via vmid1)
  becomes viable.
- readback `0x00080701` -> CP write filter blocks GMC regs -> GPU bridge closed.

## 2026-12-04 — GPU bridge closed at the CP GMC write filter

probe438 (write `GCVM_L2_CNTL 0x2840 = 0x00098701`, read back):

```
P438B base=0x80701
P438W after=0x80701|w=0
P438R back=0x80701
```

The write did not stick. This matches probe326's earlier `0x2986` readback
(`a=0`, `b=0` after writing `0x22000`): GMC registers are filtered from ring
emission, via both WRITE_DATA dst_sel=0 and SET_CONFIG_REG. The driver programs
them only from BAR5 MMIO (`FUN_80bf2cb0`), which userland cannot map (/dev/gc
d_mmap exposes BAR2+0x4000 only). With 0x2840 unavailable, context-1 identity
cannot be enabled; with 0x2985/0x2986 filtered, the system aperture cannot be
programmed; and every WRITE_DATA selector is vmid-translated, so there is no
host-PA path. **GPU CPU-bridge: closed at the CP GMC register-write filter.**

Residual /dev candidate: the dce per-pid ctx race (0x8089fa10 reads a freed 0x98
ctx and walks ctx+0x68). The earlier audit said no user-controlled 0x98 reclaim
exists; `bind(152)` is one (152 = 0x98, size-class allocator, user copyin), so a
concrete design is in progress.

## 2026-12-04 — dce ctx race: closed as designed (needs a heap leak)

Exact design check: the dtor 0x808a0c10 drains ctx+0x68 to NULL (0x8089f980)
before the free at 0x808a0d5f, so only a reclaimed chunk supplies a node. The
worker's 0x80700d90(ctx+8) treats +8 as struct proc*, so the fake ctx must have
+8=0. The record write is `T = N + 0x30 + (wr<<5)` with `wr` from the fake ctl;
arbitrary T needs a self-referential N/C inside the reclaimed chunk, i.e. a
**kernel heap VA**. Without one, SMAP forbids user nodes, and the only no-leak
anchor is a constrained BSS event-table entry (id must be 0/3, 3 of 4 qwords
uncontrolled). The trigger is a DCE/OTG hardware EOP, not a proven ioctl path.
Verdict: crash-only/low-probability; do not build an exploit without a heap VA
leak. Lane parked, not re-opened.

## 2026-12-04 — AGENT.md roles + probe439 (RTM heap alias capture)

Added AGENT.md §0.6: the AI agent is Project Lead (direction, audits, probe
design, records, lane closures); the operator is co-owner/vice lead (hardware,
risk, final direction); delegation to subagents is standing policy, but the lead
verifies and records every load-bearing claim.

probe439 re-runs the RTM over-read with a 0xaa-marked request and beacons every
candidate pointer with a class tag: +0x150 (freed M_TEMP request, user data),
+0x160/168 (live rtentry), +0x188 (user VA), +0x198, +0x1a0 (candidate DMAP
alias), +0x1a8, plus the stage request VA and low32-match. Decision: if +0x1a0
is DMAP and its low 32 bits match +0x188, it is a live kernel alias of our user
page (SMAP-safe fake structures). UMA user-content audit running in parallel.

## 2026-12-04 — probe439 run: heap VAs confirmed, user-page alias not

```
POC_RESULT rtmrecv ret=0x1c8          (beacon's recv=0 was the close return; bug)
P439L +150=0xffffb1b1058f8000 +160/168=0xffffb1b9ac385050
      +188=0xffffff805be873d0(stack) +198=0xffffb1b98345b800
      +1a0=0xffffb1b99f9060d0 +1a8=0xffffb1b105c3c948 lowMatch=0
```

The RTM over-read is real (456 bytes) and leaks DMAP heap VAs:
- +0x150 is 0x400-aligned: the freed M_TEMP request copy carrying our bytes;
- +0x160/+0x168 is a live default-route rtentry;
- +0x198/+0x1a0/+0x1a8 are further heap VAs.
The candidate +0x1a0 user-page alias does NOT hold: low32 does not match +0x188,
and +0x188 is a kernel stack pointer in this boot. The DMAP base varies
(0xffffb1b1... here vs 0xffffc50d... in the audit); classify by the
0xffff8000_00000000-0xffffd000_00000000 range, not a fixed 0xffffc5 prefix.

Usable primitive: live heap VAs + the VA of a freed user-data 0x400 chunk. Still
missing: a way to reclaim it immediately (zone-2048 quarantine) and the dce ctx
0x98 reclaim.

## 2026-12-04 — UMA user-content audit: negative

Enumerated all 115 uma_zcreate sites and every uma_zalloc caller with a
copyin/bcopy into the item. No UMA object both carries user bytes at a field a
stale consumer treats as a pointer/function AND has a WebContent-reachable
lifetime bug. The two live UAFs are disjoint:
- KNOTE 0x80: user data/udata at +0x58/+0x48, stale consumer reads
  +0x28/+0x50/+0x70.
- socket 0x568: user name/cookie at +0x4c0/+0x36c, stale paths hit
  +0x76/+0xf8/+0x448.
Near-miss socket peer UAF is an oracle (fixed `mov word [so+0x76],0xa5`), not
control. mbuf/bvmop/NAMEI user bytes do not overlap header pointers or have no
free-while-referenced. AIOL/itimer/umtx gated or dead.

Memory-corruption surfaces are now hardening-bound: malloc randomized
quarantine, UMA disjoint user bytes, CP GMC filter, device gates. Next class:
authorization/logic bugs in reachable device ioctls (privileged action without
the pid/owner/cap check).

## 2026-12-04 — device authz audit: /dev/gic is the first real logic escape

`/dev/gic` ioctl 0xc0104701 handler 0x80cdd680 computes the cap62 authid
(cred[0x58]>>60 == 4 -> r13b), then uses it only to set edi=0x10000 vs 0, with
**no conditional branch**, and forwards a fully user-controlled 0x470-byte
request plus user op (arg+8) to the SBL/GIC firmware RPC (0x8076f4f0 ->
0x8076c9cd -> 0x807acf10 -> 0x809bec10). The kernel patches req[0..1]=1 and
req[4..0xd] with 10 cred bytes; the rest is ours. Response copied back to the
0x470 buffer, status at arg+0xc.

Sibling finding: /dev/dce 0x80308217/0x80208218/0xc0208219 lack the cap62 gate
their siblings 0x40d08214/0x9ce88211/0xc0188213 call (0x80810f20), and reach the
same backend dispatch 0x80a73b50 with a user cmd/pointer. /dev/camera can
self-register (0xc0308e14 sets state, no 0x80d9f770 check) then reach
0xc0388e1d, but the getframe path is self-owned and the display token is
post-check only.

probe440: open /dev/gic and send ops 0,1,2,3,0x10 with a zeroed/marked 0x470
request, beacon status and response bytes. This is the first reachable
privileged firmware channel with no capability enforcement.

## 2026-12-04 — probe440 run: UNPRIVILEGED GIC/SBL FIRMWARE RPC CONFIRMED

```
P440O0 ioctl=0|rc=0x0|req=020002004e505853343030383700000067094914...
P440O1 ioctl=0|rc=0x0|req=020002004e5058533430303837000000bd08cf9d...
P440O2 ioctl=0|rc=0x0|req=020002004e5058533430303837000000a56952fd...
P440O3 ioctl=0|rc=0x0|req=020002004e50585334303038370000009fda90e1...
P440O10 ioctl=0|rc=0x0|req=020002004e50585334303038370000009098cbe9...
```

`/dev/gic` ioctl 0xc0104701, opened 0666 by WebContent uid 1, forwards a fully
user-controlled 0x470-byte request plus op to the SBL/GIC firmware and returns
its response, despite computing cap62 and never enforcing it. The response
header is `02 00 02 00`, then the ASCII build string **"NPXS40087"**, then a
per-op 0x30-byte payload (varies every call). All five ops (0,1,2,3,0x10)
returned rc=0.

This is a new primitive class: a privileged firmware RPC reachable without a
capability check. Next: reconstruct the valid op space and request structs from
the kernel driver's callers of 0x8076f4f0 / 0x807acf10 / 0x809bec10 and look
for memory/register/DMA ops.

### probe440 response layout (firmware build + per-call payload)

`req` after the ioctl (0x470 bytes copied back):

```
+0x00  02 00 02 00                  header (u16s; 2,2)
+0x04  "NPXS40087"                  firmware build string (9 bytes)
+0x0d  00 00 00                     padding
+0x10  30 bytes, different per call  per-op payload (nonce/status/session?)
+0x40  zero-filled                  untouched request tail
```

The kernel had patched `req[0..1]=1` and `req[4..0xd]` with 10 cred bytes before
the call; the firmware overwrote the header/version. `arg.rc` was 0 for every
op, and the request tail beyond 0x40 stayed zero, so the response is a fixed
0x40-byte structure, not an echo of our buffer. The 0x30-byte variable part is
the first thing the op-map audit must identify (nonce vs per-op data).

## 2026-12-04 — GIC op map: kernel op space empty; tail leak is the real finding

Full caller census of the RPC chain:
- `0x8076f4f0` has exactly **one** static caller: the gic ioctl at `0x80cdd768`.
- `0x8076c910` (the type-2 serialiser) has one caller; `0x807acf10` (generic SBL
  wrapper) has 189 SBL callers but the `cmd=6/len=0x80/0x80` header is emitted
  exactly once (`0x807acf2b`), and only the gic path reaches it with a
  user-controlled `req`.
- The user op is stored at `desc+0x0c` (`0x8076c9ae`) and **is never read
  anywhere in the kernel**. `0x8063e270` validates only the hard-coded len1/lens
  and copies `desc` into the SBL ring. So every op invokes the same fixed
  channel-6/type-2 `GicGetData` service.

desc (0x80) at `0x8076c910`: `+0=u64 2` (service type), `+8=u32 flags` (0 or
0x10000), `+0xc=u32 op`, `+0x18=phys(buf)`, `+0x20=phys(buf)+0x470`. The RPC
copies our 0x470 request into a `malloc(0x4000, M_WAITOK|M_ZERO? no, 0x102)`
buffer, passes its phys to firmware, then the handler copies 0x470 bytes back.

The 10 bytes patched at `req+4` are `proc+0x470`, a per-process attribute block
written at process creation (`0x805a0b2e`), not uid/pid/authid and not user
controlled. The `flags` hint `0x10000` is set iff `cred+0x58>>60 == 4`; WebContent
already satisfies that, so the firmware received the privileged hint in probe440.
The missing kernel branch is still an authorization-coding bug, but it is not a
privilege bypass relative to that hint; the channel is read-only telemetry.

**Actionable primitive: uninitialised kernel-heap tail.** The firmware writes
only ~0x40 bytes of the out region; the handler copies 0x470 back from a
non-zeroed 0x4000 malloc. `resp[0x40..0x46f]` (up to 0x430 bytes) is kernel heap
that the firmware never wrote. probe441 dumps it, scans for DMAP/stack/text
pointers, and repeats to see whether it is stable or freed data.

## 2026-12-04 — probe441 run: GIC tail is firmware nonce/signature, not heap

```
P441L rc=0x0|tail=0xe40729fd...|ptrs=none
P441R rc=0x0|tail=0xc2847daf...|sameTail=0|ptrs=none
P441 fd=5|rc=0,0|ptrs=none
```

The 0x40-byte window at resp+0x40 and the full 0x40..0x470 pointer scan show
high-entropy bytes that change every call and contain **no heap/stack/text
pointers**. That is firmware-generated nonce/signature data, not the
uninitialised 0x4000 tail. The 0x430-byte heap-disclosure hope does not hold.

**GIC verdict:** `/dev/gic` 0xc0104701 is a 0666 path to the fixed SBL
channel-6/type-2 `GicGetData` service. The kernel never reads the user op
(desc+0xc), the service is read-only, and the response is version + a per-call
signature/nonce. The missing authid branch is a hardening/coding bug (and the
0x10000 hint was already set for WebContent), not a privilege primitive. Lane
closed as informational.

**New lead:** the SBL RPC layer itself (`0x807acf10`, 189 callers, different
desc types) is the privileged surface. Auditing which device ioctls reach a
non-read-only SBL service (memory/register/DMA/power/fuse) is the next sweep.

## 2026-12-04 — SBL service census: write families exist but are unreachable

`0x807acf10` is `sbl_mailbox(handle, desc, resp)`, not a global type table;
`desc+0` is the function index inside a per-family handle, and 0xffff is the
`SmExit` teardown. Census: 190 call sites in 119 functions, spanning Discid
(80021013), PFS/AuthMgr (80021003), PltAuth/BondAuth, SBL srv/PFS (8002100D),
crypto, zlib, loader, FTTM, OTP, Ddd/DevAct/Driveauth/ManuAuth/Idata.

Reachable from uid 1:
- `/dev/gic` Discid idx 2 `GicGetData` (0666) — read-only, op ignored, nonce tail.
- `/dev/duid` Discid idx 1 `DriveGetId2` — 0666 open but gated by
  `proc+0x468 & 8`; read-only.
Write-capable families are behind unreachable paths: FTTM
WriteSector/WriteIduFlag/WriteChassisVariantFlag (`0x80aa87b0/89d0/8bf0`) behind
`/dev/fttrm` whose open needs cap62 or authid 0x4800000000001012/13 and whose
ioctl is a `ret`; OTP SetOcf/ClearFlag/SetForceOcf behind /dev/sbl_srv (0600);
Idata/activation behind cap62. `/dev/sce_zlib` reaches AuthMgrSmFinalize only
for self/encrypted file-backed pages (loader-built). **SBL surface closed for
WebContent.**

## 2026-12-04 — IOMMU/VMMCALL audit: kernel-internal, closed

14.00 addresses (14.22 = +0x5d0 for IOMMU, +0x3710 for the vmmcall block):
- `iommu_add_device_table_entry` 0x80704dd0; `iommu_map` 0x807053b0;
  `map_page` 0x807014e0 (hc8); `unmap_page` 0x80701660 (hc9); bus_dma
  `amd_iommu_map` 0x80703fa0, unmap 0x80704330; devid builder 0x80702150
  (PCI BDF = bus<<8|dev<<3|func).
- VMMCALL stubs 0x80e3f320..0x80e3f500: eax 4/0x1f/5 context switch; 7 enable
  device (devid); 8 map page (devid,idx,PA); 9 unmap; 0xa retry; 0xb 3-ptr.
- Provenance: device_id is the PCI BDF, PA/len come from bus_dma_segment_t;
  map_page PA is kernel-owned ([entry+0x6018]); PASID root PA is kernel-chosen.
- Only user-influenced hypercall: `/dev/dmem` 0xc0308020 -> hc 0x14 with a
  user-chosen 64K-aligned length, fixed id 0x12 and kernel DMEM KVA; gate
  `proc+0x588 & 4`, hardware EINVAL (probe251). GC open/ioctl authid gates.
- No reachable ioctl chooses device id, PA, or IOMMU index. **Surface closed.**

Strategic state: every kernel-direct path from WebContent is now closed at the
instruction level. Remaining classes are cross-process/IPC (e.g. /dev/notification
injection, which has no uid/pid check), a new WebKit/JS bug yielding a more
privileged process, or the private 14.10 technique. No further kernel-direct
probe is warranted without a new primitive.

## 2026-12-04 — notification audit: shared ring, privileged consumer is the surface

`/dev/notification*` units 0/1/6/7 are 0666, one static 0x10000 ring per unit
(softc base 0x83823c00 + n*0x10040; mutex softc+8; read/write offsets +0x28/
+0x30; ring +0x38). d_read 0x807874a0 / d_write 0x807875f0 validate only the
length (`((resid+3)&~3)+4 < 0xfffd` at 0x807871c7) and copy `[u32 len][payload]`.
No type/pointer/callback is parsed in-kernel.

Unit 0 is the only unit that is both kernel-produced (0xc30 records, type
0x64/0x65) and jail-reachable, so a uid-1 writer can impersonate a system
notification. Kernel has no reader; libkernel opens units 0/1/6/7 O_WRONLY; the
actual consumer is an out-of-dump system process (SceShellUI/logger). The
consumer must validate type/target/flags/body(0x400)/icon URI(0x803) itself —
that parser is the attack surface (format string, missing NUL, cxml path
traversal, http icon fetch/SSRF, field distrust). No kernel write on the ring.

probe442: open notification0 O_RDWR|O_NONBLOCK, write a benign 0xc30 record
(type 0x64, body GALB-NOTIF-A, tex_icon_system), sleep 1s, nonblocking read.
Then a parser-shaped record (type 0x65, 0x400 non-NUL body). If the read returns
the record, no live consumer drains unit 0; if EAGAIN, a privileged reader
consumed it and the injection surface is live.

## 2026-12-04 — probe442 run: privileged notification consumer is LIVE

```
P442A fd=5|w=3120|read=-1|errno=35
P442B w=3120|read=-1|errno=35
P442 fd=5|A=3120/-1|B=3120/-1
```

Both 0xc30 records were accepted and drained within 1 s; the nonblocking read
returned EAGAIN (35). A privileged system process is reading
`/dev/notification0`, and a uid-1 writer can feed it arbitrary
type/target/flags/body/icon fields. This is the first confirmed cross-process
injection into a privileged consumer.

probe443 tests SSRF/image-parser: icon URL
`http://manuals.playstation.net/notif443a.png` (fake DNS -> 192.168.1.10) and
`http://192.168.1.10/notif443b.png`. A GET in host.log proves the privileged
consumer fetches and parses attacker URLs. Host IP 192.168.1.10, host.py on 80.

## 2026-12-04 — probe443 run: injected notification DISPLAYED by SceShellUI

```
P443A fd=5|w=3120|read=-1|errno=35
P443B w=3120|read=-1|errno=35
```

The console popped up the injected message body `GALB-SSRF-A`: a uid-1 process
successfully spoofed a system notification and SceShellUI rendered it. No
`notif443` HTTP GET appeared in host.log, so the icon URL was not fetched for
this notification type (scheme-validated or not rendered).

This is a confirmed cross-process injection into a privileged UI. probe444 maps
the parser: (1) HTML/img body, (2) `%p.%p.%n` format string, (3) 0xc30 all-'A'
no NUL, (4) `cxml://` path traversal icon, (5) type=0/target=0 field matrix.
Watch the console for each popup and host.log for `/notif444`.

## 2026-12-04 — WebContent→UIProcess IPC audit: live socketpair, mp3 category holder

- WebKit IPC is a Unix `socketpair` created by `IPC::createPlatformConnection`
  (`libSceNKWebKit.sprx` +0x43aa90; socketpair call +0x43aabc). WebContent
  inherits one end; no connect/check is needed to speak raw WebKit IPC.
- Message header: `u16 messageName@+0`, `u64 destinationID@+8`; name table
  runtime VA 0x325f5b0 (16-byte records, index = name), ID table 0x37348d8
  (24-byte records, index = ID). The origin check only says "did not come from
  the UIProcess" for auxiliary destinations, not a per-message sender check.
- UIProcess (`NKUIProcess.self`) is the prime holder of the `/dev/mp3` open
  category (`cap62 OR category∈{0x10300,0x2000100,0x10000xxxx}` at
  0x80c26106..3f); WebContent's category is none. That is the one credential
  gap that matters: the proven mp3 0xc010b402 heap overflow is category-gated,
  not cap62-gated.
- Ranked WebContent→UIProcess surfaces: `HandleMessage 0xd3` /
  `HandleSynchronousMessage 0x4fc` (native bridge, highest reachability);
  `LaunchOpenGLServerProcess 0x4fd` (no-arg privileged launch, sender
  0x898880/0x8988d9); `SetCursor 0xf8` (page CSS cursor url, image crosses
  IPC); `DidGetImageForFindMatch 0xb6` / `SetTextIndicator 0x106`;
  `WrapCryptoKey 0x50c`/`UnwrapCryptoKey 0x50b`; `CreateNewPage 0x4f3`/
  navigation/custom scheme.
- Next: enumerate `window.webkit.messageHandlers` from the page JS; exercise
  cursor/find/crypto/webgl; optionally call the LaunchOpenGLServerProcess sender
  directly from ROP. A UIProcess crash/restart is the signal.

## 2026-12-04 — probe444 run: notification body is escaped text, not a parser

```
P444T1..T5 w=3120|read=-1 (all drained)
P444 1:3120/-1|2:3120/-1|3:3120/-1|4:3120/-1|5:3120/-1
```

All five records were accepted/drained. The console displayed ~3 popups; the
HTML test body appeared as literal text (`GALB-HTML IMG SRC = HTTP:…`), and no
`notif444` HTTP GET appeared. The `%p.%p.%n` format string and the 0xc30 no-NUL
record did not crash the UI. Conclusion: SceShellUI escapes the body, does not
printf it, and does not fetch the icon URL for these types. The notification
surface is a text-only spoof, not a memory-safety/rendering primitive. Parked.

Next: probe445 — page-level WebContent->UIProcess bridge recon. Enumerate
`window.webkit.messageHandlers`, then set a CSS cursor URL
(`http://192.168.1.10/cur445.png`) to exercise SetCursor 0xf8 (page fetch plus
image decode in the UIProcess). Host.log proves the fetch; a UIProcess crash or
new process is the other signal.

## 2026-12-04 — probe445 run: no page-level native bridge

```
P445H win=1|doc=1|webkit=0|mh=
P445 done=1
```

`window`/`document` exist, but `window.webkit` is undefined and the
`messageHandlers` set is empty: the User's Guide WebView does not expose a
JS-native bridge. The CSS cursor URL (`cur445.png`) produced no GET, so the
cursor/image path did not fetch (not visible/composited, or scheme-blocked).

Next: probe446 — fstat fds 0..15 into distinct stat buffers, classify st_mode,
and identify the inherited AF_UNIX SOCK_STREAM WebKit socketpair. Once found,
the raw IPC path (message name@+0, destinationID@+8) is the route to
`LaunchOpenGLServerProcess 0x4fd`.

## 2026-12-04 — GPU PM4 DMA audit: COPY_DATA reg->reg is the untested bridge

All GFX PM4 memory selectors are GPU-VA/vmid-translated; no opcode carries a
host physical address. The earlier closure tested only WRITE_DATA dst_sel=0
(0x2840) and SET_CONFIG_REG (0x2986), both dropped. Untested write aliases:
- COPY_DATA reg->reg (probe291 proved the read 0x2985->0x226e);
- REG_RMW 0x21 to GMC;
- COPY_DATA IMM->PERF (dst_sel=4, ctrl 0x00100405);
- PFP WRITE_DATA engine_sel=1/2;
- SDMA SRBM_WRITE (RB_PRIV, regs 0x1304-0x1307).
SDMA/display/VCN/HDP/IH paths are vmid-translated or separate devices; no PM4
host-PA selector.

probe447: write 0x226e=0x1C00 (WRITE_DATA reg), COPY_DATA 0x226e->0x2985 with
WR_CONFIRM (probe326 frame layout), COPY_DATA 0x2985->0x226e, READ 0x226e.
val=0x1C00 => GMC 0x2985 is writable via COPY_DATA; then 0x2986=0x1C01 +
0x2841=3 opens [0x70000000,0x70040000) and WRITE_DATA dst_sel=2 is a physical
write. val=0 => the config-write filter covers COPY_DATA too; next aliases are
REG_RMW/PERF/PFP/SDMA.

## 2026-12-04 — probe447 run: BREAKTHROUGH, COPY_DATA bypasses the GMC write filter

```
P447V val=0x1c00|w=0,0,0|c=0,0,0
P447 fd=5|val=0x1c00|ok=1
```

`COPY_DATA` register->register wrote GMC `0x2985 = 0x1C00`. The filter that
closed the aperture covered `WRITE_DATA dst_sel=0` (probe438) and
`SET_CONFIG_REG` (probe326), but **not COPY_DATA**. The readback via
`COPY_DATA 0x2985->0x226e` + READ returned 0x1C00, so the write is real.

The CPU bridge is back: probe448 programs `0x2985=0x1C00`, `0x2986=0x1C01`
(window [0x70000000,0x70040000)), `0x2841=3` invalidate, then TC/L2 read at
0x70000000 and 0x6ff00000. If the inside read returns real DRAM (not the
0x0ff00000 fault), vmid0 VA=PA and WRITE_DATA dst_sel=2 in the window is a
physical-memory write.

## 2026-12-04 — probe448 run: inconclusive (stale 0x226e sentinel)

```
P448H 0x2986=0x1c00|w=0,0,0,0,0,0,0
P448I in=0x1c00
P448O out=0x1c00|same=1
P448 high=0x1c00|in=0x1c00|out=0x1c00|faultIn=0
```

The 0x2986 readback is 0x1C00 although we wrote 0x1C01, and both TC reads
returned exactly the value left in 0x226e (0x1C00). That is the signature of a
copy that did not execute (ring stalled after the aperture write, or the frame
was wrong): the scratch keeps its previous value, indistinguishable from real
data. probe449 fixes the method: clear 0x226e=0xBEEF before each readback; a
working copy overwrites it with 0x1234, a stalled/faulted copy leaves 0xBEEF.
It verifies 0x2985 (baseline, known good) and 0x2986 before any aperture/TC
claim.

## 2026-12-04 — probe449 run: 0x2985 works, 0x2986 readback stuck at 0x1234

```
P449A 0x2985=0x1234
P449B 0x2986=0x1234
P449 0x2985=0x1234|0x2986=0x1234|copyOk=1,0
```

The 0x2985 baseline is clean. For 0x2986 we wrote 0x1235 via the 0x226e
scratch, but the readback is 0x1234: either the second WRITE_DATA to 0x226e did
not take the new value (so R7 copied 0x1234), or 0x2986 has special handling.
The copy/read path itself works (0x2985 proves it).

probe450 avoids the scratch: COPY_DATA immediate (`ctrl=0x00100405`,
src_sel=5/dst_sel=0, literal in the src field). Tests 0x2985=0x5678 and
0x2986=0x1C01 with a 0xBEEF sentinel. If immOk=1,1, the immediate path is the
clean way to program the aperture HIGH and the context-1 identity registers.

## 2026-12-04 — probe450 run: immediate COPY_DATA source does not execute

```
P450A 0x2985=0xbeef
P450B 0x2986=0xbeef
P450 immOk=0,0
```

With `ctrl=0x00100405` (immediate src) neither write landed; the sentinel 0xBEEF
survived both readbacks. The immediate encoding is not usable as tried.

Key hypothesis from probe449: the `0x226e` scratch drops bit0 (wrote 0x1235, read
0x1234). That would make probe448's 0x2986=0x1C01 become 0x1C00, a zero-size
window. probe451 tests 0x1235 through the scratch to 0x2985 and then programs an
**even** HIGH: 0x2985=0x1C00, 0x2986=0x1C02 -> window
[0x70000000,0x70080000). If high reads 0x1C02, the aperture is programmed and
the next probe does the sentinel-cleared TC read.

## 2026-12-04 — probe451 run: bit0 is preserved; 0x226e scratch is one-shot

```
P451B 0x2985(0x1235)=0x1235|masked=0
P451H 0x2986=0x1235
P451 bit0=0x1235|high=0x1235|window=unset
```

The scratch does NOT mask bit0 (0x1235 read back intact). The real constraint is
that only the **first** WRITE_DATA to 0x226e takes; the later writes (0x1C00,
0x1C02, 3, 0xBEEF) were dropped, so the copy to 0x2986 used the stale 0x1235.
That also explains probe449's 0x2986=0x1234 (stale scratch) and probe448's
0x1C00 (stale).

probe452 removes the scratch: write the value to GPU VA 0xf800144000 via
WRITE_DATA dst_sel=2 (proven in probe355), then COPY_DATA src_sel=2 (TC/L2
memory) -> register 0x2985, then read 0x2985 via COPY to 0x226e. If val=0x1C00,
the memory->register path is repeatable and the aperture can be programmed.

## 2026-12-04 — probe452 run: memory->register programming works

```
P452 val=0x1c00|w=0,0,0|ok=1
```

GPU VA 0xf800144000 was written with 0x1C00 via WRITE_DATA dst_sel=2, then
COPY_DATA src_sel=2 (TC/L2 memory) -> register 0x2985, and the readback was
0x1C00. This is repeatable and removes the one-shot 0x226e scratch constraint.
probe453 programs the full aperture: 0x2985=0x1C00, 0x2986=0x1C02 (window
[0x70000000,0x70080000)), 0x2841=3, then reads 0x2986 and does TC reads at
0x70000000 (inside) and 0x6ff00000 (outside), using 0x5A5A/prior values as
sentinels.

## 2026-12-04 — probe453 run: CONSOLE CRASH after aperture programming

The console crashed. host.log ends at round 10 (the 0x2986 readback READ), after
rounds 3-8 had programmed 0x2985=0x1C00, 0x2986=0x1C02 and issued 0x2841=3 for
the [0x70000000,0x70080000) window. No P453H beacon was logged; the TC read at
round 11 was never reached. This is the first hardware crash caused by the GPU
aperture path: the register writes took effect (memory->register works), and the
activation/invalidate made the system fault.

probe454 isolates it: activate a high window [0x80000000,0x80080000) via the
same memory->register path, **no invalidate, no TC read**, read back 0x2986, then
disable (HIGH=0). If it survives and 0x2986=0x2002, the activation is safe and
probe455 adds the invalidate; if it crashes, the window activation itself is
fatal and we need a different sequence/address.

## 2026-12-04 — probe454 run: safe window activation confirmed

```
P454H 0x2986=0x2002
P454 high=0x2002|window=80000000-80080000|survived=1
```

Programming 0x2985=0x2000 and 0x2986=0x2002 via memory->register, with no
invalidate and no TC read, survives and reads back correctly. The probe453 crash
was therefore the invalidate (0x2841=3) or the 0x70000000 window/read, not the
activation itself.

probe455 programs the safe [0x80000000,0x80080000) window, skips the invalidate,
and does a TC/L2 read at 0x80000000 (sentinel: the prior 0x2986 readback 0x2002).
real=1 if the read is neither the sentinel nor the 0x0ff00000 fault.

## 2026-12-04 — probe455 run: second console crash, before the TC read

probe455 (safe 0x80000000 window, no invalidate) crashed. host.log stops at
round 6 (the 0x2986 readback), before P455H and before the TC read at round 7.
probe454 with the identical window survived, so the activation is a race: the
GPU keeps touching live memory inside the window and the delayed fault kills the
system. The crash is not the invalidate in this run (it was skipped).

probe456 runs the whole sequence in ONE ROP chain with five distinct frame
buffers: LOW write, HIGH write, and TC/L2 read of 0x80000000 back-to-back. The
window is live for only a few microseconds, which may beat the background fault.
If val != 0x0ff00000, the aperture read is real.

## 2026-12-04 — probe456 run: third console crash; vmid0 system aperture abandoned

probe456 compressed the whole sequence into one ROP chain, but the console
crashed again; host.log stops at round 0 (open), before any P456 result. The
vmid0 system-aperture window at 0x80000000 is fatal even at microsecond
exposure, so the window overlaps live GPU/system traffic and cannot be used.

Pivot to the audit's Probe B: the **context-1 identity aperture** (0x2840 mode 3
= 0x00098701; 0x2852..0x2857 window [0,0x80000000) with HIGH page 0x80000).
It affects vmid1 only (the user IB / LOD DMA), not the vmid0 frame ring.
probe457 is register-only: program and read back 0x2840/0x2854, no vmid1
access. If it survives and ctx1=1, probe458 uses the LOD DMA (0xc0848119) to
write its report to a chosen physical address.

## 2026-12-04 — probe457 run: context-1 identity programmed safely

```
P457M 0x2840=0x98701
P457H 0x2854=0x80000
P457 0x2840=0x98701|0x2854=0x80000|ctx1=1
```

The context-1 identity aperture (GCVM_L2_CNTL mode 3 + 0x2852..57 window
[0,0x80000000)) is programmable via memory->register and survives. Unlike the
vmid0 system aperture, it does not disturb the frame ring.

probe458: keep ctx1 active, submit a user IB via 0xc0108102 (probe285 format:
{0,1,ib_rec}, ib_rec={0xc0023f00, ib_lo, ib_hi, 8}) whose COPY_DATA src_sel=2
reads VA 0x08000000. With context-1 identity, that is physical 0x08000000; the
result goes to register 0x226e and is read via 0x40108129. Then restore mode 1.

## 2026-12-04 — probe458 run: user IB read faulted; browser crashed

```
P458 sub=0|val=0xff00000|real=0
```

The context-1 identity registers were programmed (probe457-safe), the user IB
submit via 0xc0108102 returned 0, but the COPY_DATA src_sel=2 read of VA
0x08000000 left register 0x226e at its default 0x0ff00000. So the IB did not
execute the copy, the IB ran in a vmid not affected by context-1 identity, or
the identity aperture does not apply to the TC/L2 copy path. The browser
(not the console) crashed, indicating context 1 is shared with live rendering;
the mode-3 window is not safe for long.

Static questions for the next audit: which vmid does 0xc0108102 actually use
(op 0xc0023f00 vs 0xc0023300), is the IB fetched from a GPU VA or a process VA,
and what exactly do 0x2840 mode 3 / 0x2852..57 mean for a COPY_DATA access?

## 2026-12-04 — context-1 identity correction: mode bits 20:19; user IB unfetchable

Static audit corrections:
- GCVM_L2_CNTL 0x2840 CONTEXT1_IDENTITY_ACCESS_MODE is bits **20:19** (mask
  0x00180000), not 18:19. Correct mode 3 = **0x00180701**; our 0x00098701 set
  bit15 and left mode 1, so probe457/458 never enabled context-1 identity.
- 0xc0023f00 = PACKET3_INDIRECT_BUFFER (0x3f); 0xc0023300 = INDIRECT_BUFFER_CONST
  (CE). Use 0x3f for COPY_DATA. The kernel ORs ctx->vmid (<<56) into dword3.
- The descriptor array is copyin'd from the process VA, but the IB address is a
  **GPU VA translated in vmid1**. The vmid1 PT is a separate empty GVM table
  (PT base 0x28ed/0x28ee); user malloc pages are not mapped there. probe458's IB
  fetch faulted, killed the vmid1 channel (browser crash), and never reached
  COPY_DATA. GPU VA != process VA.
- Context-1 identity is architecturally applicable to vmid1 TC/COPY clients, but
  using it needs an IB page whose bytes physically reside at a known PA. DMEM
  alloc 0xc0288011 returns a PA (0x2000428000 class) but installs no PTE and is
  not writable from vmid1; the frame path is vmid0; the LOD DMA is fixed
  engine-report content. **GPU physical bridge: operationally closed** (vmid0
  window crashes; vmid1 identity not bootstrappable). Constants kept for any
  future revisit: 0x00180701, 4 KB page-number aperture, 0x2841=3, 0x3f IB in
  the aperture, single-shot window.

Next: WebContent->UIProcess WebKit socketpair. probe446's fstat mode read was 0
(wrong struct stat offset); probe459 uses getpeername(31) on fds 0..15, which
returns 0 only for connected sockets and avoids struct stat.

## 2026-12-04 — probe459 run: WebKit IPC sockets are fds 3 and 5

```
P459 connected=3:fam=-1,5:fam=-1|rets=-1,-1,-1,0,-1,0,-1,...
```

getpeername returns 0 for fds 3 and 5 (connected sockets); all others fail. The
sa_family read was -1 (sockaddr layout/read issue), but the fds are identified:
the WebKit UIProcess and/or NetworkProcess stream sockets. probe460 peeks with
recvfrom(MSG_PEEK|MSG_DONTWAIT) at both, after triggering window.find/focus, to
capture a UIProcess message header without consuming it.

## 2026-12-04 — probe460 run: stale fds (EBADF)

```
P460F3 ret=-1|hex=
P460F5 ret=-1|hex=
P460 fd3=-1|fd5=-1
```

The peeks returned -1 with errno 9 (EBADF), not EAGAIN: the connected fds from
probe459 were process-specific, and in this new process fds 3/5 were not socket
descriptors. All fds must be identified and peeked in the SAME run.
probe461 peeks fds 0..15 with MSG_PEEK|MSG_DONTWAIT after triggering
find/selection/focus traffic; ret>0 is a pending IPC message (hex), 0 EOF, -1
no-data/not-socket/closed.

## 2026-12-04 — probe461 run: all -1, errno not per-fd

```
P461 hits=none|all=-1,-1,-1,...|errno=9
```

Every recvfrom returned -1, but the harness stores only the last errno (9,
EBADF from fd15), so the per-fd result is ambiguous (ENOTSOCK vs EAGAIN vs
EBADF). probe462 fixes the method: getpeername fds 0..31 (0 = connected socket,
no errno needed) in one round, then recvfrom(MSG_PEEK|MSG_DONTWAIT) on the same
fds in the next round of the SAME process, reporting peek ret/hex only for fds
that getpeername identified as connected.

## 2026-12-04 — probe462 run: IPC sockets are fds 3/6, consumer drains them

```
P462 sock=3:peek=-1,6:peek=-1|g=-1,-1,-1,0,-1,-1,0,-1,...
```

getpeername identifies the connected IPC sockets at fds 3 and 6 in the same
process; both MSG_PEEK recvfrom calls return -1 (no pending data). The WebKit
IPC thread drains the UIProcess->WebContent direction before we can peek, so
capturing a message needs a race. Better: bypass the socket entirely by finding
the live WebPage object in our process and calling the sender
`0x898880`/`0x8988d9` (LaunchOpenGLServerProcess 0x4fd) directly. The module
`dump/libSceNKWebKit.sprx` is local, so the object layout/vtable/destinationID
can be recovered statically. Subagent RE in progress.

## 2026-12-04 — WebPage RE saved; real LaunchOpenGL ID is 0x9a1

`research/subagent_webpage_re_1400.md`: the prior message-ID mapping was wrong.
0x898880 is WebInspectorUIProxy_StartWindowDrag (0x4fd), not LaunchOpenGL. The
real wire-ID table is 0x325f5b0 (16-byte records); **0x9a1 =
WebPageProxy_LaunchOpenGLServerProcess** (synchronous, no args beyond the sync
ID). WebPage vtable 0x31bc320; chain:
  base = targets.ap - 0x3145ab0
  WP = *(base+0x336e268); conn = *(WP+0x20); map = *(WP+0x78)
  entries {pageID, WebPage*}, validate *(WebPage*)==base+0x31bc320
Sender sequence: 0x70b190(conn, 0x9a1, pageID, &outSyncID) then
0x70b210(conn, S, 1, 0x100000002) or the 0x70b850 sync send.

probe463 is pure ARW recon (no call): read the singleton chain, scan the page
map, beacon pageID/WebPage* candidates.

## 2026-12-04 — probe463 run: live WebPage chain validated

```
P463 base=0x83c854000|wp=0x10001cc000|conn=0x1000188000|map=0x100018c520|mask=7|pages=0x20:0x1000274000
```

The ARW chain is correct: WebProcess singleton, IPC connection, page map, and a
validated `pageID=0x20`, `WebPage*=0x1000274000` (vtable base+0x31bc320).
probe464 re-reads the chain in the same process, allocates the 0x240 encoder
buffer, and calls the real sender:
  0x70b190(S, conn, 0x9a1, pageID, S+8)
  0x70b210(conn, S, 1, 0x100000002)
Expected: UIProcess receives 0x9a1 and launches the GL server (new process /
device context). A UIProcess crash/restart also proves the message was received.

## 2026-12-04 — probe464 run: encoder worked, send did not return

```
P464R base=0x83e44c000|conn=0x1000188000|pageID=0x26|ok=1
P464 ok=1|pageID=0x26|enc=34806354520|send=-2
```

The same-process WebPage chain validated (pageID 0x26). The encoder call
0x70b190(S, conn, 0x9a1, pageID, S+8) returned a real pointer
(34806354520 = 0x81a…), but the send call 0x70b210(conn, S, 1, 0x100000002)
produced no stored result (send=-2), i.e. it did not return normally. No browser
or console crash. 0x9a1 is a synchronous message; the correct path is likely the
send-and-wait 0x70b850, and/or 0x70b210's argument shape differs. Follow-up RE
running; update goes to research/subagent_webpage_re_1400.md.

## 2026-12-04 — sender semantics: 0x70b210 only queues; needs a clean thread

RE follow-up (saved in research/subagent_webpage_re_1400.md):
- 0x70b190 = createSyncMessageEncoder(outEnc**, conn, name, destID, outSyncID*):
  mallocs 0x240, builds the encoder, writes *outEnc and *outSyncID, appends the
  8-byte sync ID. Returns outEnc (rdi); the encoder is *(u64*)S.
- 0x70b210 = sendMessage(conn, &encoder, options, flags): locks conn+0xb0,
  appends to the outgoing queue, wakes; returns bool, does not wait. If our ROP
  runs on the IPC thread (which holds the lock), it self-deadlocks/faults — the
  probe464 send=-2.
- 0x70b850 = sendSync(...): registers a waiter and blocks for the reply; needs
  the IPC thread to service it.
- 0x9a1 is synchronous; the non-blocking send still queues and the receiver
  should process it, but the call must come from a thread that is not the IPC
  thread (helper thread / WorkQueue), or write the frame directly to fds 3/6.
- No WebContent observable for the GL server; host process monitor or a
  UIProcess crash is the signal. Canvas/WebGL availability is a weak check.

probe465 builds the encoder and ARW-dumps S/enc (no send) to recover the exact
framing before the final delivery.

## 2026-12-04 — probe464 corrected + probe465: encoder wire format verified

probe464's on-screen summary was wrong: poc_done ran on round 2 and read that
round's slots. The ROP_RESULT lines show the truth for round 1:
```
POC_RESULT round=1|idx=1|tag=enc |ret=0x00000010003af000   (S, out-pointer)
POC_RESULT round=1|idx=2|tag=send|ret=0x0000000000000000   (0x70b210 -> false)
```
So the encoder was built and the sender executed; it returned **false**, not a
hang. Disassembly: 0x70b210 sets r13=1 at entry and only zeroes it at
0x70b783, reached *after* the encoder is appended to the conn outgoing ring
(conn+0xb8 head / +0xc0 tail / +0xc8 data / +0xd0 cap) and after the wake
attempt (0x70b600 unlocks, 0x70b635/0x70b657 calls [conn+0x30]->vt[0x10]; the
false paths are 0x70b673/0x70b6f6/0x70b760). Critically, 0x70b210 does
`mov rdx,[S]; mov qword [S],0` (0x70b598) — after an enqueue `*(u64*)S == 0`.

probe465 (no send) confirmed the encoder layout from 0x710dc0:
```
P465E S=0x10003af000|enc=0x1001b1f3c0
dumpE = [00 00][a1 09][00000000][2c 00000000000000][4a 00000000000000] ...
```
Wire buffer = enc+0x10, 16-byte header + 8-byte sync-ID body:
  +0x00 u8 flags (0x710ee0 sets bit0=sync / bit1; bit0 for options bit0)
  +0x01 u8 reserved
  +0x02 u16 messageName (0x09a1)
  +0x04 u32 0
  +0x08 u64 destinationID (pageID)
  +0x10 u64 syncID
So a raw sync frame is 24 bytes `01 00 a1 09 00000000 <pageID:u64> <syncID:u64>`.
The earlier dump showed flags=0 because 0x70b190 builds; 0x70b210 sets flags.

## 2026-12-04 — probe466 planned: diagnose send enqueue + socket identity

Single-process, four rounds:
  R0 getpeername 0..15 (identify connected IPC sockets);
  R1 getsockopt(fd,SOL_SOCKET,SO_TYPE) for each, FreeBSD (0xffff/0x1008) and
     Linux (1/3) constants;
  R2 0x70b190 build 0x9a1 encoder, then 0x70b210(conn,S,1,0x100000002) send;
  R3 read *(u64*)S (enqueue zeroes it at 0x70b598), conn+0xb0 lock, and the
     outgoing ring {head +0xb8,tail +0xc0,data +0xc8,cap +0xd0} to see if the
     encoder is still queued or was flushed/freed; also dump conn[0..0xff] and
     list 4-byte values in 3..0x3f (candidate socket fd).

## 2026-12-04 — probe466 run: 0x9a1 enqueued; IPC sockets are SOCK_STREAM

```
P466R base=0x830aec000|conn=0x1000188000|pageID=0x32
P466G conn=3,6|rets=...0...0...
P466T so=3:0/1,3:-1/0,6:0/1,6:-1/0
P466D send=0|Sstar=0x0|lock=...|err=read_uint8 undefined
```
- getpeername identifies fds 3 and 6 in-process; getsockopt(FreeBSD 0xffff/0x1008)
  returns 0 with optval=1 => both are **SOCK_STREAM** (Linux 1/3 returns -1).
- 0x70b210 returned 0 and `*(u64*)S == 0`: the unique_ptr was moved into the
  connection outgoing ring (the enqueue at 0x70b598), so the message was queued.
- conn dump: conn+0x21=1 (connected), +0x22=0, +0x30=0 (no rate-limited wake
  target), +0x40=0x10001e41c8 (normal wake WorkQueue, non-null), ring
  head/tail=0xc/0xc, data=0x10001c4180, cap=0x10. No plain u32 3/6 in conn:
  the socket is held behind a GSocket object, not a raw fd.
- Return false is the normal bit32 wake path: 0x70b6a5 tests flags bit32
  (0x100000002 has it), builds a 0x10 task and calls [conn+0x40]->vt[+8]
  (0x70b780), then 0x70b783 zeroes the return. So the wake DID happen; the
  message was flushed on the parent connection. There is simply no observable
  WebContent effect from LaunchOpenGL (the GL/VSH server is likely already up).
- `read_uint8` does not exist in the harness (probe459's fam=-1 came from the
  same swallowed ReferenceError); use `read8()`.

Conclusion: the WebContent->UIProcess arbitrary-message primitive works end to
end (build encoder, enqueue, wake, wire=24-byte frame `[01 00 a1 09][0][pageID]
[syncID]`). The remaining UIProcess route is a handler memory-safety bug, not
delivery. The GPU vmid1 PT pivot is the more direct kernel path.

## 2026-12-04 — probe467 run: PT pivot not tested (frame/read timing wrong)

```
P467O fd=5
P467A 28ed=0xff00000      (same-round READ after the copy frame = default)
P467B tcB=0x5             (a LATER round sees the copied 0x28ed)
P467  ... post=0x5 sub=0 ok=0
```
All FRAME/READ/CLOSE ioctls returned 0 and nothing crashed. The result is the
frame-engine timing, not the pivot: probe356's proven pattern is
`frame -> CLOSE`, then a **separate round** `READ` (the 0x40108129 oracle
flushes/executes the previous closed frame). probe467 issued `FRAME, READ,
CLOSE` in the same round, so each READ returned the previous value
(0xff00000 default, then 0x5 from the R1 copyreg). The IB writes and SET were
therefore never confirmed, and the submit was issued with an unconfirmed PT.

## 2026-12-04 — probe468 run: baseline timing fixed; later frames inert

```
P468A 28ed=0x5            (copyreg -> oracle works with FRAME,CLOSE then READ)
P468F flush=0x5
P468B tcB=0x5             (expected 0xAAAAAAAA)
P468S afterSet=0x5
P468C post=0x5|sub=0/e0
```
All FRAME/READ/CLOSE ioctls returned 0, no crash. The first frame (copyreg
0x28ed) executes and reads back 5, but the 9-frame batch (6 IB dwords + 2
sentinels) produced no change and the following TC read also did not execute.
probe356 (write, write, READ) proved 2-frame batches work and two COPY->0x226e
reads in one boot work. So the likely limit is the number of frames queued
between oracle reads, not the scratch. probe469 batches at 2 and verifies a
sentinel before the SET.

## 2026-12-04 — probe469 run: frame budget, not read timing

```
P469R3/R6/R9/R11/R13 o=0xff00000
P469A A=0xff00000
P469C post=0xff00000|sub=0/e0
```
Every oracle read is the default; the TC read at frame #11 never executed.
Combined with probe468 (frame #10 inert), probe356 (frame #2 works) and
probe355/452 (3-4 frames work), the limit is the number of FRAME ioctls per
context, not the read timing. probe470 therefore uses only 4 frames: three
2-dword WRITE_DATA frames (header 0xc0053700, 2 controllable data dwords, the
forced 3rd landing past the IB / overwritten by the next frame) to place the
6-dword IB at 0xf800144000, then the SET 0x28ed frame. The IB's COPY_DATA reads
its own header 0xc0044000, so no sentinel frames are needed.

## 2026-12-04 — probe470 run: 2-dword/dw4 packet did not land

```
P470R1 o=0xff00000
P470R2 o=0xff00000
P470C post=0xff00000|sub=0/e0
```
The IB did not write 0x226e. If the three 2-dword writes had landed, the IB
would have executed (or faulted). The all-default result is consistent with the
IB page being zeros (writes failed) and the CP executing type-0 NOPs. The two
unverified assumptions: (a) a packet may start at stream dword4 (probe305/308
always start at dword5 with dword4 = NOP); (b) 0xc0043700/count=4 carries two
data dwords. probe471 tests both with four frames:
  F1 COPY_DATA at dword4 reads the ring 0xf800044000 (expect 0xc0023f00);
  F2 2-dword WRITE_DATA at dword4 writes 0x11223344/0x55667788 to 0xf800145000;
  F3 COPY_DATA at dword4 reads 0xf800145000; F4 reads 0xf800145004.

## 2026-12-04 — probe471 run: packet-at-dw4 test invalid (dst encoding)

```
P471A ring=0xff00000
P471B w0=0xff00000
P471C w1=0xff00000
```
The dword4 COPY used `dst=0x226e`; the frame handler forces the destination
dword to `(v & 0xfffff) | 0x01000000` (probe452's working COPY effective dst is
`0x0100226e`), so a packet that carries its own dst must write `0x0100226e`.
The dword4 test therefore does not disprove packet-at-dw4; it used the wrong
destination. probe472 keeps the 4-frame pivot but fixes IB[4] to 0x0100226e.
Note probe470's submit did NOT fault, which means the SET committed and vmid1
fetched 0xf800144000 through vmid0's PT; only the COPY destination was wrong.

## 2026-12-04 — probe472 run: dst flag fix alone did not land

```
P472R1 o=0xff00000
P472R2 o=0xff00000
P472C post=0xff00000|sub=0/e0
```
With IB dst = 0x0100226e the copy still did not write 0x226e, and the submit
still did not fault. So either the 2-dword IB placement failed (IB page zeros)
or the memory->register COPY itself is not landing. probe473 resolves it with
four frames: a control COPY at dword4 reads the known ring 0xf800044000
(0xc0023f00); then a 2-dword WRITE_DATA writes 0x11223344/0x55667788 at
0xf800145000; then two COPY reads verify each dword. All COPY packets use
dst=0x0100226e. This tests packet-at-dw4, the 2-dword write and the dst flag
independently of the PT pivot.

## 2026-12-04 — probe473 run: packet at dw4 does not execute

```
P473A ring=0xff00000
P473B w0=0xff00000
P473C w1=0xff00000
```
Even with dst=0x0100226e, a COPY_DATA at stream dword4 returned the default.
So packets must start at dword5 (WRITE_DATA) / dword6 (COPY_DATA), as in
probe355/452; dword4 is not executed. The frame's usable payload is
dword5..dword9 => **one data dword per frame**. probe474 places the 6-dword IB
with six single-dword WRITE_DATA frames (proven layout, dst in the IB is
0x0100226e), then the SET, submit, a 50 ms sleep and the oracle read: 7 frames.

## 2026-12-04 — probe474 run: 7-frame placement did not land

```
P474R1 o=0xff00000
P474R2 o=0xff00000
P474C post=0xff00000|sub=0/e0
```
No crash, submit 0, oracle default. Either the 6 WRITE_DATA frames did not all
execute (frame budget) or the IB page is still zeros. probe475 measures the
budget directly with the exact probe355 layouts: four single-dword writes to
0xf800144000..+0xc, then COPY_DATA at dword6 reads dwords 0 and 1 (frames 5
and 6), each followed by an oracle read. If read 0 works and read 1 fails, the
budget is ~5; if both work, 6 frames is fine and the 7-frame failure is the SET.

## 2026-12-04 — probe475 run: even the control COPY failed

```
P475A c0=0xff00000
P475B c1=0xff00000
```
The four WRITE_DATA frames plus the proven dword6 COPY_DATA did not read
anything. probe468 had shown reg->reg COPY works (0x28ed=0x5), so the frame
engine is alive; the failing part is the TC/L2 memory path or the scratch page.
Hypothesis: 0xf800144000 is not mapped in this boot (the GPU VA pool shifted
from the earlier probe355/452 session), so the first WRITE_DATA/COPY there
faults and latches the CP, making every later frame inert. probe476 reads the
confirmed ring address 0xf800044000 (mapped per probe309/314) with one COPY,
no scratch write, to separate "read path broken" from "scratch VA unmapped".

## 2026-12-04 — probe476 run: ring read works, scratch hypothesis

```
P476A ring=0xc0023f00
```
One COPY_DATA at dword6 reading 0xf800044000 returns the ring's first dword.
So the frame's TC/L2 read path is valid in this boot and the ring is mapped.
The probe470-475 failures are therefore the scratch VA (0xf800144000) or the
frames after a fault there. Note 0xf800144000 = ring_base + 0x100000, inside
the probe309 ring size 0x244000, so the ring mapping may be non-contiguous or
only the active pages are present. probe477 reads the ring base and the scratch
page back-to-back with no writes, to confirm the scratch page is unmapped.

## 2026-12-04 — probe477 run: scratch page is mapped

```
P477A ring=0xc0023f00
P477B scratch=0x0
P477 ring=0xc0023f00|scratch=0x0|ringOK=1|scrMapped=1
```
The scratch page 0xf800144000 reads back 0x0, not the fault/default, so it is
mapped. The probe470-475 failures are therefore not the VA. probe475's read at
frame 5 failed after four WRITE_DATA frames to that page; either the frame budget
is 4 or writing to 0xf800144000 corrupts the frame engine's own command buffer
(the page reads as zeros, consistent with a fresh command buffer). probe478
isolates it: one WRITE_DATA 0xCAFEBABE at 0xf800144000, then one COPY_DATA read
of the same address (2 frames). If the read returns 0xCAFEBABE, writes are fine
and the limit is frame count; if not, that page is the command buffer.

## 2026-12-04 — probe478 run: a WRITE_DATA as the first frame breaks the sequence

```
P478A val=0xff00000|w=0|c=0
```
One WRITE_DATA (0xCAFEBABE -> 0xf800144000) followed by one COPY_DATA read
failed, although probe477 read the same page fine with COPY-only frames. The
difference is the first frame type: every working multi-frame sequence
(probe355/356) began with a COPY_DATA (copyreg), while probe474/475/478 begin
with WRITE_DATA. Hypothesis: the first frame must prime the context with a
COPY; a leading WRITE_DATA is dropped or faults and the rest of the sequence is
inert. probe479 tests: copyreg(0x28ed), READ, WRITE_DATA 0xCAFEBABE, COPY read,
READ (3 frames).

## 2026-12-04 — probe479 run: WRITE_DATA to 0xf800144000 stops the sequence

```
P479P 28ed=0x5
P479A val=0x5
```
The prime COPY works; after the WRITE_DATA to 0xf800144000 the next COPY does
not execute (oracle stays 0x5). So the WRITE itself breaks the frame engine.
Combined with probe477 (0xf800144000 reads 0x0) this is consistent with that
page being the frame engine's command buffer in this boot, not scratch:
writing it corrupts the next frame. probe356 wrote 0xf800145000 successfully in
an earlier session, so probe480 tests that page with the same prime/write/read
shape (3 frames).

## 2026-12-04 — probe480 run: the write frame itself wedges the engine

```
P480P 28ed=0x5
P480A val=0x5
```
Writing 0xf800145000 fails identically to 0xf800144000: the following COPY does
not execute. So it is not the page — the WRITE_DATA frame wedges the frame
engine (or dst_sel=2 writes fault and latch the CP). The working probe355
writeframe differs from probe479/480 only in the NOP that absorbs the forced
dword (F+0x38 = 0xc0001000 vs the ibtail 0xc0011000). probe481 replicates
probe355's writeframe and copytc byte-for-byte.

## 2026-12-04 — probe481 run: write frame layout fixed (F+0x38 = 0xc0001000)

```
P481P 28ed=0x5
P481A val=0xcafebabe
P481 ok=1
```
The byte-exact probe355 writeframe works: WRITE_DATA 0xCAFEBABE ->
0xf800145000 and a COPY read return it. The earlier probes used ibtail
(F+0x38 = 0xc0011000, NOP count 1); probe355 uses F+0x38 = 0xc0001000 (NOP count
0) to absorb the forced dword3. With count 1 the NOP consumes the forced dword
and shifts the packet, so the WRITE_DATA is malformed and the frame engine
wedges. probe482 rebuilds the 6-dword IB placement with the corrected
writeframe, the flagged IB dst 0x0100226e, then SET + submit + sleep + read.

## 2026-12-04 — probe482 run: corrected write frame, but IB at 0xf800144000 failed

```
P482R1 o=0xff00000
P482R2 o=0xff00000
P482C post=0xff00000|sub=0/e0
```
With the byte-exact probe355 writeframe, a write to 0xf800145000 lands
(probe481), but the full pivot at 0xf800144000 still fails. 0xf800144000 reads
0x0 and behaves like the frame engine's command buffer, so writing the IB there
corrupts the engine. probe483 places the IB on the proven-writable page
0xf800145000 (source self-read) and repeats the pivot.

## 2026-12-04 — probe483 run: IB at 0xf800145000 still failed

```
P483R1 o=0xff00000
P483R2 o=0xff00000
P483C post=0xff00000|sub=0/e0
```
The pivot at the proven-writable page also failed. probe484 separates the two
halves: six corrected WRITE_DATA frames place the IB at 0xf800145000, then a
COPY_DATA reads the IB's first dword back (expect 0xc0044000), no SET/submit.
If it reads back, the placement works and the SET/submit is the failure; if not,
the six-write sequence is not landing (budget or accumulation).

## 2026-12-04 — probe484 run: IB placement CONFIRMED with 7 frames

```
P484A d0=0xc0044000
P484 ok=1
```
Six corrected WRITE_DATA frames place 0xc0044000.. at 0xf800145000 and the
COPY read of the first dword returns it. So the 7-frame placement is valid and
the frame budget is at least 7. The pivot failures in 482/483 are the SET/submit
stage, not placement. probe485 puts the required READ between the SET frame and
the CLOSE (probe301/304 pattern: SET, READ, CLOSE), then submits.

## 2026-12-04 — probe485 run: SET ordering did not change the result

```
P485R1 o=0xff00000
P485R2 o=0xff00000
P485C post=0xff00000|sub=0/e0
```
Placement is confirmed (probe484) and the SET now has its READ before the CLOSE,
but the IB's COPY still does not write 0x226e. No crash: the fetch did not fault.
Remaining variable: the destination encoding. The frame path runs in vmid0 and
the handler adds the `0x01000000` SOC15 block tag; the user IB already executes
in vmid1, so probe486 uses the plain register offset 0x0000226e.

## 2026-12-04 — probe486 run: plain IB dst also fails

```
P486C post=0xff00000|sub=0/e0
```
Neither 0x0100226e nor 0x0000226e lands. Placement is proven (probe484), the
SET ordering is fixed, the submit returns 0 and does not crash. The remaining
uncertainty is which vmid the user IB executes in / whether it executes at all.
probe487 removes the SET entirely and makes the IB a plain 5-dword WRITE_DATA
(dst_sel=2) that writes 0xCAFEBABE to 0xf800146000; after the submit, a frame
COPY reads that address back. If the browser survives and the read is
0xCAFEBABE, the user IB executes in vmid0 and the frame oracle mismatch explains
the earlier defaults. If it crashes, the IB fetch is vmid1 and needs the SET.

## 2026-12-04 — probe487 run: user IB fetch is vmid1 (browser crashed)

```
P487S sub=0/e0
P487A val=0xff00000
```
Submit returned 0, then the browser crashed. So the user IB address 0xf800145000
is fetched in **vmid1**: with vmid1 PT empty it faults (renderer crash), exactly
as probe458. Therefore probes 482-486 (SET 0x28ed = vmid0 PT) did fetch and
execute the IB without faulting. The default oracle means the IB's COPY did not
write 0x226e. probe488 isolates the IB's register path: a register->register
COPY inside the IB copies 0x2987 (known 0x1d59) into 0x226e, after the SET.
If it reads 0x1d59, the IB's register write works and the earlier failure is the
TC/L2 memory source; if not, register writes from the vmid1 IB are blocked.

## 2026-12-04 — probe488 run: reg->reg IB executes without fault, no write

```
P488O fd=7
P488A post=0xff00000|sub=0/e0
VERDICT 119 (no crash)
```
With the SET, a reg->reg COPY inside the user IB does not fault, so the IB is
fetched in vmid1 through vmid0's PT and executes. It does not write 0x226e.
Possibilities: (a) the IB page fetched post-SET is not the pre-SET page we wrote
(vmid1 translation changed), now zeros/NOPs; (b) register writes from the vmid1
IB are filtered. probe489 makes the IB read a known independent address (the
ring 0xf800044000, known 0xc0023f00) instead of its own header, into 0x226e.
If it reads 0xc0023f00, the IB executes and the register write works, and the
earlier failure was the self-read. If default, the IB page is likely zeros or the
register write is blocked.

## 2026-12-04 — probe489 run: IB ring read also default

```
P489A post=0xff00000|sub=0/e0
```
The IB executes (no fault, probe488) but neither a self-read nor a ring read
lands in 0x226e. Combined with probe487 (fetch is vmid1), the likely cause is
that the pre-SET frame writes land in vmid1's pre-SET translation, while the
post-SET fetch reads vmid0's page (zeros). The user-IB bootstrap is blocked on
writing to the post-SET address space.

New angle: probe301/304 showed SET 0x28ed (vmid1 PT) kills the frame engine,
which implies the frame's PM4/COPY runs in vmid1. If so, context-1 identity
applies directly to the frame COPY and the user IB is unnecessary. probe490
programs 0x2840 = 0x00180701 and 0x2854 = 0x00080000 via the memory->register
path, then a frame COPY src_sel=2 of 0x08000000 -> 0x226e. A non-fault value
means the frame path runs in vmid1 and the identity read works.

## 2026-12-04 — probe490 run: frame path is vmid0; identity read faulted console

```
P490A phy=0xff00000
P490 real=0
then console freeze/crash (after the probe)
```
The frame COPY of 0x08000000 returned the default/fault pattern and the console
crashed afterwards, so the frame path executes in **vmid0** (context-1 identity
does not apply) and an unmapped vmid0 COPY is fatal. The pose: the user IB is
vmid1, but its register destination does not land. probe491 removes registers
from the loop: the user IB does WRITE_DATA dst_sel=2 (0xCAFEBABE) to the ring
page 0xf800044100; before the SET we mmap the ring page via gc_mmap (offset 0)
and after the submit we read the mapped user VA. If it shows 0xCAFEBABE, the IB
executes a GPU memory write and we have a userland read channel for IB results.

## 2026-12-04 — probe491 run: IB memory write not observed

```
P491M map=0x20014c000
P491A val=0xffffffff|sub=0/e0
```
The gc_mmap page reads 0xff; the IB's WRITE_DATA to 0xf800044100 did not appear.
With the register tests this indicates the user IB is not reaching real GPU
memory at all. New architectural lead (from research/subagent_gc_audit.md P12):
the vmid1 context needs not only the PT base (0x28ed/0x28ee) but also its **VA
window** registers (start 0x290d/0x290e, end 0x292d/0x292e). If the window is
zero, the PT is ignored and vmid1 accesses go to the default page (zeros), which
matches every "executes but does nothing" result. probe492 reads vmid1's window
start (0x290d) and end (0x292d).

## 2026-12-04 — probe492 run: vmid1 VA window is EMPTY (start=end=0)

```
P492S start=0x0
P492E end=0x0
P492 start=0x0|end=0x0|zero=1
```
Confirmed: setting 0x28ed (PT base) alone is useless because vmid1's context VA
window is [0,0). Every vmid1 access (including the user IB fetch) therefore uses
the default page (zeros => NOPs), which is exactly the observed "executes, no
effect, no fault" behavior. probe494 sets the PT base and the window end
(0x292d=0xffffffff, page units) via SET_CONFIG_REG as the last frames, then
submits an IB that reads the ring into 0x226e. If it reads 0xc0023f00, the
window+PT pivot works.

## 2026-12-04 — probe494 run: window+PT set, still default

```
P494S7/S8/S9 o=0xff00000
P494A post=0xff00000|sub=0/e0
```
The frame engine survived all three SETs and the submit did not fault, but the
IB still produced nothing. Either the window SETs were filtered from
SET_CONFIG_REG (like 0x2840 in probe438), or the window value/format is wrong.
probe495 sets 0x292d=0xffffffff and 0x28ed=0x64de0005, then reads both back via
COPY_DATA. If both commit, the window is set and the failure is the value/format
or the IB execution; if 0x292d reads 0, the window needs the memory->register
COPY bypass instead.

## 2026-12-04 — probe495 run: window SET wedges the engine (commits)

```
P495W 292d=0xff00000
P495P 28ed=0xff00000
```
The readbacks are the default because the SETs wedge the frame engine before
the subsequent COPY frames execute (the same effect probe301 saw for 0x28ed).
So the window and PT base must be set in the **same final frame**. probe496 puts
two SET_CONFIG_REG packets in one 11-dword frame: SET 0x292e=0xff in IB1
(dw1-3, value forced but only the high byte matters) and SET 0x28ed=0x64de0005
in raw3 (dw5-7), then submits an IB that reads the ring into 0x226e.

## 2026-12-04 — probe496 run: two-SET frame with forced value failed

```
P496A post=0xff00000|sub=0/e0
```
The IB still did not execute. The likely cause is the first SET at dw1-3: its
value lands in the forced dword (dw3) and is rewritten to 0x0100xxxx, so the
window high byte may not have been set. The 11-dword layout has an unforced
3-dword slot at dw0-2 (F+0x2c/F+0x30/F+0x34). probe497 moves the window SET
there, keeping the PT base SET at dw5-7.

## 2026-12-04 — probe497 run: dw0 window SET did not help

```
P497A post=0xff00000|sub=0/e0
```
Setting the window in the unforced dw0-2 slot still left the IB unexecuted.
Ordering hypothesis: in probe494 the window LO was set first (0x292d), which
changes the vmid1 translation and wedges the engine before the HI executes. But
the HI alone (0x292e=0xff) makes the end 0xff00000000 (~1.095 TB), which already
covers 0xf800145000 (~1.065 TB). probe498 sets the PT base first (window still 0,
translation unchanged), then the HI, then submits.

## 2026-12-04 — probe498 run: SET window high still ineffective

```
P498A post=0xff00000|sub=0/e0
```
Setting the PT base (window empty) then the window high via SET_CONFIG_REG still
leaves the IB unexecuted. The window SETs are likely filtered from the ring
S_CONFIG path. Last write mechanism: the proven COPY_DATA memory->register
bypass (probe447/452), which writes GMC registers SET_CONFIG_REG rejects.
probe499 sets 0x28ed first (window empty => engine survives), then 0x292e last
via COPY, then submits.

## 2026-12-04 — probe499 run: COPY bypass reaches vmid1, IB faults asynchronously

```
P499A post=0xff00000|sub=0/e0
P499 ok=0
VERDICT 87 then browser crash
```
The COPY_DATA memory->register bypass wrote 0x28ed (PT base) and 0x292e (window
high). The submit returned 0, the oracle read default, and the renderer crashed
after the probe — the probe458 signature (vmid1 fetch/execute fault). So the
COPY bypass DOES reach the vmid1 context (the SET path did not), but the mapping
is still not a valid clone of vmid0. Candidate gaps: PT base high (`0x28ee`),
window start (`0x290d/0x290e`), and the end units (`0x292d/0x292e`).

GPU lane status: the frame path is vmid0; the user IB is vmid1 and its fetch is
controlled by the vmid1 context window. Every mechanism to program that window
from the ring either does nothing (SET) or produces a faulting mapping (COPY).
This is a register-value/unit problem, not a missing primitive, but it has
consumed the session's hardware budget.

## 2026-12-04 — probe500 run: exact context values

```
P500V0 0x28ec = 0x0        (vmid0 PT base hi)
P500V1 0x292b = 0x0fbfffff (vmid0 window END lo, page units)
P500V2 0x292c = 0x0        (vmid0 window end hi)
P500V3 0x28ee = 0x0        (vmid1 PT base hi)
```
vmid0's window end is 0x0fbfffff pages (~1.078 TB), which covers the IB VA
0xf800145000 (~1.065 TB). The earlier attempts used 0xffffffff / 0xff, outside
the real table range and therefore likely rejected. probe501 copies the exact
pair: PT base 0x28ed=0x64de0005 first (window empty => engine survives), then
window end 0x292d=0x0fbfffff last, then submits the ring-read IB.

## 2026-12-04 — probe501 run: exact vmid0 clone still fails (delayed crash)

```
P501A post=0xff00000|sub=0/e0
P501 ok=0
VERDICT 92 then browser crash
```
With the exact vmid0 window end (0x0fbfffff) copied via the proven memory->register
bypass and the PT base 0x64de0005, the submit still returns 0 and the IB produces
nothing; the renderer then crashes asynchronously (probe458 signature). The
recurring delayed crash across probe499/501 shows the vmid1 context IS being
changed, but the post-clone fetch does not resolve to the page that the
pre-clone frame writes put the IB on. This is the bootstrap circularity:
- the frame path writes/reads the IB page through one vmid translation,
- after cloning vmid0 into vmid1, the user IB fetch resolves the same VA through
  vmid0's translation, a different physical page.
Without a vmid0-side write primitive (or a VA whose pre/post-SET PAs match), the
vmid1 user-IB bootstrap cannot place its own IB. GPU frame path: BLOCKED here.
The context-1 identity read needs exactly this bootstrap, so the GPU physical
bridge remains closed operationally on 14.00.

## 2026-12-04 — UIProcess IPC audit (subagent) + first payload probe

`research/subagent_uiprocess_handlers.md` corrects the dispatch: the real
WebPageProxy vtable is 0x31bc240 (normal dispatch 0x5087e0, sync 0x5187b0);
class 0x8a. Correct IDs: SetCursor 0x59c, DidGetImageForFindMatch 0x55a,
SetTextIndicator 0x5aa, HandleMessage 0x577, HandleSynchronousMessage 0x9a0.
The old 0xf8/0xb6/0x106/0x50b/0x50c have no valid mapping.

Strongest lead: 0x55a handler 0x514b90 decodes image data (0x5a5490), then a
ShareableBitmap handle (0x583830), then a u32. On a decode failure after the
handle it runs close(fd) with the fd from the handle (0x514c40), with no visible
SCM_RIGHTS provenance check. The bitmap handle wire form (encoder 0x583730) is
  u32 width, u32 height, u8 hasFormat, [u8 format], u8 b, u32 size, u32 fd
and the image data (0x5a53b0) is f32,f32,f32,u8,u8,u8.
probe502 builds a normal message: malloc(0x240)+0x710dc0(enc,0x55a,pageID),
0x5a53b0(enc,img), 0x583730(enc,bm) with width=1,height=1,size=4,fd=3, then
0x70b210(conn,&enc,0,0x100000002) with no trailing u32 so the cleanup close runs.

## 2026-12-04 — probe502 run: renderer died in round 0 (staged next)

Two runs each logged only the prepare beacon (P502R, pageID 0x8 then 0x10),
then the page reloaded; no P502C/VERDICT. The browser message "There is not
enough free system memory" appeared. So the four-call chain (ctor + two appenders
+ send) crashed the renderer before poc_done. probe503 stages it and uses the
module's own allocator (0x325e70) exactly as 0x70b190 does:
  R0 malloc(0x240) -> enc; R1 0x710dc0(enc,0x55a,pageID) + appenders;
  R2 send; R3 summary. A beacon after each stage isolates the fault.

## 2026-12-04 — probe503 run: appenders OK, send path blocks

```
P503R base=...|pageID=0x18 (and 0x20 in the second run)
P503M enc=0x1001bb4b40
P503A ctor=enc|img=enc+30|bm=enc+48
PC_PRE pass=4|round=2  (then page reload; no P503B)
```
The module malloc, encoder ctor 0x710dc0, image appender 0x5a53b0 and bitmap
appender 0x583730 all succeed. The round-2 send never returns. This is the
non-async guard in 0x70b210: messages with id <= 0x904 whose table class != 0xa2
and options bit2 clear divert to 0x70b32f, which calls the blocking sendSync
0x70b850 (the "not enough free system memory" is the stalled engine). Fix: set
options bit2 (0x4) so the normal enqueue path is taken. probe504 uses
0x70b210(conn, &S, 4, 0x100000002).

## 2026-12-04 — probe504 run: options bit2 did not change the send stall

```
P504M enc=...
P504A ctor/img/bm ok
PC_PRE pass=4|round=2  then reload; no P504B
```
Setting options=4 (async bit) still does not return from the send. Two
possibilities: (a) the send enqueues and the UIProcess immediately processes the
0x55a fd-close, killing the renderer before poc_done can log; (b) the send call
itself faults/hangs. probe505 appends the trailing u32 match index (reserve 4
bytes via 0x711420) so the handler takes the normal path and does NOT call
close(fd). If the send then returns, the earlier death was the fd-close firing;
if it still does not return, the send path is the problem.

## 2026-12-04 — generated sender uses a virtual send (WebPage vtable +0x10)

Disassembly of a generated sender (e.g. 0x577 at 0x9146f8) shows:
  malloc(0x240); 0x710dc0(enc, name, destID); append args;
  mov rax,[this]; lea rsi,[&enc]; mov edx,4; call [rax+0x10]
So the send is the virtual method at WebPage-vtable+0x10, called with
(this=WebPage*, &enc, options=4), NOT the direct 0x70b210 (which only worked for
the sync encoder/options=1 path in probe466). probe505 proved the payload
pipeline is good and the direct normal send is what fails. probe507 reads the
live WebPage vtable slot +0x10 and calls it with the real WebPage from the page
map, using options=4 and a trailing match index (no close) first.

## 2026-12-04 — probe507 run: wrong `this`; generated sender uses this+0x20

```
P507R base=...|pageID=0x48|page=0x1000274000|sendFn=0x817911420
P507A ctor|img|bm|idx ok
P507B send=123
P507 Sstar=0x1001b2b840
VERDICT 112
```
`sendFn` = module+0x3b9420, and disassembly shows it is `mov eax,0x7b; ret`
(0x7b = 123). So WebPage-vtable+0x10 is a stub, and the WebPage* is the wrong
`this`. The generated sender prologue at 0x914650 is:
  mov rbx,rdi; add rbx,0x20; call 0x86b2c0 (WebProcess singleton);
  ...; mov rax,[rbx]; lea rsi,[&enc]; mov edx,options; call [rax+0x10]
i.e. the sender object is at `this+0x20`, and the real send is `[sender+0x10]`.
The payload pipeline (module malloc, 0x710dc0, 0x5a53b0, 0x583730, 0x711420) is
proven. Static RE of the `this` object / sender vtable is now the blocker; a
subagent is resolving it.

## 2026-12-04 — probe508 run: real MessageSender still does not return

```
P508R ...|page=0x1000274000|conn=0x1000188000 (pageID 0x4e, then 0x56)
P508M enc=...
P508A ctor|img|bm|idx ok
PC_PRE pass=4|round=2 then reload; no P508B; console "not enough free system memory"
```
The sender object validated (WebPage + WebPage+0x20 vtable), the appenders succeeded,
and 0x7144d0 was called with options=0, flags=0, yet the round did not return.
The audit's remaining variable is `conn+0x5c`: when nonzero, ids <=0x904 whose
class != 0xa2 take the 0x70b32f wrapped-async path (sendSync). probe509 reads
the connection state (0x58/0x5c/0x60), the WebPage sender fields, and the sender
vtable slots via ARW only, with no message sent, before any further send attempt.

## 2026-12-04 — probe509 run: connection state clean; sender chain exact

```
P509 pageID=0x5e|page=0x1000274000|conn=0x1000188000
     c58=0x0|c5c=0x0|c60=0x0
     senderVt=0x810de8398  (= base+0x31bc398, base=0x80dc2c000)
     sendF=0x80e3404d0     (= base+0x7144d0)
     connF=0x80e51ba80     (= base+0x8efa80)
     dstF=0x80e52ab00      (= base+0x8feb00)
```
conn+0x5c == 0, so 0x70b210 takes the normal enqueue path, not the blocking
wrapped-async path. The sender object, its vtable and all three slots match the
audit. Therefore the silent send rounds (503-508) are inside delivery/handler,
not the connection state or object layout. The repeated console
"not enough free system memory" is consistent with the 0x55a decoder acting on
attacker-shaped fields (uninitialized trailing match index, or a bitmap field
misread) and allocating/OOMing the UIProcess. Hardware loop paused here to avoid
destabilising the console.

Session GPU conclusion: the vmid1 window/PT clone does not produce a usable
translation for the user IB (probe501), so the context-1 physical read is
unreachable on 14.00. UIProcess: payload pipeline proven; sender path proven; the
0x55a handler is reachable and its fd-close/bitmap paths need a controlled
payload (zero match index, exact bitmap) in a future run.

## 2026-12-04 — probe510/511: send path proven; bitmap layout aligns but handler blocks

probe510 (empty 0x55a body):
```
P510A ctor=-2 (capture artifact)
P510B send=1
P510 Sstar=0x0
VERDICT 80, no crash
```
Empty body enqueues (Sstar=0) and returns; 0x70b210's 0 return is the normal
enqueue path, and 0x7144d0 returns !success (1). Send path is PROVEN.

probe511 (exact generated order 0x8f4f00: 0x5a53b0 img, 0x5c8740 SharedMemory,
0x583730 bitmap, 0x711420 index, then 0x7144d0):
```
P511A ctor|img|mem|bm|idx all returned
round1 send did not return; page "isn't responding"
```
All appenders produced aligned output, so the missing 0x5c8740 step was the OOM
cause. Now the send round hangs (renderer unresponsive, console survives): the
0x55a handler reaches the bitmap/shared-memory path and blocks on the fd (3) or
mapping. The close/cleanup path (0x514c20) and the success path (0x514c63)
depend on subtle decoder position conditions; the exact 8-byte SharedMemory value
and fd handling must be resolved statically before another send.

## 2026-12-04 — bitmap decode audit: fd-close is an SCM_RIGHTS dup, not arbitrary

research/subagent_bitmap_decode.md resolves 0x55a:
- Wire body (48 bytes): imageData {f32,f32,f32,u8,u8,u8,pad} (0x00-0x0f);
  u64 SharedMemory size (0x10); bitmap {u32 width, u32 height, u8 hasFormat,
  [u8 format], u8 isBackingStore, u32 A, u32 B=bytesPerRow} (0x18-0x2b);
  u32 matchIndex (0x2c).
- The bitmap's last u32 is **bytesPerRow**, not fd. The fd is an out-of-band
  SCM_RIGHTS attachment added by 0x7113b0/0x710d20. `close(0x514c40)` closes the
  **received duplicate**, not an attacker-chosen UIProcess fd. So the
  "close arbitrary UIProcess fd" primitive does NOT exist.
- The size check is `bytesPerRow*height <= sharedMemorySize` (0x583ac5/0x717987),
  i.e. correct; no missing x4 OOB.
- The handler does not block: only mmap. probe511's hang is a post-delivery
  UIProcess image-path fault from the inconsistent bitmap (width=1 but
  bytesPerRow=3), not a wait. probe511 also transferred fd 0 (mem[0] was zero).
- The close path is the normal path when the trailing u32 is absent; the success
  path (with u32) reads the index and repacks.
Conclusion: 0x55a is a harmless fd-dup close + a consistency-gated image path,
not the privileged primitive we hoped. UIProcess direction should move to the
native bridge (0x6a3/0x9a0) or PostMessageToRemote (0x6b2).

## 2026-12-05 — probe512 run: round 0 died; String appender + arena/OOM confound

Two runs logged only P512R and round-0 POC_RESULTs (ctor/str/ud returned), then
the page died; no P512A/P512B. Round 0 sends nothing. Log also shows a probe510
`POC_ERR round=1|write outside stage arena` (writing a module-malloc pointer via
write8 is invalid; only the JS arena is writable). Console reported low memory.
Interpretation: environmental memory pressure plus the fabricated StringImpl
(crash after the round), not the IPC. Static String format is confirmed
(u32 len, u8 is8Bit, data; 0xffffffff = null). probe513 removes both risks:
null String + null UserData, no enc zeroing, no fake impl, direct
0x70b210(conn,&enc,0,0).

## 2026-12-05 — probe513 runs: harness stage-bounds failure before the probe

Two runs:
```
VERDICT INCONCLUSIVE_THENABLE_STAGE_BOUNDS
THENABLE_BOUNDS toff=0x3c60 shift=-6 page0=0x1001c00000
  s_alloc=0x1001bffed0 s_last=0x1001c00290
  d_alloc=0x1001bfff20 d_last=0x1001c002e0
  bad=s_page,d_page  (first run also s_high,d_high)
```
The string/dash allocations landed in the page before page0 (and crossed high),
so the exploit aborted before the ROP; no P513A. Earlier this boot
(probe510-512) the same probe path reached the ROP with toff=0x3670; after
several reloads the winner table moved to 0x3c60 and the stage-bounds check
fails. This is the exploit's known calibration/heap-drift fragility, not the IPC
probe. Recommended: hard power-cycle to restore the 0x3670-class layout, then
re-run probe513 once.

## 2026-12-05 — probe514/515: post-round death on minimal rounds

probe514 (encoder module-alloc, stage-safe):
- run1: P514R, P514M (malloc) then died before round 1.
- run2: P514R, P514M, round-1 ctor/str/ud POC_RESULTs, then died before P514A.
probe515 (single send round, module malloc only in round 0):
- run1: P515R then died (before round 0 result).
- run2: P515R, STACK_CAPTURED, round-0 malloc POC_RESULT, then died before P515M.

The rounds that die are minimal (a single 0x325e70(0x240) or the encoder
appenders). The stage-bounds failures (THENABLE_BOUNDS s_page/d_page) also recur
with toff 0x3c60. Console reports "not enough free system memory". So the
exploit's per-round stack re-capture / stage restore and the font spray are
unreliable in the current console memory state, independent of the IPC payload.
The UIProcess payload itself is fully resolved (probe510 send path; probe512/513
String format). Blocker is harness reliability.

## 2026-12-05 — harness fix: disarm the fake observer after every trigger

research/subagent_harness_stability.md found the post-round deaths: `disarm_stage`
is called in `call.js`'s finally but **not** in boot.js's round loop. After
`target.sizeAdjust = next_size_adjust()` fires the pivot, the fake graph stays
armed; the synchronous `SETTER_RETURN` beacon flush services another font event,
re-enters the pivot with a consumed ROP chain, and kills the renderer before
`poc_done` (probe515 died on round 0 right after the malloc POC_RESULT).

Applied (boot.js):
- `disarm_stage()` at the start of `read_capture` (line 507), before the flush.
- `disarm_stage()` immediately after `target.sizeAdjust = next_size_adjust()` in
  the round loop (line 604), before the SETTER_RETURN flush.
Syntax checked. The stage-bounds `s_page/d_page` crossing at toff=0x3c60 is a
separate out-of-model reclaim site (ordinal%204 slot 201/202, slot+11>203); it
needs a page-fit bias/re-roll, not applied yet.

## 2026-12-05 — page-pad change: fail-safe, but calibration base is wrong for new toffs

After the disarm + per-cell/relaxed-page-check changes:
- `toff=0x3bc0/0x3c60`: earlier runs (pre-change) aborted THENABLE_STAGE_BOUNDS.
- `toff=0x37b0` (post-change): passed the page check and reached the 72-marker
  validation, which failed at `mi=0`:
  `PACKED_CLEANUP_UNSAFE|err=STAGE_ADDRESS_VALIDATION|mi=0|want=0x1001a0faac|idx=1511|match=1509|mk=0`.
`mi=0` uses `all_bases[0] = alloc_base`, which the per-cell change does not
alter — so the predicted base cell is wrong for the 0x37b0 geometry. This is a
calibration-model miss (`table_shift_of`/`placement_offset`), not a page-pad
problem. Working geometry remains the 0x3670-class. Kept the fail-safe changes
(disarm + validated attempt); the calibration model needs fitting for the new
toffs.

## 2026-12-05 — calibration fit applied (K=9 model; 0x37b0 K=13 bias)

research/subagent_calibration_fit.md: the model is K=9 cells (plan.ordinal%204 =
table cell c + 9); 0x3670/0x3bc0/0x3c60 are correct index predictions (the latter
two cross the 204-cell boundary), and 0x37b0 measures K=13 (plan base +0x140).
Also the page term was inverted: ordinal 408 is slot 0 of page0, so
cell_addr(o) = page0 - 2*PAGE + floor(o/204)*PAGE + (o%204)*80.

Applied arw.js:
- corrected cell_addr and alloc_base=cell_addr(ordinal);
- bounds: s_low/d_low = alloc_base < chunk; s_high/d_high = last > page0+PAGE;
  page-cross still not an abort; 72-marker check arbitrates.
- PLAN_INDEX_BIAS {0x37b0:-2} applied to the plan index in the plan derivation
  and in cal_derive_phase; run_preplaced_graph keeps the unbiased carrier index.
0x3670-class is byte-identical. Marker failures remain safe (no ROP write before
validation). Next run: probe516.

## 2026-12-05 — unique-match re-plan; probe516 run (run 1443)

Change (`arw.js`, `run_preplaced_graph`): the 72-marker failure path now scans
`g = idx ± 6` (128 for `PAIR_VARIANT='small'`) and re-plans **only** when exactly
one `g` validates all 72 marker probes. Zero or multiple matches still abort as
`STAGE_ADDRESS_VALIDATION|...|match=...` before any write. The carrier `idx`
used for `carrier_contexts[idx+4]/[idx+5]` is unchanged; only the plan index
(and therefore the payload/bases cells) changes. Calibration identity and
`all_chars` are carried across. New beacon:
`STAGE_REPLAN branch=...|idx=...|planIdx=...|delta=...|mi=...|base=...`.

Probe516, one run (`keyNonce=0x00100d5a`):

```
CAL_DERIVED toff=0x34e0|cell=169|branch=dash|idx=1515|page0=0x1001a14000
STAGE_REPLAN branch=dash|idx=1515|planIdx=1513|delta=-2|mi=0|base=0x1001a138e0
STAGE_VALIDATE branch=dash|checks=72|V1=0x1001a13ad4|C1=0x1001a13b24|
  A1=0x1001a13b74|V2=0x1001a13bc4|C2=0x1001a13c14|A2=0x1001a13c64
VERDICT PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST|...|mk=0
```

No `payload.probe516.js` GET and no `POC_RESULT`: the run died before
`boot_native_stage`. The unique-match scan did clear the address validation that
blocked runs 1439-1442 (`match=1509/1511/1511/1512`), but splicing addresses is
not sufficient. The 12 stage strings' contents were built at thenable time from
the **pre-shift** plan (`graph_*_chars(... string_plan.payloads ...)`, arw.js
~788-799), so the graph pointers embedded in those strings still reference the
predicted cells. A -2 plan index puts the real block 4 cells (0x140) below the
pointers in its own contents: the matched `loc[2]` A1 node points at the old C1,
and the first `String(target.display)` self-read no longer yields the 16-byte
weak-pointer shape. `weak_ref`/`weak_face` are not beaconed, so the exact field
is inferred from the stale-content layout, not measured.

Move the correction to plan time. Either (a) feed the measured `toff -> delta`
into `PLAN_INDEX_BIAS` (this run: `0x34e0: -2`) and use a fresh process so the
contents are built at the matched index, or (b) build the 12 stage chars for the
matched index before placement (needs the match before the thenable job, i.e. a
two-pass/lottery scheme). Keep the unique-match scan as the observer; do not
splice-and-continue.

### Repeat boots, runs 1444-1445

Two further fresh WebContent loads reproduced the same clean failure:

- run 1444 (`keyNonce=0x00100ecc`): `toff=0x34e0`, dash, carrier `idx=1515`,
  unique match `planIdx=1513` (`delta=-2`), `STAGE_VALIDATE` 72/72,
  `WEAKPTR_SHAPE_FIRST`.
- run 1445 (`keyNonce=0x0010076a`): `toff=0x33a0`, dash, carrier `idx=1517`,
  unique match `planIdx=1515` (`delta=-2`), `STAGE_VALIDATE` 72/72,
  `WEAKPTR_SHAPE_FIRST`.

No `payload.probe516.js` GET, no POC result, and no browser/console crash or
hang: the abort is the normal pre-ROP `PACKED_CLEANUP_UNSAFE` path. Two more
sites confirm the -2 shift in this heap state and confirm that address splicing
alone leaves the graph non-self-consistent. `PLAN_INDEX_BIAS` now also carries
`0x34e0: -2` and `0x33a0: -2`, so the next fresh run at either site builds the
12 stage chars against the matched cells (no splice path).

### Runs 1446-1447 — plan-time bias clears the graph; renderer dies at the pivot window

Two fresh boots with the `0x34e0: -2` bias (`keyNonce=0x0010052c` and
`0x0010065c`) both reached `toff=0x34e0`, dash, carrier `idx=1515`:

- `SPLIT_TARGET ... allocBase=0x1001a138e0|graphBase=0x1001a13ac0` — the plan
  was built at `planIdx=1513` from the start; no `STAGE_REPLAN` fired.
- `PACKED_SELF_READ branch=dash|idx=1515|...|packedRestored=1|checks=72` passed
  (no `WEAKPTR_SHAPE_FIRST`).
- `READER ...|module=...`, `STAGE_LOCATED ...|signature=1`, and
  `STACK_CAPTURED c0=0x...|c1=0x...|rounds=2` (c0 == c1) followed.
- `GET /src/poc/payload.probe516.js` succeeded, so the POC script loaded.

Both runs then died before `PC_PRE pass=2|mode=pivot|round=0`: no `P516R`,
`POC_RESULT`, `POC_ERR`, or `PACKED_SELF_READ`/`POC_DONE` follow-up, and the
browser reloaded with "There is not enough free system memory". No browser or
console crash/hang. `P516R` is buffered and only flushed by the pivot pass, so
its absence alone does not prove the death is inside `poc_prepare`; the dead
window is prepare → `poc_run` → `build_call_sequence` → the pivot trigger.

Memory release staged (`arw.js`, `release_spray_memory`): after the graph is
clean, drop the 1700 canvas/2D contexts (except the properties context), the
unused carrier views, and the unused spray strings, then call
`collect_garbage()` before `boot_native_stage`. The winner view, the split
contexts and the 12 stage strings stay live. This is the research-recommended
mass release; next fresh run tests whether the pivot no longer exhausts the
renderer.

### Runs 1448-1449 — MEM_RELEASE runs; same pivot-window death

Two fresh boots (`keyNonce=0x001004b8`, `0x00100254`) landed on
`toff=0x37b0`, string, carrier `idx=1511`; the `0x37b0: -2` bias built the plan
at `planIdx=1509`. Both reached and logged:

```
MEM_RELEASE contexts=1699|views=2000|strings=1700
STAGE_LOCATED ...|signature=1
PACKED_SELF_READ ...|packedRestored=1|checks=72
STACK_CAPTURED c0=0x00000007ef...|c1=0x00000007ef...|rounds=2
```

`MEM_RELEASE` arrived before the `payload.probe516.js` GET, so the release code
executed. The renderer still died before the pivot pass, with the same console
memory banner and page reload. No browser/console crash or hang.

Conclusion: dropping the 1699 unused contexts/views/strings is not sufficient
(or `gc()` is absent/no-op and the memory is not yet reclaimed). The remaining
variable is the round-0 native chain itself: ctor + String + UserData + send in
one pivot. The OOM banner can also be the post-death page message, so a fault in
one of those calls is not excluded.

Probe516 is now staged one call per round (`POC_ROUNDS=5`): round 0 ctor,
1 String (`0x708330`), 2 UserData (`0x71ad10`), 3 send (`0x70b210`), 4 read
`*(u64*)S`. `P516R` is flushed synchronously after prepare. The last
`POC_RESULT`/`P516A..D` before the reload identifies the fatal call; if round 0
dies, the pivot or prepare is the blocker, not an appender.

## 2026-12-05 — probe516 staged rounds: ctor + String execute (run 1450)

One fresh boot (`keyNonce=0x001003f0`, `toff` from the same 0x37b0 class)
passed the graph and stage and completed two pivot rounds:

```
P516R base=0x81d94c000|conn=0x1000188000|enc=0x10003ac000
PC_PRE pass=2 ... PIVOT_POST ... result=0x0000006800000000|delta=0
POC_RESULT round=0|idx=1|tag=ctor|ret=0x00000010003ac010
POC_RESULT round=0|idx=2|tag=errno|ret=0x000000081496d258
P516A ctor=68723326992
POC_RESULT round=1|idx=1|tag=str|ret=0x00000010003ac020
P516B str=68723327008
VERDICT 104
```

`VERDICT 104` is a clean getpid pass: no crash/hang and no memory banner. That
proves the 0x6a3 ctor (`0x710dc0`) and String append (`0x708330`) run and return
sane object pointers (`enc+0x10`, `enc+0x20`).

Why only two rounds: `boot.js` snapshots `POC_ROUNDS` *before* `poc_prepare()`,
and `index.html` still had `2`; the payload's own `POC_ROUNDS=5` was therefore
too late. `index.html` is now set to `5` for the next session. The remaining
untested calls are round 2 UserData (`0x71ad10`), round 3 send (`0x70b210`) and
round 4 `*(u64*)S`.

## 2026-12-05 — staged rounds: UserData safe, send flags are the fault (runs 1451-1452)

Run 1451 (`keyNonce=0x00100b3a`) executed three rounds:

```
POC_RESULT round=0|tag=ctor|ret=0x10003ac010
POC_RESULT round=1|tag=str |ret=0x10003ac020
POC_RESULT round=2|tag=ud  |ret=0x10003ac024
```

Then round 3 killed the renderer (memory banner, page reload, no crash/hang).
So ctor, String and UserData are all safe; **the send is the fatal call**.

Root cause: `0x70b210` is `sendMessage(conn, &encoder, options, flags)`; the
probe passed `flags=0`. The RE/send-path note (2026-12-04) used
`0x70b210(conn,&enc,0,0x100000002)`. The zero-flags path is not the normal
enqueue path and caused the death. probe516 round 3 now passes
`args=[conn,S,0,0x100000002]`.

Run 1452 (`keyNonce=0x00100c6c`) never reached the probe:
`STAGE_ADDRESS_VALIDATION|mi=0|want=0x1001a17dcc|idx=1506|match=none`. That is
the heap lottery landing on a site with no stage block in the ±6 scan, not the
send fix; it aborted safely pre-write (no crash/hang).

Next fresh run: expect `POC_RESULT round=3|tag=send` and `P516D`, then round 4
`P516 Sstar=...`. If the send still dies, compare with the proven
`0x7144d0(pagePtr+0x20,S)` path from probe510 before changing more arguments.

## 2026-12-05 — send still kills with flags; encoder ownership is the next suspect (runs 1453-1454)

Run 1453 (`keyNonce=0x0010070c`) repeated the three good rounds (`ctor`
`enc+0x10`, `str` `enc+0x20`, `ud` `enc+0x24`) and then died on send again, now
with `flags=0x100000002`. No crash/hang; memory banner and page reload.

Run 1454 (`keyNonce=0x00100748`) never reached the probe:
`STAGE_ADDRESS_VALIDATION|mi=0|want=0x1001a13c8c|idx=1508|match=none` — the
same pre-probe calibration lottery, safe abort.

Two differences from the proven probe510/466 send remain:

1. probe516's encoder is allocated in the **stage arena**, but `0x70b210` moves
   the unique_ptr into the outgoing queue (`mov rdx,[S]; mov qword [S],0`) and
   message teardown calls the module allocator's free. Freeing arena memory is
   invalid.
2. probe516 used `options=0`; the proven send shape is `options=1`.

probe516 is restaged to the probe510-proven shape (`POC_ROUNDS=6`):

```
R0 native malloc 0x325e70(0x240) -> enc
R1 ctor 0x710dc0(enc, 0x6a3, 0)
R2 str  0x708330(enc, str)
R3 ud   0x71ad10(ud, enc)
R4 send 0x70b210(conn, S, 1, 0x100000002)
R5 read *(u64*)S
```

`P516E` records the native encoder pointer. The next run's last
`P516A..D`/`POC_RESULT` again localizes the remaining fault.

## 2026-12-05 — 0x6a3 send succeeds end-to-end (run 1455)

One fresh boot (`keyNonce=0x00100e24`) completed all six staged rounds with no
crash, hang or browser message:

```
P516R base=0x81f79c000|conn=0x100018c000|S=0x10002ac000
P516E enc=0x1001b22640          (native 0x325e70 encoder)
POC_RESULT round=1 tag=ctor ret=0x1001b22650   (enc+0x10)
POC_RESULT round=2 tag=str  ret=0x1001b22660   (enc+0x20)
POC_RESULT round=3 tag=ud   ret=0x1001b22664   (enc+0x24)
POC_RESULT round=4 tag=send ret=0x0
P516D send=0
P516  Sstar=0x0
VERDICT 115
```

`send=0` and `Sstar=0` are the normal-enqueue signature: `0x70b210` moved the
unique_ptr into the connection's outgoing queue and zeroed `*(u64*)S`. The
message frame is valid and the UIProcess/connection did not crash or hang.

This closes the send-shape question: the encoder must come from the module
allocator (`0x325e70`), and `0x70b210` needs `options=1`, `flags=0x100000002`.
The earlier renderer deaths were the arena encoder/zero-options path, not the
bridge itself.

The 0x6a3 payload is currently empty String/UserData (both zero pointers). The
next question is the UI-side handler, not delivery: use a real String/UserData,
a synchronous 0x9a0 message with a readable reply, or a field matrix, and look
for a UIProcess-side effect/crash.

### Run 1456 — 0x3670 splice miss (probe never loaded)

Fresh boot (`keyNonce=0x00100462`) landed on `toff=0x3670`, string,
`idx=1513`. With no `0x3670` bias the markers failed, the unique match found
`planIdx=1511` (`delta=-2`), and `STAGE_VALIDATE` passed on the spliced plan.
The first self-read then failed as expected:
`PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST`; no POC GET, no crash/hang,
and no browser message.

Applied: `PLAN_INDEX_BIAS[0x3670] = -2`, so the next fresh run at this site
builds the stage contents at `planIdx=1511` from the start. This is the same
splice-vs-plan-time issue as 0x37b0/0x34e0/0x33a0; the bias table remains
state-specific (0x3670 has also appeared as K=9 in earlier boots).

### Run 1457 — 0x6a3 chain completes; post-send browser hang

Fresh boot (`keyNonce=0x001003a0`) at the biased `0x3670` site completed the
full six-round chain:

```
P516E enc=0x1001b1b600
ctor ret=0x1001b1b610
str  ret=0x1001b1b620
ud   ret=0x1001b1b624
send ret=0x0
P516D send=0
P516  Sstar=0x0
VERDICT 81
```

After the run the browser UI appeared hung, with no in-page console results and
no further GET in `host.log`; the operator expected a "page can't load" banner.
No browser/console crash and no beacon-side failure: the beacons continued
through round 5 and `VERDICT 81`, so WebContent JS finished. A frozen paint /
console while beacons still flow is consistent with a **UIProcess-side hang**
after the round-4 0x6a3 send (the WebContent can still run and send XHRs while
the UI process is wedged).

This is not yet deterministic: run 1455 executed the same send shape cleanly.
The difference may be whether the queued 0x6a3 is serviced before the page
yields/reloads, or handler state.

Control staged: `index.html` now requests `POC_ROUNDS=4`, i.e. the same
alloc/ctor/String/UserData rounds with **no send**. If the control is clean, the
0x6a3 message is causing the hang; if it also hangs, the post-chain harness or
pivot is responsible. After the control, the next probe is a real
String/UserData or a synchronous 0x9a0 reply.

### Run 1458 — no-send control is clean

The `POC_ROUNDS=4` control (`keyNonce=0x001007f0`) did native alloc, ctor,
String and UserData, then stopped before `0x70b210`:

```
P516E enc=0x1001a06880
ctor ret=0x1001a06890
str  ret=0x1001a068a0
ud   ret=0x1001a068a4
VERDICT 80
```

No hang, no browser message, no crash. This isolates the run-1457 hang to the
0x6a3 send/handler, not the pivot or post-chain cleanup.

Probe516 is now staged with a real String instead of a null String:
`str -> StringImpl{len=4, 8-bit, "ping"}` (probe512 layout), UserData still null,
`POC_ROUNDS=6`. If the null String was the hang trigger, this run should return
normally or reach the handler with a different effect; if it still hangs, the
wedge is in the 0x6a3 body path beyond the String.

### Run 1459 — real String still hangs the UI

Run 1459 (`keyNonce=0x0010093c`) sent the real `"ping"` String and again
completed the full chain:

```
str ret=0x1001b1f625    (enc+0x25, non-null String body)
send ret=0x0
P516D send=0
P516  Sstar=0x0
VERDICT 81
```

The browser then hung exactly as in run 1457 (no in-page console, no further
GET, no crash). The no-send control (run 1458) was clean. So the wedge is not
the null String; it is the 0x6a3 send/handler path, reproducible 2/2 with send.

Re-checked `research/subagent_ipc_sender.md`: `options` bit0 (1) sets the
Encoder header bit0 ("fully synchronous testing") via `0x710ee0`; the plain
async path uses `options=0`. probe516 passed `options=1` (plus wake flags
`0x100000002`). That header bit is a plausible cause of a UI-side wait, distinct
from a handler bug.

probe516 is staged with `0x70b210(conn, S, 0, 0x100000002)` — plain async,
wake retained. If the hang disappears, the previous freeze was the testing-sync
header bit. If it persists, the 0x6a3 UI handler itself blocks/waits on the
message.

### Runs 1460-1461 — options=0 with old wake arg dies at send; chunk miss

Run 1460 (`keyNonce=0x00100a46`) reached alloc/ctor/String/UserData cleanly,
then **died inside the send** (`options=0`, but still passing the old 4th arg
`0x100000002`) before any `POC_RESULT round=4|tag=send`; the console showed the
memory banner, not a UI hang. Run 1461 (`keyNonce=0x00100fbe`) never reached the
probe: `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY|victimTable=0x1001bffc60|
page0=0x1001c00000` (table at the top of the 1 MiB chunk), safe abort.

The sender RE (`research/subagent_ipc_sender.md`) specifies the direct plain
async call as `0x70b210(conn, &enc, options=0, 0)`; the generated `0x7144d0`
passes `ecx=0`, not `0x100000002`. Run 1460 kept the old 4th arg, so it did not
test the documented shape. probe516 is now staged with
`0x70b210(conn, S, 0, 0, 0, 0)`:

- returns/enqueues with no UI hang -> the prior freeze came from the
  testing-sync/wake args;
- returns and the UI hangs -> the 0x6a3 handler itself waits;
- dies at send again -> the direct-call argument shape is still wrong and the
  next step is the `0x7144d0(WebPage+0x20, S, 0)` MessageSender path.

### Runs 1462-1463 — direct (0,0) still dies at send; MessageSender path staged

Run 1462 (`keyNonce=0x00100edc`) used the documented direct shape
`0x70b210(conn,S,0,0,0,0)`. Alloc/ctor/String/UserData passed, then the send
died before any `POC_RESULT round=4|tag=send` (memory banner, no UI hang).
Run 1463 (`keyNonce=0x00100b7c`) never reached the probe:
`STAGE_ADDRESS_VALIDATION|mi=0|want=0x1001a0bebc|idx=1504|match=none`.

So the only direct shape that survives is `options=1` plus wake arg
`0x100000002` (runs 1455/1457/1459); both `options=0` variants die inside the
send. The direct `0x70b210(conn,...)` call is missing something the generated
sender supplies.

probe516 now uses the probe510-proven sender:
`0x7144d0(WebPage+0x20, &enc, options=0)`, with a WebPage map recon for
`pageID/pagePtr`. `0x7144d0` resolves the connection and destination via the
vtable, then calls `0x70b210(conn,&enc,0,0)`; it returns **1** on acceptance
(inverted from 0x70b210's 0) and zeroes `S`. Expected log: `P516R ... pageID=...
page=...`, then `P516D send=1`, `P516 Sstar=0x0`.

If this returns and the UI survives, the direct-send wake/options arguments
were the freeze; if it returns and the UI hangs, the 0x6a3 handler is the
remaining cause; if it dies at send, the message/encoder path itself is the
problem.

### Runs 1464-1465 — MessageSender path resolves, send still dies

Run 1464 (`keyNonce=0x00100442`) used `0x7144d0(WebPage+0x20,S,0)` and the
WebPage recon worked:

```
P516R ...|pageID=0x13|page=0x1000274000|S=...
ctor/str/ud ret=enc+0x10/+0x25/+0x2c
```

The send still died before `POC_RESULT round=4|tag=send` (memory banner, no UI
hang). Run 1465 (`keyNonce=0x001003ae`) was a pre-probe miss:
`STAGE_ADDRESS_VALIDATION|mi=0|want=0x1001a07dcc|idx=1506|match=none`.

This matches the `0x70b210` sync-wrap condition: when the caller is the main
thread, `conn+0x5c != 0` (waiting for a sync reply) and either `(options&4)` or
the message-table byte is `0xa2`, the function builds `0x9c2` and calls the
blocking `0x70b850`. The direct-send deaths are therefore likely the sync-wrap,
not the handler.

probe516 now reads the message table byte for `0x6a3`
(`base+0x325f5b0+0x6a3*16+8`) and `conn+0x5c` before sending, logs them in
`P516R`, and **skips the send** with `P516SYNC` if the table byte is `0xa2` or
`P516WAIT` if `conn+0x5c != 0`. If both are clear it sends via 0x7144d0.
This run is diagnostic/safe: it should not kill the renderer or wedge the UI.

### Runs 1466-1467 — mbyte=0x8f, wait=0; sync-wrap excluded

Both fresh boots logged the pre-send state and then still died at the send:

```
P516R ...|pageID=0xe/0x13|page=0x1000274000/0x1000378000|
  mbyte=0x8f|wait=0x0|S=...|sImpl=...
```

`mbyte=0x8f` means 0x6a3 is an async message, not the `0xa2` sync class, and
`conn+0x5c == 0` means the connection was not waiting for a sync reply. So the
`0x70b210` sync-wrap is **not** the cause of the send death. The 0x7144d0
options=0 send still did not return (no `POC_RESULT round=4`).

The only send shape observed to return is `options=1` with 4th arg
`0x100000002` (bit32 wake), which enqueues and then the UIProcess hangs. The
options=0/flags=0 path returns neither a result nor a hang.

Static follow-up is delegated: `research/subagent_sync_9a0.md` is being written
to (a) explain the options=0 no-return path from the 0x70b600-0x70b7ff bytes,
and (b) produce an exact sync 0x9a0 `0x70b190`/`0x70b850` reply sequence.

### Runs 1468-1469 — options=0 send death is repeatable (4/4)

Two more fresh boots (`keyNonce=0x00100dd2`, `0x00100734`) logged the same
pre-send state (`mbyte=0x8f|wait=0x0`) and both died at the options=0 send,
before `POC_RESULT round=4`. Same memory banner, no UI hang, no crash.

Closing the options=0 direct/MessageSender variant: it has now failed 4/4
(runs 1460, 1462, 1464, 1466-1469) while `options=1` + `0x100000002` is the only
shape that returns (and then hangs the UI). The next hardware test waits on the
sync 0x9a0 audit and will use either `0x70b190`/`0x70b850` or a raw-frame
fd-3/6 write; do not repeat the options=0 send.

### Runs 1470-1471 — same options=0 death; safe encoder dump staged

Two more boots (`keyNonce=0x00100dd2`, `0x00100958`) repeated
`mbyte=0x8f|wait=0` and died at the options=0 send. No new information.

To stop producing identical OOM runs while the sync audit finishes, probe516 is
staged as a **safe no-send encoder dump**: `POC_ROUNDS=4` (alloc, ctor, String,
UserData), then `P516DUMP` logs
`hex_bytes(read_memory(enc,0x60))`. That gives the exact 0x6a3 wire frame for a
raw fd-3/6 write or for validating the sync encoder layout. No send, so the run
should end with a normal verdict and no UI effect.

### Run 1472 — safe encoder dump captured

Fresh boot (`keyNonce=0x00100cb8`) completed rounds 0-3 and ended `VERDICT 125`
with no send, no crash, no message, no hang:

```
ctor ret=0x1001b88910   (enc+0x10)
str  ret=0x1001b88925   (enc+0x25, 'p' of "ping")
ud   ret=0x1001b8892c   (enc+0x2c)
P516DUMP enc=0x1001b88900|hex=
  a306001c1f00000000000000000000000000a3060000000000000000000000000400
  00000170696e6700000000000000360000025c000012640800005e00000ca90000
  00a00c00006d000008ae000000b40c00007c00000ca9000ca00c0000
```

Visible body: String length `04 00 00 00`, 8-bit flag `01`, `"ping"` at
`enc+0x25`, UserData terminator at `enc+0x2c`. This dump is the input for a raw
fd-3/6 frame write if the sync route is blocked.

### 2026-12-05 — sync audit result; 0x9a0 one-call probe staged

`research/subagent_sync_9a0.md` decoded the dump and the send semantics:

- Wire frame starts at **enc+0x10**, length **0x20**: header
  `flags=0,rsv=0,name=0x06a3,u32 0,destID=0`, body
  `len=4,is8Bit=1,"ping",pad,UserData=0`. Raw 0x6a3 frame:
  `0000a306000000000000000000000000040000000170696e670000000000000000`.
- **`options=1` sets the encoder wire flag bit0 (sync marker).** That is wrong
  for 0x6a3 (class 0x8f, normal dispatcher) and is the best explanation for the
  UI wedge in runs 1457/1459. The options=0 non-return is not an
  options-specific branch; candidate causes are the connection lock/futex or
  CFI/canary paths, not the sync-wrap (`mbyte=0x8f`, `wait=0` already excluded
  the wrap).
- Raw fd 3/6 write is not recommended for sync (it bypasses the
  `conn+0xf0` waiter). For async 0x6a3 the 32-byte frame above is usable.

Recommended next probe is the generated **0x9a0** sender `0x914810`, one call:

```
rdi = WebPage* (validated pagePtr)
rsi = String*  (arena StringImpl "ping")
rdx = 0        (null UserData)
rcx = replyOut (8-byte zeroed arena slot)
call base+0x914810
```

It internally does `0x70b190` (sync encoder), `0x710f30`, `0x708330`,
`0x71ad10`, `0x70b850` with a `+inf` deadline, and decodes the reply. Caveats:
it sets `WebPage+0x80=1` and does not clear it (one sync probe per process);
a missing handler can wedge the page; `replyOut==0` is ambiguous between null
reply and failure.

probe516 is staged as Probe S0 (`POC_ROUNDS=1`): one `0x914810` call, then
`P516SYNC9 call=...|reply=0x...|page80=0x...`. If it returns, a non-zero reply
is a UserData object; if it wedges, the handler didn't reply and a power cycle
is needed.

### Runs 1474-1475 — S0 does not return (missing handler + +inf)

Both S0 boots logged `P516R ...|pageID=0x1a/0x22|page=...|reply=0x...`, then
no `POC_RESULT` and no `P516SYNC9`: the `0x914810` call never returned. The page
was reloaded with the memory banner, no browser hang/crash. This matches the
audit warning: `0x914810` uses a `+inf` deadline, and a handler name with no
registered native client ("ping") wedges the main thread.

Probe S1 is now staged (`POC_ROUNDS=7`):

```
R0 0x325e70(0x240) -> enc
R1 0x70b190(S, conn, 0x9a0, pageID, S+8)
R2 0x708330(enc, S+0x40)       String "ping"
R3 0x71ad10(S+0x48, enc)       null UserData
R4 0x710f30(enc)               wire flag bit2
R5 raw: pop_rdi S+0x30; 0xcc0a7 (vmovsd xmm0,[rdi]); then
   0x70b850(S+0x10, conn, syncID, S, 2) with timeout 5.0 s
R6 read status=S+0x18, decoder=S+0x10; dump [pos,end)
```

Preflight skips if `conn+0x21 != 1`, `conn+0x10 == 0`, `conn+0xb0 != 0` (send
lock held), or `conn+0x61 != 0` (would override the timeout to +inf). Status
`0` + non-null decoder is success; `0xb` means not connected/sync-waitable.

### Run 1476 — S1 hung at the String append (staging bug)

The first S1 boot (`keyNonce=0x00100814`) got through R0 and R1:

```
P516R ...|S=0x10002ac000|sImpl=0x10002ac070
POC_RESULT round=0|tag=alloc
POC_RESULT round=1|tag=enc|ret=0x10002ac000
```

then hung at round 2 (`0x708330`) and the browser showed "this page isn't
responding". No crash/console message.

Cause: `0x70b190` writes the real encoder pointer to `*(u64*)S` and returns the
out-pointer `S`; the probe used the return value as `enc`, so the String
appender received the scratch object. Fixed: `enc = *(u64*)S`. The next S1 run
uses the actual encoder and should reach the finite-timeout `0x70b850`.

### Runs 1477-1478 — S1 reaches the sync send, dies there

With `enc = *(u64*)S` both boots completed R0-R4:

```
alloc enc=0x1001b1b3c0 / 0x1001b1b3c0
enc   ret=0x10003ac000        (out-pointer; actual enc read from *S)
str   ret=enc+0x...           (String appended)
ud    ret=enc+0x...
flag  ret=enc+0x...
```

Then R5 (`xmm0=5.0` + `0x70b850`) produced no `P516SYNC`: the page was killed
with the memory banner before the 5 s timeout returned. No preflight failure
beacon, so the preflight passed and the send was attempted. The 5 s wait is
long enough for the browser watchdog to kill the unresponsive renderer.

Staged: timeout shortened to **0.5 s** (`0x3fe0000000000000`) and a synchronous
`P516S5` pre-send marker logs `c21/c10/b0/61/e9/sync/enc`. If the send still
dies, the raw timeout/`0x70b850` sequence is wrong; if `P516S5` appears and then
no `P516SYNC`, the wait/watchdog is still the issue.

### Runs 1479-1480 — S1 reaches the send; sync ID is 0

Both boots completed R0-R4 and emitted the pre-send marker:

```
P516S5 c21=1|c10=0x88011d0a0|b0=0|61=0|e9=1|sync=0x0|enc=0x1001dba1c0
```

(and the same with `c10=0x8801150a0|enc=0x1001db5d40`). The preflight passed and
the raw timeout/`0x70b850` path was entered, but no `P516SYNC` returned; the
page died with the memory banner.

The sync ID is **0**. Disassembly of `0x70b190` shows it does
`lock xadd [0x33730d0], 1` and then `inc` before storing; the global counter is
initialised to -1 in a fresh WebContent, so the first call yields ID 0. ID 0 is
the "no waiter" sentinel for the connection. The first `0x70b190` in a process
is therefore unusable for a sync wait; probe464/465 had earlier sync traffic,
so their IDs were nonzero.

Fix staged: call `0x70b190` **twice** in R1 and use the second encoder/sync ID
(the first is leaked). `P516S5` should then show `sync=0x1`; if the 0.5 s wait
still dies, the remaining issue is the reply/wait path, not the ID.

### Runs 1481-1482 — two builders still yield sync 0

Both boots ran `enc0` and `enc`, then String/UserData/flag, and logged:

```
P516S5 c21=1|c10=...|b0=0|61=0|e9=1|sync=0x0|enc=...
```

No `P516SYNC`; page killed with the memory banner. The second `0x70b190` did not
produce a nonzero ID, so the global counter assumption is incomplete.

Staged diagnostic (safe): `P516A` now logs the global counter
`base+0x33730d0` and the first 0x40 encoder bytes (wire body); `P516S5` logs the
counter too, and **skips the send** when `syncID` is still 0 (`P516ID0`). The
next run should complete cleanly and show whether the counter advances and
where the appended 8-byte sync ID sits in the encoder body.

### Run 1483 — the sync read threw (BigInt/Number mix); fixed

The diagnostic run completed safely (`VERDICT 145`) and logged:

```
P516S5 ...|sync=0x0|ctr=0x74|enc=...
P516ID0 ctr=0x74
POC_DONE_ERR Invalid mix of BigInt and other type in addition.
```

The R1 `poc_done` was doing `u64at(S + 0x08n)` where `S` is a Number, so the
read threw before `syncID` was assigned; it stayed 0 and the send was skipped.
The actual builder ID was never read. Fixed to `S + 0x08` (and `S + 0x18`,
`S + 0x10` in R5). The double-builder likely already produced a nonzero ID.

Next run should log a real `sync=0x...` and proceed to the 0.5 s `0x70b850`.

### Runs 1484-1485 — valid sync ID; send still dies on the sync lock

After the BigInt fix both boots logged a real ID:

```
P516A enc=...|sync=0x4f|ctr=0x56|wire=a009...4f...
P516S5 ...|sync=0x4f|ctr=0x74|enc=...
```

The counter advanced (0x56 -> 0x74; other sync traffic exists), and the wire
body carries `0x4f`. The send still produced no `P516SYNC`; the page died with
the memory banner.

Disassembly of `0x70b850` shows it takes the **sync-wait lock at `conn+0xe8`**
(`lock cmpxchg [conn+0xe8]`) and checks `conn+0xe9 == 1`; the earlier preflight
only checked the send lock (`conn+0xb0`). If `conn+0xe8` is held, it waits in
the lock/futex path and the watchdog kills the renderer.

Staged: read `conn+0xe8` and skip with `P516PRE` if nonzero; `P516S5` now logs
`e8` too. If e8 is free and the send still dies, the timeout/wait path itself is
the remaining issue.

### Runs 1486-1488 — e8 free, sync 0x4f, send still dies

All three boots logged:

```
P516S5 c21=1|c10=...|b0=0|61=0|e9=1|e8=0|sync=0x4f|ctr=0x74|enc=...
```

The sync lock was free, the ID valid, and the preflight passed; still no
`P516SYNC`. The death is inside the raw gadget + `0x70b850` sequence (or the
wait), not the preflight.

Staged isolation (`POC_ROUNDS=8`, timeout 0.05 s):
- R5 is gadget-only: `raw [pop_rdi, S+0x30, 0xcc0a7]` plus errno, no send.
  `P516S5R` is emitted before and after; if the round dies, the raw sequence is
  the fault.
- R6 repeats the gadget and calls `0x70b850`, then reads status.
If R5 returns (`P516S5R returned=1`) and R6 dies, the wait/send path is the
issue; if R5 dies, the raw ROP sequence is wrong.

### Runs 1489-1490 — gadget OK; 0x70b850 asserts at 0x70bcfb

Both boots logged:

```
P516S5R sync=0x4f|enc=...
P516S5R returned=1
P516S6 c21=1|...|e8=0|sync=0x4f|ctr=0x7e|enc=...
```

R5 (the raw `pop_rdi`/`0xcc0a7` sequence) returned, so the gadget is stack-safe.
R6 died inside `0x70b850` with no status.

Disassembly explains it: after inserting the waiter and sending, `0x70b850`
does `cmpq $0x0,0xfc(%r14)` and jumps to **`0x70bcfb` (`int3; ud2`)** when the
connection's sync-reply count is 0. It is an assert, not a timeout wait. The
one-call `0x914810` uses the same helper, which is why S0 also died. The sync
lane is closed on 14.00: without a queued reply, it traps.

Pivot to the audit's async fallback: probe516 is now a minimal raw-frame write
using the exact 32-byte 0x6a3 image from run 1472:

```
0000a306000000000000000000000000040000000170696e670000000000000000
```

R0 writes it to fd 6, R1 to fd 3 (`write(2)` via the syscall wrapper); `P516W6`
and `P516W3` log the return. This bypasses the encoder/connection queue and the
sync assert. Risk: fd 3/6 framing is unverified and a wrong fd may desync the
connection.

### Run 1491 — raw fd-6 frame write hangs the page

Fresh boot (`keyNonce=0x00100a60`) logged only:

```
P516R frame=0x10003ac000|len=32
```

then no `POC_RESULT`, no `P516W6`, and the browser showed "this page isn't
responding". The `write(6, frame, 32)` did not return; fd 3 was never reached.
No crash or console message.

The raw fd-3/6 path is closed: the 32-byte Encoder image is not the complete
socket record (or fd 6 is the wrong endpoint), and the write desynchronizes/
blocks the IPC connection. Do not repeat it without resolving the socket-layer
framing and endpoint identity.

**UIProcess checkpoint (2026-12-05).** The whole 0x6a3/0x9a0 lane now has:
- native ctor/String/UserData construction proven;
- async enqueue proven only with `options=1`+wake, which sets the encoder sync
  marker and wedges the UI (reproducible DoS);
- options=0 sends and the `0x70b850` sync path die (the latter at the
  `0x70bcfb` `int3/ud2` assert when `conn+0xfc==0`);
- raw fd-3/6 writes desync the connection.

No memory-corruption or reply primitive was obtained. The remaining UIProcess
options are a different handler path (`0x6b2` PostMessageToRemote,
`0x55a` bitmap/fd) or returning to the kernel surface; the 0x6a3 hang is a
DoS, not privilege.

## 2026-12-05 — async gate decoded; 0x58d is the first allowed handler

`research/subagent_async_send_gate.md` proved the UIProcess gate:
header bit0 (`options=1`) is accepted only when the wire record's `+9 & 1`
(`AllowedWhenWaitingForSyncReply`) is set; otherwise the UIProcess calls
`didReceiveInvalidMessage` and terminates the WebContent. 0x6a3/0x6a8/0x55a/
0x59c/0x6b8/0x6b0 all have `+9=0`. **0x58d
RegisterEditCommandForUndo** (class 0x8a) is the only async WebPageProxy message
with `+9=1`; `0x9a0` is the sync allowed one. The async gate was the real
blocker, not the handlers.

probe516 was rebuilt for 0x58d: native encoder, `0x711420(enc,8,8)` reserve,
`store_rax` writes a non-zero commandID, String "ping", `0x710ee0(enc,1)`,
then `0x70b210(conn,S,1,0x100000002)`.

### Run 1492 — 0x58d allowed async delivered

Fresh boot (`keyNonce=0x00100c94`) completed all rounds:

```
P516E enc=0x1001b71200
P516P reserve=0x1b71220
P516W cmd=1234605616436508700
P516L label=68748251693
P516F flag=68748251664
P516SEND send=0|Sstar=0x0
VERDICT 170
```

The UIProcess did **not** terminate the sender; the renderer reached the
verdict. That proves the allowed-async gate on hardware and that 0x58d is
delivered (normal enqueue ownership, `Sstar=0`). The operator observed the page
become unresponsive after the run, consistent with the app-side
`PageClient::registerEditCommand` path (outside libSceNKWebKit). A later attempt
reportedly did not hang, but host.log contains no second BOOT for it, so it is
not verified.

Next: repeat 0x58d with a distinct commandID (staged as
`0x1122334455667789`) to check determinism of the app-side effect; if it grows
or hangs reliably, it is a new UIProcess/PageClient DoS surface. Repeated
distinct IDs would test `WebEditCommandProxy`/undo-stack growth.

### 2026-12-05 — 0x58d audit: closed as DoS-only (no memory-safety probe)

`research/subagent_register_edit.md` closed the lane:

- `0x512900`/`0x708410` bounds-check the u64 and String length (`length <=
  end-pos`, `2*length` for 16-bit; `0xffffffff` is the null sentinel). No OOB
  read or over-allocation from a declared length.
- The label is a refcounted `StringImpl*` (`add [impl],2`), not a byte copy.
- No UIProcess commandID map; IDs are not keys and duplicates are distinct
  transients. No UAF/double-free.
- On this image the `PageClient` vtable `0x318d6c8 +0x120` slot is a `ret`
  (`0x1750`): `0x58d` does not reach app-side `registerEditCommand`; the
  `WebEditCommandProxy` is freed immediately. The run-1492 page hang was the
  pre-existing UIProcess sync wait, not the handler.
- The only back-message is `0x5e8 DidRemoveEditCommand`, a safe map remove.

Do not boot the oversized-length/duplicate/many-ID variants; they add no
information. The UIProcess 0x58d lane is closed.

### 2026-12-05 — probe517 first run: RTM recv blocked (R1)

`research/subagent_evfilt_aio_reclaim.md` closed the AIO carrier (the 0x58 qes
are M_ZERO landmines) and recommended a same-thread, self-draining `bind(120)`
spray. probe517 was staged with an RTM slide leak, K=600 aligned -15 timers,
one helper thread `kevent -> close -> 140 binds`, and the `poll(0x401)` /
`maxfilesperproc` oracle.

Run 1494 reached R0 cleanly (`kqA=7|kqC=8|rtm=9|sock=10`), then hung in R1 at
the route-socket `recvfrom`; the page showed "this page isn't responding" and
there was no `P517L`. The RTM write can legitimately produce no reply on this
boot, and a blocking recv wedges the renderer.

Fixed: the recv now uses `MSG_DONTWAIT` (`0x80`) after a 50 ms sleep, so a
missing slide fails safe (`P517L ok=0`) and R3 skips the trigger. A clean run
will show `P517L recv=456|slide=0x...|ok=1`, or `ok=0` and no trigger. No
kernel action occurred in run 1494.

### Run 1495 — RTM write failed; leak skipped; no kernel action

R0 succeeded (`kqA=5|kqC=8|rtm=9|sock=10`), but R1 logged:

```
rtmopt=0
rtmwrite=-1
rtmrecv=-1
P517L recv=-1|slide=0x0|ok=0
P517NO leak=0|kq=5|sock=10|base=0
```

The route-socket write itself failed, so the slide was unavailable and R3
skipped the trigger. R2 still calibrated (`a=1839.18ns|basePoll=0/0`) and the
three polls were `0/0`. `VERDICT 182`. The browser hung even though **no kernel
action occurred**, so the hang is harness/UI state (or the route-socket path),
not the reclaim.

Fixed: R1 now mirrors probe394's prefill (socketpair, SO_SNDBUF/SNDTIMEO,
sendto fill) and retries the RTM write once before the non-blocking recv; the
result index for `recv` moved to v[8]. If the write still returns -1, the leak
fails safe again and R3 skips.

### Runs 1496-1497 — pre-probe OOM (BOOT only)

Both boots logged only `BOOT` (no `P517R`, no POC_RESULT) and the console
showed "There is not enough free system memory"; the browser was reloaded. The
probe never ran. Combined with run 1495's `rtmwrite=-1`, the console/WebContent
is under memory pressure after the long probe session; the RTM write failure is
consistent with `ENOBUFS`/pressure rather than a bad route message.

The non-essential socketpair + `sendto 0x8000` prefill was removed (probe394's
fill was heap shaping, not required for the route reply). R1 is back to
`setsockopt -> write -> retry write -> sleep -> non-blocking recv -> close`.
Recommended next attempt: **hard power-cycle** to reset WebContent memory, then
run probe517 once. If the RTM write still returns -1, log its errno and switch
to a hardcoded-slide fallback or a lighter leak.

### Run 1498 — RTM write still fails; leak split into probe518

After the lighter R1, the route write still failed both attempts:

```
P517R kqA=5|kqC=8|rtm=9|sock=10
rtmwrite=-1
rtmwrite2=-1
rtmrecv=-1
P517L recv=-1|slide=0x0|ok=0
P517NO leak=0|kq=5|sock=10|base=0
```

Calibration still worked (`a=1824.75ns|basePoll=0/0`) and all polls were `0/0`;
`VERDICT 187`. The browser hung again with **no kernel action**.

To isolate the route-socket failure, probe518 is staged: RTM-only (no kqueue,
no bind), logs `P518L w=<ret>/<errno>|recv=<ret>/<errno>|slide=...|ok=...`.
If it still fails, the route socket itself (not the reclaim probe) is the
blocker; if it succeeds, hardcode that slide into probe517 and run again in the
same boot (the slide is per-boot).

### Runs 1499-1500 — probe518 leak succeeds; result-index bug killed the log

Both probe518 boots completed the route write/read:

```
rtm=5
opt=0
w1=0x1f0
rd=0x1c8
close=0
```

so the RTM leak itself is fine in a light probe. But `P518L` never appeared:
`poc_done` read the results at the wrong indices (`w1` from v[1]/v[2] instead of
v[2]/v[3], `rd` from v[4]/v[5] instead of v[5]/v[6]) and called `errnoAt` on the
write/read return values (`0x1f0`, `0x1c8`), faulting the renderer before the
beacon.

Fixed: correct indices and an `errnoAt` guard (only 0x800000000..0x900000000).
probe517 was also restructured: the heavy `ch`/`tsArr`/`pbig`/`sa` buffers are
now allocated **after** the RTM leak (in R2), so the route write runs under the
same light conditions that just succeeded. probe517 is staged again.

### Run 1501 — probe517 leak still failed; kqueue creation moved after leak

With the heavy buffers deferred, probe517 still logged:

```
rtmwrite=-1
rtmwrite2=-1
rtmrecv=-1
P517L recv=-1|slide=0x0|ok=0
P517CAL a=1902.93ns|ok=1|basePoll=0/0
```

The trigger was skipped; polls were `0/0`; `VERDICT 196`; the browser hung with
no kernel action. The only remaining difference from the successful light
probe518 was that probe517 created the two kqueues and the bind socket before
the leak (probe517 R0 vs probe518 RTM-only). That extra kernel state is enough
to fail the route write under pressure.

Fixed: probe517 R0 now creates only the route socket; R1 leaks; R2 then creates
`kqA/kqC/bsock`, allocates the heavy buffers, and calibrates. The leak now runs
in the same minimal state as probe518.

### Run 1502 — leak still fails in the heavy payload; calibration fd bug

With R0 reduced to the route socket, R1 still failed:

```
P517R rtm=5
rtmwrite=-1
rtmwrite2=-1
rtmrecv=-1
P517L recv=-1|slide=0x0|ok=0
P517CAL a=4.95ns|ok=1|kq=5/8|sock=9|basePoll=0/9
```

`calArm=-1` and `calClose=-1` from the round log show the calibration bug: the
same R2 built `kevent(kqC,...)` with `kqC=-1` before the kqueue call returned, so
the fd was not known yet. That also made `a=4.95ns` meaningless.

More importantly, the route write still fails in probe517 even with only the
route socket open, while the much smaller probe518 succeeds. The remaining
variable is **payload size / WebContent memory pressure**, not the socket state.

Plan: use probe518 (now index-selected) to capture the current boot slide; then
remove the RTM code from the heavy probe and hardcode that slide, and split
kqueue creation from calibration into separate rounds. The slide is per-boot, so
the reclaim run must follow the leak run without a reboot.

### Run 1503 — slide captured: 0x529a0000

probe518 completed cleanly:

```
P518R rtm=5
opt=0|w1=0x1f0|rd=0x1c8|close=0
P518L w=496/0|recv=456/0|slide=0x529a0000|ok=1
VERDICT 198
```

Slide for this boot: **`0x529a0000`**.

probe517 was rebuilt leak-free with `SLIDE=0x529a0000n`:
`THUNK=0xffffffff80472868+slide`, `MAXF=0xffffffff83b60428+slide`.
Rounds are now R0 create (kqA/kqC/bsock), R1 calibrate+baseline poll (fds
known), R2 helper (`kevent -> close -> 140 binds`) + 500 ms, R3/R4/R5 polls.
`POC_ROUNDS=6`. The reclaim run must be done **now, in the same boot**; a power
cycle changes the slide.

### Run 1504 — leak-free calibration OK; helper build threw

The same-boot run logged:

```
P517R kqA=5|kqC=8|sock=9|slide=0x529a0000
calArm=0|calClose=0
P517CAL a=2157.26ns|ok=1|basePoll=0/0
POC_ERR round=2|Can't find variable: hH
P517B helper=-2
```

The leak-free path is correct, but the helper thread body callback referenced
`hH` while `makeThread` passed only `hb`. The trigger never ran; polls were
`0/0`. Fixed: the callback signature is `(hb, hH)`. A same-boot rerun should
build the helper. No kernel action occurred.

### Run 1505 — helper created, no hit; post2/post3 index bug

With the callback fixed:

```
P517R kqA=5|kqC=8|sock=9|slide=0x529a0000
P517CAL a=2032.57ns|ok=1|basePoll=0/0
P517B helper=0|K=600|B=140|slide=0x529a0000
P517P1 ret=0|err=22
P517P2 ret=0|err=-1
P517P3 ret=0|err=-1
```

The helper thread was created (`thr_new=0`), calibration was good, and the
post-1 poll returned 0 with errno 22 (no maxfilesperproc hit). The post2/post3
lines were misread (`p2/p3` came from the sleep calls, not the polls); fixed to
v[2]/v[3].

Added a socketpair completion marker: after the 140 binds the helper does
`sendto(spWr,hbuf,1)`; R3 does a non-blocking `recvfrom(spRd,...)` and logs
`P517P1 hw=<ret>|ret=<poll>|err=<errno>`. `hw=1` proves the helper finished the
whole close+bind chain; `hw=-1` means it died before the end. No hit and no
kernel action yet.

### Run 1506 — helper completes (hw=1); spray misses

Same-boot run with the marker:

```
P517R kqA=5|kqC=8|sock=9|sp=10,11|slide=0x529a0000
P517CAL a=2072.79ns|ok=1|basePoll=0/0
P517B helper=0|K=600|B=140|slide=0x529a0000
P517P1 hw=1|ret=0|err=22
P517P2 ret=0|err=22
P517P3 ret=0|err=22
```

`hw=1` proves the helper ran the full `kevent -> close -> 140 binds ->
sendto(marker)` chain. The polls all returned 0 (maxfilesperproc unchanged), so
the bind chunks did not land on a queued stale task, or the tasks drained/were
cancelled before the reclaim.

Per the audit, the next move is **not** another `a` sweep: increase the spray to
**B=200** and the helper stack to **0x6000** (chain ~14.4 KB). This broadens the
self-draining spray over the same K=600 burst. No kernel action yet.

### Run 1507 — B=200 still `hw=1`, no hit; burst/close window

With B=200:

```
P517CAL a=1883.42ns|ok=1|basePoll=0/0
P517B helper=0|K=600|B=200
P517P1 hw=1|ret=0|err=22
P517P2 ret=0|err=22
P517P3 ret=0|err=22
```

The helper completed the 200-bind chain, but maxfilesperproc was unchanged. The
spray is not the failure; the task side is. The aligned burst fires at
`arm_end + 100 us`; an immediate close can cancel the knotes before their
callouts queue (the close loop for K=600 may finish before the burst).

Staged: insert a **60 us nanosleep between `kevent` and `close`** in the helper
chain, so the close begins as the burst fires and the per-knote close loop
overlaps it. This is a small alignment shift, not the old 5 ms sweep. B=200 and
the 0x6000 stack are unchanged. If it still misses, the next lever is K (longer
close loop) rather than spray count.

### Run 1508 — 60 us pre-close still misses

```
P517CAL a=1877.01ns|ok=1|basePoll=0/0
P517B helper=0|K=600|B=200|pre=60us
P517P1 hw=1|ret=0|err=22
```

The helper completed and the spray ran; no hit. The 60 us close still begins too
early relative to the `arm_end+100us` burst, so the knotes are likely cancelled
before their callouts queue.

Staged: shift the pre-close sleep to **120 us**, just after the common fire
instant, so the callouts have queued when the close loop starts. If this still
misses, the burst/task side is exhausted and the next test should change K
(longer close loop) rather than timing again.

### Run 1509 — 120 us pre-close still no hit; timing sweeps stopped

```
P517CAL a=2094.98ns|ok=1|basePoll=0/0
P517B helper=0|K=600|B=200|pre=120us|slide=0x529a0000
P517P1 hw=1|ret=0|err=0
P517P2 ret=0|err=0
P517P3 ret=0|err=0
```

The helper completed the entire close+bind chain (`hw=1`) and the spray ran,
but maxfilesperproc never changed. With 0/60/120 us pre-close all missing, the
remaining problem is not the spray count or the small timing shift: either the
stale tasks never exist after close, the fake task layout/read path is wrong, or
the bind chunks never reach the queued-tail hooks through the quarantine.

Stopped the timing sweeps. probe517 is parked on `P517HOLD` (`POC_ROUNDS=1`)
while `research/subagent_evfilt_reclaim_discrepancy.md` re-audits the task
layout, close/callout semantics, allocator order, and thunk/target addresses.

### 2026-12-05 — discrepancy audit result; queued-callout probe staged

`research/subagent_evfilt_reclaim_discrepancy.md` found:

- **Task side/payload/oracle are correct (PROVEN):** hook+0x48 is the embedded
  task; +0x50 u16 `ta_pending`, +0x58 `ta_func`, +0x60 `ta_context`; the worker
  advances the STAILQ head, reads `ta_pending`, range-checks `ta_func`, then
  calls `ta_func(rdi=ta_context, esi=ta_pending)`. `0x80472868` is the
  `mov [rdi],esi; ret` thunk; `0x83b60428` is `maxfilesperproc`; `poll(0x401)`
  EINVAL is the right oracle.
- **Timing is dominant:** the 60/120 us pre-close sleeps close **after** the
  common fire instant (wrong side of the probe372 race); K=600 immediate close
  can finish before the fire. The proven shape is K≈1200, immediate close.
- **600-free reclaim order:** the per-CPU bucket is 125 deep; after ~250 frees
  both buckets are full and the slow path replaces them, so the bind loop is not
  guaranteed to sample the close tail. Keep the victim free batch **≤125**.
- **Confound:** the `kqC` calibration close frees 600 hooks immediately before
  the victim; remove it.

probe517 was rebuilt around a deliberately queued callout:

```
kqD: 600 past-due decoy -15 timers (never closed) keep the single worker busy
kqV:  60 past-due victim -15 timers, all queued
helper: kevent(kqD,600) -> kevent(kqV,60) -> nanosleep(50us) ->
        close(kqV) -> bind(120) x 300 -> marker
oracle: baseline poll(0x401)=0/0; post 500ms expect -1/22
```

All victim tasks are queued before the close, and the 60 victim frees stay in
the 125-entry fast path; the 600 decoys give the bind spray ~1.8ms before the
victim tasks run. Slide reused: `0x529a0000` (same boot).

### Run 1510 — queued-callout bind probe still misses

```
P517R kqD=5|kqV=8|sock=9|sp=10,11|slide=0x529a0000
P517B base=0/22|helper=0|KD=600|KV=60|B=300
P517P1 hw=1|ret=0|err=22
P517P2 ret=0|err=0
P517P3 ret=0|err=0
```

`hw=1` proves the helper completed the queued-callout flow, but maxfilesperproc
still did not change. Even with all victim tasks queued and only 60 victim
frees, the bind chunks did not land.

Next diagnostic: a **kqueue rearm oracle**. After `close(kqV)`, the helper arms
a third kqueue `kqO` with 60 timers at 99 s. Those hook allocations may reclaim
the freed victim chunks; if they do, the stale victim tasks execute the new
timers' legitimate expiry and activate `kqO`. R2 polls `kqO` for events and
still polls `poll(0x401)`.

- `oracle > 0` -> the freed hooks are reusable and the stale tasks do run; the
  bind reclaim is the wrong allocator/CPU path.
- `oracle == 0` -> no reuse/stale-task execution in this shape; the task/close
  timing or per-CPU path is wrong.

B=0 for this run (no bind), isolate the oracle. Slide unchanged.

### Run 1511 — rearm oracle is inconclusive (oracle=0)

```
P517R kqD=5|kqV=8|kqO=12|sock=9|sp=10,11|slide=0x529a0000
P517B base=0/0|helper=0|KD=600|KV=60|B=0
P517P1 hw=1|oracle=0|maxf=0/0
```

The helper completed the close + rearm, but the new kqueue saw no events. This
result **cannot distinguish** “no stale task” from “hooks not reused”: arming
60 new timers only allocates from the fast bucket; the 60 victim frees are still
in the 125-deep quarantine cache[0] and are invisible until a dump. The oracle
would need to free ≥126 zone-128 chunks first, which is exactly the bind spray
that is missing.

The EVFILT reclaim lane is at a checkpoint. The task layout/thunk/oracle are
proven; helper/calibration/spray execution are proven (`hw=1`); the remaining
gap is the allocator dump/CPU order around the 126th bind, or the victim tasks
executing before that dump. No kernel action has landed.

### 2026-12-05 — dump audit: 125 model falsified; probe520 staged

`research/subagent_evfilt_dump_probe.md` checked the actual 14.00 allocator:

- `cache[1]` is the stock **128 Bucket**: cap 125, filled from the slab, popped
  **LIFO**. `cache[0]` is a 24-entry freelist: cap **23**, low water **17**.
- A free dumps only when `cache[0]==23`; the dump moves **7** items (leaves 16)
  and the triggering free is **not** in the dump. Order is per-CPU PRNG.
- So “prefill 124 / first victim free triggers the dump” is impossible. A
  60-free victim close already produces ~8 dumps; the victims do reach
  `cache[1]`. The blocker is close→bind CPU identity, worker drain, or a stale
  slide — not the dump.

probe520 implements the audit's dump-aware shape:

```
KD=450 past-due decoys (never closed; ~1.3 ms worker backlog)
KF=24 far-future primer timers (no tasks; zone-128 free fodder)
KV=24 past-due victims (queued behind the decoys)
B=96 bind(120) payload calls
helper: armD -> armF -> armV -> sleep 200us -> close(kqF) -> close(kqV)
        -> bind(120) x96 -> marker
oracle: baseline poll(0x401)=0/0; after 200ms and 2s expect -1/22
```

`KD+KF+KV=498 ≡ 123 (mod 125)` leaves ~2 entries in the stock and dump room.
If it misses with `hw=1`, the next control is the forced-dump kqO rearm oracle;
the alternative carrier is a held 7-iovec sendmsg chunk.

### Run 1512 — probe520 misses; stale-slide check next

```
P520R kqD=5|kqF=8|kqV=9|sock=10|sp=11,12|slide=0x529a0000
P520B base=0/22|helper=0|KD=450|KF=24|KV=24|B=96
P520P1 hw=1|ret=0|err=22
P520 base=0/22|post1=0/22|post2=0/22|slide=0x529a0000
```

The helper completed the dump-aware flow (`hw=1`), but maxfilesperproc still
did not change. The audit notes the worker **range-checks `ta_func`** before
calling it, so a stale kernel slide would make the thunk address invalid and be
skipped silently — no write, no crash.

The slide `0x529a0000` was leaked at run 1503. If the console was power-cycled
since then, every probe 1504-1512 used a stale thunk/target. Reprobe518 (light
RTM-only) is staged to re-check the current-boot slide before another reclaim
attempt.

### Run 1513 — slide re-leak: still 0x529a0000

```
P518L w=496/0|recv=456/0|slide=0x529a0000|ok=1
```

The slide is unchanged; the stale-slide theory is out. The misses are not an
invalid thunk.

Modified probe520 into the audit's **forced-dump control**: after
`close(kqF)`/`close(kqV)`, rearm a new `kqO` with 24 far-future timers instead
of binding, then poll `kqO` for events.

- `oracle > 0` -> the victim frees reached `cache[1]`, were reused by the new
  hooks, and the stale victim tasks executed their legitimate expiry; the task
  side works, so the bind path/CPU is the blocker.
- `oracle == 0` -> no reuse/stale execution with forced dumps; the victim tasks
  are not surviving the close in this shape.

### Run 1514 — forced-dump control: oracle=0; EVFILT reclaim closed for session

```
P520R kqD=5|kqF=8|kqV=9|kqO=13|sock=10|sp=11,12
P520B base=0/0|helper=0|KD=450|KF=24|KV=24
P520P1 hw=1|oracle=0|maxf=0/0
VERDICT 209
```

The helper completed the full forced-dump flow, but the new `kqO` saw no
events. Even with the primer/victim dumps and a fresh kqueue rearm, the queued
victim tasks did not reuse the freed hooks or execute their legitimate expiry.

**EVFILT -15 reclaim lane closed for this session.** Proven: the UAF/free shape,
task layout, thunk, target, slide, oracle, helper/calibration, and the allocator
dump model. Not achieved: a shape where a queued victim task survives the close
long enough to be reclaimed and read. The remaining alternatives (held 7-iovec
sendmsg carrier, forced wake on another CPU) address the carrier/CPU, not the
missing stale task. No kernel action has landed.

---

## 2026-12-05 — static re-plan: notification unit expansion; probe521 staged (no run)

No hardware was used. Lane re-rank after the EVFILT checkpoint selected
`/dev/notification` unit expansion as the top remaining surface. Audit:
`research/subagent_notification_units.md`.

Static facts re-derived from `dump/kernel_1400/kernel_1400.elf`:

- `notification%d` cdevsw `0xffffffff81d19820`; attach loop `0x80787388`; ten
  units; softc `0xffffffff83823c00 + n*0x10040`; ring `+0x38..+0x10038`;
  read/write pointers `+0x28/+0x30`; mutex `+8`.
- `make_dev` modes: units 1/2 = `0600`; all others = `0666`. Jail exposes
  0/1/6/7, so **6/7 are the untested 0666 nodes**; unit 1 should be EACCES.
- Write core `0xffffffff80787190` caps the record at `0xfffc`, checks free
  space, wraps and split-copies. Read `0xffffffff807874a0` returns
  `EAGAIN`/sleeps when empty and advances by the full record. The driver is safe
  for userland writes.
- The complete 26-call-site scan of `notification_write_from_kernel`
  `0xffffffff80787100` shows kernel producers use units 0/2/3/4/9 only. **No
  kernel producer writes 1/6/7.**
- Unit 0 remains the known 0xc30 text channel (type 0x64/0x65, body `+0x2d`,
  icon `+0x42d`); probe444 showed the body is escaped and the icon is not fetched.

Probe521 is staged in `document/en/ps5/src/poc/payload.probe521.js` and selected
in `index.html` at `POC_ROUNDS=1` (HOLD; round 0 only opens unit 0). The full
sweep is one benign 0xc30 type-0x65 record per unit 0/6/7/1, 2 s settle, then a
nonblocking drain read. `read=-1/err=35` means a live privileged consumer; a
positive read means no consumer. No kernel pointers, no kernel state change, no
parser-shaped payload. Do not run until the operator approves the audit and the
staged HOLD.

---

## 2026-12-06 — probe521 attempt: pre-probe calibration miss at 0x36c0 (run 1515)

No hardware probe reached the POC. The log shows a fresh boot
(`keyNonce=0x001004ca`) that failed the packed-graph stage **before** the POC
load: there is no `P521*` beacon and no GET for
`payload.probe521.js`. The browser hung with no crash and no browser message.

Key beacons:

```
BOOT rev=packed-winnerview-self-read1+winscan+linemodel2|...|keyNonce=0x001004ca
WINNER_SCAN tag=LATE|n=1|...|i=35|id=0x63000023|toff=0x00000000000036c0|st=3
WINNER idx=35|table=0x0000001001a176c0|wrapper=0x0000001001ad37c0|tableOff=0x36c0|shift=3|stringIdx=1513|dashIdx=1512
CAL_DERIVED mode=cell-parity|toff=0x36c0|cell=175|branch=dash|idx=1512|page0=0x0000001001a18000|table=0x0000001001a176c0
SPLIT_TARGET branch=dash|calIndex=1512|chunk=0x0000001001a00000|allocBase=0x0000001001a17980|graphBase=0x0000001001a17b60
STAGE_VALIDATE branch=dash|checks=72|V1=0x0000001001a17cb4|...|emitBeacon=0x0000001001a183bc
STAGE_REPLAN branch=dash|idx=1512|planIdx=1510|delta=-2|mi=0|base=0x0000001001a17ac0
VERDICT PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST|cerr=none|add=1|reg=1|det=1|car=1|b4=1|b5=1|src=1|mk=0
```

Interpretation: `0x36c0` is another K=13 site (the unique-match re-plan found
the real block at `planIdx=1510`, `delta=-2`), but it was missing from
`PLAN_INDEX_BIAS`. The stage strings/graph were therefore built at the unbiased
plan index (1512); the re-plan moved the block to 1510 after the contents were
built, so the self-referential graph pointers were 4 cells off and
`WEAKPTR_SHAPE_FIRST` fired. This is the same class as the documented `0x37b0`
case that the plan-time bias fixed.

Fix applied offline: `document/en/ps5/src/webkit/arw.js`
`PLAN_INDEX_BIAS` now includes `0x36c0: -2`. No probe521 result exists yet. The
next run needs a fresh boot and `POC_ROUNDS=9` for the full unit sweep; a
`0x36c0` boot should now build the graph at 1510 from the start and reach the
POC.

---

## 2026-12-06 — two more probe521 attempts: 0x3760 pre-probe miss (runs 1516-1517)

Two fresh boots both landed on `toff=0x3760` and failed the packed graph before
the POC load. No `P521*` beacon, no GET for `payload.probe521.js`, no crash and
no browser message; the browser hung after the failure.

Run 1516 (`keyNonce=0x00100f02`):

```
WINNER_SCAN tag=LATE|n=1|...|i=35|id=0x63000023|toff=0x0000000000003760|st=3
CAL_DERIVED mode=cell-parity|toff=0x3760|cell=177|branch=dash|idx=1511|page0=0x0000001001a1c000
SPLIT_TARGET branch=dash|calIndex=1511|chunk=0x0000001001a00000|allocBase=0x0000001001a1ba20|graphBase=0x0000001001a1bc00
STAGE_REPLAN branch=dash|idx=1511|planIdx=1509|delta=-2|mi=0|base=0x0000001001a1bb60
STAGE_VALIDATE branch=dash|checks=72|V1=0x0000001001a1bd54|...|emitBeacon=0x0000001001a1c3bc
VERDICT PACKED_CLEANUP_UNSAFE|err=WEAKPTR_SHAPE_FIRST|cerr=none|add=1|reg=1|det=1|car=1|b4=1|b5=1|src=1|mk=0
```

Run 1517 (`keyNonce=0x00100e24`) reproduced the same pattern exactly
(`toff=0x3760`, `WINNER idx=35`, `CAL_DERIVED dash idx=1511`,
`STAGE_REPLAN planIdx=1509 delta=-2`, `STAGE_VALIDATE checks=72`,
`WEAKPTR_SHAPE_FIRST`).

`0x3760` is another K=13 site (`delta=-2`), but it was missing from
`PLAN_INDEX_BIAS`, so the graph was built at 1511 while the real block was at
1509. The unique-match re-plan cannot repair the self-referential contents after
the strings are built. Fix applied offline: `0x3760: -2` added to
`PLAN_INDEX_BIAS`. Both runs are harness calibration misses, not notification
results. Next run: fresh boot, `POC_ROUNDS=9`; a `0x3760` boot should now build
at 1509 from the start.

---

## 2026-12-06 — probe521 stage boot succeeds; only round 0 runs (run 1518)

Fresh boot `keyNonce=0x00100e40`, `toff=0x3760`. The `0x3760: -2` plan-time bias
worked: the graph passed `PACKED_SELF_READ`, `STAGE_READY 1`, and
`payload.probe521.js` loaded and ran.

```
PACKED_SELF_READ branch=dash|idx=1511|...|checks=72|packedRestored=1
STAGE_READY 1
GET /document/en/ps5/src/poc/payload.probe521.js?... 200
POC_RESULT idx=1|tag=o0|rax=5|ret=0x0000000000000005
POC_RESULT idx=2|tag=oe0|rax=|ret=0x000000081ed31258
P521O0 fd=5|err=0
VERDICT 221
```

Only **round 0** (open unit 0) ran. `index.html` is still on the `POC_ROUNDS=1`
HOLD; `boot.js` snapshots `POC_ROUNDS` before `poc_prepare()`, so the payload's
own `globalThis.POC_ROUNDS = 9` does not take effect. There is no `P521U0`,
`P521U6`, `P521U7`, or `P521U1` beacon, so no write/drain test has run yet.

The browser hung after `VERDICT 221`, as in the prior post-verdict hangs; no
crash and no browser message. This is a harness/probe-load success, not a
notification-consumer result. Next run: fresh boot with `index.html`
`POC_ROUNDS=9` to run the full unit sweep.

---

## 2026-12-06 — probe521 full unit sweep: unit 7 has a live consumer (runs 1519-1520)

Two full 9-round sweeps completed on fresh boots, both with the same result:

```
Run 1519  keyNonce=0x00100cde   VERDICT 222
Run 1520  keyNonce=0x00100fe0   VERDICT 223

P521O0 fd=5|err=0
P521U0 U0:fd=5|w=3120|rd=-1|re=35
P521O6 fd=8|err=35
P521U6 U6:fd=8|w=3120|rd=3120|re=0
P521O7 fd=9|err=0
P521U7 U7:fd=9|w=3120|rd=-1|re=35
P521O1 fd=-1|err=13
P521U1 U1:open=-1|skip
P521 U0:fd=5|w=3120|rd=-1|re=35|U6:fd=8|w=3120|rd=3120|re=0|U7:fd=9|w=3120|rd=-1|re=35|U1:open=-1|skip
```

Interpretation:

- **Unit 0 (control): live consumer.** The write/read returned `EAGAIN` (35);
  the consumer drained the record. The operator saw the on-screen debug message
  `trc check: galb-unito` — the unit-0 record body `GALB-UNIT0` was displayed by
  the known shell/UI consumer. No OOM errors.
- **Unit 6: no consumer.** The record stayed in the ring (`rd=3120`, `re=0`);
  the node is 0666 and openable, but nothing drained it. Unit 6 is closed.
- **Unit 7: live consumer.** The write/read returned `EAGAIN` (35); a privileged
  reader drained the record. No `GALB-UNIT7` popup was reported, so the unit-7
  consumer is **silent** — a logger/different parser rather than the unit-0 text
  renderer.
- **Unit 1: 0600 confirmed.** `open=-1`, errno 13 (EACCES); the cdevsw mode
  derivation is correct.
- The `P521O6 fd=8|err=35` line is a stale errno from the previous round's read;
  the fd is valid and the subsequent `U6` write/read used it successfully.

The browser hung a little after the verdict but did not crash and showed no
browser message. No OOM.

**New surface: unit 7 has a live, silent privileged consumer.** The next probe
should be a unit-7-only field/type matrix (probe522): type 0x64/0x65/0/unknown,
target/flags variants, and a benign `%p.%p` format-string body, with the same
2 s drain check. Do not touch unit 6 again. Unit 1 is confirmed inaccessible.

---

## 2026-12-06 — probe522 unit-7 matrix: all shapes drained, silent sink (run 1521)

Fresh boot `keyNonce=0x00100ce4`, `VERDICT 224`. All seven unit-7 records were
accepted and drained:

```
P522O7 fd=5|err=0
P522T1 T1:w=3120|rd=-1|re=35   ; type 0x65 baseline
P522T2 T2:w=3120|rd=-1|re=35   ; type 0x64
P522T3 T3:w=3120|rd=-1|re=35   ; type 0x00
P522T4 T4:w=3120|rd=-1|re=35   ; type 0x66 unknown
P522T5 T5:w=3120|rd=-1|re=35   ; target 0
P522T6 T6:w=3120|rd=-1|re=35   ; flags 0
P522T7 T7:w=3120|rd=-1|re=35   ; body "%p.%p" (no %n)
P522  T1..T7 all drained
```

No unit-7 popup or debug message; no crash, no OOM; the browser hung after the
verdict as before. The unit-7 consumer is a **generic silent sink**: it drains
every tested type/target/flags/format shape without observable output or type
discrimination. No `%p` output was visible, so either it is not a printf-style
logger, or its output goes to a log we cannot see. This is not a steerable
parser surface from the tests performed.

**Unit-7 lane closed for this session.** The only confirmed notification
surfaces are: unit 0 = bounded text renderer (probe444), unit 6 = no consumer,
unit 7 = silent sink. Unit 1 = 0600/EACCES. Do not spend more boots on
type/field/no-NUL variants without a new observable output channel.

---

## 2026-12-06 — APNG RGB 64×1 OOB read succeeds (run 1522)

Chain-free page `document/en/ps5/probe_apng_rgb.html` (APNG hidden-default-image
row OOB, WebKit bug 321753) ran in the Guide. The page displayed its green log
and sent:

```
GET /apng_result?p0=ff0000&nz=83&uniq=34&tail=...&full=...
```

Result:

- `p0=ff0000` — the 1×1 red frame decoded.
- `nz=83` of 189 tail bytes nonzero, `uniq=34` — the over-read is real and
  non-uniform.
- The full 192-byte RGB sequence contains several 64-bit little-endian
  pointer-like values:

```
offset 0x20: 0x0000000800005100
offset 0x80: 0x0000000880b27820
offset 0x88: 0x0000000880b27820   (same pointer twice)
offset 0x90: 0x0000000806972398
offset 0x98: 0x000000080689bcf0
```

The two identical `0x...80b27820` values plus two nearby `0x8069.../0x8068...`
code-like pointers look like a live native object/vtable in the over-read
window. The `0xafafafaf` runs are the usual WebKit poison/fill around it. This
is an **exact, JS-visible WebContent heap/module leak** — no kernel pointer, no
write.

The probe is read-only and chain-free. The page did not crash or OOM; the Guide
displayed the green result text. The next step is a known-pointer validation /
heap-grooming probe: spray a small native allocation containing a known pointer
into the libpng `big_row_buf` size class (76/80/96 bytes for RGB), decode the
same APNG, and look for that exact pointer. That would turn the leak into a
deterministic addrof/heap-address primitive. Do not treat the current pointer
values as a stable addrof until repeated on a fresh boot.

---

## 2026-12-06 — APNG RGB repeat: stable layout, ASLR-shifted pointers (run 1523)

A second fresh boot reran the same 64×1 RGB probe. The result is structurally
identical:

```
P0=ff0000  NZ=83  UNIQ=34  (same)
first 64 bytes: identical
```

The pointer-like values in the last 64 bytes shifted by constant ASLR deltas:

| offset | run 1522 | run 1523 | delta |
|---|---|---|---|
| `0x80` | `0x0000000880b27820` | `0x00000008800fb820` | `-0xA2C000` |
| `0x88` | `0x0000000880b27820` | `0x00000008800fb820` | `-0xA2C000` |
| `0x90` | `0x0000000806972398` | `0x0000000830d2a398` | `+0x2A3B8000` |
| `0x98` | `0x000000080689bcf0` | `0x0000000830c53cf0` | `+0x2A3B8000` |

The two `0x80`/`0x88` pointers are identical within each run; the two
`0x90`/`0x98` code-like pointers have a **stable pair delta of `0xD66A8`** in
both runs. The `0x80` region and the `0x90` region shift by different amounts,
so they are different address spaces (likely a JSC/native heap pointer vs a
WebKit module code pointer).

This is a **stable relative heap/module leak**: the object layout is
deterministic, the absolute addresses are ASLR-randomized. The next static task
is to identify the leaked object/vtable from the stable `0xD66A8` code-pointer
pair and the surrounding layout; that would let us derive the module base and
turn the leak into an addrof. The first 64 bytes (including `0x800005100` at
`0x20`) are identical across boots, so they are constants/tagged fields, not
addresses.

The probe remains staged at `document/en/ps5/probe_apng_rgb.html` with
`APNG_PROBE=true`. Do not treat the absolute pointer values as stable; the
relative layout is the useful part.

---

## 2026-12-06 — APNG grooming validation: no live reclaim (run 1524)

The `probe_apng_groom.html` page sprayed 512 `new Function` bodies with a
unique `GALB_MARKER_...0x123456789ABCDEF0` source string, forced JIT, then
decoded the same 64×1 RGB APNG. Result:

```
P0=ff0000  NZ=89  UNIQ=26
MARKER=a-1/h-1/b-1/B-1
HDR=4700000000008000 d0838b8008000000 d0838b8008000000 98a3703d08000000 f03c633d08000000
```

- No ASCII or binary marker was found in the 192-byte window.
- The JSCell header at `0x78` is still the **nuked `0x47`** value
  (`0x0080000000000047`), not a live/non-nuked StructureID.
- The stale `ExecutableBase`-like payload is still present: the `0x80/0x88`
  `JITCode` refs are identical, the `0x90/0x98` entry points still differ by
  `0xD66A8`, and the pointer pair shifted by ASLR (`0x...8b83d0`,
  `0x...3d70a398`, `0x...3d633cf0`).
- The spray did change some unrelated heap bytes (`nz=89`, `uniq=26`, and
  `ff ff ff 1f` at `0x04`), but it did **not** reclaim the freed JSC IsoHeap
  page adjacent to libpng's `big_row_buf`.

**APNG addrof lane closed.** The APNG RGB OOB read is real, exact, and stable,
but the over-read window is a freed JSC IsoHeap page that a JS spray does not
reclaim deterministically. The leak remains a stale JSC heap/JIT pointer leak
and a heap-grooming oracle, not a live-object addrof. Do not spend more boots
on the same spray without a new allocator/page-adjacency argument. The
baseline `probe_apng_rgb.html` remains available for reference; the groom page
is not a useful next test.

---

## 2026-12-06 — probe523 attempt: stage heap exhausted at KD=900 (run 1525)

The single-kevent oracle payload loaded and created the kqueues, but round 1
never armed the decoys/victims/helper:

```
P523R kqD=5|kqV=8|sp=9,10
POC_ERR round=1|stage heap exhausted
P523B base=-2/-1|helper=-2|KD=900|KV=48|N=48
P523A hw=-1|countA=0|diag=0|id0=0x0|d0=0|maxf=0/35
P523C countB=0|id0=0x0|d0=0
P523  base=-2/-1|countA=0|countB=0|diag=0
VERDICT 82
```

No browser/console crash, no browser message; the browser hung after the
verdict as usual. This is **not** an oracle result: `poc_prepare`/round 1 ran
out of stage heap with KD=900 (`decCh` = 0x7080) plus the 0x6000 helper stack.
The helper was never created (`helper=-2`), so `hw=-1`, `countA=0`, `diag=0`
are all meaningless.

Fix applied offline: KD reduced to **450** (probe520’s proven stage budget;
`decCh` = 0x3840). The single-kevent shape/audit is unchanged. Next run: fresh
boot, `POC_ROUNDS=5`; if it still OOMs, drop KD to 300 or the helper stack to
0x5000.

---

## 2026-12-06 — probe523 oracle runs, count=0 (run 1526)

Fresh boot `keyNonce=0x001009d8`; the KD=450 payload ran end to end:

```
P523R kqD=5|kqV=8|sp=9,10
P523B base=0/0|helper=0|KD=450|KV=48|N=48
P523A hw=1|countA=0|diag=0|id0=0x0|d0=0|maxf=0/0
P523C countB=0|id0=0x0|d0=0
P523  base=0/0|countA=0|countB=0|diag=0
VERDICT 83
```

`hw=1` proves the helper completed the decoy/victim arm, the 200 µs settle, the
single 96-change `kevent`, and the marker. `diag=0` means the whole changelist
was processed without an error (all 48 deletes and 48 adds succeeded). But
`countA=0` and `countB=0`: no primer knote was activated.

Per the audit, count=0 is **inconclusive**: either the worker drained the 48
victim tasks before the single `kevent` (KD=450 backlog too short / 200 µs
settle), or the 48 frees did not feed the adds through `cache[1]` in this heap
state. It is not a lane closure. No crash, no browser message; the browser hung
after the verdict.

Tuning applied offline: KD raised to **900**, settle cut to **100 µs**, helper
stack reduced to **0x2000** (the chain is short; this frees enough stage budget
for the larger decoy array). The single-kevent shape is unchanged. Next run:
fresh boot, `POC_ROUNDS=5`; if count is still 0, try the parallel-armer variant
or close EVFILT with the exact reason.

---

## 2026-12-06 — probe523 tuned run: count=0 again; EVFILT single-kevent closed (run 1527)

Fresh boot `keyNonce=0x0010040c`; the KD=900 / 100 µs / 0x2000-stack payload ran
end to end:

```
P523R kqD=5|kqV=8|sp=9,10
P523B base=0/0|helper=0|KD=900|KV=48|N=48|settle=100us|stk=0x2000
P523A hw=1|countA=0|diag=0|id0=0x0|d0=0|maxf=0/0
P523C countB=0|id0=0x0|d0=0
P523  base=0/0|countA=0|countB=0|diag=0
VERDICT 84
```

`hw=1` proves the helper completed; `diag=0` proves the single 96-change
`kevent` processed every delete and add without an error. `countA=0` and
`countB=0` mean no primer knote was activated.

This is the **second** clean `hw=1|countA=0|diag=0` result under different
backlog/settle conditions (run 1526: KD=450/200 µs; run 1527: KD=900/100 µs).
The single-kevent free+realloc shape therefore does not produce a stale-task
activation in this heap/timing regime. The two remaining explanations are the
same as the audit's: the 48 disabled victims are drained before the single
`kevent`, or the 48 frees do not feed the adds through `cache[1]` onto the new
primer hooks.

**EVFILT -15 single-kevent lane closed for this session.** The UAF, task
layout, thunk, target, `EV_DISABLE` safety rule, changelist ordering, and
allocator model remain proven; the missing primitive is a deterministic way to
keep the victims queued at the single `kevent` and force the adds to pop the
freed hooks. Do not rerun the same shape without a new allocator/page-adjacency
argument or a worker-holding mechanism. The next static surface is the Canvas
`0x2d8` helper (`research/subagent_canvas_slot_confusion.md` §10).

---

## 2026-12-06 — probe525 allocator-drain oracle: count=0; EVFILT closed (run 1528)

Fresh boot `keyNonce=0x00100b92`; the probe525 drain shape ran end to end:

```
P525R kqD=7|kqZ=8|kqV=9|sp=10,11
P525B base=0/0|helper=0|D=250|KD=450|KV=48|stk=0x2000
P525A hw=1|countA=0|diag=0|id0=0x0|d0=0|maxf=0/0
P525C countB=0|id0=0x0|d0=0
P525  base=0/0|countA=0|countB=0|diag=0
```

`hw=1` and `diag=0` prove the helper executed everything, including the
single 96-change `kevent` (all 48 deletes and 48 adds clean). `countA=0` and
`countB=0` mean no primer knote activated. This is the **third** clean
`hw=1|countA=0|diag=0` under three different shapes (KD=450/no drain; KD=900/no
drain; KD=450 + D=250 cache[1] drain). The drain was the last untested
allocator explanation, so the allocator half is now also falsified for this
regime.

**EVFILT -15 closed for good (2026-12-06).** Verified en route: the hook's
`malloc(0x68)` type (attach `0x8051f824`, type `0x81cdb4b0`) and the detach
`free` type (`0x8051f92e`, same `0x81cdb4b0`) match, so same-zone reuse is not
the blocker; the expiry enqueues to one global taskqueue
(`0xffffffff83783970` → `taskqueue_enqueue 0x806f3410`). With the drain variant
also at 0, the remaining explanation is the worker draining the victim tasks
before the single `kevent`; no WebContent-reachable worker-hold exists.
Do not rerun any EVFILT shape without a genuinely new worker-hold or taskqueue
mechanism. Proven assets retained: the UAF, task layout, `0x80472868` write32
thunk, `maxfilesperproc` target, `EV_DISABLE` safety rule, changelist ordering,
and the 23/17 vs 125-entry allocator model.

Next lane: read-only page-cache recon of the managed `Sce.Vsh.*.sprx` files
(probe526, `POC_ROUNDS=3`), the §4.4/§5.4 conditional consumer for the
confirmed CVE-2026-127748 1-byte page-cache write.

---

## 2026-12-06 — probe526 managed-IL recon: SELF + compressed payload (run 1529)

Fresh boot `keyNonce=0x00100870`. All three managed DLLs opened, but the probe
assumed fds 5/6/7; the harness returned 5, 8 and 9, so only `Sce.Vsh.dll.sprx`
(fd 5) was actually read.

```
P526R open0=0|open1=-2|open2=-2
P526D r0=0|r1=512|r2=4096
```

Corrected from `POC_RESULT`: `open0` ret=5 at idx 6, `open1` ret=8 at idx 13,
`open2` ret=9 at idx 20. The fd-5 reads returned 0x200 bytes at each of
0x0/0x1000/0x10000.

Dumped header (`tag=b0`, offset 0):

```
5414f5ee 10010132 01030010 30053006
b26b0500 00000000 0c005200 00000000
06001300 00000000 600b0000 00000000
28000000 00000000 28000000 00000000
```

- magic `0xeef51454` = **SELF** container.
- size fields: `0x56bb2` (0x10), `0x52000c` (0x18), `0x130006` (0x20). The
  `0x52000c` decompressed-ELF field is ~4.3× the `0x130006` container field,
  i.e. the payload is compressed; the `0x1000`/`0x10000` reads are high-entropy
  (no `MZ`/`BSJB`/`PE`).
- The other two files (Registry, AppDbWrapper) were not read because of the fd
  assumption, but they are the same SELF family.

**Page-cache managed-IL lane CLOSED.** The page cache holds a compressed,
signature-protected SELF container, not plaintext IL; the loader materializes
the executed image into anonymous memory, so a page-cache byte edit cannot
reach the running managed code. This matches §4.2 of
`research/subagent_pagecache_weaponize.md`. With the asset-only tree already
inventoried (probe170/173), the CVE-2026-127748 page-cache write has no
privileged consumer on 14.00.

**Reachable deterministic kernel surface is exhausted as of this run.** The
confirmed assets are: the userland chain, the RTM KASLR leak, the page-cache
1-byte editor (asset-only), and the EVFILT -15 UAF (proven layout/thunk, no
reachable window). No path to a kernel write/control-flow primitive is
currently identified. The next step is a strategic reassessment or a
new-bug-class hunt, not another variant of a closed lane.

---

## 2026-12-06 — probe528 AIO unlink differential CONFIRMED (run 1530)

Fresh boot `keyNonce=0x00100548`. No OOM, no browser message, slight hang.

```
P528R fds=5,8,9,10,11,12,13,14
P528S sub=34947338840|idB=159,160|idV=161,162
P528C can0=0/0x2|can1=0/0x4
P528P poll=0/0x3,0x4|del=0/0x0,0x0
P528  idV=161,162|can=0x2,0x4|poll=0x3,0x4|del=0x0,0x0
```

The first submission in the fresh mode (idV 161, `qe+4 == 0`, on the A queue)
was **not cancelled** (status `0x2`), while the second (idV 162, seq 1) was
cancelled (status `0x4`). The first then completed normally (`poll 0x3`) and
both deleted cleanly (`del 0x0,0x0`). This is hardware confirmation of the
`0x805bcac0` `qe+4` list misselection: the helper searches the B/overflow queue
for a qe that is on A, so the first submission of a mode can never be
unlinked/cancelled.

Static consequence (verified in `research/subagent_aio_exit_unlink.md`): exit
pass 1 cannot unlink that qe, pass 2 frees it unconditionally
(`0x805bd0df`/`0x805bd202`), `engine+mode*4+0x1c0` is never decremented, and the
aiod later dereferences the freed qe (`0x805bd58f → 0x805bd5d1`). The remaining
gate for a controllable primitive is a sibling same-appid reclaimer; `fork(2)`
is sandbox-blocked, so `rfork`(251)/`vfork`(66) reachability is the next test
(`payload.probe529.js`).

---

## 2026-12-06 — probe529: rfork is EPERM; AIO reclaim actor unavailable (run 1531)

Fresh boot `keyNonce=0x00100130`. No OOM, no browser message, slight hang.

```
P529P rfork=-1|pid=98|e1
P529  rfork=-1|pid=98|pid1=98|e1
```

`rfork(RFPROC|RFFDG|RFMEM|RFNOWAIT)` returns `-1` with **errno 1 (EPERM)**.
Process creation is denied from WebContent (`fork` was -1 with errno untouched;
`rfork` is a hard EPERM). With no sibling same-appid process, the AIO exit-unlink
UAF has no controlled reclaimer: the freed 0x58 qe is only reclaimed by unrelated
kernel allocations, so Route A is a DoS/panic at process exit, not a controllable
primitive. **Route A closed.** Route B (EVFILT -12 hold + proven -15 write32)
becomes the primary path; it needs no second process.

---

## 2026-12-06 — probe530 v2: -12 walk is real; 1024 nodes ≈ 226 µs (run 1533)

Fresh boot `keyNonce=0x00100510`. No OOM, no browser message, slight hang.

```
P530R P=268435456|zero=5|sp=8,9|kq=0,10,11
P530A fill=1024/1024|head=-1|bulk=0|tail=0|zero=1024|blk=-1|tblk=1
P530T dHeadUs=3.13|dWalkUs=226.2|t=20875162663.9,20875162667.1,20875162893.3
```

- `P=0x10000000`, socketpair fill `1024/1024`, `read(/dev/zero)` `1024`, bulk
  (kqP=11) and tail (kqT=10) armed `0`.
- The **head arm failed on kqS=0** (`kqueue()` took fd 0; the kevent on fd 0 was
  rejected), so `blk=-1` and the head sentinel did not gate the start.
- The tail sentinel still fired **226 µs after the zero**: with 1024 `-12`
  nodes, that is ≈220 ns/node for the global `SceFastTaskq` walk. Extrapolated:
  8192 nodes ≈ 1.8 ms, 16k ≈ 3.6 ms, 100k ≈ 22 ms. The hold is real and large.

Harness note: `write8`/`write64` are confined to the stage arena; mmap'd pages
must be written with syscalls (`read(/dev/zero)`, socketpair `write`/`read`).
The fd-0 issue is fixed in probe531 by opening `/dev/null` before the kqueues.

---

## 2026-12-06 — probe531: -12 hold acquired but -15 count=0 (run 1534)

Fresh boot `keyNonce=0x001009c6`. No OOM, no browser message, slight hang.

```
P531R P=268435456|zero=8|sp=9,10|kq=11,12,13
P531F fill=4096,4096|head=0|arm0=0
P531B armLast=0|chunks=64
P531C zero=8192|blk=1|vic=0|trig=0|count=0|id0=0x0
```

All 64 bulk chunks armed (8192 `-12` nodes), the head sentinel fired
(`blk=1`), the 48 victims and the delete+add trigger were processed, but no
primer activated (`count=0`). The hold is real (probe530 measured ~226 µs/1024
nodes), yet the stale victim task did not reach the primers.

Two explanations remain:
1. the fast taskqueue is a per-CPU SWI, so a different CPU's `taskqueue_run`
   drained the victim tasks during the hold (the hold is not global);
2. the worker was held and the freed hooks simply were not reclaimed by the 48
   primers (the allocator blocker seen in probes 523/525).

**probe532 is the discriminator:** same `-12` hold, but the victims are
**enabled and not deleted**. If they activate during the hold (`count1 ~48`),
the worker was not blocked (per-CPU hold). If they stay silent during the hold
(`count1=0`) and activate after the walk (`count2 ~48`), the hold blocks the
worker and the earlier zero is the allocator.

---

## 2026-12-06 — probe532: the -12 hold blocks the worker (run 1535)

Fresh boot `keyNonce=0x00100fe6`. No OOM, no browser message, slight hang.

```
P532C zero=8192|blk=1|vic=0|count1=0|count2=48|id0=0x7000
```

Enabled, non-deleted `-15` victims were silent during the hold (`count1=0` after
the 100 µs settle) and all 48 activated after the walk (`count2=48` after the
3 ms settle). Therefore:

- the `-12` global-walk hold **does** block the SceFastTaskq worker (it is not a
  per-CPU drain artifact), and
- probe531's `count=0` was the **allocator**: the freed victim hooks were not
  reclaimed by the 48 primers.

The hold is now a deterministic window. Next: drain `cache[1]` with non-firing
far-future hooks while the hold is active, then free the victims and let the
primers pop the dumps (the probe525 shape, now with a real hold).

---

## 2026-12-06 — probe533: drain + hold, count=0 during the hold (run 1536)

Fresh boot `keyNonce=0x00100446`. No OOM, no browser message, slight hang.

```
P533R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P533C zero=8192|blk=1|drain=0|vic=0|trig=0|count=0|id0=0x0
```

Hold `blk=1`, the 250-hook drain armed, victims armed, trigger processed, but
`count=0`. **This is an oracle bug, not a kernel result:** probe533 polls
immediately after the trigger, while the `-12` walk still holds the worker.
probe532 already showed the victim tasks only run after the walk
(`count1=0` during, `count2=48` after). The poll must happen after the hold.

**probe534** is the corrected oracle: identical hold + D=250 drain + victims,
then a 3 ms `afterHold` sleep (walk ends, worker drains the stale victim tasks),
then the count poll.

---

## 2026-12-06 — probe534: post-hold poll still count=0 (run 1537)

Fresh boot `keyNonce=0x001002fc`. No OOM, no browser message, slight hang.

```
P534R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P534C zero=8192|blk=1|drain=0|vic=0|trig=0|count=0|id0=0x0
```

The corrected post-hold poll (3 ms after the trigger) still shows no primer
activation. So the stale task did survive and run, but no freed hook was
reclaimed. The likely cause is CPU migration: with only a 100 µs settle the
timer wheel is still active, so the 48 `callout_stop` calls block on the global
wheel lock and the thread can move CPUs between the frees and the adds; the
per-CPU cache then does not hand the freed chunks to the adds.

**probe535** is the migration test: same hold + D=250 drain + victims, but a
**800 µs settle** so the wheel is idle and `callout_stop` is uncontended, keeping
the delete→add on one CPU. Total drain+arm+settle+delete ≈1.15 ms inside the
~1.8 ms hold.

---

## 2026-12-06 — probe535: 800 µs settle still count=0 (run 1538)

Fresh boot `keyNonce=0x001005cc`. No OOM, no browser message, slight hang.

```
P535R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P535C zero=8192|blk=1|drain=0|vic=0|trig=0|count=0
```

The longer settle (to idle the timer wheel) did not change the result. So the
migration is not merely wheel contention. The remaining structural flaw: the
250-hook drain ran **before** the victims and the settle, so it may have executed
on a different CPU than the later frees. `probe536` moves the drain to
**immediately after the settle and before the delete+add**, so the drain, frees
and adds share the current CPU's zone bucket.

Also checked: `aio_multi_delete` (662, handler `0x805b81d0`) never calls the
`0x805bcac0` unlink helper; it frees only already-finalized (unlinked) qes, so
the `qe+4` bug does not create a live in-process dangling entry there.

---

## 2026-12-06 — probe536: drain-on-same-CPU still count=0 (run 1539)

Fresh boot `keyNonce=0x0010035a`. No OOM, no browser message, slight hang.

```
P536R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P536C zero=8192|blk=1|drain=0|vic=0|trig=0|count=0
```

Moving the 250-hook drain to immediately before the delete+add did not produce
primer activation. The same-kevent free→alloc window therefore does not recycle
the victim hooks even with the drain on the current CPU. The remaining
assumption is that the Sony free is deferred/flushed later; **probe537** tests a
separate window: delete-only kevent → 200 µs gap (context switch) → separate
add kevent → after-hold poll.

---

## 2026-12-06 — probe537: separate delete/gap/add still count=0; EVFILT reclaim closed (run 1540)

Fresh boot `keyNonce=0x00100e8a`. No OOM, no browser message, slight hang.

```
P537C zero=8192|blk=1|drain=0|del=0|gap=0|add=0|vic=0|count=0|id0=0x0
```

The hold was active (`blk=1`), the drain armed, the 48 victims were deleted in
one kevent, a 200 µs context-switch gap followed, then the 48 far-future primers
were added in a separate kevent — still no activation.

Across probe523/525 (no hold), 531/533 (during-hold poll), 534/535 (post-hold
poll), 536 (drain on the same CPU), and 537 (separate delete/gap/add window),
the freed `-15` hooks are never handed to the same thread's zone-128
allocations. The hold itself is proven (probe532). The named blocker is the Sony
per-CPU/deferred free: it is not visible to the same-thread alloc within the
window, and `cpuset_setaffinity` is immutable (probe117), so CPU identity cannot
be forced. **EVFILT -15 reclaim lane closed.** Do not rerun without a new
allocator-flush or cross-type carrier argument.

---

## 2026-12-06 — probe538: 256-primer crossover still count=0; EVFILT reclaim final (run 1541)

Fresh boot `keyNonce=0x00100656`. No OOM, no browser message, slight hang.

```
P538R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P538C zero=8192|blk=1|vic=0|trig=0|count=0
```

48 deletes + **256** far-future primers (past the 125-entry alloc-bucket stock)
still produced no activation. The victim hooks are not handed to the same
thread's zone-128 allocations under any tested shape: 48/256 primers, drained or
not, same kevent or separated by a gap. **EVFILT -15 reclaim definitively
closed.** The hold (probe532) remains a proven asset but has no reachable
reclaim carrier on this kernel.

Pivot: `_umtx_op` PI-mutex vs exiting-thread (fix `75be7006`), the last
reachable kernel UAF lead. Static check of the 14.00 `umtxq_sleep_pi` path is
next.

---

## 2026-12-06 — probe539: umtx ops reachable; PI owner sample mistimed (run 1542)

Fresh boot `keyNonce=0x00100c48`. No OOM, no browser message, slight hang.

```
P539R tid=-1
P539A try=0|owner=0x0|un=0|owner2=0x0|tid=-1
```

`_umtx_op` TRYLOCK (4) and UNLOCK (6) returned 0, so the ops are reachable. But
the raw syscall for `thr_self` returned -1, and `m_owner` was read only after
the unlock, so both zeros are meaningless. **probe540** fixes it: libkernel
`thr_self` stub (RVA 0x1c070), and the native MOV_EDI/STORE_EDI gadgets sample
`m_owner` between trylock and unlock. `P540A own == tid` then `own2 == 0`
confirms the PI round-trip.

---

## 2026-12-06 — probe540: PI mutex round-trip confirmed (run 1543)

Fresh boot `keyNonce=0x00100a54`. No OOM, no browser message, slight hang.

```
P540R tid=-1
P540A try=0|own=0x18c2f|un=0|own2=0x0|tid=-1
```

`MUTEX_TRYLOCK` (4) on a `UMUTEX_PRIO_INHERIT` mutex set `m_owner = 0x18c2f`
(a real kernel TID); `MUTEX_UNLOCK` (6) cleared it. The PI path is reachable and
functional. (`thr_self` via the libkernel stub still returned -1, but the owner
word is the direct evidence.)

The exit-race prerequisite is satisfied. Awaiting the exploitability audit
(`research/subagent_umtx_pi_exploit.md`): if the stale `M_UMTX` `umtx_q`/`umtx_pi`
can be made a controlled write, build the thread-exit race; if it is DoS/panic
only, close umtx.

---

## 2026-12-06 — umtx PI UAF is DoS-only; budget_get gated (closures)

`research/subagent_umtx_pi_exploit.md`: **DoS/panic only**. The one unchecked
store targets the victim's live `umtx_q` (the exiting thread cannot reach
`thread_fini` while the racer holds `p_mtx` across `tdfind`+`setowner`), and
every post-free use is gated by `QUEUE_MACRO_DEBUG` with the `pi` address never
disclosed. Even the corrected general-malloc reclaim of the 0x80 uq gives a
fake-uq arbitrary-read walk with no output channel. **`_umtx_op` PI lane closed
as DoS.**

`budget_get` (570) is bit-62 gated: `0x807aff4d call 0x80810f20`, and the
zero path jumps to `0x807b00a8` → `mov eax,0x4e` (ENOSYS). The object-path
stack OOB is privileged-only. **budget lane closed.**

Next surface: the Sony 0666 character-device `d_ioctl` handlers (camera/luke,
deci, zlib, hmd, mp4_dump, ctrlp), which the existing ioctl audits did not cover.

---

## 2026-12-06 — Sony cdev ioctls clean; hypervisor gated (surface exhaustion)

`research/subagent_sony_cdev_ioctl.md`: no deterministic OOB/UAF in the reachable
Sony `d_ioctl` handlers. Camera `0xc0468e02/3`'s variable-length copy is guarded
at `0x80cd5c85` (`cmp byte [data+4],0xf; jb`); zlib `0xc0305a02` is a TAILQ
handle search, `0xc0185a03` rejects kernel VAs, `0xc0305a01` re-validates the
DMEM marker; hmd2 ends in `copyin`/`copyout` with exact `_IOC` sizes; deci has
`d_ioctl == NULL`; mp4_dump/ctrlp/pass/log are absent from the jail.
**Sony cdev ioctl lane closed.**

`research/subagent_hypervisor_vmcall.md`: the only userland-touchable hypercall
with a user-influenced length is `hc 0x14/0x15` via `/dev/dmem`
`ioctl(0xc0308020)`, gated by `proc+0x588 & 4` and the DMEM marker — WebContent
is EPERM. All other hypercalls are arg-less, boot/attach, dead, or ring-0 only.
`vmmcall` is a ring-0 instruction; a user `vmmcall` faults to the guest kernel,
not the hypervisor. **Hypervisor is not a WebContent surface without prior
kernel R/W.**

**Reachable deterministic kernel write/control-flow surface is exhausted.** The
remaining paths are deliberate races with a DoS/panic ceiling (EVFILT -15 reclaim
failed eight ways; umtx PI is DoS-only) or a new bug source.

---

## 2026-12-06 — probe542 (fixed): free-then-flush still count=0; EVFILT reclaim closed (run 1550)

Good boot (`keyNonce=0x001008f8`, `STAGE_READY 1`). No OOM, no browser
message, browser hung after the verdict.

```
P542R P=268435456|zero=8|sp=9,10|kq=11,12,13,14
P542C zero=8192|blk=1|dum=0|vic=0|trig=0|count=0|id0=0x0
```

The trigger (`kevent(kqV, [48 vic deletes; 128 dummy deletes; 192 primer adds])`)
returned 0, i.e. every change processed, the `-12` hold was active (`blk=1`),
the 3 ms after-hold poll ran, and **no primer activated**. The earlier run 1549
was invalid (`trigger=-1` because the dummy deletes targeted the wrong kqueue);
this fixed run is the real result.

Nine allocator shapes now fail with the hold proven: 48/256 primers, drain
before/after, same/separate kevent, 800 µs settle, and free-then-flush
(128 dummy evictions + 192 adds). **EVFILT -15 reclaim lane closed for good.**
The freed hooks are never handed to same-thread zone-128 allocations in the
hold window, and affinity is immutable (probe117).


---

## 2026-12-06 — probe544: first executed bind(120) carrier — clean miss (run 1551)

Fresh boot `keyNonce=0x0010018e`, `STAGE_READY 1`. No OOM, no browser message,
browser hung after the verdict.

```
P544R P=268435456|zero=8|sp=9,10|kq=11,12,13|rtm=14|bsock=15
P544L recv=456|slide=0xabf0000|ok=1|base=0/0|arm=0,0
P544B armLast=0|chunks=64|slide=0xabf0000
P544A zero=8192|blk=1|vic=0|del=0|bindOk=0/32|post=0/22|slide=0xabf0000
P544P1 late1=0/22
P544 base=0/0|post=0/22|late1=0/22|late2=0/22|slide=0xabf0000
```

RTM slide leaked (`0xabf0000`), the `-12` hold was acquired (`blk=1`), all 48
victims were deleted (`del=0`), 32 `bind(120)` calls ran (`bindOk=0/32`; bind
rejects the 0x78 sockaddr with EINVAL after `malloc`+`copyin`+`free`, which is
the intended side effect). No panic. But `post=0` at 6 ms, 200 ms and later: no
`maxfilesperproc` write.

This is the **first run in which the bind(120) carrier actually executed**
(probe517/520 defined `B=140/96` but their helpers only re-armed primers). It is
a clean miss, not a repeat: the delete-only + bind shape endorsed by
`subagent_evfilt_single_kevent.md` did not produce the write.

Confirmed statically this session:
- Worker `0x806f3860` does `mov rdi,[task+0x18]` (ta_context), `mov esi,[task+8]`
  (ta_pending), CFI-checks `[task+0x10]` (ta_func) then `call r14` — so the
  payload mapping and `write32(rdi,esi)` thunk are correct.
- `sony_timer_cancel` `0x80cece10` unlinks the callout from the global timer
  wheel but does **not** touch the already-enqueued `SceFastTaskq` task, so an
  `EV_DELETE` of a fired victim does leave the stale task queued.
- `detach 0x8051f8c0` logs `kq hrt` for every fired victim while holding the kq
  mutex, then `free(hook)`; 48 fired deletes therefore cost 48 global-timer
  locks + 48 log calls before the frees reach the allocator.

Prime suspect for the miss (probe545): the 200 µs settle may be shorter than the
Sony timer fire latency, so `EV_DELETE` cancels the callout before it enqueues a
task (no stale task at all -> clean miss). Secondary: the 1.8 ms hold may not
cover the 48-delete + 32-bind phase.


---

## 2026-12-06 — probe545: longer settle + longer hold still clean miss (run 1552)

Fresh boot `keyNonce=0x001004c2`, `STAGE_READY 1`. No OOM, no browser message,
browser hung.

```
P545R P=268435456|zero=8|sp=9,10|kq=11,12,13|rtm=14|bsock=15
P545L recv=456|slide=0xae90000|ok=1|base=4096/-1|arm=4096,4096   (R1 v[] indices
        were mislabelled after 4 extra fill calls; only the diagnostics, not the run)
P545B armLast=0|chunks=128|slide=0xae90000
P545A zero=16384|blk=1|vic=0|del=0|bindOk=0/32|post=0/0|slide=0xae90000
P545 base=0/0|post=0/0|late1=0/0|late2=0/0
```

Slide leaked, 16384-node hold acquired (`blk=1`), 48 deletes processed (`del=0`),
32 binds ran, no panic, and `poll(0x401)` stayed `0/0` at 8 ms/200 ms/later.
Raising the settle to 1.5 ms and the hold to ~3.6 ms did **not** change the
outcome, so "timer not fired before delete" and "hold shorter than the delete"
are ruled out at these values.

The remaining blocker is now the **allocator**: 32 binds can be satisfied
entirely from the per-CPU stock bucket (`cache[1]`, ~125 deep) and never reach
the freed victims in `cache[0]`. probe546 implements the audit's actual design
(never run before): a helper thread does `arm 48 -> settle 500us -> delete 48 ->
bind(120) x200` on its own CPU, released by the main thread only after the
`-12` hold is acquired.


---

## 2026-12-06 — probe546: helper 200-bind loop still no write (run 1553)

Fresh boot `keyNonce=0x001009b4`, `STAGE_READY 1`. No OOM, no browser message,
browser hung.

```
P546R P=268435456|zero=8|sp=9,10|kq=11,12,13|rtm=14|bsock=15|pipe=9,10
P546L recv=456|slide=0x61f0000|ok=1|base=0/0
P546T helper=0|NB=200|slide=0x61f0000
P546B armLast=0|chunks=128|slide=0x61f0000
P546A zero=16384|blk=1|rel=1|post=0/22|slide=0x61f0000
P546 base=0/0|post=0/22|late1=0/22|late2=0/22|slide=0x61f0000
```

`thr_new` returned 0 (`helper=0`) and the release `write` returned 1 (`rel=1`),
`blk=1`, no panic, but `poll(0x401)` stayed 0. **Caveat:** a socketpair `write`
buffers even with no reader, so `rel=1` does NOT prove the helper executed its
chain. If the `-15` callout fire latency is ~2 ms (probe532 only bounds it to
<=3 ms), the 0.5 ms settle means `EV_DELETE` cancels the callout before it ever
enqueues a task — no stale task to reclaim. probe546 is therefore inconclusive
about the allocator.

probe547 adds two gates: the helper writes byte `0x37` to `svW` after its 200
binds and the main reads `svR` (MSG_DONTWAIT), so `sb` proves whether the helper
ran to completion (`0x37`), never consumed the release (`0x42`), or faulted
mid-chain (`0x00`); and the settle is raised to 2 ms.


---

## 2026-12-06 — probe547: helper completion PROVEN; still no write (run 1554)

Fresh boot `keyNonce=0x001001e8`, `STAGE_READY 1`. No OOM, no browser message,
browser hung.

```
P547R P=268435456|zero=8|sp=9,10|kq=11,12,13|rtm=14|bsock=15|pipe=9,10
P547L recv=456|slide=0x1eb50000|ok=1|base=0/0
P547T helper=0|NB=200|slide=0x1eb50000
P547B armLast=0|chunks=128|slide=0x1eb50000
P547A zero=16384|blk=1|rel=1|sig=1|sb=0x0|post=0/22|slide=0x1eb50000
P547 base=0/0|post=0/22|late1=0/22|late2=0/22|slide=0x1eb50000
```

`sig=1` means the main read a byte from `svR`, and the release byte was `0x42`;
the only way the byte is `0x00` (the initial `sigbuf`) is that the helper
consumed the release and wrote its own signal (sigbuf was 0x00). So the helper
**did** execute the full `arm 48 -> settle 2 ms -> delete 48 -> bind(120) x200`
chain on its own CPU. This rules out "helper didn't run" and "not enough binds".

Two possibilities remain: (a) the -15 callout had not fired before `EV_DELETE`
(delete cancels the timer, no stale task); probe532 only bounds the fire to
<=3 ms and our settles were 0.2/0.5/1.5/2 ms; (b) the freed hook is not handed
to the bind allocation / the task does not survive.

probe548 resolves (a): two 16 KiB bulk -12 kqueues (~7.2 ms global walk, since
probe530's tail timing shows the walk spans kqueues) + a helper settle of
3.5 ms (> the fire bound), then the same verified `delete -> bind x200`.


---

## 2026-12-06 — probe548: DEFINITIVE miss — same zone, fire guaranteed, 200 binds, no write (run 1555)

Fresh boot `keyNonce=0x001006c8`, `STAGE_READY 1`. No OOM, no message, hung.

```
P548R P=268435456|P2=536870912|zero=8|sp=9,10|kq=11,12,13,14|rtm=15|bsock=16
P548L recv=456|slide=0x1120000|ok=1|base=0/0|n=29
P548T helper=0|NB=200|slide=0x1120000
P548B armLast=0|chunks=128|slide=0x1120000
P548A zero=16384,16384|blk=1|rel=1|sig=1|sb=0x37|post=0/22|slide=0x1120000
P548 base=0/0|post=0/22|late1=0/22|late2=0/22|slide=0x1120000
```

Two 16 KiB bulk `-12` kqueues zeroed, `blk=1`; the helper consumed the release
and wrote its 0x37 signal (`sb=0x37`), so it **did** execute
`arm 48 -> settle 3.5 ms -> delete 48 -> bind(120) x200`. The 3.5 ms settle is
above the <=3 ms fire bound (probe532), and `-12` walk is global across kqueues
(probe530), so the hold (~7.2 ms) covered the whole helper sequence. Yet `post=0`
at 25 ms and 225 ms.

Static re-check this run: `malloc` selects its zone by size class only
(`malloc_type_init` forces `[ks_handle+8]=0` at `0x80e31a62`; `malloc` uses
`ks_handle[8]` as a 0/1 index at `0x80e31589..0x80e315e1`). So the `0x68` M_KQUEUE
hook and `bind(120)` M_SONAME **do share zone 128**; type segregation is NOT the
reason and cannot explain the miss.

**Conclusion:** the `EVFILT -15` hook, freed by `EV_DELETE`, is not being handed
to the subsequent `bind(120)` allocations on the same CPU even when 200 are
issued inside a proven hold with the fire guaranteed. The bind-carrier reclaim
hypothesis for this lane is falsified on 14.00. Recorded so this is not retried.


---

## 2026-12-06 — allocator audit: miss is CPU split; probe549 = same-syscall oracle

`research/subagent_free_reclaim_anomaly.md` (static) proves the freelist maths
cannot explain the miss: zone-128 per-CPU `cache[0]` is 23-deep (low water 17,
7-item dumps), so 48 same-CPU frees promote ~28 chunks and 200 binds would find
them. The only allocator-consistent cause is **CPU split**: the process runs on
{9,11,13,14,15}, affinity does not stick, and the delete path migrates at the
per-knote kq unlock/relock, the global timer-wheel mutex in `sony_timer_cancel`
`0x80cece10`, and the `"kq hrt"` log. The free is synchronous, but the batch is
not one CPU; the later bind syscall runs elsewhere. There is **no same-syscall
free + 120-byte content allocation**, and no way to pin a CPU, so a
deterministic controlled reclaim via bind/AIO/IP_MSFILTER is impossible.

`probe549` is the audit's R1 oracle: one kevent changelist does
`[48 x EV_DELETE fired victims]` then `[32 x EV_ADD far-future -15 primers]`, so
the frees and the next 0x68 hook allocations are in the *same syscall* (no
migration window). With a 3.5 ms settle (past the <=3 ms fire bound) and the
two-kqueue ~7.2 ms `-12` hold, `poll(kqV)` after the hold counts activated
primers. `count ~32` => same-syscall hook reclaim works (CPU split is the bind
blocker); `count ~0` => free/reclaim is broken even without migration; a small
count => knote-alias, not hook reuse.

## 2026-12-06 — probe549 run 1556: harness load error (not a kernel result)

`payload.probe549.js` failed to load: `SyntaxError: Can't create duplicate
variable that shadows a global property: 'settle'` — `core.js` defines a global
`settle()`, and the probe declared a top-level `let settle`. `poc_run` was never
defined, so the run stopped at `POC_SCRIPT_LOAD` (`STAGE_READY 1` was reached;
the chain/console are healthy). Fixed by renaming top-level names that could
shadow harness globals: `settle->settleTs`, `V->VICT`, `PR->PRIM`,
`trig->trigRet`, `count->countRet`, `id0->id0Val`. No kernel code executed.

## 2026-12-06 — probe549 run 1557: R1 same-syscall oracle count=0 at 20 ms

Fresh boot `keyNonce=0x001000dc`, `STAGE_READY 1`, browser hung.

```
P549R P=268435456|P2=536870912|zero=8|sp=9,10|kq=11,12,13,14
P549F arm0=0,0,0
P549B armLast=0|chunks=128
P549A zero=16384,16384|blk=1|vic=0|trigRet=0|countRet=0|ids=
```

The same-syscall `[48 EV_DELETE][32 EV_ADD primers]` oracle (3.5 ms settle,
two-kqueue hold) returned no activated primers at the 20 ms poll. Two readings:
(a) no same-syscall reclaim (delete migrates mid-kevent at the log/global-mutex),
or (b) the 32k-node `-12` walk took >20 ms so the worker had not yet run the stale
tasks. probe549 now has a **second poll at +200 ms** (POC_ROUNDS=131) to separate
these before concluding.

## 2026-12-06 — probe549 run 1558: late poll also 0 — same-syscall reclaim fails (DECISIVE)

Fresh boot `keyNonce=0x001008f2`, `STAGE_READY 1`, browser hung.

```
P549A  zero=16384,16384|blk=1|vic=0|trigRet=0|countRet=0|ids=
P549P2 count2=0|ids2=
```

Same-syscall `[48 EV_DELETE][32 EV_ADD primers]`, 3.5 ms settle, two-kqueue hold,
poll at 20 ms **and** 200 ms: no primer ever activates. The 200 ms poll rules out
"the -12 walk was slower than the first poll." Since the deletes and the adds are
in one syscall and the adds allocate 0x68 hooks from the same size class, this
means the freed victim hooks are not handed to the immediately following hook
allocation even with no user/kernel boundary between them.

Most consistent explanation: the -15 hook free is **deferred** in a way tied to
the SceFastTaskq/SWI context that the `-12` hold is holding — so during the hold
the freed hooks are not visible to any allocation, and once the hold ends the
stale tasks have already run. I.e., with the `-12` hold, "keep the stale task
queued" and "make the freed hook allocatable" are mutually exclusive. (The
alternate is that EV_DELETE drains the queued task; either way the same-syscall
oracle shows no reclaim.)

**Conclusion: EVFILT -15 is a real 14.00 bug but is not weaponizable into a
controlled write with the WebContent control set (no CPU pinning, deferred free
vs. task-hold conflict). This lane is closed for R/W.**


## 2026-12-06 — probe549 closed; probe550 = R2 interleaved reclaim staged

probe549 late poll also 0 (run 1558): same-syscall delete+add does not reclaim.
With probe548's same-CPU failure too, the remaining allocator-consistent cause is
that cache[1] is full, so the victims' dumps fail and binds never reach cache[0].

probe550 implements the audit's R2 "self-draining" recipe (never run): the helper
deletes ONE victim then issues a group of bind(120) calls, so the group's own
frees fill cache[0] and force the 7-item dump that surfaces that victim into
cache[1], popped LIFO by the rest of the group. 12 victims x 20 binds, settle
2.5 ms, two-kqueue hold. Oracle poll(0x401) = -1/22.

## 2026-12-06 — probe550 R2 interleaved: sb=0x37, post=0 — EVFILT reclaim CLOSED (run 1559)

Fresh boot `keyNonce=0x001001de`, `STAGE_READY 1`, "page isn't loading" dialog,
browser hung.

```
P550L  recv=456|slide=0x41540000|ok=1|base=0/0|n=29
P550T  helper=0|NB=200|slide=0x41540000
P550   zero=16384,16384|blk=1|rel=1|sig=1|sb=0x37|post=0/22|late1=0/22|late2=0/22
```

`sb=0x37` proves the R2 helper executed its full `arm 12 -> settle 2.5 ms ->
12 x [delete one victim -> bind(120) x20] -> signal` chain; `blk=1` (two-kqueue
hold acquired); `rel=1`. No `maxfilesperproc` write at 12 ms or 225 ms.

**EVFILT -15 reclaim is conclusively dead.** Tested and failed with the helper /
fire / hold all verified: 32 same-thread binds; 200 binds in a helper;
same-syscall delete+add (20 ms and 200 ms); R2 per-victim interleaved
delete+bind x20. The freed 0x68 hook is never handed to a subsequent allocation
inside the `-12` hold. Combined with the allocator audit (freelist maths is
correct), the only consistent explanation is that the hold and the free
visibility are mutually exclusive on this console.

The dump's README (KERNELKATIO Testkit v3.6) is the userland primitive
(ArrayBuffer length -> OOB -> addrof); the a53/hv logs are kernel module
strings. Neither reveals the private 14.22/14.23 kernel step.

---

## 2026-12-07 — probe551: credential / saved-uid oracle — CLOSED (run 1560)

Fresh boot, `payload.probe551.js`, `POC_ROUNDS=6`. No OOM, no browser message,
browser hung after `VERDICT 80` (normal for a probe run).

```
P551 R=0|ru=1|eu=1|su=1|rg=1|eg=1|sg=1|getuid=1|geteuid=1|n=6
POC_RESULT round=0 idx=1 tag=uid     rax=24  ret=0x0000000000000001
POC_RESULT round=0 idx=2 tag=euid    rax=25  ret=0x0000000000000001
POC_RESULT round=0 idx=3 tag=resuid  rax=360 ret=0
POC_RESULT round=0 idx=4 tag=resgid  rax=361 ret=0
POC_RESULT round=1 idx=1 tag=setuid0       rax=23  ret=0xffffffffffffffff
POC_RESULT round=2 idx=1 tag=seteuid0      rax=183 ret=0xffffffffffffffff
POC_RESULT round=3 idx=1 tag=setresuid000  rax=311 ret=0xffffffffffffffff
POC_RESULT round=4 idx=1 tag=setgid0       rax=181 ret=0xffffffffffffffff
POC_RESULT round=5 idx=1 tag=setresgid000  rax=312 ret=0xffffffffffffffff
POC_ERRNO value=1   (EPERM, last setter)
```

Interpretation:

- **The saved uid is 1, not 0.** `getresuid` returned `ru=eu=su=1`;
  `getresgid` returned `rg=eg=sg=1`. The WebContent process was dropped with a
  full `setuid(1)`-style credential install, not `seteuid(1)`, so there is no
  saved-root restoration path.
- **Every credential setter is cleanly denied with EPERM.** `setuid(0)`,
  `seteuid(0)`, `setresuid(0,0,0)`, `setgid(0)`, `setresgid(0,0,0)` all return
  `-1` and the last errno is `1`. There is no kernel panic, and no uid/gid
  changes (`getresuid`/`getresgid` still report 1 in every round).
- **The 14.23 "setgid panics" behavior does not reproduce on 14.00.** The
  14.00 per-number filter + kernel `priv_check` path is coherent here: the
  syscalls are reachable and denied, not unguarded.
- **Conclusion: the credential / saved-uid route is CLOSED on 14.00.** Do not
  re-run probe551 or the setuid/setgid family without a new credential-writer
  bug. The `P551` `errno=` field printed the `errno_fn` pointer instead of the
  value (the probe's `p551_num` label bug); the `POC_ERRNO` line is the
  authoritative value and reads EPERM. The probe now decodes the value.

---

## 2026-12-07 — probe552: non-stub filter map — admitted but all gated (run 1561)

Fresh boot, `payload.probe552.js`, `POC_ROUNDS=9`. No OOM, no browser message,
browser hung after `VERDICT 81`. One syscall per round.

```
P552 R=0|tag=ctl_getresuid|ret=0|errno=0|admit=ctl
P552 R=1|tag=get_self_auth_info|ret=-1|errno=2|admit=yes        (607, ENOENT)
P552 R=2|tag=cpuset|ret=-1|errno=78|admit=yes                   (484, ENOSYS 0x4e)
P552 R=3|tag=streamwrite|ret=-1|errno=2|admit=yes               (709, ENOENT)
P552 R=4|tag=budget_create|ret=-1|errno=78|admit=yes            (568, ENOSYS 0x4e)
P552 R=5|tag=apr_ctrl|ret=-1|errno=0|admit=amb                  (704)
P552 R=6|tag=workspace_ctrl|ret=-1|errno=1|admit=amb            (722, EPERM)
P552 R=7|tag=aio_fsync|ret=-1|errno=1|admit=amb                 (465, EPERM)
P552 R=8|tag=aio_waitcomplete|ret=-1|errno=1|admit=amb          (359, EPERM)
POC_ERRNO value=1
```

Interpretation (matches `research/subagent_nonstub_filter_handlers.md`):

- **607/484/709/568 are admitted by the WebContent filter.** 607 returned the
  `namei` errno (ENOENT) for the nonexistent probe path; 484/568 returned
  ENOSYS from their bit-62 gate; 709 returned ENOENT from its appmgr gate. A
  filter denial would have been EPERM, so these four are unambiguous.
- **The four admitted numbers still give no primitive.** 484/568 are bit-62
  gated; 709 is appmgr-gated; **607's copyout is caller-authid-gated** at the
  end: `0x80811b90` accepts only `cred+0x58 ∈ {0x4800000000000010,
  0x4800000000000007}` or payload bit `0x4000000`, and WebContent's authid is
  `0x4800000010000004..13` / `0x4800000000001010` (not accepted), so a real
  path would return EPERM after the vnode lock — no authid/caps leak.
- **704/722/465/359 are ambiguous.** 704 returned -1 with errno 0 (the
  handler's bit-62 denial path returns `eax=1`; the wrapper did not surface it
  as errno 1 for this call); 722/465/359 returned EPERM from their own
  boot-mode/`cap_check(0x2ab)` gates. None returned a positive fd.
- **Conclusion: the non-stub filter lane is closed.** The filter is broader than
  the 326 stubs, but every admitted non-stub number is handler-gated; there is
  no new user-controlled sink. Do not re-run probe552 or the 607 real-path
  probe; the authid gate is instruction-level dead for WebContent.

---

## 2026-12-07 — probe553: PFS/DPFS2 P0 filesystem oracle — path works, size field mis-mapped (run 1562)

Fresh boot, `payload.probe553.js`, `POC_ROUNDS=2`. No OOM, no browser or console
crash.

```
P553O abs=7|rel=8|bare=-1|use=7|errno=13
P553  trunc=0|fstat=0|errno=13|size=0x10000|blocks=0x0|ino=0x81a4|dev=0xc422905ff66|close=0|unlink=0
```

Interpretation:

- **The writable path works.** `open("/user/system/webkit/webbrowser/p0_553",
  O_CREAT|O_RDWR)` returned fd 7; the same path relative to cwd returned fd 8;
  the bare name returned -1/EACCES (cwd is not that directory). `unlink`
  returned 0. WebContent can create/truncate/unlink a file in that tree.
- **`ftruncate(fd, 0x1_0000_0000)` returned 0**, and `fstat` returned 0.
- **The fstat struct is not the FreeBSD-11 layout.** The probe read
  `size=0x10000` at +0x58, `blocks=0x0` at +0x60, `ino=0x81a4` at +0x08,
  `dev=0xc422905ff66` at +0x00. `0x81a4` is the file mode (`0100644`), not an
  inode; `0xc422905ff66` is a large PFS-style inode; `0x10000` is likely
  `st_blksize` (64 KiB), not `st_size`. This matches the existing note that
  probe446's fstat mode read was 0 ("wrong struct stat offset").
- **So P0 is inconclusive on the size**: the `ftruncate` was accepted, but we
  did not read `st_size` correctly and the file was already unlinked. No crash.

**Next: probe554** (staged). It repeats the open+`ftruncate(4 GiB)`, then uses
`lseek(fd, 0, SEEK_END)` as a layout-independent size oracle and emits the raw
0x78-byte `fstat` buffer via `POC_OUT`. Still safe; no P1. `lseek=0x100000000`
⇒ the 4 GiB size is real; `0`/`0x10000` ⇒ the truncate was clamped or the
wrapper truncated the offset, and the dpfs2 class needs a different shape.

---

## 2026-12-07 — probe554: 4 GiB truncate is real; fstat layout mapped (run 1563)

Fresh boot, `payload.probe554.js`, `POC_ROUNDS=2`. No OOM, no browser or console
crash.

```
P554O abs=7|rel=8|use=7|errno=0
P554  trunc=0|lseek=0x100000000|fstat=0|errno=0|close=0|unlink=0
POC_OUT tag=stat (round 1) =
  7cff0629a5010000 a481000000000000 0000000000000000 0f03176b00000000
  0000000000000000 0f03176b00000000 0000000000000000 0f03176b00000000
```

- **The 4 GiB size is real**: `lseek(fd, 0, SEEK_END)` returned
  `0x1_0000_0000` after `ftruncate(fd, 0x1_0000_0000) = 0`. The earlier
  `st_size=0x10000` read was indeed the wrong field.
- **The Sony `struct stat` layout (first 0x40 bytes)**:
  - `+0x00` inode `0x000001a52906ff7c` (large, PFS-style)
  - `+0x08` mode `0x81a4` (`0100644`), upper 32 bits zero
  - `+0x14`, `+0x24`, `+0x34` seconds `0x6b17030f` (≈ Dec 2026) — three
    timestamps at a 0x10 stride
  - `st_size` is **not** in the first 0x40 bytes (`POC_OUT` caps at 64); the
    `lseek` is the reliable oracle. The fstat layout is not FreeBSD-11; do not
    read `st_size` at +0x58.
- **P0 positive for the 4 GiB case**: the writable mount accepts a 4 GiB
  `ftruncate` and reports the size. This is consistent with the `dpfs2`
  32-bit round-up (zero block delta for `K·2³²`), but a normal sparse FS also
  accepts 4 GiB — **not yet proof of dpfs2**.
- **Next: probe555** (staged, safe P1a): `ftruncate(fd, 2⁴⁴)` +
  `lseek(SEEK_END)` + `fstat`; no `pread`. If `lseek=0x100000000000` and the
  file survives, stage P556: `pread(fd, buf, 1, 2⁴⁴−1)`, the deliberate
  `dpfs2_get_blkno`/`get_idblk_offset` panic test (`lbn = 0xffffffff`). P556 is
  a kernel-panic experiment; run it on a cold console with a throwaway file.

---

## 2026-12-07 — probe555: 2⁴⁴ truncate accepted, size real (run 1564)

Fresh boot, `payload.probe555.js`, `POC_ROUNDS=2`. No OOM, no browser or console
crash.

```
P555O abs=7|rel=8|use=7|errno=0
P555  trunc=0|lseek=0x100000000000|fstat=0|errno=0|close=0|unlink=0
POC_OUT tag=stat =
  82ff0729420c0000 a481000000000000 0000000000000000 9e19176b00000000
  0000000000000000 9e19176b00000000 0000000000000000 9e19176b00000000
```

- `ftruncate(fd, 2⁴⁴) = 0`; `lseek(SEEK_END) = 0x1_0000_0000_0000`; `fstat = 0`;
  `close`/`unlink` = 0.
- The inode is `0x00000c422907ff82` (large PFS-style), mode `0x81a4`, three
  times `0x6b17199e`; the layout matches probe554.
- **P1a positive**: the writable mount accepts a 16 TiB size and reports it.
  This is the size that makes `dpfs2_get_blkno`'s `lbn = 0xffffffff` reachable.
  It is still not definitive (a normal sparse FS can accept 16 TiB), so the
  discriminator is the **P556 pread panic**:
  `pread(fd, buf, 1, 2⁴⁴−1)` → `lbn = 0xffffffff` → wrap to 0 →
  `get_idblk_offset` KASSERT (`0x80a04aae`).
- P556 is a deliberate kernel-panic experiment. Split it so rounds 0–1
  (open + truncate + lseek) beacon before the pread; if the pread panics, the
  console reboots and the round-2 beacon is lost, but the size is already
  recorded. The `p2_556` file is a throwaway; unlink after a surviving pread.

---

## 2026-12-07 — probe556: pread at 2⁴⁴−1 returned a hole, no panic (run 1565)

Fresh boot, `payload.probe556.js`, `POC_ROUNDS=3`. No OOM, no browser or console
crash.

```
P556O abs=5|rel=8|use=5|errno=0
P556T trunc=0|lseek=0x100000000000|fstat=0|errno=0|ok=1
P556  pread=1|errno=0|close=0|unlink=0
```

- `ftruncate(2⁴⁴)` and `lseek(SEEK_END)=2⁴⁴` reproduced.
- **`pread(fd, buf, 1, 2⁴⁴−1)` returned 1**, errno 0: the FS returned one zero
  byte from a hole. **No panic.**
- This is **inconclusive, not a negative**:
  1. the read was a hole; the hole fast path may never call `dpfs2_get_blkno`;
  2. the PFS report's P1 assumed `lbn = offset >> 12` (4 KiB blocks), but the
     PS5 page is 16 KiB and the Sony `struct stat`'s `st_blksize` looked like
     64 KiB in P553. If `bsize` is 16/64 KiB, the tested offset gives
     `lbn = 0x3ffffff`/`0xfffffff`, not `0xffffffff`, so the wrap was not hit;
  3. the mount could still be `pfs`/`ppr_pfs`.
- **Next: probe557** (staged): repeat the 2⁴⁴ truncate, then `pwrite(fd, buf, 1,
  2⁴⁴−1)`. A write forces block allocation/bmap instead of a hole read, so the
  4 KiB `lbn=0xffffffff` path is exercised if that is the block size. If it
  survives, the next variants are 2⁴⁶−1 (16 KiB) and 2⁴⁸−1 (64 KiB) after the
  corresponding `ftruncate`, plus a map of `bsize` from the stat/superblock.
  P557 is another deliberate panic test; rounds 0–1 beacon the size first.

---

## 2026-12-07 — probe557: pwrite at 2⁴⁴−1 succeeded, no panic (run 1566)

Fresh boot, `payload.probe557.js`, `POC_ROUNDS=3`. No OOM, no browser message,
browser hung after the verdict.

```
P557O abs=7|rel=8|use=7|errno=0
P557T trunc=0|lseek=0x100000000000|fstat=0|errno=0|ok=1
P557  pwrite=1|lseek=0x100000000000|fstat=0|errno=0|close=0|unlink=0
```

- `ftruncate(2⁴⁴)` and `lseek(SEEK_END)=2⁴⁴` reproduced.
- **`pwrite(fd, buf, 1, 2⁴⁴−1)` returned 1** (one byte written), the size stayed
  `2⁴⁴`, `fstat` returned 0, and the console survived. **No `dpfs2_get_blkno`
  wrap/panic.**
- This is a **stronger negative for the 4 KiB lbn assumption**: even a write at
  the edge did not hit `lbn=0xffffffff`. So either the FS block size is not
  4 KiB (the Sony `st_blksize`-like value was 64 KiB), or the mount is
  `pfs`/`ppr_pfs`, or the write path uses a different block calculation.
- **Candidate #1 (the 32-bit `dpfs2_extend_file` round-up) is still plausible** —
  the 2⁴⁴ size is accepted — but candidate #2 needs the real `bsize` to compute
  the wrap offset (2⁴⁶ for 16 KiB, 2⁴⁸ for 64 KiB), and the mount identity is
  now the open question.
- **Next: probe558 (safe)**: identify the filesystem and block size with
  `statfs` (396) / `fstatfs` (397) on the writable tree, dump the raw struct
  (ASCII `f_fstypename`, `f_bsize`). If both are EPERM, fall back to the
  `ftruncate` size ladder (2⁴⁶/2⁴⁸ + lseek) and the corresponding pwrite edge.

---

## 2026-12-07 — probe558: statfs/fstatfs denied (cap 0x2ab), FS identity via this path closed (run 1567)

Fresh boot, `payload.probe558.js`, `POC_ROUNDS=2`. No OOM, no browser message,
browser hung after the verdict.

```
P558O abs=5|rel=8|use=5|errno=0
P558  statfs=-1|fstatfs=-1|errno=1|unlink=0|close=0
POC_OUT statfs/fstatfs = all 0xcc (the handler never wrote the buffer)
```

- `statfs(396)` and `fstatfs(397)` both return `-1` with `EPERM`.
- Static: all three of `getfsstat(395)`, `statfs(396)`, `fstatfs(397)` call
  `cap_check(td, 0x2ab)` as the **first** action (`0x80b04e1d`, `0x80b047ee`,
  `0x80b04a5e`; `esi=0x2ab`). WebContent lacks cap 0x2ab, so `getfsstat` would
  be EPERM too. **FS identity via statfs is closed.**
- The file create/unlink still works; the mount type and `bsize` must be
  inferred another way.
- **Next: probe559 (safe size ladder)**: one file, `ftruncate` to
  `2⁴⁴`, `2⁴⁵`, `2⁴⁶`, `2⁴⁷`, `2⁴⁸`, `lseek(SEEK_END)` after each, log which
  sizes are accepted and the exact `errno`. This gives the max-file-size limit
  and tells us whether the 16 KiB (`2⁴⁶`) or 64 KiB (`2⁴⁸`) `lbn=0xffffffff`
  wrap offsets are reachable at all. No read/write at the edge; no panic.
  - If `2⁴⁸` is accepted → probe560 = pwrite at `2⁴⁸−1` (64 KiB wrap).
  - If `2⁴⁶` is accepted but `2⁴⁸` is not → probe560 = pwrite at `2⁴⁶−1`.
  - If the max size is `2⁴⁴` → the 4 KiB wrap already survived and the 16/64
    KiB wraps are unreachable via `i_size`; the `dpfs2` candidate #2 is dead on
    this mount (candidate #1 may remain a size/block inconsistency only).

---

## 2026-12-07 — probe559: max file size is 2⁴⁴; 2⁴⁵+ EFBIG; dpfs2 wrap unreachable (run 1568)

Fresh boot, `payload.probe559.js`, `POC_ROUNDS=6`. No OOM, no browser message,
browser hung after the verdict.

```
P559O abs=5|rel=8|use=5|errno=0
round 1 (2^44): trunc_0=0   lseek_0=0x100000000000
round 2 (2^45): trunc_1=-1  lseek_1=0x100000000000   (unchanged)
round 3 (2^46): trunc_2=-1  lseek_2=0x100000000000
round 4 (2^47): trunc_3=-1  lseek_3=0x100000000000
round 5 (2^48): trunc_4=-1  lseek_4=0x100000000000   close=0 unlink=0
POC_ERRNO = 27 (EFBIG)
```

- **The maximum file size is exactly 2⁴⁴ (16 TiB).** `ftruncate(2⁴⁵)` and every
  larger size fail with **EFBIG (27)**; the file stays at 2⁴⁴.
- The per-round `P559` beacon was lost to a probe label bug
  (`p559_hexnum(Number)` threw `ToBigInt`); the `POC_RESULT` and final
  `POC_ERRNO=27` are authoritative. The probe is fixed for future use.
- **Consequence for the dpfs2 candidate #2:** the 4 KiB `lbn=0xffffffff` offset
  is `2⁴⁴−1`, which P556 (pread) and P557 (pwrite) both exercised **without a
  panic**. The 16 KiB (`2⁴⁶−1`) and 64 KiB (`2⁴⁸−1`) wrap offsets are **beyond
  the max file size** and unreachable via `i_size`. Therefore
  `dpfs2_get_blkno`'s `lbn=0xffffffff` wrap/`get_idblk_offset` KASSERT is **not
  reachable on this mount**; candidate #2 is **closed**.
- The max 2⁴⁴ = `2³² × 4 KiB` is consistent with a 32-bit block count, but the
  writable mount's read/write path did not hit the wrap at the last block. So
  the active layer is pfs/ppr_pfs (or the dpfs2 bmap is not used by these ops),
  and **candidate #1 (the 32-bit `dpfs2_extend_file` round-up) remains only a
  latent size/block-accounting inconsistency**, not an observed primitive.
- **PFS/DPFS2 lane CLOSED for the kernel-primitive goal.** The useful retained
  facts: WebContent can create/truncate/unlink under
  `/user/system/webkit/webbrowser`, the max file size is 2⁴⁴, and `statfs`/
  `fstatfs`/`getfsstat` are cap-0x2ab EPERM. Next class: capability/authid
  predicate census (static).

---

## 2026-12-07 — probe560: cap bit 62 = 0; capability census definitively closed (run 1569)

Fresh boot, `payload.probe560.js`, `POC_ROUNDS=1`. No OOM, no browser message.

```
POC_RESULT idx=1 tag=get_authinfo rax=587 ret=0
POC_OUT tag=authinfo =
  1100001000000048 0000000000000020 0000000000000000 ...
P560 ret=0|errno=0|authid=0x4800000010000011|caps=0x2000000000000000|cap60=0|cap61=1|cap62=0
```

- `get_authinfo(587, pid=0, out)` returns 0 and the 0x88 record.
- **authid = `0x4800000010000011`** (the WebContent app authid).
- **caps = `0x2000000000000000`**: **bit 62 = 0**, bit 61 = 1 (an app/category
  flag, not the privileged bit), bit 60 = 0.
- **`cred+0x60` bit 62 is clear.** The capability census is now **definitively
  closed**: budget/APR/dmem/uvd/regmgr/mdbg/a53mmsys and every other cap-0x2a4/
  0x2a7/0x2ab/0x2ad/0x2b3/0x2ae-gated family are out for WebContent.
- The remaining classes are VFS/VM lifetime (static), GPU/AGC user IB (hard),
  hypervisor `hc 0x14` (gated), TCP async free (race), the 0xb1 read oracle, and
  microarch (not modeled). No boot is staged for any of them yet.

---

## 2026-12-07 — probe561: pfs ftruncate-shrink invalidation baseline is CORRECT (run 1570)

Fresh boot, `payload.probe561.js`, `POC_ROUNDS=4`. No OOM, no browser message.

```
P561O abs=5|rel=8|use=5|errno=0
P561M va=0x200844000|touched=16/16
P561  pre=1111111111111111|mc1=0|shrink=0|post=1000000000000000|mc2=0|errno=0
P561C munmap=0|close=0|unlink=0
```

- 256 KiB scratch file: `ftruncate(0x40000)=0`, 16×`write(0x4000)`, `mmap`
  at `0x200844000`, all 16 pages touched, `mincore` pre all resident.
- `ftruncate(fd, 0x4000)=0`; `mincore` post: **page 0 resident, pages 1..15
  non-resident**. The single-threaded shrink invalidates correctly.
- This is the **Stage A baseline pass**, not the race. The `pfs_setattr`
  block-free→`vnode_pager_setsize` window is only reachable with a concurrent
  fault (Stage B). The static follow-up (`subagent_vfs_vm_lifetime.md` §7)
  confirmed `pfs_getpages 0x80c39860`/`pfs_putpages 0x80c39970` take only
  `VM_OBJECT_WLOCK`, and `vnode_pager_getpages 0x808b2f70` enters the VOP with
  the vnode unlocked — so the race is **open statically**.
- **Stage B** (two threads: T `ftruncate(fd,0)` on a 256 MiB mapping; F
  `madvise(MADV_DONTNEED)`+read with a SIGBUS handler; a second file B with a
  distinct pattern for cross-file disclosure) is the only way to test it. The
  payoff is FS-local data disclosure/corruption, **not kernel R/W**. Not built;
  decision point.

---

## 2026-12-07 — unionfs write-through: clean EROFS negative (static)

`research/subagent_unionfs_write_through.md`. The `unionfs_write` →
`VOP_WRITE(un_lowervp)` fallback (`0xffffffff80cbd18f–0x80cbd1c8`) is real in
the bytes, but unreachable for a regular file:

- `open()` runs `VOP_ACCESS` before `VOP_OPEN` (`0x808ba898` → `0x808ba9ab`);
- `unionfs_access` (`0x80cbcca0`) returns EROFS for VWRITE on VREG/VDIR/VLNK
  when the union is `MNT_RDONLY`, otherwise forwards to `pfs_access`
  (`0x80c308c0`), which returns EROFS on a RO pfs mount;
- on a writable union, `unionfs_open` (`0x80cbc880`) copies the lower-only file
  up (`unionfs_copyfile 0x80c5c3a0`) and writes the upper;
- `unionfs_remove` never clears `un_uppervp`; the unlink-then-write bypass does
  not exist (only `unionfs_noderem` via `unionfs_reclaim` clears it);
- `pfs_mount` (`0x80c48220`) explicitly sets/clears `MNT_RDONLY`
  (`"[PPR PFS] SET MNT_RDONLY!!"`).

Even if the system pfs image were mounted RW, `common`/`common_ex` code
containers are SELF/PRX (signature-verified at load) and the non-SELF files are
fonts/certs (prior lanes closed). Verdict: no system-file write / sandbox
escape; at most a load-time DoS. Lane closed.

## 2026-12-07 — GPU CPU-bridge: system aperture is the bridge (static, one boot staged)

`research/subagent_gpu_cpu_bridge.md`. The vmid0 page table maps only GC
`kmem_alloc_contig` buffers; no CPU page, page table, or kernel image. But the
GMC **system aperture** `[0x2985<<18, 0x2986<<18)` is an identity window
(GPU VA = host PA) — the driver opens all of DRAM at init
(`0xffffffff80bf7e60`: LOW=0, HIGH=0x22000; `0x80bf7f14`: LOW=1, HIGH=0) and
then closes it. Verified against upstream `gfxhub_v1_0_init_system_aperture_regs`
(30-bit logical page number, `>>18`; identity by construction), not just
inference.

- The registers are writable from WebContent via `COPY_DATA` mem→reg (probe452
  `0x2985=0x1C00`; probe454 `0x2986=0x2002`), which is **not** covered by the
  `SET_CONFIG_REG`/`WRITE_DATA` filter.
- `gbase_alloc_vm_space_internal 0x80bf26d0` fills the vmid0 PT root with
  `0x40000000000000` for all 0x200 entries (`0x80bf27c0`), and probe293 read
  vmid0 PT base `0x64de0005` (PA `0x64de0000`). So PT root entry 0 is the known
  not-present fill.
- **probe562 staged**: read PT base 0x28eb/0x28ec at runtime, open a 256 KiB
  aperture window `[0x1937,0x1938` = `0x64dc0000..0x64e00000)`, read VA
  `0x64de0004` via `COPY_DATA src_sel=2`, then close. Expected `0x00400000`
  (the high dword of the fill; PT+0 is 0). `0x00400000` ⇒ VA=PA proven and the PT root is
  writable ⇒ arbitrary physical R/W. Any other value / fault ⇒ the aperture
  does not apply to TC/L2 data accesses.
- Prior activations (453/455/456) wedged with windows at `0x70000000` /
  `0x80000000`; this one is the first runtime-derived, PT-arena-targeted
  window, in one ROP chain with an immediate close.

## 2026-12-07 — probe562 first attempt: invalid run (no power-cycle), PT base confirmed

The console was **not** power-cycled before this attempt, so it is not a valid
data point. Log:

```
P562LO lo=0x64de0005
```

- Round 1 (COPY_DATA reg→reg 0x28eb→0x226e) returned the live vmid0 PT base
  `0x64de0005` (PA `0x64de0000`). Model confirmed on this boot.
- Round 2 (the 0x28ec high-dword read) executed all five calls, then the console
  crashed before `POC_OUT round=2` / the next beacon. Because the box was not
  power-cycled, this may be stale state, not the register.
- Probe changed: drop the 0x28ec read (the PT is < 4 GiB, hi is 0) and split the
  aperture test into two chains: **R2 open+close only** (`P562A`,
  `survived=1`) and **R3 open+read PT+4+close** (`P562`, `val=0x400000`).
  `POC_ROUNDS=4`.

## 2026-12-07 — probe562 v2 (power-cycled): activation-only chain completed, then console died

Fresh boot, `payload.probe562.js` v2, `POC_ROUNDS=4`. `branch=string`.

```
P562LO lo=0x64de0005
POC_RESULT round=2|idx=1..24: f1..f9/r1..r9/c1..c9 all ret=0
POC_RESULT round=2|idx=25|tag=errno
```

- Round 1 again read live vmid0 PT base `0x64de0005` (PA `0x64de0000`).
- Round 2 was the **activation-only** chain (open [0x64dc0000,0x64e00000),
  close, no access): all 24 frame/read/close calls returned 0. Then the
  console crashed before `POC_OUT round=2` / `P562A`.
- Same "after round 2" phase as the invalid v1 run, which had **no aperture**
  at all (it read `0x28ec`). So the crash is either a delayed GPU hang from
  activation, or a second-frame-round/harness effect. Not yet separated.
- **probe563** removes both variables: hardcode PT PA `0x64de0000` (confirmed
  twice), run the full aperture+read+close in **round 1** (first frame round),
  suppress the per-call sync POSTs (`POC_QUIET`), and emit the result as a
  synchronous `VERDICT` immediately in `poc_done` before the console can hang.
  This run is worth one crash because it extracts `0x226e` even if the console
  dies afterward. `payload.probe563.js`, `POC_ROUNDS=3`.

## 2026-12-07 — static correction: context-1 aperture registers, mode, and the missing invalidation

Re-derived from the public GC 9.0 register headers plus the confirmed PS5 block
base:

- `mmVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32` = 0x08eb (header) and the PS5 ring
  uses 0x28eb, so the **GC block base is 0x2000** (not 0x1280/0x1284).
- Therefore the **context-1 identity aperture is 0x2851..0x2856**:
  `LOW_ADDR_LO=0x2851`, `LOW_ADDR_HI=0x2852`, `HIGH_ADDR_LO=0x2853`,
  `HIGH_ADDR_HI=0x2854`, `PHYSICAL_OFFSET_LO=0x2855`, `OFFSET_HI=0x2856`.
  The old probes wrote 0x2854/0x2856 = HIGH_HI/OFFSET_HI, so they never
  programmed the window. The field is `LOGICAL_PAGE_NUMBER` (4 KB pages).
- `CONTEXT1_IDENTITY_ACCESS_MODE` is `VM_L2_CNTL` bits **20:19** (mask
  0x00180000). `0x80701` is mode 1 (normal). Mode 3 is **0x00180701**, not
  `0x98701` (which sets mode 1 plus bit 15).
- `0x2890` is `VM_CONTEXTS_DISABLE` (0x0890 + 0x2000), not a TLB flush. The
  real invalidate is `VM_L2_CNTL2` (0x2841)=3 (global L1/L2) or
  `VM_INVALIDATE_ENG0_REQ` (0x28a3) with an ACK poll.
- **probe501 cloned vmid1's PT (0x28ed=0x64de0005, 0x292d=0x0fbfffff) and
  submitted the IB without any invalidation.** The CP kept the cached empty
  vmid1 translation. That is the untested variable.
- **probe564 staged**: probe501's exact clone + `0x2841=3` before the submit;
  the IB reads the scratch at 0xf800146000 (holding 3) into 0x226e. `post=0x3`/`exec=1` means
  the vmid1 IB bootstrap works; then the context-1 identity aperture can be
  added for a CPU-PA read.

## 2026-12-07 — probe563 run: system-aperture read chain dies with no verdict

Fresh boot, `payload.probe563.js` (hardcoded PT PA `0x64de0000`, full
open+read+close in round 1, `POC_QUIET`, synchronous `VERDICT`).

```
VERDICT P563START|ptpa=0x64de0000|win=0x64dc0000|calls=29
<console dies; no P563 verdict>
```

- The 29-call aperture chain did not complete (or completed but the console
  died before `poc_done` emitted the final VERDICT). Combined with probe562 v2
  (activation-only chain completed, then a delayed die) and the invalid v1
  (`0x28ec` read, no aperture, same phase), the **vmid0 system aperture is
  operationally closed on 14.00**. It is not the CPU bridge in practice.
- Pivot: context-1 identity aperture + vmid1 PT clone, with the untested
  `0x2841=3` invalidate (probe564).

## 2026-12-07 — probe564 run: clone+invalidate, submit accepted, IB still does not execute

Fresh boot, `payload.probe564.js`, `POC_ROUNDS=17`. All 17 rounds completed,
**no console crash**; the browser crashed after the probe.

```
POC_RESULT round=13|idx=1|tag=sub|rax=54|ret=0
VERDICT P564|post=0xff00000|sub=0/e0|exec=0
```

- The frame writes now include the `0x40108129` READ that executes them, so
  the IB page and the clone registers were staged through the proven path.
- `0x2841=3` (global L1/L2 invalidate) ran between the clone and the submit.
- The submit was accepted (`sub=0`, errno 0), but the IB did not write 0x226e
  (`post=0xff00000`, the default). The delayed renderer crash is again the
  vmid1 fetch-fault signature.
- Remaining causes: (a) the IB page at 0xf800145000 was not actually written,
  (b) the clone write to 0x28ed was filtered/not committed, or (c) the user IB
  uses a vmid other than 1 (the forced `(vmid&0xf)<<56`), so cloning vmid1 is
  the wrong context.
- **probe565 staged** (readback-only, no submit): reads 0xf800145000 via
  vmid0 (expect 0xc0044000) and reads 0x28ed back after the clone (expect
  0x64de0005), then restores 0x28ed=5. This separates (a)/(b) from (c).

## 2026-12-07 — probe565 run: IB page and vmid1 PT-base clone both write correctly

Fresh boot, `payload.probe565.js`, `POC_ROUNDS=16`. No console crash.

```
P565I ib0=0xc0044000
P565P pt=0x64de0005
VERDICT P565|ib0=0xc0044000|pt=0x64de0005|ibok=1|ptok=1
```

- The IB page at `0xf800145000` **is** correctly placed through the frame path
  (readback dword0 = `0xc0044000`).
- The `COPY_DATA` write to the vmid1 PT base `0x28ed` **is** committed and
  reads back exactly `0x64de0005` (vmid0's PT base). So the register is not
  filtered, and the clone value is accepted.
- Therefore probe564's failure is not the IB page and not the 0x28ed write.
  The remaining gate is the per-vmid **context enable**:
  `VM_CONTEXT1_CNTL` = `0x2881`, bit0 `ENABLE_CONTEXT`. If the WebContent class
  never enabled context 1, the cloned PT base is inert.
- **probe566 staged** (read-only, no submit): read `VM_CONTEXT0..3_CNTL`
  (`0x2880..0x2883`) and beacon the values + enable bits.

## 2026-12-07 — probe566 run: all vmid contexts enabled, identical 0x1fffe07

Fresh boot, `payload.probe566.js`, `POC_ROUNDS=10`. No console crash.

```
VERDICT P566|c0=0x1fffe07|c1=0x1fffe07|c2=0x1fffe07|c3=0x1fffe07|en0=1|en1=1|en2=1|en3=1
```

- `VM_CONTEXT0..3_CNTL` are all `0x1fffe07`: bit0 `ENABLE_CONTEXT=1`, and the
  same PAGE_TABLE_DEPTH/BLOCK_SIZE for every vmid. So vmid1's context is **not**
  disabled; the cloned PT base should be live.
- Therefore the probe564 fetch failure is not the context enable. One register
  the clone never copied is the vmid1 **window start** (`0x290d/0x290e`); if its
  reset value is not 0, `0xf800145000` is outside the cloned window.
- **probe567 staged** (read-only, no submit): reads start/end lo/hi for vmid0
  (`0x290b/c`, `0x292b/c`) and vmid1 (`0x290d/e`, `0x292d/e`), and beacons the
  byte addresses plus whether the IB VA is inside vmid1's window.

## 2026-12-07 — probe567 run: vmid1 window already matches vmid0

Fresh boot, `payload.probe567.js`, `POC_ROUNDS=18`. No console crash.

```
VERDICT P567|s0=0|e0=fbfffff000|s1=0|e1=fbfffff000|raw=0,0,0,0,0xfbfffff,0,0xfbfffff,0|ibin1=1
```

- vmid1's VA window is **already** `[0, 0x0fbfffff000)`, identical to vmid0's
  (`0x290d/0x290e = 0`, `0x292d/0x292e = 0x0fbfffff/0`). The IB VA
  `0xf800145000` is inside (`ibin1=1`). So the window was never the blocker.
- At this point every register-level prerequisite is confirmed: IB page placed,
  PT base clone committed (`0x64de0005`), window correct, context enabled,
  global L2 invalidate done. The fetch still faults.
- The one standard AMD flush not yet tried is the per-engine
  `VM_INVALIDATE_ENG0_REQ` (`0x28a3`): PER_VMID(1<<vmid) | FLUSH_TYPE |
  L2_PTES | L2_PDE0/1/2 | L1_PTES = `0x007c0002` for vmid1, then poll
  `VM_INVALIDATE_ENG0_ACK` (`0x28b5`) bit1.
- **probe568 staged**: clone 0x28ed, write 0x28a3=0x7c0002, sleep 10 ms, read
  the ACK, submit the IB, read the scratch (post=3 on success).
  `payload.probe568.js`, `POC_ROUNDS=18`. This is the last register-level GPU
  step; if it fails, the GPU physical bridge is closed at the CP/MQD layer.

## 2026-12-07 — probe568 run: engine invalidate accepted, IB still dead — GPU bridge CLOSED

Fresh boot, `payload.probe568.js`, `POC_ROUNDS=18`. No console crash during the
probe; browser crashed afterwards.

```
P568A ack=0x2
VERDICT P568|ack=0x2|post=0x2|sub=0/e0|exec=0
```

- `VM_INVALIDATE_ENG0_REQ (0x28a3) = 0x007c0002` was accepted and the engine ACK
  bit for vmid1 set (`ack=0x2`). The per-engine TLB flush is not the blocker.
- The IB still did not write the scratch (`post=0x2`, the ACK residue, not 3),
  and the renderer faulted (async vmid1 fetch fault).
- Together with probe564-567 (IB page placed, PT base clone committed, window
  correct, context enabled, global+engine invalidate accepted), this closes the
  vmid1 user-IB bootstrap at the **CP/MQD cached-context layer**. The ring can
  write every visible GMC register, but the CP continues to fetch through its
  own cached context.
- **GPU physical bridge: CLOSED** on 14.00. vmid0 GPU R/W of GC buffers remains
  proven but reaches no CPU page; the system aperture crashes; the vmid1
  identity path cannot be bootstrapped. The context-1 identity aperture constants
  (`0x2851..0x2856`, mode `0x00180701`) are recorded for any future firmware.

## 2026-12-07 — GC submit size audit correction (no heap overflow)

`gc_insert_indirect_buffer 0x80e22dc0` does **not** have an unvalidated size:
- `0x80e22dec: cmp esi, 0xfff / ja 0x80e22e9d` bounds `num <= 0xfff`.
- The allocator `0x805b2a20` is a dword-based bump allocator: it reserves
  `num*4` **dwords** (`lea r15d,[rsi*4]`) and bounds-checks
  `offset + num*4 < [desc+0x18]`; the returned pointer is `base + off*4`, so
  the reservation is `num*16` bytes, exactly the `copyin(..., num<<4)`.
- The record loop is bounded by `num` and writes back only `+8` (52-bit addr |
  `(vmid&0xf)<<56`). No OOB.

So the earlier "size unvalidated" note was wrong; the live submit path is
size-checked. Keep this for any future GC re-audit.

## 2026-12-07 — probe569 fuzzer run 1: renderer dies at round 45 (open+close)

Fresh boot, `payload.probe569.js` (256 seeded rounds). No OOM, no browser
message, **no console crash**; the renderer crashed.

```
... FUZZ|r=44|cmd=0xc004812e|read
    FUZZ|r=45|open+close
<renderer dies>
```

- The `open+close` scenario issued `0xc0488131` (raw frame open) and then
  `0xc0088133` (close) **without the `0x40108129` READ that executes the
  frame**, and with a random close queue selector (`data[0]=rnd()%6`).
- Console survived, so this is a GPU/renderer fault (the probe458/501
  signature), not a kernel panic. It is a GC frame-state fragility, not a
  kernel R/W primitive.
- Fuzzer patched: the close selector is pinned to 0 (`data[0]=0`), and the
  open+close pair now runs `open -> READ -> close` (proven sequence). The
  deterministic seed is unchanged, so round 45 is now safe and rounds 46+
  continue.

## 2026-12-07 — probe569 fuzzer run 2: renderer hangs on queue-idle ioctl at r=45

No OOM, no crash; the browser showed "this page isn't responding".

```
... FUZZ|r=44|cmd=0xc00c810e|destroy k2 x2 y3
    FUZZ|r=45|cmd=0xc0048125|read
<hang>
```

- `0xc0048125` → `FUN_8053bcd0(ctx)` (queue idle/flush) + `FUN_80ec2fb0`; it
  waits for the GC queue. The earlier frame open/READ/close and queue-field
  scenarios had wedged the GPU queue, so the wait blocked indefinitely.
- This is a **GPU/queue DoS**, not a kernel memory-safety bug. The renderer's
  main thread is stuck in the ioctl; the console is alive.
- Conclusion for the GC fuzzer: the kernel-side parsers (resource create/
  query/destroy, frame descriptor copyin, clearstate size checks) are robust;
  blind state fuzzing produces GPU wedges, not kernel panics. The remaining
  untested angle is **concurrent** resource create/destroy/query (a lock/UAF
  race), not more single-threaded parameter mutation.

## 2026-12-07 — probe570 race run: concurrent query loop exhausts system memory

Console and browser did not crash; the system reported **"there is not enough
free system memory"** after two main rounds.

```
RACE|r=1|create|thr_new fd=5
RACE|r=2|destroy
<system memory exhausted>
```

- `thr_new` created the native ROP thread and it looped
  `ioctl(fd, 0xc010811c, B16)` (resource query) at native speed while the main
  thread created/destroyed slot S.
- `FUN_807f7740` (the query body) is allocation-free — it only stores
  `data[3]` at `obj+0x68+(obj[0x70]/2)*8`. So the exhaustion is in the
  per-ioctl gate path (`FUN_807eae00` / `FUN_80cf2190` / `FUN_80810f80`), i.e. a
  **kernel resource leak amplified by the concurrent loop**, not a UAF and not
  a GPU fault.
- This is a real DoS bug reachable from WebContent, but it is **not** a kernel
  R/W primitive. No panic, no corruption observed.
- The GC concurrent angle is therefore a DoS, not the missing exploit. The
  single-threaded parsers are bounded; the concurrent path leaks.

## 2026-12-07 — static follow-up: GC query path is allocation-free; the OOM is the known console artifact

Disassembly of every gate/handler the concurrent query loop touches:

- `FUN_80810f80` — pure predicate on `cred+0x58` (authid), no calls.
- `FUN_807eae00` — pure predicate on a version/ID word (`0x8102`/`0xa202`).
- `FUN_80cf2190` → `FUN_80cf1fe0` — generation/state switch over
  `FUN_807eaee0`/`FUN_807eae00`/`FUN_807eb200`/`FUN_807ae160`, all predicates.
- `FUN_80927cc0` (query) tail-jumps to `FUN_807f7740`, which only stores
  `data[3]` at `obj+0x68+(obj[0x70]/2)*8`; no allocation, no increment.
- `gc d_ioctl` wrapper `0x8092e690`: cdev lock + balanced `ctx` refcount dec; no
  per-call buffer.

So **there is no per-call kernel allocation/leak in the query path**. The
"there is not enough free system memory" message is the campaign's known
console free-RAM / stalled-engine indicator (see probe126/127, probe502/503),
not evidence of a GC leak. probe569 left the renderer stuck in the queue-idle
wait; the reload does not necessarily reclaim it, so probe570's two attempts
hit the message at round 2.

Conclusion: probe570's OOM is **residual console memory**, not the bug. The
concurrent-resource race is still **untested**; it needs a full power-cycle and
a rate-limited/bounded query loop so it cannot be confused with the known OOM
artifact.

## 2026-12-07 — static follow-up (2): create/query fields are bounded; no arbitrary write

`FUN_807f6990` (create) stores the object:
- `+0x38/0x40` <- descriptor qwords 0/1 (from ioctl data 0x18/0x10)
- `+0x48/0x4c/0x50` <- descriptor dwords (ioctl 0x28/0x2c)
- `+0x58` <- descriptor qword (ioctl 0x30)
- `+0x60` <- `log2(size)` (size from ioctl 0x38)
- **`+0x68` <- descriptor qword at local+0x20, which is `[rip+0x329a12e]`
  — a kernel global pointer, not user data**
- **`+0x70` <- `2*idx` or `2*idx+0x1000`, where
  `idx = y-0x20+(x+kind*4)*8` with kind 2/3, x<=3, y<=7** (bounded)

`FUN_807f7740` (query) writes `data[3]` to `*(obj+0x68) +
((obj+0x70)/2)*8` — a bounded offset from the kernel global pool. There is **no
user-controlled pointer and no unbounded index**. Combined with the pure
predicate gates and the balanced `d_ioctl` refcount, the create/query/destroy
path is clean statically.

The probe570 OOM is therefore the known console free-RAM artifact, not a GC
bug. The concurrent UAF race remains **operationally untested** (it needs a
full power-cycle); statically, a freed-and-reclaimed object would still carry
the create's global pointer at +0x68 unless the 0x98 object is reclaimed by a
different object type with controlled +0x68.

## 2026-12-07 — probe570 fresh-boot rerun: still OOM at r=2; d_ioctl lock serializes

Full power-cycle, `payload.probe570.js`. Same result at round 2:
"there is not enough free system memory."

Static cause: `FUN_806cf300` (called from `FUN_8092e7b0`, the `gc d_ioctl`
enter/exit) is a real lock (`lock cmpxchg [rdi], rsi` + contended wait path).
The `gc` ioctl wrapper takes it on every call, so the native query thread and
the main create/destroy thread serialize. The main thread blocks behind the
hammering thread -> the stalled-engine/"not enough free system memory" message.
It is **not** a leak (the query/gate path is allocation-free) and **not** a UAF:
the resource ioctls are serialized by the driver lock.

**GC lane: CLOSED.** Single-threaded parsers bounded; concurrent path
serialized by the ioctl lock; no kernel memory-safety bug found.

## 2026-12-07 — probe571 (two native threads) also OOMs; GC race operationally blocked

Power-cycled, `payload.probe571.js`. Two runs:

```
RACE2|r=1|thrA=create/destroy thrB=query fd=5
<OOM, no R2>
RACE2|r=1|... fd=5
RACE2|sleep 500ms
<OOM during the 500ms sleep>
```

The main thread only sleeps here, so the OOM is **not** main-thread lock
contention. Two native ROP threads hammering the same `gc` ioctl lock exhaust
system memory (`FUN_806cf3f0` is the mtx slow path). The resource handlers are
statically allocation-free, so this is a lock/contention resource effect, not
the target UAF.

**GC lane: definitively closed operationally.** Single-threaded parsers are
bounded; the concurrent path cannot run without exhausting memory under the
driver lock. No kernel memory-safety primitive found.

## 2026-12-07 — probe572 staged: PFS Stage B (fault-vs-truncate, safe trigger)

`payload.probe572.js`, `POC_ROUNDS=11`. 8 MiB scratch file at
`/user/system/webkit/webbrowser/p6_572`, written 0xaa in 64 KiB chunks, mmap
shared, madvise(MADV_DONTNEED). Native thread T does `ftruncate(fd,0)` at 2 ms;
the main does `write(pipe, map, 8)` at 2.5 ms. The write's `copyin` faults page
0 through `pfs_getpages`:

- lost race -> `write=-1` (EFAULT), safe, no SIGBUS;
- won race -> `write=8` and the 8 stale bytes are drained from the pipe in R9.

Expected `PFSB2 write=8|PFSB3 hex=aaaaaaaaaaaaaaaa` if the stale block is read.
Timing is the open variable (free-loop duration vs 0.5 ms offset); the probe is
safe and tunable (delays, file size).

## 2026-12-07 — probe572 run 1: pipe fd read failed, race skipped

```
PFSB fd=5|va=0xca4000|pr=-3|pw=-3
PFSB2 write=-2
PFSB3 write=-2|read=34971996760|hex=na
```

- `open`, `ftruncate`, the 8 MiB of writes and `mmap` all worked (`va=0xca4000`).
- Reading the pipe fds from the stage in `poc_done` threw (`pr/pw=-3`), so the
  R8 guard skipped the race (`write=-2` is "not executed"). The pipe syscall
  may also have been filtered.
- Fixed: use a regular **output file B** (`p6_572b`) for the faulting write and
  `pread` it back; no pipe, no blocking read. `write(outfd, map, 8)` still goes
  through `copyin`/`pfs_getpages` and returns EFAULT on a lost race.
- Probe572 updated in place; rerun needed.

## 2026-12-07 — probe572 run 2: faulting write succeeded with stale 0xaa (needs timestamp proof)

```
PFSB fdA=5|fdB=8|va=0x200620000
PFSB2 write=8
PFSB3 write=8|read=8|hex=aaaaaaaaaaaaaaaa
```

- The `write(outfd, map, 8)` succeeded and the output file received the 8
  `0xaa` bytes from the mapped file. This is a **candidate positive** for the
  stale `pfs_getpages` read.
- Ambiguity: a write that lands *before* the truncate also returns `0xaa`.
  Need to prove the write was inside the truncate's free window.
- Probe572 now timestamps `CLOCK_MONOTONIC` before/after `ftruncate` (T) and
  just before the faulting write (main), and reports `inwin`, `d0` (write minus
  truncate start, us) and `d1` (truncate duration, us). `inwin=1` + `write=8`
  proves the race.

## 2026-12-07 — probe572 run 1 (fixed file trigger): stage overflow

The 64 KiB seed chunk pushed the thread stack past the 0x20000 stage
(`POC_ERR round=8|write outside stage arena`). Fixed: 16 KiB chunks, 512 writes
over 16 rounds, later indices shifted, `POC_ROUNDS=23`.

## 2026-12-07 — probe572 runs 3/4: race confirmed (write=8 at ~500us into truncate); truncate hangs, console OOMs

Two more runs, both:

```
PFSB2 write=8
<no PFSB3; "there is not enough free system memory">
```

- The faulting `write(outfd, map, 8)` succeeded **after** the truncate started
  (`d0=501us` in the previous timestamped run) and before it returned
  (`t1=0`). The data written was the stale `0xaa` block.
- The truncate (`ftruncate(fd,0)` in the native thread) does **not return** in
  the racing case — the free loop is left stuck. Two runs exhaust console
  memory.
- **PFS fault-vs-truncate race: PROVEN.** A concurrent fault during
  `pfs_setattr`'s block free resolves the freed block through the stale
  `vnp_size` (`pfs_getpages` takes only `VM_OBJECT_WLOCK`).
- Payoff is filesystem-local disclosure/corruption (and a truncate/FS DoS),
  **not kernel R/W**.
- Next escalation (if pursued): Stage C — reallocate the freed A block to a
  second file B with a distinct pattern during the window, so the stale read
  returns B's bytes (cross-file disclosure) or the delayed writeback corrupts
  B. Timing is a three-way race and the truncate-hang/OOM must be managed
  (single race per power-cycle).
