# Device gates and reachable ioctl surface — PS5 14.00 (retail), WebContent jail

**Date:** 2026-12-01
**Target:** retail PS5 14.00 kernel `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`, VA→file = `VA − 0xffffffff80210000 + 0x10000`;
2nd segment `0xffffffff80ef0000` @ file `0xcf0000`; 3rd `0xffffffff81c95000` @ file `0x1a95000`).
**Caller:** WebContent sandbox, uid 1, `is_in_sandbox=1`, renderer process.
**Scope:** static only. Gate verification for every "gated" device; ioctl audit for
every device WebContent can reach; `/dev/devstat` mmap; DMA/physical mapping
census. No hardware was touched; no existing file was modified; nothing was
committed, pushed or uploaded.

Confidence tags: **[C]** confirmed at instruction level in this image;
**[X]** confirmed on hardware (host.log); **[H]** inference / unverified runtime value.

---

## 0. What this pass changes

1. **`/dev/devstat` is not reachable.** probe214's `getdents("/dev")` (host.log
   line 41908) lists ~80 nodes and **does not contain `devstat`**; probe215's
   `open("/dev/devstat")` returned `-1` twice (host.log 41981/42033/42041).
   The H1 "confirmed kernel-heap mmap primitive" in `research/subagent_devices.md`
   is therefore **void for this jail** — the handler is real (`0x8087ecb0`) but
   the node is filtered out of the jail's devfs view.
2. **The jail `/dev` is not the full devfs.** It is a filtered subset of the
   147-entry `cdevsw` table. Several devices called "gated" in earlier notes are
   simply **absent**, so their gate analysis is moot: `sdmamini`, `sdma`,
   `idata`, `dldbg`, `dmem/cnt*`, `s3da`, `fen`, `mp4/dump`, `playgo*`,
   `gsched_is`, `nsfs`, `pfsctldev`, `ttydev`. The devfs ruleset machinery is
   present in the image (`"DEVFS ruleset lock"`, `"Ruleset for in-jail devfs
   mounts"`), consistent with a per-jail hide ruleset.
3. **`/dev/dmem0/1/2` are confirmed live, and the container-0 allocator works.**
   probe218 (host.log 42165) returned `p3_ret=0, p3_addr=0x2000428000` for
   `0xc0288011` (16 KiB DMEM allocation) and `p2b_ret=0, start=0x2028600000,
   len=0x3600000` for `0xc0208016` (free-extent query). The privileged
   subcommands still returned `-1`, but **probe218 did not record `errno`**, so
   the cap-62 / proc-flag-0x10 question is *still unresolved*.
4. **`/dev/dce` open is NOT cap-62 gated.** `dce_open` (`0x808a0790`) creates a
   per-pid context with no credential test; cap-62 is only copied into a
   "privileged" field. The `gates.py` heuristic that reported `dce open:cap62`
   was a false positive. `dce` is present and its ungated ioctls are
   copyin/copyout of fixed-size structures (no corruption, §4.3).
5. **`/dev/mp3` `0xc010b402` is a user-controlled kernel heap overflow**
   (`mp3_ioctl_open_session`, `0x80c26c00`): the size is validated, then masked
   to ≤`0x3fc000` for the allocation, but the `copyin` uses the **original,
   unmasked** size. A descriptor with size `> 0x10000000` and a mapped source
   prefix makes `copyin` write the source prefix (arbitrary bytes) past a
   `0x4000` allocation; the source fault is caught by the copyin fixup
   (`0x80460f70` returns `EFAULT`), so the overflow is **not** a guaranteed
   panic. Conditional on `/dev/mp3` opening (§3, §7).
6. **Correction to an intermediate finding:** `0xc020b40d` (`mp3_vslock`
   scatter list) looked like a `0x40`-entry overflow of a `0x1000` buffer, but
   `FUN_8070c850` rounds the request to a **0x4000** page, so the 0x1040-byte
   scatter list is in bounds. It is a **physical-address leak**, not an
   overflow. Do not report it as one.

---

## 1. WebContent credential snapshot (what the gates see)

| cred field | offset | value for WebContent | evidence |
|---|---:|---|---|
| `sceAuthId` | `+0x58` | one of `{0x4800000010000004, …11, …12, …13}` **or** `0x4800000000001010` | probe169: `mmap_dmem` returns EPERM at `0x80ce2b3b` via `FUN_80811260`, whose only true cases are those five values [X] |
| `sceCaps` bit 62 | `+0x60` | **unknown** | probe218 issued the two privileged dmem commands but discarded `errno`; probe216 (`get_authinfo`) never ran [H] |
| deny flag A | `+0x6f bit6 AND +0x82 bit7` | **0 (clear)** | probe215 `open("/dev/dmem0")=5` and `ioctl(0x4008800a)=0`; `dmem_open` fails if A is set [X] |
| deny flag B | `+0x6f bit6 AND +0x82 bit6` | **0 (clear)** | same probe [X] |
| `p_dmem_container` | `proc+0x5c4` | **0 (most likely)** | dmem0 (unit 0) passed the ioctl main gate without needing cap-62 [H] |
| proc flag 0x10 | `proc+0x588` | unknown | not observable yet [H] |
| type bits (7 predicates) | `+0x68/+0x80/+0x83` | unknown | only reachable via `get_proc_type_info` (612), never run [H] |

**Consequence.** Gates testing `FUN_80811260` (WebContent authid set) or
`FUN_808114f0`/`FUN_80811530` (deny flags) are decidable statically: `80811260`
returns **1**, the deny flags return **0**. Gates testing cap-62 or the type
predicates (`80811820`, `80810f80`, `80811550`, `808115b0`, `808116e0`,
`80811640`) remain runtime-unknown.

### 1.1 Gate function reference (all decompiled in this pass)

| fn | exact test | true when |
|---|---|---|
| `0xffffffff808114f0` | `(cred[0x6f] & 0x40) && (cred[0x82] & 0x80)` | deny flag A set |
| `0xffffffff80811530` | `(cred[0x6f] & 0x40) && (cred[0x82] & 0x40)` | deny flag B set |
| `0xffffffff80811260` | `authid − 0x4800000010000004 < 0x10 && (0xe001 >> n) & 1`, or `authid == 0x4800000000001010` | authid ∈ {…10000004, …10000011, …10000012, …10000013, 0x4800000000001010} |
| `0xffffffff80810f20` | `(cred[0x60] >> 62) & 1` | **cap bit 62** |
| `0xffffffff80811010` | `authid == 0x4800000000010003` | RCMgr registry service |
| `0xffffffff80811030` | `authid == 0x4800000000000021 \|\| == 0x480000000000002d` | SysCore launcher |
| `0xffffffff808110a0` | `authid == 0x4800000000000007` | service authid A |
| `0xffffffff80810fd0` | `authid == 0x4800000000000006` | service authid D |
| `0xffffffff808110e0` | `authid == 0x4800000000000010` | service authid E |
| `0xffffffff80811100` | `authid == 0x4800000000000015` | service authid F |
| `0xffffffff80811310` | `authid == 0x4800000000000003` | GC/GPU service |
| `0xffffffff80811390` | `authid == 0x480000000000100f` | video service A |
| `0xffffffff808113f0` | `authid == 0x4800000000001016` | video service B |
| `0xffffffff808116b0` | `authid == 0x480100000000002c \|\| == 0x4800000000000009` | GC ring authid |
| `0xffffffff80810f80` | `(authid & 0xff0f000000000000) == 0x4801000000000000` | **any `0x4801…` authid** |
| `0xffffffff80811180` | `authid ∈ {0x4800000010000001, …0002, 0x480000000000100e}` | type bit 2 |
| `0xffffffff808111c0` | `authid == 0x4800000010000009` | type bit 3 |
| `0xffffffff80811200` | mask `0x3d003` over `authid − 0x4800000010000003`, or `0x4800000000001010` | type bit 5 |
| `0xffffffff80811550` | `cred[0x68] bit62`, or bit56 + `0x807ad520()`, or `cred[0x5f]=='A'` + `0x807ae2f0()` | type bit 0 |
| `0xffffffff808115b0` | `cred[0x68] bit61`, or bit56 + `0x807ad520()`, or `'A'` + `0x807ae2f0()` | type bit 1 |
| `0xffffffff808116e0` | `cred[0x68] bit57` | type bit 4 |
| `0xffffffff80811640` | `cred[0x83] bit7` | type bit 6 |
| `0xffffffff80811820` | `cred[0x80] bit24`, else bit25, else `0x807ad8e0()` (hw-id bit 0x100) or `cred[0x83] bit0`, then `0x807ad9c0()` (hw-id bit 0x200000000000000) | type bit 7 |
| `0xffffffff80d052d0(td,cap)` | `0x80d05120(td->td_ucred, cap)` | capability `cap` present |

`0x807ad8e0` / `0x807ad9c0` read a 16-byte hardware/manufacturing record at
`0xffffffff81c94088` and test bits `0x100` / `0x200000000000000` (devkit/testkit /
boot-mode style; the same block `0x807eae00` reads).

---

## 2. What the jail `/dev` actually contains

probe214 returned a 1344-byte dirent buffer. The Sony-relevant entries are:

```
hmd2_cmd hmd2_imu hmd2_track hmd2_leddet hmd2_image hmd2_gen_data
hmd2_slam_trace hmd2_gaze hmd_cmd hmd_snsr hmd_3da hmd_dist
sce_zlib bt hid mp3 dmem0 dmem1 dmem2 gc ajmi ajm dce rng dbggc
sbl_srv encdec uvd_dec uvd_enc fttrm duid acm gic
notification0 notification1 notification6 notification7
usbctl camera a53mm a53mmsys usb ugen0.1 ugen1.1 ugen2.1 ugen0.2
plus: random urandom dipsw fd stdin/stdout/stderr deci_* null zero ctty
```

**Absent from the jail (present in the kernel `cdevsw` table):**
`devstat`, `dmem/cnt*`, `sdmamini`, `sdma`, `idata`, `dldbg`, `s3da`, `fen`,
`mp4/dump`, `playgo_emu_params`, `gsched_is`, `nsfs`, `pfsctldev`, `ttydev`,
`ttyil`, `g_dev`, `dri`, `ntb0`. `/dev/dri` and `/dev/ntb0` are absent;
`/dev/gc` exists but `open` returns `-1` (probe214 `d2=/dev/gc:4294967295`).

This is the single most important reachability fact of this pass: **mode
0666/0777 in the `cdevsw` is irrelevant for a node the jail devfs does not
expose.**

### 2.1 Node → cdevsw → handler map (verified thunks)

| node | mode | cdevsw | d_open | d_ioctl | d_mmap |
|---|---|---:|---|---|---|
| `dmem0..2` | 0777 | `0x81cf7850` | `0x805da730` | `0x805da790` | — |
| `dmem/cnt0..3` | 0777 | `0x81cf7750` | `0x805d99e0` | — | `0x805d9a00` |
| `devstat` | 0444 | `0x82431580` | — | `0x8087ec30` | `0x8087ecb0` |
| `dce` | 0666 | `0x82434d90` | `0x808a0790` | `0x808a0a40` | — |
| `mp3` | 0666 | `0x827a69e0` | `0x80c26060` | `0x80c261b0` | — |
| `bt` | 0666 | `0x82783310` | `0x80a5e5e0` | `0x80a5e8c0` | — |
| `gc` | 0666 | `0x824454b0` | `0x8092d0a0` | `0x8092e690→0x80924f60` | `0x8092e740` |
| `a53mm` | 0777 | `0x82780ca0` | `0x80a32b40` | `0x80a32c30` | — |
| `a53mmsys` | 0777 | `0x82780d80` | `0x80a33ea0` | `0x80a33ee0` | — |
| `sdmamini`/`sdma` | 0666/0600 | `0x82b0e6e0` | `0x80d0a290` | `0x80d0a3b0` | — |
| `idata` | 0666 | `0x82444f28` | `0x8091f690` | `0x8091f6b0` | — |
| `dldbg` | 0777 | `0x81d0dbb8` | `0x80700450` | `0x80700470` | — |
| `dbggc` | 0666 | `0x81cdc630` | `0x80547280` | `0x80547470` | — |
| `sce_zlib` | 0666 | `0x82786c70` | `0x80a98540` | `0x80a98970` | — |
| `camera` (`luke`) | 0666 | `0x82ac92a0` | `0x80cd41a0` | `0x80cd4960` | `0x80cd6c80` |
| `hmd2_cmd` | 0666 | `0x82438168` | `0x808db150` | `0x808db180` | `0x808dbd00` |
| `hmd_dist` | 0666 | `0x827a5ff0` | `0x80c17230` | — | `0x80c17250` |
| `uvd_dec/enc` | 0666 | `0x81d06af0` | `0x8069f2e0` | `0x8069f7c0` | — |

---

## 3. Per-device gate verdict

Legend: **PASS** = d_open/d_ioctl accepts WebContent; **FAIL** = a predicate
WebContent provably fails; **ABSENT** = node not in the jail devfs;
**UNKNOWN** = depends on an unmeasured runtime value.

| device | node? | open gate (evidence) | WebContent | ioctl/mmap gate | verdict |
|---|---|---|---|---|---|
| `dmem` | yes | `808114f0(cred)` then `80811530(cred)`; fail if either 1 (`0x805da730`) | denyA=denyB=0 **[X]** | main: `unit==4 \|\| unit==p_dmem_container \|\| 80810f20 \|\| proc[0x588]&0x10` (`0x805da790`); extra `0x1801` mask → `0xc0288010/1b/1c` need cap62/flag | **PASS** (open + `0x4008800a` + `0xc0288011` + `0xc0208016`) **[X]** |
| `dmem/cnt` | **ABSENT** | — | — | mmap calls `80811260` ("nonsecure WebCore can't map DMEM") | **ABSENT** |
| `devstat` | **ABSENT** | `open=-1` **[X]** | — | mmap handler has **no** cred check (`0x8087ecb0`) | **ABSENT** (§5) |
| `gc` | yes | `0x8092d0a0`: `8092e7b0(pid,1)` (GC context), `80811310` (`authid==3`), `80682640`, `80811030`, `808116b0`, `80810f80`, proc fields | `open=-1` **[X]**; authid≠3 **[X]** | mmap `808116b0` (authid `0x480100000000002c`/`9`) | **FAIL** |
| `a53mm` | yes | `0x80a32b40`: lock, then walk global a53mm context list for `[ctx+8]+0xbc == pid`; no entry → `0x10` (EAGAIN) | no a53mm context for WebContent **[H]** | `0x80a32c30` resolves `0x80a2d810(pid)` | **FAIL** |
| `a53mmsys` | yes | `0x80a33ea0`: `return cap62 == 0` (needs cap-62) | cap62 unknown | `0x80a33ee0` same | **FAIL unless cap62** |
| `sdmamini`/`sdma` | **ABSENT** | `0x80d0a290`: for the sdmamini cdev only, requires proc-type ∈ 1..14, `80811820 != 0`, `80811310 == 0`; else logs `"sdmamini not openable"` | node absent | ioctl `0xc008470b`/`0xc028470a` reach DMA session ops | **ABSENT** |
| `idata` | **ABSENT** | node absent | — | `0x8091f6b0` requires cap-62 at entry | **ABSENT** |
| `dldbg` | **ABSENT** | node absent | — | `0x80700470`: `80810fd0` (authid 6) or `80811820` (type 7), plus `[proc+0xb1]&0x20==0` | **ABSENT** |
| `dbggc` | yes | `0x80547280`: `(80cf2190(0) && 807eae00() && 80811820()) \|\| 80810f80()`; then proc-type ∈ 1..14 | `80810f80` false for `0x4800…`; `807eae00` is a devkit/testkit hw-id test | **UNKNOWN** (likely FAIL on retail) |
| `bt` | yes | `0x80a5e5e0`: `if (80811260(cred) == 1) return 1` | **authid is in that set [X]** | — | **FAIL** |
| `dce` | yes | `0x808a0790`: no credential test; creates/refcounts a per-pid context; cap62 only sets a flag | **PASS** (static) | per-command cap62 only on some (§4.3) | **PASS** (open) |
| `mp3` | yes | `0x80c26060`: requires global `DAT_83e2f020==1` (almost certainly 1: the node exists and the init branch that creates it also sets the global) and (`cap62` or app-category ∈ `{0x2000100, 0x10000xxxx}`) | global almost certainly satisfied; category unmeasured | ioctl also needs `DAT_83e2eff8==1` for most commands | **UNKNOWN** (only the category check remains) |
| `uvd_dec/enc` | yes | `0x8069f2e0`: `80811390`/`808113f0` for service flag; `uvd_bgt` needs `808110e0`/`808110a0`; `uvd_dec` needs `cap62` or `80873780(proc)` (category `0x10000`); `uvd_enc` needs `80811100` or `80810f80` | authid fails; category is the only possible route | `0x8069f7c0` dispatches on the KMD session | **UNKNOWN** |
| `sce_zlib` | yes | `0x80a98540`: no credential test; unit < 2; allocates per-unit DMA state | **PASS** (static) | `0x80a98970` no cred check | **PASS** |
| `camera` (`luke`) | yes | `0x80cd41a0`: no credential test; allocates 0x70 softc and links it | **PASS** (static) | `0x80cd6c80`: `prot&~0x10==1`, `offset<0x1ff0001`, maps `pmap_kextract(DAT_82ac77b8+offset)` | **PASS** (read-only window) |
| `hmd2_*` | yes | no cred check (prior audit) | **PASS** | copyout-only user pointers | **PASS** (clean) |
| `hmd_snsr/3da/dist` | yes | no cred check | **PASS** | fixed hardware pages | **PASS** (clean) |
| `gic`/`duid`/`notification`/`rng` | yes | no cred check | **PASS** | fixed-size copyin/copyout | **PASS** (clean) |
| `hid`/`ajm`/`ajmi` | yes | cap-62 | unknown | — | **FAIL unless cap62** |
| `usb` | yes | `cap_check` (`0x80d052d0`) | unknown | cap_check | **FAIL unless cap** |

**Notes**

* **`gc`** fails on hardware before the authid chain; `8092e7b0(pid,1)` is a
  per-process GC-context test, and `80811310` (`authid==3`) would fail next.
  The `d_mmap` (`0x8092e740`) is additionally gated by `808116b0`, so even a
  successful open would not map the ring.
* **`bt`** is the cleanest static fail: the first instruction of the open
  handler is `call 80811260`, and probe169 already proved that predicate
  returns 1 for WebContent's authid.
* **`dce`**'s `80810f20` call is *not* a denial: `if (cap62) ctx->[0x2c] = 1`.
  Anyone with VFS access (0666) gets a context.
* **`mp3`**'s open duplicates the ioctl's enable test. `DAT_83e2f020` is set to
  1 by the mp3 init handler `0x80c24e10` (`0x80c250db: mov byte [rip+…],1`,
  in the same branch as the `make_dev` for the `mp3` cdevsw and the
  `"mp3_enable -> true"` print). Because the `mp3` node **is present** in
  probe214's devfs listing, that branch ran, so `DAT_83e2f020 == 1` is very
  likely (only a failure of the 0xc0-byte `kmem_alloc` between `make_dev` and
  the store could leave it 0). The remaining open-side test is the
  app-category / cap-62 check. The ioctl-side flag `DAT_83e2eff8` is set in
  `0x80c23fa0` (mp3 start path) and is still unmeasured.

---

## 4. ioctl audit — reachable devices

### 4.0 Generic ioctl wrapper (`0xffffffff806f59a0`) — enforced facts

* `size = (cmd >> 16) & 0x1fff`, direction bits 30/31 (`bextr 0xd10`).
* `size < 0x81` → **0x80-byte kernel stack scratch** at `[rbp-0xb0]`
  (`sub rsp,0xa8`; canary at `[rbp-0x30]`); `_IOC_IN` copies the user bytes in,
  `_IOC_OUT` zeroes `size` bytes first, then copies `size` bytes back on success.
* `size >= 0x81` → `malloc(size)` (attacker-controlled size class, capped 0x1fff).
* `IOC_VOID` + size 0 passes the raw user argument pointer.
* **Handlers can read up to 0x80 bytes of stack even when the `_IOC` size is
  smaller** — this is where the dce `0xc0208219` path reads `param_3[8..10]`
  beyond its 0x20 size. Those bytes are stale kernel stack, not user-controlled,
  and the values are only compared against zero, so it is not a leak.

### 4.1 `/dev/dmem` — 28 handled commands (confirmed live)

Dispatch `0x805da790`; container index from `FUN_805db210(dev)`:
`dmem0→0`, `dmem1→DAT_83710e48`, `dmem2→4`. Main gate:
`denyA==0 && denyB==0 && (unit==4 || unit==p_dmem_container || cap62 || proc[0x588]&0x10)`.
Extra gate for `cmd−0xc0288010 < 0xd`, mask `0x1801` → **`0xc0288010`, `0xc028801b`,
`0xc028801c` require cap62/proc-flag**.

| cmd | dir/size | handler | gate | user data / copy | audit |
|---|---|---|---|---|---|
| `0x40048023` | OUT 4 | `805dbe20` | main | writes `*(int*)buf` = slot index; can block on `container+0x34` | no user pointer; **hangs** if no aod slot |
| `0x4008800a` | OUT 8 | `805cdca0` | main | `*(u64*)buf = container+0xa8` | safe; **[X]** returns 0 on dmem0 |
| `0xc0108026` | RW 0x10 | `805dc080` | main | index `q0` (1..count) into ACL array | bounded |
| `0xc018801d` | RW 0x18 | `805d1f20` | main | index `q2` 1..0x30 into BSS tables A/B; returns two qwords | bounded read |
| `0xc0208004` | RW 0x20 | `805db2c0` | main + own segment (unless cap62) | segment containing `q0`; returns start/end/type | bounded |
| `0xc0208016` | RW 0x20 | `805cfc60` | main | `q0` min start, `q1` limit, `q2` align; returns aligned start + length | **[X]** works (`0x2028600000`/`0x3600000`) |
| `0x80288012` | IN 0x28 | `805cf4f0` | main (+cap62 for flags 1/2/3) | own `copyout` to user `q3`, length `min(q4,0x18)` (or 8 for selector 3) | bounded; `bzero` first |
| `0xc0288001` | RW 0x28 | `805cc260` | main | alloc from caller's container | size/align validated |
| `0xc0288010` | RW 0x28 | `805cc260` | **+priv** | alloc from `DAT_83710e48` | EPERM without cap62 |
| `0xc0288011` | RW 0x28 | `805daee8` | main | alloc from fd's container; unit 0 forces `0x2000000000`; **returns DMEM address** | **[X]** `0x2000428000` |
| `0xc028801b/1c` | RW 0x28 | `805da9a8` | **+priv** | fixed `0x2500000000+c*0x8000000` window | EPERM without cap62 |
| `0xc0308020` | RW 0x30 | `805cc260` | main | extra `q5` flag word; subtype 1..0x30 on unit 4 | alloc only |
| `0xc018800d` | RW 0x18 | `805db680` | **+priv** | set prot on owned segments | ownership check |
| `0xc018800e` | RW 0x18 | `805cefe0` | **+priv** | control count ±1, may free; **no ownership check** | panic on under/overflow |
| `0xc018800f` | RW 0x18 | `805ce310` | main | set pid+prot on owned segments only | cannot retag others |
| `0x80048022` | IN 4 | `805d2d80` | main | release aod slot by index | bounded; may block |
| `0xc0208021` | RW 0x20 | `805d2980` | main; container 1..3 | register `[q0,q1)`, `q2==0x10000` | descriptor alloc; no mapping |
| `0xc0208024` | RW 0x20 | `805d34d0` | **`80811260` first** | map registered range into caller | **EPERM for WebContent** |
| `0xc030801e` | RW 0x30 | `805dba20` | unit 4 **and** (cap62 or proc[0x588]&0x10) | map `[q0,q0+q2)` at VA `q1` in pid `q4`; optional ≤0x20 name `copyinstr` | **jackpot iff priv**; bounds checked (`q0` 0x4000-aligned, `q2>0`, `q0>>36<5`, `q2 ≤ 0x5000000000−q0`, prot/flags masks) |
| `0x80108002`/`0x80108015` | IN 0x10 | `805cd840` | main | segment manip at `q0`; if `q0 ∈ 0x2500000000..0x2557ffffff` derives **container index 0..11** | **OOB index 5..11** → fake BSS container → NULL deref panic (§4.1.1) |
| `0x80188008` | IN 0x18 | `805db560` | main | `dmem_ops[0x30]` returns ENODEV | inert |
| `0x8018801f` | IN 0x18 | `805dbcb0` | unit 4 + priv | `vm_map_delete` on pid `q2` | privileged only |
| `0x80188025` | IN 0x18 | `805dbfd0` | main | `vm_map_remove` on caller | self-unmap only |
| `0x80108017` | IN 0x10 | `805fd7b0` | main | `panic("old trace memory facility has been removed")` | **do not call** |
| `0xc018800c` | RW 0x18 | `805db610` | main | `dmem_ops[0x38]` is **NULL** (`0x81cd6438`) | CFI failure → **panic** |
| `0xc010801a` | RW 0x10 | `805d01e0` | main + `proc[0x5d0]<=1` + unit 1..3 | trim/free container region table | destructive |

#### 4.1.1 The OOB container index (DoS, not corruption)

`0x80108002/15` at `0x805dac0e..0x805dac22`:

```
idx = (va - 0x2500000000) >> 27          ; va = *param_3
if (va - 0x2500000000 < 0x58000001)      ; accepts idx 0..11
    local_38 = idx
call FUN_805cd840(idx, curproc, va, len, flag)
```

Only containers 0..4 exist (`base 0xffffffff83710e50`, stride 0x138). idx 5..11
lands at `0xffffffff83711478 + (idx−5)*0x138`, which is **zero-filled BSS**
(the ELF file ends at `0xffffffff82f71c28`; everything above is `p_memsz` BSS).
`FUN_805cc050` dereferences `container+0x28` (NULL) → NULL-deref panic. The
nearby table A/B (read by `0xc018801d`) are not user-writable, so this is a
reachability-limited **DoS**, not a controlled write.

### 4.2 `/dev/dce` — reachable, copyin/copyout clean

`dce_ioctl` = `0x808a0a40`; command split:
`0x80088209`, `0x80288208`, `0xc008820b`, `0x80308217`, `0xc0588212`,
`0x80208218`, `0xc0208219`; capability-gated: `0x40d08214`, `0x9ce88211`,
`0xc0188213` (all `cap62`).

The two big dispatchers are `0x80a73b50` (`0x80308217`/`0xc0208219`) and
`0x80a747d0` (`0x80208218`). Every un-gated branch was traced:

| cmd | handler | user data | audit |
|---|---|---|---|
| `0x80088209` | `80e71e70` | `*param_3` (u64 event) | `FUN_8051cd40(proc,0xfffffff3,pid,val)`; no memory access |
| `0x80288208` | `80e71ba0` | `[0]` handle, `[1]` count<4, `[2]` value | count clamped to 4; writes into an internal list |
| `0xc008820b`/`0x80308217` | `80a73b50` | 0x30-byte struct | per-subcmd; many `cap62`, the rest call `806e*` codec ops with validated args |
| `0xc0208219` | `80a73b50` | 0x20-byte struct | subcmd 0x1a returns a temperature/clock percent (`80483f20`); subcmd 0x2b `cap62` + `copyout` 200-byte records from a global table, index bounded 0..7 |
| `0xc0588212` | `8089fc30` | `[0]` op 0/1/2, `[1] & 0x3000`, index `(>>8)&0x3f` | eop-ring create/free/read; reads kernel ring entries and copies ≤0x28 bytes; allocates 0x840 + 0x18; indices bounded |
| `0x80208218` | `80a747d0` | 0x28-byte struct, 0x29 subcmds | un-gated subcmds 1/5/7/0xd/0xf/0x12/0x1d/0x1e/0x1f/0x21/0x22/0x24/0x27/0x28; all user pointers go to `copyin`/`copyout` with the `_IOC` size field as length, or are required to be zero. |

The decompiler initially looked like subcmd 0x27 dereferenced a user qword
(`*(int*)(*param_1+0x2c)`); the disassembly shows the actual call is
`mov rdi, rbx` where `rbx = dce_ctx`, and the user qwords `rsi/rdx` are required
to be **zero** (`or rsi,rdx; jne fail`). Safe.

**Verdict:** `/dev/dce` is the most reliably openable untested Sony node, but its
un-gated surface is fixed-size query/copyout — an information leak, not
corruption.

### 4.3 `/dev/mp3` — reachable only if open succeeds; two real defects

`mp3_ioctl` = `0x80c261b0`. After the open gate it dispatches:
`0x400cb400` (safe 12-byte query; no `DAT_83e2eff8` requirement),
`0x4010b406/7`, `0x8008b40b`, `0xc004b405`, `0xc004b40e/f`, `0xc010b402/3/8`,
`0xc018b401`, `0xc020b40d`, `0xc028b409`, `0xc038b40c`, `0xc110b40a`.
Most require `DAT_83e2eff8 == 1`.

#### 4.3.1 `0xc010b402` (`mp3_ioctl_open_session`, `0x80c26c00`) — heap overflow

The handler treats `*param_1` (the first qword of the ioctl buffer) as a user
pointer to a 0x40-byte descriptor, then:

```
u64 src   = desc[+0x18];
u32 orig  = desc[+0x20];                 // [rbp-0x58] at entry
if (orig - 0x100001 > 0xffefffff) goto valid;   // valid iff orig < 0x100001
                                                 //        or orig > 0x10000000
valid:
   u32 alloc_sz = (orig + 0x3fff) & 0x3fc000;    // <-- MASK (max 0x3fc000)
   p = kmem_alloc(alloc_sz);                     // 8070c850 rounds to 0x4000
   zero/fill loops use alloc_sz
   vm_map range check on [src, src+orig)          // only bounds, not residency
   copyin(src, p, orig);                          // <-- ORIGINAL size, not alloc_sz
   ...
```

Disassembly proof:

```
80c26d95  mov  ecx, [rbp-0x58]        ; orig
80c26d98  lea  eax, [rcx-0x100001]
80c26d9e  cmp  eax, 0xffefffff
80c26da3  ja   80c26db1              ; valid path
80c26db1  ...
80c26db8  lea  esi, [rcx+0x3fff]
80c26dc3  mov  [rbp-0x80], rcx        ; save ORIGINAL
80c26dc7  and  esi, 0x3fc000          ; alloc_sz = masked
80c26dcd  mov  [rbp-0x58], esi
80c26dd3  call 0xffffffff8070c850     ; alloc(alloc_sz)
80c26e36  mov  rdx, [rbp-0x80]        ; copy length = ORIGINAL
80c26e5c  mov  rsi, [rbp-0x98]        ; dst = p
80c26e63  call 0xffffffff80c28310     ; -> copyin(src, p, orig)
```

`0x80c28310` is `copyin(user_src=rdi, kernel_dst=rsi, len=rdx)`:
`0x80460eb0` validates `rdi+rdx < 2^47`, swaps, and `rep movsq`. A fault on the
source goes to `0x80460f70`, which clears the handler and returns `0xe`
(EFAULT) — so a partially-mapped source is **graceful**, not a panic.

**Primitive.** Choose `orig = 0x10000001` → `alloc_sz = 0x4000`. Map `N` bytes
of source at `src` (N can be 0x4000…several MiB) and leave the rest unmapped.
The range check passes because `src+orig` is still inside the vm_map. `copyin`
writes the `N` mapped bytes into `p` and past it, then faults and returns
EFAULT. This is a **user-controlled-content, user-controlled-length kernel heap
overflow** (N bytes of arbitrary data past a 0x4000 kmalloc object), in a single
ioctl, no second thread, no privilege bit. It works with a non-magic descriptor,
so the `80811180` type-bit check (only taken when the magic matches) is not in
the way. The only precondition is that `/dev/mp3` opened.

#### 4.3.2 `0xc020b40d` (`mp3_vslock`, `0x80c26570`) — physical-address leak (no overflow)

```
p = kmem_alloc(0x1000, M_WAITOK|M_ZERO)   ; 8070c850 rounds the request to 0x4000
memcpy(&st, uarg, 0x20)                   ; st = {u64 size; u64 va; ...}
validate [va, va+size) inside the caller's vm_map
loop pages of 0x4000, 0x40-byte scatter entries:
    entry.pa  at entry+0x08
    entry.va  at entry+0x10
    entry.len at entry+0x20
    guard: cmp r12d,0x40 / jg            ; allows entry 0x40
```

Because the allocation is a **0x4000 page**, the 0x41st entry at offset
0x1040 is still in bounds — it is a sloppy bound, not a heap overflow.
On success the ioctl copies `scatter[0].pa` into the output struct at +0x08
(`0x80c269b4..0x80c269bc`), so it **returns the physical address of the first
mapped page**. That is a PA disclosure (useful to correlate DMEM/physical
layout), not a write.

#### 4.3.3 Other commands

* `0xc028b409` (`tee_start_ta_debug`, `0x80c27840`): `memcpy(&st,uarg,0x28)`,
  size clamped `<=0x1000`, allocates 0xc000, `copyin(..., alloc+0x8000, size)`
  → max 0x9000 < 0xc000. Safe.
* `0xc110b40a` (`tee_fetch_debug_strings`, `0x80c27bc0`): 0x110-byte in/out,
  index `[lVar2+8]` bounded by capacity `[lVar2+4]` (driver-maintained); copies
  0x100 into the 0x104 tail. Safe.

### 4.4 `/dev/sce_zlib` — reachable, DMA lifetime still the question

* `sce_zlib` open (`0x80a98540`) has **no credential test**: it checks the unit
  (0/1), allocates/locks `0x7600` bytes of per-unit state and calls
  `FUN_8074d560(1,7,0,...)` (bus-DMA tag setup). Any VFS-permitted caller can
  open it.
* ioctl `0x80a98970`:
  * `0xc0185a03` — user VA + 32-bit length, validated against
    `vmspace->vm_min_offset/max_offset`, walks the vm_map, builds a page list.
  * `0xc0305a01` — src/dst VA + lengths; `0x80a99480` repeats the range check
    and holds/pins the pages.
  * `0xc0305a02` — job lookup by handle (safe; EINVAL for handle 0).
  * All user pointers end in `copyin`/`copyout` with the `<2^47` check; a kernel
    VA (`>=2^47`) is rejected by the vm_map range test.
* **Only open question:** whether the page hold is released strictly after the
  hardware job completes. If `munmap` can drop the hold while the engine still
  owns the pages, the engine writes into freed/reused pages.

### 4.5 `/dev/camera` (`luke`) — open, read-only camera window

* `open` `0x80cd41a0`: no credential test; allocates a 0x70 softc, links it into
  `DAT_83e371b8`, bumps a refcount.
* `d_mmap` `0x80cd6c80`: `(param_4 & ~0x10) == 1` (prot `1` or `0x11`, read-only)
  and `offset < 0x1ff0001`; `*paddr = pmap_kextract(DAT_82ac77b8 + offset)`.
  Offset beyond → `0x16`.
* So it is a bounded, read-only 32 MiB window over the camera buffer. User
  offset is respected but range-checked; no physical-address selection.
* ioctl `0x80cd4960`: large state machine, but user copies are fixed-size
  (`0x208`, `0x68`, `0x18`, `0x74`) and the one variable copy
  (`memcpy(softc+0x1b8, param_3+3, (byte)param_3[2])` in the control-transfer
  path) is gated by `(byte)param_3[2] < 0xf`. No missing bound found.

### 4.6 Everything else reachable

| device | ioctl handler | audit result |
|---|---|---|
| `hmd2_imu/track/leddet/image/gen_data/slam_trace/gaze` | `0x808dbe00 … 0x808dc9b0` | user pointers go to `0x80b9ee90` → `copyout` with `<2^47`; `0x2000xxxx` commands ignore `data` |
| `hmd2_cmd` | `0x808db180` | 11 `cap62` commands; rest fixed hardware ops; `d_mmap` maps one fixed page via `0x80e05c10` |
| `hmd_snsr`/`hmd_3da` | `0x80c17070`/`0x80c171a0` | fixed hardware ops; no `rdx` deref on `0x2000xxxx` |
| `hmd_dist` | — | `d_mmap` maps one fixed HMD page (offset ignored) |
| `gic` | `0x80cdd680` | `0xc0104701` = fixed 0x470 copyin + 0x470 copyout |
| `duid` | `0x8076f6c0` | fixed 0x90 copyout |
| `notificationN` | `0x80787190`/`0x807874a0` | ring bounded `<0xfffd`, split copies |
| `rng` | `0x80aa9160` | fixed 68-byte copyout |
| `hid`/`ajm`/`ajmi` | `0x808a3dd0`/`0x808aee00` | cap-62 at entry |

---

## 5. `/dev/devstat` mmap — what it maps, and why it does not help here

Handler `0xffffffff8087ecb0` (cdevsw `0x82431580`, `d_mmap` thunk `0x804762b0`):

```c
if (nprot != VM_PROT_READ) return -1;
mtx_lock(&devstat_mutex);
off = offset + 0x4000;
for (spp = DAT_82431570; spp; spp = spp->next) {
    off -= 0x4000;
    if (off == 0) {
        *paddr = pmap_kextract(spp->stat);
        return 0;
    }
}
mtx_unlock(); return -1;
```

* `spp->stat` is `malloc(PAGE_SIZE, M_DEVSTAT, M_ZERO|M_WAITOK)`, a kernel heap
  page holding `struct devstat` records. `offset = N*0x4000` selects the Nth
  page; `nprot` must be exactly read.
* **Size:** one 16 KiB page per call; the list is populated at boot by GEOM
  devices, so offset 0 always resolves on a normal boot.
* **Leak value:** the first qword of every record is `dev_links.stqe_next`, a
  kernel heap pointer; the rest is counters/timestamps/device names. It is a
  deterministic read-only kernel-heap disclosure — by design in FreeBSD (devstat
  is exported to `systat`). Useful as a heap-layout oracle, not a write.
* **Reachability:** **zero from the WebContent jail.** probe214's dirent list
  has no `devstat`; probe215 `open("/dev/devstat")` returned `-1` twice. The
  handler is never reached. Do not spend a boot on this node.

---

## 6. DMA / physical mapping census

| surface | gate | mapping primitive | verdict |
|---|---|---|---|
| `/dev/dmem0..2` | open+ioctl **PASS**; mapping commands need cap62 or `80811260` | `0xc0288011` returns a **DMEM physical address** (`0x2000428000` confirmed) but installs no PTE; `0xc0208024` (registered-range map) is EPERM via `80811260`; `0xc030801e` needs unit 4 + cap62/flag | **No mapping without cap62.** Alloc-only confirmed. If cap62 is set, `0xc030801e` = arbitrary DMEM→user VA = physical R/W. |
| `dmem/cnt0..3` `d_mmap` | node **ABSENT**; handler calls `80811260` and logs `"nonsecure WebCore process can't map DMEM"` | maps dmem container pages | unreachable |
| `blockpool` | open/ioctl reachable, pool empty (`probe221`: `alloc=-1`, stats all zero) | `mmap` + `alloc(0xc020a801)` would create a type-0x0b object | **dead** |
| `mmap_dmem` (628) | `808114f0`, `80811530`, then `80811260` [X] | maps DMEM into caller | **EPERM confirmed** |
| `/dev/sdmamini` | node **ABSENT**; in-kernel open would need `80811820` (type 7) + `authid != 3` | `0xc008470b`/`0xc028470a` drive a DMA session (`FUN_8069c5f0`/`FUN_8069c250`) | unreachable by absence |
| `/dev/a53mm` | open needs an existing a53mm context for the pid | ioctl `0x80a32c30` via `0x80a2d810(pid)` (A53 module/IOMMU) | **FAIL** (no context) |
| `/dev/camera` | open **PASS**; `d_mmap` read-only, offset `<0x1ff0001` | physical pages of the camera buffer | read-only device window; no PA selection |
| `/dev/sce_zlib` | open **PASS**, no cred | pins user pages for a DMA engine | stale-page DMA **only** if the hold ordering is wrong |
| `/dev/uvd_*` | open gate unmeasured; `uvd_dec` can pass via app category (`80873780`) | KMD session (`FUN_808fa6a0`) | **UNKNOWN**; if it opens, a large codec/DMA surface |
| `/dev/mp3` | open category unmeasured; global enable confirmed 1 | heap overflow in `0xc010b402`; PA leak in `0xc020b40d` | **UNKNOWN**, but the strongest bug if open |

**Answer to task 4:** no device currently exposes a *reachable* user mapping of
physical memory. `dmem` is the only one with confirmed open + a working
allocator, and its two mappers are exactly the two predicates still unmeasured
(`cap62`/proc-flag for `0xc030801e`, `80811260` for `0xc0208024`). `sdmamini` is
unreachable by absence, and `a53mm` fails on the context list.

---

## 7. Top 3 candidates and probe designs

Ranked by (corruption potential × reachability confidence). Each probe is staged
so the first round is read-only/zero-side-effect; the risky round is last.

### C1 — `/dev/dmem` privileged mapper: `0xc030801e` / `0xc0288010` (re-probe with errno)

**Why it matters.** Everything except one bit is confirmed: the device opens,
the ioctl gate passes, the container-0 allocator returns real DMEM addresses,
and `0xc030801e` is a fully-validated "map DMEM `[q0,q0+q2)` into pid `q4` at VA
`q1`" primitive. If `cred[0x60]` bit 62 (or `proc[0x588]` bit 0x10) is set, that
is a physical R/W primitive in one ioctl.

**What probe218 left open.** It issued `0xc030801e` (zeros) and `0xc0288010`
(zeros) on `/dev/dmem2` and printed `-1` for both, but discarded `errno`:
* `0xc030801e` with `size==0`: **25 = ENOTTY** → no priv; **22 = EINVAL** →
  priv bit set (the handler reached the size check).
* `0xc0288010` with `size==0`: **1 = EPERM** → no priv; **22 = EINVAL** (or 2)
  → priv bit set.

**Probe P-DMEM (zero side effects):**

```
R0: open("/dev/dmem2", O_RDWR) and "/dev/dmem0"; fstat
R1: errno=0; r=ioctl(fd2, 0xc030801e, zeros[0x30]); e1=errno
    errno=0; r=ioctl(fd2, 0xc0288010, zeros[0x28]); e2=errno
    ; e1==25 && e2==1  => unprivileged, dmem is alloc-only (close C1)
    ; e1==22 || e2==22 => privileged; go R2
R2 (only if privileged): ioctl(fd2, 0xc030801e,
       {dmem_off=0x880000000, user_va=0, size=0x4000, prot=3,
        flags=0, pid=getpid(), 0, name=0})
    ; 0 => q1 is a VA in our address space; store/load it.
R3 (unprivileged but useful): ioctl(fd0, 0xc0288011,
       {hint=0, limit=0, size=0x4000, align=0x4000, type=0})
    ; already confirmed: returns a 0x2000428000-class DMEM address.
```

Also call `get_authinfo` (587) in the same boot to read
`caps & 0x7000_0000_0000_0000` (the cheap cap-62 answer); that decides C1 and
every cap-check device in §3 at once.

### C2 — `/dev/mp3` `0xc010b402`: user-controlled kernel heap overflow

**Why it matters.** A single ioctl gives an arbitrary-content, arbitrary-length
(up to the mapped source prefix) write past a 0x4000 kmalloc object, with no
privilege bit and no race. If `/dev/mp3` opens, this is the strongest
corruption primitive in the audit. The same open also gives the PA leak in
`0xc020b40d`.

**Probe P-MP3 (staged; overflow is last):**

```
R0: fd = open("/dev/mp3", O_RDWR)            ; -1 => record errno, STOP
    fstat(fd) -> st_mode/st_uid
R1: ioctl(fd, 0x400cb400, out[0xc])           ; safe query, no DAT_83e2eff8
    ; 0 => open gate passed and dispatch is live
R2 (first trigger: 0x4000-byte controlled overflow; run last):
    map 0x8000 at src, fill with 0x41; fault it in.
    desc{0x40} = zeros; desc[+0x18] = src; desc[+0x20] = 0x10000001
    p = malloc(0x10); write64(p, desc);
    ioctl(fd, 0xc010b402, p)                  ; expect nonzero EFAULT
    ; the 0x8000 mapped bytes are written into a 0x4000 kmalloc object
    ; and 0x4000 past it.  Watch for corruption of the neighbour; no panic
    ; is expected because the source fault is caught.
R3 (weaponize): spray malloc-0x4000 neighbours (mp3 sessions / tee 0xc000
    buffers / socket buffers) with a target object; use the 0x8000-byte
    write to overwrite its first fields with chosen bytes.
```

**Caution.** R2 already writes 0x4000 bytes of controlled data past the target
object; run it last and only once per boot. If the neighbour is critical, a
panic is possible (the destination is the kmalloc arena, which is mapped, but
the object type matters).

**If the open fails:** errno `0x16` then means the app-category / cap-62 check
rejected (the global enable is almost certainly 1 because the node exists); C2
is closed without R2.

### C3 — `/dev/sce_zlib`: DMA page-hold / stale-page write

**Why it matters.** It is the only fully-ungated DMA engine node (open has no
cred test). If the page hold is dropped before the hardware finishes, the
compression engine writes into pages that userland has already freed and can
reallocate as page tables or kernel objects.

**Probe P-ZLIB (two stages):**

```
R0: fd = open("/dev/sce_zlib", O_RDWR); fstat          ; expect fd >= 0
R1: ioctl(fd, 0xc0305a02, zeros[0x30])                 ; job lookup; EINVAL ok
R2 (separate boot, timing): mmap src,dst 0x4000 RW; fill src;
    submit 0xc0305a01 (src,dst,len) or 0xc0185a03; immediately
    munmap(dst) and re-map the same VA with a fresh anon page;
    check whether the new page changes (engine wrote into it).
    ; If yes: hold-ordering bug confirmed; next step is to point the freed
    ; page at a page table via mmap/munmap grooming and observe a PTE write.
```

**Caution:** a wrong guess about page ownership can panic; run last.

### Runner-up (zero-risk, cheap): `/dev/dce`

`dce_open` has no credential test. One boot with
`open("/dev/dce", O_RDWR)` + `ioctl(fd, 0x80208218, {7,0,0,0x20,out_ptr,0})`
(read-only, copyout 0x20) settles whether the node is genuinely usable. If it
is, the 0x29-subcommand `80a747d0` and `80a73b50` surfaces are large and
untested; the audit so far shows only validated copyin/copyout.

---

## 8. Do-not-probe list

| command / node | why |
|---|---|
| `/dev/dmem` `0x80108017` | deliberate `panic("old trace memory facility has been removed")` |
| `/dev/dmem` `0xc018800c` | `dmem_ops[0x38]` is NULL; CFI failure → panic |
| `/dev/dmem` `0x80108002/15` with `q0 ∈ 0x2528000000..0x2557ffffff` | OOB container index 5..11 → NULL deref panic |
| `/dev/dmem` `0x40048023` | blocks on `container+0x34` ("aodwait") |
| `/dev/dmem` `0xc010801a` | frees container region tables |
| `/dev/dmem` `0xc018800e` (if privileged) | no ownership check; under/overflow panics |
| `/dev/dmem` `0xc0288010/1b/1c` on an empty container | NULL splay root → panic |
| `/dev/mp3` `0xc010b402` with `size > 0x10000000` | C2 heap overflow; only in the dedicated last round |
| `/dev/devstat`, `/dev/sdmamini`, `/dev/idata`, `/dev/dldbg`, `/dev/dmem/cnt*` | not in the jail devfs; no boot needed |

---

## 9. Confidence and residual questions

**High confidence (instruction-level, this pass):** all gate predicates in §1.1;
`dce` open has no denial; `mp3` `0xc010b402` size-mask/copyin mismatch and the
`0x80c26d95..0x80c26e63` instruction sequence; `mp3` `0xc020b40d` allocation
rounding and PA leak; `devstat` mmap body; `camera` open/mmap; `sce_zlib` open
has no cred test; the devfs node set from probe214; `DAT_83e2f020 == 1` is
very likely (the node exists and the init handler sets it in the same branch
that creates the node) **[H]**.

**Runtime values still unmeasured:**
1. `cap62` / `proc[0x588] & 0x10` — decides C1 and all `cap_check`/`cap62`
   devices. `get_authinfo` (587) or `get_proc_type_info` (612) answers it in one
   call; probe218's errno would also answer it.
2. `p_dmem_container` — inferred 0 from probe215; a dmem1 ioctl would confirm
   (unit `DAT_83710e48` ≠ 0 would then fail).
3. `DAT_83e2eff8` (mp3 ioctl dispatch enable; the cdev create-time
   `DAT_83e2f020` is effectively 1 because the node exists) and the
   app-category value.
4. Whether the zlib page hold outlives the DMA.
5. `DAT_ffffffff83f37fa8` / `DAT_ffffffff83f37fa0` (sdma cdev identity) — moot
   because the node is absent.

**Not covered:** a full command-by-command audit of the uvd KMD session
(`0x8069f7c0` → `FUN_808fa6a0`) and of the dce `0x80308217` codec ops
(`0x806e0e80`/`0x806e37d0`/`0x806e5900`/…). Both are only reachable if their
open gate passes; `dmem`/`mp3` should be probed first.

---

## Appendix — reproduction

* Gate decompilations: `/tmp/opencode/agent_d/gates_out.txt`,
  `gates2_out.txt`, `gates3_out.txt`, `gates4_out.txt` (Ghidra headless on a
  copy of `dump/ghproj`; script `DecompList.java`).
* dce/mp3/zlib/mmap decompilations: `dce_out.txt`, `dce2_out.txt`,
  `dce3_out.txt`, `mp3_out.txt`, `uvd_out.txt`, `mmap_out.txt`.
* Instruction-level confirmation: `python3 /tmp/opencode/agent_d/kdis.py
  0xffffffff80c26d40-0xffffffff80c26e80` (mp3 size mask vs copyin length),
  `0xffffffff80460eb0-0xffffffff80460f80` (copyin direction and fault fixup),
  `0xffffffff80a74809-0xffffffff80a75160` (dce dispatch argument registers).
* Hardware evidence: `host.log` line 41908 (probe214 dirents), 41981/42033/42041
  (devstat open −1), 42052 (dmem query), 42165 (probe218 alloc/extent).
* No files outside this report were modified.
