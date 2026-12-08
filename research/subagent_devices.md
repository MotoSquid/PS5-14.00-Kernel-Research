# Device-node audit — PS5 14.00 WebContent jail (`/dev`)

**Date:** 2026-12-01  
**Target:** retail PS5 14.00, sandboxed WebContent (uid 1, `is_in_sandbox=1`)  
**Kernel image:** `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`;
unslid text base `0xffffffff80210000`; VA→file = `VA − 0xffffffff80210000 + 0x10000`;
data VA→file = `VA − 0xffffffff81c95000 + 0x1a95000`)  
**Scope:** static audit of the devfs `cdevsw` table (`d_open`, `d_read`,
`d_write`, `d_ioctl`, `d_mmap`, `d_poll`) plus a concrete runtime probe design.
No hardware was touched; no files outside this report were written; nothing was
committed, pushed, uploaded or published.

**Verdict in one paragraph.** `/dev` is a full devfs mount, not a filtered
stub, and the image contains **147 `cdevsw` instances**. The interesting Sony
nodes are world-accessible by mode (`dmem%d` 0777; `gc`, `sce_zlib`, `bt`,
`hmd2_*`, `hmd_*`, `s3da`, `gic`, `duid`, `notification` 0666), but almost every
one of them adds an `authid`/capability gate in `d_open`/`d_ioctl`. I found
**one confirmed, deterministic kernel-memory mapping reachable without a
credential gate: `/dev/devstat` (0444) `d_mmap`**, which exports the kernel
`struct devstat` heap pages read-only to userland (by design, not a bug; an
info-leak primitive). I found **no confirmed memory-corruption bug** in the
`/dev/{null,zero,full,random,urandom,rng}` set, which is inert. The highest-value
*open* lead is **`/dev/dmem%d` (0777)**: its open/ioctl gate is only the
`denyA/denyB` cred flags plus a per-process dmem-container match — **not** the
`0x80811260` WebContent authid deny-list that closed `mmap_dmem`. If WebContent's
deny flags are clear, the whole dmem allocator/protect/query ioctl surface
(20+ commands, previously untested) is reachable. The probe below settles both
the `/dev` inventory and the dmem gate in one boot.

Confidence tags: **[C]** confirmed at instruction level in this image;
**[H]** hypothesis (reachability or name inference).

---

## 1. Correction to the existing `cdevsw` layout note

`research/subagent_devfs_ioctl.md` correctly establishes `d_ioctl = +0x38` and
`d_poll = +0x40`, but its trailing text implies the FreeBSD-11 ordering
`… d_poll, d_kqfilter, d_mmap, d_mmap_single, d_strategy`. That is **not** the
14.00 layout. The image uses `D_VERSION_03 = 0x17122009` (the first word of
every `cdevsw`), which is exactly `D_VERSION_03` from FreeBSD `stable/11`
`sys/sys/conf.h`, whose field order is:

```
+0x00 d_version (int)        +0x04 d_flags (u_int)
+0x08 d_name
+0x10 d_open                 +0x18 d_fdopen
+0x20 d_close                +0x28 d_read
+0x30 d_write                +0x38 d_ioctl
+0x40 d_poll                 +0x48 d_mmap
+0x50 d_strategy             +0x58 d_dump
+0x60 d_kqfilter             +0x68 d_purge
+0x70 d_mmap_single          +0x78 … (spares / d_devs)
```

Evidence that `+0x50` is `d_strategy`, not `d_mmap`:

* `g_dev` (`cdevsw 0xffffffff82b0d9f0`) has `+0x48 = 0` and
  `+0x50 = 0xffffffff8046cfb0 → 0xffffffff80d04cb0`. Decompiling
  `0xffffffff80d04cb0` gives the string
  `"g_dev_strategy(%p/%p) offset %jd length %jd data %p cmd %d"` and a call to
  `g_io_request` — it is `g_dev_strategy`.
* `dead` (`cdevsw 0xffffffff8243a650`) has distinct stubs at **every** slot
  `+0x10…+0x78`; the `+0x48` and `+0x70` stubs both return `ENXIO (6)`, which is
  what a placeholder `d_mmap`/`d_mmap_single` would do.

Consequence: every audit of a device's `d_mmap` must read `cdevsw+0x48`
(`d_mmap`) and `cdevsw+0x70` (`d_mmap_single`), not `+0x50`. The
`d_mmap_t` ABI in this image is `d_mmap(dev, vm_ooffset_t offset,
vm_paddr_t *paddr, int nprot, vm_memattr_t *memattr)` — rdi, rsi, rdx, rcx, r8.

This matters: a naive read at `+0x50` would report `g_dev_strategy` as a
`d_mmap` handler and would miss `d_mmap_single` at `+0x70`. The corrected
table is in §4.

---

## 2. Inventory method

Two independent inventories were built.

**(a) Static `cdevsw` enumeration.** Scan the file-backed data segment for
`u32 == 0x17122009` (D_VERSION_03), require `+0x08` to point at an ASCII
`d_name`, and require every slot `+0x10…+0x78` to be `0` or a text pointer
(`0xffffffff80210000…0xffffffff80ef0000`). That yields **147** `cdevsw`
instances. All `d_*` slots are CFI thunks (`e9 rel32 cc cc cc`); they were
resolved to their targets. The count is consistent with the devfs node set
(strings and `make_dev*` sites).

**(b) Node creation sites.** `make_dev_credf` is `0xffffffff808ea6c0`,
`make_dev` is `0xffffffff808ea5d0`, `make_dev_p` is `0xffffffff808ea7b0`.
Every `call` to these was disassembled backwards to recover the `cdevsw`
pointer, the mode (the `push imm` immediately before the call) and the node
name (`lea`/`mov` feeding the preceding `push`/`r9`). This gives node name,
mode, and owning `cdevsw`. Example (null/zero/full, `0xffffffff80b1fb00`):
mode `0x1b6` = `0666`, name `"null"`/`"zero"`, `d_name` `"null"`/`"zero"`.

These are the node names with a concrete `make_dev*` site (not just a
`/dev/...` path string elsewhere in the kernel). All `cdevsw`/handler VAs in
this table are `0xffffffff…`; the prefix is dropped for width.

| node | mode | cdevsw | d_open | d_read / d_write | d_ioctl | d_mmap |
|---|---|---:|---|---|---|---|
| `null` | 0666 | `0x827909f8` | — | `0x80b1fcd0` / `0x80b1fce0` | `0x80b1fcf0` | — |
| `zero` | 0666 | `0x82790ab8` | — | `0x80b1fc10` / `0x80b1fce0` | `0x80b1fc90` | — (D_MMAP_ANON) |
| `full` | 0666 | `0x82790938` | — | `0x80b1fc10` / `0x80b1fc80` | `0x80b1fc90` | — |
| `random` / `urandom` | 0644 | `0x8242c070` | — | `0x80817340` / `0x80817600` | `0x808179d0` | — |
| `rng` | 0444 | `0x82787448` | `0x80aa9140` | — | `0x80aa9160` | — |
| `devstat` | 0444 | `0x82431580` | — | — | `0x8087ec30` | **`0x8087ecb0`** |
| `dmem%d` (units 0..2) | **0777** | `0x81cf7850` | `0x805da730` | — | `0x805da790` | — |
| `dmem/cnt%d` (units 0..3) | **0777** | `0x81cf7750` | `0x805d99e0` | — | — | **`0x805d9a00`** |
| `sdmamini` / `sdma` | 0666 / 0600 | `0x82b0e6e0` | `0x80d0a290` | — | `0x80d0a3b0` | — |
| `gc` | 0666 | `0x824454b0` | `0x8092d0a0` | — | `0x8092e690` | **`0x8092e740`** |
| `sce_zlib` | 0666 | `0x82786c70` | `0x80a98540` | — | `0x80a98970` | — |
| `sce_zlib_sys` | 0600 | `0x82786c70` | `0x80a981b6` | — | `0x80a98970` | — |
| `bt` | 0666 | `0x82783310` | `0x80a5e5e0` | `0x80a5e6d0` / `0x80a5e820` | `0x80a5e8c0` | — |
| `idata` | 0666 | `0x82444f28` | `0x8091f690` | — | `0x8091f6b0` | — |
| `s3da` | 0666 | `0x81d07278` | `0x806a3b50` | — | `0x806a3b70` | — |
| `gic` | 0666 | `0x82ac9650` | `0x80cdd660` | — | `0x80cdd680` | — |
| `duid` | 0666 | `0x81d18290` | `0x8076f690` | — | `0x8076f6c0` | — |
| `hmd_snsr` | 0666 | `0x827a5e70` | `0x80c17030` | — | `0x80c17070` | — |
| `hmd_3da` | 0666 | `0x827a5f30` | `0x80c17180` | — | `0x80c171a0` | — |
| `hmd_dist` | 0666 | `0x827a5ff0` | `0x80c17230` | — | — | **`0x80c17250`** |
| `hmd2_cmd` | 0666 | `0x82438168` | `0x808db150` | `0x808db170` / — | `0x808db180` | **`0x808dbd00`** |
| `hmd2_imu/log/track/leddet/image/gen_data/slam_trace/gaze` | 0666 | see §4 | `0x808db…` | mixed | `0x808db…` | — |
| `notification%d` | 0666 | `0x81d19820` | — | `0x807874a0` / `0x807875f0` | — | — |
| `dce` | 0666 | `0x82434d90` | `0x808a0790` | — | `0x808a0a40` | — |
| `mp3` | 0666 | `0x827a69e0` | `0x80c26060` | — | `0x80c261b0` | — |
| `fen` | 0666 | `0x827a3bd8` | `0x80bef4f0` | — | — | — |
| `uvd_dec` / `uvd_enc` | 0666 | `0x81d06af0` | `0x8069f2e0` | — | `0x8069f7c0` | — |
| `uvd_bgt` | 0600 | `0x81d06af0` | `0x8069f2e0` | — | `0x8069f7c0` | — |
| `a53mm` | **0777** | `0x82780ca0` | `0x80a32b40` | — | `0x80a32c30` | — |
| `a53mmsys` | **0777** | `0x82780d80` | `0x80a33ea0` | — | `0x80a33ee0` | — |
| `dldbg` | **0777** | `0x81d0dbb8` | `0x80700450` | — | `0x80700470` | — |
| `dbggc` | 0666 | `0x81cdc630` | `0x80547280` | — | `0x80547470` | — |
| `ctty` | 0666 (gid 1000) | `0x8277f668` | `0x80a0dfb0` | — | — | — |
| `console` | 0600 | `0x8242d940` | `0x80838b90` | `0x80837e80` / `0x80838c70` | `0x80838040` | `0x80838350` |

The complete kernel string set for `/dev/...` (including names only used as
filesystem paths) is:

```
/dev/{null,dmem,dmem%d,notification,notification%d,scanin,sdma,md,md0,md33,
      mdctl,sflash,sflash*,sflash0s0,sflash0s0x32,sflash0s0x32b,sflash0s0x41b,
      ssd0,ssd0*,ssd0.system,ssd0.system_b,ssd0.system_data,ssd0.system_ex,
      ssd0.system_ex_b,ssd0.user,ssd0.update,ssd0.swap,ssd0.swapx1,ssd0.swapx2,
      ssd0.bd_rvlist,ssd0.app_temp,ssd0.app_temp0,ssd1,ssd1*,ssd1.system,
      ssd1.user,nvme1,sbram,smcram,ntb0,ntb0.*,ntb0.home,ntb0.home0,
      ntb0.system,ntb0.system_data,ntb0.system_ex,ntb0.user,ntb0.game,
      ntb0.savedata,ntb0.savedata0,ntb0.savedata10,ntb0.app_temp,
      ntb0.app_temp0,ntb0.coredump,ntb0.download,ntb0.download0,ntb0.preinst,
      ntb0.license,ntb0.license0,ntb0.swap,ntb0.rnpsota,ntb0.ugc0,
      ntb0.bfsmeta,ntb0.stream_write,ntb0.flexcont,ntb0.flexcont0,
      ntb0.flexmeta,ntb0.vshgamemeta,ntb0.vshgamemeta0,ntb0.vshgamemeta10,
      ntb0.addcont,ntb0.addcont0,ntb0.addcont10,ntb0.vshgamemeta1..31,
      ntb0.addcont2..6,es0.crypt,cd,cd0,cd1,acm,ajm,ajmi,az1}
```

`/dev/dri/*`, `/dev/ion`, `/dev/bpf`, `/dev/gpu`, `/dev/kgsl-3d0` do **not**
exist as `cdevsw`/`make_dev*` entries in this image at all; the earlier
`open()` `-1` results for those paths are absence (`ENOENT`), not a sandbox
denial. `/dev/mem` and `/dev/kmem` also have **no** `cdevsw` in the 147.

`d_type` values used by the dirent parser below (FreeBSD): `2 = DT_CHR`,
`4 = DT_DIR`, `6 = DT_BLK`, `8 = DT_REG`, `10 = DT_LNK`, `12 = DT_SOCK`.

---

## 3. `/dev` reachability probe (syscall plan)

The existing `/dev` result (`getdents("/dev") = 0x540`) is too large for only
`null/zero/random/urandom` (five short names ≈ 90 bytes), so the jail `/dev`
is almost certainly the full devfs. This probe makes that explicit and records
`mode`, `uid`, `gid` and `d_type` for every entry, then tests the four
highest-value opens without touching any unknown ioctl.

Syscalls (from `dump/sysent_1400.csv`): `read=0x3`, `write=0x4`, `open=0x5`,
`close=0x6`, `ioctl=0x36`, `fstat=0xbd`, `getdents=0x110`, `mmap=0x1dd`.
Open flags: `O_RDONLY=0`, `O_RDWR=2`, `O_DIRECTORY=0x20000`.
`mmap`: `PROT_READ=1`, `MAP_SHARED=1`.

### 3.1 Harness shape

Use the proven multi-round shape from `payload.probe210..213.js`
(`globalThis.POC_ROUNDS`, `poc_prepare`, `poc_run`, `poc_finish`,
`beacon`). Keep each round under ~24 syscalls; the stage already holds the
directory buffer and a small `stat` buffer.

```
SYS = { open:5, close:6, read:3, ioctl:0x36, getdents:0x110, fstat:0xbd,
        mmap:0x1dd }
POC_ROUNDS = 4

round 0 (inventory, 4 calls)
  open("/dev", O_RDONLY|O_DIRECTORY)                -> fd
  getdents(fd, dbuf, 0x4000)                        -> count  (save)
  close(fd)
  (parse all dirents in poc_finish; names go into the beacon)

round 1 (7 candidate opens, 21 calls)
  for n in ["dmem0","dmem1","dmem2","dmem3","gc","devstat","dmem/cnt0"]:
     build "/dev/"+n at pbuf
     open(pbuf, O_RDWR)                            -> fd  (save ret)
     if fd>=0: fstat(fd, statp) (save st_mode/st_uid/st_gid)
               close(fd)

round 2 (8 candidate opens, 24 calls)
  for n in ["sce_zlib","hmd_dist","hmd_snsr","hmd2_cmd","s3da","gic","duid",
            "notification"]:
     same open/fstat/close.  If O_RDWR fails with EACCES, repeat O_RDONLY
     in the next round for those names.

round 3 (targeted, read-only tests, <= 14 calls)
  a) devstat:  open("/dev/devstat", O_RDONLY) -> fd
               mmap(0, 0x4000, PROT_READ, MAP_SHARED, fd, 0) -> va
               if va > 0: read 0x40 bytes at va into 'devstat_page'
                          beacon the 64 bytes; munmap(va,0x4000)
               close(fd)
  b) dmem: for the first /dev/dmemN that opened in round 1:
               ioctl(fd, 0x4008800a, &out8)     # DMEM query, OUT/8, read-only
               save ret and out8
  c) zlib: if /dev/sce_zlib opened:
               ioctl(fd, 0xc0305a02, &zero32)   # job lookup by handle 0
               save ret                         # 0 or -EINVAL, never a job
  d) gc: if /dev/gc opened:
               mmap(0, 0x4000, PROT_READ, MAP_SHARED, fd, 0) -> va
               if va > 0: read 0x40 bytes; beacon; munmap
```

### 3.2 `poc_finish` dirent parse (same layout as probe210)

```
while off + 8 <= count:
  reclen = u16(dbuf+off+4); dtype = u8(dbuf+off+6); namlen = u8(dbuf+off+7)
  name = chars dbuf+off+8 .. +namlen
  out += name + ":" + dtype + ","
  if reclen <= 0: break
  off += reclen
```

### 3.3 Expected signals and what each settles

| signal | meaning |
|---|---|
| `getdents` count ≫ 0x100 and names include `dmem0`, `gc`, `devstat`, `hmd2_cmd` | `/dev` is the full devfs; §2 table applies |
| `open("/dev/dmemN") >= 0` | WebContent's `cred+0x6f`/`cred+0x82` deny flags are clear; dmem lane is live |
| `ioctl(dmemfd, 0x4008800a) == 0` | the dmem **ioctl** gate passed (`unit == proc->p_dmem_container`, or cap bit 62, or proc flag `0x10`) — the 20+ command surface is usable |
| `open("/dev/devstat") >= 0` and `mmap` returns a valid VA with nonzero data | `/dev/devstat` kernel-heap page export confirmed |
| `open("/dev/gc") == -1` | gc authid gate holds (expected) |
| `open("/dev/sce_zlib") >= 0` | zlib is ungated; only its ioctl behaviour remains |

Safety: only the read-only `0x4008800a` dmem query and the `0xc0305a02`
zlib job-lookup are issued. Do not issue dmem `0xc0288010/11` (allocate),
`0xc018800f` (set_pid_and_prot) or any gc/zlib submit command until the open
and gate results are known. One exploit per cold boot as usual.

---

## 4. `d_mmap` audit (corrected `+0x48`)

Only these `cdevsw` entries have a non-NULL `d_mmap`:

| device (`d_name`) | `cdevsw` | `d_mmap` (`+0x48`) | target | what it maps | verdict |
|---|---|---|---:|---|---|
| `devstat` | `0x82431580` | `0x804762b0 → 0x8087ecb0` | `0x8087ecb0` | `pmap_kextract(spp->stat)` for the Nth `struct statspage`; `nprot` must be exactly `VM_PROT_READ` | **kernel heap page export (by design)** |
| `dmem_cnt` | `0x81cf7750` | `0x80476290 → 0x805d9a00` | `0x805d9a00` | dmem container pages; **calls `0x80811260` and prints "nonsecure WebCore process can't map DMEM"** | denied to WebContent |
| `gc` | `0x824454b0` | `0x804762d8 → 0x8092e740` | `0x8092e740` | `*(u64*)(softc+0x41148) + 0x4000 + offset`, `offset < 0x4000`; `0x808116b0` authid gate | gated (authid) |
| `gsched_is` | `0x82763f00` | `0x804762e0 → 0x809c2810` | in-func | GEOM scheduler object; `ioctl` also requires cap `0x2ab` | gated |
| `hmd2_cmd` | `0x82438168` | `0x804762b8 → 0x808dbd00` | `0x808dbd00` | fixed HMD2 command page via `0x80e05c10` + `pmap_kextract`; **offset ignored** | fixed page, no user offset |
| `hmd_dist` | `0x827a5ff0` | `0x804762f0 → 0x80c17250` | `0x80c17250` | fixed HMD distance page; **offset ignored** | fixed page |
| `luke` (camera) | `0x82ac92a0` | `0x804762f8 → 0x80cd6c80` | `0x80cd6c80` | `pmap_kextract(DAT_82ac77b8 + offset)`, `offset < 0x1ff0001`, `prot ∈ {1,0x11}` | bounded to the 32 MiB camera buffer; read-only |
| `playgo_emu_params` | `0x8278ef30` | `0x804762e8 → 0x80b03d80` | `0x80b03d80` | per-object buffer `pmap_kextract(base+offset)`, `offset < roundsize` | object lookup + cap gate |
| `ttydev`/`ttyconsdev` | `0x8242d610`/`0x8242d940` | `0x804762a8 → 0x80838350` | `0x80838350` | forwards to `tty->t_devsw->d_mmap` (`[tty+0x290]+0x48`), CFI-checked | serial tty returns ENODEV; console only |
| `dead` | `0x8243a650` | `0x804762c0 → 0x808eba30` | `0x808eba30` | `mov eax,0x13; ret` (`ENXIO`) | inert |

Most handlers convert a driver-owned kernel VA to a physical page with
`0xffffffff80aecce0` (the VA→PA helper: DMAP `0xffff800000000000` fast path,
otherwise a page-table walk), i.e. they map **physical pages backing a kernel
VA the driver owns**, not a user-selected physical address. `gc` stores a
precomputed address and `tty` forwards to the tty device switch. `luke` is the
only one with a user-controlled offset, and the offset is bounded by the
camera's `0x1ff4000`-byte window (`offset < 0x1ff0001`) and the prot check
forces `PROT_READ`.

### 4.1 `/dev/devstat` — the one confirmed primitive

`devstat` is the stock FreeBSD 11.4 `kern/subr_devstat.c` device (the handler
shape matches `devstat_mmap` verbatim):

```c
/* 0xffffffff8087ecb0, decompiled */
if (nprot == VM_PROT_READ) {                       /* param_4 == 1 */
    mtx_lock(&devstat_mutex);
    if (pagelist_first != NULL) {
        off = offset + PAGE_SIZE;
        spp = pagelist_first;
        do {
            off -= PAGE_SIZE;
            if (off == 0) {
                *paddr = pmap_kextract(spp->stat); /* 0x80aecce0 */
                return 0;
            }
            spp = spp->list.tqe_next;              /* [spp] */
        } while (spp != NULL);
    }
    mtx_unlock(&devstat_mutex);
}
return -1;
```

and `devstat_alloc()` does
`make_dev_credf(MAKEDEV_ETERNAL|MAKEDEV_CHECKNAME, &devstat_cdevsw, 0, NULL,
UID_ROOT, GID_WHEEL, 0444, "devstat")` (site `0xffffffff8087e26d`, mode
`0o444`, name `"devstat"`). `spp->stat` is `malloc(PAGE_SIZE, M_DEVSTAT,
M_ZERO|M_WAITOK)`, a **kernel heap page holding `statsperpage` `struct
devstat` records**. The first 8 bytes of every record are
`dev_links.stqe_next`, a kernel heap pointer; the rest are counters and
`bintime`s.

**Determinism.** No allocations, no race, no credential gate on `d_mmap`:
`open("/dev/devstat", O_RDONLY)` (mode 0444) then
`mmap(NULL, 0x4000, PROT_READ, MAP_SHARED, fd, 0)` always selects the first
`statspage` if the devstat list is non-empty (it is, for the boot GEOM
devices). `offset = N*0x4000` selects the Nth page, bounded by the list.

**Exploit value.** Deterministic **read-only kernel heap disclosure** of the
devstat pages: heap pointers (`stqe_next`), device names/units and counters.
It is not a write and it leaks only devstat pages, so it is an info-leak /
heap-oracle asset rather than a corruption primitive. It is arguably by
design (FreeBSD exports these pages to `systat`); it is included because it is
the only *confirmed* `d_mmap` that maps kernel memory that WebContent can
actually open.

**Probe.** `open("/dev/devstat", O_RDONLY)`; `mmap(0, 0x4000, PROT_READ,
MAP_SHARED, fd, 0)`; read 64 bytes. Expected: valid VA, nonzero data whose
first qword is a `0xffff8…`/`0xffff9…` heap pointer chain, followed by ASCII
device names.

---

## 5. `d_ioctl` audit — reachability first

The ioctl generic layer passes the handler only `(cdev, cmd, data, fflag, td)`;
`data` is a 128-byte stack buffer for encoded size `< 0x81`, a `malloc(size)`
buffer for `size >= 0x81`, and the raw user argument (`uap->arg[2]`) for
`IOC_VOID` + size 0. A handler that dereferences `data` as a kernel pointer on
a size-0 command is an arbitrary read/write; a handler that writes more than
`size` into the `malloc(size)` buffer is a heap overflow.

I scanned all 129 unique `d_ioctl` targets for (a) `IOC_VOID` size-0
constants (`0x2000xxxx`) and a following `rdx` dereference, (b) `copyin`
(`0x80460eb0`) / `copyout` (`0x80460e00`) call sites, (c) `memcpy`
(`0x80460ce0`) with a destination loaded from `[rdx]`, and (d) masked command
switches. The only masked switches are address/priority fields
(`and rsi,~0x3fff`, `and esi,0xff0000` in `gsched_is`), not command-size masks.
**No size-0 handler dereferences the user argument as a kernel pointer**; the
`0x2000xxxx` branches either ignore `data` or pass it to a `copyout`-style
helper.

### 5.1 Inert / already-audited (no re-litigation)

* `null`, `zero`, `full`, `random`, `urandom`, `rng`: `research/subagent_devfs_ioctl.md`
  already proves these are 4-byte `FIONBIO`/`FIOASYNC`/`ENOTTY` stubs. `zero`
  alone carries `D_MMAP_ANON (0x00100000)`, so `mmap(/dev/zero)` is the
  anonymous special case in `vm_mmap`, not `d_mmap`.
* `devstat` ioctl `0x8087ec30` calls `0x80d052d0(td, cap)`; blocked.

### 5.2 World-accessible but credential-gated

Every one of these was decompiled at the gate site; the gate function and the
exact compare are quoted.

| device | mode | open gate | ioctl gate | verdict |
|---|---|---|---|---|
| `dmem%d` | 0777 | `0x805da730`: `808114f0(cred)` must be 0, then `80811530(cred)` must be 0 | `0x805da790`: same two, then `unit==4 \|\| unit==proc->p_dmem_container(proc+0x5c4) \|\| 80810f20(cred) \|\| proc+0x588&0x10` | **open lead** (§6 H2) |
| `dmem_cnt` | — | — | — | `d_mmap` calls `80811260`, prints "nonsecure WebCore process can't map DMEM"; denied |
| `gc` | 0666 | `0x8092d0a0`: `80811310(cred)` (`authid==0x4800000000000003`), `80811030` (syscore), `808116b0` (`0x480100000000002c`/`0x4800000000000009`), `80810f80`, `80811390`, `808113f0` | `0x8092e690 → 0x80924f60` | gated (authid) |
| `a53mm` | 0777 | `0x80a32b40`: walks the a53mm context list for `pid`; not registered → `EAGAIN` | `0x80a32c30` uses `0x80a2d810(pid)` | gated (no A53MM context) |
| `a53mmsys` | 0777 | `80810f20` (cap 62) | `80810f20` | gated (cap 62) |
| `sdmamini` | 0666 | `0x80d0a290`: for `sdmamini` requires `80811820(cred)!=0` **and** `80811310(cred)==0` | `0x80d0a3b0` | gated (specific authid) |
| `idata` | 0666 | — | `0x8091f6b0`: requires `80810f20(cred)!=0` (cap 62) | gated (cap 62); if it passed, `FUN_8091f910` is a real `copyout`, so it would leak idata, not memory |
| `bt` | 0666 | `0x80a5e5e0`: `80811260` WebContent deny-list | — | gated |
| `dbggc` | 0666 | `80811820` + `80810f80` | `0x80547470`: `80810fd0` (`authid 0x…0006`) or `80811820` | gated |
| `dldbg` | 0777 | — | `0x80700470`: `80810fd0` or `80811820` | gated |
| `dce` | 0666 | cap 62 | `cap 62` on the mutating commands; a few ungated commands are only signal/metadata | mostly gated |
| `mp3` | 0666 | cap 62 | cap 62 | gated |
| `uvd_dec`/`enc` | 0666 | `80811390`/`808113f0`/syscore/cap62/authid | — | gated |
| `gsched_is` | — | — | `0x80d052d0(td,0x2ab)` (cap 0x2ab) | gated |
| `devstat` | 0444 | — | `0x8087ec30`: `0x80d052d0(td,0x2ab)`, then only cmd `0x40086481` | ioctl gated; `d_mmap` ungated |
| `ttydev`, `ttyil`, `usb`, `nsfs`, `pfsctldev`, `playgo` | — | — | `0x80d052d0(td,cap)` with a cap WebContent is not expected to hold (exact id per handler; `gsched_is` is `0x2ab`) | gated |

### 5.3 World-accessible and **ungated** (audited, negative)

| device | handler | evidence | verdict |
|---|---|---|---|
| `hmd2_imu/track/leddet/image/gen_data/slam_trace/gaze` | `0x808dbe00`, `0x808dc390`, `0x808dc4f0`, `0x808dc670`, `0x808dc7c0`, `0x808dc8e0`, `0x808dc9b0` | user pointers go to `0x80b9ee90`, which is `copyout` (`0x80460e00`) with the `< 2^47` destination check; `0x2000xxxx` size-0 commands ignore `data` | **no kernel deref** |
| `hmd_snsr` / `hmd_3da` | `0x80c17070` / `0x80c171a0` | `0x2000a034/35` and `0x2000a03e/3f` branches call fixed hardware helpers with no `rdx` access; sized commands `test rdx,rdx` before reading | safe |
| `s3da` | `0x806a3b70` | commands 4/4/0x10/0x18; `0x8018a601 → 0x80a40190` limits length to `0xa000`, `copyin` into an `0xa000` temp buffer, `memcpy` into an `0xa000` slot buffer; no overflow | safe (only a two-thread temp-buffer race) |
| `gic` | `0x80cdd680` | `0xc0104701` does `copyin(0x470)` into a `0x470` stack buffer and `copyout(0x470)` back; length fixed | safe |
| `duid` | `0x8076f6c0` | `copyout(0x90)` to `*data`; length fixed | safe |
| `sce_zlib` | `0x80a98970` | `0xc0185a03` validates `[va, va+len)` against `vmspace->vm_min/max_offset`; `0xc0305a01` uses `0x80a99480`, which re-validates the same range and pins pages; `copyout` to `*data` only | **no kernel-VA acceptance**; remaining question is async job/page lifetime, not a direct OOB |
| `notification%d` | `0x80787190` / `0x807874a0` | write copies a length from the uio, checks `< 0xfffd`, ring-wraps a 0x10000 buffer with explicit split copies; read drains with a 0x1000 chunk | safe |
| `fen` | — | open/close only | inert |

### 5.4 Command constants seen (for the record)

| device | ioctl constants |
|---|---|
| `dmem` | `0x40048023`, `0x4008800a`, `0x80048022`, `0x80108002`, `0x80108015`, `0x80108017`, `0x80188008`, `0x8018801f`, `0x80188025`, `0x80288012`, `0xc010801a`, `0xc0108026`, `0xc018800c..0x0f`, `0xc018801d`, `0xc0208004`, `0xc0208016`, `0xc0208021`, `0xc0208024`, `0xc0288010`, `0xc0288011`, `0xc030801e`, `0xc0308020` |
| `s3da` | `0x8004a603`, `0x8004a604`, `0x8010a602`, `0x8018a601` |
| `gic` | `0xc0104701` |
| `duid` | `0xc0104401`, `0xc0104402` |
| `zlib` | `0xc0185a03`, `0xc0305a01`, `0xc0305a02` |
| `hmd2_*` | `0x8004bc69/6e`, `0x8008bc65/68/6d`, `0x8010bc6b/6c`, `0x8020bc6a/6f`, `0x2000bc66/67`, and the tracked/leddet/image/gen/slam/gaze families in §5.3 |
| `hmd_*` | `0x2000a034/35`, `0x2000a03e/3f`, `0x8004a036/37`, `0x8008a033/3c/3d`, `0x8010a038/39` |

---

## 6. Ranked shortlist

Ranked by exploit value (kernel memory mapping / unchecked pointer / OOB)
then by reachability confidence. "Determinism" means single-threaded, no
allocator stall, no second process.

### H1 — `/dev/devstat` `d_mmap`: kernel heap page export (confirmed) **[C]**

* **Device / handler:** `/dev/devstat`, mode 0444, `cdevsw 0xffffffff82431580`,
  `d_mmap` thunk `0xffffffff804762b0 → 0xffffffff8087ecb0`.
* **Bug/mechanism:** `devstat_mmap` returns
  `pmap_kextract(((struct statspage*)pagelist)->stat)` — the physical address
  of a 16 KiB `M_DEVSTAT` heap page full of `struct devstat` — for
  `nprot == VM_PROT_READ` and `offset == N*0x4000`. `dev_pager` then maps that
  physical page read-only into the caller. Node is 0444 and the handler has no
  cred check.
* **Determinism:** yes; one `open` + one `mmap`; the devstat list is populated
  at boot by GEOM devices, offset 0 is always the first page.
* **Exploit value:** deterministic kernel heap read (leaks `stqe_next` heap
  pointers, device names, counters). Info leak, not a write. It is a
  by-design FreeBSD export, so treat it as an asset, not a vulnerability.
* **Probe:** `open("/dev/devstat", O_RDONLY)`; `mmap(0,0x4000,PROT_READ,
  MAP_SHARED,fd,0)`; read 64 bytes. Expected valid VA, first qword a
  `0xffff8…`/`0xffff9…` heap pointer chain.

### H2 — `/dev/dmem%d` ioctl: previously untested allocator surface **[H, high value]**

* **Device / handler:** `/dev/dmem0..2` (and the sibling `/dev/dmem/cnt0..3`),
  mode **0777**, `cdevsw 0xffffffff81cf7850`, `d_open 0xffffffff805da730`,
  `d_ioctl 0xffffffff805da790`.
* **Mechanism / why it may be open:** the dmem device gates on
  `808114f0(cred) == 0` and `80811530(cred) == 0` (two "deny flag" tests on
  `cred+0x6f & 0x40` and `cred+0x82 & 0x{80,40}`), **not** on the
  `80811260` WebContent authid deny-list that closed `mmap_dmem`
  (`research/hardware_results.md` probe169). The ioctl then requires only
  `unit == 4 || unit == proc->p_dmem_container (proc+0x5c4) || cap62 ||
  proc+0x588 & 0x10`; the opened node's unit is known, and the sandbox
  launcher installs a per-process dmem container. If WebContent's deny flags
  are clear, opening `/dev/dmemN` passes the open gate; the ioctl then needs
  `unit == proc->p_dmem_container` (or cap62 / proc flag `0x10`).
* **Surface:** 20+ commands, including the dmem range allocator/query
  (`0xc0288010/11`, `0xc0208004`), ownership/protection setting
  (`0xc018800f`, `FUN_805ce310`), and ACL list construction. This is a
  memory-manager with `param_3`-controlled addresses/sizes; a bug here is
  kernel heap corruption. It was **not** covered by the earlier devfs audit
  (which only tested `mmap_dmem`).
* **Determinism:** single ioctl per command; the probe is read-only first.
  No second thread needed for the gate test.
* **Probe:** first `open("/dev/dmemN", O_RDWR)` for N=0..2 (mode 0777; try
  `dmem/cnt0..3` as well), then
  `ioctl(fd, 0x4008800a, &u64)` (DMEM query, OUT/8). `ret == 0` proves the
  gate passed; only then audit the mutating commands. Expected signals:
  `open >= 0` means deny flags clear; `ioctl == 0` means container match (or
  cap62 is set).
* **Caveat [H]:** if `cred+0x6f & 0x40` is set for WebContent (the same flag
  that makes `808114f0/80811530` true), both open and ioctl return `1` and
  the lane is closed. The probe discriminates the two cases in one call.

### H3 — `/dev/gc` `d_mmap` + giant ioctl surface **[H, gated]**

* **Device / handler:** `/dev/gc`, mode 0666, `cdevsw 0xffffffff824454b0`,
  `d_mmap 0xffffffff8092e740`, `d_open 0xffffffff8092d0a0`,
  `d_ioctl 0xffffffff8092e690 → 0xffffffff80924f60`.
* **Mechanism:** `d_mmap` maps the GC ring page:
  `*paddr = *(u64*)(softc+0x41148) + 0x4000 + offset` for `offset < 0x4000`,
  gated by `808116b0(cred)` (authid `0x480100000000002c` or
  `0x4800000000000009`). `gc_open` additionally checks
  `80811310(cred)` (`authid 0x4800000000000003`), syscore and two more
  predicates. WebContent's authid is in the `80811260` set, not these, so the
  open most likely fails.
* **Determinism:** single open/mmap if reachable.
* **Probe:** `open("/dev/gc", O_RDWR)`; if `>= 0`, `mmap(0,0x4000,PROT_READ,
  MAP_SHARED,fd,0)` and read 64 bytes. Expected `-1` for WebContent; a success
  would be a surprise worth following (GC ring read + `80924f60` ioctl
  dispatcher).

### H4 — `/dev/sce_zlib` ioctl: ungated page-pinning/DMA **[H, medium]**

* **Device / handler:** `/dev/sce_zlib`, mode 0666, `cdevsw
  0xffffffff82786c70`, `d_ioctl 0xffffffff80a98970`; no cred check anywhere
  on open or ioctl.
* **Mechanism:** `0xc0185a03` takes a user VA + 32-bit length, validates it
  against `vmspace->vm_min_offset/max_offset`, walks the vm_map and builds a
  page list for the hardware zlib engine. `0xc0305a01` takes
  src/dst VA + lengths and calls `0x80a99480`, which repeats the vm_map range
  check and holds/pins the pages. The kernel-VA path is rejected (a kernel
  address `>= 2^47` fails `uVar11 > vm_max_offset`), and direct `copyout` is
  only to `*data`.
* **Why it is still a lead:** the job is submitted asynchronously to the
  hardware; the audit did not prove that the page hold is released only after
  the DMA completes. If the hold can be dropped (e.g. by `munmap` after the
  ioctl returns) while the engine is still reading, that is a stale-page DMA.
  That is a single-process sequence, no second thread required.
* **Determinism:** the ioctl itself is deterministic; the lifetime question
  needs a hardware run.
* **Probe:** `open("/dev/sce_zlib", O_RDWR)`; `ioctl(fd, 0xc0305a02,
  &zero32)` (job lookup by handle 0; returns `0`/`-EINVAL`, never submits).
  If open succeeds, a later probe can submit a `0xc0185a03` job on a mapped
  buffer, `munmap`, and observe the result. Do this only after the open/gate
  results are known.

### H5 — `/dev/hmd2_*`, `/dev/hmd_*`, `/dev/s3da`, `/dev/gic`, `/dev/duid`,
`/dev/notification`: ungated but usercopy-safe **[C negative]**

All are 0666 and have no authid/cap gate, so they are *reachable*. I traced
every user-pointer field:

* `hmd2_*` user pointers go to `0xffffffff80b9ee90`, which is
  `copyout → 0xffffffff80460e00` with the `< 2^47` destination check; the
  `0x2000xxxx` size-0 commands ignore `data`.
* `s3da` limits the user length to `0xa000`, `copyin`s into an `0xa000`
  `malloc`, and `memcpy`s into an `0xa000` slot buffer (no overflow; a
  two-thread temp-buffer race is the only issue).
* `gic` uses fixed `0x470` `copyin`/`copyout`; `duid` uses `copyout(0x90)`;
  `notification` bounds the ring write with `< 0xfffd` and split copies.

These are the honest "clean" results: reachable, but no kernel pointer is
dereferenced and no length exceeds its buffer. Their only use would be as a
hardware-state oracle.

### H6 — `/dev/a53mm` (0777) and `/dev/sdmamini` (0666): gated, despite the mode **[C negative]**

* `a53mm_open 0x80a32b40` walks the a53mm context list for the current
  `pid` (`[context+8]+0xbc`); a process with no A53MM context gets
  `EAGAIN (0x10)`. WebContent has none.
* `sdma_open 0x80d0a290` for the `sdmamini` node requires
  `80811820(cred) != 0` and `80811310(cred) == 0`
  (`authid == 0x4800000000000003`); WebContent's authid fails the second
  test, and the driver prints `"sdmamini not openable"`.
* `a53mmsys` is cap-62-gated.

The 0777/0666 modes are misleading; the `d_open` credential checks are the
real barrier.

---

## 7. Honest verdict

* `/dev` is **reachable and enumerable**. The 147-entry `cdevsw` table plus
  the `make_dev*` sites shows the jail `/dev` is the full PS5 devfs, not a
  filtered four-node mount. `/dev/dri`, `/dev/ion`, `/dev/bpf`, `/dev/gpu`,
  `/dev/mem`, `/dev/kmem` are **absent from the image** (no `cdevsw`/node
  creation site), which explains the earlier `open()` failures.
* The classic small device set is **clean**: `null/zero/full/random/urandom`
  are inert 4-byte `FIONBIO`/`FIOASYNC`/`ENOTTY` handlers; `rng` is a fixed
  68-byte copyout; `zero`'s mmap is `D_MMAP_ANON`, not `d_mmap`.
* **One confirmed `d_mmap` kernel-memory primitive exists**: `/dev/devstat`
  0444 exports kernel `struct devstat` heap pages read-only. It is by design
  and is an info leak, not corruption.
* **No confirmed memory-corruption bug** was found in the world-accessible,
  ungated devices (`hmd2_*`, `hmd_*`, `s3da`, `gic`, `duid`, `notification`,
  `sce_zlib`); their user-pointer paths end in `copyin`/`copyout` with the
  `< 2^47` check, and their lengths are bounded by their buffers.
* **The highest-value open lead is `/dev/dmem%d` (0777)** because its
  open/ioctl gate is *not* the WebContent authid deny-list used by
  `mmap_dmem`. The one-boot probe in §3 answers whether WebContent's
  deny flags are clear. If they are, the dmem allocator/protect/query surface
  is the first device-node surface in this audit that could plausibly give
  kernel heap corruption, and it deserves a dedicated allocator audit.
* Every other 0666/0777 Sony node (`gc`, `a53mm`, `sdmamini`, `idata`, `bt`,
  `dbggc`, `dldbg`, `dce`, `mp3`, `uvd_*`, `a53mmsys`) has an `authid`/cap-62
  gate in `d_open` or `d_ioctl` that the WebContent cred is not expected to
  pass; the exact gate functions and constants are listed in §5.2 so a future
  probe can flip one predicate and re-test.

**Do not spend a boot on:** fuzzing `null/zero/random/urandom`, the `rng`
ioctl, the `devstat` ioctl, or the `hmd2/s3da/gic/duid` ioctls. Spend the
boot on the §3 probe, then on dmem if it opens.

---

## 8. Method notes / reproducibility

* `cdevsw` scan: `u32 0x17122009` (D_VERSION_03) in the file-backed data
  segment, `d_name` must be a valid ASCII string, every slot
  `+0x10…+0x78` must be `0` or a text pointer. 147 hits; 129 unique
  `d_ioctl` targets; 10 unique `d_mmap` targets.
* Thunks are `e9 rel32 cc cc cc`; target = `thunk + 5 + rel32`.
* Node modes/names: backwards disassembly of every `call` to
  `0x808ea6c0` (`make_dev_credf`), `0x808ea5d0` (`make_dev`),
  `0x808ea7b0` (`make_dev_p`); the mode is the `push imm` immediately before
  the call, the name is the `lea`/`mov` feeding the preceding `push`
  (or `r9` for `make_dev`).
* Gate functions: `0x80810f20` = `cred+0x60 bit 62`; `0x80811260` = the
  system-family authid set (it returns 1 for WebContent per probe169 and is
  used as a deny predicate by `mmap_dmem`, `bt` and `dmem_cnt`);
  `0x808114f0`/`0x80811530` = the two deny-flag pairs; `0x80d052d0(td,cap)`
  = the capability check; `0x80811820` = `cred+0x80` bits 24/25 or a global
  mode; `0x80811310` = `authid == 0x4800000000000003`.
* `0xffffffff80aecce0` is the VA→PA helper (DMAP `0xffff800000000000`
  fast path, else a page-table walk). The handlers that convert a kernel VA
  (`devstat`, `hmd2_cmd`, `hmd_dist`, `luke`, `playgo`) call it; `gc` stores a
  precomputed address, `tty` forwards to the tty switch, and `dead` is a stub.
* Ghidra decompilation was run headless on a writable project copy
  (`/tmp/opencode/proj_vm`, PyGhidra via
  `/opt/ghidra/support/pyghidraRun -H`), never on the locked main project.
  Raw instruction quotes were re-checked with Capstone 5.0.7 and
  `objdump -D -b binary -m i386:x86-64` on extracted slices.
* This report supersedes the `d_mmap` offset implied by
  `research/subagent_devfs_ioctl.md`: `d_mmap` is `cdevsw+0x48`
  (`d_strategy` is `+0x50`).
