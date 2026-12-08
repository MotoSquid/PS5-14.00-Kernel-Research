# Pivot findings — 2026-12-01 (post-Lapse)

Local-only. Resume point after closing the Lapse/AIO race lane.

## Goal, ambition, and current status (2026-12-03)

- **Goal:** from the confirmed WebContent chain, obtain a reliable kernel
  write/control-flow primitive, then uid 0 / sandbox escape / debug menu.
- **Ambition:** the answer exists. A private 14.10 kernel chain is known, and
  our own 14.00 UAF is now confirmed on hardware. "Blocked" is never final:
  record why a lane failed, then find the next surface or bend the current one.
  The only hard limit is the hardware-risk discipline (crash/reboot/data loss
  are acceptable; bricking is not).
- **Achieved so far:**
  - WebKit chain + ROP + arbitrary syscalls from sandboxed WebContent (uid 1).
  - `/dev/gc` **GPU memory read and write** in the vmid-0 space
    (probe355/356); no CPU bridge yet.
  - **KASLR/stack/heap leak** via the RTM_GET over-read
    (`reply+0x170/0x180`); slide has been `0x5e220000` on recent boots.
  - **EVFILT -15 "kq hrt" close-based taskqueue UAF confirmed** on retail
    14.00 (probe371/372, 64/64 reclaimed knotes). The stale task reads
    `ta_func`/`ta_context` from the freed 0x68 hook.
  - **Kernel write primitive identified:** the CFI-valid in-set thunk
    `0x80472868` (`mov dword [rdi], esi; ret`) yields
    `write32(ta_context, ta_pending)`.
- **Current crossroads:** the reclaim. We can free the hooks and prove stale
  tasks execute, but landing a user-controlled persistent zone-128 chunk on a
  *pending* hook is order/timing dependent. The timing regime has changed
  (measured arm cost 1681-1897 ns on the 64/64 boots, now 1053-5401 ns), and
  an `a` sweep of 0.4-2.5 gives `pollD=0`. Next: an order-independent
  persistent spray (`aio_submit_cmd` count=3, 120-byte arrays) or another
  primitive.
- **Detail:** the GPU milestone is below; the EVFILT confirmation, closures,
  reclaim attempts and next actions are appended at the end. The chronological
  log is `research/hardware_results.md`; onboarding is `AGENT.md`.

## Why we pivoted

The Lapse chain is real and every stage up to the race is reproducible from the
WebContent harness (Stage 0 groom, threads, suspend/resume, TCP+multi-read,
delete path), but Stage 1's double free needs the worker's phase-2 `sx_xlock` to
be starved for 8 free/reuse cycles. That is `sx` writer starvation, and the
levers that would force it (CPU affinity, rtprio, fork) are closed. This matches
the independent Prolapse analysis (`research/prolapse_build.md` §11).

## Lanes closed in this pivot

| Lane | Verdict | Evidence |
|---|---|---|
| AIO `aio_multi_delete` race (Lapse/Prolapse) | closed | probes 189-197; sequential double delete is a no-op; ABA needs lock starvation |
| SCM_RIGHTS `f_count` leak (CVE-2019-5607) | closed | cleanup **is** present: `uipc_send` 0x80b9bbb0, `unp_internalize_cleanup_rights` 0x80b9c207; leak/call = 0 |
| `shm_open`/`shm_unlink`/`ksem_unlink` `strlcpy` wrap | latent, gate closed | handlers 0x80a1c0d0 / 0x80a1c560 / 0x80e6c8e0; prefix is `/SceWebCore/`, wrap needs >= 0x400 |
| `free_stack` 0x26c anon-page UAF | closed | corrected analysis; allocator FIFO, no reclaim |
| socket options / sockaddr | clean | 84 `sooptcopyin`/23 `sooptcopyout` sites audited; no deterministic overflow/uninit |
| `sendmsg` empty `SCM_RIGHTS` | panic hazard, not a primitive | NULL control cursor, store to VA 0 |
| `rdup` 603 | cap-gated | `cap_check(0x2ab)`; cross-process fd theft only if the cap is held |
| evf/osem 3-bit generation | deterministic but low impact | same-process, same-type stale-handle alias |

## The live door: page-cache 1-byte deletion (CONFIRMED on hardware)

CVE-2026-127748. `tcp_pulloutofband` (0xffffffff809eb210) shifts a receive mbuf
left with no `M_WRITABLE` check; with loopback `sendfile`, the mbuf is an sf_buf
mapping of a readable file's page cache. probe64/65 confirmed a deterministic
1-byte deletion at `sbytes & 0xffff` (0x54e8), rest of the mbuf shifted left.
Details: `research/subagent_sendfile_oob.md`, `research/hardware_results.md`
2026-11-30.

Primitive class: **data-only, non-race, attacker-chosen-offset deletion in a
readable file's page cache**. Not kernel R/W.

### The gate

The WebContent jail root is the app dir plus `system_tmp`, `dev`, `user`,
`av_contents`. There is no `/system`, so the RCMgr registry (debug menu) is not
directly reachable. The page-cache write can only hit jail files. The open
question is whether a **more privileged process consumes a jail file** (e.g. a
`common/lib` PRX loaded by the app's main process, or a `savedata`/`system_tmp`
file read by a system service). That is what the two running subagents are
mapping.

## Open questions

1. Does any more-privileged process load/read a jail file? (`subagent_jail_consumers.md`)
2. Can a 1-byte deletion be turned into a check bypass or code execution?
   (`subagent_pagecache_weaponize.md`)
3. Does the `open` (5) path bypass the Sony sandbox path filter? (`open` is not
   cap-gated; `openat` checks cap 0x2ab). If it reaches `/system`, the
   page-cache write can target a system library.

## Assets

- RTM_GET KASLR leak (slide from `reply+0x170`, cross-check `+0x180`).
- Runtime relocation gadgets in the WebKit module.
- Working stateful ROP harness, threads, suspend/resume.

## The shared-library hypothesis (subagent_jail_consumers.md)

`m2bfs_lookup` (0x80d4c0b9) builds the module path as
`/<root>/common/lib/<name>.sprx` where `<root>` is the literal `"system"` for a
normal process and `proc->p_randomized_path` for a sandboxed one.  It then
loads `libSceLibcInternal.sprx` from that root for **every** process.  So the
jail's `<random>/common/lib` is the sandbox alias of `system/common/lib`; the
question is whether it is a **bind mount / hardlink** (shared vnode and page
cache -> the CVE-2026-127748 deletion hits a live system library) or a private
copy.

probe200 settles it: `fstat` the jail library and compare `st_dev`/`st_ino`/
`st_size` with `<random>` and `<random>/common`, and read the file magic
(`7f 45 4c 46` = plain ELF, `SCE\0` = SELF wrapper).  Local dump sizes:
libkernel_web 561,388; libSceLibcInternal 2,083,992; libSceNKWebKit
60,177,424.

Weaponization note (subagent_pagecache_weaponize.md): the primitive is a
**left shift / byte-copy-left**, not an arbitrary write.  `L=1` at
`page_end-2` gives a clean `file[T] := file[T+1]`.  Code patching of a
SELF-wrapped container is not viable; a plaintext page-resident file with a
privileged consumer is the conditional path (NUL merge / length or flag flip).

## probe203 — the jail IS the system library tree

With `randomized_path`'s in/out length set to 0x100 (it is a buffer size, not a
zero init), `<app>/common` and `<app>/common_ex` open and list the **system**
libraries:

```
<app>/common/lib      libSceAbstract*.sprx libSceAgc*.sprx libSceAjm*.sprx ...
<app>/common_ex/lib   NKWebProcess.self NKNetworkProcess.self NKUIProcess.self
                      Sce.Vsh.*.dll.sprx Sce.PlayStation.*.dll.sprx ...
```

So the sandbox alias really is the system tree, and WebContent can **read**
it.  The remaining gate is vnode identity (probe204): if `st_dev(common)` !=
`st_dev(<app>)` and the library magic is plain ELF, the confirmed page-cache
deletion hits a **live system library** (code page shared with VSH /
NKWebProcess).  If it is a private copy or SELF-wrapped, the route is inert.

## probe204 — common is a mount; the .sprx is readable

```
P204 libc_dev=0xf00000222905fffd|libc_ino=0x81ff|libc_size=0xe1bcc|libc_magic=00000000
     common_dev=0x4e98700ff04|common_ino=0x41fd|app_dev=0x4e88700ff04|app_ino=0x41fd
```

`common_dev != app_dev` -> `common` is a **separate mount** (the system tree),
not a sandbox subdirectory.  The libc `.sprx` **opened** (lseek returned
0xe1bcc) and is therefore **readable**.  `libc_magic=0` was a probe bug:
`lseek(SEEK_END)` ran before `read`, so the read hit EOF.  probe205 rewinds and
reads the header to settle ELF vs SELF.

## probe205/206 — the system containers are SELF-wrapped

```
P205 libSceLibcInternal.sprx magic=5414f5ee10010132  (SELF, read=0x100)
P206 Sce.Vsh.Registry.dll.sprx / Sce.Vsh.dll.sprx /
     Sce.PlayStation.Core.dll.sprx / Sce.Vsh.AppDbWrapper.dll.sprx
     all magic=5414f5ee10010132 (SELF)
```

So the system libraries and the VSH managed assemblies are SELF containers,
decrypted to anonymous memory by the loader.  A page-cache deletion in the
container is inert for code execution (and likely fails signature/decrypt).
The page-cache route's code path is blocked.  Remaining: a **plaintext**
config/registry in the jail, or `citroncore.elf` (plain ELF) if executed by a
privileged consumer.  probe207 inventories `system_tmp`/`user`/`av_contents`
and checks `citroncore.elf`.

## probe208/209 — the AF_UNIX system sockets are denied

`/system_tmp` holds AF_UNIX sockets for privileged services (`redis.sock`,
`GnmCompositor`, `SystemTts`, `VrTracker2DomainSock`, ...).  The socket is
created (`sock_fd=5`) but every `connect` is denied:

```
redis.sock       ret=-1 err=1  (EPERM)
SystemTts        ret=-1 err=13 (EACCES)
GnmCompositor    ret=-1 err=1  (EPERM)
```

So the sandbox blocks the connect; the direct Redis/registry route is closed.
Remaining: a plaintext registry/config under `/user/system` (probe210).

## probe210-212 — no privileged consumer of a plaintext jail file

```
/user                     system, home
/user/system              webkit
/user/system/webkit       shell, webbrowser
shell / webbrowser        open -> -1  (denied)
/system_tmp               AF_UNIX sockets: redis.sock, SystemTts, GnmCompositor, ...
                          connect -> EPERM / EACCES (denied)
```

So every path that could turn the confirmed page-cache 1-byte deletion into
privileged behaviour is blocked:

| candidate | result |
|---|---|
| system libraries (`libSce*.sprx`) | SELF-wrapped (`54 14 f5 ee`), loader decrypts to anon memory -> inert |
| VSH managed DLLs (`Sce.Vsh.*.dll.sprx`) | SELF-wrapped -> inert |
| `NKWebProcess.self` / `.self` process images | SELF -> inert |
| AF_UNIX system services (`redis.sock`, ...) | connect EPERM/EACCES |
| VSH/browser WebKit data (`shell`, `webbrowser`) | open denied |
| fonts / certs | plaintext but only DoS/parser-confusion, no privilege boundary |
| `/user/system` registry/config | absent; RCMgr registry is not a jail file |

**Verdict on the page-cache lane:** CVE-2026-127748 is confirmed and
deterministic, but it has no reachable privileged consumer on this sandbox.
It is a data-only sandbox-internal edit, not a path to the debug menu.

## Net pivot result

- AIO/Lapse race: closed (timing; needs sx starvation the sandbox forbids).
- SCM_RIGHTS: closed (cleanup present).
- shm/ksem strlcpy wrap: real defect, gate closed (`/SceWebCore/` prefix).
- socket options / sockaddr: clean.
- AIO family (`aio_multi_wait`, `get_aio_debug_*`, `aio_submit/get_data/create`):
  patched/bounded/stub (research/subagent_aio_sony.md).
- page-cache write: confirmed, but SELF containers / denied consumers.
- Remaining reachable surface: `dl_*` metadata copyouts, `netgetsockinfo`
  cross-process socket dump (info leaks; KASLR already solved), `budget_*`,
  `apr_*`, `workspace_ctrl`, font/cert parsers. None is a known kernel write.

## probe214 — /dev is open and rich

```
/dev: random urandom null zero fd/ stdin stdout stderr deci_* hmd*_*
      sce_zlib bt hid mp3 dmem0 dmem1 dmem2 gc ajmi ajm dce rng dbggc
      sbl_srv encdec uvd_dec uvd_enc fttrm duid acm gic notification*
      usbctl camera a53mm a53mmsys usb ugen*
```

`dmem0/1/2` (direct memory), `a53mm` (ARM module loader), `gc`/`dbggc`
(GPU), `uvd_*` (video codec), `encdec`, `sbl_srv` are all present.  probe215
tests `/dev/dmem0` mmap (a direct-memory mapping would be kernel R/W) and
opens `a53mm`/`gc`.

## Font/cert and media/save routes — dead ends

- Fonts: FreeType/HarfBuzz/fail-closed; VSH consumer SELF/absent.  Certs:
  kernel TLS takes in-memory DER (does not read `common/cert`).  No code exec.
- Media/save: consumers are SELF/absent; saves are XTS+ICV encrypted; a 1-byte
  deletion cannot hit a structural field.  No code exec.
- **New lead:** `/av_contents` is mounted rw (`0x1004`) into app sandboxes
  while the gallery subdirs are ro (`0x1005`).  If uid 1 can write, WebContent
  can plant media for the Media Gallery (NPXS40140, broader sandbox) to parse.
  Untested; probe216 is the writability check.

## Remaining Sony syscalls — no live bug, but a gate correction

`research/subagent_remaining_syscalls.md`: `budget_*` is **bit-62 only**
(`80810f20 = (cred[0x60]>>62)&1`); the `authid == 0x4800000000000010` branch
(`808110e0`) is a **deny**, not an allow-list.  If bit-62 is set, `budget_delete`
can free any id and the kqueue `+0x44` UAF becomes reachable.  Other surfaces
(apr, workspace, dl_get_list/metadata) are authid-gated.

So the decisive cheap check is `get_authinfo` (587), which returns the authid
and `caps & 0x7000_0000_0000_0000`.  probe216 reads it; if cap62=1 the budget/
APR surfaces open.

## Device audit (subagent_devices.md)

- `d_mmap` is `cdevsw+0x48` (prior audit read `+0x50`, which is `d_strategy`).
- `/dev` is the full PS5 devfs; `/dev/dri`, `/dev/ion`, `/dev/mem` do not exist.
- `/dev/devstat` (0444) `d_mmap` exports a kernel `struct devstat` heap page
  read-only via `pmap_kextract` — a kernel-heap info leak.
- **`/dev/dmem0..3` are 0777**; open/ioctl gate is only `denyA`/`denyB` cred
  flags + a per-process dmem-container match, **not** the `0x80811260`
  WebContent deny-list.  If clear, the 20+ command dmem allocator/protect/query
  ioctl surface is reachable.  (`dmem/cnt%d` `d_mmap` does call `0x80811260`
  and is denied.)
- Gated: gc, a53mm, sdmamini, idata, bt, dbggc, dldbg, dce, mp3, uvd_*.

probe215 now tests `/dev/dmem0` open + `ioctl(0x4008800a)` query and the
`/dev/devstat` kernel-heap mmap.

## probe215 — the dmem device is LIVE

```
P215_OPEN dmem0=5|dmem1=8|dmem2=9|devstat=-1
P215 dmem_query=0|out8=0x0
```

`/dev/dmem0/1/2` open (fds 5/8/9) and `ioctl(0x4008800a)` returns 0.  So the
dmem ioctl gate (`unit==p_dmem_container || cap62 || proc+0x588&0x10`) passes
for WebContent.  This is a **confirmed, previously untested** 20+ command
allocator/protect/query surface.  `/dev/devstat` is not in the jail (open -1).
The dmem ioctl handler is being decompiled (research/subagent_dmem_ioctl.md);
probe217 tests the blockpool DMEM mapping path in parallel.

## Blockpool DMEM path — closed

probe217: `blockpool_open(0)` = fd 5, `ioctl(0x4010a802)` stats = 0, but the
DMEM `alloc` (`0xc020a801`) returns -1 (no free segment in the WebContent
container), so `mmap` has no object.  `blockpool_map` = -1.

## dmem ioctl decompile (research/subagent_dmem_ioctl.md)

`d_ioctl` = `0x805da790`, 28 handled commands (group 0x80).  It is a DMEM range
allocator/ACL/query API, not a read/write/mmap API.  Gate passed for
WebContent via `unit == p_dmem_container` (likely 0), not bit 62.

- Allocators `0xc0288001/11`, `0xc0308020` are unprivileged and return a **DMEM
  address** (`0x2000000000`-based for container 0); no user VA, no mapping.
- The only mappers: `0xc0208024` (blocked by `0x80811260`) and `0xc030801e`
  (unit 4 **and** cred bit 62) → if bit 62 is set, that maps arbitrary DMEM into
  a chosen pid at a chosen VA = physical R/W.
- Queries: `0x4008800a` (region size), `0xc0208016` (free extent),
  `0xc018801d` (BSS table dump), `0xc0108026`, `0xc0208004`.
- Ownership/protect commands only touch segments the caller already owns.
- Two unprivileged **panic** bugs (`0x80108002/15` OOB container index;
  `0xc018800c` NULL ops slot).  Do-not-probe list in the report §8.

probe218 is the discriminator: P1a `0xc030801e` zeros on dmem2 (`0x19` = no
bit 62, `0x16` = privileged), P1b `0xc0288010` zeros (`1` = unpriv), then the
container-0 `0xc0288011` allocation (returns a DMEM address) and a free-extent
query.

## set_chicken_switches (643) — unguarded, but inert

`0x80c48090`: `printf("[KERNEL] set_chicken_switches(%x)\n", arg); proc->[0xa34] |= arg;`
No credential check.  `proc+0xa34` is read in only **two** places in the whole
text (exhaustive scan for the `0xa34` displacement): `0x805d3e10` (returns
0/1/2/3 from bits 0,1,31) called from `FUN_804d3e80` (VM/DMEM mapping mode), and
`0x805d4414` inside `FUN_805d3e70` = the `mmap_dmem` body.  So it is a per-process
**DMEM mapping-mode** knob, not a privilege gate.  `mmap_dmem` denies at
`0x80ce2b3b` (`0x80811260`, pure authid predicate on `cred+0x58`) before the
mode is read, and `0xc030801e` needs `cred+0x60` bit 62 (pure bit test).  Dead
end for escalation.

`debug_init` (560) writes a global at `0xffffffff83783a5c`; that global has
**no other readers** (exhaustive rip-relative scan).  Inert legacy.

## NEW LEAD — CVE-2026-49418 device pager double-insertion

See `research/subagent_cve_2026_49418.md`.  FreeBSD-SA-26:37.vm (fix 2026-06-22)
is a device-pager double-insert triggered by `msync(MS_INVALIDATE)` + a re-fault.
The jail has no `/dev/devstat`, but `/dev/hmd2_cmd`, `/dev/hmd_dist` (0666,
ungated `d_open`/`d_mmap`) and `/dev/camera` are device-pager `d_mmap` nodes.
probe219 tests it; rounds 0-3 are safe, round 4 (mlock re-fault + munmap) is the
trigger and may panic.

Community cross-check (public 14.10 research repo): no kernel R/W demonstrated
anywhere; their own CVE-2026-49418 assessment says "PS5 applicability
unresolved" because MS_INVALIDATE was never actually captured.  So this is
untested, not closed.

## probe217 blockpool failure was a probe bug (end=0)

`fo_ioctl` 0x80bba8d0 for `0xc020a801`:
```
size = uap[0];  uap[3] low 24 bits must be 0 (uap[3]==0 -> ptype=0x10)
start = max(uap[1], wrapper[0x38])   ; wrapper[0x38] = 0x4000000000 (container 0)
end   = min(uap[2], wrapper[0x40])   ; wrapper[0x40] = wrapper[0x38] + pool_size
FUN_805cc260(container=wrapper[0x60], 0, wrapper[0x64], proc,
             hint=start, limit=end, size, 1<<ptype, perms, 0x20000000, &base)
```
probe217 passed `end=0` -> `min(0, pool_end)=0` -> hint > limit -> EINVAL, so the
allocator never ran.  Correct struct: `{size=0x200000, start=0, end=~0, uap3=0}`.
`blockpool_open` sets `wrapper[0x38]=0x4000000000` iff `proc+0x5c4 == 0`, and
`wrapper[0x40] = wrapper[0x38] + pool_size` (0 if the container has no pool).
probe221 Part B retests alloc + mmap + blockpool_map.

## Device-pager CVE-2026-49418 is a freeze, not a primitive

The second `TAILQ_INSERT_TAIL` of the same page sets `m->tqe_prev =
&m->tqe_next` and `m->tqe_next = m`.  `dev_pager_dealloc`'s
`while ((m = TAILQ_FIRST(&devp_pglist)) != NULL)` can then never clear
`head->tqh_first`, so the loop spins in kernel context.  On a retail
(non-INVARIANTS) kernel that is a hard freeze; with QUEUE_MACRO_DEBUG it is a
panic.  Either way: no controlled double free, no R/W.  Not worth a boot.

## fdescfs (CVE-2026-127745) is live-shaped

`/dev/fd` appears in the jail getdents as a directory (dtype 4).  fdescfs did
not check that the fd was open for writing before `fdesc_setattr`, so
`truncate("/dev/fd/N")` works on a read-only fd (advisory 2026-11-17, after the
14.00 build).  probe221 Part A tests it on our own shm object only.

## probe221 results (2026-12-01)

```
P221_TRUNC shm_fd=-1|ro_fd=-1|trunc=0
P221_FDESC size=0
P221_BPOOL_OPEN fd=8
P221_BPOOL_R1 stats=0|alloc=-1|base=0x200000|st=<all zero>|va=-1
P221_BPOOL_MAP map=-1|va=-1
```

- **blockpool is dead for WebContent.** Even with `end=~0` the allocator
  returns -1 and the stats dump is all zeros: container 0 has no blockpool
  pool (`wrapper[0x40] == wrapper[0x38]`). Do not revisit.
- **`shm_open("/glbrk221")` = -1** in this jail (the plain-name form is
  refused).  The handler `0x80a1c0d0` accepts `name == 1` as `SHM_ANON`
  (`cmp r12,1; je 0x80a1c0ce`) and masks flags with `~0xffcff1fc`, so
  `SHM_ANON` + `O_CREAT|O_RDWR` is the form to use.
- **`/dev/fd` is live**: `truncate("/dev/fd/0", 0x40)` returned 0 and
  `lseek(0,0,SEEK_END)` returned 0.  probe222 tests the access bypass against
  a root-owned read-only font (open O_WRONLY through /dev/fd/N, never write)
  and the truncate bypass against an SHM_ANON object we own.

## probe222 results (2026-12-01)

```
P222_FONT fd=-1|devfd_w=-1|devfd_rw=-1
P222_SHM fd=5
P222_REOPEN ro_fd=-1
P222 size=0
```

- **SHM_ANON works**: `shm_open(1, O_CREAT|O_RDWR, 0600)` returned fd 5, and
  `ftruncate(0x100)` + `write(0x100)` both returned 0/0x100.
- **fdescfs does not expose a `DTYPE_SHM` fd**: `open("/dev/fd/5", O_RDONLY)`
  returned -1.  fdescfs only gives vnode fds, so the truncate test needs a
  regular file.
- **The hardcoded font path is stale.**  `hardware_results.md` (probe171):
  the app data dir name is **random per boot**, 10 chars, returned by
  `randomized_path(0, buf, &len)` without a leading '/', cwd is "/".
  `/RY4BD8rpuW` was one boot's value.  probe223 resolves it at runtime.

## probe223 results (2026-12-01)

```
P223_PATH ret=0|len=11|name=1n9RYy3zk0|path=/1n9RYy3zk0/common/font/SST-Roman.otf
P223_FONT fd=5
P223 font=5|devfd_ro=-1|devfd_w=-1|devfd_rw=-1
```

The runtime app-dir resolution works and the font opens (fd 5), but
`open("/dev/fd/5", O_RDONLY)` fails.  probe221's `open("/dev/fd/0")` returned
7, so `/dev/fd/N` works for fd 0 but not for a fresh vnode fd.  probe224 maps
exactly which fd numbers are exposed (getdents on /dev/fd + opens of 0/1/2 and
the font fd).  If only 0..2 resolve, the Sony path layer (or fdescfs `nodup`)
closes the fdescfs lane.

## probe224 results (2026-12-01)

```
P224_OPEN name=1n9RYy3zk0|font=5|dirfd=8
P224_DIR  n=60|entries=.,..,0,1,2,
P224      fontfd=5|fd0=9|fd1=-1|fd2=-1|fd_font=-1
```

`getdents("/dev/fd")` lists **only 0,1,2** while font fd 5 and dirfd 8 are
open.  Real fdescfs enumerates every open fd, so this is either a hidden-fd
mount option or a static `/dev/fd` with three entries.  `open("/dev/fd/0")`
works (fd0=9); fd1/fd2 fail O_RDONLY (write-only fds); the font fd is not
reachable.

probe225 distinguishes dynamic vs static by `dup2(font, 0)` then
`open("/dev/fd/0")` + `lseek`: if `/dev/fd` is dynamic the reopened fd reports
the font size 0x154e8, and `open("/dev/fd/0", O_WRONLY)` is the CVE-2026-127745
access bypass through an allowed path.  Nothing is written.

## probe225 results (2026-12-01)

```
P225_OPEN name=1n9RYy3zk0|font=5|saved0=8
P225_DUP2 dup2=-1|size0=0
P225_DEVFD ro=9|w=-1|rw=-1
P225 restore=-1|close=0|ro_size=0
```

`dup2(font, 0)` is **denied** by the sandbox (`-1`), so fd 0 cannot be
repointed with dup2.  `/dev/fd/0` still resolved (ro=9) but reported size 0
(stdin), and O_WRONLY stayed `-1`.

probe226 tries `close(0)` + `dup(font)` (dup returns the lowest free fd, so it
lands on 0 without dup2) and `readlink("/dev/fd/0")` to decide static symlink
vs dynamic fdescfs.  If `dup` is also blocked, the fdescfs lane is closed.

## Telegram dump — what it actually is

`research/Telegram Dump/` is reverse-engineering context from a group working
13.60/14.22, not an exploit:

- `a53_kdump8-1360.elf` is **not a kernel**: it is a 129 KB PIE *userland
  payload*, not stripped. Symbols: `a53_read`, `a53_write`, `a53_read_raw`,
  `a53_address_translation`, `a53_get_msgbuf`, `a53_single_cmd_exchange`,
  `iommu_write8`, `KERNEL_ADDRESS_ALLPROC`, `g_dmap`, plus the usual payload
  framework (`kernel_copyin`/`kernel_copyout`/`kernel_set_ucred_*`).  It links
  `libkernel_web.sprx`.  It opens **`/dev/mp4/dump`** and drives the A53/MP4
  mailbox + IOMMU to read/write physical memory.  It is a *post-exploitation*
  tool: it already assumes kernel R/W.
- 14.00 has the device, under `mp4_dump_for_syscore` (cdevsw 0x82e3e8e0) and
  `mp4_dump_for_decid` (0x82e3e9c8).  Gates:
  - `decid` open 0x80e5ba30: `80811010(cred)` requires authid
    **0x4800000000010003**, then a devkit/testkit/boot-mode chain.
  - `syscore` open 0x80e5b4a0: `808110a0(cred)` requires authid
    **0x4800000000000007**.
  WebContent holds neither authid, so both nodes are closed to us.
- **Why it still matters:** patching `ucred+0x58` to 0x4800000000010003 (one
  8-byte kernel write) unlocks `/dev/mp4/dump` → DMA physical R/W.  Any kernel
  write we ever get is therefore worth far more than usual.
- The PDF is a 14.22 hypervisor note: VMMCALL (`0f 01 d9`) stub table with
  hypercall IDs.  14.00 equivalents are 42 stubs at
  `0xffffffff80e3f329..0xffffffff80e40600` (IDs 4, 0x1f, 5-0xc, 0xf, 0x10,
  0x14, 0x15, 0x1c-0x20, 0x27, 0x28, 0x2b, 0x2d, 0x2c).

## probe228 — netcontrol notify UAF race

The 14.22 diff confirms the 14.00 notify path is a real bug (14.22 adds a
holder refcount at 0x80cf60dc).  probe228 races it:

- 3 notifier threads, raw ROP chains looping `netcontrol(1,0x20000010,dummy,4)`.
- 1 racer thread, raw chain looping
  `socket(2,1,0) -> netcontrol(1,3,fd_slot,8) -> netcontrol(1,7,fd_slot,8) ->
   close(fd)`.
- main chain spawns all four via `thr_new` (0x1d470) then sleeps 2 s.

The release drops the slot's fget; the close frees the socket; a notifier that
copied the slot pointer just before the release uses it after the free
(`socket+0x76=4`, `mutex_lock(socket+0xf0)`, `so_peer+0x76=0xa5`).

Can panic/reboot.  Expected signals: `P228 threads=4|...|m0..m3` if it
survives; a panic in `0x80cf3bce`/`0x80cf3c40` (or a `mtx_lock` fault) if the
race fires.

## netcontrol register (cmd 3) — decompiled, and the build mismatch

Ghidra decompilation of the 14.00 image (`r229834`, Sep 9) resolves the whole
path:

- handler `0x80cf40a0`: `case 0x20000003: if (7 < len) iVar2 = FUN_80738c20(td, ifp, buf);`
- register `0x80738c20` -> helper `0x80738140` -> slot register `0x80cf3cc0`.
- helper returns only `9` (bad fd/p_fd), `38` (not a socket), `163`
  (`socket+0x12 & 8`), or `0`.
- slot register returns only `0` or `5` (all three slots busy).
- the handler returns `22` (EINVAL) **only** when it does not call the register
  (`len < 8`, or the 0xa0 buffer allocation failed).
- `FUN_8064cac0` at the register entry is just the ktrace hook (writes fd + a
  thread flag); it cannot fail the call.

Runtime on the console: register returns `-1` with errno **22** for every
socket shape (AF_INET, AF_UNIX, socketpair, WebKit fd 5), every ifindex
(1, -1, 5-8) and every len (8, 0x10), through both the generic wrapper and the
exact libkernel stub. The link (cmd 0x24, `11 < len`, `ifp == 0`) returns `0`
with len 12, which proves the argument marshalling and the handler's buffer
are fine.

**Contradiction:** the dumped code cannot produce 22 for our calls. The
console is `26.06-14.00.00.39` (retail); our dump is `r229834/releases/14.00
Sep 9 2026` (pre-release, nine days before the public 14.00). The most likely
explanation is a **later 14.00 build** whose register path differs (or a
sandbox filter for cmd 3). `kern.version` in the jail is sanitized to
`0.0-prototype`; `uname` is the next check.

Consequence: the netcontrol notify race is **not reachable as the dumped image
describes**. Static conclusions taken from this dump may not hold for the
console's retail build.

## probe240 — uname

`uname(164)` reached `STACK_CAPTURED` and the round-0 pivot but produced no
`POC_RESULT`; the console reported the system OOM ("not enough free system
memory") twice. A trivial probe should not OOM: the console is likely in a
low-memory state after repeated exploit runs/repairs and needs a full power
cycle before the next run.

## CORRECTION — the netcontrol register EINVAL was a probe bug

The "register always returns EINVAL" result was **self-inflicted**. Probes
233/234/235/236 and the racer chain in 229/230/232 passed the command as
`3` (and `7`) instead of `0x20000003` / `0x20000007`.

The handler switches on the raw command word:

```
case 0x20000003: if (7 < len) iVar2 = register(...);   /* real register */
case 3:          /* falls into the no-op 3..7 group -> default */
```

so `cmd=3` skips the register entirely and leaves `iVar2 = 0x16` (EINVAL 22) —
exactly the observed value. The decompiled code was right all along.

Historical log proof that the correct command works on this console:

```
30414: beacon POC_RESULT idx=3|tag=regA|ret=0x0000000000000000
30472: beacon POC_RESULT idx=3|tag=regA|ret=0x0000000000000000
30224: beacon POC_RESULT idx=4|tag=regS1|ret=0x0000000000000000
30233: beacon POC_RESULT idx=2|tag=regW1|ret=0x0000000000000000
```

(probe100 and probe97/98, which used `0x20000003`.)

`probe242` re-validates: socketpair -> link24 -> register(0x20000003) ->
unregister(0x20000007) -> errno. `probe229` racer fixed to use the correct
commands.

Note: probe240 (syscall 164 = `compat4.uname`, a compat/nosys slot) is
abandoned; it consistently hung the renderer / produced the system OOM dialog.
The kernel-version fingerprinting detour is closed — `kern.version` is
sanitized to `0.0-prototype` anyway.

## CONFIRMED KERNEL CRASH — probe229 (notify race, corrected cmds)

First hard signal from the netcontrol lane. With the racer actually issuing
`0x20000003` / `0x20000007` (2 notifier threads + 1 racer, both looping for
1 s), the console **shut off and entered repair mode** after reboot.

Log tail (host.log line 44392+):

```
PC_PRE mode=capture|label=pre0|stage=0x0000001000378000
VERDICT 278
SETTER_RETURN mode=capture|label=pre0|returned=1
POC_RESULT idx=4|tag=sleep|rax=240|ret=0xffffffffffffffff   <- last beacon
```

No `POC_DONE`, no `P229` beacon: the system died between the sleep result and
`poc_finish`, i.e. in the worker threads (or immediately after the sleep).

Note: in probe232 (racer-only, old no-op cmds) the same sleep returned `0`.
Here it returned `-1`, so the sleep was interrupted — consistent with a worker
fault/panic in the 1 s window.

Not yet localized:
- racer register/unregister/close loop alone (`probe244`, selected), vs
- the notify-vs-unregister race (`probe229`).

If probe244 is clean, the notify race is the cause. If probe244 crashes, the
register/unregister refcount path is deterministic and easier to weaponize.

Static note for weaponization: notify's unlocked use is
`[socket+0x76] = 4`, `mtx_lock(socket+0xf0)`, `r13=[socket+0x448]`,
`[r13+0x76]=0xa5`, `mtx_lock(r13+0xf0)`, plus a conditional
`FUN_80b2d650(socket, socket+0x88)` when `[socket+0x178] & 0x1bc`.
`FUN_80b2d650` contains an indirect call through `[socket+0x190]` (validated
against a fixed text range), i.e. a possible control-flow target if a freed
socket can be reclaimed with controlled contents.

## probe244 — racer only, clean

`P244 n=1|fd=0x7|m0=0x0`, `POC_DONE`, no crash. The register/unregister/close
loop by itself is harmless; the probe229 crash needs the notifier.

## soclose / sofree layout (14.00)

- `soo_close` = `0x805fcab0` (socket fileops entry 7, thunk), `f_data` at
  `file+0x0`.
- `soclose` = `0x80710cc0`. It sets `so_state |= SS_NOFDREF` on a byte/int at
  **socket+0x10**, then `so_count` at **socket+0x0** is decremented; at zero it
  calls `sofree` = `0x807107c0`.
- `socreate` = `0x8070fb20`: `so_count=1` at +0x0, `so_type` (short) at +0x4,
  byte flag at +0x12, sockbuf-ish init at +0x98 and +0xd8, more at +0x1e0 and
  +0x220, `so_peer` at +0x448 (link24), +0x4a0 and +0x4f4.
- The socket lock is at **+0xf0** (notify `mtx_lock(rbx+0xf0)`).
- **Open question:** notify writes 16-bit `4` / `0xa5` at **socket+0x76**, which
  is *not* the `so_state` at +0x10. Either +0x76 is a second/Sony state field or
  the earlier "+0x76 = so_state" note is wrong. Needs resolving before the
  write can be judged weaponizable.

## Next experiment

`probe245` = probe100 with the reclaim spray removed: deterministic peer UAF
(close B, then notify follows A+0x448 into freed B). If it crashes without any
race, the trigger is deterministic and the race probe becomes unnecessary.

## probe246 — +0x76 is `so_error`, not `so_state`

```
P246 pair=5,8|write=0xffffffff|shut=0x0
POC_ERRNO ptr=0x83d389258|value=165
```

- `notify` set the live peer B's 16-bit field at +0x76 to `0xa5`.
- `write(B)` then failed with errno **165 (0xa5)**: `sosend` returned
  `so->so_error` and cleared it.
- `shutdown(B)` returned 0, so `SS_ISCONNECTED` was untouched.

So notify is an **error injection**: `so_error = 4` (EINTR) on the slot
socket, `so_error = 0xa5` on its `so_peer`. It is observable but does not
corrupt memory.

## Socket allocator

`soalloc` (`0x8070feb0`) = `uma_zalloc(socket_zone, M_NOWAIT|M_ZERO)`; the zone
is created as `uma_zcreate("socket", 0x568, ...)` with flags `0x420`
(`0x400 | 0x20`, i.e. UMA_ZONE_UNMANAGED-ish). Sockets are a **dedicated UMA
zone**, not general malloc, so reclaiming a freed socket with a controlled
non-socket object needs the slab to be released — not obviously reachable.

## probe247 — deterministic reclaim check

```
socketpair A,B -> link24(A,B) -> register A -> close B
  -> C = socket(AF_UNIX)        (should reuse B's address)
  -> notify                     (writes 0xa5 into A->so_peer+0x76 == C.so_error)
  -> getsockopt(C, SOL_SOCKET, SO_ERROR)
```

`soerr=0xa5` => deterministic UAF with a known, owned target object.
`soerr=0` => the freed slot is not reused the way we need; netcontrol is a
crash/DoS bug and the lane should be pivoted.

## probe247 — reclaim check reads 0; sofree unlinks the peer

```
P247 pair=5,8|c=0x5|soerr=0x0|ret=0x0
```

C reused B's fd number but the notify write never landed on it. Decompiling
`sofree` (`0x807107c0`) explains why:

```c
if (so->so_peer != NULL) {
    so->so_peer->so_peer = NULL;   /* peer->so_peer = 0 */
}
so->so_peer = NULL;                /* +0x448 cleared */
```

So `close(B)` zeroes `A.so_peer` before notify runs. The "deterministic peer
UAF" premise (probe100/245) was wrong for this image — the notifier skipped the
peer write entirely. probe246's errno=165 only worked because B was still alive.

**Netcontrol verdict: closed for weaponization.** The only real bug is the slot
race; its effect is a 16-bit `so_error` injection plus `mtx_lock(socket+0xf0)`
on a freed socket. That is a crash/DoS, not a path to kernel R/W.

## Pivot — cap bit 62 / budget-kqueue lane

`subagent_remaining_syscalls.md` says `budget_*` (568/569/570) are gated by
`cred+0x60` **bit 62** only, and that `budget_delete` with bit 62 can free any
id, reaching the known kqueue `+0x44` UAF. The decisive cheap check is
`get_authinfo` (587), which returns the authid and the caps top bits. That
probe (`payload.probe216.js`) exists but had **never been run** — no P216
beacon in host.log.

Selected: probe216. `cap62=1` opens the lane; `cap62=0` closes it.

## Subagent results — night of 2026-12-01

- **700+ syscall sweep** (`research/subagent_syscall_sweep_700.md`): 737 rows → 460
  live handlers; no new memory-corruption primitive. `test_debug_rwmem` 619 is an
  11-byte stub (kills that lead). The only ungated user-buffer family left is
  `dynlib_get_list` 592 / `dynlib_get_info*` (593/608/656/659/660/672), gated only
  on `proc->p_ldrctx`, sizes clamped. Authid map decoded.
- **Hypervisor VMMCALL** (`research/subagent_hypervisor_vmcall.md`): 41 real
  VMMCALL sites, 29 IDs, 30 wrappers in `kern_hv.c` (`0x80e3f320..0x80e40620`).
  No hypercall takes a raw user pointer, **but** `/dev/dmem` `ioctl(0xc0308020)`
  with `q5=0x80000000` reaches `hc 0x14 (0x12, kva, size)` with a **user-chosen
  64K-aligned size** and only the `proc+0x588 & 4` gate; the guest-side wrapper
  validates nothing but alignment. 14.22 adds no validation. This is the
  strongest end-goal lead.
- Still running: 14.00 diff deltas (removed ioctl + USB/HID cap), device gates.

## probe251 — dmem secure-allocation gate (selected)

`/dev/dmem0` `ioctl(0xc0308020)`:
- control `{0,0,0x10000,0x10000,1,0}` → expect 0 (ABI valid)
- test    `{0,0,0x10000,0x10000,1,0x80000000}` →
  - `0` → hc 0x14 + SecReg succeeded from WebContent
  - errno 16 (EBUSY) → hypercall attempted, SecReg failed
  - errno 22 (EINVAL) → `proc+0x588 & 4` gate closed

One 64 KiB TMR allocation per boot is acceptable; it is released by hc 0x15 on
process exit.

## Subagent D — device gates (`research/subagent_device_gates.md`)

- The jail `/dev` is **not** full devfs: ~80 nodes; `sdmamini`, `sdma`, `idata`,
  `dldbg`, `dmem/cnt*`, `s3da`, `fen`, `mp4/dump`, `playgos`, `gsched_is`,
  `nsfs`, `pfsctl`, `ttydev`, **`devstat`** are absent. Prior "gated" verdicts
  for those are moot, and the devstat heap-leak primitive is void for this jail.
- Gates verified: dmem open+ioctl **PASS** (`0xc0288011` alloc `0x2000428000`);
  bt **FAIL** (first insn `80811260` true for WebContent); gc **FAIL**; a53mm
  **FAIL**; dce reachable (fixed-size copyin/out, info leak only); sce_zlib and
  camera reachable.
- **NEW, strongest bug: `/dev/mp3` `ioctl(0xc010b402)` heap overflow**
  (`0x80c26c00`). `orig` is validated (must be `<0x100001` or `>0x10000000`),
  then `alloc_sz = (orig+0x3fff) & 0x3fc000`, then `copyin(src, p, orig)` uses
  the **original** size. `orig=0x10000001` → 0x4000 allocation; map N bytes of
  source → N bytes of attacker data past a 0x4000 kmalloc object, then EFAULT
  on the unmapped tail (fixup `0x80460f70`, graceful). Single ioctl, no race,
  no privilege bit. Only precondition: `/dev/mp3` opens.
- Correction: `0xc020b40d` is **not** a 0x40-entry overflow (allocation rounds
  to 0x4000); it is a physical-address leak (returns `scatter[0].pa`).

## probe252 — /dev/mp3 open gate (selected)

open("/dev/mp3", O_RDWR) -> fd; then ioctl(fd, 0x400cb400, out[0xc]) (safe
12-byte query, no `DAT_83e2eff8` requirement). `fd>=0 && qret=0` opens the
heap-overflow lane. Overflow probe only after this passes.

Morning order: **252 (mp3 gate) -> 251 (dmem/hypercall) -> 216 (cap62)**.

## Subagent A — 14.00 diff deltas (`research/subagent_1400_diff_deltas.md`)

- **Removed ioctl `0x8004501d`** = `SNDCTL_DSP_SYNCSTART` in Sony's OSS sound
  driver (`aout`/`dsp`, cdevsw `0x82781260`). The 14.00 handler `0x80a3e240`
  (`dsp_oss_syncstart`) is the **CVE-2026-58091 / SA-26:58.sound** UAF: after
  `msleep(..., "pcmsg", ...)` drops the syncgroup mutex at `0x80a3e374`, the
  saved `sm` is reused at `0x80a3e2b3`/`0x80a3e2c3`. 14.22 deletes the ioctl
  case and the function. **Not reachable from WebContent**: node is created
  `uid=0,gid=0,mode=0x180` (0600); only route is an inherited audio fd.
- **USB/HID 32 KiB cap**: `0x80b7bd30` does `copyin(user, DAT_83dce568, len)`
  into an exactly-0x8000 buffer; `len` is a report `wLength` (up to
  `0xffffffff` in 14.00). Entry is `/dev/hid` ioctl `0x8018486c` →
  `0x80c790d0` → `0x808e1900`, and both ioctl cases gate on `ucred` bit 62.
  **Privileged HID daemon only, not WebContent.**

Both deltas are closed for the WebContent sandbox. All four night subagents are
now done. Morning order unchanged: **252 (mp3 gate) -> 251 (dmem/hypercall)
-> 216 (cap62)**.

## probe252 — /dev/mp3 open = EPERM (lane closed)

```
P252 fd=-1|open_ret=-1|open_errno=1|qret=-2|qerrno=-2
```

`/dev/mp3` exists (`ENOENT` would be 2) but the open gate returned **EPERM**.
The gate is `DAT_83e2f020==1` AND (`cap62` OR app-category ∈
{0x2000100, 0x10000xxxx}); the node's existence implies the global is set, so
this is the credential/category check. **cap62 is effectively 0**, which also
closes the budget/APR/kqueue lane. The mp3 `0xc010b402` heap overflow is not
reachable from WebContent.

Morning order now: probe251 (dmem/hypercall) with probe216 (direct cap62
confirmation) as the follow-up.

## probe251 — dmem secure branch = EINVAL (hypercall lane closed)

```
P251 ctrl_ret=0|test_ret=-1|ctrl_q0=0x2000430000|test_q0=0x0|errno=22
```

- Control `{0,0,0x10000,0x10000,1,0}` returned 0 and allocated
  `0x2000430000`: the dmem allocator ABI and the device are fine.
- Test with `q5=0x80000000` returned **EINVAL** before the hypercall: the
  `proc+0x588 & 4` gate is clear for WebContent.

So `hc 0x14 (0x12, kva, size)` is **not reachable** from WebContent, and the
userland-reachable hypercall lead is closed. Combined with mp3's EPERM
(cap62 effectively 0), the new night-leads are all closed:

| lead | result |
|---|---|
| mp3 `0xc010b402` heap overflow | open EPERM (gate) |
| dmem `0xc0308020` → hc 0x14 | EINVAL (`proc+0x588 & 4` clear) |
| budget/APR/kqueue (bit 62) | implied 0 by mp3 EPERM; probe216 is confirmation only |
| 700+ syscall sweep | no primitive |
| 14.00 diff deltas | sound UAF and HID overflow both out of reach |

## New lead — AF_UNIX `UNP_CONNECTING` race re-opened (bind gate)

`subagent_ifioctl_audit.md` §12 documents a userland-reachable **unpcb UAF**:
the unprivileged ioctl `0x80049301` writes `UNP_CONNECTING` (bit 0x10) in
`unp_flags`. `unp_connectat` sets the bit, then drops the locks for `namei`; a
second thread clears the bit and starts a second `connect()`. Both reach
`unp_connect2` (no `unp_conn` check), so the second overwrites the client's
`unp_conn` and the first server child keeps a pointer to the client. Closing
the client frees its unpcb; the orphan child then dereferences it
(`soisdisconnected(client->unp_socket)`, NULL store to `client+0x30`, lock
`client+0xe8`). Window = full `namei`, not an instruction.

probe90 closed this only because **no bindable directory**: `/tmp`, `/user`,
`/dev/shm`, `/data`, `/user/home` all failed, and the bind errno was masked.
It never tried `/system_tmp` or `/av_contents`.

Disassembly check: the Sony server policy allows an unprivileged client to
connect to an unprivileged *listening* server (`unp_connectat` path B tests
`SO_ACCEPTCONN` then proceeds); only bit-62 services reject us. The `0x93` write
is confirmed reachable (`probe90 i5=0`).

**probe253 (selected):** socket(AF_UNIX) then `bind("/system_tmp/p253_<nonce>")`
with the bind errno. `bind=0` reopens the race; EACCES/EROFS/EPERM says which
gate. If `/system_tmp` fails, retest `/av_contents` and the randomized app dir.

## Subagent — sysctl tree (`research/subagent_sysctl_tree.md`)

- `__sysctl` core audited: namelen 2..24, 96-byte stack name array, write gate
  `priv_check(PRIV_SYSCTL_WRITE=242)` unless `CTLFLAG_ANYBODY`, Sony approval
  gate. `CTL_SYSCTL` only approves `name2oid`/`oidfmt`.
- Tree enumerated: 1346 candidate nodes, 299 approved, 66 writable, **9
  WR|ANYBODY** (no priv_check). Audited the reachable ones:
  - `kern.fsst_param`: 16-byte input, values range-checked to ≤0x7f/0x1fff and
    ≤0xff, then cpumode globals. Bounded.
  - `kern.devname`: 4-byte index selects a device, then copies the name *out*.
    Write form is select+read; no kernel write.
  - `kern.proc.spend_budget_resource`: id bounded 1..14, in-bounds counter.
- Real defects are **leaks**, not writes: `kern.proc.callrec` arbitrary-pid read
  of `*(proc+0x550)` (0x88 bytes, no `p_candebug`), uninitialised-stack reads in
  `devname`/`fsst_param`/`spend_budget_resource`, and `sysctl.oidfmt`'s
  missing arg2 check (stack over-read into the canary).
- Verdict: sysctl is another leak source, not a write primitive. Useful as a
  secondary heap/stack disclosure asset.

Remaining live lead: the AF_UNIX `UNP_CONNECTING` race, gated only on a
bindable directory (probe253 selected).

## EVFILT -15 re-test — real UAF, not practically reachable

Re-opened after the reclaim-inventory zone correction (hook = malloc(0x68) →
zone 128; prior 128-byte IP_MSFILTER sprays were zone 256).

What we proved / measured:
- `aio_submit_cmd` n=3 really allocates `n*0x28` = 120 bytes (zone 128) and
  copies the descriptors at the base, so `desc[2].nbytes/buf` land on
  `hook+0x58/0x60` (`0x805baac9` `lea r13d,[rax+rax*4]`). Spray is correct.
- The Sony timer timespec is **nanoseconds** (`0x80cecc50`: `getnanouptime` +
  `ts.tv_nsec`), and the tick is ~1 ms.
- Calibration (probe256, 512 decoys + victim, 2 ms): `poll1=512`, `poll2=1` —
  **all 513 tasks had already run within 2 ms** (~2 µs/task drain). The
  taskqueue backlog does not hold the victim long.
- probe254 (AIO zone-128 spray, 1024 decoys) and probe255 (new-hook/knote
  reclaim, single and 64-knote variants, 1024 decoys, 2 ms) all completed
  clean with `poll=0`. No early event.
- The UAF itself is statically unconditional (`EV_DELETE` frees the hook while
  the callout's task is queued; `sony_timer_cancel` never touches the
  taskqueue), but in practice the victim task either drains before the delete
  or the per-CPU reclaim misses (delete and `EV_ADD` are separate syscalls and
  can migrate; UMA/malloc caches are per-CPU).

Verdict: keep the static finding, but stop spending boots. To make it usable
we would need a way to pin the CPU across the delete/reclaim (affinity is
closed) or a taskqueue-blocking primitive (none found). Re-rank the reclaim
inventory instead.

## NEW CAPABILITY — writable Sony filesystem directory

Probes 261-263 (2026-12-02):

- `probe261`: `open("/user/system/webkit/webbrowser/p261_<nonce>", O_CREAT|O_RDWR,
  0700)` -> fd 4; `write("AAAA")=4`; close 0; reopen 5; `read=4`;
  `out=41414141`. **The WebKit data dir is writable for regular files.**
- `probe262`: `execve()` of a file there -> **EPERM** (sandbox blocks execve),
  so the ELF loader is not reachable.
- `probe263`: `statfs()` -> **EPERM** (sandbox blocks it), so the fs type is
  not directly readable.
- `probe260`: `bind()` in that dir -> **EOPNOTSUPP (45)**, not EACCES:
  the directory is accessible but the fs does not support socket creation.
  All other jail dirs (`/system_tmp`, `/av_contents`, `/user/home`, `/tmp`,
  `/user`, `/dev/shm`, `/data`, randomized app dir, `/user/system/webkit`)
  return EACCES for bind.

Interpretation: the sandbox root is the union mount
`/mnt/sandbox/pfsmnt/<id>-app0-patch0-union/`, and the kernel contains Sony's
PFS drivers (`dpfs2_*`, `devpfs_*`, `pfs_setattr`, `dpfs2_mount_update`,
`DEVPFS_SEC_CRYPT`, ...). The writable `webbrowser` dir is almost certainly on
a Sony PFS/dpfs2 layer. That gives WebContent **write/truncate/rename/mmap
access to a custom filesystem driver** — a deterministic, non-race kernel
surface that has not been audited.

Next: audit the PFS driver's file-operation VOPs reachable from the writable
mount (write, pwrite, truncate, rename, remove, create, setattr, mmap, ioctl)
for memory-safety bugs.

## Sony PFS audit + hardware oracle — DoS/leaks, not a write

`research/subagent_pfs_audit.md` (new) + probes 265-272.

Hardware-confirmed:
- `/user/system/webkit/webbrowser` supports create/write/read/ftruncate/pwrite/
  fstat/mmap/rename/mkdir/rmdir/unlink (probe265).
- Pager lifetime is clean: read fault and write fault on an unlinked/closed
  inode both work (probe270: hole page returns zeros; probe271: write lands).
- **P0 oracle (probe272): the mount is `dpfs2`-backed.** `ftruncate(4 GiB)`
  returns 0 and `fstat` reports `st_size=0x100000000` with zero allocated
  blocks (inode 0x81c0) — the 32-bit round-up in `dpfs2_extend_file`
  (`0x80a0211d`).

Why the lane is paused:
- The 4 GiB size/blocks inconsistency means the indirect blocks were never
  allocated; any access at a high LBN hits `get_idblk_offset(0)` and the
  `blkcnt < 0x1f` KASSERT (`0x80a04aee`) — a **deterministic panic (DoS)**.
  A write at the same LBN panics for the same reason, so it is not a write
  primitive.
- `dpfs2_get_blkno`'s 32-bit `lbn` truncation/`inc` is the same panic class.
- `pfs_ioctl 0xc030916c` leaks a kernel pointer (KASLR — already have it).
- The only genuine write in the audit is `dpfs2m_readdir`'s host-response copy
  overflow, which is the mirror/shadow layer; our mount's readdir is likely
  the bounded `pfs_readdir`. Reachability unproven; the spray needs thousands
  of long-named files.

New capability to keep: a writable directory on a Sony PFS/union mount, and
`unionfs_write` forwarding to the lower (read-only) layer with no MNT_RDONLY
check (`0x80cbd170`) — a possible route to modify lower-only files if a
privileged consumer exists.

## BREAKTHROUGH — /dev/gc (AGC/GPU) is OPEN and the ring maps

probe282/283 (2026-12-02):

```
P282 uvd_dec=-1 uvd_enc=-1 uvd_bgt=-1 gc=5 dbggc=-1 a53mm=-1 a53mmsys=-1 mp3=-1
P283 fd=5|ioctl=0|out=0|mmap=0x9d0000|errno=0
```

- `open("/dev/gc", O_RDWR)` **succeeds** on retail 14.00 (fd 5). The
  `subagent_device_gates.md` static verdict ("gc open FAIL, authid 3") is
  **wrong for the retail build** (or the gate predicates differ).
- `ioctl(gc, 0x4004813e, out)` returns **0** — the ioctl gate
  (`0x80924f60` → `808116b0(cred)`) also passes.
- `mmap(0, 0x4000, RW, SHARED, gc, 0)` returns **0x9d0000** — the GC
  `d_mmap` (`0x8092e740`) mapped `*(softc+0x41148)+0x4000+offset` (the GPU
  ring window).

The GC ioctl dispatch (`0x80924f60`, cdevsw `0x824454b0`, d_open `0x8092d0a0`,
d_ioctl `0x8092e690`) has **52 commands** in group `0x81`:
`0x4004812b/35/3a/3d/3e`, `0x40088136/37`, `0x40108129`, `0x80048125/38/3c/3e/3f`,
`0x80088140`, `0x80108128`, `0x80448124`, `0x80888123`, `0xc0048112/13/14`,
`0xc0088100/01/09/11/2d/32/33`, `0xc00c810d/0e/10`, `0xc0108101/1c`,
`0xc0188109/0a/32`, `0xc020810b/0c`, `0xc0288130`, `0xc030810c/0d/19/1a/1e`,
`0xc0408120/21`, `0xc0488131`, `0xc0848119`.

This is the AGC/KMD graphics driver: GPU context create, buffer alloc/map,
command submit, fences, ring. It is the largest unaudited kernel surface in the
image and is now reachable from WebContent. Next: full command/ABI audit and a
hardware command-enumeration probe.

### GC follow-up (probe284 + static)

probe284 (read-only):
```
P284 fd=5|map=0xf88000
q0(0x4004812b)=0 q1(0x40048135)=3 q2(0x4004813a)=0 q3(0x4004813d)=0 q4(0x4004813e)=0
ring = 0x40 bytes of 0xff
```

- The mapped window is **uninitialized (0xff)**: no GPU work has been queued.
- `0x40048135` handler `0x80926524` calls a getter with selector `0x203a`; returned 3.
- `0x40088136` is an **unhandled sentinel** (falls to default), not a query.
- `0x40088137` (`0x809252ab`) returns an 8-byte value from `0x80682610` (timestamp-like).
- `0x40108129` (`0x8092658b`) is a 100-iteration wait/idle timeout loop.
- `0x80888123` (`0x8092509f`) sets `byte[softc+0x550]=1` then calls
  `0x8059a010(softc,arg)`, `0x8059a1d0`, `0x80e3cf50`, `0x80cf2190(0xa7)` —
  an init/firmware bring-up path.

### gc_open / gc_mmap semantics (from 0x8092d0a0 / 0x8092e740)

- `gc_open` **first** calls `0x8092e7b0(pid, 1)` (per-pid GC context
  create/ref), then the authid/syscore predicates. On retail all predicates
  pass, so **open already gives us a GC context**.
- `gc_mmap` requires `offset <= 0x3fff` and returns a **physical** address:
  `*paddr = *(u64*)(*(u64*)(dev+0xa8) + 0x41148) + offset + 0x4000`.
  The VM layer maps that physical page; the 0x4000 window is the raw ring page.
- The ioctl dispatch `0x80924f60` is a chain of **jump tables** (e.g. table at
  `0xffffffff819a3548`, index `cmd - 0x80048126`, 15 entries; table at
  `0xffffffff819a35f4`, index `cmd - 0xc0108102`, 0x3a entries). The real
  command set must be resolved via the tables, not a linear compare scan.

- Browser primitive is **arbitrary READ only** (`read_memory`); `write8/32/64`
  are stage-only. So the driver is fed via ioctl `copyin`, not the ring mmap.

### probe285 — GC submit reached the GPU, then WebContent died

```
P285 fd=5|p0=0/e0|p2=0/e22|ib=0x1000388020
     m0=0x2000e4000:ffffffff  m1/m2/m3=-1 (EINVAL)
```

- **P0 (`0xc0108102`, `{0,0,0}`) = 0** → the submit command is live and `gen ≤ 3` is confirmed.
- **P2 (`0xc0108102`, one NOP IB) = 0** → the IB record was accepted and committed to
  the ring (the `e22` is stale from the failed mmaps; the ioctl itself returned 0).
- Immediately after the probe the **browser process crashed to the home screen**
  (OS stayed up). This is the first GPU-submit-correlated crash: the CP tried to
  execute and faulted in our process context.
- `gc_mmap` offset 0 maps (`0x2000e4000`) but reads `0xffffffff`; offsets
  `0x1000/0x2000/0x3000` return **EINVAL** — the mmap offset is not a byte offset
  the VM accepts beyond 0, so the 16 KiB BAR slice is effectively only page 0 and
  it is dead. C2 closed.

Cause hypothesis: the stage VA `0x1000388020` is a **CPU** VA, not a GPU VA.
`FUN_80e23890`'s only caller passes `rdx = [ring_obj+0xb0]+0x54000` as the IB
address and `rsi = [ring_obj+0xa0]+0x54000` as the CPU buffer, i.e. the driver
keeps a **separate GPU VA** per buffer. So an IB must live in GPU-mapped memory
(DMEM / gbase resource), not an arbitrary user page. Alternative: `0x00000000`
is not a valid NOP for this CP.

### probe286 — C5 clearstate patch is LIVE (vmid-0 context-register write)

```
P286 fd=7|p1=0/e0|p2=0/e0|p3=0/e0|one=0x1000288010|cb=0x1000288020
```

- `0xc010812c` with `{va=0,count=0}`, `{va=&one,count=1}` (reg 0xA000=0),
  and `{va=&cb,count=1}` (reg 0xA318 = CB_COLOR0_BASE = 0x41414141) all
  returned **0**, no crash.
- Confirms the sandbox can inject arbitrary `SET_CONTEXT_REG` (0xc0016900)
  packets for context regs `0xA000+reg_idx` (reg_idx < 0x400) into the
  **global** clearstate buffer (`softc+0x28` cpu / `+0x38` gpu, 0x2000), which
  `FUN_80e23030` then submits as an IB in **vmid 0**.
- The CB_COLOR0_BASE write was inert (no draw consumed it), as predicted.
- Struct is `{u64 entry_va; u32 count; u32 pad}`; count ≤ 677 in practice.

Open question: what vmid-0 operation consumes the patched context registers and
performs a memory write (draw/clear/EOP), and can any live ioctl trigger it?

### Probe287 boot failures — likely probe286 clearstate poisoning (needs cold boot)

Two consecutive probe287 boots crashed **before round 0** (last beacon
`STAGE_READY`, or even earlier at `CAL_ADD_ENTER`), so probe287 never ran.
probe286 set global context register `CB_COLOR0_BASE (0xA318) = 0x41414141`
via `0xc010812c`; the clearstate patch is **persistent and global**, and the
WebKit page load uses the GPU compositor. A soft restart may not clear the GPU
clearstate, so the compositor can fault during page load.

Required: a TRUE cold power cycle (full shutdown + unplug ~30s) before the next
GPU probe. Also, avoid leaving invalid CB/DB base registers patched. probe287
v3 is reduced to 5 rounds (open, read orig, frame write, read back, restore).

### Exploit-boot regression (2026-12-03) — GC lane blocked on WebKit reliability

Timeline: probes 279–286 booted and ran fully. From probe287 on, the WebKit
exploit fails at its own pre-stage allocation steps (CAL_ADD, pack_read_graph,
arm_capture) *before* the POC script is fetched. Failure points vary per boot;
several take the whole console down (power cycle required).

- 1700-pair geometry is the calibrated one (`toff=0x3530`, `shift=5` on both
  success and failure); the `small` (1200) variant is uncalibrated
  (`toff=0x290`) and fails at WINNER_SCAN with a system-memory error.
- Cache/system-cache clears + cold boots helped once (reached STAGE_READY) but
  do not make it reliable.
- No probe-side fix: the failures occur before the POC script loads. The GC
  primitive (frame-open raw PM4 -> config register in vmid 0) is still the plan
  but cannot be tested until the exploit boots reliably.
- Next: one `payload.js` (clean base) baseline to determine whether the exploit
  is healthy at all in the current console state.

### 2026-12-03 — CAL_ADD failure mode takes the console down

probe289 boot (BOOT 48073): reached `PACKED_SELF_READ`, `CAL_DROP`,
`ROUNDTRIP_GATE`, then `CAL_ADD_ENTER table=0x1001a180d0` and **no
CAL_ADD_EXIT** — the `font_sets[0].add(target)` wild write faulted and took the
whole console down (power cycle required).

Contrast: the clean `payload.js` boot immediately before (BOOT 48023) got
`CAL_ADD_EXIT tableNow=0x1001a140d0`, `STAGE_READY`, captures, `POC ret=0`,
`VERDICT 81` — exploit healthy.

So the exploit's CAL_ADD is a ~coin-flip on the WebContent heap layout; a bad
roll is a console-crashing wild write, not a clean verdict. Each GC-test attempt
therefore risks the console. This is the gate on further GPU testing, not the
probe.

### 2026-12-03 — config-register read confirmed; vmid PT map

probe291: frame-open COPY_DATA `0x2985 -> 0x226e` executed (`frame=0`),
`0x226e` changed, aperture LOW read as 1 (`0x40000`).
probe292: `close=0` (frame-close works, multi-injection per boot); aperture
HIGH = 0 (aperture empty/disabled, so no simple identity window); vmid1 PT
base low = 5 (base 0).
probe293 (four reads in one boot):
```
v0=0x64de0005  v1=0x5  v2=0x64de8005  v3=0x64dec005  fr=0,0,0,0 cl=0,0,0
```
So vmid0 PT=0x64de0000, vmid1 unmapped, vmid2=0x64de8000, vmid3=0x64dec000.
vmid1 is the only PT-less slot -> matches the renderer never mapping GPU
buffers, and explains the probe285 IB fault. Next: program vmid1 PT base
(0x28ed) to vmid0's PT (0x64de0005) and verify by readback (probe294), then
consider TLB flush + IB submission.

### 2026-12-03 — CAL safety analysis + cache-clear correlation

Subagent (research/subagent_cal_safety.md):
- TABLE_OFFSET=88 is `CSSFontFace::m_clients.m_set.m_table` (WeakHashSet bucket
  array, 16B WTF metadata + 8*8B buckets = 80B, same class as 60-char spray).
- `FontFaceSet::add -> HashTable::add` reads m_table[-4..-1], probes, writes,
  may rehash/free(oldTable-16); NO validation -> wild probe/free, uncatchable.
- Read-precheck NOT viable (font path dereferences; backing not available before
  CAL). Safe primitive = victim_table, but it does not perturb the spray so CAL
  ends INCONCLUSIVE_PAGE_RELATION (safe abort, no boot).
- Success-preserving fix needs a content pre-check on T0 metadata, which needs
  the `backing` bootstrap hoisted before CAL (larger, heap-sensitive refactor).
- Upstream bmalloc commits whole 1MiB chunks, so the likely fault is metadata
  drift / wild probe, not an unmapped page.

Timeline: probes 291-294 clean (4/4), then a SAFE-MODE SYSTEM CACHE CLEAR,
then probe295 pre-stage console crashes 3/3. CAL model unchanged (toff=0x3530,
shift=5). Hypothesis: the system-cache clear reset the browser JIT/heap
baseline the exploit is calibrated against. Avoid further cache clears; let the
browser re-warm before judging CAL reliability.

### 2026-12-03 — harness fix: POC load moved after pre-pivot capture (VALIDATED)

Signature: logs died right after the POC `GET`, before `PC_PRE`/`STACK_CAPTURED`
(the POC fetch/compile/GC competed with the stack capture / carrier graph).
An early preload in `main.js` was worse (shifted the heap, CAL failed at
"trigger armed") and was reverted.

Working fix (document/en/ps5/src/native/boot.js):
- pre-pivot capture (pre0/pre1) runs with **no POC resident** -> STACK_CAPTURED;
- the POC script is loaded **after** STACK_CAPTURED, before poc_prepare;
- the round loop re-captures on **round 0 too** and adopts that fresh frame
  (`c1 = captured`); rounds 1+ still assert frame stability.

Hardware result: no browser/console crash; STAGE_READY -> STACK_CAPTURED ->
probe ran. Only bug: `POC_ROUNDS` is set by the POC script, which now loads
after `total_rounds` is computed, so it defaulted to 1 round. Fix: set
`window.POC_ROUNDS` in index.html (page config) to match the selected probe;
index.html is authoritative for the round count.

This removes one of the exploit's coin flips (POC-load-vs-capture). The CAL
wild write is still a coin flip.

### 2026-12-03 — deterministic CAL (no write) applied to arw.js

Per research/subagent_cal_safety.md §8 (validated 1043/1043 identity-clean
runs; 290/290 on the current revision), arw.js now derives the calibration
branch from the victim table's page-local 0x50 cell parity instead of writing
the fake table at T0:

- added `cal_derive_phase()` (alloc = victim_table-0x10; cell = (alloc%0x4000)/0x50;
  branch = cell&1 ? dash : string; idx = early_{dash,string}_index; fail-closed
  on alignment/range/chunk/plan-identity mismatch);
- deleted the `T0`/`add_with(0,'CAL_ADD',T0)`/string-delta/drop/CAL_POST-rescan
  block in `run_calibration`; it now calls `run_preplaced_graph(phase.idx, plan)`;
- `add_with` has no callers (wild write unreachable);
- removed the `scan_contexts('CAL_PRE')` baseline scan from the derived path
  (it existed only to validate the removed delta, and was the observed crash
  site after STRING_PRE).

New beacon `CAL_DERIVED mode=cell-parity|...` logs the prediction for audit.
This removes the CAL-write console-panic coin flip; remaining lottery is the
capture / fake-object reclaim.

### 2026-12-03 — SET_CONFIG_REG validated against the *wrong* register first

probe298 (2 rounds) captured and ran round 0 (`open /dev/gc` -> fd 7), then
died in round 1, whose only extra call was `SET_CONFIG_REG 0x226e =
0x12345678`. `0x226e`/`0x2278`/`0x2262` are the TF-ring base/size registers
(mapped by the `0x40108129` oracle), so the write corrupted the ring the
driver was using and the console hung. This is evidence the write *did* land,
but those registers must never be targeted.

Reworked probe299 targets vmid1 PT base `0x28ed` (value 5, unprogrammed, per
probe293; probe294 already wrote it without a hang) and adds a liveness
control: after SET+close it copies a *known* register (`0x2985` = 1) through
COPY_DATA, then copies `0x28ed`. Outcomes:

- `ap=0x1` + `pt=0x64de0005` -> SET commits and readback works.
- `ap=0x1` + `pt=0xff00000` -> frame path alive, SET to `0x28ed` ignored
  (`0xff00000` is the default `0x226e`, i.e. the copy had no effect on it).
- `ap=0xff00000` -> frames stop executing after a SET frame; the close does
  not reset the queue.

Also: `sendBeacon` is asynchronous and a renderer crash loses queued beacons.
`flush_beacons()` now sends `STACK_CAPTURED`/`POC_RESULT`/`POC_DONE`/
`VERDICT`/`POC`/`P298` by synchronous XHR, so the last marker before a crash
is reliable.

### 2026-12-03 — SET_CONFIG_REG is live; vmid1 PT change kills the injection engine

probe300 (SET 0x28ed=0x64de0005, read, close, copy 0x28ed) -> copy did not
execute (pt = default 0xff00000).
probe301 (same shape, SET 0x28ed = its *current* value 5) -> `before=0x5`,
`after=0x5`, all ioctls 0: frames survive a no-op SET, so the packet type is
accepted and the readback path still works.

Conclusion: the SET packet executes; the earlier frame-engine death was caused
by the *changed value*. Writing 0x64de0005 into vmid1's PT base (0x28ed) takes
effect and breaks the translations used by the injection engine afterwards, so
the PT hijack must be the last action before the IB submit. Offset encoding is
confirmed from the kernel: the builder at 0xffffffff80b647b0 does
`add $0xffffe000,%edi` then writes {0xc0016800, reg-0x2000, value}.

probe301 also proves `SET_CONFIG_REG` writes are not filtered: only a value
change on the engine's own vmid had an effect.

### 2026-12-03 — PM4 executes in the vmid-0 ring; 11-dword block limits

probe305/306: a `SET_CONFIG_REG` placed in IB1 (block dwords 0-2) executes, but the
handler forces dword 3 to `(v & 0xfffff) | 0x01000000`, which then starts a packet
and ends the buffer — so no packet after it runs. A SET at raw3 (dword 4) works
(probe301), but leaves only IB2's 4 dwords, too few for COPY_DATA (6) or
WRITE_DATA (5).

probe307 (hub-1 PT bases 0x1a72b..0x1a72e): `v0=0xff00000/0x0`, `v1=0x5/0x0`.
Registers >= 0x10000 are not reliably readable through COPY_DATA (the register
field appears to be truncated), so this read is not conclusive; hub1-vmid1 is
either `5` (same as hub0) or unreadable. All PM4-reachable config registers we
have used are < 0x10000.

Frame handler (0x8096a540 emu branch) assembles `[IB1 0-3][raw3 4-6][IB2 7-10]`
into one 11-dword buffer and submits it; the normal branch ORs `(vmid&0xf)<<24`
into the forced dwords instead. The audit's model is that this lands in the
vmid-0 ring, i.e. the kernel's GPU address space, so a WRITE_DATA to a vmid-0
VA (ring/clearstate/MQD at 0xf8000...) would be a kernel-GPU-buffer write.

### 2026-12-03 — vmid-0 VA model hardware-confirmed via CP ring base

probe309 read the CP queue descriptor through COPY_DATA:
`0x30e6 = 0xf8000440`, `0x30e7 = 0`, `0x30de = 0x244000`, `0x30e0 = 0`.
Ring VA = (0x30e6 << 8) | (0x30e7 << 40) = **0xf800044000**, exactly the audit's
§12.2 prediction for queue0's ring. The whole GPU-VA table in §12.2 is therefore
credible: clearstate 0xf80035c000, eop dst 0xf800364000, const backup
0xf800368000, MQD 0xf8004ce000.

probe308 wrote 3 dwords to 0xf800364000 with WRITE_DATA count=5
{0xc0053700, ctrl=0x80000800, addr, deadbeef, cafebabe, forced} and read back with
COPY_DATA ctrl=0x00100100 (src_sel=1 memory -> reg 0x226e). All ioctls returned 0
and P308/VERDICT arrived, then the browser died asynchronously (GPU fault). Since
the VA is now confirmed correct, the fault is in one of the two encodings, so
probe311 isolates the COPY_DATA memory-source read (read-only, ring VA).

### 2026-12-03 — COPY_DATA field map (authoritative, Linux soc15d.h)

`PACKET3_COPY_DATA` control: SRC_SEL = bits 0..3, DST_SEL = bits 8..11,
COUNT_SEL = bit 16, WR_CONFIRM = bit 20; SRC_32B_ADDR_LO = low 32 bits of the
address. Valid DST_SEL values: 0 = mem-mapped register, 2 = TC/L2, 3 = GDS,
5 = memory, 6 = mem-mapped reg DC; **1 is not valid**. amdgpu only ever emits
register -> memory (src_sel=0, dst_sel=5<<8, confirm). Hence:
- probe311 `ctrl=0x00100100` (dst_sel=1) -> CP fault -> browser died. Explains
  probe308's async crash (its COPY half), not the WRITE_DATA.
- probe312 `ctrl=0x00100001` (src_sel=1 memory -> register) -> no effect; the
  memory-source direction is not usable as a GPU memory read.

So GPU memory **read** is unavailable; GPU memory **write** (WRITE_DATA,
control 0x80000800 as the driver itself emits) is the primitive to validate.
probe313 writes NOPs to queue1's ring slack (0xf80028c000) and then does a normal
config read as a liveness check.

### 2026-12-03 — GPU memory READ works (TC/L2) and WRITE is accepted

probe314: COPY_DATA with SRC_SEL=2 (TC_L2), DST_SEL=0, WR_CONFIRM,
`ctrl=0x00100002`, source 0xf800044000 -> register 0x226e returned
**0xc0023f00** = PACKET3_INDIRECT_BUFFER, i.e. the first dword of queue0's ring.
So TC/L2 is a working GPU-memory *read* path (32 bits into a config register,
visible through 0x40108129). SRC_SEL=1 (MEMORY) is a no-op; SRC_SEL=2 works.

probe313: WRITE_DATA `{0xc0053700, ctrl=0x80000800, addr, data..}` to
0xf80028c000 returned 0, and a following config read still gave 0x64de0005, so
the packet is accepted and does not fault.

Toolkit now: PM4 exec in the vmid-0 ring, config read, config write, GPU-memory
read (TC), GPU-memory write (WRITE_DATA). Physical access then needs only the
GMC system aperture (0x2985/0x2986, currently disabled low=1/high=0, written by
FUN_80bf7c40 with 4 KiB units: transient [0,0x22000] during init).

### 2026-12-03 — frame injections are executed by the 0x40108129 READ

probe319/320: 0x2985 and 0x2986 are both **read-only** through SET_CONFIG_REG
(wrote 0 / 0x22000, readback unchanged 1 / 0), and neither write disturbs the
frame engine when a READ follows the SET. So the GMC system aperture cannot be
programmed from the ring at all.

Cross-probe pattern for the frame stream: an injection only executes when the
0x40108129 READ ioctl follows it *before* the close.
- SET, READ, CLOSE, ... -> later frames execute (probe301/319/320)
- SET/WRITE, CLOSE (no read), ... -> later frames stop executing
  (probe294/304/318), and the injection itself is lost.
probe315/316 therefore never executed their WRITE_DATA (no flush read between
write and close), so the memory-write primitive is still untested and probe321
redoes it with the flush read.

### 2026-12-03 — second register-write path exists; memory writes blocked

P323/P324/P325: WRITE_DATA with dst_sel 5 and 8, COPY_DATA reg->memory, and
RELEASE_MEM (0x49, fence/EOP) all fail to land at the proven-mapped ring VA
0xf800044000, while the TC/L2 read of the same VA works. So GPU memory *reads*
work but memory *writes* are blocked in this IB (consistent with the write path
needing the system aperture, which is disabled).

P326: SET_CONFIG_REG op 0x68 is filtered for 0x2985/0x2986, but WRITE_DATA with
dst_sel=0 (amdgpu `write_data_to_reg` shape {hdr, ctrl=0x00100000, reg, 0, value})
*does* execute: writing 0x2986=0x22000 changed the 0x2985 readback from 1 to 0,
and writing 0x2986=0 again restored it to 1. So the second register-write path
is live and can reach the GMC aperture registers.

probe327 then programs 0x2986=0x66000 (~1.7 GiB with 4 KiB units, below the ring)
and TC-reads PA 0x64de0004 (vmid0 PT page + 4) expecting the 0x00400000 fill.

### 2026-12-03 — GC lane state after probe331

CONFIRMED on retail 14.00:
- frame-open 0xc0488131 executes raw PM4 in the vmid-0 ring; the 0x40108129
  READ immediately after an injection is what flushes/executes it.
- config read: COPY_DATA reg->reg -> 0x226e -> 0x40108129 (any reg < 0x10000;
  >= 0x10000 is truncated/unreliable).
- config write: SET_CONFIG_REG (op 0x68) commits only for the active context's
  registers (0x28ed commits; 0x28ef filtered). 0x2985/0x2986 read-only via 0x68.
- GPU memory READ: COPY_DATA src_sel=2 (TC/L2) -> config register -> oracle.
  ring[0] at 0xf800044000 reads 0xc0023f00 (PACKET3_INDIRECT_BUFFER).
- vmid-0 ring VA 0xf800044000 confirmed via CP queue regs 0x30e6/0x30e7.
- WRITE_DATA dst_sel=0 (amdgpu write_data_to_reg, ctrl 0x00100000) executes and
  reaches GMC registers: writing 0x2986 changed the 0x2985 readback.

BLOCKED:
- Every GPU memory WRITE: WRITE_DATA dst_sel 1/5/8 (canonical control 0x00100500
  and the driver's 0x80000800), COPY_DATA reg->memory (0x00100500), and
  RELEASE_MEM (0x49) all fail to land at a proven-mapped VA. Consistent with a
  write path gated by the system aperture.
- System aperture: 0x68 is filtered; WRITE_DATA dst_sel=0 reaches 0x2986 but
  enabling the window (0x22000 or 0x66000) stalls frame injection (the ring
  stops being fetched), so it cannot be used for a follow-up access.
- 0xc008811b does not leak a PA to userland (returns 0; DMAP alias stays in
  ctx+0x180 and is built from KASLR globals 0xffffffff83d89294/98).
- probe331: TC read of 0xf80024c800 (static "queue1 ring") crashed the console,
  so the static VA table beyond 0xf800044000 is NOT reliable. Only the probe309
  ring VA is confirmed; do not read static VAs without confirmation.

Next surfaces (not CP writes): ACM gbase_map/sceAcvHwStartWave to obtain a
mapped GPU VA we control; 0xc0408121 resource create; 0xc010812c clearstate
patch (context-register writes only); or a hardware-confirmed VA readback of the
static table before any further memory probe.

### 2026-12-03 — reachable device surface (getdirentries) and lane closures

/dev is a whitelist that *lists* 77 nodes but denies open per device. Reachability
tested: /dev/gc opens (fd 5); /dev/acm, /dev/sshot, /dev/sshot0, /dev/dbggc,
/dev/uvd_dec/enc, /dev/fttrm, /dev/ajm, /dev/rng -> ENOENT; /dev/dmem0,1,2 open
(5,8,9); /dev/gic (10), /dev/dce (11), /dev/sce_zlib (12) open.

- ACM: /dev/acm cdevsw 0xffffffff81d28b90, d_open 0x807e4b90, d_ioctl 0x807e4f40.
  Only four ioctls (0xc030ab00..03, ping 0xc030ab63); none reaches gbase_map.
  The mapping happens in open -> acmInterfaceOpen -> sceAcvHwStartWave, which maps
  kernel PAs at hard-coded VAs (0x7ff000000, 0x7ff400000/0x7ff600000) and whose
  descriptor filler (acmInterface_ApplicationLaunch) has no caller in the image.
  Not reachable and not useful.
- sshot (user-page -> vmid 0 mapping): node hidden; not reachable.
- dmem0/1/2: open works, mmap_dmem(628) = EPERM, GC 0xc0288011 on /dev/gc =
  EINVAL. Per research/subagent_device_gates.md, 0xc0288011 must be issued on
  the dmem fd and returns the DMEM address (0x2000428000 class), but installs no
  PTE; mapping commands (0xc030801e, 0xc0208024) need cap62 or proc[0x588]&0x10.
  So dmem is alloc-only for us.
- Newly open, not yet audited: /dev/gic, /dev/dce, /dev/sce_zlib.

GC lane remains the only one with a working primitive set (PM4 exec, config
read/write, GPU memory read), but every memory-write path is gated and the
system aperture cannot be enabled without stalling the ring.

### 2026-12-03 — mp3 is app-category gated; wear the remaining nodes

probe341: open("/dev/mp3") EPERM for both O_RDWR and O_RDONLY; control
open("/dev/mp4") ENOENT. So /dev/mp3 exists (listed, not hidden) but its open
gate rejects WebContent - the DAT_83e2f020 global plus app-category check
(cap62 || category in {0x2000100, 0x10000xxxx}). The per-process app category is
launch metadata, not a settable credential, so the mp3 heap overflow
(0xc010b402) and PA leak (0xc020b40d) are out of reach from WebContent.

Reachable-and-clean: /dev/dce (0x80208218 etc., fixed-size copyin/out),
/dev/gic (fixed 0x470 copyin/out). Reachable with one open question:
/dev/sce_zlib - open has no credential test, ioctls pin user pages for a DMA
engine (0xc0185a03 / 0xc0305a01), job lookup 0xc0305a02 is safe. The only
possible defect is a stale-page DMA if the page hold is dropped before the HW
job completes.

### 2026-12-03 — write-primitive hunt: hard results

CP memory writes are conclusively blocked for our queue: WRITE_DATA dst_sel
1/5/8 x engine_sel 0/1/2, count 3/5, the kernel's own control 0x80000800, cold
ring pages, COPY_DATA reg->mem, RELEASE_MEM, with the [FRAME,CLOSE]+READ
execution model proven by probe345. probe348 (kernel-template encoding,
dst_sel=8, count=3, cold ring+0x100000) -> before=0, after=0.

Fresh re-audit (subagent) of the command set:
- 0xc010812c clearstate patch: NOT an overflow (length math matches exactly);
  dest fixed softc+0x28, vmid0. Context regs 0xa000..0xa3ff are draw-consumed.
- frame data[0x44] IB path: user addr/size but vmid hard-coded 1 -> faults today;
  becomes a long-IB executor only after 0x28ed := vmid0 PT, which kills injection.
- 0xc010811c: user-value write with user-influenced offset, but into BAR2
  (softc+0x41158) fixed indices 0x100..0x2f8 / 0x4100..0x42f8.
- 0x80108128 (correct TF ioctl; 0x80048128 was a typo): set=0, base reads back
  0xf8001440, but neither a config read nor a fenced 0xc010812c submission
  deposited anything at the base -> the TF ring is CPU-programmed tracing state,
  not a GPU write target.

Remaining write engine: the render backend (CB clear), design in progress.

### 2026-12-03 — lane sweep complete (reachable surface, evidence-based)

| lane | state | evidence |
|---|---|---|
| /dev/gc PM4 exec | WORKS | frame-open 0xc0488131, [FRAME,CLOSE]+READ executes |
| gc config read/write | WORKS | COPY_DATA->0x226e->0x40108129; SET_CONFIG_REG active ctx |
| gc GPU mem read | WORKS | TC/L2 COPY_DATA; ring[0]=0xc0023f00 |
| gc GPU mem write | BLOCKED | WRITE_DATA dst 1/5/8 x eng 0/1/2 x count 3/5, kernel ctrl 0x80000800, COPY_DATA reg->mem, RELEASE_MEM, DMA_DATA fill: all fail on proven-mapped cold pages |
| gc system aperture | NOT IDENTITY | writable via WRITE_DATA dst_sel=0; HIGH=0x22000 and 0x64e00 both fault the reader |
| /dev/dmem0-2 | ALLOC-ONLY | open OK; mmap_dmem EPERM; 0xc030801e cap-gated; alloc EAGAIN |
| /dev/mp3 | CATEGORY-GATED | open EPERM (mp4 control ENOENT); heap overflow + PA leak unreachable |
| /dev/acm | UNREACHABLE + DEAD | node hidden; mapping only in d_open -> sceAcvHwStartWave, kernel PAs, dead launcher |
| /dev/sshot | HIDDEN | user-page->vmid0 mapping unreachable |
| /dev/sce_zlib | DMEM-ONLY, HOLD CORRECT | 0xc0305a01/0xc0185a03 require vm_object [0xa2]&1; munmap waits on wire; no early release |
| /dev/dce, /dev/gic | CLEAN | fixed-size copyin/copyout |
| TF ring 0x80108128 | NO GPU WRITE | base programmable (set=0, reads back), but no deposit on read or fenced submission |
| CB clear | NEEDS A VS | no VS bound in vmid0; PGM_LO_VS=0 would fetch ISA at VA 0 and fault |

Reachable-surface conclusion: on 14.00 from WebContent, the GC gives read + config but no
memory write, and every other open device is clean or gated. The blocking mechanisms are
(a) system-memory writes gated for the CP/DMA engines in this context, (b) the aperture not
being an identity window, (c) missing cap62 for dmem mapping, (d) app-category for mp3.

### 2026-12-03 — GPU MEMORY WRITE WORKS: WRITE_DATA dst_sel=2 (TC/L2)

probe355 (single boot, no crash):
  r2987 (GCMC_VM_MX_L1_TLB_CNTL) = 0x1d59, SYSTEM_ACCESS_MODE=3 (read/write)
  WRITE_DATA {0xc0033700, ctrl=0x00000200, addr=0xf800144000, 0xdeadbeef}
    -> TC/L2 readback = 0xdeadbeef, fault status 0x284c = 0
The wall was the SELECTOR, not a permission: dst_sel=2 (TC/L2) is the symmetric
write for the working TC/L2 read. dst_sel=8 (0x80000800) is undefined; 0x80000800
was a mis-identified software flag. engine_sel 0, no WR_CONFIRM.

Toolkit now: GPU memory READ + WRITE in the vmid-0 space, plus config R/W and PM4
execution. probe356 re-verifies with two addresses/values.

### 2026-12-03 — MILESTONE: GPU memory read+write on 14.00 from WebContent

probe355/356: WRITE_DATA with **dst_sel=2 (TC/L2)** lands on cache-cold mapped
VAs and reads back exactly:
  {0xc0033700, ctrl=0x00000200, addr, value}  (engine 0, no WR_CONFIRM)
  A=0x11223344 @ 0xf800145000, B=0x55667788 @ 0xf800146000, both verified.
Key correction: dst_sel=8 (0x80000800) is undefined; 0x80000800 was a
mis-identified software flag. The working write is the symmetric twin of the
working TC/L2 read. GCMC_VM_MX_L1_TLB_CNTL (0x2987) = 0x1d59, SYSTEM_ACCESS_MODE=3,
fault status 0x284c = 0.

Toolkit now: PM4 exec + config read/write + GPU memory READ/WRITE in vmid-0 space.

Physical/CPU bridge attempts (all closed):
- system aperture 0x2985/0x2986: writable via WRITE_DATA dst_sel=0, but enabling
  faults readers (HIGH 0x22000 and 0x64e00) -> not an identity window.
- default/fallback aperture: 0x296c/0x296d = 0x64ddc000, fcntl 0x2ffffffc
  (redirect bits set), but writing 0x296c stalls the queue, and a faulting TC
  read of an unmapped VA (0xdeadb004) faults (browser crash) instead of
  redirecting -> the redirect does not cover our accesses.

Open avenues from GPU R/W: (a) find a VA mapping the vmid-0 page-table page so we
can write PTEs (then physical R/W); (b) GPU-buffer UAF: spoof a fence in the
writeback page so the driver frees a still-PT-mapped buffer, then keep writing
through the stale mapping into a reallocated kernel object; (c) corrupt the MQD /
queue structures the driver later consumes.

## 2026-12-03 — EVFILT -15 UAF confirmed; the reclaim is the last step

### The bug and the reachable trigger

- 14.00 detach `0x8051f8c0` frees the `malloc(0x68)` hook and the knote with no
  `taskqueue_cancel`/`taskqueue_drain`; 14.20 adds the retry loop that waits for
  the in-flight expiry state.
- The `EV_DELETE` trigger has a sub-microsecond enqueue-to-task window
  (probe104-107). The reachable trigger is `close(kq)`:
  arm K `EV_ADD|EV_ONESHOT` filter -15 timers, `close(kq)` in the same ROP
  chain, then reclaim.
- Filter -15 timespec is a **128-bit fixed point** `{u64 sec, u64 frac}` with
  `frac = 2^64 * seconds` (not `{sec,nsec}`). `0x8051f790` clamps
  `sec==0 && frac < 2^64/10000` (a 100 us floor). `sony_timer_schedule`
  `0x80cecc50` adds it to a 128-bit current time.
- Fire-time alignment: `delay_i = BASE + (K-1-i)*a`, with `a` measured around
  the arm by `clock_gettime`. The 64/64 boots used K=1200 and a=1681-1897.
  probe371/372: poll 5 then 59 (64/64 reclaimed knotes); a third poll stalled
  the pivot (corruption side effect).
- Worker order (`taskqueue_run_locked` 0x806f3860): STAILQ dequeue
  (`task = hook+0x48`) -> `ta_pending` (hook+0x50) -> `ta_func` (hook+0x58) ->
  `ta_context` (hook+0x60) -> `call`. CFI is **enforced** (the reporter ends in
  `ud2`). The in-set thunk `0x80472868` jumps to `0x80e30f60`
  (`mov dword [rdi], esi; ret`), and `esi` is the zero-extended 16-bit
  `ta_pending`; `ta_context` is `rdi`. `0x80472120` is the legitimate timer
  thunk.

### Reclaim facts (hardware + static)

- The hook is `malloc(0x68=104)` -> **zone 128**. Real zone boundaries are
  `zone-2`: 128 accepts requests ~63..126; a request of exactly 128 goes to
  zone 256. 104/112/120 are correct; 128-byte bind/`IP_MSFILTER` sprays were
  zone 256 and could never land.
- `bind` namelen 104-120: `getsockaddr` does `malloc(namelen)+copyin`, then
  `in_bind` rejects; transient, but the bytes persist after free.
- A 7-iovec `sendmsg` array is `malloc(112)` in zone 128. The main-thread
  sendmsg honours `SO_SNDTIMEO`; a raw helper-thread sendmsg blocks
  indefinitely, which makes it a persistent holder.
- `thr_new` rejects `stack_size=0x200`; **0x400 works** (probe392 marker
  `0x4142`, armC=0). The original thread probes (394-403) created no threads at
  all and their zeros were meaningless.
- `kevent` GET with a NULL timeout blocks when there are no active events; use
  a zero `timespec` pointer for a non-blocking poll.
- Per-process thread budget around 8: 7 holders + 1 diagnostic, diagnostic
  created first.

### Crossroads closed since the GPU milestone

- `fork` / mp3 / dmem-map: all gated by the same **cap bit 62**
  (`(caps >> 62) & 1`, `0x80810f20`). fork returns EPERM; mp3 open EPERM.
- Sockets: hardened. SA-19:02.fd and SA-19:17.fd fixes are present; the only
  reachable defect is an empty-SCM_RIGHTS NULL-page write (panic/DoS). The
  AF_UNIX `UNP_CONNECTING` connect race is code-real but needs a bound listener;
  every bind/connect is sandbox-denied.
- `_umtx_op` op 25 is `_usem2` wake, not `UMTX_OP_SHM`; the `umtx_shm`
  registry write side is absent from the image, so CVE-2024-43102 is
  unreachable by construction. Op 26 is ENOSYS.
- AIO/Sony tables, netcontrol, blockpool, free_stack, PFS, mp3: closed or
  DoS-only as recorded earlier.
- GC: GPU memory R/W only; the system/fallback apertures are not identity
  windows and no reachable VA maps the vmid-0 page tables.

### Reclaim attempts (probes 373-411) and what they taught

- 128-byte bind/`IP_MSFILTER` missed because of the zone-2 boundary; 104/112/120
  are the right size but transient or one-at-a-time.
- The knote oracle is confounded by allocator order: `armD` must reuse the
  burst's freed knotes for an event, so `pollD=0` can mean "no backlog" or
  "reclaimed the wrong end". It is not a clean measure of the hook free list.
- A main-thread `armC -> close -> armD` completes (probe372/377) but hung when
  followed by `sendmsg`/binds (386/387/391). The helper context completes but
  produced `pollD=0` (405/406).
- `a` sweep: K 700-1200, multipliers 0.4 / 0.7 / 1.0 / 2.5 -> `pollD=0` in the
  current regime. Stop blind sweeps; the measured arm cost has drifted upward.
- Userland OOM at round 0 after many boots = stale helper threads surviving a
  page reload. A hard power cycle fixes it; the 617-byte base payload then boots
  cleanly.

### Next actions

1. Order-independent persistent zone-128 spray. `aio_submit_cmd` (syscall 669,
  `0x805ba970`) count=3 allocates a persistent 120-byte descriptor array; verify
  the app-ctx gate and the qe/reqhdr side allocations before building. Fallback:
  the next-existing persistent user-controlled zone-128 allocation.
2. On a landed chunk, use the non-fatal oracle: write 128 to
  `maxfilesperproc` (`0xffffffff83b60428 + slide`), then `poll(129)` must return
  EINVAL while `poll(128)` returns 0. That proves `write32` from the UAF; then
  target a gate/cred field with the same thunk.
3. If the reclaim stays out of reach, pursue the GC CPU bridge (map the vmid-0
  page-table page, or a GPU-buffer UAF via a spoofed fence) as the alternative.
4. Keep the RTM leak for the slide. A hardcoded `0x5e220000` is a test
   fallback only; a wrong slide fails CFI and panics with
   `cfi_check_fail callee=...`, which leaks the real slide.

## 2026-12-03 — AIO `aio_submit_cmd` is the persistent zone-128 spray

Static audit verdict (`aio_submit_cmd`, syscall 669, handler `0x805ba970`):

- **Gate:** `0x80c06530` returns the appid and a context; a missing app ctx or
  `appid >= 0x1000000` selects the global context `0x8370f8c8`, it does **not**
  fail. The accepting path has no cap/authid/category check. Hardware probe134
  already confirmed `aio_submit_cmd` returns 0 from uid-1 WebContent.
- **Descriptor array:** `malloc(count*0x28, M_WAITOK|M_ZERO)`; count=3 gives
  120 bytes -> **zone 128**. `copyin(desc, arr, count*0x28)` overwrites all 120
  bytes, and the parser only reads them. The array pointer is stored in the AIO
  object at +0x20 and lives for the object lifetime (freed by
  `aio_multi_delete`, not on submit).
- **Side allocations:** single mode adds a `0x58` reqhdr (zone 128); **batch
  mode `cmd=0x1001`** uses a `count*0x58=0x108` reqhdr (zone 512), leaving the
  descriptor as the first zone-128 allocation. Each call still allocates
  `count` `0x58` qe objects (zone 128, M_ZERO), so bulk-free-then-spray puts
  zeroed ta_func on hooks (panic). Safe pattern: free one hook, submit
  immediately (descriptor takes it; qe take fresh slots), or interleave
  fillers.
- **Descriptor mapping for the UAF hook (count=3, cmd=0x1001, mode=1):**
  `+0x48 = 0` (ta_link.next), `+0x50 = value` (ta_pending u16),
  `+0x58 = 0x80472868+slide` (write32 thunk), `+0x60 = target` (ta_context);
  the three fds are -1. Each reclaimed hook = one independent 32-bit write;
  no ROP chain is needed.
- **FreeBSD `aio_read`/`aio_write` (255/256)** are `cap_check(0x2ab)`-gated and
  use a dedicated kaiocb UMA zone, not zone 128. Not usable.

probe412 is the single-shot test: 1024 past-deadline decoys keep the worker
busy, one victim timer is armed last, `close(kqVictim)` frees its hook, and
`aio_submit_cmd(0x1001, desc, 3, 1, out)` reclaims it. A landed write makes
`poll(129)` return EINVAL (maxfilesperproc=128).

### AIO reclaim runtime results (probes 412-418)

- `aio_submit_cmd` returns 0 and is reachable; the descriptor path works.
- probe412/413/414/415 (decoys + single victim + sleep + close + aio): all
  `aio=0`, `post129=0`. probe415 pre-initialised the AIO context first (so the
  descriptor is the first zone-128 alloc) — still 0.
- probe416 added a 200 us sleep after arming the victim so its callout fires
  before close — still 0.
- probe417 (delete the AIO, use the knote oracle instead) proved the single
  victim task did **not** survive: `pollD=0`. So the single-victim close timing
  was the confounder for 412-416, not the descriptor.
- probe418 (decoys + ticklers + victim + 200 us + EV_DELETE + aio): `evDel=0`,
  `aio=0`, `post129=0`. Only one hook is freed, so the qe are safe, but the
  write still missed.

Open question now: whether an adjacent `free` (EV_DELETE/detach) and `malloc`
(aio descriptor) actually return the same zone-128 chunk, or whether the UMA
per-CPU magazine / CPU migration / deferred free breaks the LIFO assumption.
This is an allocator question, not a timing knob.
