# Kernel reclaim inventory — PS5 14.00

Status: generated from the 2026-12-02 Ghidra decompile of `dump/kernel_1400/kernel_1400.elf` (3,479 reachable functions), `dump/sysent_1400.csv`, and the existing lifetime/UAF audits. Local-only; nothing here is committed or published.

**This is a candidate inventory, not proof.** Each row still needs the decomp line and, where relevant, a hardware check.

## How to use it

- `research/reclaim_inventory.csv` — flat table for filters/pivots.
- `research/reclaim_inventory.json` — same rows with notes/evidence.
- Query by **kmem zone**: `python3 tools/reclaim_query.py --zone 128` (use the zone, not the request size; `--size 0x58` means the request size).
- Query by syscall: `--syscall bind`; by overlap: `--overlap aio`.
- A row is only useful as a reclaim if `user_control` is yes/partial, `persistent` is object-lifetime/until-close/unlink, and the allocation size matches the freed object's zone/bucket.

## Summary

- Candidate rows: **81** (67 real/partial, 14 false positives, 0 unresolved).
- User-reclaimable **kmem zones** found: **zone 16, zone 32, zone 64, zone 128, zone 256, zone 512, zone 1024, zone 2048, zone 4096, zone 8192, zone 16384, zone 32768, zone 65536**.
- Known reclaims from prior reports: **78**.

## Key findings

1. **The asymmetry is real: ungated allocations are transient, persistent ones are gated.** Every ungated user-controlled allocation we can reach is freed inside its syscall (or held only by blocking it). The persistent ones are `cap_check(0x2ab)` (mount/unmount), cred bit 62/authid (mdbg/budget/apr_ctrl), devkit boot mode (workspace/utrace), or only 0x20 name buffers (evf/osem/namedobj).
2. **The real malloc zones are powers of two, and the boundaries are `zone-2`.** 16/32/64/128/256/512/1024/2048/… accept requests 0–14/15–30/31–62/63–126/127–254/255–510/511–1022/1023–2046/… . **Exact powers of two move up one zone** (0x20→64, 0x40→128, 0x80→256, 0x100→512, 0x400→2048).
3. **This is a major correction to the previous reclaim reasoning.** AIO `qe`/`reqhdr` (0x58), evf (0x58), osem (0x60), budget (0x48) and the EVFILT -15 hook (0x68) all live in **zone 128 (requests 63–126)**. A **128-byte IP_MSFILTER / bind payload lands in zone 256**, not zone 128. The earlier 128-byte reclaim attempts could never land in the hook/qe zone — the EVFILT and Prolapse reclaim tests were confounded by the wrong size class. Use **120 bytes** (or 96/112) for zone 128.
4. **Zone-128 sprays that work:** `bind`/`connectat` namelen 63–126; `readv`/`writev`/`sendmsg`/`recvmsg` iovcnt 4–7 (64/80/96/112); `apr_resolve` count 8–15 (appid-gated); **`aio_submit_cmd` count=2 (80) or count=3 (120) — persistent, object-lifetime**; IPv6 option 120 (EPERM). `ioctl` and `poll` **cannot** hit zone 128 (heap minimums 129 and 264 → zone 256/512).
5. **Transient is not automatically useless.** FreeBSD does not zero on free; a spray that allocates, copies, and frees still leaves attacker bytes in the freed slot. A blocking `connect`/`poll`/`recvmsg`/`ioctl` can hold the buffer live across the UAF window.
6. **What is still missing:** a *persistent* zone-128 object that is ungated. `aio_submit_cmd` count=2/3 is the closest (persistent and reachable, app-ctx checks only); it should be tested as the qe/hook reclaim before concluding those lanes are dead.

## How a reclaim works (read this first)

There are two different questions and they are often conflated:

1. **Content control.** A user-controlled allocation that lands in the freed object's slot leaves attacker bytes there. FreeBSD `malloc`/UMA do not zero on free, so even a *transient* buffer is useful: allocate, copyin, free, and the stale pointer reads your bytes as long as nothing reuses the chunk first. This is the common UAF-reclaim shape.
2. **Liveness across the window.** A persistent allocation (object lifetime / until close) is more reliable when the UAF use happens later or on another thread, because the chunk cannot be reused underneath it.

A transient spray can also be *held open* by blocking in the syscall after its copyin (`connect` to a blackhole, `poll`, blocking `recvmsg`/`sendmsg`, a blocking driver `ioctl`). That converts it into a window-holding spray without needing a persistent object. The `persistent` column is therefore a hint, not a verdict.

## Best current primitives (curated, verified against decomp)

| syscall | request range | kmem zone(s) | persistence | gate | note |
|---|---|---|---|---|---|
| `bind` / `bindat` / `connect` / `connectat` | 2..0xff | 16..256; **63..126 → zone 128**, 127..254 → 256 | transient | none for AF_INET (AF_UNIX path blocked) | `getsockaddr` mallocs `namelen` then `copyin`s the sockaddr; freed after the protocol call. A **120-byte** namelen is the zone-128 spray. |
| `readv`/`writev`/`preadv`/`pwritev`/`sendmsg`/`recvmsg` | iovcnt*16 (`copyiniov`) or iovcnt*16+0x30 | 16..0x4000; iovcnt 4–7 (64/80/96/112) → **zone 128** | transient | `iovcnt <= 0x400` only | iovcnt 6 = 96 bytes (zone 128); iovcnt 8 = 128 → zone 256. |
| `ioctl` | `_IOC_SIZE` 0x81..0x1fff | **256 and above** (≤0x80 uses a stack buffer; 129–254 → zone 256) | transient | none | Best arbitrary-size spray, but **cannot hit zone 128**. |
| `poll` / `ppoll` | nfds*8 | **512 and above** (heap only nfds ≥ 0x21; 33 → 264 → zone 512) | transient | nfds ≤ 0x400 | Cannot hit zone 128; useful for zone 512/2048. |
| `apr_resolve` | count*8, count ≤0x400 | 16..0x2000; count 8–15 → **zone 128** | transient | appid <= 0xfff or == 0x10300 | Exact zone-128 spray, but the appid gate likely rejects a normal WebContent app. |
| `aio_submit_cmd` | count*0x28, count <0x81 | count 2=80, 3=120 → **zone 128**; 4=160 → 256; 8=320 → 512 | object-lifetime | app ctx/appid checks | **Persistent zone-128 spray**; the best candidate for qe/hook reclaim. |
| `evf_create` / `osem_create` / `namedobj_create` | 0x20 | zone 64 (31–62) | object-lifetime / until-close | flags/name checks only | Persistent 0x1f-char name. |
| `kqueueex` | 0x128 | zone 512 (255–510) | until-close | none | Persistent; allocates the kqueue object itself. |
| `open` / `openintr` | path ≤0x404 | zone 2048 (1023–2046) | until-close | none | Persistent path buffer in the file object; no known zone-2048 UAF object yet. |

## Reclaim recipes by target (fast lookup)

Use these with a real UAF object size. Pick the smallest ungated primitive; prefer a persistent one, otherwise hold a transient one open.

| target | request / kmem zone | reclaim primitives (verified) |
|---|---|---|
| AIO `qe`/`reqhdr`, evf, osem, budget, EVFILT -15 hook | 63–126 → **zone 128** | `bind`/`connectat` namelen 63–126 (e.g. 120); `readv`/`writev`/`sendmsg`/`recvmsg` iovcnt 4–7 (64/80/96/112); `apr_resolve` count 8–15 (appid-gated); **`aio_submit_cmd` count=2 (80) or 3 (120), persistent**; IPv6 option 120 (EPERM); `mount` 0x58 (cap). **A 128-byte IP_MSFILTER/bind is zone 256 and does not reclaim these.** |
| kqueue object | 0x128 (296) → **zone 512** | `kqueueex` itself (0x128, until close); `aio_submit_cmd` count=8 (320); `ioctl` request 255–510; `poll` nfds 32–63 |
| evf/osem/namedobj name | 0x20 (32) → **zone 64** | `evf_create`, `osem_create`, `namedobj_create` (persistent, 0x1f chars) |
| namedobj record | 0x18 (24) → **zone 32** | `namedobj_create` (persistent; no user copy into +0x10) |
| path/name buffers | 0x400 (1024) → **zone 2048** | `shm_open`/`shm_unlink`/`physhm_*`/`ksem_*` names (prefix-gated); `open` (0x500 persistent); `symlink`/`readlink` (UMA namei, not malloc) |
| ip6_pktopts / mdbg ctx | 0xd0 (208) → **zone 256** | IPv6 option SET is EPERM; mdbg is cred-bit-62 gated |

## Next experiments (in priority order)

1. **Re-test the EVFILT -15 reclaim with a 120-byte payload.** Prior attempts used 128-byte `IP_MSFILTER`/`bind`, which is zone 256; the hook is zone 128. Keep the timing/sweep logic, change the payload to `bind(namelen=120)` or a 120-byte IPv6 option, and re-run the deadbeef canary.
2. **Re-test AIO `qe` reclaim with a 120-byte payload.** Same confound: `qe` is 0x58 (zone 128); 128-byte sprays are zone 256. Use bind/iov/aio_submit count=3.
3. **Validate `aio_submit_cmd` count=3 as a persistent zone-128 spray.** It is object-lifetime and reachable; if a freed `qe`/hook slot can be held by the AIO descriptor array, this is the deterministic reclaim the lanes lacked.
4. **Use zone 256/512 primitives where appropriate:** `ioctl` (zone 256+), `poll` (zone 512+), `kqueueex` (zone 512), `open` (zone 2048). Do not use them for zone-128 targets.
5. **Confirm the zone table on retail.** The dump is pre-release `r229834`; the `zone-2` boundary is the single most load-bearing static fact here.

## Reclaim candidates

| syscalls | alloc | size | kmem zone(s) | copy | max | persistence | gates | overlap | conf | site |
|---|---|---|---|---|---|---|---|---|---|---|
| mdbg_service | malloc | uVar4 = min(user u64 at local_40, 0x4000) | z16,32,64,128,256,512,1024,2048,4096,8192,16384,32768 | copyin(uVar4) | 0x4000 | transient/transient | cred bit 62 via 0xffffffff80810f20 at 80b6e4c0:19; copyin of | user-controlled size up to 0x4000: can hit 0x128 kqueue (320 | high | ffffffff80b6e4c0:37 |
| bindat | malloc | uVar5 = (int)uap.namelen | z16,32,64,128,256,512 | copyin(uVar5) | 0xff | transient/transient | namelen < 0x100 and > 1 (807390b0:16); AF_UNIX bind is sandb | 0x58 AIO qe / evf / osem (96) when namelen 0x51..0x60; 0x68  | high | ffffffff807390b0:18 |
| cpuset_setaffinity | malloc | *(long *)(param_2 + 6) = setsize, 8..0x10 | z16,32 | copyin(uVar2 = *(long *)(param_2 + 6)) | 0x10 (80a4c640:29 rejects setsize outside [8,0x10]: len-0x11 >= -9 && < -1) | transient/transient | setsize 8..0x10 (:29); first mask byte <= 0xff (:59) and all | 16-byte bucket only; low value (no known 16-byte UAF object) | high | ffffffff80a4c640:30 |
| kenv | malloc | uVar8 = min(uap[3], 0x81) | z32,64,128,256 | copyinstr(uVar8) | 0x80 | transient/transient | what==1 (KENV_SET) only; cap_check(0x78) at 80685cb0:88; len | 0x80 IP_MSFILTER (when len>=0x7f); 0x58 AIO qe / evf (when l | high | ffffffff80685cb0:112 |
| mount (21) | malloc | 0x10 | z32 | copyinstr(0x10) | 0xf + NUL | transient/transient | cap_check(0x2ab) at line 16; WebContent does not hold 0x2ab  | 0x10 bucket; transient, so no later-use reclaim | high | ffffffff807e74d0:24 |
| sendmsg, sendto | malloc | uVar6 = (uint)uap->msg_namelen | z16,32,64,128,256,512 | copyin(uVar6) | 0xff | transient/transient | msg_namelen <= 0xff (8073a500:42) and >= 2 (line 47); msg_na | 0x58 AIO qe / evf / osem (96) when namelen 0x51..0x60; 0x68  | high | ffffffff8073a500:48 |
| ? | malloc | 0xb | z16,256 | copyinstr(0xb) | 0xb incl NUL (10 chars); :74 rejects local_48 > 0xb | object-lifetime/persistent | cap_check(0x2ab) at 80b03820:29; ioctl cmd 0xc0489f64 only ( | 0x10 malloc bucket (no known UAF object; sockets are a 0x568 | medium | ffffffff80b03820:68 |
| apr_ctrl (704) | malloc | 0x20 | z64 | copyinstr(0x20) | 0x1f + NUL | transient/transient | param_5!=0 && param_4==0 -> EINVAL (line 13); reached throug | namedobj name malloc(0x20) bucket 0x20 (freed by namedobj_de | medium | ffffffff8084f190:18 |
| apr_ctrl | malloc | 0x20 | z64 | copyinstr(0x20) | 0x20 incl NUL (0x1f chars) | object-lifetime/persistent | apr_ctrl appmgr ctx gating (proc+0x578 / appid <0x1000\|0x103 | 0x20 bucket: evf/osem/namedobj name buffers (all malloc(0x20 | medium | ffffffff8084f390:166 |
| apr_ctrl | malloc | 0x20 | z64 | copyinstr(0x20) | 0x1f (copyinstr maxlen 0x20 including NUL) | transient/transient | cred bit 62 via 0xffffffff80810f20 at caller 0xffffffff8084d | 0x20 bucket; no known freed kernel object at 0x20 | high | ffffffff808538c0:13 |
| budget_create (568) | malloc | 0x20 | z64 | copyinstr(0x20) | 0x20 including NUL | object-lifetime/persistent | FUN_ffffffff80810f20 cred+0x60 bit62 at line 19 -> ENOSYS (0 | malloc bucket 0x20 (32); evf/osem name buffer (0x20) | high | ffffffff807af590:28 |
| evf_create | malloc | 0x20 | z64 | copyinstr(0x20) | 0x20 incl NUL (0x1f chars) | until-close/persistent | flags mask: (flags & 0xfffffecc)==0 and (flags&3)!=3 (:21);  | osem name malloc(0x20), namedobj name malloc(0x20); namedobj | high | ffffffff80dd80a0:31 |
| namedobj_create | malloc | 0x20 | z64 | copyinstr(0x20) | 0x20 incl NUL (0x1f chars) | object-lifetime/persistent | name pointer != 0 (:19); type = (u32)subtype \| 0x1000 (:40), | evf name malloc(0x20) and osem name malloc(0x20); namedobj r | high | ffffffff80cec8b0:25 |
| osem_create (549) | malloc | 0x20 | z64 | copyinstr(0x20) | 0x20 including NUL | until-close/persistent | flags validation at line 20: (uVar7 & 0xfffffefc)==0 and (uV | malloc bucket 0x20 (32); evf/osem name buffer (0x20) | high | ffffffff80e3e930:27 |
| aio_submit_cmd (669) | malloc | param_4 * 0x28 (local_d0 = async count, valid <0x81) | z64,128,256,512 | copyin(param_4 * 0x28) | 0x1400 (0x80 * 0x28) | object-lifetime/persistent | aio_submit_cmd app ctx 80c06530, appid < 0x1000000; param_2  | count=8 -> 0x140 bucket 0x140, same class as a 0x128 kqueue  | high | ffffffff805ba970:99 |
| mdbg_service (cmd 0x1e) | malloc | 0x40 | z16,128 | copyin(0x40) | 0x40 | until-close/persistent | same cmd 0x1e prerequisites as the 0x480 buffer (0x18 header | malloc bucket 0x40 (64) | high | ffffffff80eca4a0:780 |
| readv, writev, preadv, pwritev, sendfile, nmount | malloc | (ulong)(param_2 << 4) + 0x30, param_2 = iovcnt < 0x401 | z32,64,128,256,512,1024,2048,4096,8192,16384,32768 | copyin(param_2 << 4) | 0x4000 (1024 iovecs * 16) | transient/transient | iovcnt < 0x401 (80990020:15) | user-controlled size, so any bucket up to 0x5000: 0x128 kque | high | ffffffff80990020:16 |
| mdbg_service (cmd 0xa, subcmd 5/6) | malloc | 0x58 | z128,2048 | none(n/a (scalar field stores)) | 0x3c user header -> fields, no bulk copy | object-lifetime/persistent | cmd 0xa subcmd 5/6; cmd 0xa gated by td+0x529/cred bit62 | AIO queue entry (0x58); evf/osem object (0x58) | medium | ffffffff80eca4a0:1223 |
| mount | malloc | param_4 + 8 (callers pass 0x58 / 0x40 / 0x400 -> 0x60 / 0x48 / 0x408) | z128,2048 | copyinstr(param_4) | 0x58 on the sys_mount path (807e74d0:41); 0x400 on the cd9660 vfsop path (808625a0) | object-lifetime/persistent | cap_check(0x2ab) at sys_mount 807e74d0:17 (before the fs mou | AIO qe 0x58 / evf object 0x58 / osem object 0x60 all land in | medium | ffffffff807e78a0:21 |
| unmount | malloc | 0x58 | z128 | copyinstr(0x58) | 0x58 incl NUL (0x57 chars) | transient/transient | cap_check(0x2ab) at 807e79a0:21 (entry); if not privileged:  | AIO qe 0x58, evf object 0x58, osem object 0x60 (all 96 bucke | high | ffffffff807e79a0:30 |
| kenv | malloc | 0x81 | z256 | copyinstr(0x81) | 0x80 (copyinstr maxlen 0x81 including the NUL) | transient/transient | what==0 (GET): cap_check(0x2a4) at 80685cb0:128, i.e. AFTER  | 0x80 IP_MSFILTER source list (persistent 128-byte user buffe | high | ffffffff80685cb0:93 |
| netcontrol | malloc | 0xa0 (fixed) | z256 | copyin((long)(int)param_5) | 0xa0 | transient/transient | param_5 <= 0xa0 (80cf40a0:26); copyin only when the command  | 0xa0 (160) bucket; no named UAF object in this tree at 0xa0 | high | ffffffff80cf40a0:31 |
| mdbg_service (cmd 1) | malloc | 0xd8 | z256 | none(n/a (scalar field stores)) | 0x48 user header -> fields, no bulk copy | object-lifetime/persistent | cmd 1 dereferences proc+0x568 (mdbg ctx) at line 88 without  | malloc bucket 0xe0 (224); no known freed target of this size | medium | ffffffff80eca4a0:93 |
| setsockopt (105), sosetopt optname 0x1000 | malloc | 0x100 | z64,512 | sooptcopyin(0x100) | 0x100 (min == max == 0x100) | transient/transient | sooptcopyin requires optlen exactly 0x100 (FUN_80713ae0(sopt | malloc bucket 0x100 (256) | high | ffffffff80d2bee0:45 |
| unmount, nmount | malloc | 0x100 | z512 | copyinstr(0xff) | 0xff (255 + NUL) | object-lifetime/persistent | cap_check(0x2ab) at unmount 0xffffffff807e79a0:21 and nmount | 0x100 (256) bucket; kqueue 0x128 is 320, so not the kqueue o | medium | ffffffff80e26810:64 |
| kqueueex (141) | malloc | 0x128 | z512 | copyinstr(0x1f) | 0x1e + NUL at kq+0xf8 (0xf8+0x1f < 0x128) | until-close/persistent | no cred/cap check in kqueueex; only ktrace/lock helpers 806a | the kqueue object itself (0x128 -> bucket 0x140); any 320-by | high | ffffffff8051b4c0:36 |
| apr_ctrl (704) cmd 0xe | malloc | 0x400 | z256,2048 | copyinstr(0x400) | 0x400 including NUL | transient/transient | apr_ctrl 0xffffffff8084df60 line 34 FUN_80810f20 cred bit62  | malloc bucket 0x400 (1024) | high | ffffffff80856f20:26 |
| apr_resolve (701) | malloc | 0x400 | z2048 | copyinstr(0x400) | 0x3ff + NUL | transient/transient | same appid gate as line 88 (appid<=0xfff or ==0x10300) | shm_unlink/ksem_open/physhm_open 0x400 path buffers (same bu | high | ffffffff8084c970:454 |
| ksem_open (405), ksem_init (404) does NOT hit this site | malloc | 0x400 | z16,2048 | copyinstr(0x400 - lVar11) | 0x400 - lVar11 - 1 + NUL (lVar11 is the prepended proc root) | transient/transient | only the named branch (param_2 != 0, i.e. ksem_open 405) rea | 0x400 bucket (shm/physhm path buffers) | high | ffffffff80e6c4a0:51 |
| ksem_unlink | malloc | 0x400 | z2048 | copyinstr(0x400 - lVar6 (lVar6 = length of the kernel prefix copied at :22)) | 0x400 - prefix_len; no bound check, so if the kernel prefix ever reached 0x400 the length underflows (the known ksem strlcpy-wrap lane). Currently the prefix is the short per-process string at cred+0x30, +0x220 | transient/transient | path = per-process prefix (cred+0x30+0x220) + user name; nam | 1024 malloc bucket (same class as physhm_unlink/workspace 0x | high | ffffffff80e6c8e0:15 |
| mdbg_call (573) | malloc | 0x400 | z2048 | copyinstr(0x3ff) | 0x3ff including NUL | object-lifetime/persistent | caller mdbg_call 0xffffffff80ec6720 line 16 FUN_80810f20 cre | malloc bucket 0x400 (1024) | high | ffffffff80ec4d40:15 |
| open (5), openintr (716), openat (499, cap 0x2ab) | malloc | 0x400 temp; persistent copy is local_40+4 (<=0x404) | z64,2048 | copyinstr(0x400 (copyinstr max)) | 0x3ff + NUL | until-close/persistent | no cred/cap check in 80b057b0 or 8093bdd0; open(5) and openi | other 0x404 "fsctrl path" objects (same type); any 1280-byte | high | ffffffff8093bdd0:27 |
| physhm_open (629) | malloc | 0x400 | z2048 | copyinstr(0x400) | 0x3ff + NUL | transient/transient | *param_2 == 1 (SHM_ANON) skips the allocation entirely (line | 0x400 bucket (physhm/shm/ksem path buffers) | high | ffffffff80b2b130:16 |
| physhm_unlink | malloc | 0x400 | z2048 | copyinstr(0x400) | 0x400 incl NUL (0x3ff chars) | transient/transient | FUN_80811260(cred) WebCore predicate at :16; for WebCore: pa | 1024 malloc bucket (same class as ksem_unlink/workspace 0x40 | high | ffffffff80b2b760:11 |
| shm_open (482) | malloc | 0x400 | z2048 | copyinstr(0x400 - lVar14) | 0x400 minus kernel prefix length | until-unlink/persistent | FUN_ffffffff80811260(cred) must be 0 OR the assembled name m | malloc bucket 0x400 (1024) | high | ffffffff80a1c0d0:70 |
| shm_unlink (483) | malloc | 0x400 | z16,2048 | copyinstr(0x400 - lVar6) | 0x400 - lVar6 - 1 + NUL (lVar6 is the prepended per-process root) | transient/transient | if 80811260(cred)==0 (privileged) the prefix check is bypass | 0x400 bucket shared with shm_open/ksem/physhm path buffers;  | high | ffffffff80a1c560:15 |
| workspace_ctrl | malloc | 0x400 | z2048 | copyinstr(0x400) | 0x400 incl NUL (0x3ff chars) | transient/transient | devkit/testkit boot mode (80d2d1c0/80d2d1e0) at :67-68; cmd  | 1024 malloc bucket: other 0x400 path/temp buffers (ksem_unli | high | ffffffff8085bbd0:592 |
| mdbg_service (cmd 0x11) | malloc | 0x480 | z2048 | copyin(0x480) | 0x480 | until-close/persistent | no cred/authid check in this arm; debug syscall mdbg_service | malloc bucket 0x480 (1152) | high | ffffffff80eca4a0:565 |
| mdbg_service (cmd 0x1e) | malloc | 0x480 | z2048 | copyin(0x480) | 0x480 | until-close/persistent | requires first user arg length == 0x18 and header field == 8 | malloc bucket 0x480 (1152) | high | ffffffff80eca4a0:779 |
| mdbg_service (cmd 0x23) | malloc | 0x1000 | z8192 | copyinstr(0x1000) | 0x1000 including NUL | transient/transient | cmd 0x23 requires (local_f0-3)<2 and local_f8==1 (line 847); | malloc bucket 0x1000 (4096) | high | ffffffff80eca4a0:848 |
| mdbg_service (cmd 7) | malloc | 0x1000 | z8192 | copyinstr(0x1000) | 0x1000 including NUL (<=0xfff chars) | transient/transient | cmd 7 only; no cred/authid check in this arm | malloc bucket 0x1000 (4096) | high | ffffffff80eca4a0:242 |
| mdbg_call (573) | malloc | 0x10000 | z65536 | copyin(0x10000) | 0x10000 | transient/transient | mdbg_call entry cred+0x60 bit 62 (80810f20); case 0x33 requi | 64 KiB malloc bucket; no known freed object of this size in  | high | ffffffff809b1e60:2808 |
| mdbg_service (cmd 0xa, subcmd 1) | malloc | 0x80000 | 0x80000 (524288) | none(bcopy at line 1107 from a temp copyin, <=0x80000-used) | 0x80000 | object-lifetime/persistent | cmd 0xa is gated: td+0x529 bit0 clear requires cred bit62 vi | malloc bucket 0x80000 (524288) | medium | ffffffff80eca4a0:1052 |
| aio_suspend (315) | uma_zalloc | UMA zone DAT_ffffffff83f90640, item size 0x80 | z256 | copyin((long)iVar7 << 3 (nfds <= 0x10)) | 0x80 | transient/transient | cap_check(0x2ab) at line 24; WebContent does not hold it; nf | same aio_suspend UMA zone only; no malloc bucket, so general | high | ffffffff80da6980:38 |
| apr_resolve (701) | malloc | uVar2 * 8 (uVar2 = param_2[2] = path count) | z2048 | copyin(uVar2 * 8) | 0x2000 | transient/transient | proc+0x578 app context via 80c06530; appid local_438[0] must | AIO qe 0x58 (bucket 0x60) when count=11; kqueue hook 0x68 (b | high | ffffffff8084c970:88 |
| bind | malloc | uVar5 = sockaddr len (uap[2]), 2..0xff | z16,32,64,128,256,512 | copyin(uVar5) | 0xff (80738e10:16 requires uVar5 < 0x100 && 1 < uVar1) | transient/transient | namelen 2..0xff (:16); AF_UNIX bind still needs a bindable p | len 0x58/0x60 -> 96 (AIO qe 0x58, evf 0x58, osem 0x60); len  | high | ffffffff80738e10:18 |
| chdir, chroot, execve, readlink, statfs, unmount, utimensat, lutimes, pathconf,  | uma_zalloc | DAT_ffffffff839115e0 (namei zone object / 0x400 path buffer) | z2048 | copyinstr(0x400) | 0x400 including NUL | transient/transient | namei/path syscall permissions only; buffer allocated only w | namei/path UMA zone only; not general malloc | high | ffffffff80800c60:47 |
| connect (98) | malloc | uVar5 = (int)param_2[4] (sockaddr length) | z16,32,64,128,256,512 | copyin(uVar5) | 0xff | transient/transient | uVar5 < 0x100 and 1 < uVar1, i.e. length 2..255 (lines 11-14 | len 88 -> AIO qe 0x58 (bucket 0x60); len 104 -> kqueue hook  | high | ffffffff80739bd0:18 |
| connectat | malloc | uVar5 = sockaddr len (uap[3]), 2..0xff | z16,32,64,128,256,512 | copyin(uVar5) | 0xff (80739fd0:16 requires uVar5 < 0x100 && 1 < uVar1) | transient/transient | namelen 2..0xff (:16); connectat resolves the path with the  | len 0x58/0x60 -> 96 (AIO qe 0x58, evf 0x58, osem 0x60); len  | high | ffffffff80739fd0:18 |
| get_sdk_compiled_version (647), get_ppr_sdk_compiled_version | uma_zalloc | UMA zone DAT_ffffffff839115e0, item size 0x400 | z2048 | copyinstr(0x400) | 0x3ff + NUL (exact fit) | transient/transient | handler 0x80ce3d00 calls 80810f20 (cred+0x60 bit 62); if 0 r | same 0x400 UMA zone only (also used by get_self_auth_info 60 | high | ffffffff80ce37b0:43 |
| get_self_auth_info (607) | uma_zalloc | DAT_ffffffff839115e0 (namei zone object / 0x400 path buffer) | z2048 | copyinstr(0x400) | 0x400 including NUL | transient/transient | path must resolve and vop_open succeed (lines 39-56); vnode  | namei/path UMA zone only; not general malloc | high | ffffffff80ce1c60:30 |
| ioctl | malloc | uVar5 = (ioctl_cmd >> 16) & 0x1fff, only when 0x80 < uVar5 <= 0x1fff | z256,512,1024,2048,4096,8192,16384 | copyin(uVar5) | 0x1fff (13-bit _IOC_SIZE field; no other cap) | transient/transient | cmd must have one of 0xe0000000 set (:26); IOC_IN direction  | attacker picks the bucket: 0x81-0x100 -> 160/192/256..., 0x1 | high | ffffffff806f59a0:39 |
| mdbg_call (573) | malloc | uVar33 + 0x20 (uVar33 = param_3[2], user-controlled 64-bit) | z64 | copyin((long)(int)uVar33) | 0x7fffffff effective: copyin length is the sign-extended low 32 bits, so uVar33>=0x80000000 becomes a huge length and EFAULTs | transient/transient | mdbg_call entry 0x80ec6720: cred+0x60 bit 62 via 80810f20, e | AIO qe 0x58 if uVar33=0x38 (bucket 0x60); kqueue EVFILT hook | high | ffffffff809b1e60:1637 |
| mdbg_service (cmd 0x23) | malloc | local_118 (strlen+1 from copyinstr, <=0x1000) | z8192 | none(local_118 (<=0x1000)) | 0x1000 | object-lifetime/persistent | cmd 0x23; retained only if proc+0x568 exists (line 868); oth | variable malloc bucket <=0x1000 | high | ffffffff80eca4a0:856 |
| mdbg_service (cmd 0xa, subcmd 1) | malloc | uVar23 = min(local_68, 0x80000 - ctx->used) | variable | copyin(uVar23) | 0x80000 - used | transient/transient | cmd 0xa gated by td+0x529 bit0 / cred bit62 (FUN_80810f20 li | variable malloc bucket <=0x80000 | high | ffffffff80eca4a0:1082 |
| mdbg_service (cmd 0xa, subcmd 100) | malloc | uVar6 + 1 (uVar6 = min(local_68,0x1000)) | z8192 | copyin(uVar6 (<=0x1000)) | 0x1000 | transient/transient | cmd 0xa subcmd 100; cmd 0xa gated by td+0x529/cred bit62 | variable malloc bucket <=0x1001 | high | ffffffff80eca4a0:1138 |
| mdbg_service (cmd 0xa, subcmd 3/4) | malloc | local_5c + 1 | variable | copyin(local_5c (<=0x10000)) | 0x10000 | object-lifetime/persistent | cmd 0xa subcmd 3/4; local_5c <= 0x10000 enforced at line 103 | variable malloc bucket <=0x10001 | high | ffffffff80eca4a0:1185 |
| nmount | malloc | uVar2 (direct user-controlled size) | z16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536 | copyin(uVar2) | 0x10000 | transient/transient | cap_check(0x2ab) in nmount handler 0xffffffff807e63d0:15; uV | any malloc bucket <= 0x10000: 0x58 AIO qe / evf / osem (96), | high | ffffffff807e5ea0:44 |
| nmount | malloc | uVar3 (direct user-controlled size) | z16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536 | copyin(uVar3) | 0x10000 | transient/transient | cap_check(0x2ab) in nmount handler 0xffffffff807e63d0:15; uV | any malloc bucket <= 0x10000 (0x58 AIO qe, 0x68 kqueue hook, | high | ffffffff807e5ea0:69 |
| poll (209), ppoll (690) | malloc | (ulong)param_3 << 3 (nfds*8, only when nfds >= 0x21) | z64 | copyin((ulong)param_3 << 3) | DAT_ffffffff83b60428 * 8 (runtime global; at least 0x2000 when the 0x400 branch applies) | transient/transient | nfds <= 0x400 or <= runtime DAT_ffffffff83b60428 (line 58);  | nfds=11 -> 0x58 AIO qe (bucket 0x60); nfds=13 -> 0x68 kqueue | high | ffffffff806f7030:72 |
| recvmsg, sendmsg, readv, writev | malloc | param_2 << 4  = iovcnt * sizeof(struct iovec), iovcnt <= 0x400 | z32,64,128,256,512,1024,2048,4096,8192,16384,32768 | copyin(param_2 << 4) | 0x4000 (copyiniov rejects iovcnt > 0x400 at :11) | transient/transient | iovcnt <= 0x400 (:11); no cred/authid check | attacker picks iovcnt: 6 -> 0x60 (96: AIO qe/evf/osem), 0xb  | high | ffffffff8098ff70:12 |
| select, pselect | malloc | uVar18 = 3 bitmask arrays derived from uVar8 (heap only when uVar18 >= 0x101) | z256,512 | copyin(puVar22 = ((uVar8+0x3f) & ~0x3f) >> 3) | one fdset: ceil(min(nfds, fd_nfiles+1)/64)*8 bytes per set; allocation ~3x | transient/transient | none beyond nfds clamp: uVar8 = min(nfds, p_fd->fd_nfiles+1) | size is user-influenced and >=0x101, so it can hit 0x128 kqu | high | ffffffff806f5fb0:139 |
| setgroups | malloc | lVar1 = (ulong)uVar2 * 4 | variable | copyin(lVar1) | (DAT_ffffffff83b60418+1)*4 (~0x40000 if ngroups_max=65535); only sizes >=0x11 use malloc | transient/transient | priv_check(cred,0x36 = PRIV_CRED_SETGROUPS) at 804b1880:64;  | any malloc bucket up to ~0x40000 (size == gid count*4, user- | high | ffffffff804b1880:32 |
| setsockopt, getsockopt | malloc | *(ulong *)(uap+6) = sopt->sopt_valsize | z32,64 | sooptcopyin(*(undefined8 *)(param_2 + 6)) | 0x800 | transient/transient | optlen < 0x801 (80ae9370:25); sockopt must reach this protoc | 0x800 (2048) bucket, same class as the utrace record allocat | medium | ffffffff80ae9370:26 |
| symlink (57), symlinkat (502) | uma_zalloc | DAT_ffffffff839115e0 (namei zone object / 0x400 path buffer) | z2048 | copyinstr(0x400) | 0x400 including NUL | transient/transient | filesystem write/execute permission for the symlink target p | namei/path UMA zone only; not general malloc | high | ffffffff80b06b40:28 |
| utrace | malloc | uap.len (< 0x801) | z4096 | copyin(uap.len) | 0x800 | object-lifetime/persistent | boot mode == 4 (0xffffffff80d2d230, 807f0cd0:15); proc+0x338 | 0x800 (2048) bucket, same class as the setsockopt temp buffe | high | ffffffff807f0cd0:21 |
| workspace_ctrl | malloc | (ulong)local_1b8 << 3  = count*8, 8..0x2000 | z16,32,64,128,256,512,1024,2048,4096,8192,16384 | copyin(uVar7 << 3 (uVar7 = local_1b8 = count)) | 0x2000 (count is forced into [1,0x400] by 8085bbd0:265: only local_1b8-0x401 > 0xfffffbff enters the body) | transient/transient | devkit/testkit boot mode: DAT_ffffffff81b1bb0c must be 2 (80 | count=0xc -> 0x60 (96): AIO qe 0x58, evf object 0x58, osem o | high | ffffffff8085bbd0:267 |

## Size-class index

- **0x8** — reclaims: nmount
- **0x10** — reclaims: bindat; connect (98); ffffffff80b03820; mount (21); recvmsg, sendmsg, readv, writev; sendmsg, sendto
- **0x20** — reclaims: apr_ctrl; apr_ctrl (704); budget_create (568); evf_create; namedobj_create; osem_create (549); known objects: budget name, evf name, namedobj name, namedobj record, osem name
- **0x40** — reclaims: mdbg_call (573); mdbg_service (cmd 0x1e); readv, writev, preadv, pwritev, sendfile, nmount
- **0x60** — reclaims: mdbg_service (cmd 0xa, subcmd 5/6); unmount; known objects: AIO queue entry (qe), AIO request header (reqhdr), evf object, osem object
- **0x80** — reclaims: aio_suspend (315); kenv; known objects: knote
- **0xa0** — reclaims: ioctl; netcontrol
- **0xe0** — reclaims: mdbg_service (cmd 1); known objects: ip6_pktopts
- **0x100** — reclaims: bind; connectat; setsockopt (105), sosetopt optname 0x1000; unmount, nmount; known objects: mbuf header, unpcb
- **0x140** — reclaims: kqueueex (141); known objects: kqueue object
- **0x400** — reclaims: apr_ctrl (704) cmd 0xe; apr_resolve (701); chdir, chroot, execve, readlink, statfs, unmount, utimensat, lutimes, pathconf, swapon, apr_resolve, workspace_ctrl, get_self_auth_info; get_sdk_compiled_version (647), get_ppr_sdk_compiled_version; get_self_auth_info (607); ksem_open (405), ksem_init (404) does NOT hit this site; ksem_unlink; mdbg_call (573); physhm_open (629); physhm_unlink; poll (209), ppoll (690); shm_open (482); shm_unlink (483); symlink (57), symlinkat (502); workspace_ctrl
- **0x500** — reclaims: mdbg_service (cmd 0x11); mdbg_service (cmd 0x1e); open (5), openintr (716), openat (499, cap 0x2ab); known objects: filedesc0 / filedesc table
- **0x800** — reclaims: utrace; known objects: mbuf cluster
- **0x1000** — reclaims: mdbg_service (cmd 0x23); mdbg_service (cmd 0xa, subcmd 100); mdbg_service (cmd 7)
- **variable** — reclaims: aio_submit_cmd (669); cpuset_setaffinity; kenv; mdbg_service; mdbg_service (cmd 0xa, subcmd 1); mdbg_service (cmd 0xa, subcmd 3/4); mount; select, pselect; setgroups; setsockopt, getsockopt; workspace_ctrl

## Known reclaims from prior audits

**78 catalogued / 75 genuine user-controlled**; the scanner covers **60** of them. Misses are mostly helper-mediated copies (`bcopy` after a copyin helper), persistent option buffers, or functions outside the decompile set.

| syscall/mechanism | alloc/copy | size | max | persistence | scanner | func |
|---|---|---|---|---|---|---|
| setsockopt IPPROTO_IP IP_MSFILTER=74, IP_ADD_SOURCE_MEMBERSH | malloc/copyin | nsrcs * 0x80 | 16384 (nsrcs <= 0x80) | transient | MISS: function ffffffff80b1c170 is not in the decomp set | ffffffff80b1c170 |
| setsockopt IPPROTO_IPV6 IPV6_MSFILTER=74 | malloc/copyin | nsrcs * 0x80 | 16384 (nsrcs <= 128) | transient | MISS: function ffffffff80b0f490 is not in the decomp set | ffffffff80b0f490 |
| getsockopt IPPROTO_IPV6 IPV6_MSFILTER=74 | malloc/copyout | nsrcs * 0x80 | 16384 (nsrcs clamped to 128) | transient | MISS: function ffffffff80b0df80 not in decomp set; copyo | ffffffff80b0df80 |
| setsockopt IPPROTO_IPV6 IPV6_HOPOPTS=49, IPV6_2292HOPOPTS=22 | malloc/bcopy | (ip6h_len+1)*8 | 2048 (header len byte <= 0xff) | until-close | MISS: function ffffffff80840970 is not in the decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IPV6 IPV6_DSTOPTS=50 | malloc/bcopy | (ip6d_len+1)*8 | 2048 | until-close | MISS: function ffffffff80840970 not in decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IPV6 IPV6_RTHDRDSTOPTS=35 | malloc/bcopy | (ip6d_len+1)*8 | 2048 | until-close | MISS: function ffffffff80840970 not in decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IPV6 IPV6_RTHDR=51 | malloc/bcopy | (ip6r_len+1)*8 | 2048 | until-close | MISS: function ffffffff80840970 not in decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IPV6 IPV6_PKTINFO=46, IPV6_2292PKTINFO=19 | malloc/bcopy | 0x14 | 0x14 | until-close | MISS: function ffffffff80840970 not in decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IPV6 IPV6_NEXTHOP=48 | malloc/bcopy | sa_len (0x1c) | 28 | until-close | MISS: function ffffffff80840970 not in decomp set | ffffffff80840970 |
| setsockopt IPPROTO_IP IP_OPTIONS=1 | mbuf/sooptcopyin | mbuf + valsize | 224 (parsed m_len <= 44) | until-close | MISS: mbuf allocation primitive not in ALLOCS; handler n | ffffffff80bc43e0 |
| setsockopt IPPROTO_IPV6 IPV6_2292PKTOPTIONS=25 | mbuf/soopt_mcopyin | m_get/m_getcl: MLEN 224 or MCLBYTES 2048 | 2048 (MCLBYTES) | until-close | MISS: mbuf/soopt_mcopyin primitive not modelled by recla | ffffffff8083ffc0 |
| bind | malloc/copyin | namelen | 255 (rejects namelen >= 0x100) | transient | yes | ffffffff80738e10 |
| connect | malloc/copyin | namelen | 255 | transient | yes | ffffffff80739bd0 |
| bindat | malloc/copyin | namelen | 255 | transient | yes | ffffffff807390b0 |
| connectat | malloc/copyin | namelen | 255 | transient | yes | ffffffff80739fd0 |
| setsockopt (any level) | malloc/sooptcopyin | sopt_valsize | 2048 (rejects >= 0x801) | transient | yes | ffffffff80ae9370 |
| setsockopt SOL_SOCKET SO_ACCEPTFILTER=0x1000 | malloc/sooptcopyin | 0x100 | 256 | transient | yes | ffffffff80d2bee0 |
| netcontrol | malloc/copyin | 0xa0 | 160 (rejects len > 0xa0) | transient | yes | ffffffff80cf40a0 |
| sendto, sendmsg | malloc/copyin | namelen | 255 | transient | yes | ffffffff8073a500 |
| recvmsg, sendmsg, readv, writev | malloc/copyin | iovcnt << 4 | 16384 (iovcnt <= 0x400) | transient | yes | ffffffff8098ff70 |
| readv, writev, preadv, pwritev, sendfile | malloc/copyin | (iovcnt << 4) + 0x30 | 16384 (iovcnt < 0x401) | transient | yes | ffffffff80990020 |
| poll, ppoll | malloc/copyin | nfds << 3 | nfds <= 0x400 unless <= kern.maxfiles | transient | yes | ffffffff806f7030 |
| select, pselect | malloc/copyin | computed fd_set sizes | derived from nfds | transient | yes | ffffffff806f5fb0 |
| ioctl | malloc/copyin | (cmd >> 16) & 0x1fff | 8191 (13-bit IOC size; only when size > 0x80) | transient | yes | ffffffff806f59a0 |
| cpuset_setaffinity | malloc/copyin | setsize | 16 (accepted 8..0x10) | transient | yes | ffffffff80a4c640 |
| utrace | malloc/copyin | len | 2048 (len < 0x801) | object-lifetime | yes | ffffffff807f0cd0 |
| setgroups | malloc/copyin | n * 4 (plus 0x168 group object) | ngroups_max+1 (system limit) | transient | yes | ffffffff804b1880 |
| kqueueex | malloc/copyinstr | 0x128 | 31 | until-close | yes | ffffffff8051b4c0 |
| mdbg_service | malloc/none (scalar stores from the 0x48 copyin) | 0xd8 | not a bulk copy | object-lifetime | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyinstr | 0x1000 | 4096 | transient | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin | 0x480 | 1152 | until-close | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin via 80ec6890 | 0x40 | 64 | until-close | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin via 80ec6890 + bcopy | 0x80000 | 524288 | object-lifetime | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyinstr | 0x1000 | 4096 | transient | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/bcopy from user-string temp | local_118 (strlen+1, <= 0x1000) | 4096 | object-lifetime | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin via 80ec6890 | uVar23 = min(user len, 0x80000-used) | 524288 | transient | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin | uVar6 + 1 (uVar6 = min(local_68,0x1000)) | 4096 | transient | yes | ffffffff80eca4a0 |
| mdbg_service | malloc/copyin | local_5c + 1 (<= 0x10000) | 65536 (bounded line 1039) | object-lifetime | yes | ffffffff80eca4a0 |
| mdbg_call | malloc/copyinstr | 0x400 | 1023 | object-lifetime | yes | ffffffff80ec4d40 |
| mdbg_call | malloc/copyin | uVar33 + 0x20 | uVar33 = param_3[2], user-controlled 64-bit | transient | yes | ffffffff809b1e60 |
| mdbg_call | malloc/copyin | 0x10000 | 65536 | transient | yes | ffffffff809b1e60 |
| mdbg_call | malloc/none | min(10000,param)*4 / min(0x2000,param)*4 / 0x20018 | 0 | transient | yes | ffffffff809b1e60 |
| apr_resolve | malloc/copyin/copyinstr | count * 8; 0x400 | count 1..0x400; path <= 0x400 | transient | yes | ffffffff8084c970 |
| apr_ctrl | malloc/copyinstr | 0x20 | 32 | transient | yes | ffffffff8084f190 |
| apr_ctrl | malloc/copyinstr | 0x20 | 32 | object-lifetime | yes | ffffffff8084f390 |
| apr_ctrl | malloc/copyinstr | 0x400 | 1024 | transient | yes | ffffffff80856f20 |
| apr_ctrl | malloc/copyin via 8085f640 | count << 4; count * 0x18 | count from user struct; no explicit bound in this function | transient | MISS: copy is performed by helper ffffffff8085f640 (copy | ffffffff8084df60 |
| workspace_ctrl | malloc/copyin/copyinstr | count << 3; 0x400 | count 8..0x2000 bytes; path 1023 | transient | yes | ffffffff8085bbd0 |
| budget_create | malloc/copyinstr | 0x20 | 32 | object-lifetime | yes | ffffffff807af590 |
| budget_create | malloc/copyin via 807af940 | count * 0x18 | 360 (count < 0xf) | object-lifetime | MISS: copy is via helper ffffffff807af940 (copyin wrappe | ffffffff807af590 |
| shm_open | malloc/copyinstr | 0x400 | 1023 after prefix | until-unlink | yes | ffffffff80a1c0d0 |
| shm_unlink | malloc/copyinstr | 0x400 | 1023 | transient | yes | ffffffff80a1c560 |
| physhm_open | malloc/copyinstr | 0x400 | 1024 | transient | yes | ffffffff80b2b130 |
| physhm_unlink | malloc/copyinstr | 0x400 | 1024 | transient | yes | ffffffff80b2b760 |
| ksem_open | malloc/copyinstr | 0x400 | 1023 | transient | yes | ffffffff80e6c4a0 |
| ksem_unlink | malloc/copyinstr | 0x400 | 1023 | transient | yes | ffffffff80e6c8e0 |
| osem_create | malloc/copyinstr | 0x20 name; 0x60 object | 32 | until-close | yes | ffffffff80e3e930 |
| evf_create | malloc/copyinstr | 0x20 name; 0x58 object | 32 | until-close | yes | ffffffff80dd80a0 |
| namedobj_create | malloc/copyinstr | 0x20 name; 0x18 record | 32 | object-lifetime | yes | ffffffff80cec8b0 |
| mdbg_service, mdbg_call | malloc/copyin | min(user len, 0x4000) | 16384 | transient | yes | ffffffff80b6e4c0 |
| playgoemu helper (no sysent edge) | malloc/copyinstr | 0xb | 11 | object-lifetime | yes | ffffffff80b03820 |
| playgoemu helper | malloc/none | 0x70 / 0x48 / 0x38 / 0x20 | 0 | object-lifetime | yes | ffffffff80b03820 |
| open, openintr, openat (cap 0x2ab) | malloc/copyinstr/copyin | 0x400 temp; pathlen+4 persistent | 1024 | until-close | yes | ffffffff8093bdd0 |
| __getcwd | malloc/copyout | min(buflen, 0x400) | 1024 | transient | MISS: allocation has only a copyout; scanner links alloc | ffffffff809a04a0 |
| execve | vm_alloc/copyinstr | 0x40400 (page-rounded) | 262144 | transient | MISS: allocation primitive is vm_map (FUN_8070cbe0), not | ffffffff808edf10 |
| kenv | malloc/copyinstr | 0x81; uVar8 | 128 per name; value length user-supplied | transient | yes | ffffffff80685cb0 |
| mount | malloc/copyinstr | 0x10 | 16 | transient | yes | ffffffff807e74d0 |
| mount | malloc/copyinstr | param_4 + 8 | constant callers: 0x58/0x40/0x400 data | object-lifetime | yes | ffffffff807e78a0 |
| nmount, mount | malloc/copyin | uVar2 and uVar3 (user lengths, <= 0x10000 each) | 65536 each | transient | yes | ffffffff807e5ea0 |
| unmount | malloc/copyinstr | 0x58 | 1024 | transient | yes | ffffffff807e79a0 |
| apr_resolve, chdir, chroot, execve, get_self_auth_info, luti | uma_zalloc/copyinstr | zone DAT_ffffffff839115e0 (~0x400 item) | 1024 | transient | yes | ffffffff80800c60 |
| get_sdk_compiled_version, get_ppr_sdk_compiled_version | uma_zalloc/copyinstr | zone item 0x400 | 1024 | transient | yes | ffffffff80ce37b0 |
| aio_submit_cmd | malloc/copyin | count * 0x28 | 5120 (count 1..0x80) | object-lifetime | yes | ffffffff805ba970 |
| aio_submit_cmd | malloc/none | 0x58 each (count * 0x58) | 0 | object-lifetime | MISS: kernel-initialised object (no copyin into it), so  | ffffffff805ba970 |
| aio_suspend | uma_zalloc/copyin | count * 8 | 128 (count <= 0x10) | transient | yes | ffffffff80da6980 |
| aio_multi_delete, aio_multi_wait, aio_multi_poll, aio_multi_ | stack/copyin | n * 4 (VLA) | 512 (n 1..0x80) | transient | MISS: user copy lands on a stack VLA; the heap allocatio | ffffffff805b81f0 |
| setgroups | malloc/bcopy from the copyin temp | (next_pow2(ngroups) or page-rounded) * 4 | ngroups_max+1 gids | object-lifetime | MISS: the user bytes reach the persistent array by bcopy | ffffffff804b1880 |
| unmount | malloc/copyinstr | 0x100 | 255 | object-lifetime | yes | ffffffff80e26810 |

## Zone / object map

| object/zone | address | size | zeroed | reclaimable | source |
|---|---|---|---|---|---|
| AIO queue entry (qe) |  | 0x58 | True | yes | malloc |
| AIO request header (reqhdr) |  | 0x58 | True | yes | malloc |
| AIO object |  | 0x30 | True | yes | malloc |
| AIO descriptor copy |  | n*0x28 (n=1 -> 0x28; n=2 -> 0x50; n=8 -> 0x140) | True | yes | malloc |
| AIO info object |  | 0x30 | True | yes | malloc |
| kqueue object |  | 0x128 | True | yes | malloc |
| kqueue EVFILT -15 ('kq hrt') hook |  | 0x68 |  | yes | malloc |
| knote | 0xffffffff830a92d8 | 0x80 | True | no | UMA |
| evf object |  | 0x58 | True | yes | malloc |
| evf name |  | 0x20 |  | yes | malloc |
| osem object |  | 0x60 | True | yes | malloc |
| osem name |  | 0x20 |  | yes | malloc |
| namedobj record |  | 0x18 |  | yes | malloc |
| namedobj name |  | 0x20 |  | yes | malloc |
| budget object |  | 0x48 | True | yes | malloc |
| budget name |  | 0x20 |  | yes | malloc |
| budget arrays |  | n*0x18 (count <0xf) | True | yes | malloc |
| bvmop node | 0xffffffff83e37278 | 0x28 |  | same-zone-only | UMA |
| ip6_pktopts |  | 0xd0 | True | yes | malloc |
| ip6 option sub-buffer |  | 8..2048 (per-option len) |  | yes | malloc |
| mbuf header | 0xffffffff83735020 | 0x100 |  | no | UMA |
| mbuf cluster | 0xffffffff83735018 | 0x800 |  | same-zone-only | UMA |
| vm_object | 0xffffffff8375e0c0 | 0x1c8 | True | no | UMA |
| thread | 0xffffffff83fc2268 | 0x688 | True | no | UMA |
| proc | 0xffffffff837c9e50 | 0xce8 | True | no | UMA |
| cred |  | 0x168 | unknown | yes | malloc |
| struct file | 0xffffffff83bc1e90 | 0x68 | True | no | UMA |
| filedesc0 / filedesc table | 0xffffffff83bc1eb0 | 0x468 |  | no | UMA |
| vm_page |  | unknown |  | no | unknown |
| unpcb | 0xffffffff83de4a50 | 0xf0 |  | no | UMA |
| pipe | 0xffffffff83cb02f0 | 0x238 |  | no | UMA |

## False positives / unresolved

False positives are proximity matches where the copyin does not reach the allocation, or the allocation is not user-controlled. They are kept so the scanner's noise is auditable.

| site | reason | source |
|---|---|---|
| ffffffff807e5ea0:21 | The 0x10 block is only the mount-arg TAILQ head: lines 22-23 store *plVar7=0 and plVar7[1]=plVar7, and no copyin targets plVar7. The copyins | part3_out.json |
| ffffffff805a2020:115 | id_alloc's per-entry name buffer. Line 117 initialises it with `FUN_80e74f60(uVar8,param_1+0x250,0)` (kernel copy), not from user. The scann | part3_out.json |
| ffffffff807e78a0:13 | 807e78a0:13 param_1=malloc(0x18,'mount',0x102) is the mount-option list head, allocated only when the caller passes param_1==0. The copyinst | part2_out.json |
| ffffffff80b03820:46 | 80b03820:46 plVar10[3]=malloc(0x20). Nothing copies into this object: the :72 copyinstr destination is the 0xb child from :68. Proximity-onl | part2_out.json |
| ffffffff807e5ea0:43 | 0x30 is the mount-arg descriptor; lines 45-54 fill it with kernel pointers/ints (puVar8[2]=uVar9 malloc'd name buffer, puVar8[3]=0, *(uint*) | part3_out.json |
| ffffffff80b03820:44 | 80b03820:44 plVar10[2]=malloc(0x38). The only write into it is the kernel-side bcopy at :115 FUN_ffffffff80460ce0(plVar10[2],lVar11,0x38) wh | part2_out.json |
| ffffffff80b03820:42 | 80b03820:42 lVar11=malloc(0x48,'playgoemu',0x102), stored at plVar10[1]. The :72 copyinstr writes the *child* malloc(0xb) from :68 (at puVar | part2_out.json |
| ffffffff80b03820:41 | 80b03820:41 plVar10=malloc(0x70,'playgoemu',0x102) is only the ioctl context. The single user copy at :72 is copyinstr(uVar13,uVar12,0xb,&lo | part2_out.json |
| ffffffff809b1e60:2395 | Line 2395 malloc(0x20018) is filled by FUN_809be7f0/FUN_809be870 at lines 2398/2401 and copied out at line 2404. The scan's copyin at line 2 | part1_out.json |
| ffffffff80685cb0:43 | This is the KENV_DUMP buffer. It is filled by kernel-internal bcopy from the environment strings (`FUN_80461810(DAT_8376b560[lVar10], local_ | part3_out.json |
| ffffffff809b1e60:215 | Case 0x14 staging buffer: line 215 malloc(uVar12*4) is filled from plVar11+0xbc at line 229 and copied out at line 240 (copyout). The only c | part1_out.json |
| ffffffff809b1e60:281 | Case 0x15 staging buffer: line 281 malloc(uVar12*4) is filled from lVar30+0x9c at line 295 and copied out at line 304; the scan's copyin at  | part1_out.json |
| ffffffff809b1e60:2017 | Case 0x21 builds records in this buffer from kernel structures (bcopy at lines 2080/2139) and copies them out at line 2213 (copyout(plVar11, | part1_out.json |
| ffffffff80ebfc00:130 | Line 130 `uma_zalloc(DAT_839115e0,0,2)` and line 132 `FUN_80461530(param_2,pcVar7,0x400,0)` are linked in code, but line 80 branches on `if  | part3_out.json |

## Important scanner misses and corrections

- **IP_MSFILTER source vector (IPv4)** — nsrcs * 0x80. function ffffffff80b1c170 is not in the decomp set (3479 files); no row can exist
- **IPV6_MSFILTER source vector (SET)** — nsrcs * 0x80. function ffffffff80b0f490 is not in the decomp set
- **IPV6_MSFILTER GET source snapshot** — nsrcs * 0x80. function ffffffff80b0df80 not in decomp set; copyout-only anyway
- **IPV6_HOPOPTS persistent option buffer** — (ip6h_len+1)*8. function ffffffff80840970 is not in the decomp set
- **IPV6_DSTOPTS persistent option buffer** — (ip6d_len+1)*8. function ffffffff80840970 not in decomp set
- **IPV6_RTHDRDSTOPTS persistent option buffer** — (ip6d_len+1)*8. function ffffffff80840970 not in decomp set
- **IPV6_RTHDR persistent option buffer** — (ip6r_len+1)*8. function ffffffff80840970 not in decomp set
- **IPV6_PKTINFO persistent 20-byte option** — 0x14. function ffffffff80840970 not in decomp set
- **IPV6_NEXTHOP persistent sockaddr** — sa_len (0x1c). function ffffffff80840970 not in decomp set
- **IPv4 IP_OPTIONS mbuf** — mbuf + valsize. mbuf allocation primitive not in ALLOCS; handler not in decomp set
- **IPV6_2292PKTOPTIONS control mbuf** — m_get/m_getcl: MLEN 224 or MCLBYTES 2048. mbuf/soopt_mcopyin primitive not modelled by reclaim_scan.py
- **apr_ctrl cmd 0x32 descriptor arrays** — count << 4; count * 0x18. copy is performed by helper ffffffff8085f640 (copyin wrapper), not a direct FUN_ffffffff80460eb0 call
- **budget_create count*0x18 arrays** — count * 0x18. copy is via helper ffffffff807af940 (copyin wrapper); scanner only linked the direct copyinstr at line 28
- **__getcwd buffer** — min(buflen, 0x400). allocation has only a copyout; scanner links allocations to copyin/copyinstr only
- **execve argv/env string buffer** — 0x40400 (page-rounded). allocation primitive is vm_map (FUN_8070cbe0), not malloc/uma, so ALLOCS does not model it
- **aio_submit_cmd qe / reqhdr arrays (0x58)** — 0x58 each (count * 0x58). kernel-initialised object (no copyin into it), so the allocation+copy heuristic filters it out
- **aio_multi_* id array (stack VLA, not heap)** — n * 4 (VLA). user copy lands on a stack VLA; the heap allocations in the same functions have no copyin into them
- **setgroups() persistent cred groups array** — (next_pow2(ngroups) or page-rounded) * 4. the user bytes reach the persistent array by bcopy from the copyin temp, not by a direct copyin; the scanner linked only the transient line-

Corrections applied after verifying the decomp:

- **`ioctl` cannot hit 0x58/0x68.** It only heap-allocates when `_IOC_SIZE > 0x80`; smaller sizes use a stack buffer, so its smallest heap bucket is 0xa0.
- **`poll` cannot hit 0x58/0x68.** It heap-allocates only when `nfds >= 0x21`; smaller arrays are on the stack, so its smallest heap bucket is 0x140.
- **`aio_submit_cmd` cannot hit 0x58/0x68 exactly** (`count*0x28`); count=8 gives 0x140 (kqueue class).
- **`apr_resolve` count*8 can hit 0x58/0x68**, but its appid gate (<=0xfff or ==0x10300) likely rejects a normal WebContent app; hardware unconfirmed.
- **`setsockopt`'s 0x100/0x800 buffers are option-dependent** (some are mbuf/stack, and the accept-filter path may be stubbed). Do not treat the 0x100 row as a generic spray until the option's allocation is confirmed.

## Method

1. Ghidra headless decompile of 3,479 functions (sysent handlers + BFS-reachable + UAF-candidate functions) from a read-only copy of the `1400 Reverse Kernal` project.
2. `tools/reclaim_scan.py` scans decomp for `malloc` (`0x80e314c0`), `uma_zalloc` (`0x80644270`), `copyin` (`0x80460eb0`), `copyinstr` (`0x80461530`) and `sooptcopyin` (`0x80713ae0`), links allocation variables to copies, and attributes each function to its nearest syscall handlers via the exported call graph.
3. Six subagents reviewed the candidate packets against the decomp and prior audits; results are merged here.

Reproduce:

```sh
# decompile (read-only copy of the Ghidra project; see dump/ghidra_scripts/ExportDecomp.java)
python3 tools/reclaim_scan.py dump/decomp_1400
python3 tools/reclaim_merge.py
python3 tools/reclaim_query.py --size 0x60
python3 tools/reclaim_query.py --syscall bind
```

## Caveats

- The dump is pre-release `r229834` (Sep 9 2026); the console is retail `26.06-14.00.00.39`. Static rows need retail confirmation.
- **The `kmem zone(s)` column is authoritative.** Some subagent `overlap` strings still say `0x60`/`0x70`/`0x140`; those are request sizes, not kmem zones. `0x58`/`0x60`/`0x68`/`0x48` are all **zone 128**; `0x128` is zone 512; `0x400` is zone 2048.
- `malloc` buckets and UMA zones are different allocators; a same-size UMA object is not reclaimable by user bytes unless a user-controlled allocation exists in that zone.
- Length bounds and gates are the whole game: a controlled allocation that WebContent cannot reach is not a primitive.
- The scanner links by variable flow/proximity; the subagent notes and decomp line are the evidence.

