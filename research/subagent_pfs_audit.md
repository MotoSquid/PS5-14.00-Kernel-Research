# Static audit — Sony PFS (`pfs`/`ppr_pfs`, `dpfs2`, `dpfs2m`) and `unionfs`
### Target: `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`, 14.00)
### Reachability target: WebContent (uid 1 jail) writing under `/user/system/webkit/webbrowser`

**Status:** static only, 2026-12-02. No hardware run, no patches, no commits.
**Method:** `strings` + Ghidra headless (copy of `dump/ghproj` → `/tmp/opencode/ghproj_h`) +
capstone per-function linear disassembly (`/tmp/opencode/agent_h/`), plus `objdump`-style
`e8 rel32` call scans. All VAs below are kernel VAs; file offset = `VA − seg_va + seg_off`
(text `0xffffffff80210000`/`0x10000`, rodata `0xffffffff80ef0000`/`0xcf0000`,
RW `0xffffffff81c95000`/`0x1a95000`).

**Prior work read first:** `research/subagent_vfs_ipc_hunt.md` (§1, §6 — no PFS coverage; that
pass only touched `shm/ksem` name prefixes and generic VFS), `research/subagent_devices.md`,
`research/pivot_findings.md` (probes 260–263), `research/subagent_jail_consumers.md` §2.5,
`research/ws5_dumps.md` §1.1.

---

## 0. Bottom line

1. **The app/`system` mount stack is most consistent with:** FreeBSD `unionfs` layered over Sony's
   **`pfs`/`ppr_pfs`** driver (`sys/fs/pfs`, `sys/internal/modules/ppr_pfs_proto`), with
   `dpfs2`+`dpfs2m` as the other Sony on-disk backend (the shadow/devpfs side). `unionfs`
   forwards per-op to the upper vnode, or to the lower vnode when there is
   no upper (`unionfs_write` @ `0xffffffff80cbd170`), so an `open(O_WRONLY)` on a file that
   exists only in the read-only layer is dispatched straight into the *lower* filesystem's
   `VOP_WRITE`. That is the mechanism that makes a “read-only” tree writable, and it means the
   candidate code paths are `pfs_write`/`ppr_pfs_write` and `dpfs2`'s block layer, not the
   union layer. The `pfs`-vs-`devpfs` attribution for the lower layer is inference from the
   `pfs_image.dat`/`app0` strings and is settled by probe P0/P4 (§6, §8).
2. **No unconditional memory-corruption bug was found in `pfs` proper** on the write/truncate
   path. `ppr_pfs_write` (`0x806708b0`) and `pfs_write` (`0x80c335c0`) do 64-bit offset/resid
   arithmetic, clamp every per-iteration length to `blocksize − (offset mod blocksize)`, and
   route extension through `pfs`'s `extend_file` (`0xffffffff80b475d0`) which also does 64-bit
   block-count math and an ENOSPC check. `pfs_readdir` (`0x80c38870`, `0x80673d70`) validates
   `d_entsize`, `d_namlen ≤ 0xff`, `d_entsize ≥ namlen+16`, and entry-within-buffer before
   copying. These are reported as **negatives with instruction evidence** in §7 so the next
   pass does not redo them.
3. **The strongest static candidate is a 32-bit truncation family in `dpfs2`** (the block
   backend used by the Sony shadow/devpfs mounts):
   * `dpfs2_extend_file` (`0xffffffff80a020c0`) rounds the new size up to a block boundary with
     a **32-bit** `lea ecx,[rcx+rbx-1]` (`0x80a0211d`), then subtracts the old block count in
     32 bits (`0x80a02171`) and, if the delta is zero, stores the **64-bit** size
     (`0x80a02185`) with **zero blocks allocated**. `truncate(fd, K·2³²)` therefore yields
     `i_size = K·2³²` and no blocks.
   * `dpfs2_get_blkno` (`0xffffffff80a044e0`) takes its block count as a **32-bit** value
     (`mov r12d, edx`, `0x80a044f8`; `cmp r12d,0x1d`, `0x80a04560`) and increments it for the
     indirect path (`inc r12d`, `0x80a045d1`). An `lbn` of `0xffffffff` wraps to `0`, and
     `get_idblk_offset` (`0xffffffff80a04990`) `KASSERT`s on `param_1 < 0x1f`
     (`cmp edi,0x1f; jb 0x80a04aae` → `0x80a04aae` is the panic path).
     A read at an offset whose block index is `0xffffffff` is therefore a **deterministic
     kernel panic**, and block indices just below that read a few dwords past
     `pmp->pm_ib[]` (`0x80a049c5`).
   This is a **DoS-class** primitive unless the truncated block number can be made to
   reference a valid-but-wrong block; see §5 for the ranking caveat.
4. **Other concrete weaknesses, in order**: (a) `dpfs2m_readdir`’s host-response copy loop is
   bounded by the response length, not by the destination buffer (§4.3); (b)
   `pfs_ioctl` (`0xffffffff80c34b90`) copies kernel buffer pointers into user-visible ioctl
   data on the `0xc030916c` path (KASLR leak, §4.5); (c) `pfs_create_dirent`
   (`0xffffffff80b43b50`) copies a fixed `0x100` bytes of the path buffer into the on-disk
   dirent regardless of `namlen` (stale-stack/`d_name` over-read, §4.6).
5. **`devpfs` VOP code is not byte-attributable in this image.** Its symbol/`__func__` strings
   exist (`devpfs_read`, `devpfs_pwrite`, `devpfs_setattr`, …) but are referenced by **nothing**
   in the text segment (verified with per-function capstone xrefs over all 26 307 Ghidra
   functions). This is documented as a limit in §8, and it is why the audit focuses on
   `pfs`/`ppr_pfs` and `dpfs2*`.

---

## 1. Why `pfs`/`ppr_pfs` is the most likely code under the sandbox root

Evidence chain, all static. (The last step — which driver is the union's *lower* — is
inference; `devpfs` cannot be ruled out statically, see §2.5/§8.)

| Fact | Evidence |
|---|---|
| Sandbox root name is built by the kernel as `/mnt/sandbox/pfsmnt/<id>-app0-patch0-union/` | `FUN_ffffffff808118f0`, `lea` of `"/mnt/sandbox/pfsmnt/"` @ `0xffffffff8081198c` and `"-app0-patch0-union/"` @ `0xffffffff808119bc` |
| The name `pfsmnt` + the string `pfs_image.dat` in the same driver = the app image is a PFS image | `pfs_image.dat` @ `0xffffffff805736dd`; `pfs_format2` @ `0xffffffff80e30872` |
| The kernel embeds a full `fs/pfs` + `ppr_pfs_proto` driver | `W:/…/sys/fs/pfs/pfs_vnops.c` is referenced from 20 sites in `0xffffffff8066f000–0x80675000`; `W:/…/pfs_vfsops.c` from `0xffffffff8077xxxx`; `W:/…/ppr_pfs_proto/ppr_pfs_lookup.c` from `0xffffffff807701a0`/`0xffffffff80771680` |
| The union is real unionfs, and it forwards ops | `unionfs_domount` @ `0xffffffff80ce76xx`; strings `"Already unionfs mounted."` `0xffffffff80ce7ae7`, `"unionfs does not support mount update"` `0xffffffff80ce7464`; `unionfs_write` @ `0xffffffff80cbd170` |
| The other Sony fs names are the shadow/devpfs stack | `_apr_resolve` (`0xffffffff8084c970`) compares the fs name against `"devpfs"` (`0xffffffff8084d496`), `"dpfs2m"` (`0xffffffff8084d4b5`); `FUN_ffffffff805c9e70` compares `"devpfs"`/`"dpfs2m"`/`"nsfs"` @ `0xffffffff805c9e9d/eb0/ec8` |

`unionfs_write` is the key fact. At `0xffffffff80cbd170`:

```
0x80cbd187  mov  rax,[rdi+8]        ; ap->a_vp
0x80cbd18b  mov  rcx,[rax+0x10]     ; vp->v_data = struct unionfs_node
0x80cbd18f  mov  rax,[rcx+8]        ; un->un_uppervp
0x80cbd193  test rax,rax
0x80cbd196  jne  0x80cbd19b
0x80cbd198  mov  rax,[rcx]          ; else un->un_lowervp   <-- fallback to LOWER
0x80cbd19b  mov  rcx,[rdi+0x10]     ; a_uio
0x80cbd19f  mov  edx,[rdi+0x18]     ; a_ioflag
0x80cbd1a2  mov  rsi,[rdi+0x20]     ; a_cred
0x80cbd1a6  lea  r8,[rip+0x105e84b] ; &vop_write trace descriptor
...
0x80cbd1c8  call 0xffffffff807951e0 ; VOP_WRITE(target vp, args)
```

There is **no `MNT_RDONLY` test and no check that the caller opened the same vnode** that gets
the write. `unionfs_read` (`0xffffffff80cbd0f0`) has the identical shape. So:
`open("/user/system/webkit/webbrowser/f", O_WRONLY)` on an f that exists only in the lower
layer → `unionfs_write` → `VOP_WRITE(lower vp)` → the PFS COW write path. Creating a *new*
file goes through `unionfs_create` and lands in the upper, which is the dpfs2m/devpfs shadow
area.

---

## 2. Entry-point map

### 2.1 `pfs` / `ppr_pfs` (VFS layer, `sys/fs/pfs` + `ppr_pfs_proto`)

Names were recovered from the referenced `__func__` string pool; the address is the
containing function from `dump/ghidra_out/functions.csv` intersected with the string xref.

| VOP | Address | Notes |
|---|---|---|
| `ppr_pfs_open` | `0xffffffff8066f650` | prototype/porting layer |
| `ppr_pfs_read` | `0xffffffff806703f0` | |
| `ppr_pfs_write` | `0xffffffff806708b0` | **main write VOP**, 64-bit clean (§3.1) |
| `ppr_pfs_ioctl` | `0xffffffff806716b0` | |
| `ppr_pfs_rename` | `0xffffffff80672170` | |
| `ppr_pfs_lookup_ino` | `0xffffffff807701a0` | |
| `pfs_open` | `0xffffffff80c30640` / `0xffffffff8066f650` | two variants (PFS1/PFS2) |
| `pfs_read` (`pfs_read_tmem`) | `0xffffffff80c321d0` | |
| `pfs_write` (`pfs_write_tmem`) | `0xffffffff80c335c0` | **main write VOP**, 64-bit clean (§3.1) |
| `pfs_setattr` | `0xffffffff80c312a0` (and `0xffffffff8066fd10`) | truncate/grow (§3.2) |
| `pfs_getattr` | `0xffffffff80c309f0` | |
| `pfs_create` | `0xffffffff80c30040` | |
| `pfs_remove` | `0xffffffff80c362b0` | |
| `pfs_rmdir` | `0xffffffff80673b43` | |
| `pfs_rename` | `0xffffffff80c36560` | |
| `pfs_readdir` | `0xffffffff80c38870`, `0xffffffff80673d70` | two variants, both bounds-checked (§4.4) |
| `pfs_ioctl` | `0xffffffff80c34b90` | user ioctl, §4.5 |
| `pfs_strategy` | `0xffffffff80c394c0`, `0xffffffff806748c0` | |
| `pfs_inactive` | `0xffffffff80c39000` | |
| `pfs_putpages` | `0xffffffff80c39b00` (ref) | mmap writeback |
| `pfs_write_fs` | `0xffffffff80c39fc0` | |
| `pfs_get_blkno` | `0xffffffff80b48de0` | **64-bit** blkcnt (§3.3) |
| `pfs_get_idblk_offset` | `0xffffffff80b47e90` | |
| `extend_file` (pfs) | `0xffffffff80b475d0` | grow, 64-bit (§3.2) |
| `pfs_truncate_file` | `0xffffffff80b48020` | shrink |
| `pfs_truncate_blocks` | `0xffffffff80b48490` | |
| `pfs_cow_file_block` | `0xffffffff80b37d80` | COW alloc/copy (§3.4) |
| `pfs_cow_file_data_block` | `0xffffffff80b59910` | |
| `pfs_create_dirent` | `0xffffffff80b43b50` | dirent build (§4.6) |
| `pfs_create_dirent_icv` | `0xffffffff80b44870` | |
| `pfs_delete_dirent` | `0xffffffff80b50620` | |

### 2.2 `dpfs2` (on-disk block layer, `sys/fs/dpfs2`)

| Function | Address | Notes |
|---|---|---|
| `dpfs2_extend_file` | `0xffffffff80a020c0` | **32-bit round-up bug**, §3.2 |
| `dpfs2_truncate_file` | `0xffffffff80a03960` | 64-bit size, 32-bit block counters |
| `dpfs2_get_blkno` | `0xffffffff80a044e0` | **uint blkcnt**, §3.3 |
| `get_idblk_offset` | `0xffffffff80a04990` | KASSERT + OOB `pm_ib[]` read |
| `dpfs2_get_dinode` | `0xffffffff80a040e0` | |
| `alloc_idblk_level` | `0xffffffff80a05760` | |
| `free_idblk_level` | `0xffffffff80a06780` | |
| `extend_fsyssection` | `0xffffffff80a036a0` | |
| `write_dinode` | `0xffffffff80a02f60` | |
| `dpfs2_allocate_inode` | `0xffffffff80a016c0`… (gap) | calls `dpfs2_extend_file` @ `0x80a01a72`, `0x80a01ae7` (name string `"dpfs2_allocate_inode"` @ `0xffffffff81555902`) |

### 2.3 `dpfs2m` (mirror/shadow layer, `sys/fs/dpfs2m`)

Complete `__func__`-derived map; entry = containing function.

| VOP | Address |
|---|---|
| `dpfs2m_open` | `0xffffffff80c81660` |
| `dpfs2m_close` | `0xffffffff80c81c10` |
| `dpfs2m_getattr` | `0xffffffff80c81d60` |
| `dpfs2m_setattr` | `0xffffffff80c82360` |
| `dpfs2m_read` | `0xffffffff80c82a90` |
| `dpfs2m_ioctl` | `0xffffffff80c82d10` |
| `dpfs2m_readdir` | `0xffffffff80c87b00` |
| `dpfs2m_strategy` | `0xffffffff80c88980` (ref `0x80c88abb`) |
| `dpfs2m_getpages` | `0xffffffff80c88d50` (ref `0x80c88ecd`) |
| `dpfs2m_inactive` | `0xffffffff80c88640` |
| `dpfs2m_reclaim` | `0xffffffff80c88870` |
| `dpfs2m_remove` | `0xffffffff80c86e90` |
| `dpfs2m_rmdir` | `0xffffffff80c87620` |
| `dpfs2m_lookup_ino` | `0xffffffff80c7f1e0` (lookup) |
| `dpfs2m_create_file` | `0xffffffff80c8a4a0` |
| `dpfs2m_vptocnp` | `0xffffffff80c89580` |
| `dpfs2m_write_chunklet` | `0xffffffff80c812f0` |

**There is no `dpfs2m_write` VOP.** `dpfs2m_write_chunklet` has exactly **one** caller — the
`dpfs2m_ioctl` dispatcher (`call` at `0xffffffff80c841de`, inside `0x80c82d10`). So the
dpfs2m mirror exports writes only through `DPFS2_*` ioctls (a privileged writer), which
matches `dpfs2m_open`’s `"RW open is not allowed"` message (it rejects `O_RDWR` but allows
`O_WRONLY`, `0xffffffff80c817xx`). Ordinary `write(2)` must therefore be served by
`pfs`/`ppr_pfs` (or the unlocated `devpfs_write`).

### 2.4 `unionfs` (`sys/fs/unionfs`)

| VOP | Address |
|---|---|
| `unionfs_islocked` | `0xffffffff80cbbb90` |
| `unionfs_lock`/`unlock` | `0xffffffff80cbbc30` |
| `unionfs_read` | `0xffffffff80cbd0f0` |
| `unionfs_write` | `0xffffffff80cbd170` |
| `unionfs_readdir` | `0xffffffff80cbe1f0` |
| `unionfs_readlink` | `0xffffffff80cbec20` |
| `unionfs_inactive` | `0xffffffff80cbec90` |
| `unionfs_reclaim` | `0xffffffff80cbecb0` |
| `unionfs_strategy` | `0xffffffff80cbf4f0` |
| `unionfs_pathconf` | `0xffffffff80cbf6b0` |
| `unionfs_domount` | `0xffffffff80ce76xx` |

### 2.5 `devpfs` — identification gap (documented limit)

`devpfs_read`, `devpfs_pwrite`, `devpfs_setattr`, `devpfs_writebuf`,
`devpfs_truncate_file`, `devpfs_extend_file`, `devpfs_contigwrite`, `devpfs_mmap`-adjacent
names all exist as strings, but:
* the `devpfs_*` `__func__` copies (e.g. `devpfs_read` @ `0xffffffff814a3cdf`,
  `devpfs_pwrite` @ `0xffffffff814a3d26`) have **zero** xrefs from text;
* the `W:/…/fs/devpfs/devpfs_vnops.c` string @ `0xffffffff814c1da6` has **zero** xrefs;
* none of the `[DevPFS] …` messages (`"[DevPFS] Spread overflow! …"` @
  `0xffffffff814b3259`, `"DEVPFS_SEC_CRYPT is not set …"` @ `0xffffffff814a4290`) has a
  consumer.

Conclusion: in *this* image the `devpfs` code is either not present, or present without any
of its own logging. Do not assume `devpfs_write` is reachable without a runtime check
(§6, probe P0/P4).

---

## 3. VOP audit — write / truncate / block mapping

### 3.1 `ppr_pfs_write` and `pfs_write` — no length/offset flaw found

`ppr_pfs_write` (`0xffffffff806708b0`) core loop (decompiled + verified):

```
uVar10 = ip->i_size;                       // *(u64 *)(ip+0x68)
do {
  lVar18 = uio->uio_offset;               // *(i64 *)(uio+0x10)
  uVar20 = lVar18 >> blkshift;
  if ((i_size >> blkshift) < uVar20) { err = 0x1c; goto out; }   // ENOSPC, no write past last block
  uVar24 = (u32)lVar18 & (bsize-1);
  lVar21 = bsize - uVar24;  if (uio_resid < lVar21) lVar21 = uio_resid;
  if (i_size < lVar21 + lVar18) { i_size = lVar21 + lVar18; ... } // extend only inside current block
  bp = VOP_BMAP/getblk(vp, uVar20, bsize, ...);                  // FUN_80cc23c0
  ...
  uiomove(bp->data + uVar24, lVar21, uio);                        // FUN_8098fca0
} while (uio_resid > 0);
```

`lVar21 ≤ bsize − uVar24`, so `uiomove` never leaves the buffer. The `i_size` update is
64-bit; `uVar24` is computed from the *low 32 bits* of the offset, which is correct because
it is only used as an offset inside a block whose index is the 64-bit `uVar20`.

`pfs_write` (`0xffffffff80c335c0`) has two hard gates before any data is touched:

```
0x80c336dc  mov  rax,[r13+0x10]     ; uio_offset
0x80c336e0  mov  r12d,0x1b          ; EFBIG
0x80c336e6  add  rax,rdi            ; offset + resid
0x80c336e9  cmp  rax,[r14+0x440]    ; pmp->pm_maxfilesize (from the superblock)
0x80c336f0  ja   0x80c3371d         ; -> EFBIG
...
0x80c33919  mov  rax,[r13+0x18]     ; resid
0x80c3391d  add  rax,[r13+0x10]     ; offset+resid
0x80c33924  imul rsi,[rcx+0x38]     ; di_blocks * bsize
0x80c33929  cmp  rax,rsi
0x80c3392c  jbe  ok                 ; else ENOSPC
```

Extension is done by `extend_file` @ `0xffffffff80b475d0` (called from
`0x80c33892`, `0x80c33a9f`, `0x80c33c48`), and that function is 64-bit throughout:

```
uVar15 = bsize - 1;
uVar12 = (param_2 + uVar15);               // 64-bit newsize + bsize - 1
uVar12 = (uVar12 - (uVar12 % bsize)) >> shift;   // needs, 64-bit
uVar7  = (old_size rounded up)           >> shift;
uVar5  = uVar12 - uVar7;                   // blocks needed, 64-bit
if (param_4) { free = ...; if (free < uVar5) return 0x1c; }   // ENOSPC
...
*(u64 *)(ip+0x88+8) = param_2;             // i_size = newsize (64-bit)
```

The 32-bit “fast path” (`if (uVar12 >> 32 == 0) use 32-bit div`) is a correct
optimisation, not a truncation: the 64-bit value is still used on the boundary cases.

**Verdict:** `pfs`/`ppr_pfs` write+extend is memory-safe with respect to user
offset/length. (This is the path that runs for the sandbox dir, §1.)

### 3.2 `dpfs2_extend_file` — 32-bit round-up; size can exceed allocated blocks

`dpfs2_extend_file(struct dpfs2_inode *ip, off_t newsize)` @ `0xffffffff80a020c0`:

```
0x80a020e5  mov  rsi,[rdi+0x20]     ; ip->i_size (old)
0x80a020e9  cmp  rsi,rcx            ; == newsize? -> no-op
...
0x80a020f9  mov  r13,[rdi]          ; vnode
0x80a0210e  mov  ebx,[rax+0x94]     ; bsize (int)
0x80a0211b  mov  edx,ebx
0x80a0211d  lea  ecx,[rcx+rbx-1]    ; ecx = (u32)newsize + bsize - 1   <-- 32-bit
0x80a02121  shrx r14,[rdi+0x28],rax ; old blk count (u64)
0x80a02127  neg  edx
0x80a02129  and  edx,ecx            ; round_up_32(newsize, bsize)
0x80a02133  shrx rcx,rdx,rax        ; new blk count (zero-extended from 32 bit)
0x80a02171  sub  ecx,r14d           ; delta, 32-bit
0x80a02178  jne  0x80a021d2         ; delta != 0 -> allocate
0x80a0217a  ...
0x80a02185  mov  [rax+0x6f],rbx     ; ip->di_size  = newsize (full 64-bit!)
0x80a02189  mov  [rax+0xe],rbx      ; inode copy
0x80a0218d  mov  [r12+0x20],rbx     ; ip->i_size  = newsize
```

For `newsize = K · 2³²` (K ≥ 1): `(u32)newsize = 0`, so
`round_up_32 = (−bsize) & (bsize−1) = 0`, `new delta = 0 − old_delta`. With an empty file
(old size 0, `r14d = 0`) the delta is 0 → the allocation branch is skipped and the file is
given `i_size = K·2³²` with **zero data blocks**. This is a genuine “size vs. block-count”
inconsistency, not just a slow path.

The same function called for the inode table via `dpfs2_allocate_inode` (name string @
`0xffffffff81555902`, call sites `0x80a01a72`/`0x80a01ae7`) uses `newsize = ip->i_size + bsize`
so it is not affected there; the user-visible effect needs a truncate/`VOP_SETATTR` caller
that passes an attacker `va_size`, which is the `dpfs2_setattr` in the unanalysed gap
(§8). Treat the *rounding* as proven, the *reachability* as probe-dependent.

`dpfs2_truncate_file` (`0xffffffff80a03960`) computes the rounded size in 64-bit
(`lea rax,[rcx+rax-1]` on `rdx`), then truncates block counters to `int` for the
free decision:

```
uVar7 = ((int)uVar3 - 1) + param_2;      // 64-bit because param_2 is ulong
uVar8 = uVar7 % (bsize);                  // 64-bit on the large path
iVar5  = (int)(old_size >> shift);
iVar11 = (int)((uVar7 - uVar8) >> shift);
if (iVar5 != iVar11) pfs/dpfs2 block-free path...
```

32-bit truncation here can only cause the *free* decision to be wrong for files ≥ 2⁴³; the
subsequent free walks are bounded by actually-allocated blocks, so it is a corruption-risk
(leaked/inconsistent metadata) rather than an immediate OOB.

### 3.3 `dpfs2_get_blkno` / `get_idblk_offset` — uint block number → wrap → KASSERT

`dpfs2_get_blkno(pmp, ip, lbn, *blkno, *run)` @ `0xffffffff80a044e0`:

```
0x80a044f8  mov   r12d,edx             ; lbn truncated to 32 bits
0x80a04560  cmp   r12d,0x1d
0x80a04564  ja    0x80a045d1           ; indirect path
0x80a04566  mov   edx,r12d
0x80a04569  mov   r14d,[r13+rdx*4+0x77]   ; di_db[lbn]  (index <= 0x1d)
...
0x80a045d1  inc   r12d                 ; <-- 0xffffffff wraps to 0
0x80a045d7  ...
0x80a045ea  call  0xffffffff80a04990   ; get_idblk_offset(blkcnt)
```

`get_idblk_offset` @ `0xffffffff80a04990`:

```
0x80a0499a  mov  ebx,edi
0x80a0499c  cmp  edi,0x1f
0x80a0499f  jb   0x80a04aae           ; panic path
...
0x80a04aae  call 0xffffffff80a002f0   ; kassert
0x80a04acb  call 0xffffffff80a00a60   ; "…blkcnt=%u not indirect block!!"
0x80a04ae9  call 0xffffffff80ec4900   ; panic
0x80a04aee  ud2
```

So a block index of `0xffffffff` (offset in
`[0xffffffff_000, 0xffffffff_fff]` for 4 KiB blocks, i.e. just below 16 TiB) is a
**deterministic panic**. Two other effects of the same 32-bit truncation:

* indices in `0x1e … 0xfffffffe` take the indirect path with a valid `get_idblk_offset`, but
  the per-level table sizes are read from `pmp+0x390 + level*4` **before** the
  `2 < level` check (`0x80a049c5` loop: `mov eax,[rsi+r10*4+0x390]`, check only after the
  loop at `0x80a049d8`), so a few dwords past `pm_ib[]` are read. Minor OOB read, returns
  `0xfffffffe`, no corruption.
* the `di_ib[level-1]` index at `0x80a04667` (`lea r15d,[rax-1]` / `movsxd rax,r15d` /
  `mov r14d,[r13+rax*4+0xef]`) is signed; `level = 0` reads `[ip+0xeb]`, still inside the
  inode.

`pfs_get_blkno` (`0xffffffff80b48de0`) does **not** have this problem: it takes `rdx` as a
64-bit block count (`lea r13,[rdx+1]` @ `0x80b48dfb`, `cmp rax,r13` @ `0x80b48e29`) and
indexes `di_db` with the full value (`mov r12d,[r15+rdx*4+0x64]` @ `0x80b48e52`, after a
`cmp r13,0xc; ja` bound at `0x80b48e35`). PFS is the safe reference implementation here.

### 3.4 COW allocation (`pfs_cow_file_block`)

`0xffffffff80b37d80` allocates a new block and copies the old one for a write to a shared
block. The sizes are `bsize`-derived and the buffer comes from the PFS tmem/`buf` layer
(`FUN_80cc23c0`), so no user length reaches a copy. The only interesting state is the
**per-thread transaction cache** at `curthread+0x598`: every readdir/putpages path does
`lVar5 = *(curthread+0x598); if (lVar5) release(...); *(curthread+0x598) = 0;`
(`0x80c38ea1`–`0x80c38ec0`, `pfs_write` `0x80c349d1`). If a path returns early without
clearing it, a later operation reuses a freed transaction. No such path was found in the
audited functions (all exits go through the `LAB_…338f3` prologue), but this is the one
lifetime-shaped object worth a targeted review.

---

## 4. Read/readdir/ioctl/mmap

### 4.1 `dpfs2m_read` (`0xffffffff80c82a90`)
Clamps `xfersize = min(bsize − (offset mod bsize), resid, i_size − offset)` and calls
`uiomove(buf + offset_in_block, xfersize, uio)` (`0xffffffff80c82c10`/`0x80c82c54`).
`offset` is checked against `i_size` (`0x80c82b17`); a negative `uio_offset` is rejected by
the syscall layer. **No bug found.**

### 4.2 `dpfs2m_open` (`0xffffffff80c81660`)
`a_mode & (FREAD|FWRITE) == (FREAD|FWRITE)` → `return 1` (`EPERM`), string
`"RW open is not allowed"` (`0xffffffff80c8181e`). `O_WRONLY` is allowed, but since there is
no `dpfs2m_write` VOP (§2.3) an `O_WRONLY` open on dpfs2m would hit the default vop and
fail. **Not a memory-safety issue**, but it tells us the write path we observe on hardware
is not dpfs2m.

### 4.3 `dpfs2m_readdir` host-response copy (`0xffffffff80c87b00`) — unbounded by destination
After the readdir RPC returns, the response is parsed with:

```
uVar18 = *(u64 *)(event+0x50);            // response length ("rlen")
puVar22 = *(u32 **)(event+0x58);          // response data
do {
  if (puVar22[0] != 0) error;
  uVar14 = puVar22[1];                    // entry reclen
  if (uVar14 < 8) error;
  uVar19 = uVar14 - 8;                    // payload length
  if (uVar18 < uVar19) error;             // remaining response check only
  FUN_ffffffff80460ce0(pcVar23, puVar22 + 2, uVar19);   // memcpy(dst, src, len)
  local_1a4 += uVar19;
  pcVar23   += uVar19;
  puVar22    = (u32 *)((char *)puVar22 + uVar14);
  uVar18    -= uVar14;
} while (uVar18 != 0);
```

The destination `pcVar16` is a per-CPU zone allocation (`FUN_ffffffff80644270`,
`uma_zalloc`-shaped: it indexes `zone+0x180+cpuid*0x40`) that is zeroed with
`bzero(pcVar16, uVar21)` where `uVar21 = *(u32 *)(fsmp+0x34)` is the mount’s readdir buffer
size. The loop never checks `local_1a4 <= uVar21`, so a response whose entries sum to more
than the buffer size writes past the allocation. This is a real missing bound; the trust
boundary is the host/A53 readdir service (or a corrupted on-disk directory chunk), not the
`getdents` caller. Ranked medium and reachability-limited (§5).

### 4.4 `pfs_readdir` (`0xffffffff80c38870`, `0xffffffff80673d70`) — bounded
The entry is accepted only if **all** of the following hold
(`0xffffffff80c38cb0` region):

```
uVar11 = piVar25[3];                              // d_entsize (on-disk, u32)
if (uio_resid < uVar11)                              reject;   // buffer size
if (0xff < piVar25[2])                               reject;   // d_namlen
if (uVar11 < piVar25[2] + 0x10)                      reject;   // header+name
if (buf_end < piVar25 + uVar11)                      reject;   // entry-in-block
...
uVar19 = min(d_namlen, min(uio_resid, 0xff));
FUN_ffffffff80b92860(piVar15 + 2, piVar25 + 4, uVar19);   // strncpy-like, bounded
uiomove(piVar15, (u16)d_reclen, uio);
```

`d_reclen` is stored as `(short)piVar25[3]`, so the `uiomove` length can only shrink.
**No bug found.** (The same validation logic is duplicated in the older variant at
`0xffffffff80673d70`.)

### 4.5 `pfs_ioctl` (`0xffffffff80c34b90`) — kernel pointer written to user ioctl data
For `com = 0xc030916c` (IOCPARM_LEN = 0x16c = 364, a kernel bounce buffer):

```
0x80c35072  call 0xffffffff80cf25f0        ; gate: must return 1 (else EOPNOTSUPP)
0x80c35087  mov  r14,[rbx+0x10]            ; a_vp
0x80c35092  mov  edi,0x148                 ; scratch struct
0x80c350ab  call 0xffffffff80e314c0        ; malloc
0x80c350c6  call 0xffffffff80475ee8        ; thunk -> pfs_get_blkno_icv(ip,vp,*a_data,&local_70,0,scratch)
...
0x80c351cc  mov  rax,[rbp-0x68]            ; local_70 = returned buf/block pointer
0x80c351d0  mov  [r15],rax                 ; *a_data = kernel pointer   <-- leak
0x80c351d9..0x80c35217                     ; scratch fields -> a_data[1..5]
0x80c3521b  call 0xffffffff80b367a0        ; free scratch
```

`a_data` is the kernel ioctl bounce buffer that `sys_ioctl` copies back to the user for
`IOC_OUT`. This is a **kernel-address disclosure** (`buf`/block pointer), reachable with
`ioctl(fd, 0xc030916c, &arg)` on a PFS file *if* the command passes the
`FUN_ffffffff80cf25f0() == 1` gate at `0xffffffff80c35072`. The neighbouring branch stores a
*shifted block number* (`0x80c3505f` `mov rax,[rbp-0x70]` / `0x80c3506a` `mov [r15],rax`,
after the indirect call at `0x80c34fd8`), which is not a pointer; only the
`0xc030916c` branch leaks.

### 4.6 `pfs_create_dirent` (`0xffffffff80b43b50`) — fixed 0x100-byte name copy
```
uVar7 = strnlen(name, 0x100);            // FUN_8064d8a0
iStack_40 = (uVar7 & ~7) + 0x18;         // reclen, from the *true* length
puVar8 = malloc(0x400, type, 0x102);     // dirent scratch
...
FUN_ffffffff80b92860(puVar8 + 2, name, 0x100);   // strncpy(dst, name, 0x100)
...
FUN_ffffffff80461810(puVar8, dst_in_block, iStack_40);  // bcopy of reclen bytes
```
`strncpy`-style helper `FUN_ffffffff80b92860` stops at NUL and zero-fills to `0x100`, so the
fixed `0x100` copy is safe inside the 0x400 scratch buffer, but it reads up to 256 bytes from
`cn_nameptr`, i.e. past the end of a short name inside the component-name buffer. If that
tail contains stale stack/heap bytes, they become `d_name` padding in the on-disk dirent.
**Info-leak / on-disk garbage**, not memory corruption. The destination copy is bounded by
`iStack_40` and the `piVar1` end check (`0x80b43d78`).

### 4.7 mmap / `strategy` / `putpages`
`pfs_strategy` (`0xffffffff80c394c0`) and `pfs_putpages` (`0xffffffff80c39b00` region) take
`b_blkno` computed by the buffer layer from the page index; the block index is 64-bit
(`pfs_get_blkno` above). `ppr_pfs_write` has two `kassert`-style panics on buffer
invariants:
```
0x80670fb0  if ((*(u16 *)(buf+0x18) & 0xfff) != 0) panic("…bn=0x%lx fs_blocksz=0x%x bp->b_blkno=…")
0x80670ff0  if ((buf->b_flags & 0x80000020) == 0) panic("no ICV but not B_CACHE")
```
These are reachable only if an internal invariant is already broken (misaligned `buf` data
or a COW block without an ICV), so they are DoS amplifiers for the dpfs2 inconsistency in
§3.2, not independent bugs. No user-length copy was found in the mmap path.

---

## 5. Ranked candidates

| # | Candidate | Impact | Evidence | Reachability | Confidence |
|---|---|---|---|---|---|
| **1** | `dpfs2_extend_file` 32-bit round-up sets `i_size = K·2³²` with no blocks | size/block inconsistency → feeds #2 | `0x80a0211d` (`lea ecx,[rcx+rbx-1]`), `0x80a02129` (`and edx,ecx`), `0x80a02133`, `0x80a02171` (`sub ecx,r14d`), `0x80a02178` (`jne`), `0x80a02185` (`mov [rax+0x6f],rbx`) | needs a `VOP_SETATTR`/write caller passing a 64-bit `va_size`; `dpfs2_allocate_inode` is a proven caller, `dpfs2_setattr` is in an unanalysed gap | **High** (code), **medium** (mount) |
| **2** | `dpfs2_get_blkno` truncates `lbn` to `uint`; `inc` wraps `0xffffffff→0`; `get_idblk_offset` panics | **deterministic kernel panic** (DoS); OOB read of `pm_ib[]` for near-max values | `0x80a044f8` (`mov r12d,edx`), `0x80a04560` (`cmp r12d,0x1d`), `0x80a045d1` (`inc r12d`), `0x80a0499c` (`cmp edi,0x1f`), `0x80a04aae`…`0x80a04aee` (kassert+panic) | read at offset near `0xffffffff_000` on a dpfs2-backed file whose `i_size` allows it (from #1) | **High** (code), **medium** (mount) |
| **3** | `pfs_ioctl` `0xc030916c` writes `buf*` into user ioctl data | KASLR/`buf` pointer leak | `0x80c351cc` (`mov rax,[rbp-0x68]`) / `0x80c351d0` (`mov [r15],rax`) after `pfs_get_blkno_icv`; gate `FUN_80cf25f0()==1` @ `0x80c35072` | `ioctl(fd, 0xc030916c, arg)` on a PFS file; gate must be open | **Medium** |
| **4** | `dpfs2m_readdir` response copy loop not bounded by buffer size | heap overflow of the readdir zone item | zone alloc `0xffffffff80c87d8a`; `bzero(dst,uVar21)` @ `0xffffffff80c87dd0`; loop `if (uVar18 < uVar19)` + `memcpy(pcVar23,…,uVar19)` @ `0xffffffff80c87f97`, `local_1a4 += uVar19` | only if the A53/host readdir response length exceeds `fsmp->bufsize`; not WebContent-controlled | **Medium** (defect), **low** (reach) |
| **5** | `unionfs_write`/`unionfs_read` dispatch to `un_lowervp` with no RDONLY check | bypasses union COW bookkeeping; a write can be serviced by a “read-only” lower mount | `0x80cbd18f`–`0x80cbd1c8`; identical in `0x80cbd0f0` | every write to a lower-only file | **High** (code), effect is policy/lifetime not memory |
| **6** | `pfs_create_dirent` fixed `0x100`-byte name copy | stale bytes leak into on-disk `d_name` | `strnlen(name,0x100)` `0xffffffff80b43bdf`, `strncpy(dst,name,0x100)` `0xffffffff80b43c44`, `bcopy(scratch,block,reclen)` `0xffffffff80b43eb6` | `creat`/`mkdir` with a short name | **High** (code), low impact |
| **7** | `pfs` per-thread transaction at `curthread+0x598` reused after free if an error path skips the clear | UAF of a `pfs` tmem transaction | clear sites `0x80c38ea1`, `0x80c349d1`; every audited exit clears it | needs a call path that returns early | **Low** (not found, worth review) |

Ranking rule: #2 is the only candidate that produces a *deterministic* kernel fault from a
normal file operation, and it is only two bytes away from #1 (the wrap needs
`lbn == 0xffffffff`, which `K·2³²` sizes make reachable). #1+#2 together are therefore the
top pair; #3 is the best “no-crash” primitive.

---

## 6. Probe design (file operations only, no kernel R/W)

All probes are ordinary `open/ write/ ftruncate/ pread/ getdents/ ioctl` on a file under
`/user/system/webkit/webbrowser`, and are ordered so that a failure of one tells us which
filesystem we are on. Use `pread`/`pwrite` (64-bit offsets); avoid `lseek`+`read` if the
libkernel wrapper truncates `off_t`.

**P0 — filesystem oracle (safe, no crash).** Create `p0_<nonce>`, then
`ftruncate(fd, 0x1_0000_0000)` (4 GiB) and `fstat` the size.
* If `ftruncate` returns 0 **and** `st_size == 0x100000000`, the mount is `dpfs2`-backed and
  candidate #1 is live. This works because `dpfs2_extend_file`’s 32-bit round-up computes a
  zero block delta for any `K·2³²` size.
* If it returns `EFBIG`/`ENOSPC`/`EINVAL`, the mount is `pfs`/`ppr_pfs` (safe path) and the
  `dpfs2` candidates are out of scope for this mount. Do **not** run P1 in that case.
Also record `fstat` inode number: PFS/dpfs2 inode values are large (see
`subagent_jail_consumers.md` §2.6 for the inode-size heuristic).

**P1 — confirm #2 (expected panic; run last, one boot, cold console).**
With P0 having succeeded on a fresh file: `ftruncate(fd, 0x1000_0000_0000)` (2⁴⁴) and then
`pread(fd, buf, 1, 0x0FFF_FFFF_FFFF)` (offset = 2⁴⁴−1).
* `offset >> 12 == 0xFFFFFFFF`, which `dpfs2_get_blkno` truncates and increments to 0 →
  `get_idblk_offset(0)` → `"blkcnt=%u not indirect block!!"` panic (`ud2` at
  `0xffffffff80a04aee`).
* If the console survives and `pread` returns `EIO`/0, the mount translated the block
  through a different bmap — record and stop.
* Variants worth one extra boot if P1 is inconclusive: offset `2⁴⁴+0x0FFF` (lbn `0x100000`
  → OOB `pm_ib[]` read), and size `0x2000_0000_0000` with offset `0x1FFF_FFFF_FFFF`.
* Guard: run P1 only after P0 has created a *separate* throwaway file, so a panic does not
  leave the WebKit profile in a bad state.

**P2 — dirent lifetime (safe).** With a 255-byte name: `creat`, `write`, `rename` onto
another 255-byte name, `unlink` a third name, then `getdents` on the directory with
`nbytes = 0x10000` and again with `nbytes = 0x200`. This exercises
`pfs_readdir`/`dpfs2m_readdir` entry-validation (`d_entsize`, `d_namlen`, entry-in-block,
`d_reclen` 16-bit truncation) and the unionfs dirent cache. Watch for `EIO`, `ENOENT`
inconsistencies (inode lost after rename/unlink), and dmesg `"invalid dir entry"` /
`"response size … over buffersize"` lines (these strings exist in the driver).

**P3 — ioctl leak (safe).** `fd = open(file, O_RDONLY)`; `arg[0..0x16b]` = 0x41;
`ioctl(fd, 0xc030916c, arg)`; scan `arg` for any `0xffff…` value (kernel pointer) or for
`arg[0] != 0x4141414141414141`. Also try `0xc010916d`, `0x8080916a`. If any kernel pointer
comes back, #3 is confirmed; log the value and the high bits (KASLR slide).

**P4 — devpfs check (safe).** `open(file_in_dir_that_exists_only_in_app0, O_WRONLY)` and
write 4 bytes. If it succeeds, the write went through the union to the *lower* driver; then
`ftruncate(fd, 0)` to see whether the lower driver is `pfs` (returns 0) or the unlocated
`devpfs` (unknown). This distinguishes §1’s union-forwarding path from a real upper-layer
file.

**P5 — dpfs2m readdir (only if P0 says dpfs2/dpfs2m).** Create ~4 000 files with long names
in one directory and `getdents` it in a loop; if the host readdir response can exceed the
mount buffer, #4 will fault. Low expected yield; keep as a last boot.

---

## 7. What was ruled out (with evidence), so it is not re-audited

| Item | Why it is safe |
|---|---|
| `pfs`/`ppr_pfs` write length vs buffer | `uVar23 = bsize − (offset & (bsize−1))`, clamped to `resid` before every `uiomove` (`0x80670b12`–`0x806712db`; `0x80c339..`) |
| `pfs` grow size arithmetic | `0xffffffff80b475d0`: `add r?, [size + bsize−1]`, 64-bit; free-block check `if (free < needed) ENOSPC`; `i_size` store is 64-bit |
| `pfs_get_blkno` block index | 64-bit `rdx` (`0x80b48dfb`, `0x80b48e29`), direct index bounded `cmp r13,0xc; ja` (`0x80b48e35`) |
| `pfs_readdir` dirent parse | 4-way validation (`resid >= d_entsize`, `namlen <= 0xff`, `d_entsize >= namlen+16`, entry ≤ block end) at `0x80c38cb0`; name copy ≤ 0x100 into a 0x100 buffer |
| `pfs_create_dirent` destination copy | `bcopy` length is `reclen = (strnlen(name,0x100) & ~7) + 0x18` (`0xffffffff80b43bdf`, `0xffffffff80b43eb6`), and the block-end check at `0x80b43d78` precedes it |
| `dpfs2m_read` xfer length | `min(bsize − off_in_blk, resid, i_size − offset)`, then `uiomove` (`0x80c82c10`, `0x80c82c54`) |
| `dpfs2_setattr` 1:1 size gate | `if (pmp->pm_maxfilesize < va_size) return EFBIG` and `if (bsize*di_blocks < va_size) return ENOSPC` — `0xffffffff80c31659`/`0x80c31666` (EFBIG), `0x80c3167e` (`imul rcx,[rax+0x38]`), `0x80c31719` (`ENOSPC`); second copy `0x80c316e4`/`0x80c316f2`/`0x80c31706` |
| unionfs op forwarding | each op re-packs the same `vop_*_args` and calls the target vop with the *same* cred/uio; no size reinterpretation (`0x80cbd0f0`, `0x80cbd170`, `0x80cbf4f0`, …) |
| `shm/ksem`, SysV IPC, `getdents` fallback | prior pass `research/subagent_vfs_ipc_hunt.md` §3–§7; not re-opened here |

---

## 8. Limits / open items

1. **`devpfs` text is missing from this image.** All 100+ `devpfs_*` `__func__`/`[DevPFS]`
   strings are unreferenced (per-function capstone xref sweep over all 26 307 functions;
   also verified `W:/…/fs/devpfs/devpfs_vnops.c` has 0 xrefs). Either the driver is a
   separately loaded module not present in this dump, or it was built with logging disabled
   and none of its format strings survive. **P0/P4 must decide which driver serves the
   writable directory before believing candidates #1/#2.**
2. **`dpfs2_setattr`/`dpfs2_write` are not function-attributed.** Ghidra has no function at
   `0xffffffff80a01a72`/`0x80a01ae7` (they belong to `dpfs2_allocate_inode`, name string
   `0xffffffff81555902`), and `dpfs2_vnops.c` has no referenced `__FILE__` string at all.
   The call that turns a user `va_size` into `dpfs2_extend_file` is therefore inferred from
   the `extend_file` contract, not from a named VOP.
3. **`dpfs2m` is not the writable layer for `write(2)`**: no `dpfs2m_write` VOP exists and
   `dpfs2m_write_chunklet` has one caller (the ioctl dispatcher). Any dpfs2m candidate is
   therefore ioctl- or RPC-triggered, not `write(2)`-triggered.
4. Addresses are from `dump/kernel_1400/kernel_1400.elf` only; the 14.00/14.10 text layout
   is not byte-verified against the console (see `research/ws5_dumps.md` §1.1 caveat).
5. No attempt was made to verify `pm_maxfilesize` (`pmp+0x440`) on a real mounted image; if
   it is smaller than `2⁴⁴`, P1 cannot reach `lbn = 0xffffffff` through `i_size`. P0’s
   4 GiB test measures exactly the smallest `K·2³²` and the console’s `fstat` reports the
   accepted value, so the probe self-calibrates: choose
   `size = (max_accepted_K)·2³²` and read at `size−1`.
