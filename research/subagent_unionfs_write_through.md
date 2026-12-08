# Static audit — unionfs/PFS write-through: can a uid-1 WebContent process modify a file in the read-only system tree?

**Target:** `dump/kernel_1400/kernel_1400.elf` (PS5 14.00, build root `J03984597`); cross-check
`dump/kernel.elf` (14.22, `J04018345`).
**Reachability target:** WebContent, uid 1, `is_in_sandbox=1` (probes 169–174, 553–560).
**Status:** static only, 2026-12-07. No hardware run, no patch, no commit/push/upload.
Only this file was written.
**Method:** capstone 5 linear disassembly of the raw ELF. Text `VA 0xffffffff80210000 @ file 0x10000`,
so `file = VA − 0xffffffff80200000` for text. All addresses are kernel VAs. Ghidra names were not
trusted; every claim below is an instruction-level reading. `PROVEN` = read from bytes; `INFERRED`
= follows from a PROVEN mechanism plus a documented/policy fact; `HYPOTHESIS` = needs a probe.

**Prior work read first:** `research/subagent_pfs_audit.md` (candidate #5, the unionfs/lower model,
probe P4), `research/subagent_vfs_vm_lifetime.md` (pfs ftruncate / unionfs lifetime),
`research/subagent_jail_consumers.md` (the `common`/`common_ex` alias model, `m2bfs_lookup`),
`research/subagent_font_cert_consumer.md`, `research/subagent_media_save_consumer.md`,
`research/subagent_pagecache_weaponize.md`, `research/bug_class_coverage.md`,
`research/hardware_results.md` (probes 553–560).

---

## 0. Verdict

**Not a system-file write / sandbox escape on 14.00. The `unionfs_write → VOP_WRITE(un_lowervp)` path
is real in the bytes but is not reachable for a regular file.**

1. `unionfs_write` (`0xffffffff80cbd170`) and `unionfs_read` (`0xffffffff80cbd0f0`) do dispatch to
   `un_uppervp ? un_uppervp : un_lowervp` with **no `MNT_RDONLY` test** — the prior report's
   candidate #5 is confirmed at the instruction level. **PROVEN.**
2. But a writable fd on a lower-only **regular file** cannot be obtained:
   * `open()` runs `VOP_ACCESS` **before** `VOP_OPEN` (`0xffffffff808ba898` then `0xffffffff808ba9ab`);
   * `unionfs_access` (`0xffffffff80cbcca0`) returns **EROFS** for VWRITE on `VREG`/`VDIR`/`VLNK`
     when the *union mount* is `MNT_RDONLY`, and otherwise forwards the access check to the target
     vnode — for a lower-only file that is `pfs_access` (`0xffffffff80c308c0`), which returns
     **EROFS** for VWRITE when the **pfs mount** is `MNT_RDONLY`;
   * if the union mount is writable, `unionfs_open` (`0xffffffff80cbc880`) **copies the file up** on
     `FWRITE` for a `VREG` lower (`0xffffffff80c5c3a0` = `unionfs_copyfile`) and then opens the *upper*;
     a copy-up or open failure is returned, not ignored.
   So a `VREG` write always lands on an upper copy or is refused. **PROVEN.**
3. The lower fallback can only be reached for a **non-VREG** lower node (device/FIFO/socket), where
   writing the node is the node's business, not a system-file write. **PROVEN** (decision tree §3).
4. `unionfs_remove` does **not** clear `un_uppervp`; the only site that clears `un_uppervp` is
   `unionfs_noderem`, called only from `unionfs_reclaim`, i.e. with `v_usecount == 0`. The
   "unlink the upper, then write through the still-open fd" bypass therefore does not exist here.
   **PROVEN.**
5. `pfs_write` (`0xffffffff80c335c0`) has **no** mount-flag check (standard FreeBSD contract: the
   read-only check is at open/access time). `pfs_access` and `pfs_setattr` (`0xffffffff80c312a0`) do
   enforce `MNT_RDONLY`; `pfs_mount` (`0xffffffff80c48220`) has both an RW path that **clears**
   `MNT_RDONLY` and an RO path that **sets** it (`"[PPR PFS] SET MNT_RDONLY!!"`). **PROVEN.**
6. The one link not provable statically is *which* path the system image's mount takes at boot
   (userland mount policy, not in the kernel text). That is the only thing the safe oracle below
   measures. **INFERRED:** the signed system image is mounted `MNT_RDONLY`.
7. Even if (6) were wrong and the system tree were writable, there is **no code-execution consumer**
   reachable: every code container in `common`/`common_ex` is SELF/PRX (signature-verified at load),
   the non-SELF files are fonts/certs (prior reports close that parser lane), and there is no
   config/JSON/startup-script in the tree. **INFERRED (consumer model) + PROVEN (inventory).**

**Boot:** one boot is justified **only** to settle the alias/RO question for the page-cache lane
(§8 O0/O1). It does not change the unionfs-write verdict.

---

## 1. Why the prior slot attribution had to be corrected

The prior `subagent_pfs_audit.md` identified `unionfs_write`/`unionfs_read` correctly, but treated
`0xffffffff80cbcca0` as `unionfs_open`. It is **`unionfs_access`**. The distinction is decisive: the
read-only gate lives in `access`, and the copy-up lives in `open`.

How the slots were recovered (all PROVEN):

* Every `VOP_*` call goes through a stub pair: an 8-byte `e9 rel32; cc cc cc` thunk in the table at
  `0xffffffff80467e00…`, and a dispatcher such as `0xffffffff807951e0`. The dispatcher walks the
  `vop_default` chain and calls `*(v_op + slot)`; the slot offset is the `cmp qword [rdi+slot],0` at the
  head of the dispatcher.
* The per-op descriptor (the first qword of the packed args) names the op:
  `0xffffffff81d1ae78` = `"vop_open"`, `0xffffffff81d1b0f8` = `"vop_access"`,
  `0xffffffff81d1b878` = `"vop_read"`, `0xffffffff81d1b9f8` = `"vop_write"`,
  `0xffffffff81d1b3f8` = `"vop_getattr"`, `0xffffffff81d1b578` = `"vop_setattr"`.
* Dispatcher → slot: `0x807943a0 → +0x40` (open), `0x80794580 → +0x48` (create),
  `0x807946a0 → +0x50` (access), `0x80794a60 → +0x60` (getattr), `0x80794c40 → +0x68` (setattr),
  `0x80795000 → +0x78` (read), `0x807951e0 → +0x80` (write).

The two active vectors (in the RW LOAD segment):

| table | address | open +0x40 | create +0x48 | access +0x50 | getattr +0x60 | setattr +0x68 | read +0x78 | write +0x80 |
|---|---|---|---|---|---|---|---|---|
| **pfs/ppr_pfs** | `0xffffffff827a85e0` | `pfs_open 0x80c30640` | `0x80c30860` | **`pfs_access 0x80c308c0`** | `0x80c309f0` | `0x80c312a0` | `0x80c321d0` | `0x80c335c0` |
| **unionfs** | `0xffffffff82ac64a8` | **`unionfs_open 0x80cbc880`** | `0x80cbcab0` | **`unionfs_access 0x80cbcca0`** | `0x80cbce60` | `0x80cbcfe0` | `0x80cbd0f0` | `0x80cbd170` |

Also recovered (used below): unionfs `vfsops` at `0xffffffff82ac9de8`, first entry (vfs_mount)
thunk `0xffffffff80467fe0 → 0xffffffff80ce73c0` (`unionfs_domount`); pfs `vfsops` at
`0xffffffff827a9210`, first entry thunk `0xffffffff80467ac8 → 0xffffffff80c48220` (`pfs_mount`).

**a_mode encodings (PROVEN from the gates):** `VOP_OPEN` gets `fmode` (`FREAD = 0x1`, `FWRITE = 0x2`,
truncate bit `0x400`), while `VOP_ACCESS` gets `accmode_t` with `VEXEC = 0x40`, `VWRITE = 0x80`,
`VREAD = 0x100`. This is why `pfs_access` tests the sign bit of the mode byte (`test bl,bl`, i.e.
`0x80`), and why `unionfs_open` tests `[a_mode] & 2` (`FWRITE`). Both were cross-checked against the
`fstat`/`open` probes.

---

## 2. The write path, instruction by instruction

### 2.1 `unionfs_write` — the fallback is real, and unconditional

`0xffffffff80cbd170` (function is 0x74 bytes; next function at `0x80cbd1f0`):

```
80cbd187  48 8b 47 08              mov  rax,[rdi+8]        ; args->a_vp
80cbd18b  48 8b 48 10              mov  rcx,[rax+0x10]     ; vp->v_data = unionfs_node
80cbd18f  48 8b 41 08              mov  rax,[rcx+8]        ; un->un_uppervp
80cbd193  48 85 c0                 test rax,rax
80cbd196  75 03                    jne  80cbd19b
80cbd198  48 8b 01                 mov  rax,[rcx]          ; else un->un_lowervp
80cbd19b  48 8b 4f 10              mov  rcx,[rdi+0x10]     ; a_uio
80cbd19f  8b 57 18                 mov  edx,[rdi+0x18]     ; a_ioflag
80cbd1a2  48 8b 77 20              mov  rsi,[rdi+0x20]     ; a_cred
80cbd1a6  4c 8d 05 4b e8 05 01     lea  r8,[rip+0x105e84b] ; &vop_write descriptor
...
80cbd1c4  48 8b 78 08              mov  rdi,[rax+8]        ; target vp->v_op
80cbd1c8  e8 13 80 ad ff           call 0xffffffff807951e0 ; VOP_WRITE(target, args)
```

No `MNT_RDONLY`, no `VOP_ACCESS`, no check that the target is the vnode the caller opened.
`unionfs_read` (`0xffffffff80cbd0f0`) is byte-for-byte the same shape and calls the read dispatcher
`0xffffffff80795000` (`0x80cbd148`). **PROVEN.**

### 2.2 `unionfs_open` — copy-up on `FWRITE` for a lower-only `VREG`

`0xffffffff80cbc880` (+0x40 in the vector), key control flow (bytes abbreviated to the branches):

```
80cbc8a6  rax = [args+8]              ; vp
80cbc8b2  r14 = [vp+0x10]             ; un
80cbc8be  r13 = [un+0]                ; lowervp
80cbc8c1  r12 = [un+8]                ; uppervp
80cbc8c5  call 0xffffffff80c5b420     ; unionfs_get_node_status(un)
80cbc8d1  cmp dword [status+0x18],0   ; upper refcount
80cbc8d5  eax = [status+0x1c]         ; lower refcount
80cbc8dc  cmovg r15,r12               ; prefer upper
...
80cbc8f1  f6 43 10 02  test byte [args+0x10],2   ; a_mode & FWRITE
80cbc8f5  75 46        jne  0xffffffff80cbc93d
...
80cbc904  8b 43 10     mov  eax,[args+0x10]        ; a_mode
80cbc907  a8 02        test al,2                   ; FWRITE
80cbc909  74 43        je   0xffffffff80cbc94e    ; not write -> error/no target
80cbc90b  41 83 bd d4 01 00 00 01  cmp dword [r13+0x1d4],1   ; lowervp->v_type == VREG
80cbc913  75 39        jne  0xffffffff80cbc94e
80cbc915  rdx=[args+0x18] (cred); rcx=[args+0x20] (td)
80cbc91f  a9 00 04 00 00  test eax,0x400        ; copy-contents flag
80cbc927  40 0f 94 c6     sete sil
80cbc92b  e8 70 fa f9 ff  call 0xffffffff80c5c3a0   ; unionfs_copyfile(un, docopy, cred, td)
80cbc930  85 c0           test eax,eax
80cbc932  75 62           jne  0xffffffff80cbc996    ; return the copy error
80cbc934  4d 8b 7e 08     mov  r15,[r14+8]          ; new un->un_uppervp
80cbc938  4d 89 fc        mov  r12,r15
80cbc93b  eb 17           jmp  0xffffffff80cbc954
...
80cbc98d  e8 0e 7a ad ff  call 0xffffffff807943a0   ; VOP_OPEN(target, mode, cred, td)
```

`0xffffffff80c5c3a0` is `unionfs_copyfile` (4-arg shape `un, docopy, cred, td`; it calls the create
dispatcher `0xffffffff80794580` at `0x80c5c5a4`/`0x80c5c5da` and the open dispatcher
`0xffffffff807943a0` at `0x80c5c526`). **PROVEN.**

Consequence: for a lower-only regular file with a write open, the file is copied to the upper and the
write-open is performed on the **upper** vnode. The lower never receives `VOP_WRITE` through this fd.

### 2.3 `unionfs_access` — the read-only gate

`0xffffffff80cbcca0` (+0x50):

```
80cbccc3  rcx = [args+8]              ; vp
80cbccc7  rbx = [args+0x20]           ; a_td
80cbcccb  r15d = [args+0x10]          ; a_accmode
80cbccd3  rdx = [rcx+0x10]            ; un
80cbccd7  r14 = [rdx+0]               ; lowervp
80cbccda  rsi = [[rcx+0x18]+0x298]    ; vp->v_mount->mnt_data (unionfs_mount)
80cbcce1  rdx = [rdx+8]               ; uppervp
80cbcce5  45 84 ff     test r15b,r15b ; accmode & 0x80 == VWRITE ?
80cbcce8  79 0d        jns  0xffffffff80cbccf7
80cbccea  f6 80 98 00 00 00 01  test byte [rax+0x98],1   ; v_mount->mnt_flag & MNT_RDONLY
80cbccf1  0f 85 c5 00 00 00  jne  0xffffffff80cbcdbc
...
80cbcdbc  44 8b 81 d4 01 00 00  mov  r8d,[rcx+0x1d4]     ; v_type
80cbcdc3  41 83 f8 05           cmp  r8d,5
80cbcdc7  0f 87 2a ff ff ff     ja   0xffffffff80cbccf7
80cbcdcd  41 b9 26 00 00 00     mov  r9d,0x26           ; bits 1,2,5
80cbcdd3  b8 1e 00 00 00        mov  eax,0x1e           ; EROFS
80cbcdd8  45 0f a3 c1           bt   r9d,r8d
80cbcddc  72 5a                 jb   0xffffffff80cbce38    ; VREG/VDIR/VLNK -> EROFS
...
; otherwise: target = uppervp ?: lowervp, forward VOP_ACCESS(target,...)
80cbce99  48 8b 41 08           mov  rax,[rcx+8]        ; uppervp
80cbceab  ...                    ; pass target + accmode + cred + td to 0xffffffff807946a0
80cbcefb  48 8b 01              mov  rax,[rcx]          ; else lowervp
```

So: on a read-only union mount, a write-open of a `VREG`/`VDIR`/`VLNK` is refused with **EROFS
(30)** before any copy-up. On a writable union mount, the check is forwarded — and for a lower-only
file the target is the **lower vnode**, i.e. `pfs_access`. **PROVEN.**

### 2.4 `vn_open` checks access before opening

`0xffffffff808ba740`:

```
808ba7d5  89 b5 7c ff ff ff  mov [rbp-0x84],esi          ; save fmode
808ba7b7  41 b9 80 00 00 00  mov r9d,0x80                 ; VWRITE contribution
808ba7ef  47 8d 9c 11 00 40 00 00  lea r11d,[r9+r10+0x4000]  ; build accmode_t
...
808ba898  e8 03 9e ed ff  call 0xffffffff807946a0        ; VOP_ACCESS(vp, accmode, cred, td)
808ba89d  85 c0           test eax,eax
808ba89f  0f 85 da 02 00 00  jne 0xffffffff808bab7f       ; error -> return, no open
...
808ba9ab  e8 f0 99 ed ff  call 0xffffffff807943a0        ; VOP_OPEN(vp, fmode, cred, td, fp)
```

The write path additionally calls `vop_is_text` (`0xffffffff8079a7d0`, slot +0x200,
descriptor `"vop_is_text"`) before the access check — that is the `ETXTBSY` guard, not a
read-only check. **PROVEN.**

### 2.5 `unionfs_remove` / `unionfs_noderem` — no upper-clear on unlink

`unionfs_remove` `0xffffffff80cbd490`: the lower-only branch at `0x80cbd5b4` (`test r12,r12` where
`r12 = un_uppervp`) jumps to `0x80cbd61d`, and with `lowervp != 0` to `0x80cbd668`, which calls
`0xffffffff80c5c230` — the whiteout builder. It does **not** store 0 into `un_uppervp`.

`unionfs_noderem` `0xffffffff80c5aee0` does clear both vnode pointers:

```
80c5af30  48 c7 43 08 00 00 00 00  mov qword [rbx+8],0    ; un_uppervp = NULL
80c5af38  48 c7 03 00 00 00 00     mov qword [rbx],0      ; un_lowervp = NULL
80c5af49  49 c7 45 10 00 00 00 00  mov qword [r13+0x10],0 ; vp->v_data = NULL
```

but its **only** caller is `0xffffffff80cbecbf`, inside `unionfs_reclaim` (`0xffffffff80cbecb0`,
slot +0x100). Reclaim requires `v_usecount == 0`, so no open fd exists when the pointers are cleared.
**PROVEN** (whole-image `e8 rel32` scan for the caller).

Therefore the only way `unionfs_write` sees `un_uppervp == NULL` with a live writable fd is a
**non-`VREG`** lower node (a device/FIFO/socket, where `unionfs_open` deliberately skips copy-up
because `[lowervp+0x1d4] != 1`), or an internal state corruption. Neither is a system-file write.

---

## 3. The lower filesystem: `pfs`/`ppr_pfs`

### 3.1 `pfs_access` rejects VWRITE on `MNT_RDONLY`

`0xffffffff80c308c0` (pfs vector +0x50):

```
80c308e7  8b 5f 10              mov  ebx,[rdi+0x10]     ; accmode
80c308ee  84 db                 test bl,bl              ; VWRITE = 0x80
80c308f0  79 24                 jns  0xffffffff80c30916
80c308f2  41 8b 87 d4 01 00 00  mov  eax,[r15+0x1d4]    ; v_type
80c308f9  ff c8                 dec  eax
80c308fb  83 f8 01              cmp  eax,1              ; VREG(1) or VDIR(2)
80c308fe  77 16                 ja   0xffffffff80c30916
80c30900  49 8b 4f 18           mov  rcx,[r15+0x18]     ; v_mount
80c30904  b8 1e 00 00 00        mov  eax,0x1e           ; EROFS
80c30909  f6 81 98 00 00 00 01  test byte [rcx+0x98],1  ; mnt_flag & MNT_RDONLY
80c30910  0f 85 b4 00 00 00     jne  0xffffffff80c309ca ; return EROFS
```

The check is *before* `vaccess` (`0xffffffff80d86350` at `0x80c3092d`), so a read-only mount reports
EROFS even if the file mode would have allowed uid 1 to write. **PROVEN.**

The `ppr_pfs` twin has the identical check at `0xffffffff8066ff07`–`0xffffffff8066ff30`
(`0x8066ff24` `mov eax,0x1e`, `0x8066ff29` `test byte [rcx+0x98],1`). **PROVEN.**

### 3.2 `pfs_setattr` rejects metadata/truncate writes on `MNT_RDONLY`

`0xffffffff80c312a0` tests `[v_mount+0x98] & 1` at nine sites before any size/mode change:
`0x80c314b3`, `0x80c31502`, `0x80c31548`, `0x80c31615`, `0x80c31808`, `0x80c31819`,
`0x80c318c2`, `0x80c31aa2` (and a related inode-flag test at `0x80c314d8` `[rax+0x368]&1`).
**PROVEN.**

### 3.3 `pfs_write` itself has no read-only test (the standard contract)

`0xffffffff80c335c0` (0x80c335c0–0x80c34b00) contains **no** read of `v_mount->mnt_flag`.
The prologue only reads `vp->v_data` (`[r14+0x10]` → inode), `[inode+0x40]` → superblock,
`[sb+0x20]` = `pm_maxfilesize`, calls the tmem begin `0xffffffff80b378a0`, tests inode flags
`[inode+0x84]&0x10` / `[..+0x410]&1`, then enters the block loop. The prior audit's length/offset
analysis stands. **PROVEN negative for a mount-flag check** — this is *why* the open-time gate is
load-bearing, and why the `unionfs_write → pfs_write` fallback would matter if it were reachable.

### 3.4 `pfs_mount` decides RO vs RW explicitly

`0xffffffff80c48220`:

```
80c4867f  80 a3 98 00 00 00 fe   and byte [rbx+0x98],0xfe   ; clear MNT_RDONLY (RW attach)
...
80c486b9  48 8d 3d db e8 98 00   lea rdi,[rip+0x98e8db]     ; "[PPR PFS] SET MNT_RDONLY!!"
80c486c7  80 8b 98 00 00 00 01   or  byte [rbx+0x98],1      ; set MNT_RDONLY (RO path)
```

The writable attempt is `0xffffffff80a0c2d0(mnt_data, 0, 1)` (`0x80c485bf` `mov edx,1`,
`0x80c485c8` `call`); on success the flow reaches `0x80c4867f` and clears `MNT_RDONLY`. The read-only
attempt is `0xffffffff80a0c2d0(mnt_data, 0, -1)` (`0x80c48616` `mov edx,0xffffffff`, `0x80c4861f`
`call`); on success the flow reaches `0x80c4869c` and sets `MNT_RDONLY` (`0x80c486c7`), printing the
string at `0xffffffff815d6f9b` = `"[PPR PFS] SET MNT_RDONLY!!"`.
So the RO flag is a *mount decision*, not a per-file attribute. **PROVEN.**

### 3.5 `unionfs_domount` propagates the upper mount's `MNT_RDONLY`

`0xffffffff80ce73c0`:

```
80ce73eb  rax = [mp+0x98]            ; mount being created
80ce73f2  test eax,0x4000            ; MNT_ROOTFS
80ce73f7  jne  -> EOPNOTSUPP (0x2d)
80ce73f9  test eax,0x10000           ; MNT_UPDATE
80ce73fe  jne  -> "unionfs does not support mount update"
...
80ce7c2d  mov [r11+8],r12            ; ump->um_uppervp = uppervp
80ce7c6c  mov [r13+0x298],r11        ; mp->mnt_data = ump
80ce7c7a  rax = [r12+0x18]           ; uppervp->v_mount
80ce7c7f  rax = [rax+0x98]           ; upper mount's mnt_flag
80ce7c86  and eax,1                  ; MNT_RDONLY
80ce7c89  or  [r13+0x98],rax         ; union mp->mnt_flag |= MNT_RDONLY
```

(Consistency check that `[vnode+0x18]` is `v_mount` and `[mount+0x98]` is `mnt_flag`: the same
function reads `[[r12]+0x18]` and tests `byte [mount+0x99],0x10` = `MNT_LOCAL`, and ORs it into the
union at `0x80ce7d58`.) **PROVEN.**

### 3.6 `nullfs`

`nullfs` is compiled in (`nullfs_mount = 0xffffffff80bcc7b0`, vfsconf at `0xffffffff827a1c60`,
vfsops at `0xffffffff827a1c78`; strings `nullfs/null_vnops.c`, `null_open`, `null_nodeget`).
`nullfs_mount` refuses `MNT_ROOTFS`/`MNT_UPDATE` (`0x80bcc800`/`0x80bcc813`) and requires a privilege
(`0xffffffff80e122a0(td_ucred, 0x100)` at `0x80bcc7eb`). nullfs is a bypass filesystem: `access`
and `write` are forwarded to the lower vnode, so the lower `pfs_access` decision above still applies
(PROVEN that nullfs forwards VOPs — `null_bypass` strings and the vnodeops construction; the exact
nullfs vector slot assignment is not separately dumped here). This matters because the same jail
scheme uses **nullfs** for `/av_contents` (`subagent_media_save_consumer.md` §1.2/§2.1, public mount
table: `photo`/`video` at flags `0x1005` = read-only + noexec, inferred from `MNT_RDONLY=0x1`,
`MNT_NOEXEC=0x4`), so a `common` nullfs view is the same class of object. **INFERRED** for `common`.

---

## 4. The jail tree and the J2/J6 question

### 4.1 What is PROVEN from hardware

* Jail root (`/`) `getdents`: `. (0x4e0) .. (0x4c4) <random> (0x4e3) system_tmp (0x4e2) dev (0x4e1)
  user (0x4ef) av_contents (0x4ea)` — small, consecutive inodes in one fresh filesystem
  (probe170). `chdir(<random>)` is denied `EINVAL` (probe172) — the cwd is pinned.
* `<random>/common` = `font2 lib cert font`; `<random>/common_ex` = `font2 lib`
  (probes 173/174).
* `/user/system/webkit/webbrowser` is **writable**: `open(O_CREAT|O_RDWR)` → fd, `ftruncate(2^44)` →
  0, `pread/pwrite` at `2^44−1` survive, `2^45+` → `EFBIG` (probes 553–559). The file's `st_ino` is
  **PFS-style large** (`0x1a52906ff7c`, `0xc422907ff82`; Sony `struct stat` has `st_ino` at `+0x00`,
  `st_mode` at `+0x08`).
* `statfs`/`fstatfs`/`getfsstat`/`access` are cap-`0x2ab` **EPERM** (probe558; `sys_access`
  `0xffffffff80b074f0` checks `0x2ab` at entry; the `openat` handler `0xffffffff80b05760` too).
  Plain `open(2)` (`0xffffffff80b05710`) has **no** cap check, and `fstat` works.

### 4.2 What is INFERRED / open

* `/user` is a **separate writable PFS mount** at the jail root; `/user/system/webkit/webbrowser`
  is an ordinary directory inside the user partition (named `system`, not the system image).
* `<random>` is a small-inode sandbox filesystem. `<random>/common` is *not* a copy on that
  filesystem if its files show large PFS inodes — it would then be a **nullfs/union alias** of the
  system library tree (the `m2bfs_lookup` model of `subagent_jail_consumers.md` §2.2–2.4 resolves
  `/system/common/lib/<name>` to `/<random>/common/lib/<name>` only as a *path substitution*; it
  does not prove vnode sharing).
* The J2/J6 vnode-identity question is therefore **still open** and is settled, read-only, by
  `fstat` inode comparison (§8 O0) — not by `fstatfs` (EPERM).

### 4.3 Does J2/J6 change the verdict?

**No.** In every alias model the write-open is refused before data can move:

| model of `<random>/common` | open(FWRITE) path | result |
|---|---|---|
| nullfs bind of a RO pfs mount (`0x1005`) | `vn_open` → `VOP_ACCESS(nullfs vp)` → `null_bypass` → `pfs_access(lowervp)` → `MNT_RDONLY` | **EROFS** |
| nullfs bind whose *nullfs* mount is writable (`0x1004`) | same forwarding; `pfs_access` reads the **pfs** vnode's mount | **EROFS** |
| unionfs with RO lower, writable upper | `unionfs_access` forwards to the lower → `pfs_access` | **EROFS** |
| unionfs with RO lower, RO upper | `unionfs_access` short-circuits on `MNT_RDONLY` | **EROFS** |
| private copy on a writable sandbox FS | open succeeds, but it is a copy — not the system file | no system write |
| hardlink on a writable FS that also holds the system file | would be a real write, but the system image is a signed PFS image on its own RO mount; cross-mount hardlinks are impossible | not applicable |

The only row that could yield a real system-file write is the hardlink one, and it requires the
system files to live on a writable volume — which the signed, RO-mounted system image rules out.

---

## 5. Consumers: could a write there yield code execution?

`common`/`common_ex` inventory and consumers (from `subagent_jail_consumers.md` §2.6, plus the
local dumps):

| lower-only file | consumer | privilege | code-exec if written? |
|---|---|---|---|
| `common/lib/libSceLibcInternal.sprx` | **every** process via `m2bfs_lookup` (`0xffffffff80d4c2f3`, format `/%s/common/lib/libSceLibcInternal.sprx`) | app / system | **no** — SELF/PRX; loader decrypts/verifies segments before mapping (`AuthMgr` strings `verifyHeader`, `verify md failed %d`, `decryptSelfBlock`, `AuthMgrSmLoadMultipleSelfBlocks`); a raw file edit cannot repair the container signature |
| `common/lib/libkernel_{web,sys}.sprx` | `m2bfs_lookup` (`0x80d4c27c` format `/%s/common/lib/%s.sprx`) | app / system | no — SELF |
| `common_ex/lib/libSceNKWebKit.sprx` | WebContent + browser main process | app | no — SELF, compressed (`0x18e524e` container → `0x3963c10` image) |
| `common/lib/libSceRegMgr.sprx`, `libSceSysCore.sprx`, `libSceSystemService.sprx`, `libSceIpmi.sprx` | VSH / system services | **system** | no — SELF; highest *value* target, but still signature-gated |
| `common_ex/lib/Sce.Vsh.*.dll.sprx` (if present) | VSH managed shell | system | no — managed IL inside SELF |
| `common/font`, `common/font2` | FreeType/HarfBuzz in WebKit and (inferred) VSH | app / VSH | `subagent_font_cert_consumer.md`: one-byte page-cache edits fail table validation, and the write path is closed anyway |
| `common/cert` | LibreSSL / libcurl / `libSceSsl` | app / system | no — DER fails closed on malformed lengths; no trust-anchor synthesis |
| `common/priv/modules/*.ko` | kld | **kernel** | **not present in the observed jail listing** (and the dir is a mount the jail does not expose) |

There is **no** JSON/config/startup script in the tree (`font2 lib cert font`, `font2 lib`), so there
is no "verify-then-use" non-SELF consumer to target (the `pagecache_weaponize.md` §3.5 condition
fails).

**Consumer verdict:** even if §2 were wrong and a system-tree write were possible, the result is a
corrupted SELF container that fails authentication on the next load (DoS), or a font/cert corruption
that prior reports show is not a code-exec primitive. This lane cannot produce privileged code
execution. It also cannot produce kernel R/W (no kernel object is involved).

---

## 6. Ranked candidate / next-step table

| # | Candidate | Verdict | Evidence |
|---|---|---|---|
| 1 | `open(O_WRONLY)` a lower-only system file via the union/nullfs alias → `unionfs_write` → `VOP_WRITE(lowervp)` | **CLOSED (EROFS)** | `vn_open` access-before-open `0x808ba898`/`0x808ba9ab`; `unionfs_access` `0x80cbcce5–0x80cbcddc`; `pfs_access` `0x80c308ee–0x80c30910` |
| 2 | unionfs copy-up then write the lower | **CLOSED (writes the upper, and unreachable for RO lower)** | `unionfs_open` `0x80cbc8f1–0x80cbc93b` + `unionfs_copyfile 0x80c5c3a0` |
| 3 | unlink upper, then write through the still-open fd | **CLOSED (no upper-clear on remove)** | `unionfs_remove` `0x80cbd5b4`/`0x80cbd668`; `unionfs_noderem` cleared only from `unionfs_reclaim 0xffffffff80cbecbf` |
| 4 | `ftruncate`/`truncate`/`chmod`/`utimes` on a lower-only file | **CLOSED (pfs_setattr MNT_RDONLY)** | nine `test byte [v_mount+0x98],1` in `0x80c312a0`; `FWRITE` required for ftruncate |
| 5 | write to a non-`VREG` lower node (device/FIFO) | **reachable, not a system-file write** | `unionfs_open` skips copy-up when `[lowervp+0x1d4] != 1`; `unionfs_write` then reaches the device's `VOP_WRITE` |
| 6 | the system pfs image is actually mounted RW (so rows 1–4 open up) | **only static unknown; oracle O1** | `pfs_mount` `0x80c4867f` clears / `0x80c486c7` sets `MNT_RDONLY` |
| 7 | page-cache alias of `common` for the CVE-2026-127748 lane | **open, orthogonal** | J2/J6 unsettled; `fstat` inode probe (O0) settles it read-only |

---

## 7. What was ruled out (so it is not re-audited)

| Item | Why it is safe | Evidence |
|---|---|---|
| `unionfs_write`/`read` lower fallback as a *direct* write primitive | no `MNT_RDONLY` test, but no writable fd with `un_uppervp == NULL` for `VREG` | §2.1–2.3, §2.5 |
| `unionfs_access` on a RO union | returns EROFS for VWRITE on VREG/VDIR/VLNK | `0x80cbcce5`, `0x80cbcddc` |
| `pfs_access` on a RO pfs mount | returns EROFS for VWRITE on VREG/VDIR, before `vaccess` | `0x80c308ee–0x80c30910` |
| `pfs_setattr` metadata/truncate on a RO pfs mount | nine `mnt_flag & MNT_RDONLY` gates | `0x80c314b3 … 0x80c31aa2` |
| `pfs_write` direct dispatch | no RO test, but only reachable from an fd that passed `VOP_ACCESS` | `0x80c335c0` prologue (no `[mnt+0x98]`) |
| unionfs mount-read-only propagation | union inherits the upper mount's `MNT_RDONLY` | `0x80ce7c7a–0x80ce7c89` |
| `unionfs_remove` on a lower-only file | creates a whiteout via `0x80c5c230`; does not call the lower's remove and does not clear `un_uppervp` | `0x80cbd5b4`/`0x80cbd668` |
| `unionfs_reclaim` clearing the vnodes | requires `v_usecount == 0`; sole caller of `unionfs_noderem` | `0xffffffff80cbecbf` |
| `openat`/`access`/`statfs`/`fstatfs`/`getfsstat` as oracles | all cap-`0x2ab` EPERM for WebContent | `0x80b05760`, `0x80b074f0`, probe558 |
| plain `open(2)` | ungated | `0x80b05710` (no `0x2ab` call) |
| SELF/PRX mutation on disk | loader decrypts/verifies; a raw edit fails the header/segment digests | `pagecache_weaponize.md` §4.2; `AuthMgr` strings |
| font/cert mutation | prior reports: parses fail closed / no trust-anchor synthesis | `font_cert_consumer.md` |

---

## 8. Safe oracle (no write to any system file)

The oracle must answer two questions with no side effects:

1. **J2/J6**: is `<random>/common/lib/x` on the sandbox filesystem (private copy) or on a foreign
   PFS volume (alias/bind)?
2. **RO**: does a write-open of a lower-only file return EROFS?

`access(W_OK)` and `statfs`/`fstatfs` are unavailable (cap `0x2ab` EPERM), so the oracle uses
`open(2)` + `fstat` + `lseek`, which the probes already use successfully.

### O0 — read-only inventory (safe, no boot risk)

1. `open("/", O_RDONLY|O_DIRECTORY)` → `fstat` (record `st_ino` at `+0`, `st_mode` at `+8`);
   `open("<random>", O_RDONLY|O_DIRECTORY)` → `fstat`.
2. `open("<random>/common", O_RDONLY|O_DIRECTORY)` → `getdents` (names + `d_type`).
3. For one or two small files, `open(path, O_RDONLY)` → `fstat` (raw 0x78 bytes) + `lseek(SEEK_END)`;
   record `st_ino`, `st_mode`, size. **Never** `O_WRONLY` here.
4. Interpretation:
   * `st_ino` in the sandbox's small range (`0x4xx–0x1xxx`) ⇒ **private copy** on the sandbox FS.
   * `st_ino` large/PFS-style (like `/user/...` `0x1a52906ff7c` / `0xc422907ff82`) ⇒ the path is a
     **mount/alias of a PFS volume** (shared vnode/page cache with that volume).
   * A `d_type` of 10 for `common`/`common_ex` in the `<random>` listing would additionally prove a
     symlink (the probe dumps `d_type`); a `d_type` of 4 is a directory or mount point.

This is the J2/J6 answer and it is directly useful to the page-cache lane. It is completely
non-destructive.

### O1 — the read-only gate (single `open`, no write, no truncate)

```
fd = open("<random>/common/lib/<smallest non-executed file>", O_WRONLY | O_NOFOLLOW);
if (fd >= 0) { close(fd); /* record SUCCESS -- do not write, do not truncate */ }
record errno;
```

**Control:** `open("/user/system/webkit/webbrowser/pfsw_<nonce>", O_CREAT|O_WRONLY, 0600)` →
expect success; `close` + `unlink`. This proves the call shape and the errno plumbing.

Decision table:

| result | meaning |
|---|---|
| `-1`, errno **30 (EROFS)** | the tree is on a `MNT_RDONLY` mount → lane **closed** (definitive) |
| `-1`, errno **13 (EACCES)** | the mount is writable but the file mode denies uid 1 (`pfs_access` checks the mount *before* `vaccess`); check `st_mode` from O0; only a mode-writable file would complete the test |
| `-1`, other (ENOENT/EISDIR/ELOOP) | path/type problem; re-pick from the O0 inventory |
| `>= 0` | **alarm**: writable. Close immediately. Then run O2. |

Why it is safe: no `write`, no `O_TRUNC`, no `O_CREAT`, `O_NOFOLLOW` avoids symlink games. On a
read-only mount the `VOP_ACCESS` check fails before `VOP_OPEN`. On a writable union, the worst case
is a copy-up of one small file into the sandbox's upper layer (sandbox-local metadata), which O2
measures.

Do **not** use `write(fd, buf, 0)`: a zero-length write can still reach `VOP_WRITE` and update
timestamps; it buys nothing over O1.

### O2 — only if O1 returned `>= 0`

Re-open the same path `O_RDONLY`, `fstat`, and compare `st_ino`/size with the O0 snapshot:
* `st_ino` changed ⇒ a union **copy-up** happened; the lower was not written (this is the benign
  writable-upper case).
* `st_ino` unchanged and size unchanged ⇒ the lower itself accepted a write-open (real alarm).
* Then, and only then, is a *one-byte* `pwrite` at a non-critical offset of a **non-SELF** file
  (a font/cert) a reasonable next step — and it still does not lead to code execution per §5.

**Do not** run O1 on `libSceNKWebKit.sprx` (60 MB: a copy-up would be large); prefer the smallest
file from O0, or a `common/cert` file if one is small.

---

## 9. Is it worth a console boot?

**One boot, low priority, only if the page-cache/J2-J6 lane is being revived.** The static answer is
a high-confidence negative for the unionfs write-through; a boot cannot turn it into a primitive
unless the system image is mounted RW *and* the alias model is a writable bind of it, which the
signed-image policy makes very unlikely. What the boot *does* buy:

* O0 settles the alias-vs-copy question that the page-cache lane (CVE-2026-127748) has been
  treating as a hypothesis — `fstat` inode numbers are cheap and decisive.
* O1 settles the `MNT_RDONLY` question with one `open` and no write.

If the campaign is not reviving the page-cache/consumer lane, **do not boot for this**.

---

## 10. Limits

1. **The mount table is userland.** `unionfs_domount`/`nullfs_mount`/`pfs_mount` implement policy,
   but *which* fstype and flags the sandbox manager passes for `<random>/common` is not in the
   kernel text (the `/mnt/sandbox/pfsmnt/…-app0-patch0-union/` string at `0xffffffff815bcf4e` is
   only referenced by the path classifier `0xffffffff808118f0`). §4.2's alias model is INFERRED;
   O0 is the test.
2. **`devpfs` is not byte-attributable** in this image (prior audit §2.5/§8); `m2bfs` has no vfsconf
   with the `0x20121030`+name signature that `nullfs`/`pfs`/`unionfs` show. If `<random>/common`
   turned out to be an m2bfs subtree, its `access`/`write` pair is not covered here — O1 still tests
   the end-to-end behaviour.
3. **System image RO is inferred** from the signed-image policy and `pfs_mount`'s explicit RO path,
   not from a console `fstatfs` (EPERM). O1 makes it a measurement.
4. **Sony `struct stat` layout** is not FreeBSD-11: probes 554–555 show `st_ino` at `+0x00`,
   `st_mode` at `+0x08`, three timestamps at a `0x10` stride from `+0x18`; `st_size` is not in the
   first 0x40 bytes. Use `lseek(SEEK_END)` for size, and treat `+0x00` as the inode.
5. **14.22 cross-check** (Appendix B) shows the same design (write forwarder without an RO test;
   FWRITE copy-up in `unionfs_open`; `pfs_access` EROFS gate), at shifted addresses. Byte-for-byte
   equality was not expected: 14.22 relocates the unionfs/pfs functions (~+0x2600 for the unionfs
   read/write pair).

---

## Appendix A — address map (14.00)

| object | VA | note |
|---|---|---|
| `unionfs_write` | `0xffffffff80cbd170` | `VOP_WRITE(uppervp ?: lowervp)`, no RO test |
| `unionfs_read` | `0xffffffff80cbd0f0` | same shape |
| `unionfs_open` | `0xffffffff80cbc880` | FWRITE + VREG ⇒ `unionfs_copyfile` |
| `unionfs_create` | `0xffffffff80cbcab0` | slot +0x48; forwards VOP_CREATE to the upper/lower directory |
| `unionfs_access` | `0xffffffff80cbcca0` | VWRITE + `MNT_RDONLY` ⇒ EROFS |
| `unionfs_getattr` | `0xffffffff80cbce60` | |
| `unionfs_setattr` | `0xffffffff80cbcfe0` | |
| `unionfs_remove` | `0xffffffff80cbd490` | whiteout for lower-only |
| `unionfs_reclaim` | `0xffffffff80cbecb0` | calls `unionfs_noderem` |
| `unionfs_noderem` | `0xffffffff80c5aee0` | clears `un_uppervp`/`un_lowervp` |
| `unionfs_copyfile` | `0xffffffff80c5c3a0` | VOP_CREATE + VOP_OPEN on the upper |
| `unionfs_domount` | `0xffffffff80ce73c0` | inherits upper `MNT_RDONLY` |
| unionfs vnodeops | `0xffffffff82ac64a8` | RW vector |
| unionfs vfsops | `0xffffffff82ac9de8` | mount thunk `0xffffffff80467fe0` |
| pfs vnodeops | `0xffffffff827a85e0` | |
| pfs vfsops | `0xffffffff827a9210` | mount thunk `0xffffffff80467ac8` |
| `pfs_open` | `0xffffffff80c30640` | |
| `pfs_access` | `0xffffffff80c308c0` | VWRITE + `MNT_RDONLY` ⇒ EROFS |
| `pfs_getattr` | `0xffffffff80c309f0` | |
| `pfs_setattr` | `0xffffffff80c312a0` | 9× `mnt_flag & 1` |
| `pfs_read` | `0xffffffff80c321d0` | |
| `pfs_write` | `0xffffffff80c335c0` | no RO test |
| `pfs_mount` | `0xffffffff80c48220` | `0x80c4867f` clear / `0x80c486c7` set RDONLY |
| `ppr_pfs_access` | check at `0xffffffff8066ff07–0xffffffff8066ff30` | same EROFS gate |
| `vn_open` | `0xffffffff808ba740` | access `0x808ba898` before open `0x808ba9ab` |
| `sys_open` / `sys_openat` / `sys_access` | `0xffffffff80b05710` / `0xffffffff80b05760` / `0xffffffff80b074f0` | only `openat`/`access` cap-`0x2ab` |
| VOP dispatchers | `0x807943a0` +0x40 open, `0x80794580` +0x48 create, `0x807946a0` +0x50 access, `0x80794a60` +0x60 getattr, `0x80794c40` +0x68 setattr, `0x80795000` +0x78 read, `0x807951e0` +0x80 write | |
| op descriptors | `0xffffffff81d1ae78` `vop_open`, `0xffffffff81d1b0f8` `vop_access`, `0xffffffff81d1b878` `vop_read`, `0xffffffff81d1b9f8` `vop_write`, `0xffffffff81d1b3f8` `vop_getattr`, `0xffffffff81d1b578` `vop_setattr` | |

## Appendix B — 14.22 (`dump/kernel.elf`) cross-check

The 14.22 image uses the same LOAD layout/base but relocates the unionfs/pfs functions. Located by
address-independent byte signatures, not by assumed offsets:

| object | 14.22 VA | evidence |
|---|---|---|
| `unionfs_write` | `0xffffffff80cbf670` | identical forwarder; `mov rax,[rdi+8] / mov rcx,[rax+0x10] / mov rax,[rcx+8] / test / jne / mov rax,[rcx]` at `0x80cbf687–0x80cbf698`; `call 0xffffffff80795790` at `0x80cbf6c8`; **no `mnt_flag` test** |
| `unionfs_read` | `0xffffffff80cbf6f0` | same pattern; `call 0xffffffff80795970` |
| `unionfs_open` copy-up | `0xffffffff80cbee80` region | `test al,2` at `0x80cbee87`; `cmp dword [r13+0x1d4],1` at `0x80cbee8b`; `test eax,0x400` at `0x80cbee9f`; `call 0xffffffff80c5e8b0` (copyfile) at `0x80cbeeab` |
| `pfs_access` | `0xffffffff80c32df7` | `test bl,bl` / `cmp [r15+0x1d4]−1,1` / `mov eax,0x1e` / `test byte [rcx+0x98],1` at `0x80c32dfe–0x80c32e20` |
| `ppr_pfs_access` | `0xffffffff8066ff07` | identical gate at `0x8066ff0e–0x8066ff30` |

**Conclusion of the cross-check:** the 14.00 and 14.22 designs are the same — lower fallback present,
copy-up on FWRITE, read-only enforced only in `VOP_ACCESS` (unionfs + pfs), and `pfs_write` without a
mount-flag test. Nothing in 14.22 closes the static hole that 14.00 closes by construction; the
mechanism is unchanged.
