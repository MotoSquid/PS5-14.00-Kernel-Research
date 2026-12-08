# `__sysctl` (202) on 14.00 — syscall core, MIB engine and registered tree

Subagent audit, static only. Kernel: `dump/kernel_1400/kernel_1400.elf`
(VA→file: `VA - 0xffffffff80210000 + 0x10000`). Ghidra project copy used:
`/tmp/opencode/ghproj_g`. No hardware, no existing file touched.

Overlap check: `research/subagent_syscall_sweep2.md:127` records only
"standard `copyin(CTL_MAXNAME)` + bounded copyout; `KERN_PROC_*` blocked";
`research/unaudited_surface.md:392` records the MIBs that were *observed* to
work (`HW_*`, `KERN_OSRELEASE`, `KERN_VERSION`, `KERN_BOOTTIME`). Neither
covers the tree, the approval gate, the `CTL_SYSCTL` ops, or the handlers below.
`research/audit_socket_options.md` covers net sysctls only.

---

## 0. TL;DR

* The syscall is `sys___sysctl` at **`0xffffffff80760b70`**. It accepts
  `namelen` 2..24, `copyin`s `namelen*4` bytes into a 96-byte stack array at
  `rbp-0x90`, and builds a `struct sysctl_req` at `rbp-0xf0`.
* The name array is **not** zeroed (`bzero(req,0x60)` at `0xffffffff80760c57`
  stops at `rbp-0x91`); only the `namelen` words copied in are defined.
* The tree root is a BSS list head at **`0xffffffff837ca5c0`**
  (lock at `0xffffffff837ca5c8`). The image contains **1346 candidate**
  `struct sysctl_oid` records (1325 with a parent chain that reaches the root);
  **299** carry the Sony "approved" bit at `oid+0x58` (296 of the rooted
  tree nodes). **66** approved nodes are writable; only **9** of those are
  `CTLFLAG_WR|CTLFLAG_ANYBODY` (no `priv_check(242)`).
* Write gating (proven): `sysctl_root+0x121` (`0xffffffff80760841`) only runs
  the WR/ANYBODY/`priv_check(PRIV_SYSCTL_WRITE=242)` logic when
  `req->newptr != NULL`. A *read* (`newptr==NULL`) therefore enters every
  handler, including WR-only ones.
* Approval gating (proven): `sysctl_root` rejects a matched node whose
  `oid+0x58 == 0` with ENOENT and prints "is not approved … PPRBUG-6864"
  (`0xffffffff807608e7`..`0xffffffff80760918`). This is what makes
  `sysctl.name`, `sysctl.next`, `sysctl.oiddescr` unreachable while
  `sysctl.name2oid` and `sysctl.oidfmt` are reachable.
* No unrestricted `copyin`-length-into-fixed-buffer overflow was found in the
  reachable set. The real defects are (ranked in §6):
  1. **`kern.proc.callrec`** dereferences **`*(target_proc+0x550)`** and copies
     `0x88` bytes out for an **arbitrary user-supplied pid**, with no
     `p_candebug`/`p_cansee`, only a state test. Cross-process kernel
     disclosure / potential bad-pointer dereference.
  2. **Handlers call `req->newfunc()` unconditionally**, and `sysctl_new_user`
     is a no-op when `req->newptr == NULL` (`req->newlen` is 0 for a read).
     Reachable handlers (`kern.devname`, `kern.fsst_param`,
     `kern.proc.spend_budget_resource`) then consume an **uninitialised kernel
     stack buffer** on a plain read.
  3. **`sysctl.oidfmt`** is an approved `CTLFLAG_ANYBODY` node handler that does
     not validate its remaining-name length (`arg2`). Called with
     `namelen == 2` it walks the tree using uninitialised stack words and can
     read up to 4 bytes past the 96-byte name array (into the stack canary).

---

## 1. Method and structure layout

I did not modify `dump/ghproj`. I copied it to `/tmp/opencode/ghproj_g` and
decompiled with `analyzeHeadless -noanalysis -postScript`.

Static oid records were recovered by scanning the file-backed part of seg2/seg3
for a 0x60-byte record whose `+0x30` is a pointer to a short printable
rodata string, whose `+0x1c & 0xf` is 1..11 and whose `+0x38` is 0 or in the
text segment. This yields 1346 candidate records; 1325 have a parent chain that
reaches the root list head and form the usable tree (the remaining 21 are
linker-set/lookalike records such as `iconv_*`/`icc_*`). Parent chains were
followed through `+0x08` to reconstruct full names.

Observed `struct sysctl_oid` layout (size **0x60**):

| off | field | evidence |
|---|---|---|
| 0x00 | `children.first` | walk: `puVar9 = *puVar9` (`0xffffffff8076079a`) |
| 0x08 | `parent` | children of "sysctl" have `+0x08 == 0xffffffff827aaa90` |
| 0x10 | `link.next` (sibling) | `puVar9 = puVar9[2]` (`0xffffffff8076078d`) |
| 0x18 | `oid_number` (int) | compared to name word (`0xffffffff80760780`) |
| 0x1c | `oid_kind` (int/flags) | `[oid+0x1c] & 0xf`, flags tests |
| 0x20 | `arg1` | node dispatch leaf path `0xffffffff807609df` |
| 0x28 | `arg2` | same |
| 0x30 | `oid_name` | "not approved" log `[oid+0x30]` (`0xffffffff80760948`) |
| 0x38 | `oid_handler` | indirect call (`0xffffffff80761119`) |
| 0x40 | `oid_fmt` | `mov r15,[r13+0x40]` (`0xffffffff80761be9`) |
| 0x4c | `oid_refcnt` (int) | `lock add [rbx+0x4c],1` (`0xffffffff807610b5`) |
| 0x50 | `oid_descr` | oiddescr copies it (`0xffffffff80761df7`) |
| 0x58 | **Sony "approved" (int)** | `cmp dword [r15+0x58],0` (`0xffffffff807608e7`) |
| 0x5c | `oid_running` (int) | set to 1 before call (`0xffffffff807609f4`) |

The handler pointers stored in the oid records are **PLT-style thunks**
(`jmp <real>`) in the window `0xffffffff80477f40`..`0xffffffff80478c60`.
Both addresses (thunk and real) are given below.

---

## 2. Core path audit — `sys___sysctl` `0xffffffff80760b70`

### 2.1 Argument fetch, `namelen` and copyin

```
0xffffffff80760b98  mov  r14d,[rsi+8]        ; uap->namelen (u32)
0xffffffff80760b9c  lea  ecx,[r14-0x19]
0xffffffff80760ba0  cmp  ecx,-0x17
0xffffffff80760ba3  jb   fail               ; (namelen-25) < 0xffffffe9 -> EINVAL
0xffffffff80760bab  mov  rdi,gs:[0]          ; curthread (for copyin fault handler)
0xffffffff80760bc9  lea  rsi,[rbp-0x90]
0xffffffff80760bd0  mov  rdi,r12             ; uap->name
0xffffffff80760bd3  mov  rdx,r14             ; namelen*4  (shl r14,2)
0xffffffff80760bd6  call copyin
```

Accepted `namelen` is 2..24 (both `namelen<2` and `namelen>24` fail). Maximum
copyin is 96 bytes into `[rbp-0x90, rbp-0x31]`; the stack canary is at
`rbp-0x30`, so the copyin itself is exact and in-bounds.

**Defect — the name buffer is never cleared.** The `struct sysctl_req` is
zeroed at `0xffffffff80760c57`..`0xffffffff80760c78`:

```
0xffffffff80760c57  lea  rdi,[rbp-0xf0]
0xffffffff80760c5e  mov  esi,0x60
0xffffffff80760c78  call bzero                 ; [rbp-0xf0, rbp-0x91)
```

The name array begins at `rbp-0x90` (= req+0x60), i.e. **outside** that
`bzero`. Words `namelen..23` therefore contain whatever the previous syscall
left on this thread's kernel stack. All node handlers receive a pointer into
this array and a count; anything that ignores the count reads stale stack
(§6.2/§6.3).

### 2.2 The two "special" MIBs checked before the walk

```
0xffffffff80760c05  cmp  eax,5                ; a[0] == CTL_DEBUG (PS5 numbering)
0xffffffff80760c0a  mov  rax,[r15+8]          ; td->td_proc
0xffffffff80760c0e  mov  rdi,[rax+0x40]
0xffffffff80760c12  call 0xffffffff80810f20   ; (cred->cap >> 62) & 1
0xffffffff80760c1e  je   0xffffffff80760bdf   ; EINVAL for CAP62==0
...
0xffffffff80760c26  cmp  eax,2                ; a[0] == CTL_VM
0xffffffff80760c2b  cmp  dword [rbp-0x8c],1   ; a[1] == 1
0xffffffff80760c34  xor  edi,edi
0xffffffff80760c36  call 0xffffffff80cf2190   ; jail policy bit 0
0xffffffff80760c3d  je   EPERM
```

So for WebContent (CAP62=0) the whole `debug.*` tree returns EINVAL at the
syscall entry, and `CTL_VM/1` is policy-gated.

### 2.3 `struct sysctl_req` and the two proto functions

Fields proven by their use and by the init in `sys___sysctl`:

| off | field |
|---|---|
| 0x00 | `td` |
| 0x08 | `lock` (1) |
| 0x10 | `oldptr` |
| 0x18 | `oldlen` |
| 0x20 | `oldidx` |
| 0x28 | `oldfunc` = `0xffffffff80760ac0` (`sysctl_old_user`) |
| 0x30 | `newptr` |
| 0x38 | `newlen` |
| 0x40 | `newidx` |
| 0x48 | `newfunc` = `0xffffffff80760f50` (`sysctl_new_user`) |
| 0x50 | `validlen` |
| 0x58 | `flags` (32-bit compat selects the 4-byte paths) |

`sysctl_old_user` `0xffffffff80760ac0` clamps each copyout to
`validlen - oldidx` and returns ENOMEM if a handler asked for more, so a
handler cannot overrun the user's `old` buffer.

`sysctl_new_user` `0xffffffff80760f50`:

```
0xffffffff80760f5b  mov  rbx,[rdi+0x30]      ; req->newptr
0xffffffff80760f5f  test rbx,rbx
0xffffffff80760f62  je   0xffffffff80760fb7  ; <-- returns 0, dest untouched
0xffffffff80760f64  mov  r8,[rdi+0x38]       ; newlen
0xffffffff80760f68  mov  rcx,[rdi+0x40]      ; newidx
0xffffffff80760f71  sub  r8,rcx
0xffffffff80760f74  cmp  r8,rdx
0xffffffff80760f77  jb   EINVAL              ; len > newlen-newidx
```

**Key gap:** when `uap->new == NULL`, `sys___sysctl` skips the `useracc` **and
the two stores of `newptr`/`newlen`** (`0xffffffff80760d06` `test r15,r15` →
`je 0xffffffff80760d3c`; the stores `[rbp-0xc0]=newptr` and
`[rbp-0xb8]=newlen` only exist on the non-NULL path at
`0xffffffff80760d35`/`0xffffffff80760d2e`). `req->newlen` is therefore 0 for a
plain read, and `sysctl_new_user` returns 0 without writing the destination
(`0xffffffff80760f62`). A handler that calls `req->newfunc()` unconditionally
and then consumes the destination on the read path reads uninitialised kernel
stack. This is the bug class in §6.2 (it is *not* triggered by
`new=NULL, newlen!=0`; that combination is dropped by the core).

### 2.4 `sysctl_root` `0xffffffff80760720` — walk, write gate, approval gate

```
0xffffffff80760777  cmp  rbx,0x18             ; depth limit hard-coded 24
0xffffffff80760780  cmp  [r13+0x18],edx       ; oid_number == name[depth]
0xffffffff8076078d  mov  r13,[r13+0x10]       ; next sibling
0xffffffff8076079a  mov  r13,[r13]            ; first child
```

Write gate (only when `req->newptr != NULL`):

```
0xffffffff80760841  cmp  qword [rbx+0x30],0   ; req->newptr
0xffffffff80760846  je   0xffffffff807608e0   ; read -> skip ALL write checks
0xffffffff80760852  test eax,0x40000000       ; CTLFLAG_WR, else EPERM
0xffffffff8076085d  test eax,0x08000000       ; CTLFLAG_SECURE
0xffffffff80760864  test eax,0x10000000       ; CTLFLAG_ANYBODY -> skip priv
0xffffffff80760876  mov  esi,0xf2             ; PRIV_SYSCTL_WRITE = 242
0xffffffff8076087e  cmp  eax,1                ; CTLFLAG_PRISON -> 241
0xffffffff80760884  call 0xffffffff80d052d0   ; priv_check_cred(td->td_ucred, priv)
```

Approval/dispatch:

```
0xffffffff807608e0  cmp  qword [r15+0x38],0   ; handler
0xffffffff807608e7  cmp  dword [r15+0x58],0   ; <<< Sony approved field
0xffffffff807608ec  je   "is not approved ... PPRBUG-6864" -> ENOENT
0xffffffff807608ee  mov  eax,[r15+0x1c]
0xffffffff807608f2  and  eax,0xf
0xffffffff807608f5  cmp  eax,1                ; CTLTYPE_NODE?
0xffffffff80760901  lea  rsi,[r12+rax*4]      ; node: arg1 = name + depth*4
0xffffffff80760905  sub  rdx,rax              ; node: arg2 = namelen - depth
0xffffffff807609df  mov  rsi,[r15+0x20]       ; leaf: arg1 = oid->arg1
0xffffffff807609e3  mov  rdx,[r15+0x28]       ; leaf: arg2 = oid->arg2
0xffffffff807609f4  mov  dword [r15+0x5c],1   ; oid_running = 1
0xffffffff807609fc  call 0xffffffff80761080  ; sysctl_root_handler_locked
```

Note the asymmetry at `0xffffffff80760901`/`0xffffffff80760905`: when a node
with a handler is the **last** component, `arg1` points **one-past** the
copied name (`name + namelen*4`) and `arg2 == 0`. A handler must treat
`arg2 == 0` as invalid; several do not (§6.3).

Also note that `CTLFLAG_RD` is **never tested**: the gate above only checks
`WR` for writes. A `read` (newptr==NULL) of a WR-only node such as
`kern.suspend`/`kern.proc.app_canvasmap_*` therefore reaches the handler; those
handlers happen to self-gate or require `newlen`, but the asymmetry is the
root of the "read invokes a write handler" class.

`sysctl_root_handler_locked` `0xffffffff80761080` acquires/releases the sysctl
lock depending on `oid_kind & 0x00040000`, does the DYN refcount at `+0x4c`,
validates the handler pointer with a CFI check (`0xffffffff807610ee`..
`0xffffffff80761106`), calls `handler(oid, arg1, arg2, req)` at
`0xffffffff80761119`, and reinstates the lock.

### 2.5 Root children / numbering

Root (`0xffffffff837ca5c0`) children in the image:

| num | node | VA |
|---|---|---|
| 0 | `sysctl` | `0xffffffff827aaa90` |
| 1 | `kern` | `0xffffffff827acc20` |
| 2 | `vm` | `0xffffffff827acc80` |
| 3 | `vfs` | `0xffffffff827aaaf0` |
| 4 | `net` | `0xffffffff827aab50` |
| 5 | `debug` | `0xffffffff827aabb0` |
| 6 | `hw` | `0xffffffff827aac70` |
| 7 | `machdep` | `0xffffffff827acbc0` |
| 8 | `user` | `0xffffffff827aacd0` |
| 9 | `p1003_1b` | `0xffffffff827aad30` |

Most other `oid_number`s in the image are `-1`: they are assigned by
`sysctl_register_all`-style boot code. Do not hard-code MIBs for those; resolve
names with `sysctl.name2oid` (approved) or scan at runtime.

---

## 3. `CTL_SYSCTL` subtree (`MIB 0`, `sysctl` node `0xffffffff827aaa90`)

| MIB* | name | oid VA | kind | handler thunk → real | approved |
|---|---|---|---|---|---|
| {0,1} | `sysctl.name` | `0xffffffff81d16278` | `0x80048001` RD\|NODE | `0x804782a0` → `0xffffffff807612b0` | **0** |
| {0,2} | `sysctl.next` | `0xffffffff81d162d8` | `0x80048001` RD\|NODE | `0x804782a8` → `0xffffffff80761560` | **0** |
| {0,3} | `sysctl.name2oid` | `0xffffffff81d16338` | `0xd004c002` RD\|WR\|ANYBODY\|INT | `0x804782b0` → `0xffffffff80761800` | **1** |
| {0,4} | `sysctl.oidfmt` | `0xffffffff81d16398` | `0x80048001` RD\|NODE | `0x804782b8` → `0xffffffff80761a80` | **1** |
| {0,5} | `sysctl.oiddescr` | `0xffffffff81d163f8` | `0x80048001` RD\|NODE | `0x804782c0` → `0xffffffff80761d50` | **0** |

\* image numbers; the name path is authoritative.

### 3.1 `sysctl.name2oid` `0xffffffff80761800` — safe
* `newlen = req->newlen`; rejects `0`, rejects `>= 0x400`
  (`uVar1 < 0x400`), `malloc(newlen+1)`, copies exactly `newlen`, writes
  `buf[newlen]=0`.
* Tokenises on `"."`, walks the tree, writes one `u32` per matched component
  into a **24-entry stack array** (`auStack_98`). The guard is
  `0x16 < index` checked *before* incrementing the output pointer (decompile
  `0xffffffff80761800`: `bVar12 = 0x16 < uVar4; ... if (bVar12) goto out;`),
  so max index is 23. In-bounds; copyout length `count*4 <= 96`.
* It does **not** check `oid_approved` for the nodes it walks, so it can convert
  the name of an unapproved node into numbers. Calling that MIB then fails the
  approval gate. Not a vulnerability.

### 3.2 `sysctl.oidfmt` `0xffffffff80761a80` — missing `arg2` check
It treats `arg1`/`arg2` from the node dispatch as "remaining MIB, count". It
also re-checks the target's approval at `0xffffffff80761b77`
(`cmp dword [r13+0x58],0`):

```
0xffffffff80761adb  cmp  rbx,0x18             ; index limit only
0xffffffff80761ae9  test r13,r13
0xffffffff80761af2  mov  edx,dword [r12+rbx*4] ; reads name[index]
0xffffffff80761b00  cmp  dword [r13+0x18],edx
...
0xffffffff80761b2c  mov  edx,[r13+0x1c] ; kind
0xffffffff80761b33  cmp  edx,1          ; non-node
0xffffffff80761b52  mov  r15d,0x14
0xffffffff80761b58  cmp  r14d,ebx       ; only HERE is arg2 used
```

With the 2-word MIB `{0,4}`, `sysctl_root` passes
`arg1 = name + 8`, `arg2 = 0` (`0xffffffff80760901`/`0xffffffff80760905`).
The first `mov edx,[r12+rbx*4]` at `0xffffffff80761af2` reads
`name[2]`, i.e. the first word *after* the copyin'd name — stale stack. The
loop can advance to index 23, reading `name[25] = rbp-0x2c`, which is inside
the 8-byte stack canary at `rbp-0x30`. `arg2` (=0) is only compared after a
match, so it does not stop the walk. See §6.3 for the probing model.

---

## 4. Registered tree: counts and gate classes

* 1346 candidate oid records recovered; 1325 are rooted in the tree.
* 299 approved (`oid+0x58 != 0`), 296 of them in the rooted tree.
* 66 approved + `CTLFLAG_WR`.
* 9 approved + `CTLFLAG_WR|CTLFLAG_ANYBODY`.

Approved distribution: `kern` 136, `machdep` 76, `hw` 35, `p1003_1b` 19,
`vm` 18, `net` 5, `debug` 3, `sysctl` 2, `vfs` 2, plus a few unparented.

Credential primitives used inside handlers (all reachable only with the right
cred):

| function | test |
|---|---|
| `0xffffffff80810f20` | `(*(u64*)(cred+0x60) >> 62) & 1` — the "CAP62" bit |
| `0xffffffff80810fd0` | `*(u64*)(cred+0x58) == 0x4800000000000006` |
| `0xffffffff80811060` | `cred+0x58 ∈ {0x4800000000000022, 0x…2e, 0x…101f}` |
| `0xffffffff808110a0/e0/1010/1030` | further `cred+0x58` magic sets (same idiom) |
| `0xffffffff808115a0` | devkit/psm check |

Consequence: WebContent (uid 1, CAP62=0) is denied by the *in-handler* check
for `kern.idtablestats`, `kern.kernheapstats`, `kern.proc.appinfo`,
`kern.proc.appinfobyappid`, `kern.proc.app_memoryinfo`, `kern.proc.appstate`,
`kern.proc.appchild/parent`, `kern.proc.pkginfo`, `kern.proc.coredump_appinfo`,
`kern.proc.builtinbudget`, `kern.proc.args/env`, `kern.proc.appswap`,
`kern.proc.videorecstoragestate`, `kern.proc.sysproc_cpusetid`,
`kern.proc.app_canvasmap_*`, `kern.suspend`, `kern.sandbox.*`, `kern.np.*`,
`kern.ddr5_prxcfg`, `kern.scf_*`, `kern.nvmecontrollerdata`, `kern.m2nvme*`,
`kern.a53io_lat_stats`, all `machdep.rcmgr_*`, `machdep.idps`,
`hw.pcist.get_pci_aer`, `hw.umc.get_erate_*`, `hw.config.chassis_info`, etc.

**Trap:** `machdep.idps` (`0xffffffff80478b30` → `0xffffffff80eb4af0`) and
`machdep.rcmgr_debug_menu_mini` (`0xffffffff80478b98` → `0xffffffff80eb5380`)
call the `nosys` stub `0xffffffff8076aa20` for CAP62=0, which raises SIGSYS
(`local_90 = 0xc`, `si_code 0x10006`, `0xffffffff8076aa20`). Reading them from
WebContent kills the process by design. Do not probe.

Also note `machdep.openpsid` (`0xffffffff82e42d00`, handler
`0xffffffff80478b40` → `0xffffffff80eb4c40`) has **no** credential check and
copies 0x10 bytes from `0xffffffff81c94078`; it leaks the console PSID. Not a
memory-safety bug, but do not exfiltrate it.

---

## 5. Writable and Sony-custom nodes

### 5.1 The 9 `WR|ANYBODY` nodes (no `priv_check`; reachable *if* the handler
does not self-gate)

| full name | oid VA | num | kind | handler → real | in-handler gate | verdict |
|---|---|---|---|---|---|---|
| `kern.idtablestats` | `0xffffffff81cde640` | -1 | `0xd0000005` RD\|WR\|ANYBODY\|OPAQUE | `0x80477ff0` → `0xffffffff805a2c60` | CAP62 at entry | gated; latent uninit heap copyout (§7.2) |
| `kern.proc.callrec` | `0xffffffff81d13400` | 42 | `0xd0040005` RD\|WR\|ANYBODY\|OPAQUE | `0x80478230` → `0xffffffff8074a570` | **none** | **reachable**; cross-proc read (§6.1) |
| `sysctl.name2oid` | `0xffffffff81d16338` | 3 | `0xd004c002` RD\|WR\|ANYBODY\|INT | `0x804782b0` → `0xffffffff80761800` | none | safe (bounded) |
| `kern.proc.spend_budget_resource` | `0xffffffff81d27078` | 85 | `0xd0040001` RD\|WR\|ANYBODY\|NODE | `0x804782d8` → `0xffffffff807b0ac0` | **none** | reachable; uninit 16-byte input (§6.2) |
| `kern.wtconfig` | `0xffffffff82436928` | 63 | `0xd0040005` RD\|WR\|ANYBODY\|OPAQUE | `0x80478368` → `0xffffffff808b8d20` | magic cred or global flag `[0xffffffff824367e0+0x48]==1` | 0/1 int only |
| `kern.fsst_param` | `0xffffffff8243b8b0` | 40 | `0x50040005` WR\|ANYBODY\|OPAQUE | `0x80478480` → `0xffffffff809065e0` | **none** | reachable; uninit 16-byte input (§6.2) |
| `kern.devname` | `0xffffffff8278fa68` | -1 | `0xd0040005` RD\|WR\|ANYBODY\|OPAQUE | `0x80478640` → `0xffffffff80b11bf0` | **none** | reachable; uninit index (§6.2) |
| `kern.proc.applibcdatabyappid` | `0xffffffff827a4ed0` | 79 | `0xd0040001` RD\|WR\|ANYBODY\|NODE | `0x804787f0` → `0xffffffff80c159e0` | CAP62 unless appid == -1 | self-only 4-byte app field |
| `kern.kernheapstats` | `0xffffffff82e3ca60` | -1 | `0xd0000005` RD\|WR\|ANYBODY\|OPAQUE | `0x80478a48` → `0xffffffff80e32840` | CAP62 at entry | gated |

### 5.2 Notable `WR`-only nodes (root `priv_check(242)` on write, readable)

`kern.suspend`(`0x40040001`, handler `0xffffffff804c7eb0`, magic cred),
`kern.dmem.game_budget_limit`(`0x40000007`, no-op `ret 0`),
`kern.dmem.prepare_swap`(`0xc0040001`, no-op), `kern.init_safe_mode_direct`
(`0x40000006`, `0xffffffff80478148`: checks `newptr`, then `<0x100`),
`kern.crashdump.dumpmode_manu`(`0x40000002`, `0xffffffff80478550`),
`kern.neomode_switch`(`0x40040002`, `0xffffffff80478580`, CAP62),
`hw.sflash.set_write_prio`(`0x40040002`, `0xffffffff804789a0`),
`kern.proc.app_canvasmap_add_proc/delete_proc/set`
(`0x40040001`, `0xffffffff80478738/740/748`, magic cred `0x808110a0`),
`kern.proc.apphostoverlaypath` (`0xffffffff827a4e70`, num 78, handler
`0xffffffff804787e8` → `0xffffffff80c15790`, magic cred `0x808110a0`,
newlen ≤0x3ff into a 1024-byte stack and `app+0xcc`), `kern.cpumode_game`
(`0xc0040002`, `0xffffffff80906320`, **no**
cred check but priv-gated at root), `kern.proc.args/env`
(`0xffffffff80478250`/…) magic cred, `kern.proc.appinfo` (CAP62 or self),
`kern.proc.appstate/appinfobyappid/...` (cred chains), `kern.hostname`/
`kern.hostuuid` (`0xc4040003` PRISON; string handler at prison offsets
`0x620`/`0x820`), `kern.console` (`0xc0000003`; read builds the list, write
parses `-name` and toggles console drivers).

### 5.3 Sony-custom read-only nodes worth knowing

| name | handler | gate | note |
|---|---|---|---|
| `machdep.idps` | `0xffffffff80eb4af0` | CAP62 else SIGSYS | do not probe |
| `machdep.openpsid` | `0xffffffff80eb4c40` | none | 16-byte PSID leak |
| `machdep.openpsid_for_sys` | `0xffffffff80eb4ba0` | CAP62 | |
| `hw.sce_main_socid` | `0xffffffff804783d0` | none | 4-byte SoC id |
| `hw.config.*` | `0xffffffff804783d8..8410` | mixed | IDs / flags |
| `hw.umc.get_erate_*` | `0xffffffff804786c8/d0` | CAP62 | 0x100-byte table |
| `kern.a53io_lat_stats` | `0xffffffff807d9df0` | magic cred `0x80810fd0` | A53 latency dump |
| `hw.bapm/encbapm/mp1.retrieve_dump` | `0xffffffff80478600/608/785e0` | CAP62 | dump copyout |
| `kern.app.dmem_size_pid` etc. | `0xffffffff80c0aa80` (+`0xffffffff80c143d0`) | pid 0=self, else CAP62 | per-pid dm/fm sizes |
| `machdep.rcmgr_*` | `0xffffffff80eb4xxx`–`0xffffffff80eb63xx` | CAP62 / SIGSYS | registry-manager flags |

---

## 6. Top 3 candidate bugs (probe designs)

### 6.1 [HIGH confidence] `kern.proc.callrec` — arbitrary-pid read of a kernel
pointer with no `p_candebug`

`0xffffffff8074a570` (thunk `0xffffffff80478230`), approved, `RD|WR|ANYBODY`,
MIB path `kern.proc.callrec`, `oid_number` 42 (`0xffffffff81d13400`).

```
0xffffffff8074a593  mov  rdx,[rcx+0x18]        ; oldlen
0xffffffff8074a597  cmp  rdx,0x90
0xffffffff8074a59e  je   read_branch           ; oldlen == 0x90
...
0xffffffff8074a680  lea  rsi,[rbp-0xc4]
0xffffffff8074a687  mov  edx,4
0xffffffff8074a692  call newfunc               ; pid (controlled by the caller)
0xffffffff8074a6b3  mov  edi,dword [rbp-0xc4]  ; pid
0xffffffff8074a6b9  call 0xffffffff807449d0   ; pfind(pid) - no cred check
0xffffffff8074a6cb  cmp  dword [rbx+0x5d0],2   ; only state test
0xffffffff8074a6f8  mov  rsi,[rbx+0x550]       ; <<< target proc pointer
0xffffffff8074a70b  mov  edx,0x88
0xffffffff8074a710  call memcpy                ; 0x88 bytes from *(proc+0x550)
0xffffffff8074a780  mov  edx,0x90
0xffffffff8074a785  call oldfunc               ; copyout 0x90
```

There is no `p_candebug`/`p_cansee`/jail check in this handler. Any WebContent
thread can supply the pid of any live process and read 0x88 bytes of its
`p+0x550` callrec buffer. The same pointer is used by the write branch:

```
0xffffffff8074a60f  mov  r15,[rax+0x550]       ; curproc+0x550
0xffffffff8074a654  mov  [r15+rbx*8+8],rdx     ; idx <= 2, 8-byte timestamp
```

So if a live proc's `+0x550` is ever non-canonical/stale (lazy allocation,
teardown race), this is an access through an unchecked kernel pointer. The
write branch silently does nothing when `+0x550 == 0`, which suggests the
allocator (`0xffffffff80744910`, reachable only through thunk
`0xffffffff8046dd88`, no direct xrefs) may not run on this path.

**Probe:**
```
// resolve: sysctl({0,3}, 2, mib, &miblen, "kern.proc.callrec", 19)
for (pid = 1; pid < 4096; pid++) {
    uint8_t old[0x90]; size_t olen = 0x90;
    uint32_t p = pid;
    rc = sysctl(mib, miblen, old, &olen, &p, 4);   // read branch
    if (rc == 0) dump(old, 0x90);                  // timestamps of pid
}
```
`new` must be non-NULL (with `new=NULL` the core zeroes `newlen`, so the
`newlen==4` check fails). Expected: non-zero records for pids that have
callrec slots; no permission error for foreign pids. Compare against
`getpid()`/`thr_self()`.

### 6.2 [HIGH confidence] `newfunc()` called without a `newptr` check → reads
consume uninitialised kernel stack

Root cause is the pair (§2.3): `sysctl_new_user` returns 0 and does **not**
touch the destination when `req->newptr == NULL` (`0xffffffff80760f62`), and a
plain read carries `newlen == 0` (the core drops both fields at
`0xffffffff80760d3c`). Handlers that call `req->newfunc()` unconditionally and
then use the destination therefore consume whatever was on the stack.

Reachable (no cred check, approved, read allowed):

* `kern.devname` `0xffffffff80b11bf0`:
  ```
  uVar4 = newfunc(req,&iStack_3c,4);       // read: returns 0, iStack_3c untouched
  if ((int)uVar4 == 0) {
      if (iStack_3c != -1) { /* walk device list, compare dev+0x130 */ }
  }
  ```
  A read returns the name of the device whose `+0x130` equals stale stack.
* `kern.fsst_param` `0xffffffff809065e0`: `newfunc(req,&uStack_50,0x10)`; then
  `iStack_48` and `uStack_50` (uninitialised on a read) drive a range check and
  set global cpumode parameters `0xffffffff8243bb38` /
  `0xffffffff8243bb40` (consumed throughout `orbis_cpumode.c` at
  `0xffffffff80903xxx`).
* `kern.proc.spend_budget_resource` `0xffffffff807b0ac0`: `newfunc(req,
  auStack_48,0x10)`; then `id` and `amount` from the uninitialised 16 bytes
  increment `curproc+0xcd7+id` (bounded 1..14) and can call
  `FUN_807aec90` (`0xffffffff807aec90`). The array really is 14 bytes at
  `curproc+0xcd8..0xce5` (`0xffffffff807b200f` uses `curproc+0xcd8`), so the
  index is in-bounds.
* Gated but same pattern: `kern.idtablestats` (`0xffffffff805a2c60`),
  `kern.kernheapstats` (`0xffffffff80e32840`), `kern.ddr5_prxcfg`
  (`0xffffffff80598…`).

`kern.proc.callrec` is **not** in this list: its read branch additionally
requires `req->newlen == 4` (`0xffffffff8074a65d`), which the core cannot
produce with `newptr == NULL`.

**Probe (WebContent):**
1. Resolve `kern.devname` with `sysctl.name2oid` (see §6.1 helper).
2. Call `sysctl(mib, n, old=buf, oldlenp=&len, NULL, 0)` → note returned name.
3. Prime the handler's stack slot: call the *write* form
   `sysctl(mib, n, NULL, NULL, &idx, 4)` with `idx=N` (devname is
   `RD|WR|ANYBODY`, so this write is allowed), then repeat step 2 on the same
   thread. The device returned should follow `N` (same stack slot reused),
   proving the read used the stale index rather than a caller-supplied one.
4. For `kern.fsst_param`: write a 16-byte
   `{u64 len, u32 size, ...}` (ANYBODY, allowed), then read with `new=NULL`;
   observe `kern.cpumode` (`0xffffffff8243b7f0`) change.
5. For `kern.proc.spend_budget_resource`: write a valid 16-byte
   `{u32 id=5,u32 0,u8 amount=1,...}` once, then read with `new=NULL`; the same
   slot is reused and the counter moves again.

Severity: uninitialised kernel stack use / state corruption; the strongest
reachable consequence here is `fsst_param` changing global scheduler parameters
and `devname` returning a device selected by stack contents.

### 6.3 [HIGH confidence code defect, MEDIUM-LOW impact] `sysctl.oidfmt`
missing remaining-name check

`0xffffffff80761a80` (thunk `0xffffffff804782b8`), approved, `RD|ANYBODY`.
With `namelen == 2` (`{0,4}`) `sysctl_root` gives `arg1 = name+8`,
`arg2 = 0`. The walk at `0xffffffff80761af2` reads `name[index]` starting at
`name[2]` — the first word *after* the copyin'd MIB — and only checks the
count *after* a match (`0xffffffff80761b58`). It can advance to index 23 and
read `name[25]`, which is `rbp-0x2c` — inside the stack canary (`rbp-0x30`).
Because the name buffer is not cleared (§2.1), the words are fully
attacker-primable from a preceding `__sysctl` call with a 24-word MIB.

**Probe:**
1. `sysctl.name2oid("sysctl.oidfmt")` → 2-word MIB (image: `{0,4}`).
2. Prime: on the **same thread**, call `sysctl` with a 24-word MIB
   (e.g. `{1, 0x41,...}` 24 dwords, `oldlenp=NULL`) so the thread's kernel
   stack name array holds chosen words, then
   `sysctl(mib, 2, old, &len, NULL, 0)`. The kernel stack is per-thread, so the
   two calls must not migrate.
3. Observe ENOENT vs a returned `(kind, fmt)` pair; with a primed array ending
   in a 24-deep chain, the last comparison reads the canary word.
4. Repeat with `mib[0]=0, mib[1]=4` and `namelen=3`, `mib[2]=X` to compare the
   controlled case.

Impact: uninitialised-stack-driven tree walk and a 4-byte read into the canary;
no write. It is a genuine missing-bounds defect on an approved
`CTLFLAG_ANYBODY` handler, but no direct kernel-memory disclosure was found.

---

## 7. Other findings / negative results

### 7.1 `kern.proc.ptc` stores a user pointer in `struct proc`
`0xffffffff8074a800` (thunk `0xffffffff80478238`), approved, `RD|ANYBODY`,
`oid_number` 43, `0xffffffff81d13460`. It copies 8 bytes out of
`curproc+0xcc0`, then under `curproc+0x148`:

```
0xffffffff8074a833  lea  rsi,[r15+0xcc0]
0xffffffff8074a842  call oldfunc               ; copyout 8
0xffffffff8074a849  lea  r14,[r15+0x148]
...
                    mov  [r15+0x558], [req+0x10]  ; req->oldptr
```

An arbitrary user virtual address is written into `curproc+0x558`. I could not
find a reader of a *proc*-based `+0x558` in the image (the only other `+0x558`
accesses are device/timer objects, e.g. `0xffffffff809c5630` uses
`obj+0x558` as a timestamp). If any out-of-image/module consumer later treats
`p+0x558` as a kernel buffer, this becomes an arbitrary write. Verdict:
latent "kernel stores user pointer", unproven consumer.

### 7.2 `kern.idtablestats` (CAP62-gated) — uninitialised heap copyout
`0xffffffff805a2c60` (thunk `0xffffffff80477ff0`): after the CAP62 check it
does `malloc(0xf0)`, `bzero(...,0x78)` only, then fills scattered dwords in the
second 0x78-byte half and `oldfunc(req, buf, 0xf0)`. If CAP62 could be obtained,
the second half of the copyout contains uninitialised `M_SYSCTLOID`-class heap.
Not reachable for WebContent; listed for completeness.

### 7.3 `sysctl.next` recursion — no bug at the current tree depth
`0xffffffff80761560` calls the recursive walker `0xffffffff80761670` with a
96-byte output array (`auStack_98[96]`). Each recursion writes one `u32` at
`out+depth-1`; the depth is the tree depth, not a hard cap. A 25-deep tree
would write 100 bytes and hit the canary. The current tree is 6 deep
(`security.jail.param.allow.mount.devfs`), and the node is unapproved
(`oid+0x58 == 0`), so it is unreachable. Latent only if a 25-deep dynamic oid
is ever registered.

### 7.4 `sysctl.*` gating is what makes the "blocked MIB" notes true
`sysctl.name`/`next`/`oiddescr` are approved **0** and are rejected by
`0xffffffff807608e7`. `name2oid`/`oidfmt` are approved 1. `KERN_PROC_*` is
approved but most handlers require magic creds or CAP62; the exceptions are
`vmmap` (pget flags `0x14` → `p_candebug` via `0xffffffff804b2c60`),
`appinfo` (CAP62 or self), `callrec` (no check, §6.1), `ptc` (no check, §7.1),
`applibcdatabyappid` (`-1` = self), `contentversion` (no check, 11-byte app
metadata).

### 7.5 Things that looked bad but are safe
* `sysctl_handle_string` `0xffffffff80760200`: allocates/copies `arg2`
  (`maxlen`) bytes from the kernel string, `strnlen(..., maxlen-1)`, and on
  write requires `newlen-newidx < maxlen`, NUL at `newlen`. All callers found
  (`hostname` arg2=0x100, `hostuuid` 0x40, `sandbox.id` 0x25, `np.*` 0x11,
  `kern.version`/`ostype`/`hw.model` strlen path) have matching source sizes.
* `sysctl_handle_opaque` `0xffffffff8075ffc0`: fixed 8 bytes (4 in compat).
* `sysctl.name2oid` array bounds (§3.1).
* `kern.fsst_param` index/length arithmetic is a u16 bit-reverse
  (`0xffffffff80a4c1a0`), not an allocation.
* `kern.proc.apphostoverlaypath` is length-checked (`oldlen ≤0x400`,
  `newlen ≤0x3ff`) before `app+0xcc`; gated by cred `0x808110a0`.
* `kern.devname`'s device name copy uses `strlen(dev+0xe0)+1` on a
  kernel-owned NUL-terminated name.

---

## 8. Reachability summary for WebContent (uid 1, CAP62=0)

| class | reachable? | example |
|---|---|---|
| Approved read of `kern/hw/machdep/vm/p1003` nodes | yes | `kern.version`, `hw.model`, `kern.app.*` size read (self) |
| `CTL_SYSCTL` | only `name2oid` `{0,3}` and `oidfmt` `{0,4}` | §3 |
| Writes that need `priv_check(242)` | **no** | all `0x400…`/`0x800…` WR nodes |
| Writes with `ANYBODY` + CAP62 self-gate | **no** (EPERM) | `idtablestats`, `kernheapstats`, `appinfo`, `canvasmap` |
| Writes with `ANYBODY` and no gate | **yes** | `callrec`, `spend_budget_resource`, `fsst_param`, `devname`, `wtconfig` (0/1), `applibcdatabyappid` (self), `name2oid` |
| Cross-process reads with no `p_candebug` | **yes** | `callrec` (§6.1), `contentversion` (app metadata) |
| `debug.*` | **no** | EINVAL at `0xffffffff80760c1e` for CAP62=0 |
| `machdep.idps`, `rcmgr_debug_menu_mini` | **lethal** | SIGSYS via `0xffffffff8076aa20` |

Recommended next step: run §6.1 first (highest signal, no dependence on
uninitialised state), then §6.2/§6.3 with the stack-priming trick. Avoid
`machdep.idps`, `machdep.rcmgr_debug_menu_mini`, and the `retrieve_dump` nodes.
