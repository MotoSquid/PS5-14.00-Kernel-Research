# Subagent report — jail consumers: does a more privileged process read the WebContent jail?

**Date:** 2026-12-01
**Target:** retail PS5 14.00 (`26.06-14.00.00`), sandboxed WebContent (uid 1, `is_in_sandbox=1`)
**Kernel image:** `dump/kernel_1400/kernel_1400.elf` (text base `0xffffffff80210000`,
VA→file = `VA − 0xffffffff80210000 + 0x10000`)
**Scope:** static analysis of the kernel + local dumps, and non-destructive probe
design. Only this report was written. Nothing was committed, pushed, uploaded or
published.

**Verdict in one paragraph.** The WebContent jail is **not** an app-private
directory. `<random>/common` and `<random>/common_ex` are the sandbox alias of
the **system** library/asset trees `system/common/lib` and
`system_ex/common_ex/lib`; the kernel's module resolver picks
`/<root>/common/lib/<name>.sprx` with `<root>` = the literal `"system"` for a
normal process and `proc->p_randomized_path` for a sandboxed one. The same
resolver then loads `libSceLibcInternal.sprx` from that tree for every process.
So the jail's `common/lib` / `common_ex/lib` are the file namespace that the
app's main process, the VSH shell and system services also consume. The one
remaining question is whether the random alias is a **bind mount** (same vnode /
same page cache → the CVE-2026-127748 deletion escalates into a live system
library) or a **private copy** (no sharing → the route stays sandbox-local).
Probes J2/J6 below settle that. `savedata` is a separate, system-only,
block-device-backed service (`SceSaveData` / `/dev/ntb0.savedata*`, ipmi/mbus
gated); there is no evidence WebContent can read it, and it is not a jail file.

---

## 0. Evidence rules

- **Confirmed (local):** instruction bytes read from the 14.00 image and
  disassembled with Capstone; addresses are file-backed text unless stated.
  Module labels in `dump/kdisasm/_index.csv` are frequently wrong and are not
  used as evidence.
- **Confirmed (hardware):** existing probe results recorded in
  `research/hardware_results.md` (probe169–174).
- **Hypothesis:** explicitly labelled.

The two facts this report adds to the prior page-cache work are:

1. the exact per-process path-selection code that maps
   `/system/common/lib` to `/<random>/common/lib` (§2.2), and
2. the credential/model offsets that let a probe read WebContent's authid,
   caps and process-type flags (§1).

---

## 1. Privilege model

### 1.1 thread → proc → ucred

Confirmed by the `getuid`/`geteuid`/`setuid` handlers and by `randomized_path`:

| object | offset | evidence |
|---|---:|---|
| `td->td_proc` | `td+0x08` | `getuid` 0xffffffff804b0ac0 does `mov rax,[rdi+0x140]` for cred; `randomized_path` 0xffffffff80c471b0 does `mov rdi,[r15+8]` (td→proc) then reads `proc+0x5c8/+0xa38` |
| `td->td_ucred` | `td+0x140` | `getuid` `mov rax,[td+0x140]; mov eax,[rax+8]`; every Sony authid predicate is called with `[td+0x140]` |
| `proc->p_ucred` | `proc+0x40` | `setuid` 0xffffffff804b0f50 ends with `mov [rbx+0x40],r15`; `get_authinfo` reads `[proc+0x40]+0x58`; `get_proc_type_info` reads `[proc+8]+0x40` |
| `proc->p_fd` | `proc+0x48` | `is_in_sandbox` 0xffffffff80b0af70: `rax=[td+8]; r15=[rax+0x48]; ... [r15+0x10]` compared with a global (the pinned cwd vnode) |
| `proc->p_randomized_path` | `proc+0xa38` (char[≤0x100]) | `randomized_path` copies it; `m2bfs_lookup` uses it as the sandbox root |
| `proc->p_randomized_path_len` | `proc+0x5c8` (int) | `randomized_path` `movsxd r14,[rdi+0x5c8]` |
| sandbox path (out-param) | `proc+0x3d8` | `sandbox_path` 0xffffffff80c470b0 `lock cmpxchg [proc+0x3d8], path` |

Consequence: `is_in_sandbox` is **path-based**, not cred-based. It compares
`p_fd->fd_cdir` with the global root vnode, which is why the jail pins the cwd
and why `chdir(<random>)` returned `EINVAL` in probe172.

### 1.2 `struct ucred` (Sony layout, size 0x168)

Allocated as `malloc(0x168)` in `setuid` (`0xffffffff804b0f89 mov edi,0x168`).
`cred_init` (`0xffffffff805dcff0`) zeroes `cred+0xe8..+0x118` (0x30 bytes of
session/mutex state). `crfree` (`0xffffffff804b13d0`) is the authoritative
destructor and confirms the pointer fields:

```
804b13d5 lock xadd [rdi], eax          ; cr_ref at +0x00
804b13e7 mov rdi,[rdi+0x20]  → 806ab080  ; uidinfo
804b13f5 mov rdi,[rbx+0x28]  → 806ab080  ; uidinfo
804b1403 mov rdi,[rbx+0x30]  → 80e122c0  ; sceSbj subobject (refcounted)
804b1411 mov rdi,[rbx+0x38]  → 805aa730  ; second refcounted object
804b1427 mov rdi,[rbx+0x118]              ; cr_groups
804b142e lea rax,[rbx+0x124]              ; inline group array
```

| field | offset | evidence |
|---|---:|---|
| `cr_ref` (u32) | `0x00` | `crfree` atomic xadd; `setuid` `mov dword [r15],1` |
| `cr_uid` (u32) | `0x04` | `geteuid` 0xffffffff804b0ae0 `[cred+4]`; `setuid` compares/stores `[r12+4]` |
| `cr_ruid` (u32) | `0x08` | `getuid` 0xffffffff804b0ac0 `[cred+8]`; `setuid` `[r12+8]` |
| `cr_svuid` (u32) | `0x0c` | `setuid` `[r12+0xc]` |
| gid fields (u32) | `0x10` / `0x14` | `getgid` 0xffffffff804b0b00 reads `[cred+0x14]`; `getegid` 0xffffffff804b0b20 reads `[[cred+0x118]]` (i.e. `cr_groups[0]`, the effective gid) |
| `cr_uidinfo` | `0x20` | first `uidinfo` released by `crfree` |
| `cr_ruidinfo` | `0x28` | second `uidinfo` released by `crfree` |
| **sceSbj** | **`0x30`** | destructor 0xffffffff80e122c0; `shm_open` reads `[cred+0x30]+0x220` |
| second refcounted object | `0x38` | `crfree` → 0xffffffff805aa730 |
| **sceAuthId** (u64) | **`0x58`** | `80811010`, `808110a0`, `80811060`, `80811260`, `80811b90` all compare `[cred+0x58]` |
| **sceCaps** (u64) | **`0x60`** | `80810f20` = `([cred+0x60]>>62)&1`; `get_authinfo` masks `0x7000_0000_0000_0000` |
| cred flags word | `0x68` | `80811550` bit 62/56, `808115b0` bit 61, `808116e0` bit 57 |
| flag byte | `0x6f` | `808114f0`/`80811530` `test [cred+0x6f],0x40` |
| flag word | `0x80` | `80811820` tests bits 24/25 (`0x0100_0000`, `0x0200_0000`) |
| flag byte | `0x82` | `808114f0` bit 7, `80811530` bit 6 |
| flag byte | `0x83` | `80811640` bit 7 |
| session/mutex (zeroed) | `0xe8..0x118` | `cred_init` |
| `cr_groups` ptr / count / inline | `0x118` / `0x120` / `0x124` | `crfree`, `setuid` (`[r15+0x120]=0x10`, `[r15+0x118]=r15+0x124`) |

`get_authinfo` (587) only reveals `authid` and `caps & 0x7000_0000_0000_0000`
(three top bits); the full flag words at `+0x68/+0x80/+0x83` are visible only
through the type predicates in §1.4.

### 1.3 The `sceSbj` subobject (`cred+0x30`)

- `shm_open` (`0xffffffff80a1c191`) and `ksem_open` (`0xffffffff80e6c91a`)
  compute `*(u64*)(cred+0x30) + 0x220` and use it as the name prefix. This is
  the per-credential sandbox root string.
- `FUN_808118f0` classifies exactly those strings:
  `/system/`, `/system_ex/`, `/update/`, `/preinst/`, `/preinst2/`,
  `/mnt/sandbox/pfsmnt/<9 chars>-app0-patch0-union/`, `/usb/`, `/mnt/mdiag/`,
  `/mnt/usbXX/`, `/host/`, `/hostapp/`, `/mnt/workspace/`, `/mnt/diag/`,
  `/mnt/rdiag/`, `/mnt/update/`, `/`.
- Destructor `0xffffffff80e122c0`: decrements refcount at `sbj+0x14`, and when
  it hits zero does `uma_zfree(zone@0xffffffff83783968, sbj+0x60)`.
- The path at `+0x220` is bounded by `MAXPATHLEN` (0x400) and is not
  user-writable (research/subagent_vfs_ipc_hunt.md §3.3). It is installed by
  the privileged sandbox launcher, not by a WebContent syscall.

**Privilege implication:** the shm/ksem names are prefixed by the sbj path, so a
WebContent-created `/SceWebCore/...` object lives in the jail namespace; a
system service creating the same name gets a different object (verified by the
prefix in probe/pivot notes). This is a clean separator, not a shared object.

### 1.4 Authid / cap predicates (confirmed instruction bytes)

| function | test | meaning |
|---|---|---|
| `0xffffffff80811010` | `cred+0x58 == 0x4800000000010003` | **RCMgr registry service** (the debug-menu gate) |
| `0xffffffff808110a0` | `== 0x4800000000000007` | service authid A |
| `0xffffffff80810fd0` | `== 0x4800000000000006` | service authid D |
| `0xffffffff80811060` | `∈ {0x4800000000000022, 0x480000000000002e, 0x480000000000101f}` | service authid C |
| `0xffffffff808110e0` | `== 0x4800000000000010` | service authid E |
| `0xffffffff80811030` | `∈ {0x4800000000000021, 0x480000000000002d}` | SysCore launcher |
| `0xffffffff80811260` | `∈ {0x4800000010000004, 0x4800000010000011, 0x4800000010000012, 0x4800000010000013, 0x4800000000001010}` | system-family authid allow-list; also the **WebContent deny-list** hit by probe169 (`mmap_dmem`) |
| `0xffffffff80811180` | `∈ {0x4800000010000001..3, 0x480000000000100e}` | type predicate (bit 2 of `get_proc_type_info`) |
| `0xffffffff808111c0` | `== 0x4800000010000009` | type predicate (bit 3) |
| `0xffffffff80811200` | 7-value set around `0x4800000010000003..14` (bitmask `0x3d003`) | type predicate (bit 5) |
| `0xffffffff80810f20` | `([cred+0x60]>>62)&1` | **cap bit 62** (budget/AIO gate) |
| `0xffffffff808114f0` | `cred+0x6f & 0x40` and `cred+0x82 & 0x80` | deny flag pair |
| `0xffffffff80811530` | `cred+0x6f & 0x40` and `cred+0x82 & 0x40` | deny flag pair |
| `0xffffffff80811550` | `cred+0x68` bit 62 or bit 56 | type predicate (bit 0) |
| `0xffffffff808115b0` | `cred+0x68` bit 61 or bit 56 | type predicate (bit 1) |
| `0xffffffff808116e0` | `cred+0x68` bit 57 | type predicate (bit 4) |
| `0xffffffff80811640` | `cred+0x83` bit 7 | type predicate (bit 6); selects `libkernel_sys` in the loader |
| `0xffffffff80811820` | `cred+0x80` bits 24/25 | type predicate (bit 7) |

The `0x80d052d0(td, cap)` wrapper resolves to `0x80d05120(td->td_ucred, cap)`.
Return convention at this call site: **0 = allowed, non-zero = denied**
(confirmed by the `sandbox_path` and `fstatfs` error paths). Cap IDs seen in
the handlers: `0x2aa` (regmgr), `0x2ab` (openat/getfsstat/fstatfs/rdup),
`0x2ad` (dmem), `0x2ae` (get_authinfo), `0x2af`
(sandbox_path/randomized_path setter). Which of these WebContent actually
holds is exactly what J1/J2 measure; `get_authinfo`'s branch is unusual (it
zeroes the output on the "allowed" return and fills it on the other), so a
zeroed 0x88 answer is a result, not a failed probe.

**Nuance:** `80811260` matching WebContent does **not** mean WebContent is
privileged. The set is "known system-family authid", and `mmap_dmem` denies it.
This is why the same predicate is used both as an allow-list (loader chooses
`libkernel_web`) and as a deny-list (`mmap_dmem`).

### 1.5 Process type — `get_proc_type_info` (612), `0xffffffff80555680`

The handler takes one pointer `p`. It `copyin`s `*(u64*)p` and requires
`== 0x10`; it then overwrites the same 16 bytes with:

```
[0..7]  = 0x10
[8..11] = type id from 0xffffffff807af570()
[12]    = flags byte composed from the predicates in §1.4:
          bit0 80811550, bit1 808115b0, bit2 80811180, bit3 808111c0,
          bit4 808116e0, bit5 80811200, bit6 80811640, bit7 80811820
[13..15]= 0
```

This is the cleanest single-call way to characterise the process: it is
derived from `proc->p_ucred` (`[td+8]->+0x40`) and is **ungated** (no
`80d052d0` call in the handler). It is probe J1.

### 1.6 How authid/caps are set

- **No syscall in `dump/sysent_1400.csv` sets `cred+0x58`, `+0x60`, `+0x68` or
  `+0x80`.** `setuid` (`0xffffffff804b0f50`) rewrites only the uid fields
  (`+0x04/+0x08/+0x0c`) and the uidinfo pointers; the setgid family rewrites the
  gid fields around `+0x10/+0x14`/`cr_groups`. None of these credential-change
  handlers touches the Sony authid/cap words. The Sony fields are installed by the
  privileged process-creation path, inherited by `fork`, and preserved across
  `exec` (the exec path has a dedicated "system ucred" branch: the format
  string `"This doesn't have system ucred %s"` is referenced from
  `kern_exec` at `0xffffffff808f04f7`).
- The launcher path is visible in `begin_app_mount` (`0xffffffff80c06600`):
  `priv_check(td->td_ucred)` then authid tests `808110a0` (0x...0007),
  `80811060` (0x...22/2e/101f) and `80811030` (0x...21/2d) before it copies the
  user `begin_app_mount_arg` (0x178 bytes) and mounts the app union. The same
  launcher calls `sandbox_path` (600) and `randomized_path` (602) with cap
  `0x2af` to install `proc+0x3d8` and `proc+0xa38`.
- `sandbox_path` additionally requires cap bit 62 (`80810f20`) before the
  `0x2af` check, so a WebContent process cannot set its own path even if it
  somehow acquired `0x2af`.

**Conclusion:** the authid/caps are not a user-reachable attack surface from
WebContent; they are the *output* of the privileged launcher. That is why the
escalation must be **code execution in a process that already holds the right
cred**, not a cred-write.

### 1.7 Main app process vs WebContent child

The kernel model is a per-process `p_ucred` + per-process `p_randomized_path`.
The loader explicitly distinguishes the two by the flag at
`[[proc+0x3e8]+0x14c]` (§2.2), not by uid:

- a **normal/app process** has the flag clear and resolves libraries under the
  literal `system` root (`/system/common/lib/...`);
- a **sandboxed child** (WebContent) has it set and resolves the same library
  names under `proc->p_randomized_path` (`/<random>/common/lib/...`).

Both use `80811260` and `80811640` to choose the libkernel variant
(`libkernel_web`, `libkernel_sys`, `libkernel`) and both load
`libSceLibcInternal.sprx` from the same `common/lib` name space. The child is
more restricted in caps/jail, but it shares the **library file namespace** with
the parent by construction. The parent's cred is a different `ucred` instance
with the same or broader authid set; the child does not inherit the parent's
live mapping pointers across `exec`, but it maps the same files.

---

## 2. The jail tree and the consumer map

### 2.1 What the jail actually is

Hardware listing (probe170/173/174):

```
/                         . .. <random> system_tmp dev user av_contents
/<random>                 . .. common common_ex
/<random>/common          font2 lib cert font
/<random>/common_ex       font2 lib
```

The layout `common/{font2,lib,cert,font}` + `common_ex/{font2,lib}` is the
**system** common/common_ex layout, not a game package (a game package has
`sce_sys`, `sce_module`, `eboot.bin`; its shared PRX live under
`/app0/sce_module`). The kernel's rodata contains the canonical
`/common/lib/*.sprx` and `/common_ex/lib/*.sprx` name list — `libSceNet`,
`libSceSystemService`, `libSceSysCore`, `libSceRegMgr`, `libSceNKWebKit`,
`libSceVshWebP`, `libharfbuzz`, `libicu`, `libcurl`, `libfreetype`, … — i.e.
these are the loader's system-module names. The jail's `common`/`common_ex`
are those trees.

**Inode observation (probe170/171).** The root entries have consecutive
inodes: `. = 0x4e0`, `dev = 0x4e1`, `system_tmp = 0x4e2`, `<random> = 0x4e3`,
`av_contents = 0x4ea`, `user = 0x4ef` (and `.. = 0x4c4`). That is the
signature of ordinary directories created in one sandbox filesystem, not of
separate filesystem mounts (a mountpoint normally exposes the mounted root's
inode, often 2). So `system_tmp` is a local directory, **not a symlink to
`/system`**; if it were a bind of a global `/system_tmp`, the dentry inode
would be the mounted root's inode. This does **not** settle whether the library
files under `<random>/common/lib` are hardlinks to the system files (same
vnode, shared page cache) or copies; that is the `fstat` inode test in J2/J3.
A small sandbox inode (0x4xx–0x5xx) means a copy; a large PFS/m2bfs inode means
a hardlink/bind.

### 2.2 The decisive code: `m2bfs_lookup`, `0xffffffff80d4c0b9`

This is the per-process module resolver. It builds the library path from the
per-process root:

```
80d4c182  mov r14,[r13+0x3e8]          ; per-process app/module context
80d4c189  lea rcx,[r13+0xa38]          ; proc->p_randomized_path
80d4c190  lea rdi,[rip+0x86d4d6]       ; "system"  @0xffffffff815b966d
80d4c1b2  cmp dword [rax+0x14c],0
80d4c1b9  cmovne rdi,rcx               ; sandboxed -> p_randomized_path
80d4c1c1  call strlen
80d4c1c6  add rax,0x42
...
80d4c22c  mov rdi,[rbx+0x40]           ; proc->p_ucred
80d4c230  call 0xffffffff80811260      ; system-family authid?
80d4c23a  lea rbx, "libkernel_web"     ; if yes
80d4c251  call 0xffffffff80811640      ; cred+0x83 bit7?
80d4c25a  lea rax, "libkernel_sys"     ; if yes
80d4c260  lea rbx, "libkernel"         ; else
80d4c27c  lea rdx, "/%s/common/lib/%s.sprx"     @0xffffffff815d83e3
80d4c293  call snprintf
80d4c2ac  call 0xffffffff80d4e610      ; load the PRX
80d4c2f3  lea rdx, "/%s/common/lib/libSceLibcInternal.sprx" @0xffffffff814eff1f
80d4c313  call 0xffffffff80d4e610      ; load libc for every process
```

So the file names are identical for system and sandboxed processes; only the
root differs. On the same resolver path, right after libkernel,
`libSceLibcInternal.sprx` is built and loaded from that root (`0x80d4c2f3`,
format `/%s/common/lib/libSceLibcInternal.sprx`). This is the strongest
"shared consumer" evidence in the kernel: every process that goes through this
resolver maps `<root>/common/lib/libSceLibcInternal.sprx`, and system
processes use `system/common/lib` there.

### 2.3 The module path defaults confirm the alias

- `0xffffffff81d159e0` (RW data): `"/system/priv/modules;/RANDOM/priv/modules"`
  — the FreeBSD `module_path` string. `/RANDOM` is the sandbox alias of
  `/system` (the exact substitution site is not traced here); the kld loader
  reads kernel modules from either.
- `0xffffffff815b966d`: `"system"` — the literal root used by `m2bfs_lookup`
  for a non-sandboxed process (so the format becomes
  `/system/common/lib/<name>.sprx`).
- `0xffffffff8155968c`: `"system/common/lib"`;
  `0xffffffff81563964`: `"system/common/lib-asan"`;
  `0xffffffff8156397b`: `"system_ex/common_ex/lib"` — the **source** trees
  used by the a53mm module-load path and by system processes; the a53mm input
  ring references them at `0xffffffff80d4eae8` / `0xffffffff80d53337` /
  `0xffffffff80d5346c`, i.e. the ARM co-processor can request module loads
  from the system tree.
- `0xffffffff81532f46`: `"/%s/priv/modules/%s"` and
  `0xffffffff815e7620`: `"/%s/priv/modules/%.*s%s"` (linker load file), same
  random-root substitution.

### 2.4 `dynlib_load_prx` (594), `0xffffffff80552c50` / real body `0xffffffff80552cb0`

- Takes a user path; if it starts with `/app0/` (`0xffffffff814bf107`,
  compared at `0x80552f89`) it applies the app0/sce_module handling.
- Calls `80811260(td->td_ucred)` at `0x80552de2`. For system-family authids it
  walks a module-name table and constructs names from
  `proc->p_randomized_path + 0xa38`; for others it uses the caller path.
- It then calls `0xffffffff80d4e360` (the linker load) with the resolved path.
- `dynlib_dlopen` (589) and `sceSysmoduleLoadModule` in libc reach the same
  loader.

**Consumer implication:** any process — WebContent, the browser/main app, the
VSH shell — that lazily loads a PRX from `common/lib` or `common_ex/lib`
re-reads/maps a jail file. WebContent itself can force such a load with
`dynlib_load_prx`/`dlopen`; the privileged consumer only needs to do it after
the page-cache write.

### 2.5 App mount and the root directories

- `begin_app_mount` (`0xffffffff80c06600`) is SysCore-only (authids
  `0x...21/0x...2d`, plus `808110a0`/`80811060`). It copies a 0x178-byte arg,
  builds the `/mnt/sandbox/pfsmnt/<id>-app0-patch0-union/` union
  (`0xffffffff814cc02d` + `0xffffffff815bcf4e`), and is the source of the app
  union. `end_app_mount` (`0xffffffff80c0a460`) tears it down.
- `app_save` (`0xffffffff80c0d960`) / `app_restore` (`0xffffffff80c0fd70`) are
  process-state snapshot APIs, gated by `priv_check` + service authids
  (`808110a0`/`80811060`). They are not the save-data filesystem.
- `system_tmp`, `dev`, `user`, `av_contents` are the standard sandbox root
  entries. `system_tmp` is a directory in the root listing (probe170, d_type
  dir, inode 0x4e2), not a symlink. `dev` is *likely* a devfs mount with a
  restricted ruleset; `user` is *likely* the app's user-data mount and
  `av_contents` the AV content mount. Whether any of them is a separate mount
  or is shared with a privileged service is probe J4's job.
- The kernel image contains **no `system_tmp` or `av_contents` literal**. They
  are sandbox-manager/userland mount names, so the kernel cannot name their
  consumer; the probe, not a string search, has to classify them. `dev` is
  generic devfs. This is a negative result for the "kernel tells us who reads
  it" approach on those three paths.

### 2.6 Consumer map (what reads what)

| file / path | who consumes it | privilege | sharing status |
|---|---|---|---|
| `<random>/common/lib/libkernel_{web,sys}.sprx` | every process via `m2bfs_lookup`; system processes use `/system/common/lib` | WebContent / app / system | **same names, root differs**; vnode sharing unproven |
| `<random>/common/lib/libSceLibcInternal.sprx` | **every process**, explicitly loaded by `m2bfs_lookup` | WebContent / app / system | strongest shared-library candidate |
| `<random>/common_ex/lib/libSceNKWebKit.sprx` | WebContent + the app/browser main process (WebKit engine) | WebContent / app | likely shared between parent and child |
| `<random>/common/lib/libSceRegMgr.sprx` | VSH/ShellUI and apps that use the registry client | VSH / app | the registry-client target |
| `<random>/common/lib/libSceSysCore.sprx`, `libSceSystemService.sprx`, `libSceIpmi.sprx` | system services / app launcher clients | system | high-value if vnode-shared |
| `<random>/common_ex/lib/Sce.Vsh.*.dll.sprx` (if present) | VSH managed shell (ShellUI) | VSH | probe J3 must confirm presence |
| `<random>/common_ex/lib/libSceVshWebP.sprx`, `libSceNKWebKitRequirements.sprx`, `libicu`, `libcurl`, `libfreetype`, `libharfbuzz` | WebKit media/runtime | WebContent / app | generic |
| `<random>/priv/modules/*.ko` | kld loader (`module_path` = `/system/priv/modules;/RANDOM/priv/modules`) | **kernel** | **not in the observed jail listing**; probe J2 checks |
| `/app0/sce_module/*.prx` | `dynlib_load_prx` for app paths | app | not visible in the jail root listing |
| `system_tmp/*` | unknown; sandbox temp | ? | probe J4 (writability) |
| `user/*` | app user data / possible save mount | app | probe J4/J5 |
| `av_contents/*` | media framework if it holds media files | **SceMediaFramework** (more privileged) | probe J4 |
| `/dev/ntb0.savedata*` | SceSaveData/PFS, ipmi/mbus | system | **not in jail** (see §3) |

The key point: the jail's `common`/`common_ex` are **system library trees**, and
the loader resolves the same names against `/system/common/lib` for
non-sandboxed processes. If the random alias is a bind/nullfs mount, the page
cache is the same and a deletion is a live corruption of the system library.

---

## 3. `savedata` assessment

The 32 `savedata` strings in the image are storage/service names, not jail
files:

- `/dev/ntb0.savedata`, `/dev/ntb0.savedata0..17` — NTB block devices
  (strings at `0xffffffff815144d1`, `0xffffffff81542575`,
  `0xffffffff81581603`, …). `m2storage_ctrl_create_savedata_snapshot`
  (`0xffffffff80bbcb80`) parses `/dev/ntb0.savedata*`.
- `SceSaveData` (`0xffffffff8151fc51`) is compared as a service name in an
  ipmi/mbus command handler at `0xffffffff808fcbb5`: it reads a 0x150-byte
  command struct, validates size limits (`0x100000`, `0x18000`, `0xfc00`), and
  configures save-data storage. The only direct reference to the string
  `SceSaveData` in the image is this privileged command handler; it is a
  service/partition name, not a jail path.
- `sceSblPfsSaveDataUpdateAuthCode` (`0xffffffff8151a7cb`) is the PFS
  auth-code update ioctl for the save partition.
- `app_save`/`app_restore` (`0xffffffff80c0d960`/`0xffffffff80c0fd70`) are
  process suspend/resume snapshots, gated by service authids, not the save FS.

The jail root has **no `savedata` entry** (probe170). Save data is mounted by
the privileged save service from `/dev/ntb0.savedata*` (PFS, encrypted), and
the service is reached through `ipmimgr_call` (622)/mbus with the authid gates
documented in `research/subagent_ipmi_backends.md` and
`research/subagent_length_surfaces.md`. There is no evidence WebContent can
read the SceSaveData mount, and the save service does not consume a page-cache
file that WebContent can read. **Savedata is not a page-cache target** unless
probe J4/J5 finds a save volume mounted under `/user` or `<random>` (unlikely;
the root listing is authoritative for mount points).

---

## 4. Most promising privileged-consumer targets (ranked)

Ranking is by two different goals: **breadth** (which target is mapped by the
most privileged processes) and **value** (which target is on the shortest path
to the RCMgr debug-menu key). For the debug menu, #3/#4 are the interesting
ones; for "any privileged code execution at all", #1/#2 are the broadest.
All of them are conditional on the vnode-sharing result from J2/J6.

1. **`<random>/common/lib/libSceLibcInternal.sprx`** — loaded on the same
   `m2bfs_lookup` path for every process, and system processes load
   `/system/common/lib/libSceLibcInternal.sprx`. If the alias is a bind mount,
   corrupting one libc text/data page affects system services as well as
   WebContent. Highest breadth, but the file is large and the 1-byte deletion
   shifts a tail, so target a page that a privileged process executes or a
   `.rodata` table it reads.
2. **`<random>/common_ex/lib/libSceNKWebKit.sprx`** — the WebKit engine, loaded
   by both WebContent and the browser/main process. The parent/child sharing is
   the most certain (same title, same engine), and the file is a plain ELF in
   the local dump (`dump/libSceNKWebKit.sprx`, 60,177,424 B, SHA-256
   `f577adb6…`). The consumer is less privileged than a system service but is
   the app's main process.
3. **`<random>/common/lib/libSceRegMgr.sprx`** (and `libSceSysCore.sprx`,
   `libSceSystemService.sprx`, `libSceIpmi.sprx`) — the registry/system client
   libraries. If the VSH ShellUI or the app main process loads them from the
   shared tree, code corrupting their control flow is the most direct route to
   the RCMgr debug-menu key, because the consuming process already has a
   registry-capable cred. This is the highest *value* target, conditional on
   vnode sharing and on the file being present in the jail's `common/lib`
   (probe J3).
4. **`<random>/common_ex/lib/Sce.Vsh.Registry.dll.sprx` and the managed
   `Sce.Vsh.ShellUI.*.dll.sprx` set** — if present, these are the VSH shell's
   registry/UI managed code. The existing `payload.probe71.js` guessed these
   names but was never run; probe J3 confirms. A VSH ShellUI hijack is the
   cleanest path to the debug menu, because the ShellUI's own cred is the one
   that writes the setting.
5. **`av_contents` media files** — only if they exist and the media framework
   service (`libSceMediaFrameworkInterface` consumer) reads the same files.
   This becomes a decoder attack surface, not a code-page attack.

**Falsifier:** if probe J2/J6 shows `<random>/common` is a different `st_dev`
and a private copy (e.g. a tmpfs populated at sandbox creation), then all of
the above collapse to WebContent's own libraries; the page-cache route stays
sandbox-local and is not an escalation.

---

## 5. Probe designs (non-destructive)

All probes use the existing harness (`payload.probeNNN.js` shape, libkernel_web
RVAs from `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`):
`open 0x1bed0`, `read 0x1b8d0`, `lseek 0x1cf50`, `getdents 0x1d550`,
`access 0x1cf10`, `stat 0x1d350`, `fstat 0x1d760`, `fstatfs 0x1ba30`,
`is_in_sandbox 0x1d230`, `get_authinfo 0x1c640`, `sandbox_path 0x1afe0`,
`randomized_path 0x1c200`, `get_self_auth_info 0x1c700`,
`get_proc_type_info 0x1d800`.

Common helper (same as probe173): `randomized_path(0, pbuf, &len)` returns the
10-char name with no leading `/`; overwrite the NUL at `pbuf+len` with the
suffix (`"/common"`, `"/common/lib"`, …) using the `store_rax` raw plan.

Fd base is not stable across runs. Either (a) take the open fd from the
previous round via `POC_PREV` and feed it with a `pop rdi; mov edi,[rdi]; ret`
bridge, or (b) brute-force `getdents`/`fstat`/`close` over fds 5..12 and keep
the last valid result, as probe174 does. Do not hardcode an fd in a new probe.

### J1 — self authid, caps, type, sandbox state

| # | call | args | expected |
|---:|---|---|---|
| 0 | `get_authinfo` 587 | `pid=0, out88` | 0; out88[0]=authid, out88[8]=caps mask |
| 1 | `get_proc_type_info` 612 | `buf16` | 0; buf16[8..11]=type id, buf16[12]=flags |
| 2 | `is_in_sandbox` 585 | — | 0 or 1 |
| 3 | `randomized_path` 602 | `0, pbuf, &len` | 0; 10-char name |
| 4 | `sandbox_path` 600 | `outpath` | **-1/EPERM** expected (bit62=0, cap 0x2af missing) |
| 5 | `errno` | — | last errno |

Set `buf16 = {u64 0x10, 0, 0}` before the call. Outputs: 0x88-byte authinfo,
16-byte type buffer, path. This maps the §1 model to the live process: the
authid should land in the `80811260` set, bit 62 should be 0, and the type
flags identify the WebContent class. Caveat: `get_authinfo`'s cap-`0x2ae`
branch (`0xffffffff806ea574` → `0x806ea5e5`) zeroes the output when the check
returns 0, and the convention at this helper is not fully pinned; a zeroed
`out88` is therefore informative too (cap missing / target not visible), and
J1 still gets the type flags from 612, which is ungated.

**J1b — the parent process.** `getpid` (20, stub `0x1ba50`), `getppid`
(39, stub `0x1b950`), then `get_authinfo(ppid, out88)`. The parent is the app /
browser process that spawned WebContent, and it has the same uid (1), so the
handler's `p_cansee` (`0xffffffff804b0a00`) should pass. This is the only
cheap way to read the *more privileged parent's* authid/caps from WebContent;
if the output is zeroed by the cap-`0x2ae` branch, the attempt is still
recorded (and J1c can read a file authid instead). Do not pass pid 0 here;
that is J1's self case.

**J1c — file auth record via `get_self_auth_info` (607).** Call
`get_self_auth_info(path, out88)` on (a) `<random>/common/lib/libkernel_web.sprx`
and (b) the app's own module path if one is visible. The handler `0x80ce1c60`
opens the file first (so it also tests sandbox readability), reads an embedded
0x88-byte auth record through the vnode (`0xffffffff8083c340`), then calls
`80811b90(caller_authid, record)`; only on equality does it `copyout` the
record. A return of 0 therefore means "the file's authid equals WebContent's
authid" and out88 is that record; a mismatch is a negative but still proves the
file was opened and parsed. This is the cheapest way to learn which authid the
system libraries are signed for without any write.

### J2 — alias and mount identity (the decisive probe)

For each of `""`, `"/common"`, `"/common/lib"`, `"/common_ex"`,
`"/common_ex/lib"`, `"/priv"`, `"/priv/modules"`, `"/app0"`:

1. build `pbuf+suffix`;
2. `open(pbuf, O_RDONLY|O_DIRECTORY=0x20000)` → fd;
3. `fstat(fd, stbuf0x78)` → record `st_dev` (offset 0), `st_ino` (offset 8),
   `st_mode` (offset 0x10);
4. `getdents(fd, dbuf, 0x800)` → dump the first 0x100 bytes;
5. `close(fd)`.

Then, if `fstatfs` (397) is permitted (cap `0x2ab`; it may be EPERM), call
`fstatfs(fd, fsbuf0x1d8)` on `<random>`, `<random>/common`,
`<random>/common/lib`, `<random>/common_ex` and dump the 0x1d8 bytes; locate the
ASCII `f_fstypename` / `f_mntfromname` (`nullfs`, `unionfs`, `tmpfs`, `pfs`,
`m2bfs`, or a source path containing `/system/common`). Even if `fstatfs` is
denied, the `st_dev` comparison across the random dir and its subdirs is
informative: a separate `st_dev` for `common` means a mount point; the same
`st_dev` as `<random>` suggests a directory/copy.

Also try absolute aliases with `open`: `"/system"`, `"/system/common/lib"`,
`"/common/lib"`, `"/system_ex/common_ex/lib"`. A successful open + matching
`st_dev/st_ino` with the `<random>/...` path is **proof of a shared vnode**.

Finally `fstat` the actual library file (not just the directory):
`<random>/common/lib/libSceLibcInternal.sprx` and
`<random>/common_ex/lib/libSceNKWebKit.sprx`. The inode is the decisive number:
a small sandbox-filesystem inode means a copy, a large PFS/m2bfs inode means a
hardlink/bind of the system file. `system_tmp` is expected to be a local
directory (d_type 4, inode 0x4e2), not a symlink; a different `st_dev` or a
large foreign inode would mean it is a mount.

### J3 — target inventory

Round A: list `<random>/common/lib` and `<random>/common_ex/lib` with
`open`+`getdents` (probe174 shape), dump 0x800 bytes.

Round B: for each name in
`libkernel_web.sprx`, `libkernel_sys.sprx`, `libkernel.sprx`,
`libSceLibcInternal.sprx`, `libSceNKWebKit.sprx`, `libSceRegMgr.sprx`,
`libSceSysCore.sprx`, `libSceSystemService.sprx`, `libSceIpmi.sprx`,
`Sce.Vsh.Registry.dll.sprx`:
`open(<random>/common[_ex]/lib/<name>)`; `lseek(fd,0,SEEK_END)` → size;
`lseek(fd,0,SEEK_SET)`; `read(fd,hdr,0x40)` → first 4 bytes.

A `.sprx` that is a plain ELF (`7f 45 4c 46`) with the size of the local dump
(561,388 / 2,083,992 / 60,177,424) is the same artifact the loader maps; a
SELF header (`SCE\0` / `\x00\x00\x01\x00` style) means the on-disk file is
wrapped and the loader may re-verify. Record which variant exists.

### J4 — root subdirectories, symlinks, writability

For `"/system_tmp"`, `"/user"`, `"/av_contents"`, `"/dev"`:
`open(...,O_DIRECTORY)`, `getdents`, `fstat` (st_dev/st_ino/mode), and
`access(path, W_OK=2)`.

Also open/stat `"/savedata"`, `"/user/savedata"`, `"<random>/savedata"`,
`"<random>/app0"`, `"<random>/priv"`, `"<random>/priv/modules"`.

The getdents `d_type` byte already distinguishes directories (4), regular
files (8) and symlinks (10) — no `readlink` stub is needed. A `system_tmp` that
is a symlink or a separate `st_dev` is a mount; a writable `system_tmp`/`user`
is a candidate for a privileged consumer (create a file, but **do not** do so
until a consumer is identified). `av_contents` with media files is the media
framework candidate.

### J5 — savedata reachability

`open`/`stat` these and record errno (no write, no create):

```
/dev/ntb0.savedata      /dev/ntb0.savedata0     /dev/ntb0.savedata1
/savedata               /user/savedata           <random>/savedata
```

Expected: ENOENT/EPERM/devfs rule. A success on any of them would be a new
finding (WebContent can read the save mount) and would promote savedata to a
target; a uniform failure confirms §3.

### J6 — safe sharing/coherence check (operator approval required)

Only after J2 shows a bind/nullfs alias (or an absolute alias with the same
`st_dev/st_ino`):

1. Run the self-owned shm scratch test (`payload.probe198.js` design in
   `research/subagent_sendfile_oob.md` §4) to re-validate the primitive inside
   this jail. This touches only a private object.
2. Choose a **non-executed** page of the shared library (e.g. `.rodata`
   padding, a string table entry, or a data page after `p_filesz`) and do a
   single 1-byte deletion. Re-read via a fresh `open`/`read` to confirm the
   shift. Observe whether a privileged process that maps the file faults,
   changes behaviour, or crashes.
3. **Do not** target a live code page of `libkernel_*`, `libSceLibcInternal` or
   `libSceNKWebKit` until the mount identity and a safe offset are proven. A
   wrong target is a system-wide crash, not a clean result.

If J2 shows a private copy, stop: the page-cache route is sandbox-local and the
report's escalation hypothesis is dead.

---

## 6. Risks and what would falsify the conclusion

1. **Alias is a copy, not a mount.** The m2bfs resolver only proves the *path
   name*; the sandbox manager could populate `/<random>/common` with a private
   copy. J2's `st_dev`/`fstatfs` is the test. Until then, "shared system
   library" is a hypothesis.
2. **Lazy vs already-mapped.** Even with a shared vnode, a privileged process
   that mapped the library at boot sees the corrupted page through the shared
   page cache (MAP_PRIVATE file mappings read the same `vm_page`). The
   corruption is live, but a 1-byte deletion + tail shift is likely fatal
   unless it lands in padding/rodata. This is a weaponization constraint, not a
   consumer-map one.
3. **SELF wrapping.** If the jail's `.sprx` is SELF and the loader re-verifies
   on each load, a page-cache mutation may be rejected rather than mapped. J3
   header/size tells us whether the on-disk file is the plain ELF we dumped.
4. **The random root may be per-process but the mount may be read-only copy-on-
   write.** A unionfs upper/lower could give each process a private COW view;
   the same `st_dev` would then be misleading. The `fstatfs` source name is the
   stronger test.
5. **savedata negative is strong but not absolute.** If `/user` is the save
   mount (some PS5 layouts put savedata under the user partition), J4/J5 will
   show it. The root listing currently says no.
6. **No registry authid via code exec.** Code execution in the VSH ShellUI
   gives its cred, but if the ShellUI's cred does not hold
   `0x4800000000010003`, the debug-menu write still fails. The ShellUI is the
   best candidate because it is the process that writes settings, but this
   cannot be read from WebContent directly: J1b reads the *parent* (the app /
   browser process), not the ShellUI, and `dynlib_get_list` only lists the
   caller's own modules. The consumer's cred has to be inferred from the
   library it loads (`libSceRegMgr` / `Sce.Vsh.Registry`) or from a later
   stage with code execution in that process.

---

## 7. References / local artefacts

- `dump/kernel_1400/kernel_1400.elf` — 14.00 kernel image (text base
  `0xffffffff80210000`).
- `dump/sysent_1400.csv` — syscall numbers/handlers used above
  (587/600/602/607/612/585, 188/189/397, 5/272/3/478).
- `dump/libkernel_web.sprx`, `dump/libSceLibcInternal.sprx`,
  `dump/libSceNKWebKit.sprx` — local 14.00 userland dumps (sizes/hashes in
  `research/ws5_dumps.md`).
- `research/hardware_results.md` — probe169 (mmap_dmem EPERM), probe170–174
  (root/app/common listings), probe64/65 (page-cache primitive).
- `research/subagent_sendfile_oob.md` — CVE-2026-127748 primitive and
  probe198 design.
- `research/subagent_vfs_ipc_hunt.md` §3.3 — `cred+0x30+0x220` prefix and the
  `808118f0` path classifier.
- `research/subagent_ipmi_backends.md`, `research/subagent_length_surfaces.md`
  — ipmimgr/mbus authid gates and the `SceSaveData` service path.
- `research/prolapse_build.md` §31–34 — the jail walk up to this report.
- `document/en/ps5/src/poc/payload.probe173.js`, `payload.probe174.js` —
  the path-building and fd-brute-force patterns reused in the probes above.
