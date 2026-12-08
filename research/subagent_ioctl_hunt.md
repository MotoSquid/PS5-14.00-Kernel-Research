# ioctl hunt — PS5 14.00 (`Neko.1400`)

**Scope:** deterministic kernel bug reachable from sandboxed WebContent through
`ioctl(2)`: socket ioctls (`soo_ioctl` → `ifioctl`/`ifhwioctl`, `pru_control`),
interface clone/destroy, `if_bridge`/`if_lagg`/`gif`/`stf`/`vlan`, devfs `cdev`
ioctls, and the unprivileged `sysctl` copy paths.

**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 build), unslid
`TEXT_BASE 0xffffffff80210000`. Text is `[0xffffffff80210000, 0xffffffff80ef0000)`
at file offset `VA - 0xffffffff80210000 + 0x10000` (same formula works for the
RX/RO/RW `PT_LOAD`s: `readelf -l` → `0x010000/0xce0000`, `0xcf0000/0xda5000`,
`0x1a95000`). Syscalls: `dump/sysent_1400.csv`. Ghidra project `/tmp/opencode/ghproj`,
`/tmp/opencode/decomp_flag.py`; critical sites re-read with
`objdump -D -b binary -m i386:x86-64` on VA-correct slices and with capstone 5.0.7.

**Mode:** static only. No hardware, nothing committed.

**Labels:** **[C]** = instruction-level in this image. **[H]** = inference
(usually runtime credential state or an un-enumerated driver).

Prior work read first and **not re-done**: `research/ioctl_audit.md`,
`research/subagent_ifioctl_audit.md`, `research/subagent_devfs_ioctl.md`,
`research/audit_sony_buffers.md`, `research/subagent_length_surfaces.md`,
`research/audit_sony_objects.md`. This note covers what those left open: the
driver-side handlers behind `if_ioctl` (addmulti/delmulti, media, status/rsskey),
the `ifp == NULL` `pru_control` routes, and the `__sysctl` entry/dispatcher.

---

## Verdict up front

**No clean deterministic write exists in the reachable ioctl surface.**

The reason is a single credential bit. `soo_ioctl` (`0xffffffff805fc5f0`) tests
`((ucred[0x60] >> 62) & 1)` **before** the command switch and returns `EACCES`
for every command outside groups `'P'` (`0x50`) and `0x93`. `ifioctl` has exactly
one entry point — that gated `jmp` — so the entire `SIOCGIF*` / `SIOCSIF*` /
`SIOCIF*` / `SIOCGDRVSPEC` / `SIOCGIFMEDIA` / `SIOCGIFSTATUS` / `SIOCGIFGROUP` /
`SIOCADDMULTI` / `if_bridge` / `if_lagg` / `gif` / `stf` / `vlan` /
`if_clone` surface is unreachable from a sandboxed `WebContent` credential
(bit 62 clear). The two exempt groups are audited here and are memory-safe
deterministically.

The one genuine **memory-safety** defect found is a deterministic kernel *stack
over-read* in `SIOCADDMULTI`/`SIOCDELMULTI`, but it is behind the **same** bit
(`priv_check` 0x195/0x196 also resolves to the bit-62 case), and no user-facing
disclosure channel from it was found. It is an OOB read, not a write.

The only deterministic exploit primitive that works **without** the gate is a
`cfi_check_fail` panic on protocols with a NULL `pru_control` — reachable, but
DoS only.

---

## 0. Method and helper semantics used below

| Helper | Meaning |
|---|---|
| `0xffffffff80e5f870(cred)` | `FUN_80810f20(cred) == 1`; **bit-62 predicate** |
| `0xffffffff80810f20(cred)` | `(*(u64*)(cred+0x60) >> 62) & 1` |
| `0xffffffff80460e00` | `copyout(kva, uva, n)` (range-checked, `stac/clac`) |
| `0xffffffff80460eb0` | `copyin(uva, kva, n)` |
| `0xffffffff80461810` | **`bcopy(src, dst, n)`** — first arg is source |
| `0xffffffff80d052d0(cred, priv)` | `priv_check_cred`; jump table `0xffffffff81b14908` indexed by `priv-2` |
| `0xffffffff806582d0` | `cfi_check_fail` → prints, then `ud2` at `0x80658351` |

`priv_check_cred` case body `0xffffffff80d051f8` is
`call 80810f20; cmp eax,1; jne <MAC/deny>` — i.e. **bit 62 set ⇒ priv granted**.
I read the jump-table entries directly:

```
priv 0x191 idx 0x18f -> 0xffffffff80d051f8  BIT62
priv 0x192 idx 0x190 -> 0xffffffff80d051f8  BIT62
priv 0x195 idx 0x193 -> 0xffffffff80d051f8  BIT62   <-- SIOCADDMULTI
priv 0x196 idx 0x194 -> 0xffffffff80d051f8  BIT62   <-- SIOCDELMULTI
priv 0x19b idx 0x199 -> 0xffffffff80d051f8  BIT62   <-- SIOCIFCREATE
priv 0x19c idx 0x19a -> 0xffffffff80d051f8  BIT62   <-- SIOCIFDESTROY
priv 0x1a2 idx 0x1a0 -> 0xffffffff80d051f8  BIT62   <-- SIOCSIFDESCR
```

So the socket-ioctl gate and every `ifioctl` privilege check are the *same*
predicate. There is no second, independent gate to defeat. **[C]**

---

## 1. The gate, re-verified at byte level

`soo_ioctl = 0xffffffff805fc5f0` (file ops `socketops 0xffffffff81cf9ce8`,
`fo_ioctl` slot `+0x18` = thunk `0xffffffff80468da0` → `jmp 0x805fc5f0`; that
thunk is the **only** reference to `soo_ioctl` in the image — no Sony syscall
calls it directly).

```
805fc601  mov  rdi,[r8+0x140]        ; td->td_ucred
805fc611  call 0xffffffff80e5f870    ; eax = (cred[0x60]>>62)&1
805fc616  cmp  r12,0x40047308
805fc61d  jg   805fc643
...
805fc669  mov  rcx,r12
805fc66c  shr  rcx,0x8
805fc670  cmp  cl,0x50               ; group 'P'
805fc673  je   805fc684              ; -> command switch (exempt)
805fc675  movzx ecx,cl
805fc678  cmp  ecx,0x93              ; group 0x93
805fc67e  je   805fc684              ; -> command switch (exempt)
805fc680  test eax,eax               ; <-- every other command lands here
805fc682  je   805fc6db              ; eax==0 -> EACCES
805fc684  ...                        ; switch
805fc6db  mov  eax,0xd               ; EACCES (13)
```

`FUN_80e5f870` is `call 80810f20; sete cl` (boolean). `FUN_80810f20` is
`mov rax,[rdi+0x60]; shr rax,0x3e; and eax,1`. **[C]**

Reachability of `ifioctl` was re-checked by a full-text `call`/`jmp` rel32 scan:
`ifioctl (0x806c77a0)` has **exactly one** reference, `jmp 0x805fc7af` inside
`soo_ioctl`. `ifhwioctl (0x806c5ed0)` only from `0x806c7cbe` inside `ifioctl`;
`if_clone_create/destroy (0x80d80440/0x80d80710)` only from `ifioctl`
(`0x806c7dc1` / `0x806c7bdd`). **[C]**

Consequence: group `'i'` (and `'f'`, `'s'`, `'r'`) are dead for WebContent
unless `cred[0x60]` bit 62 is set. Prior evidence that it is clear: the same bit
is the `PRIV_NET_*` grant (above), the `budget_*` gate, and the parallel
`cred+0x68` bits were measured `EPERM` for `jitshm_*` on 14.00. **[H, strong]**
No `FIONREAD` gate oracle has been run on hardware (`research/hardware_results.md`
has no `0x4004667f` result), so this is the single runtime fact still unmeasured.

---

## 2. Pre-gate surface

### 2.1 Group `0x50` — dead on every domain WebContent can create

`soo_ioctl`'s default branch calls `pru_control` with `ifp = NULL`:

```
805fc90a  rax = [so+0x28]        ; so_proto
805fc90e  rax = [rax+0x58]       ; pr_usrreqs
805fc912  r9  = [rax+0x30]       ; pru_control
805fc916  .. CFI range check against 0xffffffff80468e20, 19 entries ..
805fc92a  rdi=so, rsi=cmd, rdx=data, ecx=0, r8=td      ; ecx = 0 -> ifp = NULL
805fc946  jmp r9
```

* **AF_INET** — `in_control = 0xffffffff80bd17f0` starts
  `test rcx,rcx; je 0xffffffff80bd1b1f` (`0x80bd180f`); `0x80bd1b1f` is
  `mov eax,0x31; ret` = `EADDRNOTAVAIL`. The NULL test is at function entry,
  *before* any command decode, so no group-`0x50` command reaches handler logic.
* **AF_INET6** — `in6_control = 0xffffffff80ca5ef0`:
  * `0x80ca5f3e: cmp rax,2; jb 0x80ca5fb0` for `cmd-0x8048756c ∈ {0,1}`,
    i.e. `0x8048756c/6d` are decoded **before** the NULL test — but their group
    byte is `0x75`, not `0x50`, so they are still gate-blocked.
  * `0x80ca5f65: test rcx,rcx; je 0x80ca60e6` → `EOPNOTSUPP` (`0x2d`).
* **AF_UNIX STREAM/SEQPACKET** — `unp_control = 0xffffffff80b9b290` compares the
  full 64-bit sign-extended command and returns `0x2d` for anything outside its
  five constants.
* **AF_ROUTE / AF_UNIX SOCK_DGRAM** — `pru_control == 0` (`0x82b0e280+0x30`,
  `0x8279bcc8+0x30`); see §5.

No masked command compare exists in `in_control`/`in6_control`/`unp_control`
(all use `cmp rsi, imm32` / `movabs … add` range tricks over the full command),
so an attacker cannot combine the group-`0x50` exemption with a smaller encoded
size to reach a struct write. **[C]**

### 2.2 Group `0x93` — five Sony unix commands, memory-safe deterministically

`unp_control` (`0xffffffff80b9b290`) matches exactly:

| cmd | encoded | action | deterministic bug? |
|---|---|---|---|
| `0x40049302` | OUT/4 | `copyout(4)` of `(peer_cred_bit62 == 0)`; `ENOTCONN` if no peer | no (info disclosure of a privilege boolean) |
| `0x40049303` | OUT/4 | `copyout(4)` of `*(u32*)(peer_socket + 0x498)` | no OOB (exact 4); see below |
| `0x40049305` | OUT/4 | global hash walk keyed by peer `[sock+0x498]`, `copyout(4)` of `[node+0x460]` | no (index masked by `DAT_837c9e30`; `(long)iVar4 & mask` cannot go negative) |
| `0x80049301` | IN/4 | RMW `unp_flags` at `unp+0x68`, 2-byte store `0x80b9b43f` | no (flag only; race UAF covered in prior audit) |
| `0x80089304` | IN/8 | bit-62 gated; `*(u64*)data > 3` → EINVAL; sets `unp_flags` bits | no |

Each command's access width equals its encoded size (4 / 8), the buffers are the
generic 128-byte stack buffer, and no command takes a user pointer or length.
`0x40049303`'s `[peer_socket+0x498]` is a 32-bit field: elsewhere in the image
`FUN_805593e0` reads `+0x498` as an integer key (matched against the netevent
slot PID) and `+0x49c` as a small index, so it is an ID/state, **not** established
to be a pointer. If it were a pointer, this is a 4-byte low-half infoleak; as
built it looks like a socket/PID key. **[C for the code; H for the field name]**

**No deterministic write** in group `0x93`. The unprivileged
`UNP_CONNECTING` write (`0x80049301`) remains only the race-gated
orphan-`unp_conn` UAF lead already recorded in the prior audit, and the AF_UNIX
bind/connect path is closed (all candidate directories un-bindable on hardware).

---

## 3. Latent deterministic OOB behind the gate — `SIOCADDMULTI`/`SIOCDELMULTI`

This is the one real memory-safety defect in the ioctl surface that was not
audited before. It is deterministic (no race, no allocator failure), and it is
reachable iff `cred[0x60]` bit 62 is set.

### 3.1 Dispatch and missing `sa_len` bound

`ifhwioctl` case `0x80206931` / `0x80206932` (`SIOCADDMULTI` / `SIOCDELMULTI`;
`_IOW('i',49/50,struct ifreq)`, encoded size `0x20`):

```
806c5f7a  mov  r14d,0x80206910
806c5f88  or   r14,0x21                 ; 0x80206931
806c5f8c  cmp  rdi,r14
806c5f92  setne sil                     ; 0 for ADD, 1 for DEL
806c5f96  add  esi,0x195                ; priv 0x195 / 0x196
806c5f9c  call 0xffffffff80d052d0       ; priv_check(cred, ...) -> bit62 case
806c5fa1  test eax,eax ; jne <error>
806c5fa9  test BYTE PTR [rbx+0x79],0x80 ; IFF_MULTICAST
806c5fad  mov  eax,0x2d ; je <error>    ; EOPNOTSUPP
806c5fb8  cmp  BYTE PTR [r12+0x11],0x12 ; ifr_addr.sa_family == AF_LINK (18)
806c5fbe  mov  eax,0x16 ; jne <error>   ; EINVAL
806c5fc9  add  r12,0x10                 ; sa = &ifr->ifr_addr
806c601e  call 0xffffffff806c6e70       ; if_addmulti(ifp, sa, &ifma)
```

There is **no check that `sa_len` fits `struct sockaddr`/`ifr_addr` (16 bytes)** —
only the family byte at `sa[1]` (`data+0x11`) is validated. Upstream 11.4
`if_addmulti()` rejects `sa->sa_len > ifp->if_addrlen`; this build does not.

### 3.2 The OOB read

`if_addmulti = 0xffffffff806c6e70`:

```
806c6f9d  movzx edi,BYTE PTR [r13+0x0]        ; edi = sa->sa_len  (0..255)
806c6fb1  call  0xffffffff80e314c0            ; malloc(sa_len, type, 0x101)
806c6fbf  movzx edx,BYTE PTR [r13+0x0]        ; edx = sa_len
806c6fc4  mov  rdi,r13                         ; src = sa (kernel stack)
806c6fca  mov  rsi,rax                         ; dst = malloc'd
806c6fcd  call 0xffffffff80461810             ; bcopy(sa, dst, sa_len)
```

`sa` is `data + 0x10`, where `data` is `sys_ioctl`'s 128-byte kernel stack
buffer `[rbp-0xb0, rbp-0x30)` for a size-`0x20` command. So `sa = rbp-0xa0`
and only `rbp-0xa0..rbp-0x30` (112 bytes) is in-bounds. With `sa_len = 0xff`
the `bcopy` reads **143 bytes past the end of the ioctl buffer**, over the
canary (`rbp-0x30`), saved `rbx/r12/r13/r14/r15/rbp`, the return address, and
into the caller's frame. The allocation is the same `sa_len`, so there is **no
heap overflow** — the defect is a stack **over-read**. `if_delmulti`
(`0xffffffff806c7310`) does **not** allocate or copy; it only `memcmp`s the
user `sa` against existing `ifma_addr` entries. Its length comes from the
kernel-owned existing object, but its source pointer is `sa + sa[5] + 8` with a
user-controlled `sa[5]`, so it can also read a few bytes OOB — a much smaller
side effect than the ADD `bcopy`.

### 3.3 Why it is deterministic, and what it is worth

* No race, no allocation failure, no timing: one `SIOCADDMULTI` with
  `ifr_addr.sa_family = 18` and `ifr_addr.sa_len = 0xff` reproduces it.
* Object shape: a `malloc(0x40)` `struct ifmultiaddr` (refcount at `+0x28`)
  linked into `ifp->if_multiaddrs` (`ifp+0x290`), plus a `malloc(sa_len)` copy
  of the address that **contains the over-read stack bytes at rest**. Both are
  freed by `SIOCDELMULTI` (`if_delmulti` `memcmp`s and drops the refcount).
* Primitive: a **kernel stack disclosure into a kernel heap object**. I found no
  user-facing copy path for `ifma_addr` (there is no `SIOCGIFMULTI` in this
  lineage; `SIOCGIFCONF` dumps `ifa_addr`, not multicast), so the leak channel
  is unproven. It is **not** a controlled write, and I did not find a
  `memcmp`-based oracle that returns the stack bytes.
* Reachability: `priv_check` 0x195/0x196 is the *same* bit-62 case as the
  `soo_ioctl` gate (§0). So it fires exactly when the whole `ifioctl` lane is
  live; it is not an independent bypass.

**[C for the code and the OOB; H for operating channel]**

### 3.4 The other `if_ioctl` pass-throughs (all dead or bounded)

`c0306938` (`SIOCGIFMEDIA`), `c030698b` (`SIOCGIFXMEDIA`), `c0946996`
(`SIOCGIFRSSKEY`), `c331693b` (`SIOCGIFSTATUS`, 817-byte heap buffer),
`c058699a` are forwarded *verbatim* by `ifhwioctl` to `ifp->if_ioctl`
(`0x806c60fa` → `0x806c60xx`; the CFI range at `ifp+0x4a0` is
`[0xffffffff804758c0, +0xa)`).

* A 16-bit **masked** compare scan of the whole text for `0x693b`, `0x6996`,
  `0x6938`, `0x698b`, `0x697b` found **no** driver handler (the one `0x6938`
  hit, `FUN_8078f120`, is an MMIO register offset passed to
  `FUN_80bf1e50`, which indexes `DAT_ffffffff83dea538`; false positive).
  So `SIOCGIFSTATUS`'s 817-byte `malloc(M_WAITOK)` buffer and
  `SIOCGIFRSSKEY`'s 148-byte buffer are never written by a handler in this
  image; the class is dead even post-gate. **[C]**
* `SIOCGIFMEDIA`/`XMEDIA` do reach the standard helper
  `ifmedia_ioctl = 0xffffffff80c3edc0`. It rejects `ifm_count < 0`
  (`if (*(int*)(data+0x20) < 0) return EINVAL`), then per entry does
  `copyout(media_word, ifm_ulist + i*4, 4)` with `i < ifm_count` and
  `copyout` range-checked. Safe. **[C]**
* `SIOCGDRVSPEC` (`0xc028697b`) handlers found: `0xffffffff804b7c20`
  (requires `ifd_cmd ∈ {0x40200001,0x60200001}`, `ifd_len == 4`, copyin/copyout
  exactly 4) and `0xffffffff809a3220` (`ifd_len > 0x10000` rejected; else
  `malloc(ifd_len)` + `copyin(ifd_len)`). Safe. **[C]**
* `SIOCGIFDESCR`/`SIOCSIFDESCR`, `SIOCSIFNAME`, `SIOCGIFGROUP`,
  `SIOCGIFGMEMB`, `SIOCGIFCONF`, `SIOCIFGCLONERS` were re-checked and match the
  prior audit (user length honoured; setters `malloc(len≤0x400)` +
  `copyin(len-1)`; `copyinstr` 0x10 into `char[15]+1`; 16-byte bounded
  `copyout`s). No mismatch. **[C]**
* `SIOCGIFHWADDR` (`0xc0206936`) copies `ifp->if_hw_addr_len` bytes to
  `data+0x12`; that length is driver-owned (6 for Ethernet). Only a driver that
  exposed a user-settable lladdr length `> 0x6e` would overrun the 128-byte
  stack buffer; none found. **[C/H]**

Nothing here is a write.

---

## 4. `devfs` / `cdev` ioctls — already a verified negative

`/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom` (fds 12/8/5/9 in
WebContent) were audited at instruction level in
`research/subagent_devfs_ioctl.md`: `random_ioctl` is a 6-instruction stub
(`FIONBIO`/`FIOASYNC` only, `RND*` family absent image-wide), `null_ioctl` /
`zero_ioctl` return `ENOIOCTL→ENOTTY` for everything else and touch at most 4
bytes, and the generic devfs pre-dispatch (`FIODGNAME`, `FIODTYPE`) is bounded.
No tty and no `/dev/klog` are held (the devfs enumeration in
`PHASE1_REPORT.md` is `random/urandom/zero/...`; `/dev/tty` open failed).

Re-verified only the generic layer: for `size ≥ 0x81` `sys_ioctl` does
`malloc(size, M_WAITOK)` **not** `M_ZERO`, but the only devfs handlers in that
size class are unreachable/matched on full 32-bit constants and never write the
buffer, so the un-zeroed tail is never copied out. No candidate. **[C]**

---

## 5. Deterministic non-memory bug — NULL `pru_control` CFI panic (DoS)

Pre-gate and reachable today, independent of bit 62:

```c
int s = socket(AF_UNIX, SOCK_DGRAM, 0);   /* pru_control slot = 0 */
ioctl(s, 0x20005000, 0);                  /* any group-0x50 (or 0x93) cmd */
/* cfi_check_fail -> ud2 -> kernel panic */
```

`soo_ioctl` `0x805fc916`–`0x805fc928` computes the CFI distance from
`pru_control`; for `r9 = 0` it always fails and calls `cfi_check_fail`
(`0x806582d0`), which prints at `0x8065834c` and executes `ud2` at
`0x80658351`. AF_ROUTE (`0xffffffff82b0e280+0x30`) and AF_UNIX `SOCK_DGRAM`
(`0xffffffff8279bcc8+0x30`) are the NULL slots. This is a clean deterministic
DoS/panic oracle, **not** memory corruption and not usable as a chain step.

---

## 6. `sysctl(2)` (syscall 202) — entry and dispatcher audited

Handler `0xffffffff80760b70` (libkernel stub `0x1d050`; `narg = 6`, the standard
`name, namelen, old, oldlenp, new, newlen`).

* **Name array is exactly bounded.** `namelen` is checked as
  `u32 namelen - 0x19 < 0xffffffe9 → EINVAL` (`0x80760b7x`), which is true only
  for `namelen ∈ [2, 24]`. `copyin(uap->name, &name, namelen*4)` writes at most
  `24*4 = 0x60` bytes into `[rbp-0x98, rbp-0x38)`. The stack canary is the
  `long` at `rbp-0x38`; the maximum copy ends exactly at the canary. **Exact
  fit, no overflow.** **[C]**
* `CTL_DEBUG` (`name[0] == 5`) requires bit 62 (`call 80810f20`), consistent
  with the gate. **[C]**
* `oldlenp` is read with `copyin(oldlenp, &oldlen, 8)` and written back with a
  single `copyout(..., 8)`; both are range-checked. The returned length is
  `min(oldlen, written)` (`local_100` computation after the `EAGAIN`
  (`0x23`) retry loop). **[C]**
* Dispatch: `sysctl_root = 0xffffffff80760720` walks the Sony tree
  (`DAT_ffffffff837ca5c0`), and **requires `node+0x58 != 0`** ("approved"; else
  it prints `"[SYSCTL] Error : … is not approved. Please report to PPRBUG-6864."`
  and returns ENOENT). The node handler is `node+0x38`, invoked through
  `FUN_80761080` with `(oidp, arg1, arg2, req)` and CFI-checked against the
  sysctl-handler range. Write requests additionally require `node+0x1c` bit
  `0x40000000`, and optionally `priv_check` / `cap_check` based on
  `0x8000000`/`0x10000000`/`0x4000000`. **[C]**
* `req` layout matches `struct sysctl_req` (`+0x10 oldptr`, `+0x18 oldlen`,
  `+0x20 oldidx`, `+0x28 oldfunc`, `+0x30 newptr`, `+0x38 newlen`, `+0x40
  newidx`, `+0x48 newfunc`); handlers are standard `SYSCTL_HANDLER_ARGS`
  entry points. No user length reaches the entry copy.

**Verdict:** no length/stack bug in the reachable entry or dispatcher. Residual:
a per-node audit of **approved** nodes' handlers (especially any node whose
`oid_arg2` max-length is wrong for a `sysctl_handle_string`-style handler). That
is a tree-enumeration task, not a boot task, and I did not find a wrong bound in
the nodes sampled. **[C for entry/dispatch; H for the full tree]**

---

## 7. Ranking

Ranked by *proximity to a usable primitive*, not by confirmed impact. None is a
clean deterministic write.

### 1. `SIOCADDMULTI`/`SIOCDELMULTI` unbounded `sa_len` → kernel stack OOB read
* ioctls `0x80206931` / `0x80206932`; case `0x806c5f7a`; sink `if_addmulti
  0x806c6e70`, `bcopy 0x806c6fcd`; `if_delmulti 0x806c7310`.
* Deterministic: yes (one call, `sa_family=AF_LINK`, `sa_len=0xff`).
* Reachability: `priv_check` 0x195/0x196 = bit-62 case (`0x80d051f8`), the
  **same** bit that gates `soo_ioctl`. Gated, not independently bypassable.
* Primitive: 143 bytes of kernel stack (canary/saved regs/return address)
  copied into a persistent `ifmultiaddr` address buffer. **OOB read**, no heap
  overflow (alloc == copy length). No user copy-out channel found.
* **Not a write.**

### 2. NULL `pru_control` → deterministic CFI panic
* `soo_ioctl 0x805fc916`–`0x928` → `cfi_check_fail 0x806582d0` → `ud2 0x80658351`.
* Deterministic, **pre-gate**, reachable from `socket(AF_UNIX, SOCK_DGRAM, 0)`
  (or AF_ROUTE) with any group-`0x50`/`0x93` command.
* Primitive: reliable unprivileged kernel panic/reboot. DoS only, terminal (no
  chain use). **Not a write.**

### 3. Group `0x93` peer-metadata disclosure
* `0x40049303` returns 4 bytes of `peer_socket+0x498`; `0x40049302` returns the
  peer credential's bit-62 state (privilege oracle). Handler
  `unp_control 0x80b9b290`, copyouts at `0x80b9b46e` / `0x80b9b4xx`.
* Deterministic, pre-gate, unprivileged on any connected AF_UNIX stream/seqpacket
  pair (`socketpair`).
* Primitive: 4-byte infoleak of a socket ID/PID-like field plus a one-bit
  privilege oracle. Exact encoded size, no OOB. **Not a write.**

**Overriding fact:** the whole `ifioctl` / `if_clone` / `if_bridge` / `if_lagg` /
`gif` / `stf` / `vlan` / `SIOC*` family (including `SIOCGIFSTATUS`'s 817-byte
and `SIOCGIFRSSKEY`'s 148-byte heap buffers) sits behind one credential bit that
is a `PRIV_NET_*` grant and is almost certainly clear for WebContent. If that bit
is ever measured set, candidate 1 becomes a deterministic kernel stack OOB read
and the driver `if_ioctl` pass-throughs become the next place to look — but even
then there is no confirmed write in this surface.

---

## 8. What would change the verdict

1. **Measure the gate.** `ioctl(s, 0x4004667f /*FIONREAD*/, &n)` on an AF_INET
   UDP socket, with `ioctl(s, 0x20006601 /*FIOCLEX*/)` as a pre-gate control.
   `EACCES` ⇒ this whole lane stays closed; `0` ⇒ candidate 1 is live and the
   `if_ioctl` pass-throughs deserve a per-driver audit. (Do **not** use a
   group-`0x50`/`0x93` command on AF_UNIX-DGRAM/AF_ROUTE for this: it panics.)
2. **Enumerate approved sysctl nodes** and check each `sysctl_handle_string`-
   style node's `oid_arg2` against its buffer. Entry/dispatch are clean.
3. **Find a copy-out path for `ifma_addr`** (a driver that walks
   `ifp->if_multiaddrs` into a user response). If one exists, candidate 1
   upgrades from latent OOB read to a kernel-stack infoleak.

---

## 9. Evidence index

| Item | Address / file |
|---|---|
| `soo_ioctl` | `0xffffffff805fc5f0`; gate call `0x805fc611`, test `0x805fc680`, `EACCES` `0x805fc6db` |
| gate predicate | `0xffffffff80e5f870` → `0xffffffff80810f20` (`cred[0x60]>>62 & 1`) |
| `ifioctl` (single entry) | `0xffffffff806c77a0`, jmp from `0x805fc7af` |
| `ifhwioctl` | `0xffffffff806c5ed0` |
| SIOCADDMULTI case | `0x806c5f7a`; priv `0x806c5f9c`; family `0x806c5fb8`; call `0x806c601e` |
| `if_addmulti` OOB read | `0xffffffff806c6e70`; `sa_len` load `0x806c6f9d`; `malloc` `0x806c6fb1`; `bcopy` `0x806c6fcd` |
| `if_delmulti` | `0xffffffff806c7310` |
| priv jump table | `0xffffffff81b14908`, index `priv-2`; bit-62 body `0xffffffff80d051f8` |
| `in_control` NULL bail | `0xffffffff80bd17f0` → `0x80bd180f je 0x80bd1b1f` (`mov eax,0x31`) |
| `in6_control` NULL bail | `0xffffffff80ca5ef0` → `0x80ca5f65 je 0x80ca60e6` (`0x2d`) |
| `unp_control` | `0xffffffff80b9b290`; flag write `0x80b9b43f`; peer `[+0x498]` reads |
| NULL `pru_control` slots | `0xffffffff82b0e280+0x30`, `0xffffffff8279bcc8+0x30` |
| `cfi_check_fail` | `0xffffffff806582d0`, `ud2` `0x80658351` |
| `ifmedia_ioctl` helper | `0xffffffff80c3edc0` (ifm_count negative check + bounded `copyout`) |
| `__sysctl` | `0xffffffff80760b70`; `sysctl_root` `0xffffffff80760720`; call `0xffffffff80761080` |
| devfs audit (prior) | `research/subagent_devfs_ioctl.md` |
| prior socket-ioctl audit | `research/subagent_ifioctl_audit.md`, `research/ioctl_audit.md` |
