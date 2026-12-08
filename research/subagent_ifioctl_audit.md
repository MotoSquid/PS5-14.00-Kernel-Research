# Interface `ioctl` audit — PS5 14.00 (`Neko.1400`)

**Scope:** the socket `ioctl` path that ends in `ifioctl()`: the generic
`sys_ioctl` layer, `soo_ioctl`, `ifioctl`, `ifhwioctl`, and the clone/group/descr
helpers. Static only; no hardware, no files outside this report touched, nothing
committed.

**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 build).
Unslid `TEXT_BASE 0xffffffff80210000`, file offset `VA - 0xffffffff80210000 + 0x10000`.
Syscall table: `dump/sysent_1400.csv`. Ghidra project `dump/tmp_audit/proj`
(“1400 Reverse Kernal”), decompiled with `DecompList.java`; critical sites
re-checked with `objdump -D -b binary -m i386:x86-64`.

**Confidence labels:** **[C]** = confirmed at instruction level in this image;
**[H]** = hypothesis / inference (usually about runtime credential state or an
un-enumerated driver).

---

## Verdict (follow-up, 2026-11-30)

No deterministic kernel *write* exists in the pre-gate remainder either.

* **Group `0x93` is a real Sony unix-socket ioctl family**, handled by
  `pru_control = 0xffffffff80b9b290` for `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET`:
  `0x40049302`, `0x40049303`, `0x40049305`, `0x80049301`, `0x80089304`. All five
  move exactly the encoded 4/8 bytes; `0x80089304` carries its own bit-62 check.
  `0x80049301` is the unprivileged `UNP_CONNECTING` writer — full trace in §12.
* **Group `0x50` has no reachable handler on any domain WebContent can create.**
  `in_control` returns `EADDRNOTAVAIL` for every command when `ifp == NULL`
  (`0x80bd180f`), `in6_control` returns `EOPNOTSUPP` (`0x80ca5f65`), and
  `unp_control` returns `EOPNOTSUPP` for unknown commands. Sony uses
  `0x50`-group constants in `FUN_ffffffff80a3b080`, but that function is not in
  any domain’s `pru_control` slot (§11.3).
* **New DoS finding (not a candidate):** `AF_ROUTE` and `AF_UNIX` `SOCK_DGRAM`
  have `pru_control == NULL` (`0xffffffff82b0e280+0x30` and
  `0xffffffff8279bcc8+0x30`). *Any* `0x50`- or `0x93`-group command on such a
  socket reaches the CFI check at `0x805fc916`–`0x805fc928`, fails it, and
  executes `ud2` in `cfi_check_fail` (`0x80658351`) → deterministic kernel
  panic. `socket(AF_UNIX, SOCK_DGRAM, 0)` is enough to reach it (§11.4).
* **Other pre-gate paths:** `FIOCLEX` (`0x20006601`) and `FIONCLEX`
  (`0x20006602`) are handled entirely in `0x806f5ba0` and never call `fo_ioctl`.
  `FIOASYNC`/`FIONBIO` change `file->f_flags` pre-gate but *do* still call
  `fo_ioctl`, so only their file-level half escapes the credential predicate.
  Group `'r'` is post-gate and its handler `rtioctl_fib` is a stub returning
  `EOPNOTSUPP`. The size/direction special cases never bypass `fo_ioctl`
  (§11.5).
* **Oracle:** do not spend a dedicated boot. The gate is proven at instruction
  level; the only runtime unknown is one credential bit, and the privilege
  semantics of that bit plus the `jitshm` EPERM measurement make
  `bit62 == 0` near-certain. If a boot happens anyway, add
  `FIONREAD` + `FIOCLEX` (not `FIONBIO`), two syscalls, zero risk (§11.6).
* **`0x80049301` is not a no-op:** it writes `unp_flags` bit `0x10`
  (`UNP_CONNECTING`). Its only readers are the client connect-guard and a Sony
  privileged-server allow check in `unp_connectat`. No direct privilege bypass,
  but clearing it during another thread’s `connect()` namei window defeats
  connect serialization and is a race-gated orphan-`unp_conn` UAF lead (§12).

---

## 0. Executive summary

1. **The premise that group-`'i'` (interface) ioctls are reachable from
   WebContent is most likely false on 14.00.** `soo_ioctl` gates *every*
   command except the Sony groups `'P'` (`0x50`) and `0x93` behind a credential
   predicate, `FUN_ffffffff80e5f870(td->td_ucred)`, which is
   `(cred[0x60] >> 62) & 1` — the same “privileged credential” bit that gates
   `budget_*` and that `priv_check` uses for
   `PRIV_NET_IFCREATE`/`PRIV_NET_HWIOCTL`/… (`jitshm_*` additionally requires
   the parallel bits at `cred+0x68`) **[C]**. On failure `soo_ioctl`
   returns **`EACCES`** (0xd = 13) **before** any command switch **[C]**. Prior work
   already concluded a sandboxed game does not carry this bit **[H, strong]**.
   A single `FIONREAD` ioctl settles it (§3.3).
2. **Assuming the gate is passed** (privileged context, a later cred bug, or a
   future firmware change), the per-command audit found **no deterministic
   kernel write**. Every length/count in the interface path is bounded, and the
   128-byte stack buffer in `sys_ioctl` absorbs all “encoded size < struct size”
   truncations. Two length-driven copyouts (`SIOCGIFCONF`, `SIOCGIFGMEMB`) were
   re-derived from the disassembly and are correct (§5.1, §5.3).
3. The first pass in `research/ioctl_audit.md` contains four factual
   corrections, listed in §2.3: `0xc020697b` and `0xc0106923` are only branch
   pivots (not handled commands), the size-0 buffer is `&uap->arg[2]` in the
   kernel stack (not the user pointer), and the generic `soo_ioctl` gate was
   missed entirely. (A fifth nuance: `FIOASYNC`/`FIONBIO` update
   `file->f_flags` pre-gate but still enter `soo_ioctl`; see §2.2.)
4. The **only** socket-`ioctl` commands that bypass the cred gate are groups
   `'P'` (`0x50`) and `0x93`, which tail-call `so->so_proto->pr_usrreqs->pru_control`
   with `ifp == NULL`. Follow-up audit (§11): group `0x93` is a real Sony
   unix-socket family (five commands, all memory-safe, one priv-gated); group
   `'P'` has no reachable handler; `AF_ROUTE` and `AF_UNIX`-DGRAM have a NULL
   `pru_control` and **any** `0x50`/`0x93` command deterministically panics the
   kernel through the CFI check (DoS, not a candidate).

No candidate in this report is a confirmed memory-safety bug. The top-3 ranking
in §7 is therefore a ranking of *reachability blocker and residual leads*, not
of exploits.

---

## 1. Verified call chain

| Layer | Address | Notes |
|---|---|---|
| `sys_ioctl` handler (syscall 54) | `0xffffffff806f59a0` | confirmed in `sysent_1400.csv`; decompiled fresh |
| generic dispatch helper | `0xffffffff806f5ba0` | also handles `FIOASYNC` / `FIONBIO` / two `0x200066xx` commands in-line |
| `socketops` fileops | `0xffffffff81cf9ce8` | `fo_ioctl` slot `+0x18` |
| CFI thunk | `0xffffffff80468da0` | `jmp 0xffffffff805fc5f0` |
| `soo_ioctl` | `0xffffffff805fc5f0` | `0x38e` bytes, `805fc5f0..805fc97e` |
| `ifioctl` | `0xffffffff806c77a0` | `0x903` bytes; only caller is the `jmp` at `0x805fc7af` [C] |
| `ifhwioctl` | `0xffffffff806c5ed0` | `3640` bytes; called from `0x806c7cbe` [C] |

`soo_ioctl(so, cmd, data, active_cred, td)` is reached with `data` = the buffer
built by `sys_ioctl` (stack/heap/arg-slot, §2). `ifioctl` and `ifhwioctl` never
receive the encoded size; all bounds must come from fields inside `data`.

---

## 2. Generic layer, re-verified (and corrections)

### 2.1 Buffer selection and copyout (`0xffffffff806f59a0`)

```c
cmd  = uap->cmd;                       /* truncated to 32 bits, 0x806f59fc */
if ((cmd & 0xe0000000) == 0) return ENOTTY;                 /* 0x806f5a05 */
size = (cmd >> 16) & 0x1fff;                                /* bextr 0x806f5a17 */
if ((cmd & 0xc0000000) && size == 0) return ENOTTY;         /* 0x806f5a2c */
if (cmd & 0x20000000) {                                     /* IOC_VOID */
    if (size == 0)      { data = &uap->arg[2]; size = 0; }  /* 0x806f5a82 */
    else if (size != 4) return ENOTTY;                       /* 0x806f5a6a */
    else { *(u32*)(buf=rbp-0xb0) = uap->arg[2]; size = 0; } /* 0x806f5a70-86 */
} else if (size == 0)   { data = &uap->arg[2]; size = 0; }   /* 0x806f5a82 */
else if (size < 0x81)   { data = rbp-0xb0; }                 /* 0x806f5a8b */
else                    { data = malloc(size, M_WAITOK); }   /* 0x806f5a5a */
if ((int)cmd < 0) { copyin(uap->arg, data, size); }           /* IOC_IN 0x806f5af8 */
else { if (cmd & IOC_OUT) bzero(data, size); }               /* 0x806f5abb */
ret = fo_ioctl(fp, cmd, data, td);                           /* 0x806f5ba0 */
if (ret == 0 && (cmd & IOC_OUT)) copyout(data, uap->arg, size);
if (size > 0x80) free(data);
```

- The stack buffer is 128 bytes at `rbp-0xb0`, immediately followed by the
  canary at `rbp-0x30`. A handler that writes exactly 128 bytes is still safe
  by zero bytes of margin; 129 bytes trips the canary. **[C]**
- `IOC_IN` copies exactly `size` bytes; the remaining stack-buffer bytes are
  **not** zeroed. This is the uninitialised-stack class. **[C]**
- `IOC_INOUT` (`0xc…`) takes the `copyin` branch and *not* the `bzero` branch,
  so the whole buffer is user-controlled up to `size`. **[C]**

### 2.2 `FIOCLEX` / `FIONCLEX` / `FIOASYNC` / `FIONBIO` in the generic helper

`0xffffffff806f5ba0` handles four commands itself:

* `0x20006601` (`FIOCLEX`) and `0x20006602` (`FIONCLEX`): exact compares at
  `0x806f5cd9` / `0x806f5ce2`, set/clear bit 0/1 of the `0x30`-byte fd-table
  slot at `0x806f5d41` / `0x806f5d00`, and **return 0 without calling
  `fo_ioctl`** **[C]**. These are completely pre-gate.
* `0x8004667d` (`FIOASYNC`) and `0x8004667e` (`FIONBIO`): exact compares at
  `0x806f5d1d` / `0x806f5d27`, set/clear `file->f_flags` bit `0x40` / `0x04`
  (`0x806f5d5c` / `0x806f5d31`), and then **still call `fo_ioctl`** at
  `0x806f5db3` with `data = &local_54` (`0x806f5d78`) **[C]**. So the
  file-level half is pre-gate, but the socket-level half is not: `soo_ioctl`
  runs and returns `EACCES` when bit 62 is clear, while the file flag has
  already been changed. (This corrects the first pass’s “never reach
  `soo_ioctl`” statement.)

The audit hooks at `0x806f5bde`/`0x806f5bef` (`FUN_8064cac0`, `FUN_8064d110`)
only store the command/argument in the audit record; they are not checks
**[C]**.

### 2.3 Corrections to `research/ioctl_audit.md`

1. The size-0 / `IOC_VOID` buffer is **`&uap->arg[2]` on the kernel stack**
   (`lea rax,[rbx+0x10]` at `0x806f5a82`), not the user pointer. A handler
   reading it gets the 8-byte arg slot plus the remaining syscall-args area;
   it is not an arbitrary kernel-address write primitive.
2. `0xc020697b` is not a handled command. It is the compiler’s pivot constant
   in `ifioctl` (`mov eax,0xc020697b` at `0x806c77c2`); `cmd == 0xc020697b`
   falls through to the generic path at `0x806c7c05`. The real driver-spec
   commands are `0x8028697b` (SIOCSDRVSPEC) and `0xc028697b` (SIOCGDRVSPEC),
   matched only inside the drivers (§5.9).
3. `0xc0106923` is likewise only a pivot. It is not “SIOCGIFBRDADDR with a
   16-byte size”; a caller who passes it reaches the generic path with 16
   bytes, and no driver matches it. The real `SIOCGIFBRDADDR` (`0xc0206923`)
   is not in `ifhwioctl`’s tables and goes to `in_control` with a full 32-byte
   `ifreq`.
4. The first pass missed the `soo_ioctl` credential gate of §3, which is the
   dominant reachability fact for this entire surface.

---

## 3. `soo_ioctl` and the credential gate (primary finding)

### 3.1 Instruction sequence

```
0x805fc5fe  mov  rbx,[rdi]              ; socket = fp->f_data
0x805fc601  mov  rdi,[r8+0x140]         ; td->td_ucred
0x805fc611  call 0xffffffff80e5f870     ; -> (cred[0x60] >> 62) & 1
0x805fc616  cmp  r12,0x40047308         ; classify cmd
0x805fc61f  lea  rcx,[r12-0x40046676]
0x805fc632  bt   rdx,rcx                ; 0x223 = bits 0,1,5,9
0x805fc669  ... group 'P' (0x50) / 0x93 -> 0x805fc684   (skip gate)
0x805fc680  test eax,eax
0x805fc682  je   0x805fc6db
0x805fc6db  mov  eax,0xd                ; EACCES (13), return
0x805fc684  ... command switch
0x805fc7af  jmp  0xffffffff806c77a0     ; group 'i' -> ifioctl
```

`FUN_ffffffff80e5f870` is a two-instruction wrapper:

```
0xffffffff80810f20  mov rax,[rdi+0x60]
0xffffffff80810f24  shr rax,0x3e
0xffffffff80810f2c  and eax,1
```

i.e. **bit 62 of `ucred+0x60`** **[C]**.

### 3.2 Why bit 62 is a privilege bit, not a sandbox bit

- `FUN_ffffffff80d05120(cred, priv)` (425 bytes, the `priv_check_cred`
  implementation) dispatches `priv` through a jump table at
  `0xffffffff81b14908`. For the `PRIV_NET_*` numbers used by `ifioctl`
  (`0x191`, `0x192`, `0x197`, `0x198`, `0x199`, `0x19a`, `0x19b`, `0x19c`,
  `0x1a2`, `0x1a3`), the case body is at `0xffffffff80d051f8`:
  `call 80810f20; cmp eax,1; jne <MAC/deny>`; **bit 62 set ⇒ privilege
  granted**, bit 62 clear ⇒ `EPERM`. **[C]**
- The same predicate gates `budget_*` (`audit_sony_objects.md` §4.5); the
  `jitshm_*` handlers use the parallel `cred+0x68` bits 62/61
  (`FUN_80811550`/`808115b0`), and `jitshm_create` was measured `EPERM` for the
  WebContent chain on 14.00. `sandbox_path` (600) returns `EPERM` when the bit
  is clear (`0xffffffff80c470b0`, `call 80810f20; test eax,eax; je return 1`).
  **[C]**
- Sony uses the bit to *widen* private setsockopt ranges for privileged
  callers (`sosetopt` `0x1201`: max index `0xf` with bit clear, `0x13` with bit
  set; `0x1203` analogous). **[C]**

**Conclusion [C for the gate; H for the runtime value]:** an ordinary
sandboxed WebContent `ucred` almost certainly has bit 62 clear, so every
`ioctl(2)` on a socket returns `EACCES` except for groups `'P'` and `0x93`.
That includes all `SIOCGIF*`, `SIOCGDRVSPEC`, `SIOCIF*`, `FIONREAD`,
`FIONSPACE`, `FIONWRITE`, `FIOGETOWN`, `FIOSETOWN`, `SIOCATMARK`, and routing
`'r'` commands. The interface-ioctl audit below is therefore **conditional**.

### 3.3 One-call oracle (proposed, non-destructive)

```c
int s = socket(AF_INET, SOCK_DGRAM, 0);   /* sys 97, confirmed reachable */
int n = 0;
long r = ioctl(s, 0x4004667f, &n);        /* FIONREAD, encoded size 4 */
/* r == -1 && errno == EACCES (13) -> bit 62 clear: group-'i' path blocked
   r ==  0                          -> gate passed: ifioctl is reachable      */
int z = 0;
long c = ioctl(s, 0x20006601, &z);        /* FIOCLEX: fully pre-gate, returns 0 */
```

`FIONREAD` is in the gated set (`bt 0x223, index 9` → gate) and has no side
effects. The control is **`FIOCLEX` (`0x20006601`)**, which the generic helper
handles and returns 0 **without calling `fo_ioctl`** (§2.2). `FIONBIO` is *not*
a clean control: `0x806f5ba0` changes `file->f_flags` and then still calls
`soo_ioctl`, so it returns `EACCES` too (while still applying the flag).

> **Risk:** none — two syscalls on an unconnected UDP socket, no interface
> name, no copyout beyond 4 bytes. Do not substitute a group-`0x50`/`0x93`
> command on `AF_ROUTE` or `AF_UNIX`-DGRAM here: that panics the kernel (§11.4).

---

## 4. `ifioctl` dispatch map (instruction-level)

`0xffffffff806c77a0`. Constants actually compared (the rest are decompiler
artefacts from the two pivot constants):

| Command | Meaning (11.4) | Encoded size | Target |
|---|---|---:|---|
| `0x80206979` | SIOCIFDESTROY | 0x20 | `0x806c7baa` → `priv 0x19c`, tail `0x80d80710` |
| `0xc0106914` | OSIOCGIFCONF | 0x10 | `0x806c78b2` (ifconf) |
| `0xc0106924` | SIOCGIFCONF | 0x10 | `0x806c78b2` (ifconf) |
| `0xc0106978` | SIOCIFGCLONERS | 0x10 | `0x806c7be2` → `0x80d81070` |
| `0xc020697a` | SIOCIFCREATE | 0x20 | `0x806c7b53` → `priv 0x19b`, `0x80d80440` |
| `0xc020697c` | SIOCIFCREATE2 | 0x20 | `0x806c7b53` (same, data ptr at `+0x10`) |
| `0xc028698a` | SIOCGIFGMEMB | 0x28 | `0x806c7841` |
| `0xc02069f5`, `0xc02069f6` | Sony/disabled | 0x20 | return `EPROTONOSUPPORT` (`0x2b` = 43) |
| anything else | — | — | `0x806c7c05` generic pass-through |

`ifioctl` then either calls `ifhwioctl(cmd, ifp, data, td)` (`0x806c7cbe`) or,
on `ENOIOCTL` (`0xfffffffd`), `so->so_proto->pr_usrreqs->pru_control`
(`0x806c7d15`) and, for `EOPNOTSUPP`, `ifp->if_ioctl(ifp, cmd, data)`
(`0x806c7d…`). The `ifp->if_ioctl` pointer is at `ifp+0x4a0`; the CFI range is
`[0xffffffff804758c0, +0xa]` **[C]**.

Notably, `ifioctl`’s generic path accepts **any** group-`'i'` command and does
not mask the command or the size. Unknown commands are forwarded verbatim to
`ifhwioctl` → `pru_control` → `if_ioctl`, each of which matches full 32-bit
constants. There is no masked-command switch that could shrink the encoded size
**[C]**.

---

## 5. Per-command audit (conditional on the gate of §3)

### 5.1 `SIOCGIFCONF` (`0xc0106924`) / `OSIOCGIFCONF` (`0xc0106914`)

**Path:** `0x806c78b2` → sbuf-based `ifconf` re-implementation. No call to the
11.4 `ifconf()`; Sony inlined a rewrite.

Key instructions:

```
0x806c78b2  mov  ecx,[r13]                  ; ifc_len (from kernel copy of ifconf)
0x806c78b6  test ecx,ecx ; jle -> EINVAL    ; 0x806c7d92
0x806c78e4  iVar15 = min(ifc_len, 0x1ffff)  ; MAXPHYS-1
0x806c78f7  call 0x80accee0(NULL,NULL,iVar15+1,0)   ; sbuf_new, FIXEDLEN, M_WAITOK
0x806c7a11  call 0x80acd130(sb, &ifr, 0x20)         ; sbuf_bcat name+addr
0x806c7a58  call 0x80acd130(sb, sa, sa->sa_len)     ; sa_len > 16 case
0x806c7b19  if (ifc_len <= iVar15 || valid_len == max_len) goto done
0x806c7b35  sbuf_delete; iVar8=*data; iVar15=max_len; retry
0x806c7ebf  mov [data], valid_len
0x806c7ed2  movsxd rdx, dword [data]        ; copyout length = valid_len
0x806c7ed8  call 0x806c6d10(sbuf_data, ifc_buf, valid_len)
```

- `sbuf_bcat` (`0xffffffff80acd150`) is the 11.4 fixed-length implementation:
  it copies at most `s_size-1-s_len` bytes and, when full, sets `ENOMEM` and
  copies nothing. `valid_len` is only refreshed while `sbuf_error()==0`.
  `s_size = capacity = min(ifc_len, max_len) + 1`, so
  `valid_len ≤ capacity-1 ≤ ifc_len`. **The copyout cannot exceed the user’s
  declared `ifc_len`** **[C]**.
- The retry path deliberately shrinks `max_len` to the previously *attempted*
  byte count; `max_len` is monotonically ≥ `valid_len` because it counts each
  record whether or not `sbuf_bcat` succeeded. No integer overflow is reachable
  (first-pass capacity is capped at `0x20000`, and a single record is
  ≤ `0x10 + 0xff`). **[C]**
- The 32-byte `ifr` staging buffer is `rbp-0x50..rbp-0x2f`; `sbuf_bcat(...,0x20)`
  ends exactly one byte before the canary at `rbp-0x30`. The `sa_len < 16`
  branch zeroes 16 bytes then `memcpy`s `sa_len`; the `sa_len == 0x10` branch
  copies 16; the `>0x10` branch copies `sa_len` straight from the kernel
  `sockaddr`. No stack overflow. **[C]**
- `OSIOCGIFCONF` writes the 11.4 `osockaddr` form (family in the first two
  bytes) into the same 16-byte area — 2-byte store, in bounds. **[C]**

**Verdict:** no write, no leak, no mismatch. The only failure mode is
`sbuf_new` returning `NULL` under a (M_WAITOK) allocation failure, after which
`sbuf_bcat`/`sbuf_delete` would dereference `NULL` — allocator-failure DoS, not
deterministic **[H]**.

### 5.2 `SIOCIFGCLONERS` (`0xc0106978`)

**Path:** `0x806c7be2` tail-jumps to `0xffffffff80d81070`.

```
0x80d81070  cmp dword [req+4],0 ; js -> EINVAL   ; ifcr_count < 0
0x80d810a0  eax = total_cloners ; ebx = count
0x80d810ad  ebx = min(count, total)
0x80d810cb  eax = ebx << 4
0x80d810d5  call 0x80e314c0(eax, M_..., 0x102)   ; malloc(n*16, WAITOK|ZERO)
0x80d810f1  [req+0] = total                     ; ifcr_total
0x80d810f4  r15 = [req+8]                       ; ifcr_buffer (user)
0x80d81104  ebx = min(ebx, total2)              ; second lock window
0x80d81120  loop: strlcpy(dst, cloner_name, 0x10); dst += 0x10
0x80d8117b  call 0x80460e00(buf, ifcr_buffer, n*16)  ; copyout
```

- Length is always `min(count, total)*16`; the allocation and the copyout use
  the same `n*16`, and the fill loop is bounded by the same `n`. `total` is the
  number of registered cloners (a small kernel list), so no integer overflow
  and no over-read. `M_ZERO` covers the second-lock shrink case. **[C]**
- A negative `ifcr_count` is rejected; `ifcr_count == 0` allocates 0 and copies
  0. `ifcr_buffer == NULL` still reaches `copyout(..., NULL, len)`, which returns
  `EFAULT` via the fault handler — not a write. **[C]**
- Reachable only after the §3 gate (and, if it were reachable, is
  unprivileged in 11.4 — Sony did not add a `priv_check` here). **[C]**

**Verdict:** safe; allocator-failure/NULL is DoS only.

### 5.3 `SIOCGIFGMEMB` (`0xc028698a`)

**Path:** `ifioctl` only (not `ifhwioctl`), at `0x806c7841`.

```
0x806c7841  IFNET_RLOCK
0x806c7853  for (ifg = V_ifg_head; ifg; ifg = ifg->ifg_next)   ; list 0x83777f20
0x806c7860      strcmp(ifg_group, ifgr_name)        ; group+0, 0x804736f0
0x806c7dc6      r13d = dword [data+0x10]           ; ifgr_len
0x806c7dcd      r12  = [ifg+0x20]                  ; ifg_members head
0x806c7ddf      rbx  = [data+0x18]                 ; ifgr_groups (user ptr)
0x806c7dee      sub r13d,0x10 ; jb -> EINVAL
0x806c7e05      rsi = [member+0x10] + 0x60         ; ifp->if_xname
0x806c7e39      copyout(if_xname16, rbx, 0x10)
0x806c7e4a      rbx += 0x10 ; member = [member]
0x806c7e80  count mode: [data+0x10] = 0x10,0x20,...
```

- The loop consumes exactly 16 bytes of the user-declared `ifgr_len` per
  record and writes exactly 16 bytes to the user pointer, which the caller
  supplied. The count-mode `ifgr_len` accumulator is a 32-bit counter over the
  per-interface group list (a handful of entries). **No kernel write; the only
  writes are `copyout` to user memory and the 4-byte count inside the ioctl
  buffer.** **[C]**
- `ifgroupreq` here is 40 bytes (encoded size `0x28`): `name[16]`, 8-byte
  `ifgr_len` at `+0x10`, union at `+0x18`. The handler touches `+0x10` and
  `+0x18` only. The extra 8 bytes are copied in from user, so the generic
  copyout re-emits user data, not uninitialised stack. **[C]**
- The name compare uses `strcmp` (`0xffffffff804736f0` / `thunk_808355c0`), not
  `strncmp`: a user name with no NUL in 16 bytes makes it read into the
  remaining copyin’d bytes and then the rest of the 128-byte stack buffer.
  Result is only a boolean (equality), and a non-match just advances to the
  next interface. It is an unbounded **kernel stack read** that can fault if it
  walks off the page — DoS with no data returned. Upstream 11.4
  `if_getgroupmembers()` has the same `strcmp`; not a Sony regression. **[C for
  code; H for crash]**.

**Verdict:** no memory corruption; low-severity malformed-name DoS.

### 5.4 `SIOCGIFGROUP` (`0xc0286988`) — `ifhwioctl` `0x806c663d`

Same idea, opposite direction: the interface is already known, and the code
walks `ifp->if_groups` (at `ifp+0x20`), writing each group name (`ifg_list->ifgl_group->ifg_group`,
i.e. `[entry]` + 0) as a 16-byte record. Length at `data+0x10`, pointer at
`data+0x18`, 16-byte copyout, decrement-and-borrow check. Identical bounds.
**[C]** Safe.

### 5.5 `SIOCIFCREATE` / `SIOCIFCREATE2` / `SIOCIFDESTROY`

- `0xc020697a`/`0xc020697c` → `0x806c7b53`: `priv_check(td, 0x19b)` then
  `if_clone_create(name, 0x10, data_ptr)`. `data_ptr` is only used for
  `SIOCIFCREATE2` (`[data+0x10]`). The name is copied with a 16-byte bounded
  helper into a 15-byte buffer + NUL slot (`0x80d80440`). **[C]**
- `0x80206979` → `0x806c7baa`: `priv_check(td, 0x19c)` then
  `if_clone_destroy(data)`. The interface is resolved with the bounded
  `ifunit_ref` (`strncmp(ifreq_name, if_xname, 0x10)`); a later
  `strcmp` compares two kernel-side cloner strings. The user name is only read
  by the bounded compare. **[C]**
- Both `priv_check`s resolve to the §3.2 bit-62 predicate, so they fail even if
  the `soo_ioctl` gate were somehow bypassed. **Double-gated.** **[C]**

**Verdict:** unreachable from WebContent; no bug found in the clone helpers.

### 5.6 `SIOCGIFDESCR` (`0xc020692a`) / `SIOCSIFDESCR` (`0x80206929`)

**Getter** (`0x806c65dd`):

```
0x806c65f2  rdi = [ifp+0x70]                 ; if_description
0x806c65f9  je -> ENOMSG (0x53)
0x806c65ff  strlen(if_description)
0x806c6604  r14 = len + 1                     ; descrlen
0x806c660d  cmp [data+0x10], r14 ; jae copy
0x806c6617  else [data+0x18] = NULL ; return 0
0x806c6778  copyout(if_description, [data+0x18], descrlen)
0x806c6783  [data+0x10] = descrlen
```

User buffer length is honored (`jae`), and the updated length is written back.
No user pointer is dereferenced except through `copyout` (fault-safe). **[C]**
Safe.

**Setter** (`0x806c6401`): `priv_check(0x1a2)`; length `> 0x400` →
`ENAMETOOLONG`; `malloc(length, WAITOK|ZERO)`; `copyin(user_ptr, buf, length-1)`
so the buffer is always NUL-terminated; swap under `ifdescr_sx`. Bounded. **[C]**

### 5.7 `SIOCSIFNAME` (`0x80206928`) — `0x806c6484`

`priv_check(0x191)`; `copyinstr(*(data+0x10), local, 0x10, NULL)`.
The destination is `char[15]` + a 1-byte slot at `rbp-0x31` immediately before
the canary at `rbp-0x30`, so the 16-byte maximum lands exactly in the padding
byte (and `0x806c64a0` passes `0x10` to the helper). Empty-name and
15-character checks follow. **No overflow.** **[C]** (Privileged anyway.)

### 5.8 `SIOCGIFMEDIA` (`0xc0306938`, size `0x30`) and `SIOCGIFXMEDIA`

`ifhwioctl` `0x806c6044` → `0x806c6103`: no `priv_check`; the 48-byte stack
buffer is handed to `ifp->if_ioctl`. Two driver handlers reference
`0xc0306938`:

- `0xffffffff804b7c20` (`Sony/ethernet A`): returns `EINVAL` (`0x16`) for
  `0xc0306938` **[C]**.
- `0xffffffff809a3220` (`Sony/ethernet B`): returns `EOPNOTSUPP` (`0x2d`) **[C]**.
- `0xffffffff80c3edc0` is an `ifmedia_ioctl`-style helper: fills the
  `ifmediareq` fields at `+0x10..+0x20` (inside 48 bytes) and copies each media
  word to `ifm_ulist + i*4`, guarded by `i < ifm_count` (`[data+0x20]`) **[C]**.

The `SIOCGIFMEDIA` ioctl buffer is 48 bytes, exactly the 11.4 `ifmediareq`
(`name[16]`, five ints, pad, `ifm_ulist` pointer). There is **no `ifm_len` /
`ifm_buffer` in this kernel**; the task’s NetBSD-style field names do not apply
to PS5 FreeBSD lineage. **No mismatch found.** Residual risk is any other
`if_ioctl` implementation attached to a real PS5 interface **[H]**.

### 5.9 `SIOCGDRVSPEC` / `SIOCSDRVSPEC` (`0xc028697b` / `0x8028697b`)

Both are keyed on the **0x28-size constant**, so `sys_ioctl` copies in a full
40-byte `ifdrv` (`name[16]`, `ifd_cmd` @ `+0x10`, `ifd_len` @ `+0x18`,
`ifd_data` @ `+0x20`). Two driver handlers were located by scanning the image
for the `0x8028697b`/`0xc028697b` immediates:

- `0xffffffff804b7c20`: requires `ifd_cmd == 0x60200001` /
  `0x40200001` and `ifd_len == 4`, then `copyin`/`copyout` exactly 4 bytes
  via `0x804b8cd0` / `0x804b8d10`. Everything else falls back to
  `0x806f8d40`. **[C]** Safe.
- `0xffffffff809a3220`: rejects `ifd_len > 0x10000`; otherwise
  `malloc(ifd_len, M_WAITOK)` + `copyin(user, buf, ifd_len)` (both with the
  same length) and a driver op; bounded at 64 KiB. **[C]** Safe.
- (The first pass’s `0xc020697b` is not this command — see §2.3.2.)

**Verdict:** no length mismatch in the two implementations present; the
`ifd_data`/`ifd_len` pair is always used as a user pointer/length, never as a
kernel pointer. **[C]**

### 5.10 Generic pass-through, unknown commands, `ifhwioctl` getters

- Unmatched commands are looked up by a 16-byte bounded `strncmp`
  (`0xffffffff80ae03f0`) against `ifp+0x60`; the interface refcount is
  incremented/decremented (`[ifp+0x98]`) around the call. **[C]**
- `ifhwioctl`’s getters write only 4/8/2 bytes at `data+0x10..+0x17`, all inside
  the 128-byte stack buffer even for a shrunken size:
  `SIOCGIFFLAGS 0x806c5f37`, `SIOCGIFMETRIC 0x806c6572`,
  `SIOCGIFCAP 0x806c6626` (two ints), `SIOCGIFINDEX 0x806c63f4`,
  `SIOCGIFMTU 0x806c6243`, `SIOCGIFPHYS 0x806c6566`,
  `SIOCGIFFIB 0x806c6184`. **[C]**
- `SIOCGHWADDR` (`0x806c61ca`) copies `ifp->if_hw_addr_len` bytes
  (`[ifp+0x9d]`, checked type `0xa1`/`0x06`) to `data+0x12`. That length is
  driver-owned (6 for Ethernet, ≤20 realistic), not user-controlled; values
  > 0x6e would overrun the 128-byte buffer, but no interface can set such a
  length from userland. **[C/H]** (Worth re-checking if a driver exposes a
  configurable lladdr length.)

### 5.11 Size-0 / `IOC_VOID` and uninitialised-stack notes

- A size-0 group-`'i'` command gets `&uap->arg[2]` as `data`. It matches none of
  the `ifioctl`/`ifhwioctl` case constants (those all encode a nonzero size),
  so it only reaches the 16-byte name compare and then `pru_control`/
  `if_ioctl` with an unknown command. No handler writes a struct there. **[C]**
- For `IOC_IN` with `size < 0x81`, the tail of the 128-byte stack buffer is
  stale. Every command that reads beyond its encoded size would be a candidate,
  but the only sub-0x20 commands are `ifconf` (16) and `if_clonereq` (16), both
  exactly their structs; all other structures are 32 or 40 bytes and match
  their encoded size. **No reachable uninitialised-stack consumption found.**
  **[C]**

---

## 6. The two gate-exempt groups (`'P'` = `0x50`, `0x93`)

These are the only socket-ioctl commands a WebContent process can reach
without bit 62. `soo_ioctl` routes them at `0x805fc669`→`0x805fc684`, then the
default branch `0x805fc90a` does:

```
0x805fc90a  rax = [so+0x28]        ; so_proto
0x805fc90e  rax = [rax+0x58]       ; pr_usrreqs
0x805fc912  r9  = [rax+0x30]       ; pru_control
0x805fc92a  rdi = so, rsi = cmd, rdx = data, ecx = 0 (ifp), r8 = td
0x805fc946  jmp r9
```

So they land in whatever `pru_control` the socket’s protocol installs:
`in_control` (AF_INET), `in6_control` (AF_INET6), `unp_control`
(AF_UNIX STREAM/SEQPACKET), or a NULL slot (AF_ROUTE, AF_UNIX DGRAM). The
follow-up audit of this remainder is in **§11**: group `0x93` is a real Sony
unix family, group `0x50` is dead on every reachable protocol, and the NULL
slots produce a deterministic CFI panic. No `ifioctl` code is involved.

---

## 7. Ranked top-3

| Rank | Item | Class | Reachability | Confidence |
|---:|---|---|---|---|
| 1 | **`soo_ioctl` cred-bit-62 gate** (`0x805fc611`, `0x805fc680`, `0x805fc6db`) | reachability blocker (not memory corruption) | blocks all group-`'i'`/`'f'`/`'s'`/`'r'` commands for the sandbox | **[C] gate / [H] value** |
| 2 | `SIOCGIFCONF`/`OSIOCGIFCONF` length handling (`0x806c78b2`…`0x806c7ed8`) | complex length-driven copyout | only after gate; safe as audited | **[C]** safe |
| 3 | driver `if_ioctl` pass-through (`SIOCGIFMEDIA` `0xc0306938`, `SIOCGDRVSPEC` `0xc028697b`, `SIOCGIFSTATUS` `0xc331693b`) | residual driver surface | only after gate | **[C]** for the two found drivers, **[H]** for the rest |

There is **no deterministic kernel write** to rank. The correct action is not a
boot for fuzzing but the one-call gate oracle in §3.3. The follow-up (§11)
does not add a write candidate: the only new item is a deterministic
`cfi_check_fail` panic on protocols with a NULL `pru_control` (DoS).

---

## 8. Explicit negative results

- **`SIOCGIFCONF` does not overflow the sbuf and does not over-copy to the
  user.** `valid_len ≤ sbuf_size-1 ≤ ifc_len` on every pass and every retry;
  the retry cannot enlarge `ifc_len`. **[C]**
- **`SIOCIFGCLONERS` does not over-copy.** Allocation and copyout use the same
  `min(ifcr_count, total_cloners)*16`; the fill loop is bounded by it; the
  buffer is `M_ZERO`. **[C]**
- **`SIOCGIFGMEMB` / `SIOCGIFGROUP` do not over-copy and do not write kernel
  memory.** 16-byte records, borrow-checked length, user-supplied destination.
  **[C]**
- **`SIOCGIFDESCR` honors the user length and never copies past it.** The
  setter caps at 0x400 and NUL-terminates. **[C]**
- **`SIOCSIFNAME`’s `copyinstr` cannot overflow the 15-byte local.** 16-byte
  destination ends in the padding byte before the canary. **[C]**
- **No masked-command size shrink exists.** All handlers switch on full 32-bit
  constants; unknown commands go to `pru_control`/`if_ioctl`, which also match
  full constants. **[C]**
- **The small-size truncation class is contained.** Every encoded size
  < 0x81 uses the 128-byte stack buffer, and only 16/32/40-byte structures are
  written into it. No handler writes ≥ 0x80 bytes for a small-size command.
  **[C]**
- **`0xc0106923`, `0xc020697b` are not commands.** They are branch pivots; the
  first pass’s struct-size concern for them is a mis-read. **[C]**
- **No missing privilege check on the unprivileged getters** beyond the global
  bit-62 gate; the setters (`SIOCSIF*`, `SIOCIF*`, `SIOCA/DIFGROUP`) each have
  their own `priv_check` that resolves to the same bit. **[C]**

---

## 9. Residual risk / next steps

1. **Run the §3.3 oracle.** This single probe decides whether the entire
   interface-ioctl lane is dead. If `EACCES`, remove it from the Phase-2
   deterministic-write hunt and record the negative in `PHASE2_PLAN.md` §12.
2. **Audit `pru_control` for groups `'P'`/`0x93`** (§6). This is the only
   WebContent-reachable socket-ioctl surface left; it does not involve
   `ifioctl`.
3. **Enumerate the real `if_ioctl` handlers for the interfaces WebContent can
   name** (`lo0`, the Sony Ethernet driver(s) at `0x804b…`/`0x809a…`, any
   `gif`/`stf`). The two media/`ifdrv` handlers found are safe; an
   `SIOCGIFSTATUS` (`0xc331693b`, 817-byte heap buffer) or
   `SIOCGIFRSSKEY` (`0xc0946996`, 148-byte heap buffer) implementation that
   writes a fixed larger record would be the residual heap-overflow class.
   None was found by constant scan.
4. **Optional**: re-check `if_clone_list` / `ifconf` `sbuf_new` NULL handling if
   an `M_NOWAIT`-style failure can ever be forced — currently DoS only.

---

## 10. Method / caveats

- VAs are unslid text addresses from `dump/kernel_1400/kernel_1400.elf`;
  slices were disassembled with
  `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=<VA>` at
  `offset = VA - 0xffffffff80210000 + 0x10000`. Decompilations are in
  `dump/tmp_audit/out/` (fresh) and `research/.tmp_decomp/` (prior work).
- FreeBSD 11.4 `if.c`/`sockio.h` in `research/.tmp_decomp/` were used only for
  command-number and struct-layout mapping; every check quoted above was
  re-read from the PS5 disassembly, because Sony’s `ifioctl` is a rewrite.
- “Reachable” conclusions assume the WebContent sandbox (`uid 1`) and the
  already-confirmed open sockets. The credential bit-62 value is the one
  runtime fact not proven statically; it is the whole reason for the §3.3
  probe.

---

## 11. Pre-gate remainder (follow-up, 2026-11-30)

This section answers the two follow-up questions: (a) what groups `0x50` and
`0x93` actually reach, and (b) whether anything else bypasses the
`0xffffffff80810f20` predicate. All addresses are static VAs in the same image.

### 11.1 `pru_control` resolution for the reachable domains

Method: the four real `struct domain` objects were located by their
`dom_name` string pointers (`dom+0` family, `dom+8` name); `dom_protosw` is at
`dom+0x30`; each `struct protosw` is `0x60` bytes and stores its domain back at
`+0x08`; `pr_usrreqs` is at `protosw+0x58`; `pru_control` is `pr_usrreqs+0x30`.
A name-pointer sweep found **only four** socket domains in this image
(AF_INET, AF_INET6, AF_ROUTE, AF_UNIX); there are no `netgraph`/`bluetooth`
domain strings. `soo_ioctl` always passes `ifp = NULL` to `pru_control`
(`0x805fc933 xor ecx,ecx`).

| Domain | `struct domain` | `dom_protosw` | `pr_usrreqs` (type/proto) | `pru_control` slot | target |
|---|---|---|---|---|---|---|
| AF_INET (2) | `0xffffffff82e38160` | `0xffffffff82e378c0` | `0xffffffff827adc20` (DGRAM/17), `0xffffffff8278ddf0` (STREAM/6), `0xffffffff81d02630` (RAW/…) | `0xffffffff80468db0` | `jmp 0xffffffff80bd17f0` = **in_control** |
| AF_INET6 (28) | `0xffffffff82794140` | `0xffffffff827939c0` | `0xffffffff81d021f0` (DGRAM/17), `0xffffffff8278dec8` (STREAM/6), `0xffffffff82b14f18` (RAW/…) | `0xffffffff80468da8` | `jmp 0xffffffff80ca5ef0` = **in6_control** |
| AF_ROUTE (17) | `0xffffffff82b0e210` | `0xffffffff82b0e360` | `0xffffffff82b0e280` (RAW/0) | **`0`** | **NULL** |
| AF_UNIX (1) | `0xffffffff8279bb80` | `0xffffffff8279be80` | `0xffffffff8279bbf0` (STREAM/1), `0xffffffff8279bda0` (SEQPACKET/5) | `0xffffffff80468e10` | `jmp 0xffffffff80b9b290` = **unp_control** |
| AF_UNIX DGRAM | same | same | `0xffffffff8279bcc8` (DGRAM/2) | **`0`** | **NULL** |

`socketpair()` is AF_UNIX; for `SOCK_STREAM`/`SOCK_SEQPACKET` it uses the
`0x80b9b290` target. The AF_INET/AF_INET6 raw entries whose `pr_usrreqs` point
into BSS (`0x83fd6b98`, `0x83dcc100`) cannot be read from this file, but raw
sockets are privilege-gated at creation and are out of scope. **[C]**

### 11.2 Group `0x93` — the Sony unix-socket family

The dispatch check is `(cmd >> 8) & 0xff == 0x93` (`0x805fc678`), which jumps to
the post-gate switch at `0x805fc684`. `unp_control` matches exactly five
32-bit constants (`0x80b9b2ab`–`0x80b9b322`):

| cmd | decode | handler | privilege | effect |
|---|---|---|---|---|
| `0x40049302` | `_IOR('0x93',2,4)` | `0x80b9b447` | none | `copyout(4)`: `1` if the **peer** cred’s bit 62 is clear, else `0`; `ENOTCONN` if no peer (`0x80b9b485`) |
| `0x40049303` | `_IOR('0x93',3,4)` | `0x80b9b328` | none | `copyout(4)` of peer socket field `[sock+0x498]`; `ENOTCONN` if no peer |
| `0x40049305` | `_IOR('0x93',5,4)` | `0x80b9b360` | none | hash-walk by `[sock+0x498]`, `copyout(4)` of `[unp+0x460]` or 0 (`0x80b9b526`) |
| `0x80049301` | `_IOW('0x93',1,4)` | `0x80b9b2dd` | none | set/clear bit `0x10` of `unp+0x68` from `*(u32*)data != 0`; 2-byte store at `0x80b9b43f` |
| `0x80089304` | `_IOW('0x93',4,8)` | `0x80b9b3f0` | **bit 62** | `EPERM` if `FUN_80810f20(td_ucred)==0` (`0x80b9b3f7`/`0x80b9b4d1`); `EINVAL` if `*(u64*)data > 3` (`0x80b9b404`); else set bits `0x10/0x20` of `unp+0x68` from `data & 3` |

These five are only reached on `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET`; on
`AF_UNIX` `SOCK_DGRAM` the slot is NULL and the dispatch panics before the
handler (§11.4).

Audit notes:

* **No length/struct mismatch.** Every command’s encoded size equals the access
  width: 4 bytes for the first four, 8 bytes for `0x80089304` (its
  `cmp QWORD PTR [rbx],3` reads exactly the 8 copied-in bytes). **[C]**
* **No copyin/copyout flaw.** The 4/8-byte buffers are the generic layer’s
  128-byte stack buffer; the handlers write only 4 bytes or a 2-byte PCB field.
  **[C]**
* **Peer read is lock-consistent.** `0x40049302/03` read `[unp+0x30]` (peer
  unpcb) → `[peer+0x10]` (peer socket; `so_cred` is confirmed at socket
  `+0x318` by `soo_stat` at `0x805fc9a0`) → `[sock+0x318]`/`[sock+0x498]` while
  holding the local unp lock (`unp+0xe8`, lock helper `0x806cf300`, e.g.
  `0x80b9b45b`). The peer lock is not taken, but `unp_disconnect`
  (`0x80b9b830`) locks local (`0x80b9b85f`) **then** peer (`0x80b9b87d`), so a
  disconnect cannot free the pair while the handler holds the local lock. No
  UAF identified. **[C]**
* **`0x40049305` hash index is masked** (`DAT_ffffffff837c9e30`), so the bucket
  read at `0x80b9b3c3` is in range; the list walk is kernel-owned. **[C]**
* **`0x80049301` is an unprivileged `UNP_CONNECTING` write.** It changes bit
  `0x10` of `unp_flags` (the same field as the privileged `0x80089304`) without
  the bit-62 check, on any AF_UNIX stream/seqpacket socket (connected or not).
  The only readers are the client connect guard and the Sony server allow
  check; there is no direct bypass, but clearing it during another thread’s
  `connect()` namei window is a race-gated orphan-`unp_conn` UAF lead (full
  trace in §12). **[C for the write; H for the race/impact]**.

**Verdict:** memory-safe in the direct path; the unprivileged
`UNP_CONNECTING` write is a connect-serialization race lead, not a
deterministic kernel write.

### 11.3 Group `0x50` — accepted by the dispatcher, handled nowhere

Sony’s `soo_ioctl` accepts any command whose group byte is `0x50`, but none of
the reachable `pru_control` targets handles a `0x50` constant:

* **AF_INET:** `in_control` begins `test rcx,rcx; je 0x80bd1b1f` at
  `0x80bd180f`; `0x80bd1b1f` returns `0x31` = **EADDRNOTAVAIL** for *every*
  command when `ifp == NULL`. **[C]**
* **AF_INET6:** `in6_control` tests `rcx` at `0x80ca5f65` and returns `0x2d` =
  **EOPNOTSUPP** when `ifp == NULL` (`0x80ca60e6`). **[C]**
* **AF_UNIX STREAM/SEQPACKET:** `unp_control` returns `0x2d` for any command
  outside the five `0x93` constants (`0x80b9b499`). **[C]**
* **AF_ROUTE / AF_UNIX DGRAM:** NULL slot → panic (§11.4).

Concrete encodings a caller can pass (all are no-ops/EOPNOTSUPP on
AF_INET/AF_INET6/AF_UNIX): `0x20005000` (IOC_VOID, size 0, num 0),
`0xc0205001` (INOUT, 32, num 1), `0x80205002` (IN, 32, num 2),
`0x40045003` (OUT, 4, num 3). Sony *does* use a larger `0x50`-family inside
`FUN_ffffffff80a3b080` (thunk `0xffffffff80474038`): e.g. `0x20005000` at
`0x80a3b901`, `0xc0045001`, `0xc0085062`, `0xc0085063`, `0xc044505d`,
`0xc048501c`, `0x8044505e`, `0x8004500f/0x10/0x1d/0x1e/0x5f/0x60`,
`0x80085062`, `0x4010500b/0c/0d`. That function is **not** in any domain’s
`pru_control` slot (its thunk is referenced from a data table at
`0xffffffff82781298`, not a `struct domain`), so this family is not reachable
through `soo_ioctl`; it belongs to an unrelated Sony entry point.
**[C for the addresses; H for the out-of-scope path]**.

### 11.4 NULL `pru_control` → deterministic CFI panic (DoS, not a candidate)

`soo_ioctl`’s default branch is:

```
0x805fc90a  rax = [so+0x28]        ; so_proto
0x805fc90e  rax = [rax+0x58]       ; pr_usrreqs
0x805fc912  r9  = [rax+0x30]       ; pru_control (may be 0)
0x805fc916  rax = 0xffffffff80468e20
0x805fc91d  sub rax,r9
0x805fc920  ror rax,3
0x805fc924  cmp rax,0x12
0x805fc928  ja  0x805fc968          ; CFI failure
0x805fc946  jmp r9
```

For `r9 = 0` the check always fails and `0x805fc968` calls
`FUN_ffffffff806582d0` = `cfi_check_fail`, which prints
`"cfi_check_fail: data %p, caller %p, callee %p"` at `0x8065834c` and executes
`ud2` at `0x80658351` → fatal kernel trap/panic. The only early return is when
`FUN_80d2d230()` is true (`DAT_ffffffff81b1bb0c == 4`) and
`DAT_ffffffff81c9418f != 0`; that global is not user-controlled and its exact
semantics are not established here. **[C]**

Reachable NULL slots: **AF_ROUTE** (`0xffffffff82b0e280+0x30 = 0`) and
**AF_UNIX SOCK_DGRAM** (`0xffffffff8279bcc8+0x30 = 0`). Minimal trigger:

```c
int s = socket(AF_UNIX, SOCK_DGRAM, 0);   /* or socket(AF_ROUTE, SOCK_RAW, 0) */
ioctl(s, 0x20005000, 0);                  /* any group-0x50 cmd; group-0x93 works too */
/* deterministic kernel panic */
```

This is a DoS only (no kernel write), but it is a deterministic sandbox panic
and an operational hazard: **do not include `0x50`/`0x93` commands in any
fuzzing sweep**, and keep them out of the console probe set.

**Use beyond crashing:** none for exploitation. It is a reliable unprivileged
panic/reboot primitive, a build/CFI-enforcement oracle, and a way to abort a
wedged kernel; it yields no memory corruption, no privilege gain, and no data
to the caller. If a crash dump is configured, the dump could later be read by
a filesystem-capable attacker, but not by the sandboxed process. It is
terminal, so it cannot be used as a step in a chain.

### 11.5 Other pre-gate paths — exact predicates

| Path | Exact compare / gate | Pre-gate effect | Calls `fo_ioctl`? |
|---|---|---|---|
| `FIOCLEX 0x20006601` | `cmp r15,0x20006601` at `0x806f5cd9` (outer range `0x806f5c07`) | set fd-slot bit 0 at `0x806f5d52`, return 0 | **no** |
| `FIONCLEX 0x20006602` | `cmp r15,0x20006602` at `0x806f5ce2` | clear fd-slot bit 0 at `0x806f5d00`, return 0 | **no** |
| `FIOASYNC 0x8004667d` | `cmp r15,0x8004667d` at `0x806f5d1d` | set/clear `file->f_flags & 0x40` at `0x806f5d65`/`0x806f5d73` | **yes** (`0x806f5db3`) → gated |
| `FIONBIO 0x8004667e` | `cmp r15,0x8004667e` at `0x806f5d27` | set/clear `file->f_flags & 0x04` at `0x806f5d3a`/`0x806f5d6c` | **yes** → gated |
| group `'P'`/`0x93 residue` | `(cmd>>8)&0xff` vs `0x50`/`0x93` at `0x805fc670`/`0x805fc678` | bypasses `0x805fc680 test eax,eax; je EACCES` | yes → `pru_control` |
| group `'r'` | `cmp al,0x72` at `0x805fc781`, **inside** the post-gate switch | none — the gate at `0x805fc680` applies first | yes → `rtioctl_fib` |
| `rtioctl_fib` | `0xffffffff805fab00` is `mov eax,0x2d; ret` | none | n/a (stub) |
| group `'i'` | post-gate switch, `jmp 0xffffffff806c77a0` at `0x805fc7af` | none | yes |
| everything else | falls to `0x805fc680` | must pass bit 62 | yes |

The `sys_ioctl` size/direction special cases (`IOC_VOID`, size 0/4, `<0x81`,
`IOC_IN`, `IOC_OUT`) only choose the buffer and copy direction; they never skip
the `fo_ioctl` call (`sys_ioctl` always calls `0x806f5ba0` for a valid
command, and only `FIOCLEX`/`FIONCLEX` return before `fo_ioctl`). The
`0x806f5bde`/`0x806f5bef` calls are audit hooks (`FUN_8064cac0`/
`FUN_8064d110`), not checks. **[C]**

### 11.6 Is the one-call boot oracle worth it?

* The **code path** is conclusive: for every command outside groups
  `0x50`/`0x93`, `soo_ioctl` executes `0x805fc680 test eax,eax; je 0x805fc6db`
  (`EACCES`) before the switch; the predicate is unconditional.
* The **only** runtime unknown is the value of `cred[0x60]` bit 62 for the
  WebContent credential. Hardware would resolve exactly that and nothing else.
* Prior evidence makes `bit62 == 0` near-certain: the same bit is the
  `PRIV_NET_*` grant in `priv_check_cred` (so setting it would let the sandbox
  rename/create interfaces, set lladdr, etc.), it is the `budget_*` gate, and
  the parallel privileged bits at `cred+0x68` were measured `EPERM` for
  `jitshm_*` on 14.00.
* **Recommendation:** do not spend a dedicated boot. If a boot is already
  planned, append `FIONREAD` (`0x4004667f`) plus the `FIOCLEX` control
  (`0x20006601`) — two syscalls, no side effects beyond a close-on-exec bit.
  If `FIONREAD` ever returns 0, the conditional audit in §5 becomes live and
  the lane should be revisited.

### 11.7 Negative results for this follow-up

* No deterministic kernel write in groups `0x50` or `0x93`. **[C]**
* `0x93` length/struct handling is exact; no copyin/copyout mismatch. **[C]**
* No NULL-`ifp` dereference in `in_control`/`in6_control`: both return early
  (`EADDRNOTAVAIL` / `EOPNOTSUPP`). **[C]**
* `0x50` has no reachable handler; the Sony `0x50` constants live in an
  unrelated non-`pru_control` function. **[C/H]**
* The `'r'` group is gated and stubbed (`EOPNOTSUPP`). **[C]**
* `FIOCLEX`/`FIONCLEX` are the only fully pre-gate commands; they touch only a
  per-fd byte. **[C]**
* The NULL-`pru_control` CFI panic is deterministic but is a DoS, not a
  memory-safety candidate. **[C]**

---

## 12. `0x80049301` flag trace (follow-up, 2026-11-30)

**Verdict:** `0x80049301` writes `unp_flags` bit `0x10` (`UNP_CONNECTING`); it
gives no direct privilege bypass, but clearing it during another thread’s
`connect()` namei window is a race-gated orphan-`unp_conn` UAF lead, not a
deterministic write.

### 12.1 The exact write

`0x80049301` = `_IOW('0x93', 1, 4)`. It is handled by `unp_control`
(`0xffffffff80b9b290`), branch at `0x80b9b2dd`; `unp = so->so_pcb`
(`0x80b9b29e`, `[so+0x18]`).

```
0x80b9b2f1  call 0x806cf300              ; lock unp+0xe8
0x80b9b2f6  mov  eax,DWORD PTR [r12+0x68] ; old unp_flags|unp_gcflag
0x80b9b2fb  xor  ecx,ecx
0x80b9b2fd  and  eax,0xffffffef           ; clear bit 4
0x80b9b300  cmp  DWORD PTR [rbx],0        ; *(u32 *)data
0x80b9b303  setne cl
0x80b9b306  shl  ecx,4                    ; 0 or 0x10
0x80b9b309  jmp  0x80b9b43d
0x80b9b43d  or   ecx,eax
0x80b9b43f  mov  WORD PTR [r12+0x68],cx   ; <-- the write
```

It preserves all other low-16 bits and writes **only** `unp_flags` (the 16-bit
store does not touch `unp_gcflag` at `+0x6a`). `val != 0` sets `0x10`;
`val == 0` clears it. **[C]**

### 12.2 The field: `unp_flags` at `unp+0x68`, bit `0x10` = `UNP_CONNECTING`

FreeBSD 11.4 `sys/sys/unpcb.h` (fetched from releng/11.4) has:

```c
struct unpcb {
	LIST_ENTRY(unpcb) unp_link;	/* 0x00 / 0x08 */
	struct socket *unp_socket;	/* 0x10 */
	struct file *unp_file;		/* 0x18 */
	struct vnode *unp_vnode;	/* 0x20 */
	ino_t unp_ino;			/* 0x28 */
	struct unpcb *unp_conn;		/* 0x30 */
	struct unp_head unp_refs;	/* 0x38 */
	LIST_ENTRY(unpcb) unp_reflink;	/* 0x40 / 0x48 */
	struct sockaddr_un *unp_addr;	/* 0x50 */
	int reserved1, reserved2;	/* 0x58 / 0x5c */
	unp_gen_t unp_gencnt;		/* 0x60 */
	short unp_flags;		/* 0x68  <-- */
	short unp_gcflag;		/* 0x6a */
	struct xucred unp_peercred;	/* 0x6c */
	u_int unp_refcount, unp_msgcount;
	struct mtx unp_mtx;		/* 0xe8 in this build */
};
#define UNP_HAVEPC       0x001
#define UNP_HAVEPCCACHED 0x002
#define UNP_WANTCRED     0x004
#define UNP_CONNWAIT     0x008
#define UNP_CONNECTING   0x010   /* <-- bit 0x10 */
#define UNP_BINDING      0x020
#define UNP_NASCENT      0x040
```

The Sony binary confirms the front of this layout exactly:

| Offset | Field | Evidence in this image |
|---:|---|---|
| `0x10` | `unp_socket` | `[peer_unp+0x10]` is dereferenced and `[sock+0x318]` is read as `so_cred` (`0x80b9b46e`; `soo_stat` `0x805fc9a0` confirms `so_cred == socket+0x318`) |
| `0x20` | `unp_vnode` | `uipc_bindat` rejects when `[unp+0x20] != 0` (`0x80b9caf0`) |
| `0x30` | `unp_conn` | `unp_connect2` stores peer at `0x80b9d66d` and client at `0x80b9d6ad`; `unp_peeraddr` reads `[unp+0x30]` (`0x80b9b9a0`) |
| `0x50` | `unp_addr` | `unp_peeraddr` reads `[peer_unp+0x50]` (`0x80b9b9a0`) |
| `0x68` | `unp_flags` | 16-bit read/modify/store at `0x80b9b2f6`/`0x80b9b43f`; `unp_connectat` byte tests `0x80b9d163`/`0x80b9d38b` |
| `0xe8` | `unp_mtx` | every unp operation locks `unp+0xe8` (e.g. `0x80b9d155`, `0x80b9d60e`) |

It is **not** `unp_state` (11.4 has no such field) and the `0x68` field is not
a Sony addition; the bit meanings match 11.4. Sony’s struct is larger than the
naïve 11.4 layout after `unp_peercred` (the mutex is at `0xe8`, and
`unp_refcount` is at `0xc8`), but the fields through `unp_flags` match 11.4
exactly and the `unp_flags` offset/width are unchanged. **[C]**

### 12.3 Every reader of bit `0x10`

A whole-text scan of every `[reg+0x68]` access in the unix code region
(`0x80b9ac10`–`0x80b9d705`) found `unp_flags` used for bits `0x01`
(`UNP_HAVEPC`), `0x02` (`UNP_HAVEPCCACHED`), `0x04` (`UNP_WANTCRED`), `0x08`
(`UNP_CONNWAIT`) and `0x20` (`UNP_BINDING`), but **bit `0x10` is read in
exactly two places, both inside `unp_connectat` (`0xffffffff80b9d0d0`)**. **[C]**

| Site | Instruction | When `0x10` is set | When `0x10` is clear |
|---|---|---|---|
| client connect guard | `0x80b9d163 test BYTE PTR [r13+0x68],0x10`; `0x80b9d168 jne 0x80b9d22f`; `0x80b9d22f mov r15d,0x25` | `connect()` returns **EALREADY** (`0x25`) immediately; no namei/peer work | `0x80b9d17e or BYTE PTR [r13+0x68],0x10` sets it; connect proceeds (namei after dropping the link lock) |
| Sony server policy | `0x80b9d387 movzx edx,WORD PTR [rax+0x68]`; `0x80b9d38b test dl,0x10`; `0x80b9d38e jne 0x80b9d41d` | If the **server** is bit-62-privileged and the client is not, the unprivileged client is **allowed** (skip the rejection at `0x80b9d3e0`, `mov r15d,1` = EPERM) | Falls through to `test dl,0x20` (`UNP_BINDING`); if binding and `FUN_808116e0(client_cred)` (`cred+0x68` bit 57) is nonzero, allow; otherwise print `"[KERNEL] WARNING: connection request to socket ... was rejected"` and return EPERM |
| the ioctl itself | `0x80b9b2f6` / `0x80b9b43f` | sets or clears it | — |

The clear is on every exit path of `unp_connectat` (`0x80b9d613 and BYTE PTR
[r13+0x68],0xef`), including after errors. **No other subsystem reads the
bit:** `uipc_bindat` uses `0x20`; `uipc_send` uses `0x04`/`0x08`;
`unp_connect2` uses `0x08`; `uipc_listen` sets `0x02`; `uipc_ctloutput`
(`LOCAL_*`) uses `0x01`/`0x04`/`0x08`; `unp_disconnect`, `unp_abort`,
`unp_detach`, `sofree`/`sodealloc`, `unp_internalize`/`unp_externalize`,
`sendmsg`/`recvmsg` and the kqueue filters do not test `0x10`. **[C]**

Note that the bit is not a privileged secret: an ordinary unprivileged
`connect()` sets and clears it itself. The ioctl is not a privilege-boundary
violation *per se*; what it adds is the ability to clear the bit at an
arbitrary time, including during another thread’s namei window. That timing is
the security-relevant part.

### 12.4 Exploitability

* **(a) Reach or impersonate a more privileged socket — no.** The bit lives in
  the caller’s own `unpcb`. The server-policy reader consults the *server’s*
  `unpcb` (`[server_socket+0x18]+0x68`, `0x80b9d37c`–`0x80b9d38b`); an
  unprivileged process cannot write another process’s `unpcb`, and a
  privileged server’s `UNP_CONNECTING` is only settable through the bit-62
  ioctl `0x80089304`. Setting one’s own bit cannot make an unprivileged socket
  look privileged. **[C]**
* **(b) Bypass a credential/address check — no direct bypass.** `connect()` still
  performs the full namei, `VOP_ACCESS`, MAC and Sony peer-cred policy; the bit
  only serializes the operation. Clearing it does not skip any check; it only
  removes the “one connect at a time” guard. **[C]**
* **(c) Lifetime/refcount confusion — yes, race-gated.** The bit is exactly the
  `UNP_CONNECTING` connect-serialization guard. `unp_connectat` sets it while
  holding `unp+0xe8`, then **drops the linkage lock and the unp lock for the
  namei** (`0x80b9d16e`–`0x80b9d18c`). A second thread/process sharing the fd
  can call `ioctl(fd, 0x80049301, &zero)` to clear it during that window, then
  call `connect()`:
  1. thread A: `connect()` → guard clear → set `0x10` → namei.
  2. thread B: `ioctl(0x80049301, 0)` → clear `0x10`.
  3. thread C: `connect()` → sees clear → sets `0x10` → its own namei.
  4. both A and C reach `unp_connect2` (`0x80b9d650`), which has **no
     `unp->unp_conn != NULL` check**: `0x80b9d66d` writes
     `client_unp->unp_conn = peer` and `0x80b9d6ad` writes
     `peer->unp_conn = client`. The second connect overwrites the client’s
     `unp_conn`; the first server child keeps `child->unp_conn = client`.
  5. the client closes: `uipc_close`/`uipc_disconnect` clears only
     client↔second-peer; `uipc_detach` frees the client’s `unpcb`.
  6. the orphaned first child is later accepted, sent on, closed or aborted:
     `uipc_send`/`uipc_close`/`uipc_abort` reads `child->unp_conn = client`
     (freed), locks `client+0xe8`, and dereferences `client->unp_socket` →
     **UAF read/write on a freed `unpcb`**.

  The lifetime details are confirmed in the binary: `uipc_detach`
  (`0x80b9b530`) removes the client from the global `unp_link` list, disconnects
  only `unp->unp_conn` (`[unp+0x30]`), drops `unp_refcount` at `unp+0xc8`, and
  calls `FUN_80644ab0(DAT_ffffffff83de4a50, unp, 0)` (the unpcb-zone free) when
  it reaches zero. The orphan child is not
  on the client’s `unp_refs` list (that list is used only by DGRAM), so nothing
  clears the child’s `unp_conn`. The disconnect helper `FUN_80b9cf90` (called by
  close/abort/detach) writes `[param1+0x30] = 0`, calls
  `soisdisconnected([param1+0x10])`, then clears the peer’s `+0x30` and calls
  `soisdisconnected(peer->[+0x10])` — with a stale peer this is the UAF
  write/deref. **[C]**

  This is race-gated, not deterministic: the second connect must start after
  the ioctl clears the flag and before the first connect re-sets/finishes, and
  `soconnectat` (`0x807112c0`, `so_state & 6`) blocks a second connect only
  once `SS_ISCONNECTED` (`0x2`) or `SS_ISCONNECTING` (`0x4`) is set — neither is
  set during the first connect’s namei. The freed object is in the `unpcb` UMA
  zone; the stale pointer can be reclaimed by creating unix sockets, but the
  UAF writes are a NULL store to `client+0x30`, a mutex lock at `client+0xe8`,
  and `soisdisconnected(client->unp_socket)` (deref of a kernel-selected, not
  user-selected, pointer), so a controlled arbitrary write is **not**
  demonstrated. Treat it as a plausible UAF/corruption lead, not a proven
  weaponized primitive. **[C for the code path; H for the race and impact]**
* **(d) Change socket type/semantics — no type change.** The bit does not alter
  `so_type`, `so_proto` or the protocol table; only the connect guard and the
  server allow flag are affected. Any memory-safety consequence is via (c).
  **[C]**

### 12.5 Reachability

* **The write (`0x80049301`) is reachable with `socketpair`.** It works on any
  `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET` socket, connected or not, bound or
  not — the handler only locks `unp+0xe8` and writes `unp_flags`.
  `socketpair(AF_UNIX, SOCK_STREAM)` (syscall 135) is confirmed in WebContent,
  so one fd is enough; no filesystem path, `bind` or `connect` is needed.
  **[C]** (On `AF_UNIX` `SOCK_DGRAM` the `pru_control` slot is NULL and the
  same command panics — §11.4.)
* **The race needs more:** an unconnected `AF_UNIX` `SOCK_STREAM`/`SEQPACKET`
  socket plus a path-bound listener (or a connectable system listener), i.e.
  `bind` (104), `listen` (106) and `connect` (98). `socketpair` is already
  connected, so `connect()` on it returns `EISCONN` at `soconnectat`
  (`0x807112c0`, `so_state & 6` with `PR_CONNREQUIRED`). The sandbox status of
  `bind`/`listen`/`connect` is **unprobed** (the same class as the confirmed
  `socketpair`; the filter is per syscall number). If they are blocked, the
  bit write remains reachable but the race does not. **[H]**

### 12.6 Deterministic CFI panic — DoS-only

The NULL-`pru_control` panic is recorded in §11.4: `AF_ROUTE`
(`0xffffffff82b0e280+0x30 = 0`) and `AF_UNIX SOCK_DGRAM`
(`0xffffffff8279bcc8+0x30 = 0`) fail the CFI check at `0x805fc916`–`0x805fc928`
and execute `ud2` in `cfi_check_fail` (`0x80658351`). Trigger:
`socket(AF_UNIX, SOCK_DGRAM, 0); ioctl(s, 0x20005000, 0);` (or any `0x50`/`0x93`
command, or an `AF_ROUTE` socket). **Use beyond crashing:** none for
exploitation — it is a reliable unprivileged panic/reboot primitive and a
build/CFI oracle, yields no memory corruption, no privilege gain and no data to
the caller, and is terminal (it cannot be a step in a chain). Do not fuzz it.


