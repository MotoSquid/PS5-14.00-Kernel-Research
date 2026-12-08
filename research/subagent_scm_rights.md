# SCM_RIGHTS reference leak (CVE-2019-5607) on PS5 14.00 — binary verification

**Author:** subagent (OpenCode)
**Target:** retail PS5 14.00, kernel image `dump/kernel_1400/kernel_1400.elf`
**Scope:** static verification of `unp_internalize()` / `SCM_RIGHTS` and the
SA-19:17 (`CVE-2019-5607`) reference-count leak; plus a non-destructive
hardware control test design.
**Status:** **the fix is present in 14.00. This lead is dead. Do not start the
2^32 grind.** Details and evidence below.

---

## 1. Verdict

The FreeBSD-SA-19:17 / CVE-2019-5607 fix **is present** in the 14.00 kernel.
`uipc_send()` contains an inlined `unp_internalize()`, and every error exit
after an `SCM_RIGHTS` control message has been internalized runs an inlined
`unp_internalize_cleanup_rights()` which walks the freshly-built internal
control chain and calls `unp_freerights()` on every `SOL_SOCKET`/`SCM_RIGHTS`
cmsg. `unp_freerights()` ends in `fdrop()` (`f_count--` at `struct file+0x28`).

So on 14.00 a failing `sendmsg()` leaks **zero** references. The
"base is 11.0 (1100122) therefore vulnerable" inference in
`research/kernel_landscape_1400.md` §3.2 is wrong for this image: Sony has
backported the 2019 fix (the `1100122` string is present, but so is the fix).
`research/ws5_dumps.md` line 872 ("Binary-verified on 14.10") is unsourced and
is contradicted by the 14.00 dump; see §12.

There is, however, a **different, still-present defect** in the same function:
an empty `SCM_RIGHTS` cmsg (`cmsg_len == 16`, zero fds) followed by any second
cmsg leaves the control-chain cursor NULL and the next cmsg write goes to
virtual address 0 → kernel panic. That is a DoS hazard, not a leak; see §7. Do
not send that shape to the console.

---

## 2. Method and address mapping

* Tool: `capstone 5.0.7` (Python), linear disassembly of the raw image.
* The ELF has no section header table and no symbols (`readelf -S` fails,
  `nm`: no symbols), so functions were identified by structure and by the
  `pr_usrreqs` dispatch tables.
* Address translation used throughout (given in the task and re-verified):

  ```
  file_offset = VA - 0xffffffff80210000 + 0x10000
  ```

  Example: `uipc_send` at `0xffffffff80b9bbb0` → file offset `0x99bbb0`, which
  begins `55 48 89 e5 41 57 41 56 41 55 41 54 53 48 81 ec …`
  (`push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx;
  sub rsp,0x88`), a normal prologue.
* Kernel base string: `"FreeBSD native OSS ABI\0"` at VA
  `0xffffffff827641ff`, followed by `"1100122\0"` at `0xffffffff82764217`.
  So the *base version* really is 11.0; the SCM_RIGHTS code is nevertheless the
  post-2019 (11.3+) code. Base version is not a reliable patch indicator here.

---

## 3. Reachability chain (verified end to end)

`uipc_send()` is the `pru_send` for all three AF_UNIX socket types. The chain:

| Object | Address | Evidence |
|---|---|---|
| `localdomain` (struct domain) | `0xffffffff8279bb80` | `dom_family == 1` (AF_UNIX), `dom_name` → `"local"` (`0xffffffff814d9e83`) |
| `localsw[0]` SOCK_STREAM protosw | `0xffffffff8279be80` | `pr_type == 1`, `pr_domain == 0xffffffff8279bb80` |
| `localsw[1]` SOCK_DGRAM | `0xffffffff8279bee0` | `pr_type == 2` |
| `localsw[2]` SOCK_SEQPACKET | `0xffffffff8279bf40` | `pr_type == 5` |
| end of array (dom_protoswNPROTOSW) | `0xffffffff8279bfa0` | 3 × 0x60 |
| `uipc_usrreqs_stream` (struct pr_usrreqs) | `0xffffffff8279bbf0` | referenced by protosw+0x58 |
| `pru_send` slot (pr_usrreqs+0x68) | `0xffffffff8279bc58` | `0xffffffff804736b0` |
| pru_send thunk | `0xffffffff804736b0` | `jmp 0xffffffff80b9bbb0` (bytes `e9 …`, then `int3` padding) |
| **`uipc_send`** | **`0xffffffff80b9bbb0`** | inlined `unp_internalize` below |

The dgram (`0xffffffff8279bcc8` + 0x68 = `0xffffffff8279bd30`) and seqpacket
(`0xffffffff8279bda0` + 0x68 = `0xffffffff8279be08`) tables contain the same
thunk, so all three socket types reach the same `uipc_send`.

Syscall side: `sys_sendmsg` is `0xffffffff8073ab10` (syscall 28,
`dump/sysent_1400.csv`). It copyins the 0x30-byte `struct msghdr` and calls
`sendit` at `0xffffffff8073a500`. `sendit` enforces the control-buffer window
verified in the task brief:

```
ffffffff8073a56f  mov      r13, qword ptr [rdx + 0x20]   ; msg_control
ffffffff8073a573  test     r13, r13
ffffffff8073a576  je       0xffffffff8073a6e6
ffffffff8073a57c  mov      r12d, dword ptr [rdx + 0x28]  ; msg_controllen
ffffffff8073a580  lea      eax, [r12 - 0x801]
ffffffff8073a588  cmp      eax, 0xfffff80b
ffffffff8073a58d  jb       0xffffffff8073aa94            ; EINVAL
...
ffffffff8073a5bb  mov      dword ptr [rax + 0x18], r12d  ; mbuf->m_len = controllen
```

Decoded: `sizeof(struct cmsghdr) <= msg_controllen <= MCLBYTES`, i.e.
**12 ≤ controllen ≤ 0x800 (2048)**. The control bytes are copied into a single
mbuf and `m_len` is set to the full controllen, which is what the
`unp_internalize` loop consumes as `clen`.

`socketpair(AF_UNIX=1, SOCK_STREAM=1, 0)` is syscall 135
(`0xffffffff8073a080`) and is confirmed working on hardware: return
`0x1cb00` → fds `8,9` (`research/hardware_results.md:82`). `sendmsg` is 28:
no privileges required, reachable from uid 1.

---

## 4. `unp_internalize()` inside `uipc_send` — annotated disassembly

`unp_internalize` is not a separate function in this build; it is inlined into
`uipc_send` over `0xffffffff80b9bc15 … 0xffffffff80b9c038`. The original
control mbuf is at `[rbp-0x80]`; the new internal chain head is the local
`[rbp-0x48]`; the running `controlp` cursor is `[rbp-0x30]`.

### 4.1 cmsg header validation

```
ffffffff80b9bc15  mov      eax, dword ptr [rdi + 0x18]   ; clen = control->m_len
ffffffff80b9bc18  mov      qword ptr [rbp - 0x48], 0     ; new chain head = NULL
ffffffff80b9bc20  mov      r13, qword ptr [rdi + 0x10]   ; cm = control->m_data
ffffffff80b9bc31  lea      r14, [rbp - 0x48]
ffffffff80b9bc44  mov      qword ptr [rbp - 0x30], r14   ; controlp = &head
ffffffff80b9bc4e  cmp      eax, 0xc                      ; clen >= sizeof(cmsghdr)=12
ffffffff80b9bc51  jb       0xffffffff80b9c207            ; -> out (cleanup)
ffffffff80b9bc57  cmp      dword ptr [r13 + 4], 0xffff   ; cmsg_level == SOL_SOCKET
ffffffff80b9bc5f  jne      0xffffffff80b9c207
ffffffff80b9bc65  mov      ecx, dword ptr [r13]          ; cmsg_len
ffffffff80b9bc69  cmp      ecx, 0x10                     ; cmsg_len >= CMSG_LEN(0)=16
ffffffff80b9bc6c  jb       0xffffffff80b9c207
ffffffff80b9bc72  mov      edi, eax
ffffffff80b9bc74  cmp      ecx, edi                      ; cmsg_len <= clen
ffffffff80b9bc76  ja       0xffffffff80b9c207
ffffffff80b9bc7c  mov      eax, dword ptr [r13 + 8]      ; cmsg_type
ffffffff80b9bc80  dec      eax
ffffffff80b9bc82  cmp      eax, 3                        ; type in 1..4 only
ffffffff80b9bc85  ja       0xffffffff80b9c207
ffffffff80b9bc8b  lea      rdx, [rip + 0xf67482]         ; jump table @ 0xffffffff81b03114
ffffffff80b9bc92  lea      r15d, [rcx - 0x10]            ; datalen = cmsg_len - 16
ffffffff80b9bc96  movsxd   rax, dword ptr [rdx + rax*4]
ffffffff80b9bc9a  add      rax, rdx
ffffffff80b9bc9d  jmp      rax
```

Jump table contents (verified at VA `0xffffffff81b03114`, file offset
`0x1903114`):

| `cmsg_type` | target | meaning |
|---|---|---|
| 1 | `0xffffffff80b9bc9f` | SCM_RIGHTS |
| 2 | `0xffffffff80b9bf88` | SCM_TIMESTAMP |
| 3 | `0xffffffff80b9be7e` | SCM_CREDS |
| 4 | `0xffffffff80b9bf47` | SCM_BINTIME |
| ≥5 | — | rejected with EINVAL above (`SCM_REALTIME`/`SCM_MONOTONIC` are not implemented in this build) |

Note `CMSG_LEN(0) = 16` in this build (`_ALIGNBYTES == 7`), not 12 — the
data pointer is `cm+0x10`.

### 4.2 SCM_RIGHTS: pass 1, validate only (no references taken)

```
ffffffff80b9bc9f  test     cl, 3                        ; cmsg_len % 4 == 0
ffffffff80b9bca2  jne      0xffffffff80b9c207
ffffffff80b9bca8  mov      r14, qword ptr [rbp - 0x30]  ; controlp
ffffffff80b9bcac  test     r15d, r15d                   ; datalen == 0 ?
ffffffff80b9bcaf  je       0xffffffff80b9bfcd           ; (empty cmsg: hazard, see §7)
ffffffff80b9bcb5  mov      rax, qword ptr [rbp - 0x40]  ; fdesc
ffffffff80b9bcb9  mov      qword ptr [rbp - 0x88], rdi
ffffffff80b9bcc0  mov      qword ptr [rbp - 0x70], r15
ffffffff80b9bcc4  shr      r15d, 2                      ; nfds = datalen / 4
ffffffff80b9bcc8  xor      esi, esi
ffffffff80b9bcca  xor      edx, edx
ffffffff80b9bccc  xor      ecx, ecx
ffffffff80b9bcce  lea      rdi, [rax + 0x40]
ffffffff80b9bcd2  call     0xffffffff80e75020            ; FILEDESC_SLOCK(fdesc)
ffffffff80b9bcd7  xor      eax, eax
ffffffff80b9bce0  movsxd   rcx, dword ptr [r13 + rax*4 + 0x10]  ; fdp[i]
ffffffff80b9bce5  mov      r14d, 9                       ; EBADF
ffffffff80b9bceb  test     rcx, rcx
ffffffff80b9bcee  js       0xffffffff80b9c1f7
ffffffff80b9bcf4  mov      rdx, qword ptr [rbp - 0x40]
ffffffff80b9bcf8  cmp      ecx, dword ptr [rdx + 0x28]   ; fd bound (fd_lastfile/nfiles)
ffffffff80b9bcfb  jg       0xffffffff80b9c1f7
ffffffff80b9bd01  mov      rdx, qword ptr [rdx]          ; fd_ofiles
ffffffff80b9bd04  lea      rcx, [rcx + rcx*2]
ffffffff80b9bd08  shl      rcx, 4                        ; fd * 0x30
ffffffff80b9bd0c  mov      rcx, qword ptr [rdx + rcx + 8] ; fde_file
ffffffff80b9bd11  test     rcx, rcx
ffffffff80b9bd14  je       0xffffffff80b9c1f7
ffffffff80b9bd1a  mov      rcx, qword ptr [rcx + 8]      ; fp->f_ops
ffffffff80b9bd1e  test     byte ptr [rcx + 0x78], 1      ; fo_flags & DFLAG_PASSABLE
ffffffff80b9bd22  je       0xffffffff80b9c1f1            ; EOPNOTSUPP
ffffffff80b9bd28  inc      rax
ffffffff80b9bd2b  cmp      r15d, eax
ffffffff80b9bd2e  jne      0xffffffff80b9bce0
```

This loop contains **no `fhold` and no calls other than the outer SLOCK**. It
only walks `fd_ofiles[fd]` (`+8` is `fde_file`, `struct filedesc` element size
`0x30`), dereferences `fp->f_ops` (`struct file+0x08`) and reads
`fileops+0x78 & DFLAG_PASSABLE`. All fds are validated before any reference is
taken. (This two-pass shape is already in the 11.0 source.)

### 4.3 Build the internal cmsg, then pass 2: take references

```
ffffffff80b9bd30  mov      rax, qword ptr [rbp - 0x70]  ; datalen (bytes)
ffffffff80b9bd34  mov      edx, 1
ffffffff80b9bd39  mov      ecx, 0xffff
ffffffff80b9bd3e  xor      edi, edi
ffffffff80b9bd40  lea      esi, [rax + rax]             ; 2*datalen = 8*nfds
ffffffff80b9bd43  call     0xffffffff80b2ee80            ; sbcreatecontrol(NULL, 8*nfds, SCM_RIGHTS, SOL_SOCKET)
ffffffff80b9bd48  mov      rcx, qword ptr [rbp - 0x30]
ffffffff80b9bd4c  mov      qword ptr [rcx], rax          ; *controlp = new mbuf  (chain link)
ffffffff80b9bd4f  test     rax, rax
ffffffff80b9bd52  je       0xffffffff80b9c73a            ; E2BIG
...
ffffffff80b9bd80  shl      rax, 4
ffffffff80b9bd84  lea      rdi, [rax + rax*2]            ; nfds * 0x30
ffffffff80b9bd88  call     0xffffffff80e314c0            ; malloc(..., M_FILECAPS, M_WAITOK)
...
ffffffff80b9bdd2  mov      rax, qword ptr [rbp - 0x40]   ; fdesc
ffffffff80b9bdd6  movsxd   rcx, dword ptr [r13 + r14*4 + 0x10] ; fdp[i]
ffffffff80b9bddb  mov      rbx, qword ptr [rbp - 0xa0]   ; internal cmsg m_data
ffffffff80b9bde2  mov      rax, qword ptr [rax]          ; fd_ofiles
ffffffff80b9bde5  lea      rcx, [rcx + rcx*2]
ffffffff80b9bde9  mov      qword ptr [rbx + r14*8 + 0x10], r15 ; fdep[i] = fdev (CMSG_DATA+i*8)
ffffffff80b9bdee  shl      rcx, 4
ffffffff80b9bdf2  mov      rdx, qword ptr [rax + rcx + 8] ; fp
ffffffff80b9bdf7  lea      rdi, [rax + rcx + 0x10]        ; &fd_ofiles[fd].fde_caps
ffffffff80b9bdfc  mov      qword ptr [r15], rdx           ; fdev->fde_file = fp
ffffffff80b9bdff  mov      edx, 1
...
ffffffff80b9be04  mov      rsi, qword ptr [rbx + r14*8 + 0x10]
ffffffff80b9be09  add      rsi, 8
ffffffff80b9be0d  call     0xffffffff80937bc0            ; filecaps_copy(src, fdev+8, 1)
ffffffff80b9be12  mov      rax, qword ptr [rbx + r14*8 + 0x10]
ffffffff80b9be17  mov      rdi, r12
ffffffff80b9be1a  xor      esi, esi
ffffffff80b9be1c  xor      edx, edx
ffffffff80b9be1e  mov      rbx, qword ptr [rax]           ; rbx = fp
ffffffff80b9be21  call     0xffffffff809e30f0             ; UNP_LINK_WLOCK()
ffffffff80b9be26  movzx    eax, word ptr [rbx + 0x20]     ; fp->f_type
ffffffff80b9be2a  cmp      eax, 0x12
ffffffff80b9be2d  ja       0xffffffff80b9bda0
ffffffff80b9be33  mov      ecx, 0x48004
ffffffff80b9be38  bt       ecx, eax                       ; is a unix socket?
ffffffff80b9be3b  jae      0xffffffff80b9bda0
ffffffff80b9be41  mov      rax, qword ptr [rbx]           ; so = fp->f_data
ffffffff80b9be44  test     rax, rax
ffffffff80b9be47  je       0xffffffff80b9bda0
ffffffff80b9be4d  mov      rcx, qword ptr [rax + 0x28]    ; so->so_proto
ffffffff80b9be51  lea      rdx, [rip + 0x1bffd28]         ; &localdomain
ffffffff80b9be58  cmp      qword ptr [rcx + 8], rdx       ; pr_domain == localdomain
ffffffff80b9be5c  jne      0xffffffff80b9bda0
ffffffff80b9be62  mov      rax, qword ptr [rax + 0x18]    ; so->so_pcb (unpcb)
ffffffff80b9be66  test     rax, rax
ffffffff80b9be69  je       0xffffffff80b9bda0
ffffffff80b9be6f  mov      qword ptr [rax + 0x18], rbx    ; unp->unp_file = fp
ffffffff80b9be73  inc      dword ptr [rax + 0xcc]         ; unp->unp_msgcount++
ffffffff80b9be79  jmp      0xffffffff80b9bda0
```

and the tail of the inlined `unp_internalize_fp()`:

```
ffffffff80b9bda0  lock add dword ptr [rbx + 0x28], 1     ; fhold(fp): fp->f_count++
ffffffff80b9bda5  lea      r12, [rip + 0x3248c94]         ; &unp_link_lock
ffffffff80b9bdac  xor      esi, esi
ffffffff80b9bdae  xor      edx, edx
ffffffff80b9bdb0  inc      dword ptr [rip + 0x3248c92]    ; unp_rights++  (@0xffffffff83de6a48)
ffffffff80b9bdb6  mov      rdi, r12
ffffffff80b9bdb9  call     0xffffffff809e38f0             ; UNP_LINK_WUNLOCK()
```

This is exactly source `unp_internalize_fp()`: `UNP_LINK_WLOCK(); if ((unp =
fptounp(fp))) { unp->unp_file = fp; unp->unp_msgcount++; } fhold(fp);
unp_rights++; UNP_LINK_WUNLOCK();`. The `bt`/`0x48004` test is the compiler's
form of the `f_type` filter inside `fptounp()` (it accepts file types 2, 15
and 18 before doing the `so_proto->pr_domain == &localdomain` check).

**No branch in this second loop can fail.** `filecaps_copy` is `void`,
`malloc(M_WAITOK)` cannot return NULL. So once the loop is entered, exactly
`nfds` references are taken and the only way out is loop completion.

### 4.4 `struct file.f_count` is at `+0x28`, 32-bit — confirmed

Three independent confirmations:

1. `fhold` in the code above: `lock add dword ptr [rbx + 0x28], 1`
   (`0xffffffff80b9bda0`), where `rbx == fp`.
2. `fdrop`, inline, at a caller of `_fdrop`:
   ```
   ffffffff8051aa48  mov      ecx, 0xffffffff
   ffffffff8051aa4d  lock xadd dword ptr [rax + 0x28], ecx   ; fetchadd(f_count,-1)
   ffffffff8051aa52  cmp      ecx, 1                          ; old value == 1 ?
   ffffffff8051aa55  jne      ...
   ffffffff8051aa63  call     0xffffffff80937700              ; _fdrop(fp, td)
   ```
3. `_fdrop` itself (`0xffffffff80937700`) starts with a 32-bit assertion:
   ```
   ffffffff8093770a  cmp      dword ptr [rdi + 0x28], 0
   ffffffff8093770e  mov      rbx, rdi
   ffffffff80937711  jne      0xffffffff809377cf              ; panic "f_count != 0"
   ```
   and on the zero path calls `f_ops->fo_close` via `[f_ops+0x38]`.

`dword` ⇒ `u_int` ⇒ **wrap at 2^32**. The neighbouring fields used above also
pin the rest of the layout: `f_data +0x00`, `f_ops +0x08`, `f_type +0x20`
(u16). This matches `research/subagent_netcontrol.md:176` and
`research/subagent_uaf_field_frees.md:151`.

---

## 5. The error paths and the cleanup — decisive evidence

### 5.1 Every `unp_internalize` error exit goes to `0xffffffff80b9c207`

Direct branches to the cleanup block, from the disassembly of
`0xffffffff80b9bbb0…0xffffffff80b9d0e0`:

| site | condition | errno |
|---|---|---|
| `0xffffffff80b9bc51` | `clen < 12` | EINVAL |
| `0xffffffff80b9bc5f` | `cmsg_level != SOL_SOCKET` | EINVAL |
| `0xffffffff80b9bc6c` | `cmsg_len < 16` | EINVAL |
| `0xffffffff80b9bc76` | `cmsg_len > clen` | EINVAL |
| `0xffffffff80b9bc85` | `cmsg_type` not 1..4 | EINVAL |
| `0xffffffff80b9bca2` | `SCM_RIGHTS cmsg_len % 4` | EINVAL |
| `0xffffffff80b9c1f7` | pass-1 fd invalid / not passable | EBADF / EOPNOTSUPP |
| `0xffffffff80b9c73a` | `sbcreatecontrol` E2BIG (`nfds > 254`) | E2BIG |
| `0xffffffff80b9c265` | `sbcreatecontrol` ENOBUFS | ENOBUFS |
| `0xffffffff80b9bc4e`-region, second and later cmsgs | same checks, re-entered from the loop tail | same |

The pass-1 errors (`0xffffffff80b9c1f1` sets `r14d=0x2d`, `0xffffffff80b9c1f7`
starts the `FILEDESC_SUNLOCK` sequence `call 0xffffffff80e75fb0`) fall through
into the same block. So do the E2BIG path at `0xffffffff80b9c73a` (`mov r14d,
7; jmp 0xffffffff80b9c1f7`).

### 5.2 The cleanup block (`0xffffffff80b9c207`) — this is the SA-19:17 fix

```
ffffffff80b9c207  mov      rax, qword ptr [rbp - 0x48]   ; *initial_controlp (new chain head)
ffffffff80b9c20b  mov      r15, rax
ffffffff80b9c20e  test     rax, rax
ffffffff80b9c211  je       0xffffffff80b9c24e
ffffffff80b9c213  mov      rbx, r15
ffffffff80b9c216  jmp      0xffffffff80b9c228
ffffffff80b9c220  mov      rbx, qword ptr [rbx]          ; m = m->m_next
ffffffff80b9c223  test     rbx, rbx
ffffffff80b9c226  je       0xffffffff80b9c24e
ffffffff80b9c228  mov      rdi, qword ptr [rbx + 0x10]   ; cm = mtod(m, struct cmsghdr *)
ffffffff80b9c22c  cmp      dword ptr [rdi + 4], 0xffff    ; cmsg_level == SOL_SOCKET
ffffffff80b9c233  jne      0xffffffff80b9c220
ffffffff80b9c235  cmp      dword ptr [rdi + 8], 1         ; cmsg_type == SCM_RIGHTS
ffffffff80b9c239  jne      0xffffffff80b9c220
ffffffff80b9c23b  mov      esi, dword ptr [rdi]           ; cmsg_len
ffffffff80b9c23d  add      rdi, 0x10                      ; data = CMSG_DATA(cm)
ffffffff80b9c241  add      esi, -0x10
ffffffff80b9c244  shr      esi, 3                         ; nfds = (cmsg_len-16)/8
ffffffff80b9c247  call     0xffffffff80b9aab0             ; unp_freerights(data, nfds)
ffffffff80b9c24c  jmp      0xffffffff80b9c220
ffffffff80b9c24e  mov      rdi, qword ptr [rbp - 0x80]   ; original control mbuf
ffffffff80b9c252  call     0xffffffff80633280             ; m_freem(original)
ffffffff80b9c257  mov      rdi, r15
ffffffff80b9c25a  jmp      0xffffffff80b9c702             ; return error
```

This is precisely the upstream fix:

```c
out:
	if (error != 0 && initial_controlp != NULL)
		unp_internalize_cleanup_rights(*initial_controlp);
	m_freem(control);
	return (error);
```

with `unp_internalize_cleanup_rights()` inlined. Three things to note:

* The divisor is **3 (`>>3`)**, not 2: the internal `SCM_RIGHTS` cmsg stores an
  array of 8-byte `struct filedescent *` pointers (`sbcreatecontrol(...,
  nfds*8, ...)`), so the count is correct. A half-fix with `/4` would have been
  a separate bug; it is not present.
* The chain head is read from `[rbp-0x48]`, the *new* internal chain, and the
  first internal mbuf is linked at `0xffffffff80b9bd4c` **before** the fhold
  loop, so everything that was fhold'ed is reachable from the head.
* This block is reached from all error exits in §5.1, including errors raised
  by a cmsg *after* a completed `SCM_RIGHTS` cmsg (the loop tail re-enters the
  parser at `0xffffffff80b9bc44`).

### 5.3 `unp_freerights` really drops the reference

`0xffffffff80b9aab0`:

```
ffffffff80b9aab0  push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx
ffffffff80b9aabe  mov      rbx, rdi                    ; fdep
ffffffff80b9aac1  test     esi, esi
ffffffff80b9aac3  jle      0xffffffff80b9abe8          ; fdcount <= 0 -> return
...
ffffffff80b9ab08  mov      rdi, qword ptr [rbx + r12*8] ; fdep[i]
ffffffff80b9ab0c  mov      r15, qword ptr [rdi]         ; fp = fdep[i]->fde_file (+0)
ffffffff80b9ab0f  add      rdi, 8                       ; &fdep[i]->fde_caps (+8)
ffffffff80b9ab13  call     0xffffffff80937b70           ; filecaps_free()
ffffffff80b9ab18  mov      rdi, r14
ffffffff80b9ab1b  xor      esi, esi
ffffffff80b9ab1d  xor      edx, edx
ffffffff80b9ab1f  call     0xffffffff809e30f0           ; UNP_LINK_WLOCK()
ffffffff80b9ab24  movzx    eax, word ptr [r15 + 0x20]   ; fp->f_type   (fptounp inline)
...
ffffffff80b9aae0  dec      dword ptr [rip + 0x3249f62]  ; unp_rights--
ffffffff80b9aae6  mov      rdi, r14
ffffffff80b9aae9  xor      esi, esi
ffffffff80b9aaeb  xor      edx, edx
ffffffff80b9aaed  call     0xffffffff809e38f0           ; UNP_LINK_WUNLOCK()
ffffffff80b9aaf2  mov      rdi, r15                     ; fp
ffffffff80b9aaf5  xor      esi, esi                     ; td = NULL
ffffffff80b9aaf7  call     0xffffffff80939c60           ; closef(fp, NULL)  (unp_discard tail)
ffffffff80b9aafc  inc      r12
ffffffff80b9aaff  cmp      r13, r12
ffffffff80b9ab02  je       0xffffffff80b9abe8
```

`closef` (`0xffffffff80939c60`) with `td == NULL` takes the fast path at
`0xffffffff80939e15`, which is the inline `fdrop`:

```
ffffffff80939e15  mov      ecx, 0xffffffff
ffffffff80939e1a  lock xadd dword ptr [r14 + 0x28], ecx  ; fp->f_count--
ffffffff80939e20  xor      eax, eax
ffffffff80939e22  cmp      ecx, 1
ffffffff80939e25  jne      0xffffffff80939e32
ffffffff80939e27  mov      rdi, r14
ffffffff80939e2a  mov      rsi, rbx
ffffffff80939e2d  call     0xffffffff80937700           ; _fdrop(fp, td)
```

So each internalized fd gets `f_count--` and, on zero, a full `_fdrop`
(`fo_close`, zone free). **The reference is not leaked.**

### 5.4 The other error path: `uipc_send` after a *successful* internalize

`unp_internalize()` returning 0 is not the only way to reach `m_freem()` on the
internal chain. On a later `uipc_send` error the code runs the equivalent of
`if (control != NULL && error != 0) unp_dispose(control);`, which is inlined at
`0xffffffff80b9c670`:

```
ffffffff80b9c615  mov      rdi, qword ptr [rbp - 0x48]  ; control
ffffffff80b9c619  mov      r14, qword ptr [rbp - 0x30]  ; error
ffffffff80b9c61d  test     rdi, rdi
ffffffff80b9c620  sete     al
ffffffff80b9c623  test     r14d, r14d
ffffffff80b9c626  sete     cl
ffffffff80b9c629  or       cl, al
ffffffff80b9c62b  jne      0xffffffff80b9c702           ; skip if control==NULL || error==0
...
ffffffff80b9c679  cmp      byte ptr [r13 + 0x1c], 0xe    ; mbuf type MT_CONTROL
ffffffff80b9c67e  jne      0xffffffff80b9c670
ffffffff80b9c684  mov      r14d, dword ptr [r13 + 0x18]  ; m_len
ffffffff80b9c6ac  cmp      dword ptr [r15 + 4], 0xffff   ; SOL_SOCKET
ffffffff80b9c6bb  jne      0xffffffff80b9c6cc
ffffffff80b9c6bd  mov      esi, r12d
ffffffff80b9c6c0  lea      rdi, [r15 + 0x10]
ffffffff80b9c6c4  shr      esi, 3
ffffffff80b9c6c7  call     0xffffffff80b9aab0           ; unp_freerights()
```

So both the internalize-failure path and the post-internalize send-failure
path release the references.

### 5.5 Conclusion of §5

Three independent properties, all verified in the binary:

1. all fds are validated before any `fhold` (pass 1 has no refcount op);
2. the only `fhold` loop cannot fail;
3. every error exit after a completed `SCM_RIGHTS` cmsg walks the internal
   chain and `fdrop`s every entry.

There is no `f_count` leak, no sub-2^32 leak, and therefore no path to the
counter wrap by this route on 14.00.

---

## 6. Why the "base 11.0" argument fails

The task brief (and `research/kernel_landscape_1400.md` §3.2) reasons:
"1100122 predates the 2019 fix, therefore vulnerable". That inference is not
valid:

* The `1100122` string is a *compatibility/ABI* number in this image, not a
  promise that no post-11.0 security fix was merged. Sony ships a heavily
  patched 11.0 base in 2026.
* The binary contains the *post-fix* `unp_internalize` (the `out:` cleanup in
  §5.2), which is the exact delta introduced by SA-19:17 in 11.3.
* This is not the first place the image departs from stock 11.0: the same
  function rejects `cmsg_len` 12..15 (a later hardening), and `struct domain`
  carries an extra `dom_destroy` field before `dom_externalize`
  (`0xffffffff8279bb80+0x18 == 0`), i.e. a newer `struct domain` layout than
  stock 11.0.

So "binary-verified on 14.10" in `research/ws5_dumps.md` has to be treated as
an unsourced claim. It cannot be reconciled with the 14.00 dump unless 14.10
*reverted* the fix (implausible) or the 14.10 verification looked at the wrong
thing (e.g. searched for a `unp_internalize_cleanup_rights` symbol, which does
not exist here because the function is inlined, and concluded "missing").

---

## 7. The defect that *is* present: empty `SCM_RIGHTS` + second cmsg → NULL write

This is a separate bug (a missing `if (*controlp != NULL)` guard, fixed
upstream in 12.1), and it is live in this image. It is a **panic hazard, not a
leak** — flag it so nobody triggers it by accident.

At the loop tail:

```
ffffffff80b9bfcd  mov      ecx, r15d                    ; datalen
ffffffff80b9bfd0  movabs   rax, 0x1fffffff8
ffffffff80b9bfda  add      rcx, 7
ffffffff80b9bfde  and      rcx, rax                     ; CMSG_ALIGN(datalen)
ffffffff80b9bfe1  mov      eax, edi                     ; clen
ffffffff80b9bfe3  lea      rdx, [rcx + 0x10]            ; CMSG_SPACE(datalen)
ffffffff80b9bfe7  sub      eax, edx
ffffffff80b9bfe9  cmp      rdx, rdi
ffffffff80b9bff5  cmovae   eax, edx
ffffffff80b9bff8  jae      0xffffffff80b9c033           ; loop done
ffffffff80b9bffa  mov      r14, qword ptr [r14]         ; controlp = &(*controlp)->m_next  (UNGUARDED)
ffffffff80b9bffd  lea      r13, [r13 + rcx + 0x10]
```

If the first cmsg is `SCM_RIGHTS` with `cmsg_len == 16` (zero fds), the
`je 0xffffffff80b9bfcd` at `0xffffffff80b9bcaf` skips the allocation entirely,
so `*controlp` is still NULL. The unguarded tail then sets `controlp = NULL`.
On the next cmsg, every store goes through `r14 == NULL`:

* `SCM_RIGHTS`: `mov qword ptr [rcx], rax` at `0xffffffff80b9bd4c`
* `SCM_TIMESTAMP`: `mov qword ptr [r14], rax` at `0xffffffff80b9bfab`
* `SCM_CREDS`: `mov qword ptr [r14], rax` at `0xffffffff80b9bea2`
* `SCM_BINTIME`: `mov qword ptr [r14], rax` at `0xffffffff80b9bf67`

→ supervisor write to VA 0. On retail, page 0 is not mapped (prior work:
`map_at_zero` is a zero-initialised BSS variable at
`0xffffffff83b5b758`), so the fault is unrecoverable → **kernel panic**.

Exact conditions:

* `msg_controllen >= 32` (the empty RIGHTS cmsg is 16 bytes and must be
  followed by at least one more cmsg);
* cmsg #1: `cmsg_len = 16`, `cmsg_level = 0xffff`, `cmsg_type = 1`, no fd data;
* cmsg #2: any otherwise-valid cmsg of type 1..4.

A lone empty RIGHTS cmsg (`msg_controllen == 16`) is harmless: the tail's
`cmp rdx,rdi; jae` exits the loop (`0x10 >= 0x10`).

**Do not put this shape in any probe.** If the goal is "0 fds", omit the
`SCM_RIGHTS` cmsg entirely, or make it a valid non-zero length.

---

## 8. Counterfactual: leak per call if the cleanup were absent

This section is included for completeness and to document the primitive's
arithmetic. **It does not apply to 14.00: leak per call = 0 (verified).**

### 8.1 Which failure shapes leak, and how many

| shape | refs leaked (unpatched) | why |
|---|---|---|
| **bad cmsg after a completed RIGHTS cmsg** (e.g. type 5) | all fds in all completed RIGHTS cmsgs — up to **500** | `out:` frees the mbufs without `unp_freerights` |
| **second RIGHTS cmsg too big** (`nfds > 254`) | fds from earlier cmsgs only — up to 254 | `sbcreatecontrol` E2BIG happens before that cmsg's fhold loop |
| **too many fds overall** (`msg_controllen > 0x800`) | **0** | rejected in `sendit` before `unp_internalize` |
| **`RLIMIT_NOFILE` exceeded** | **0** | not consulted on the send side at all; the only caps are `msg_controllen ≤ 2048` and `sbcreatecontrol(...) ≤ MCLBYTES`. `RLIMIT_NOFILE`/`fdallocn` matters on the **receive** side (`unp_externalize`), which does not take send-side refs |
| **invalid fd mid-array** | **0** | pass 1 validates every fd *before* any `fhold` (§4.2). The brief's assumption that a mid-array bad fd leaks the earlier refs is true for pre-11.0 layouts but not for this two-pass code |
| **bad cmsg first** (no RIGHTS processed yet) | 0 | error before any fhold |

So the maximum leak is not "a few hundred per call because of one cmsg" but
**500 per call**, using two maximal RIGHTS cmsgs plus a 16-byte poison cmsg:

```
cmsg1: len 1032 (254 fds)  -> sbcreatecontrol(8*254 = 2032 bytes)  [fhold x254]
cmsg2: len 1000 (246 fds)  -> sbcreatecontrol(8*246 = 1968 bytes)  [fhold x246]
cmsg3: len   16 (type 5)   -> EINVAL at the header/type check       [error]
total controllen = 2048 = MCLBYTES
```

Per-cmsg limits: `sbcreatecontrol` requires `8*nfds + 12 <= 2048` → `nfds <=
254`; the user-visible cmsg space is `16 + align8(4*nfds)`, which is why 254
and 246 fit exactly in 2048 with a 16-byte trailer.

Repeating the same fd number in the array is allowed (no duplicate check), so
all 500 refs can land on one `struct file`.

### 8.2 Calls to wrap 2^32

To turn the leak into a UAF you need a *second legitimate reference* to the
same `struct file` (`dup(fd)` → `f_count == 2`), then accumulate leaks until
the 32-bit counter reads 1 again, then `close()` one of the two fds so
`fdrop`'s `fetchadd(-1) == 1` releases the file while the other fd still
points at it.

Needed increments: `2^32 - 1 = 4,294,967,295`.
At 500 refs/call: `ceil((2^32-1)/500) = 8,589,935` calls (the last call is
tuned down by 205 refs to land exactly on 1).

---

## 9. Cheap, non-destructive control test (TCP port oracle)

Use this to **falsify** the static conclusion on hardware. Expected result on
14.00: **port is free → no leak**. A positive result (EADDRINUSE) would mean
the static analysis is wrong and the lead should be re-opened.

It is safe: one iteration, no loop, no empty-RIGHTS cmsg, at most one socket
left alive if the leak were real (until reboot).

### 9.1 Oracle

A `struct file` reference held by a leaked `fhold` keeps the socket open after
the last user fd is closed (close drops one ref, not the leaked one). A TCP
socket that was `bind()`ed but never `connect()`ed or `listen()`ed holds its
`inpcb`/port until `soo_close()`; `soo_close()` only runs when `f_count` hits
0. So:

* leaked ref → closing every fd leaves the port bound → a new `bind(P)`
  returns `EADDRINUSE` (errno 48);
* no leak → `bind(P)` returns 0.

`SO_REUSEADDR` is irrelevant here and should be left off (default); an
unconnected bound socket does not enter TIME_WAIT, so the port is immediately
reusable.

### 9.2 Sequence

1. **Port selection.** `socket(AF_INET, SOCK_STREAM, 0)` → `S`;
   `bind(S, 127.0.0.1:0)`; `getsockname(S)` → port `P`; `close(S)`.
2. **Baseline.** `socket()` → `B`; `bind(B, 127.0.0.1:P)` must return 0
   (proves `P` is reusable in this sandbox); `close(B)`.
3. **Control (no fd).** `socketpair(AF_UNIX, SOCK_STREAM, 0)` → `sv`.
   Send a control buffer containing only an invalid cmsg (`cmsg_len=16`,
   `level=0xffff`, `type=5`). `sendmsg` → `-1/EINVAL`. Close both `sv` ends.
   `socket()` → `C`; `bind(C, 127.0.0.1:P)` must return 0 on *any* kernel
   (no RIGHTS cmsg was processed, so no ref could have been taken).
4. **Test.** `socket()` → `S2`; `bind(S2, 127.0.0.1:P)`.
   Build 40 bytes of control:

   | off | size | value | meaning |
   |---|---|---|---|
   | 0 | 4 | 20 | cmsg #1 `cmsg_len` = CMSG_LEN(4) |
   | 4 | 4 | `0xffff` | `cmsg_level` = SOL_SOCKET |
   | 8 | 4 | 1 | `cmsg_type` = SCM_RIGHTS |
   | 12 | 4 | 0 | padding (CMSG_SPACE(4) = 24) |
   | 16 | 4 | `S2` | the fd |
   | 24 | 4 | 16 | cmsg #2 `cmsg_len` (CMSG_LEN(0)) |
   | 28 | 4 | `0xffff` | SOL_SOCKET |
   | 32 | 4 | 5 | invalid type → EINVAL |
   | 36 | 4 | 0 | padding (controllen = 40) |

   `sendmsg(sv[0], &msghdr, 0)` → `-1/EINVAL`; the RIGHTS cmsg is internalized
   (one `fhold` on `S2`) and then the type-5 cmsg fails. On 14.00 the cleanup
   drops the ref. Then `close(S2); close(sv[0]); close(sv[1]);`
5. **Oracle.** `socket()` → `R`; `bind(R, 127.0.0.1:P)`.
   * `0` → the port was released → **no leak** (expected on 14.00);
   * `-1/EADDRINUSE(48)` → **leak confirmed**, contradicting §5;
   * anything else → inconclusive (report errno).
   `close(R)`.

A stronger, still cheap variant is to put ~16 copies of `S2` in cmsg #1
(`cmsg_len 80`, controllen 100): if the leak exists the signal is 16 refs
instead of 1, but the oracle is identical. Do not go to 500 for a yes/no.

### 9.3 Interpretation caveats

* `EINVAL` alone does not prove the control path was parsed. Step 3 plus the
  optional fd-passing gate (§11.2) cover that. If step 4 returns EOPNOTSUPP,
  EBADF or EMSGSIZE instead of EINVAL, the message never reached the
  SCM_RIGHTS path and the test is inconclusive.
* The port oracle requires that the leaked fd be a TCP socket (the leak is on
  the `struct file`, not the inpcb, but the inpcb lifetime follows the file).
  Do not use a UNIX socket for the oracle; its lifetime is also tied to the
  peer/`unp_msgcount`, which complicates the result.
* If `bind()` in step 1 fails (sandbox network restrictions), the probe is
  inconclusive; fall back to `socketpair` and the optional fd-passing gate.

---

## 10. Faster wrap and exploitability (counterfactual — moot on 14.00)

* **More refs/call:** capped at ~500 by `msg_controllen <= 2048` and
  `sbcreatecontrol <= MCLBYTES`. There is no way to make one `fhold` add more
  than 1.
* **Threads:** `thr_new` (455) works, but each `fhold` takes the global
  `unp_link` write lock (`0xffffffff83de6a40`), so the fhold loops from
  different threads serialize. Threads can overlap the copyin/validation and
  the epilogue; expect ~2-4x aggregate on 4-8 cores, not linear scaling. All
  threads must leak onto the *same* fd/file to grow one counter.
* **Smaller counter:** none. `f_count` is a 32-bit `u_int`; `unp_msgcount`
  (unpcb+0xcc) and the global `unp_rights` are also 32-bit but do not control
  the free.
* **Cost estimate:** 8.59M calls. At ~50 µs/call (2 KB copyin + 500
  lock/fhold/unlock iterations) that is ~7 minutes single-threaded; at
  200 µs/call ~29 minutes; at 1 ms/call ~2.4 hours. This is in the same range
  as the P2JB `cr_ref` overflow (~50 min). Feasible — which is exactly why the
  patch matters.
* **Turning it into a UAF (first exploitation step, if unpatched):**
  1. `dup(fd)` → `f_count = 2`;
  2. leak `2^32 - 1` refs onto that file → `f_count = 1`;
  3. `close(fd2)` → `fetchadd(-1)` returns 1 → `_fdrop()` → `fo_close`
     (`soo_close`) and the `struct file` is returned to its zone, while
     `fd1`'s `filedesc` entry still points at it;
  4. reclaim the `file` zone with a controlled object (another `socket()`,
     `open()`, `kqueue()`, etc.) and use `fd1` with any syscall that does
     `fget` → `fhold` on freed memory then calls through `f_ops`
     (`[fp+0x08]`; e.g. `fo_ioctl` at `+0x18`, `fo_close` at `+0x38`).
  The natural first target is a type confusion: reclaim with a file whose
  `f_type`/`f_data` shape differs from the dangling fd's expected type, so a
  legitimate operation on `fd1` interprets attacker-influenced memory. This
  is textbook, but it is **not available on 14.00** because step 2 leaks 0.

---

## 11. Probe design: `payload.probe199.js`

**Not written to disk.** The task says to stop if the cleanup is present, and
the working rules restrict writes to `research/`. The complete design is below
so it can be dropped in unchanged if someone still wants the hardware
falsification run. Probe numbers up to `payload.probe197.js` already exist, so
`payload.probe199.js` is free.

Use `native_syscall()` in `poc_prepare()` (synchronous, like
`payload.probe178.js`), `stage_view` for memory reads, one beacon, and
`POC_ROUNDS = 1`. Do **not** use `PROBE_OUTPUTS` (that machinery is for
arbitrary kernel reads, not needed here) and do not loop.

### 11.1 Constants

```
socketpair = 135   sendmsg = 28   recvmsg = 27   close = 6
socket = 97        bind = 104     getsockname = 32
AF_UNIX = 1        AF_INET = 2    SOCK_STREAM = 1
SOL_SOCKET = 0xffff   SCM_RIGHTS = 1
EINVAL = 22   EBADF = 9   EOPNOTSUPP = 45   EADDRINUSE = 48
```

### 11.2 Optional gate (recommended, ~25 lines)

Send a *valid* `SCM_RIGHTS` cmsg carrying one end of a second `socketpair`
over `sv[0]`; `recvmsg(sv[1], ...)` into a 64-byte control buffer; check that
`msg_controllen`/the cmsg is `SCM_RIGHTS` with one fd, and that the received
fd is usable (`getsockname`/`fstat`). Close everything. This proves the
sandbox does not strip control messages, so an `EINVAL` in the test is the
kernel's, not the harness's. If the gate fails, the whole probe is
inconclusive by construction.

### 11.3 `poc_prepare()` sketch

```js
// payload.probe199.js — SCM_RIGHTS f_count leak: non-destructive control probe.
// Expected on 14.00: NO leak (cleanup present). EADDRINUSE would mean the
// static analysis in research/subagent_scm_rights.md is wrong.
const P199_SOCKETPAIR = 135, P199_SOCKET = 97, P199_BIND = 104,
      P199_GETSOCKNAME = 32, P199_SENDMSG = 28, P199_CLOSE = 6;
const P199_AF_UNIX = 1, P199_AF_INET = 2, P199_SOCK_STREAM = 1;
const P199_SOL_SOCKET = 0xffff, P199_SCM_RIGHTS = 1;

function p199_u8(a)  { return stage_view.getUint8(a - native_context.stage.backing); }
function p199_u32(a) { return stage_view.getUint32(a - native_context.stage.backing, true); }
function p199_errno() {
  const p = Number(native_call(Number(native_context.targets.errno_fn), [], RESULT_OFF));
  return stage_view.getInt32(p - native_context.stage.backing, true);
}
function p199_zero(n) { const p = malloc(n); for (let i = 0; i < n; i++) write8(p + i, 0); return p; }
function p199_sin(port) {              /* struct sockaddr_in, 16 bytes */
  const a = p199_zero(16);
  write8(a + 0, 16); write8(a + 1, P199_AF_INET);
  write8(a + 2, (port >> 8) & 0xff); write8(a + 3, port & 0xff);  /* htons */
  write8(a + 4, 127); write8(a + 7, 1);                           /* 127.0.0.1 */
  return a;
}
function p199_msg(ctl, ctllen) {       /* struct msghdr, 0x30 bytes */
  const data = p199_zero(1), iov = p199_zero(16);
  write64(iov + 0, data); write64(iov + 8, 1);
  const m = p199_zero(0x30);
  write64(m + 0x00, 0);          /* msg_name      */
  write32(m + 0x08, 0);          /* msg_namelen   */
  write64(m + 0x10, iov);        /* msg_iov       */
  write32(m + 0x18, 1);          /* msg_iovlen    */
  write64(m + 0x20, ctl);        /* msg_control   */
  write32(m + 0x28, ctllen);     /* msg_controllen*/
  write32(m + 0x2c, 0);          /* msg_flags     */
  return m;
}

function poc_prepare() {
  const sys = (id, args) => Number(native_syscall(id, args));
  try {
    /* 1. pick a free port on 127.0.0.1 */
    const S = sys(P199_SOCKET, [P199_AF_INET, P199_SOCK_STREAM, 0]);
    if (!(S >= 0)) return beacon('SCM199_ERR', 'socket=' + p199_errno());
    if (sys(P199_BIND, [S, p199_sin(0), 16]) !== 0)
      return beacon('SCM199_ERR', 'bind0=' + p199_errno());
    const out = p199_zero(16), lenp = p199_zero(4);
    write32(lenp, 16);
    if (sys(P199_GETSOCKNAME, [S, out, lenp]) !== 0)
      return beacon('SCM199_ERR', 'getsockname=' + p199_errno());
    const port = (p199_u8(out + 2) << 8) | p199_u8(out + 3);
    sys(P199_CLOSE, [S]);

    /* 2. baseline: the port must be reusable */
    const B = sys(P199_SOCKET, [P199_AF_INET, P199_SOCK_STREAM, 0]);
    const base = sys(P199_BIND, [B, p199_sin(port), 16]);
    const baseErr = p199_errno();
    sys(P199_CLOSE, [B]);

    /* 3. control: failing sendmsg with NO rights cmsg */
    const sv = p199_zero(8);
    if (sys(P199_SOCKETPAIR, [P199_AF_UNIX, P199_SOCK_STREAM, 0, sv]) !== 0)
      return beacon('SCM199_ERR', 'socketpair=' + p199_errno());
    const a = p199_u32(sv), b = p199_u32(sv + 4);
    const bad = p199_zero(16);
    write32(bad + 0, 16); write32(bad + 4, P199_SOL_SOCKET); write32(bad + 8, 5);
    const ctl0 = sys(P199_SENDMSG, [a, p199_msg(bad, 16), 0]);
    const ctl0Err = p199_errno();
    sys(P199_CLOSE, [a]); sys(P199_CLOSE, [b]);
    const C = sys(P199_SOCKET, [P199_AF_INET, P199_SOCK_STREAM, 0]);
    const ctlBind = sys(P199_BIND, [C, p199_sin(port), 16]);
    const ctlBindErr = p199_errno();
    sys(P199_CLOSE, [C]);

    /* 4. test: valid RIGHTS(fd=S2) followed by an invalid type-5 cmsg */
    const sv2 = p199_zero(8);
    if (sys(P199_SOCKETPAIR, [P199_AF_UNIX, P199_SOCK_STREAM, 0, sv2]) !== 0)
      return beacon('SCM199_ERR', 'socketpair2=' + p199_errno());
    const a2 = p199_u32(sv2), b2 = p199_u32(sv2 + 4);
    const S2 = sys(P199_SOCKET, [P199_AF_INET, P199_SOCK_STREAM, 0]);
    if (sys(P199_BIND, [S2, p199_sin(port), 16]) !== 0)
      return beacon('SCM199_ERR', 'bind-test=' + p199_errno());
    const ctl = p199_zero(40);
    write32(ctl +  0, 20); write32(ctl +  4, P199_SOL_SOCKET);
    write32(ctl +  8, P199_SCM_RIGHTS); write32(ctl + 16, S2);
    write32(ctl + 24, 16); write32(ctl + 28, P199_SOL_SOCKET);
    write32(ctl + 32, 5);
    const sr = sys(P199_SENDMSG, [a2, p199_msg(ctl, 40), 0]);
    const sErr = p199_errno();
    sys(P199_CLOSE, [S2]); sys(P199_CLOSE, [a2]); sys(P199_CLOSE, [b2]);

    /* 5. oracle */
    const R = sys(P199_SOCKET, [P199_AF_INET, P199_SOCK_STREAM, 0]);
    const rb = sys(P199_BIND, [R, p199_sin(port), 16]);
    const rbErr = p199_errno();
    sys(P199_CLOSE, [R]);

    beacon('SCM199', 'port=' + port +
      ' base=' + base + '/' + baseErr +
      ' ctl_send=' + ctl0 + '/' + ctl0Err + ' ctl_bind=' + ctlBind + '/' + ctlBindErr +
      ' send=' + sr + '/' + sErr +
      ' rebind=' + rb + '/' + rbErr +
      ' verdict=' + (rb === 0 ? 'NOLEAK' : (rbErr === 48 ? 'LEAK' : 'INCONCLUSIVE')));
  } catch (e) {
    beacon('SCM199_ERR', String((e && e.message) || e).slice(0, 120));
  }
}

function poc_run() {
  return [{ rax: SYSCALL.getpid, address: native_context.targets.syscall_wrapper, args: [] }];
}
globalThis.POC_ROUNDS = 1;
```

### 11.4 Expected output

```
SCM199 port=NNNNN base=0/0 ctl_send=-1/22 ctl_bind=0/0 send=-1/22 rebind=0/0 verdict=NOLEAK
```

Any of these is a red flag:

* `base=-1` → the port was not free to begin with; re-run on a cold boot.
* `ctl_send != -1/22` → the control path was not reached as designed;
  inconclusive.
* `send` not `-1/22` → same.
* `ctl_bind != 0` → the harness/port state is inconsistent.
* `rebind=-1/48` → leak; stop and re-audit §5.
* `rebind=-1/<anything else>` → inconclusive.

### 11.5 Safety rules for this probe

* Never send a `SCM_RIGHTS` cmsg with `cmsg_len == 16` followed by a second
  cmsg (kernel NULL write → panic, §7).
* Keep `msg_controllen <= 2048` and `cmsg_len >= 16`.
* One iteration only; no `POC_ROUNDS > 1` grind.
* Use `AF_INET`/`SOCK_STREAM` for the oracle, not a UNIX socket.
* If the leak is confirmed, expect one socket to remain bound to `P` until
  reboot; do not reuse `P` in later probes.

---

## 12. Corrections to the repository's notes

1. `research/kernel_landscape_1400.md` §3.2 and the summary table row for
   CVE-2019-5607 should be changed from "Probably not [patched]" to
   **"Patched (backported SA-19:17) — binary-verified in
   `dump/kernel_1400/kernel_1400.elf`"**, with the `0x80b9c207` cleanup as the
   citation.
2. `research/ws5_dumps.md:872` ("Binary-verified on 14.10") should be marked
   unverified/withdrawn, or re-checked against a 14.10 dump with the same
   method (look for the cleanup walk, not for a symbol).
3. `research/subagent_kqueue_scm.md` §5.3 already reached the right conclusion
   for 14.00; this report independently confirms it at instruction level and
   adds the `unp_freerights → closef → fdrop` evidence and the file offsets.
4. Add the empty-`SCM_RIGHTS` NULL-write hazard (§7) to the probe safety
   checklist: it is a one-syscall panic on 14.00, and the obvious naive "test
   the leak with zero fds" message triggers it.

---

## Appendix A — evidence index

`off = VA - 0xffffffff80210000 + 0x10000`

| what | VA | off |
|---|---|---|
| `uipc_send` entry | `0xffffffff80b9bbb0` | `0x99bbb0` |
| inlined `unp_internalize` start | `0xffffffff80b9bc15` | `0x99bc15` |
| cmsg header validation | `0xffffffff80b9bc4e` | `0x99bc4e` |
| cmsg type jump table | `0xffffffff81b03114` | `0x1903114` |
| SCM_RIGHTS case | `0xffffffff80b9bc9f` | `0x99bc9f` |
| pass-1 fd validation loop | `0xffffffff80b9bce0` | `0x99bce0` |
| `sbcreatecontrol` | `0xffffffff80b2ee80` | `0x92ee80` |
| internal `malloc(M_FILECAPS)` | `0xffffffff80e314c0` | `0xc314c0` |
| pass-2 fill/fhold loop | `0xffffffff80b9bdd2` | `0x99bdd2` |
| `fhold` (`f_count++`) | `0xffffffff80b9bda0` | `0x99bda0` |
| `unp_rights++` | `0xffffffff80b9bdb0` | `0x99bdb0` |
| **`unp_internalize_cleanup_rights` (inlined)** | **`0xffffffff80b9c207`** | **`0x99c207`** |
| `unp_freerights` | `0xffffffff80b9aab0` | `0x99aab0` |
| `unp_dispose` (inlined in `uipc_send`) | `0xffffffff80b9c670` | `0x99c670` |
| `m_freem` | `0xffffffff80633280` | `0x433280` |
| `closef(fp, td)` | `0xffffffff80939c60` | `0x739c60` |
| inline `fdrop` in `closef` | `0xffffffff80939e15` | `0x739e15` |
| `_fdrop` | `0xffffffff80937700` | `0x737700` |
| `sendit` | `0xffffffff8073a500` | `0x53a500` |
| `sys_sendmsg` (28) | `0xffffffff8073ab10` | `0x53ab10` |
| `sys_socketpair` (135) | `0xffffffff8073a080` | `0x53a080` |
| `localdomain` | `0xffffffff8279bb80` | `0x259bb80` |
| `localsw[]` SOCK_STREAM / DGRAM / SEQPACKET | `0xffffffff8279be80` / `…bee0` / `…bf40` | `0x259be80` |
| `pr_usrreqs` (stream) | `0xffffffff8279bbf0` | `0x259bbf0` |
| `pru_send` slot (stream) | `0xffffffff8279bc58` | `0x259bc58` |
| `pru_send` thunk | `0xffffffff804736b0` | `0x2736b0` |

## Appendix B — constants and offsets used

```
struct file:        f_data +0x00   f_ops +0x08   f_type +0x20 (u16)   f_count +0x28 (u32)
struct fileops:     fo_ioctl +0x18   fo_close +0x38   fo_flags +0x78   (DFLAG_PASSABLE = 0x01)
struct filedesc:    fd_ofiles +0x00   bound field +0x28   fd_sx/lock +0x40
filedesc entry:     0x30 bytes; fde_file +0x08; fde_caps +0x10
internal fdep:      0x30 bytes; fde_file +0x00; fde_caps +0x08
struct mbuf:        m_next +0x00   m_data +0x10   m_len +0x18   m_type +0x1c
struct msghdr:      0x30 bytes: name +0x00, namelen +0x08, iov +0x10, iovlen +0x18,
                    control +0x20, controllen +0x28, flags +0x2c
cmsghdr:            cmsg_len +0x00, cmsg_level +0x04, cmsg_type +0x08, data +0x10
CMSG_LEN(0) = 16;   CMSG_SPACE(n) = 16 + align8(n)
control window:     12 <= msg_controllen <= 0x800
SCM_RIGHTS:         8*nfds + 12 <= MCLBYTES -> nfds <= 254
```

## Appendix C — reproducing

```sh
python3 - <<'EOF'
from capstone import *
BASE=0xffffffff80210000; FOFF=0x10000
d=open('dump/kernel_1400/kernel_1400.elf','rb').read()
md=Cs(CS_ARCH_X86, CS_MODE_64)
va=0xffffffff80b9c207
for i in md.disasm(d[va-BASE+FOFF:va-BASE+FOFF+0x60], va):
    print(f"{i.address:016x}  {i.mnemonic:8s} {i.op_str}")
EOF
```
