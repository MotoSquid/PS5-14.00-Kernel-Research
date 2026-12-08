# PS5 14.00 Kernel Landscape — Candidate Vulnerability Report

**Target:** PS5 firmware 14.00 (`26.06-14.00.00`, shipped 2026-09-16), sandboxed
WebContent process, arbitrary native syscalls already available from a userland
UAF/ROP chain.
**Date of research:** 2026-11-29.
**Status:** research only. No exploit code written, no files outside this report
touched, nothing committed or published.

---

## 0. Evidence rules

- **Confirmed (local):** read out of the 14.00 kernel image in `dump/kernel.elf`,
  the extracted syscall table `dump/sysent_1400.csv`, or prior local probes.
- **Confirmed (upstream):** present verbatim in `releng/11.4` source, or stated
  in a FreeBSD security advisory.
- **Hypothesis:** inference from Sony's 11.x lineage; explicitly labelled.
- Absence of a *fix* in the 14.00 image cannot be proven by string search. The
  patch-status column therefore answers "was the upstream fix published before
  or after 14.00 shipped, and is Sony known to merge that class of fix?"
- Firmware dates: 14.00 = 2026-09-16, 14.10 = 2026-10-01, 14.20 = 2026-10-21
  (aio generation-ID fix), 14.22 = 2026-11-02.

### 0.1 The most important structural finding

Sony froze on a FreeBSD 11.0-era kernel (`__FreeBSD_version 1100122`) and
cherry-picks upstream security fixes. The local evidence says the cherry-pick
horizon for 14.00 is **roughly mid-2026**:

- CVE-2026-49412 (`IPV6_MSFILTER`, fixed upstream 2026-06-09) is confirmed
  patched on this 14.00 console by the operator. That is a *June* fix inside a
  *September* build.
- CVE-2026-3038 (rtsock, fixed 2026-02-24) is reported "maybe patched" on 14.00
  by the PS5 wiki, consistent with the same merge window.
- By contrast, **every FreeBSD advisory published after 14.00 shipped
  (2026-09-29 and 2026-11-17) is presumed absent**, unless the buggy code is
  not in Sony's tree at all.

So the productive question is not "which 2026 CVE is loudest" but **"which
post-September-2026 FreeBSD fix touches code that (a) exists in 11.4 and (b)
survived into Sony's 14.00 build?"** The November 17 2026 advisory batch is the
single richest source, because it contains several fixes to 20-year-old code.

### 0.2 What 14.00 actually contains (local syscall-table facts)

From `dump/sysent_1400.csv` (extracted from `dump/kernel.elf`):

| Surface | Syscall(s) | 14.00 status |
|---|---:|---|
| `sendfile` | 393 | present, 629-byte handler |
| `socket` / `socketpair` | 97 / 135 | present, previously confirmed |
| `sendmsg` / `recvmsg` | 28 / 27 | present |
| `sendto` / `recvfrom` | 133 / 29 | present |
| `setsockopt` / `getsockopt` | 105 / 118 | present |
| `kqueue` / `kevent` | 362 / 363 | present |
| `kqueueex` (Sony) | 141 | present, 877-byte handler |
| AIO family (Sony) | 661–670 | present, distinct handlers |
| `open` / `openat` | 5 / 499 | present |
| `truncate` / `ftruncate` | 479 / 480 | present |
| `_umtx_op` | 454 | present |
| `thr_new` / `thr_kill2` | 455 / 481 | present |
| `cap_enter` / `cap_rights_limit` | 516 / 678 | present (Capsicum compiled in) |
| `shm_open` (POSIX shm) | 482 | present |
| SysV `semget`/`semop`/`__semctl` | 221 / 222 / 510 | **single 10-byte stub** |
| SysV `msgctl`/`shmctl` | 511 / 512 | same stub |
| `pdfork` | — | **absent** (509 is `obs_{`; only `pdkill`/`pdgetpid` remain) |
| freebsd32 / Linuxulator | — | **absent** (no `freebsd32_*`, no `linux_*`) |
| POSIX mqueue | — | absent |

The SysV result matters: all eight native SysV IPC entries
(`semsys`, `msgsys`, `shmsys`, `semget`, `semop`, `__semctl`, `msgctl`,
`shmctl`) resolve to the same 10-byte function at `0xffffffff80b0b180`.
The image also contains **no `sysvsem` implementation strings** (no
`"semop - can't undo undos"`, no `semakptr` diagnostics). Conclusion:
**SysV IPC is stubbed/disabled on PS5**, and the two 2026 SysV semaphore CVEs
are not reachable — even though the 11.4 source is vulnerable. This is a
concrete, cheap-to-confirm elimination, not a guess.

Similarly, the absence of `pdfork` removes the process-descriptor path in
CVE-2026-45251 (poll/select fd UAF), and the absence of `freebsd32` removes
CVE-2026-101321 entirely.

---

## 1. PS5 kernel exploit / CVE timeline, 9.00 → 14.00

All of these are public and documented; none of them is new work by this
project. "Patched" means the vendor fix listed on psdevwiki.

| Firmware range | Name / bug | Subsystem | Patched | Notes |
|---|---|---|---|---|
| 3.00–4.51 | CVE-2020-7457, `IPV6_2292PKTOPTIONS` UAF | netinet6 sockopt | 5.00 | The classic Specter/sleirsgoevy chain |
| ≤ 7.61 | CVE-2024-43102, `umtx_shm_unref_reg_locked` refcount UAF | `_umtx_op` op 25 | 8.00 | FreeBSD-SA-24:14; full arb R/W on PS5 |
| ≤ 10.01 | `aio_multi_delete()` double free ("Lapse") | Sony AIO | 10.20 | Missing write lock on the `rem_ids != 1` path |
| ≤ 10.40 | `sys_fsc2h_ctrl` kernel-stack free | Sony FSC2H | 11.00 (maybe 10.60) | TheFloW; stack pointer freed as heap |
| 7.00–12.00 | `sys_netcontrol` double `fdrop` ("Poopsploit"/NetCtrl) | Sony netevent | 12.02 | FD-number comparison bug; double fdrop → UAF |
| ≤ 12.70 | `sys_kqueueex` `cr_ref` leak ("P2JB"/Patience) | Sony kqueue | 13.00 | `copyinstr` error path omits `crfree()`; 2^32 overflow |
| 5.00–13.60 | `aio_multi_wait` decrement-by-one UAF + `get_aio_debug_request_info` leak ("Relapse") | Sony AIO | 14.00 | `mode = 0` waiter race; leak defeats KASLR |
| ?–13.60 | rtsock `RTM_GET` kernel-stack info leak | rtsock | maybe 14.00 | Inspired by CVE-2026-3038; used to replace AIO leak |
| ≤ 13.40 | exFAT integer overflow (exFAThax v2) | exFAT | ? | DoS-class, not a chain |
| ≤ 13.60 | BD-J `getFileDescriptor` missing check | BD-J (userland) | 14.00 | zecoxao diff 13.60→14.00, 2026-09-18 |
| 14.00–14.10 | "Prolapse", `aio_multi_delete` re-lookup double free | Sony AIO | 14.20 | Announced 2026-10-24, **confirmed non-working on PS5** 2026-11-04: the freed AIO object cannot be made to corrupt memory on PS5 |
| 14.10 | Gezine private kernel exploit | unknown | not public | Demoed debug settings; no writeup, no bug ID |
| 14.00 | Hypervisor NPT mapping bug | hypervisor | 14.10 | Sonic_Iso: root-0 NPT no longer maps hypervisor memory from 14.10 |

**Net result:** 9.00 through 13.60 all have at least one public kernel path
(Lapse, Poopsploit/NetCtrl, P2JB, or Relapse). 14.00 has **none public**, the
best candidate (Prolapse) is dead on PS5 hardware, and the only confirmed
remaining 14.00 advantage is a hypervisor bug that is useless without a kernel
bug.

### 1.1 The 14.20 AIO fix, in detail

zecoxao's diff analysis (relayed by ixbt/BiteYourConsole, 2026-10-24/25):
14.20 adds a generation-ID recheck and slot validation after `aio_multi_delete`
drops and reacquires the object lock. That closes the "free a slot, reallocate
it, then free the replacement's sub-objects" primitive used by Lapse and
proposed for Prolapse. This is *after* 14.00, so it does not help us; it only
tells us Sony is actively hardening the AIO path.

---

## 2. Master candidate table

"Reachable" = can be driven from the WebContent sandbox using syscalls already
known to work (sockets, open, mmap) without a second exploit.
"Patched on 14.00?" = best assessment for this exact 14.00 build.

| # | CVE / issue | Subsystem | Reachable? | Patched on 14.00? | Confidence | Source |
|---|---|---|---:|---|---|---|
| 1 | **CVE-2026-127748** — `tcp_pulloutofband()` writes into non-writable mbuf; sendfile page-cache corruption | TCP / sendfile | **Yes** (loopback TCP + `sendfile`) | **No** (fix 2026-11-17) | **High** | [SA-26:93](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:93.tcp.asc) |
| 2 | **CVE-2019-5607** — SCM_RIGHTS `f_count` leak on sendmsg error, wraps to UAF | unix sockets | **Yes** (`socketpair` 135, `sendmsg` 28) | **Probably not** (2019 fix; Sony base 11.0; pattern reported binary-verified on 14.10) | **Medium-High** | [SA-19:17](https://www.freebsd.org/security/advisories/FreeBSD-SA-19:17.fd.asc) |
| 3 | **CVE-2026-127746** — `open(O_CREAT\|O_DIRECTORY)` skips VFS permission checks | VFS | **Yes** (`open` 5) | **No** (fix 2026-11-17) | **High** (11.4 logic confirmed) | [SA-26:92](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:92.vfs.asc) |
| 4 | **CVE-2026-127745** — fdescfs lacks access checks; `truncate("/dev/fd/N")` on read-only fd | fdescfs | **Conditional** (`/dev/fd` mounted) | **No** (fix 2026-11-17) | **High code / Medium reach** | [SA-26:91](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:91.fdescfs.asc) |
| 5 | **CVE-2026-3038** — rtsock `RTM_GET` 127-byte stack overflow / kernel-pointer leak | rtsock | **Yes** (`socket(AF_ROUTE, SOCK_RAW)`) | **Probably yes** on 14.00; PS5 leak variant "maybe 14.00" | **Medium** | [SA-26:05](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:05.route.asc) |
| 6 | **CVE-2026-49412** — `IPV6_MSFILTER` lock-drop UAF | netinet6 sockopt | Yes | **Yes — confirmed by operator** | **Confirmed** | [SA-26:29](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:29.ip6_multicast.asc) |
| 7 | CVE-2026-58098 — `semop` 15-bit sequence wrap, heap OOB | SysV sem | **No** — syscall stubbed | n/a (stub) | **High** | [SA-26:64](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:64.sysvsem.asc) |
| 8 | CVE-2026-58087 — `semctl GETALL/SETALL` 15-bit wrap, heap OOB | SysV sem | **No** — syscall stubbed | n/a (stub) | **High** | [SA-26:54](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:54.sysvsem.asc) |
| 9 | CVE-2026-45251 — poll/select UAF when fd closed while blocked | file/procdesc | No — `pdfork` removed | Likely yes (May 2026) | **Medium-High** | [SA-26:19](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:19.file.asc) |
| 10 | CVE-2026-49415 — execve SUID TOCTOU via procfs | execve/procfs | No — no SUID/procfs | Likely yes (Jun 2026) | **Medium** | [SA-26:39](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:39.execve.asc) |
| 11 | CVE-2026-127749 — tmpfs fails to clear setgid | tmpfs | Conditional | 11.4 already clears SGID | **Low** | [SA-26:94](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:94.tmpfs.asc) |
| 12 | CVE-2026-127751 — unix `shutdown(2)`/`listen(2)` race | unix | No — 15.1-only code | n/a | **High** | [SA-26:83](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:83.unix.asc) |
| 13 | CVE-2026-101320 / -127750 — kqueue timer UAF, CPONFORK | kqueue | No — 14/15 mechanisms | n/a | **High** | [SA-26:85](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:85.kqueue.asc) |
| 14 | CVE-2026-49422 — TCP RACK sockopt UAF | tcp_rack | No — RACK not in 11.4 | n/a | **High** | [SA-26:43](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:43.tcp.asc) |
| 15 | CVE-2026-127740 — `SO_SPLICE` timeout UAF | socket | No — `SO_SPLICE` is 14+ | n/a | **High** | [SA-26:87](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:87.socket.asc) |
| 16 | CVE-2026-127744 — largepage prefault | vm/posixshm | No — `shm_create_largepage` is 14+ | n/a | **High** | [SA-26:90](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:90.vm.asc) |
| 17 | CVE-2026-58090 — unix SOCK_STREAM control-mbuf UAF | unix | No — 15.0+ only | n/a | **High** | [SA-26:57](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:57.unix.asc) |
| 18 | CVE-2026-101321 — compat32 `recvmsg(MSG_PEEK)` corruption | freebsd32 | No — no freebsd32 | n/a | **High** | [SA-26:86](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:86.freebsd32.asc) |
| 19 | CVE-2024-43102 — `umtx_shm` refcount UAF | umtx | No — patched since 8.00 | **Yes** | **High** | [SA-24:14](https://www.freebsd.org/security/advisories/FreeBSD-SA-24:14.umtx.asc) |

### 2.1 Why rows 12–18 are screened out

This is the "wrong question" filter. Most of the loud 2026 FreeBSD CVEs touch
subsystems that simply do not exist in a FreeBSD 11.0-derived kernel:

- `SO_SPLICE` (SA-26:87), `kqueuex`/`KQUEUE_CPONFORK` (SA-26:85 part 2),
  `shm_create_largepage` (SA-26:90), `netlink` (SA-26:77), WireGuard
  (SA-26:52), KTLS, and the RACK/BBR TCP stacks are all post-11.4 features.
- The unix-socket `shutdown` overlay (SA-26:83) and the SOCK_STREAM control-mbuf
  UAF (SA-26:57) are 15.x rewrites; 11.4's `unp_*` code is different.
- `freebsd32` and Linuxulator are absent from the 14.00 syscall table, so
  CVE-2026-101321 and the Linuxulator CVEs cannot be reached.
- SysV IPC is stubbed (see §0.2), so the two semaphore CVEs are dead even though
  the 11.4 source contains the vulnerable 15-bit sequence checks.

Conversely, rows 1–4 are exactly the opposite: **fixes to ancient code that
Sony almost certainly did not merge in time.**

---

## 3. Deep dives on the top five

### 3.1 CVE-2026-127748 — TCP urgent data mutates the sendfile page cache

**Advisory:** FreeBSD-SA-26:93.tcp, announced 2026-11-17, CVE-2026-127748.
**Impact (upstream wording):** "An unprivileged local user can exploit this to
modify the cached contents of files they are only permitted to read, and
thereby obtain superuser privileges."

**Mechanism.** `tcp_pulloutofband()` removes the urgent byte from a received
segment by shifting the rest of the mbuf left in place:

```c
char *cp = mtod(m, caddr_t) + cnt;
tp->t_iobc = *cp;
bcopy(cp + 1, cp, m->m_len - cnt - 1);   /* no M_WRITABLE check */
m->m_len--;
```

On FreeBSD 11.4 the function is byte-for-byte this shape
(`sys/netinet/tcp_input.c:3488`), and it has no writability test. When the
sender is on the same host and uses `sendfile(2)`, 11.4's `kern_sendfile.c`
attaches `sf_buf` mappings of the file's page-cache pages directly to mbufs
(`sendfile_sf_buf_free`, `sf_buf_page`). On loopback those mbufs are delivered
to the receiver without a copy. The `bcopy` therefore writes through the
`sf_buf` KVA into the page cache — i.e. into a file the caller only had read
permission for.

**Why 14.00 is exposed.** The fix is 2026-11-17, two months after 14.00 shipped,
and the code it patches is decades old. Sony's 14.00 merge horizon (mid-2026,
§0.1) cannot include it. `sendfile` (syscall 393) and
`tcp_pulloutofband` are both present in the local 14.00 image.

**Trigger shape (research level).**
- `s1 = socket(AF_INET=2, SOCK_STREAM=1, 0)` (97), `bind` (104) to
  `127.0.0.1:<port>`, `listen` (106).
- `s2 = socket(...)`, `connect` (98), `accept` (30).
- Sender: `sendfile(393, file_fd, s2, 0, N, NULL, &sbytes, 0)` with a
  **partial-page** N (e.g. 1000), then `send(s2, "A", 1, MSG_OOB=0x1)`, then
  `send(s2, filler, 100, 0)`. The urgent byte must end up *inside* the
  sf_buf-backed mbuf, with normal bytes after it in the same mbuf; a page-sized
  sendfile leaves the OOB byte at the mbuf boundary and the `bcopy` length is 0.
- Receiver: `recv(s1, buf, ..., MSG_OOB)` consumes the urgent byte.
- Verify: re-open the source file read-only and compare the region at offset N
  with the expected contents. Page cache is coherent, so a userland `read()`
  sees the corruption. No kernel R/W and no crash are needed for a positive.

**Operational note.** Test only on a scratch file inside the app sandbox that
you own and have `chmod 0444`'d. Do not point this at `/system` or `app0`
payloads until the primitive is proven.

**Blockers.** Sandbox may block `sendfile` or loopback `connect`; both are
cheap to probe. Backing the file with a tmpfs page is fine — the target is the
page cache, not the disk.

**Secondary use.** The same in-place write can target a root-executed,
read-only file (a daemon library or config) to get code execution in a
privileged process, which is a credible sandbox escape even without a
`ucred` patch.

---

### 3.2 CVE-2019-5607 — SCM_RIGHTS reference-count leak

**Advisory:** FreeBSD-SA-19:17.fd, announced 2019-07-24, CVE-2019-5607.
**Impact:** "A local user can exploit the bug to gain root privileges or escape
from a jail."

**Mechanism.** In `unp_internalize()`, `sendmsg(2)` on a unix socket with
`SCM_RIGHTS` acquires a reference on every file descriptor in the control
message. If a later step fails (bad cmsg, too many fds, etc.), the error path
frees the control mbufs but does **not** release the references. The 2019 fix
adds `unp_internalize_cleanup_rights()`. `struct file.f_count` is a 32-bit
`u_int`, so enough leaked references wrap it and free the `struct file` while
fd-table entries still point at it.

**Why 14.00 may be exposed.** Sony's base is 11.0 (`1100122`), which predates
the 11.3-p1 fix. There is no evidence Sony merged this 2019 fix; the local
`research/ws5_dumps.md` records the vulnerable pattern as **binary-verified on
14.10**. The fix is old enough that it would not appear in any 2026 advisory
batch Sony is tracking.

**Reachability.** `socketpair(AF_UNIX=1, SOCK_STREAM=1, 0)` (135) is already
confirmed working from the sandbox. `sendmsg` is syscall 28; `SCM_RIGHTS` is
`SOL_SOCKET=0xffff`, `SCM_RIGHTS=0x01`. No privileges required.

**Trigger shape.** Build one `sendmsg` whose control buffer has several valid
`SCM_RIGHTS` entries and then a malformed cmsg, or exceeds `RLIMIT_NOFILE`, so
that some rights are internalized before the error. Each such call leaks N
references. At a few hundred fds per call, 2^32 increments is millions of
calls — heavy but in the same order as P2JB's 50-minute `cr_ref` overflow, and
it can be parallelised.

**Cheap positive without a wrap.** Bind a TCP socket to `127.0.0.1:P`, leak a
reference to it via a failing `sendmsg`, then close every user-space fd for it
and try to `bind` `P` again. If the leak happened, the socket is still alive
and the bind returns `EADDRINUSE`; if it was freed, the bind succeeds. Repeat
with `SO_REUSEADDR` off. This gives a non-destructive yes/no on the primitive
before committing to the 2^32 grind.

**Blockers.** The sandbox could filter `sendmsg` control messages or forbid
fd passing. Confirm by sending a pipe fd over `socketpair` and receiving it
first.

---

### 3.3 CVE-2026-127746 — `open(O_CREAT|O_DIRECTORY)` permission bypass

**Advisory:** FreeBSD-SA-26:92.vfs, announced 2026-11-17, CVE-2026-127746.
**Impact:** list directories you cannot read and traverse directories you
cannot search, subject only to the permissions of the files and ancestors.

**Mechanism (confirmed in 11.4).** `vn_open_cred()` sends
`O_CREAT|O_DIRECTORY` down the `LOOKUP` path because its `CREATE` branch only
matches `(fmode & (O_CREAT|O_DIRECTORY)) == O_CREAT`
(`sys/kern/vfs_vnops.c:207`). It never creates anything, but `fmode` still has
`O_CREAT`, and `vn_open_vnode()` gates the whole `VOP_ACCESS` block on
`if ((fmode & O_CREAT) == 0)`. A directory opened this way skips `VREAD`/`VEXEC`
checks. The 2026 fix makes the check aware that nothing was created.

**Why 14.00 is exposed.** Fix published 2026-11-17; the logic above is 11.4
(effectively unchanged since 4.x). Sony's merge window cannot include it.

**Trigger shape.** `open(path, O_RDONLY | O_CREAT(0x200) | O_DIRECTORY(0x20000))`
on a directory with mode `0000` that you own, versus the same call without
`O_CREAT`. A success/failure difference is the signal. In the sandbox this is a
**path-confinement probe**: if Sony's sandbox enforces a path allow-list above
VFS, the call may still fail with `EPERM`; if it only relies on UNIX
permissions, this opens `/system`, `/app0`, and other trees for reading.

**Value.** Not a kernel R/W bug by itself, but it is a cheap sandbox-escape
enabler and a way to read files (configs, seeds, libraries) that the WebContent
sandbox is supposed to hide. It pairs well with any of the memory-corruption
candidates.

---

### 3.4 CVE-2026-127745 — fdescfs truncates through read-only descriptors

**Advisory:** FreeBSD-SA-26:91.fdescfs, announced 2026-11-17, CVE-2026-127745.
**Impact:** truncate or extend any file you can open for reading, including
root-owned system files. DoS or LPE.

**Mechanism (confirmed in 11.4).** `sys/fs/fdescfs/fdesc_vnops.c` sets
`.vop_access = VOP_NULL` and does not verify that the underlying descriptor is
open for writing before `fdesc_setattr()` changes the size. `truncate(2)` on
`/dev/fd/N` therefore succeeds even when `N` is `O_RDONLY`.

**Why 14.00 is exposed.** Fix is 2026-11-17. The 11.4 vnode ops table is
exactly the vulnerable shape. `fdescfs` is compiled into the 14.00 image
(strings present), but whether it is **mounted** is the gating question.

**Reachability.** Check `stat("/dev/fd/0")` or `open("/dev/fd/0", O_RDONLY)`.
If `/dev/fd` exists, the primitive is:
`fd = open(victim, O_RDONLY); truncate("/dev/fd/<fd>", 0);`
Paths are relative to the fdescfs mount, which is a fixed kernel namespace, so
sandbox path policy may not cover it.

**Operational note.** This is destructive by nature. Prove it on a scratch
file first (`truncate` it to a smaller size, verify size changed), not on a
system file. A successful truncate of a read-only system library is an
immediate DoS; a successful extend is a heap/disk corruption primitive.

---

### 3.5 CVE-2026-3038 and the PS5 rtsock info leak

**Advisory:** FreeBSD-SA-26:05.route, announced 2026-02-24, CVE-2026-3038.
**Impact:** unprivileged `RTM_GET` request triggers a 127-byte stack overflow
in `rtsock_msg_buffer()`; the canary turns it into a panic, but the same bug is
a kernel-pointer leak if the overflow is used to disclose stack data.

**Status on PS5.** The upstream fix is February 2026, inside Sony's likely
merge window, and psdevwiki marks the PS5 variant "maybe since 14.00". Third
party 14.10 probing reports route replies sanitised. So the direct CVE is
probably closed.

**Why it still matters.** The PS5-specific *information leak* variant
(`?1.00?–13.60`) was used by Nathan Fargo to replace Relapse's dead
`get_aio_debug_request_info()` leak, and reimplemented by ufm42 on 2026-11-17.
If any part survived into 14.00, it is the cheapest KASLR defeat available and
would make every other candidate usable. It is also the best regression test
for "did Sony backport the rtsock fix".

**Trigger shape.** `socket(AF_ROUTE=17, SOCK_RAW=3, 0)` (97), then
`send`/`sendto` (4/133) an `RTM_GET` (3) `rt_msghdr` whose `rtm_addrs` bits
select address slots containing a crafted `sockaddr` with an out-of-range
`sa_len`; `recvfrom` (29) the reply and scan for `0xffffffff8xxxxxxx` kernel
pointers or stack canary-shaped data. FreeBSD 11.4's `rtsock_msg_buffer()`
computes `dlen = SA_SIZE(sa)` and copies without validating `sa_len`
(`sys/net/rtsock.c:1188`), so the primitive's precondition exists; whether the
reply path on 14.00 reaches it is the open question.

**Risk.** A malformed request can panic the kernel. Run it last in a session,
on a cold boot, and never combine it with a heap-shaping run.

---

## 4. Sony-specific surface (the real 14.00 differentiator)

The upstream bugs above are the best *known* candidates, but Sony's own code is
where a 14.00-only bug is most likely to live, because it has no upstream audit
coverage and Sony keeps changing it.

### 4.1 What Sony keeps old

Confirmed old code present in 14.00 (strings/source shape): `tcp_pulloutofband`,
`sendfile`/`sf_buf`, `rtsock_msg_buffer`, `in6_mcast` filter handling, fdescfs,
tmpfs, `vn_open_cred`, `unp_internalize`, Capsicum, `devfs`.

These are all pre-2019 designs. Sony patches specific CVEs but does not
refactor them.

### 4.2 What Sony changed

- **Syscall table surgery.** SysV IPC moved to 510–512 and stubbed; `pdfork`
  removed; Sony calls added at 500+ (`osem_*` 549–555, `aio_*` 661–670,
  `blockpool_*` 653–657/671, `dynlib_*` 656/659/660/672, `jitshm_*` 533–534,
  `virtual_query_all` 674, `get_page_table_stats` 671).
- **`kqueueex` (141).** A Sony kqueue variant that holds a `ucred` reference.
  P2JB abused a missing `crfree()` on the `copyinstr` error path; patched in
  13.00. The handler is still 877 bytes and still has name/fd/cred ownership
  logic — the highest-value place to look for a *new* refcount bug, because a
  single missed `crfree`/`fdrop` is a complete primitive.
- **AIO family.** `aio_multi_delete` (662), `aio_multi_wait` (663),
  `aio_multi_poll` (664), `aio_multi_cancel` (666), `aio_submit` (661),
  `aio_submit_cmd` (669), `aio_get_data` (665), `aio_init` (670). Relapse and
  Prolapse both lived here; Sony has now added generation-ID checks to the
  delete path. `aio_multi_poll`, `aio_get_data`, and `aio_submit_cmd` have not
  been publicly torn down.
- **`netcontrol` (99).** The Poopsploit double-`fdrop` was fixed in 12.02, but
  the netevent/socket bookkeeping (`0x20000003` set, `0x20000007` clear) is
  still a hand-rolled fd-ownership protocol. Any other command that stores a
  `struct file *` and later drops it on an error path is a candidate.
- **`osem_*` (549–555).** Sony's own semaphore object; used as a ROP target in
  the Relapse writeup. Not audited publicly.

### 4.3 Where 14.00 deviates from FreeBSD 11.4

| Area | FreeBSD 11.4 | PS5 14.00 |
|---|---|---|
| SysV IPC | implemented | stubbed/disabled |
| Process descriptors | `pdfork` family | removed (only pdkill/pdgetpid) |
| 32-bit compat | `freebsd32` | absent |
| Linuxulator | present | absent |
| AIO | POSIX `aio_*` only | Sony `aio_multi_*` object model |
| kqueue | `kqueue`/`kevent` | + `kqueueex` with `ucred` |
| Sockets | standard | + `socketex` 113, `netcontrol` 99, `netgetiflist` 125 |
| Memory | standard | + `jitshm_*`, `blockpool_*`, `reserve_2mb_page` |
| Capsicum | present | present, but sandbox is a Sony layer (`is_in_sandbox`) |

**Implication:** FreeBSD advisories are useful only where Sony did **not**
replace the subsystem. The four upstream candidates in §3 are exactly in
untouched code. The Sony-specific surfaces are better hunted by black-box
error-path probing than by CVE matching.

---

## 5. Recommended next probes, ranked

All probes are read-only unless stated. One probe per cold boot; record the raw
return value and, where possible, the errno through the full libkernel wrapper
(the raw `lk_close+7` stub discards errno).

### P1 — Confirm `sendfile` + loopback TCP + `MSG_OOB` (CVE-2026-127748)

- `socket(2,1,0)` = 97; `bind` 104; `listen` 106; `connect` 98; `accept` 30.
- `sendfile(393, fd, s, 0, 1000, NULL, &sbytes, 0)`.
- `send(s, "A", 1, 0x1)` then `send(s, filler, 100, 0)`.
- `recv(s, buf, 1, 0x1)`.
- **Positive signal:** the source file's bytes at offset 1000 changed when
  re-read through a fresh `open`; or the receiver's normal data is shifted.
- **Why first:** it is the only candidate that is a *deterministic write* to a
  file's page cache, needs no race, no KASLR leak, and no second bug. Even a
  partial primitive is immediately useful for code-signing bypass.

### P2 — Confirm SCM_RIGHTS fd passing, then the leak (CVE-2019-5607)

- `socketpair(1,1,0)` = 135 (confirmed working).
- Send a pipe fd with `sendmsg(28)` + `SCM_RIGHTS`; receive it with `recvmsg(27)`.
- Then the leak test: bind a TCP socket to `127.0.0.1:P`, send a deliberately
  failing `SCM_RIGHTS` message, `close` all fds, retry `bind(P)`.
- **Positive signal:** `EADDRINUSE` after close ⇒ the `struct file` survived ⇒
  a reference leaked. A clean `bind` ⇒ either patched or the message failed
  before any reference was taken.
- **Why second:** the detection is non-destructive and does not need the 2^32
  wrap. If the leak is present, the full primitive is a known 2019 technique.

### P3 — `open(O_CREAT|O_DIRECTORY)` permission bypass (CVE-2026-127746)

- `mkdir("/tmp/<rand>", 0000)` (or a sandbox-owned dir), then
  `open(dir, O_RDONLY|0x200|0x20000)` (5) vs `open(dir, O_RDONLY|0x20000)`.
- **Positive signal:** the `O_CREAT` variant succeeds and `getdents` works while
  the plain variant returns `EACCES`.
- **Why third:** zero risk, and a success immediately widens sandbox
  visibility. If Sony's path policy blocks it, this also tells us the sandbox
  is not pure-VFS and changes how we interpret P4/P5.

### P4 — fdescfs presence and truncate behaviour (CVE-2026-127745)

- `open("/dev/fd/0", O_RDONLY)`; `fstat` 189 to confirm the fdescfs mount.
- On a scratch file: `fd = open(scratch, O_RDONLY); truncate("/dev/fd/<fd>", 0)`.
- **Positive signal:** `st_size` becomes 0 although the fd was read-only.
- **Why fourth:** high impact but destructive and mount-dependent. Prove it on
  a scratch file only. If `/dev/fd` is absent, drop this lane permanently.

### P5 — rtsock regression / KASLR leak (CVE-2026-3038 variant)

- `socket(17, 3, 0)` = 97; `send` (4) an `RTM_GET` (3) with a crafted
  `sockaddr.sa_len`; `recvfrom` 29.
- **Positive signal:** reply contains `0xffffffff8…` pointers or stack data.
  A panic means the overflow path is live but unguarded — record the build and
  stop.
- **Why fifth:** highest payoff (KASLR), highest risk (panic), and most likely
  to be already patched. Run it alone, last.

### P6 — Settle the SysV stub (5 minutes)

- `semget(221, IPC_PRIVATE=0, 1, 0600)`, `semop(222, ...)`, `__semctl(510, ...)`.
- **Expected:** `-1` with `ENOSYS` (or a fake success that does nothing).
- **Purpose:** turn §0.2 from "static analysis" into a confirmed fact and close
  two CVEs permanently.

### P7 — Map the AIO error paths (Sony-specific, highest new-bug odds)

- Call `aio_init(670)` then `aio_create(668)`, `aio_submit(661)`,
  `aio_submit_cmd(669)`, `aio_multi_poll(664)`, `aio_get_data(665)`,
  `aio_multi_cancel(666)` with deliberately invalid ids/sizes.
- **Positive signal:** a handler returns success while leaving an object
  reachable, or an invalid id causes a later `aio_multi_delete` to free
  something it should not. Compare error paths for missing `fdrop`/`free`.
- **Why worth it:** Relapse and Prolapse prove Sony's AIO object model is
  fragile; only the delete path received the 14.20 generation-ID hardening.

### P8 — `kqueueex` ownership audit (Sony-specific)

- `kqueueex(141, name)` with a valid name, an invalid user pointer, a
  `copyinstr` fault, and a name at a page boundary; then close the fd.
- **Positive signal:** a `ucred` or `struct file` reference that survives
  close; detect with the same `bind`-after-close trick as P2 if a socket is
  involved.
- **Note:** the old cr_ref bug took 2^32 calls, so a new single-call leak would
  be far more valuable; look for `fdrop`/`crfree` asymmetries rather than
  overflow.

---

## 6. Bottom line

1. **The 14.00 kernel is not "unexploitable"; it is simply un-audited in the
   right places.** Sony's merge window covers roughly through mid-2026. The
   November 17 2026 FreeBSD batch landed after the build and contains fixes to
   code Sony still ships.
2. **CVE-2026-127748 (TCP urgent/sendfile) is the strongest single candidate.**
   It is a deterministic page-cache write from an unprivileged process, the
   vulnerable code is present verbatim in 11.4, and the fix post-dates 14.00 by
   two months.
3. **CVE-2019-5607 (SCM_RIGHTS) is the strongest memory-corruption candidate**
   if the 2019 fix was never merged. The pattern is reported binary-verified on
   14.10; the leak can be detected non-destructively before committing to the
   refcount wrap.
4. **CVE-2026-127746 and CVE-2026-127745 are sandbox-force-multipliers**, not
   kernel R/W. They are cheap to test and can expose the files needed to turn a
   page-cache write into code execution.
5. **SysV semaphore CVEs are dead on PS5.** The syscall table routes all eight
   native SysV entries to one 10-byte stub. Do not spend time on them.
6. **The rtsock leak is the KASLR wildcard.** If it survived 14.00, it makes
   everything else practical; if it panics, it confirms the February fix was
   merged.
7. **Sony's AIO and `kqueueex` handlers remain the best place to find a
   genuinely new 14.00 bug**, because Relapse/Prolapse/P2JB prove the object
   model is fragile and Sony only hardens the exact path that was exploited.

---

## 7. Sources

### FreeBSD advisories
- SA-26:93.tcp — CVE-2026-127748 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:93.tcp.asc
- SA-26:92.vfs — CVE-2026-127746 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:92.vfs.asc
- SA-26:91.fdescfs — CVE-2026-127745 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:91.fdescfs.asc
- SA-26:05.route — CVE-2026-3038 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:05.route.asc
- SA-26:29.ip6_multicast — CVE-2026-49412 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:29.ip6_multicast.asc
- SA-26:64.sysvsem — CVE-2026-58098 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:64.sysvsem.asc
- SA-26:54.sysvsem — CVE-2026-58087 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:54.sysvsem.asc
- SA-26:19.file — CVE-2026-45251 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:19.file.asc
- SA-26:39.execve — CVE-2026-49415 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:39.execve.asc
- SA-26:85.kqueue — CVE-2026-101320 / CVE-2026-127750 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:85.kqueue.asc
- SA-26:87.socket — CVE-2026-127740 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:87.socket.asc
- SA-26:90.vm — CVE-2026-127744 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:90.vm.asc
- SA-26:83.unix — CVE-2026-127751 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:83.unix.asc
- SA-26:57.unix — CVE-2026-58090 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:57.unix.asc
- SA-26:86.freebsd32 — CVE-2026-101321 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:86.freebsd32.asc
- SA-26:43.tcp — CVE-2026-49422 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:43.tcp.asc
- SA-26:94.tmpfs — CVE-2026-127749 — https://www.freebsd.org/security/advisories/FreeBSD-SA-26:94.tmpfs.asc
- SA-19:17.fd — CVE-2019-5607 — https://www.freebsd.org/security/advisories/FreeBSD-SA-19:17.fd.asc

### PS5 scene
- psdevwiki, Vulnerabilities — https://www.psdevwiki.com/ps5/Vulnerabilities
- psdevwiki, Exploit Chains — https://www.psdevwiki.com/ps5/Exploit_Chains
- psdevwiki, Bugs — https://www.psdevwiki.com/ps5/Bugs
- Relapse README (7.00–13.60) — https://github.com/soniciso1/relapse-dev
- Lapse writeup — https://blog.gistre.epita.fr/posts/marco.chan-witzel-2026-07-13-lapse-the-aio-kernel-exploit-behind-the-ps5-jailbreak/
- P2JB / `kqueueex` disclosure — https://gist.github.com/Gezine/89581201a9c1da80317ffff1de519294
- Prolapse (non-working) analysis — https://gist.github.com/zecoxao/80dff057233c1f203352ff8bf317294d
- Prolapse retraction — https://ixbt.games/en/news/2026/11/05/novye-prosivki-ps5-okazalis-ustoicivy-k-eksploitu-iadra-xaker-priznal-cto-uiazvimostei-poka-ne-naideno.html
- 14.00/14.10 hypervisor status — https://onejailbreak.com/blog/ps5-14-00-jailbreak-unlikely-after-14-10-hypervisor-fix/
- 14.10 public status report — https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/main/PS5-FW-14.10-Jailbreak-Status-Report.md
- netcontrol double-fdrop disclosure — https://hackerone.com/reports/3320669

### Local artefacts
- `dump/kernel.elf` — 14.00 kernel image
- `dump/sysent_1400.csv` — 14.00 syscall table (handler addresses, names, nargs)
- `dump/kdisasm/index.md` — kernel source-file/function index
- `research/ws3_network.md` — earlier network CVE analysis
- `research/ws5_dumps.md` — 14.00/14.10 kernel-dump and CVE status notes

---

## 8. Caveats

- The 14.00 kernel image is a dump of unverified provenance; `sysent_1400.csv`
  was generated from it locally and is consistent with the public 14.10
  syscall dumps for the Sony-specific numbers.
- "Patched/unpatched" for rows 1–5 is an inference from publish dates and the
  mid-2026 merge horizon, not a binary diff against a Sony patch. A negative
  probe result must be treated as "blocked or patched", never as proof of
  absence.
- FreeBSD 11.4 is the closest public reference, not Sony's exact source. Sony
  may have backported individual fixes at any time.
- Nothing in this report was tested on hardware. The probes in §5 are proposals,
  not results.
