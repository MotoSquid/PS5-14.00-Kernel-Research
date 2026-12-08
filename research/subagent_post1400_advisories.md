# Post-14.00 FreeBSD-SA oracle: 2026-09-29, 2026-11-17 and 2026-12-02

**Scope:** static / OSINT only. No hardware, no console, no commits, no uploads.
The only file written is this one. All KVA addresses are unslid; in
`dump/kernel_1400/kernel_1400.elf`, `file = VA - 0xffffffff80200000`.

**Inputs**

| Artefact | Use |
|---|---|
| `dump/kernel_1400/kernel_1400.elf` | 14.00 image, build root `J03984597`, Sep 9 2026 |
| `dump/sysent_1400.csv` | 14.00 syscall table (handler addresses) |
| `research/kernel_landscape_1400.md` | prior candidate list (not redone) |
| `research/subagent_1400_diff_deltas.md` | 14.00 vs 14.22 delta (Oct 27 2026) |
| `PAGE_CACHE_WRITE_CONFIRMED.md` | hardware-confirmed CVE-2026-127748 |
| live `freebsd.org/security/advisories` | batch enumeration, advisories, patches |

**Date of research:** 2026-12-06. Firmware dates used: 14.00 shipped
2026-09-29 (image built 2026-09-09); 14.22 image 2026-10-27. Any advisory
published after 2026-09-09 is presumed absent from the 14.00 image unless
Sony merged it independently.

---

## 0. Verdict (short)

1. The three batches contain **40 advisories / 50 CVEs**. All were checked
   against 11.4-era code and against the 14.00 image.
2. **Exactly one new "code present + reachable" item was found:
   FreeBSD-SA-26:102 / CVE-2026-127762, the missing
   `SS_ISDISCONNECTED` (0x80) test in `solisten_proto_check()`.** It is
   confirmed at instruction level in the 14.00 image
   (`test byte [so+0x10], 0x0e` — only 0x2|0x4|0x8 tested). The fix
   (2026-12-02, commit `dbd0f4a71210` on stable/14) post-dates both the
   14.00 and the 14.22 images.
3. **But its advertised kernel-corruption sink does not exist in this
   kernel.** The advisory's mechanism is the modern `struct socket` union
   where the accept queues (`so_comp`/`so_incomp`) share storage with the
   data buffers (`so_rcv`/`so_snd`). The 14.00 image uses the FreeBSD-11
   layout: `so_comp` at `+0x48`, `so_list` at `+0x58`, `so_qlimit` at
   `+0x70`, `so_timeo` at `+0x74` — dedicated fields, no union. A
   disconnected socket can therefore be converted to a listener (state
   confusion / a `listen()` that returns 0), but no data buffer is
   re-typed as a connection queue. **No write, no UAF, no type confusion
   demonstrated on 14.00.**
4. Everything else in the three batches is eliminated: feature absent in
   11.4 (`SO_SPLICE`, KTLS, netlink, `O_RESOLVE_BENEATH`, large pages,
   16.x kqueue timer queue, `freebsd32`, Linuxulator, `PT_SC_REMOTE`,
   COW credentials/limits), userland/daemon/driver, architecture-specific,
   gated (sound 0600), or already covered by the existing report
   (127745/127746/127748/127749).
5. **The best bug remains CVE-2026-127748** (TCP `MSG_OOB` +
   `sendfile`: one-byte deletion in a read-only file's page cache),
   already hardware-confirmed. Its oracle is unchanged and cheap. The new
   CVE-2026-127762 oracle below is a zero-corruption calibration probe,
   not a new primitive.

Confidence: **[C]** instruction-level in the local image; **[H]**
inference. The negative "feature absent" results are from 11.4 source plus
string/struct checks in the image, not from a full binary diff.

---

## 1. Batch enumeration (method)

The live index gives exactly these batches after the 14.00 image date:

| Date | Advisories | Note |
|---|---|---|
| 2026-09-29 | SA-26:64 … 69 | ship-date batch; image is Sep 9 so cannot contain them |
| 2026-10-14 | SA-26:70, 71 | also post-ship; checked for completeness |
| 2026-10-21 | SA-26:73 | caroot, userland |
| 2026-11-17 | SA-26:74 … 94 | the batch named in the brief |
| 2026-12-02 | SA-26:95 … 104 | **later 2026 batch**, after even the 14.22 image |

No 2027 batch exists yet. Advisories were read from
`https://www.freebsd.org/security/advisories/FreeBSD-SA-26:NN.<module>.asc`;
patches from `https://security.freebsd.org/patches/SA-26:NN/...`.

---

## 2. Master table

"Present?" = affected code/feature exists in a FreeBSD-11.4-derived
kernel **and** in the 14.00 image. "Reach?" = can be driven from WebContent
(uid 1, `is_in_sandbox=1`) with syscalls already known to work.

| SA | CVE | Subsystem | Present? | Reach? | Impact if reachable | Verdict |
|---|---|---|---|---|---|---|
| 26:64 | 2026-58098 | SysV `semop` | code yes, **syscalls stubbed** | No | heap OOB | eliminated, stub |
| 26:65 | 2026-58099/58100 | kqueue CPONFORK | No (15.1 only) | No | UAF | eliminated |
| 26:66 | 2026-101304/5/6 | jail roots, fdescfs, renameat, SCM_RIGHTS | No (`FD_RESOLVE_BENEATH` is 13+) | No (no jail) | jail escape | eliminated |
| 26:67 | 2026-101302 | KTLS RX | No (13+) | No | remote DoS | eliminated |
| 26:68 | 2026-84782/3 | OpenSSL DTLS (userland) | No | No | OOB read | eliminated |
| 26:69 | 2026-101303 | IPv6 UDP jail loopback | n/a (jail policy) | No | net isolation bypass | eliminated |
| 26:70 | 2026-101307 | RACK PCM array | No (RACK 14+) | No | OOB write | eliminated |
| 26:71 | 2026-101308 | sound mmap resize TOCTOU | source lineage yes | **No — /dev/dsp 0600 root** | UAF | eliminated, gate |
| 26:73 | — | caroot certs | No | No | trust store | eliminated |
| 26:74 | 2026-101313 | KTLS cmsg | No | No | 1-byte kernel infoleak | eliminated |
| 26:75 | 2026-101314 | Linuxulator `listxattr` | No (no Linuxulator) | No | kernel infoleak | eliminated |
| 26:76 | 2026-127752/3/4 | `ocs_fc(4)` | No | No | driver bugs | eliminated |
| 26:77 | 2026-127747 | netlink refill | No (13+) | No | heap overflow | eliminated |
| 26:78 | 2026-101315 | `gssd` UID 0 | No (userland) | No | auth bypass | eliminated |
| 26:79 | 2026-101317 | NFSv4 server | No (server absent) | No | RCE | eliminated |
| 26:80 | 2026-101316 | inotify wd wrap | No (Linuxulator; 14.5/15.1) | No | UAF | eliminated |
| 26:81 | 2026-101312 | Capsicum mount-root `..` | No (`O_RESOLVE_BENEATH` 13+) | No | sandbox bypass | eliminated |
| 26:82 | 2026-101318 | IPsec ESP IV reuse | code yes | No (needs SA/priv) | crypto, not memory | eliminated |
| 26:83 | 2026-127751 | unix `shutdown` race | No (15.1 only) | No | memory corruption | eliminated |
| 26:84 | 2026-101319 | bhyve | No | No | host panic | eliminated |
| 26:85 | 2026-101320/127750 | kevent timer / CPONFORK | No (kqtimer 14+; CPONFORK 15) | No | UAF | eliminated |
| 26:86 | 2026-101321 | `freebsd32` recvmsg | No (no freebsd32) | No | corruption | eliminated |
| 26:87 | 2026-127740 | `SO_SPLICE` timeout | No (14+) | No | UAF | eliminated |
| 26:88 | 2026-127741 | sound buffer copy vs resize | source lineage yes | **No — /dev/dsp 0600 root** | UAF | eliminated, gate |
| 26:89 | 2026-127742/3 | `bsnmpd` USM/VACM | No (userland) | No | heap overflow | eliminated |
| 26:90 | 2026-127744 | largepage prefault | No (14+) | No | freed physical mem | eliminated |
| 26:91 | 2026-127745 | fdescfs access/truncate | **Yes** | Conditional (`/dev/fd` mounted) | truncate RO fd | known, conditional |
| 26:92 | 2026-127746 | `open(O_CREAT\|O_DIRECTORY)` | **Yes** | **Yes** | directory permission bypass | known |
| 26:93 | 2026-127748 | TCP `MSG_OOB` / `sendfile` | **Yes** | **Yes (confirmed)** | page-cache write | **best, confirmed** |
| 26:94 | 2026-127749 | tmpfs setgid | Yes | Conditional | SGID inheritance | low, no memory bug |
| 26:95 | 2026-127755 | arm64 large-page stale map | No (arch) | No | stale mapping | eliminated |
| 26:96 | many | MIT krb5 | No (userland) | No | userland | eliminated |
| 26:97 | 2026-127761 | `pam_xdg` symlink race | No (port) | No | file deletion | eliminated |
| 26:98 | 2026-127756 | `bsnmpd` discovery | No (userland) | No | DoS | eliminated |
| 26:99 | 2026-127757 | Linux set-ID `execve` | No (no Linuxulator) | No | corruption | eliminated |
| 26:100 | 2026-127759 | unix dgram `MSG_PEEK` GC | No (15.x only) | No | UAF | eliminated |
| 26:101 | 2026-127760 | `setrlimit` cross-process | **No — classic `plimit`, no COW model** | No | UAF | eliminated |
| **26:102** | **2026-127762** | **TCP `listen(2)` on disconnected socket** | **Yes [C]** | **Yes [C]** | **state confusion on 11.x; union corruption on 14/15** | **new, downgraded** |
| 26:103 | 2026-127758 | `ptrace(PT_SC_REMOTE)` + `execve` | No (`PT_SC_REMOTE` absent in 11.4) | No | UAF | eliminated |
| 26:104 | 2026-127763 | proc/limits generation wrap | No (COW model 14+) | No | UAF | eliminated |

---

## 3. Instruction-level evidence

### 3.1 CVE-2026-127762 — `listen(2)` accepts `SS_ISDISCONNECTED`

**Upstream:** FreeBSD-SA-26:102.socket, 2026-12-02, "socket: Disallow
listen on SS_ISDISCONNECTED sockets", commit `dbd0f4a71210` (stable/14),
`8e099865681a` (releng/14.5), `a663b1b3cb70` (releng/14.4); D62220.
The patch adds `SS_ISDISCONNECTED` to the state mask in
`solisten_proto_check()` and to the `KASSERT` in `solisten_proto()`.
Affects 14.x and 15.x ("all supported versions").

**Reachability chain in the 14.00 image [C]:**

```
sys_listen (106)          0xffffffff80739160      dump/sysent_1400.csv
  -> solisten             0xffffffff80710c10      call at 0xffffffff807391e4
       so_proto   = [so+0x28]
       pr_usrreqs = [pr_usrreqs_table]
       pru_listen = [pr_usrreqs+0x48], CFI-checked, tail-jmp
  -> IPv4 TCP protosw     0xffffffff82e37980      pr_domain "internet"
       pr_usrreqs         0xffffffff8278ddf0
       [0x48]             0xffffffff8046f968  = jmp 0xffffffff80ae75b0
  -> tcp_listen           0xffffffff80ae75b0
       cmp  [inp+0x6f], 5  at 0xffffffff80ae7603  (INP_TIMEWAIT|INP_DROPPED)
       call solisten_proto_check at 0xffffffff80ae763a
       call solisten_proto       at 0xffffffff80ae76e3
```

(The inet6 TCP protosw at `0xffffffff82793a80` uses
`0xffffffff8278dec8[0x48] = 0xffffffff8046f970 -> 0xffffffff80ae8c60` and
calls the same check at `0xffffffff80ae8cfa`; both variants are pre-fix.)

**The vulnerable function [C]:**

```
ffffffff80710c80  55                 push rbp
ffffffff80710c81  48 89 e5           mov  rbp, rsp
ffffffff80710c84  31 c9              xor  ecx, ecx
ffffffff80710c86  f6 47 10 0e        test byte ptr [rdi+0x10], 0x0e
ffffffff80710c8a  b8 16 00 00 00     mov  eax, 0x16          ; EINVAL
ffffffff80710c8f  0f 44 c1           cmove eax, ecx
ffffffff80710c92  5d                 pop  rbp
ffffffff80710c93  c3                 ret
```

Only `SS_ISCONNECTED (0x02) | SS_ISCONNECTING (0x04) |
SS_ISDISCONNECTING (0x08)` are tested. `SS_ISDISCONNECTED (0x80)` is
never tested. The fixed mask is `0x8e`. The setter is equally small and
also proves the old (non-union) model:

```
ffffffff80710ca0  55                 push rbp
ffffffff80710ca1  48 89 e5           mov  rbp, rsp
ffffffff80710ca4  8b 05 .. .. .. ..  mov  eax, [somaxconn]
ffffffff80710caa  39 c6              cmp  esi, eax
...
ffffffff80710cb6  89 4f 70           mov  [rdi+0x70], ecx    ; so_qlimit
ffffffff80710cb9  80 4f 08 02        or   byte [rdi+0x08], 2 ; SO_ACCEPTCONN
ffffffff80710cbd  5d                 pop  rbp
ffffffff80710cbe  c3                 ret
```

No accept-queue initialisation, no sockbuf re-typing. That is the 11.x
`solisten_proto()`, not the 14.x union-aware one.

**Struct layout in the 14.00 image [C]** (from independent sites):

| Field | 14.00 | 11.4 | Evidence |
|---|---:|---:|---|
| `so_options` | `+0x08` | `+0x06` | `test byte [so+8],2` (SO_ACCEPTCONN), `0xffffffff807392ed` |
| `so_state` (16-bit) | `+0x10` | `+0x0a` | `test byte [so+0x10],4` (SS_ISCONNECTING), `0xffffffff80739d1e` |
| `so_qstate` (16-bit) | `+0x12` | `+0x0c` | `and byte [so+0x12],0xfd` clears SQ_COMP, `0xffffffff80739499` |
| `so_pcb` | `+0x18` | `+0x10` | `mov r12,[so+0x18]` = inp, `0xffffffff80ae74d4` |
| `so_proto` | `+0x28` | `+0x20` | `solisten`, `0xffffffff80710c10` |
| `so_comp` (TAILQ head) | `+0x48` | `+0x40` | `mov r14,[so+0x48]`, `0xffffffff8073937d` |
| `so_list` (TAILQ entry) | `+0x58` | `+0x50` | `lea rcx,[r14+0x58]`, `0xffffffff8073951a` |
| `so_qlimit` | `+0x70` | `+0x68` | `mov [so+0x70],ecx`, `0xffffffff80710cb6` |
| `so_timeo` | `+0x74` | `+0x6c` | msleep channel, `0xffffffff80739428` |

FreeBSD 14.4 instead begins `struct socket` with `so_lock`, two `selinfo`
objects and `so_options`, and puts `so_rcv`/`so_snd` in a **union** with
the accept queues. The 14.00 field order is the 11.x one (`so_comp` and
`so_list` immediately before `qlen/qlimit/timeo`), with the sockbufs in
separate fields. Therefore:

- the pre-fix check is present and reachable;
- the 14/15 sink ("the kernel stores a listening socket's connection
  queue in the memory that otherwise holds the socket's data buffers") is
  **not** present;
- `listen()` on a disconnected TCP socket only sets `so_qlimit` and
  `SO_ACCEPTCONN`; TCP timers/`tcp_output` keep using valid, separate
  `so_snd`; `accept()`/`sofree()` see empty, valid queue heads.

**Confidence: [C] for the missing check and the layout; [C] that the
union precondition is absent; [H] that no other corruption path exists
(this is a negative static result, not a proof).**

### 3.2 CVE-2026-127748 — retained best (already hardware-confirmed)

Re-read only to anchor the ranking; details are in
`PAGE_CACHE_WRITE_CONFIRMED.md`.

```
tcp_pulloutofband        0xffffffff809eb210
  tp->t_iobc = *cp
  memcpy(cp, cp + 1, m->m_len - cnt - 1)   at 0xffffffff809eb296
  m->m_len--
```

No `M_WRITABLE` / `m_makewritable()` test before the in-place shift; the
fix (SA-26:93, commit `ab3b12345dd1` on stable/14) adds it. With loopback
`sendfile(2)` the mbuf is backed by the file's page-cache page, so the
shift is a **one-byte deletion at an attacker-chosen file offset**. This
is a write primitive in the "write > UAF" ranking, and it is already
confirmed on the retail 14.00 console.

### 3.3 Binary-level elimination of the COW-limits bugs (101/104)

The 14.00 `setrlimit` handler is the classic refcounted `plimit`, not the
14.x COW model:

```
sys_setrlimit 0xffffffff806a97e0 -> kern_setrlimit 0xffffffff806a9890
  0xffffffff806a98fa  mov  edi, 0xf8        ; sizeof(struct plimit)
  0xffffffff806a990c  call malloc
  0xffffffff806a991c  mov  dword [rax+0xf0], 1  ; pl_refcnt = 1
  0xffffffff806a9938  mov  r12, [p+0x60]   ; p_limit
```

`0xf8` = `15 * sizeof(struct rlimit) + 4`; the refcount is at `+0xf0`.
`PROC_COW_CHANGECOUNT` / `thread_cow_synced` / `lim_cowsync` are absent
from 11.4 and from this handler. SA-26:101/104 cannot apply.

---

## 4. Ranking (kernel memory-safety impact)

| Rank | CVE | Class | Status on 14.00 | Action |
|---:|---|---|---|---|
| 1 | 2026-127748 | kernel write (page cache) | confirmed, reachable | keep; oracle §5.1 |
| 2 | 2026-127762 | type confusion on 14/15; **state confusion only on 11.x** | present + reachable, sink absent | calibration probe §5.2; do not build a chain |
| 3 | 2026-127741 / 2026-101308 | kernel UAF (sound) | code lineage present, 0600 gate | no |
| 4 | 2026-127746 | permission bypass (VFS) | present, reachable | sandbox multiplier only |
| 5 | 2026-127745 | file truncate via RO fd | present, mount-dependent | DoS/LPE enabler only |
| 6 | 2026-127749 | SGID inheritance | present, conditional | no memory impact |

CVE-2019-5607 (SCM_RIGHTS refcount leak) remains the strongest
*memory-corruption* candidate outside this oracle, unchanged from the
landscape report; it is a 2019 fix, not a 2026 batch item.

---

## 5. Safe static-to-hardware oracles

### 5.1 CVE-2026-127748 (write; already confirmed) — regression form

Use a scratch file you own, `chmod 0444`, known contents, inside the app
sandbox (never `/system`, `app0` or a shared library):

1. `socket/bind 127.0.0.1:0/listen/getsockname/connect/accept`.
2. `open(scratch, O_RDONLY)`.
3. `setsockopt(SO_SNDBUF, n+65536)` on the sender, `SO_RCVBUF 65536` on
   the receiver.
4. `sendfile(fd, sender, 0, 131073, NULL, &sbytes, 0)`.
5. `send(sender, "A", 1, MSG_OOB)`; `close(sender)`; drain `recv()` to EOF.
6. Re-open the file; compare offset `(sbytes + 1) & 0xffff - 1`.

Positive = a one-byte deletion plus a left shift of the rest of the page;
no kernel R/W, no panic, no race. (Already observed at offset 0x54e8 on
the font file; use a scratch file for repeats.)

### 5.2 CVE-2026-127762 (new) — zero-corruption check

This only tests the missing check; it does **not** trigger corruption on
the 11.x layout and must not be extended into an accept/kevent loop.

1. `L = socket(AF_INET, SOCK_STREAM); bind(L, 127.0.0.1:0); listen(L, 1)`.
2. `getsockname(L)`; `S = socket(...); connect(S, addr)`; `A = accept(L)`.
3. `shutdown(S, SHUT_WR)`; sleep ~100 ms so the peer ACKs our FIN and `S`
   reaches `FIN_WAIT_2` (the peer stays open, so no FIN comes back).
4. `shutdown(S, SHUT_WR)` a second time. In `tcp_usrclosed`,
   `t_state == FIN_WAIT_2 >= TCPS_FIN_WAIT_2` calls `soisdisconnected(S)`,
   setting `SS_ISDISCONNECTED` while `inp` is still live.
5. `listen(S, 1)`.

Expected:

- **14.00 (pre-fix): 0.** The check at `0xffffffff80710c80` masks `0x0e`;
  state `0x80|0x10` passes.
- **Patched 14.5/15.x: -1 / `EINVAL`.** The mask is `0x8e`.
- `ECONNABORTED` (0x35) means the PCB was already dropped/TIMEWAIT — the
  probe did not reach the check; retry with a longer wait or a fresh
  connection. It is not evidence of a patch.

Risk: low. The socket is only marked `SO_ACCEPTCONN`; close both fds
immediately afterwards. Do not `accept()` on `S`, do not register
`kevent`, do not send more data. One probe per cold boot, recorded with
the raw `listen` return value.

If `listen` returns 0 on retail 14.00, the merge-horizon model is
confirmed (a 2026-12-02 fix cannot be in a Sep 9 build) and the case is
closed. If it returns `EINVAL`, Sony backported the December fix
independently — record the build and stop; that would invalidate the
"post-ship fix is absent" assumption for the whole oracle.

---

## 6. Explicit eliminations (and why)

**Feature does not exist in 11.4 / the 14.00 image**

- SA-26:65 (`KQUEUE_CPONFORK`), SA-26:85 second CVE (`127750`): 15.1-only
  kqueue copy-on-fork. `KQ_TIMER`/`kqtimer` also absent from 11.4 and from
  the image (no such strings; 11.4 `filt_timer` drains its callout).
- SA-26:67, 74 (KTLS): added in 13.x; no `ktls`/`KTLS` strings in the
  image.
- SA-26:70 (RACK PCM): RACK is 14+.
- SA-26:75, 80, 99 (Linuxulator): no `linux_*` syscalls, no `linux64.ko`;
  `inotify` is the Linux compat layer.
- SA-26:77 (netlink): 13+; no `netlink` strings.
- SA-26:81 (`O_RESOLVE_BENEATH`, `AT_RESOLVE_BENEATH`): 13+, and the
  advisory is 15.1-only.
- SA-26:83 (unix `shutdown`/`listen` race): **15.1 only** — a different
  code path from the TCP `solisten` bug; 11.4 `unp_shutdown` has no such
  lock drop.
- SA-26:86 (`freebsd32`), SA-26:87 (`SO_SPLICE`), SA-26:90
  (`shm_create_largepage`), SA-26:95 (arm64): absent by syscall table,
  source check or architecture.
- SA-26:100 (unix dgram `MSG_PEEK` + GC): **FreeBSD 15.x only**; the
  garbage-collector/queue rewrite is not in 11.4.
- SA-26:101, 104 (COW credentials/limits generation): the 14.00 handler
  allocates the classic `0xf8`-byte `plimit` with `pl_refcnt` at `+0xf0`;
  no `td_cowgen`/`PROC_COW_CHANGECOUNT`/`lim_cowsync`. Also needs
  `kern.proc.rlimit` or Linux `prlimit64` for the cross-process case.
- SA-26:103 (`PT_SC_REMOTE`): the operation does not exist in 11.4
  `sys/sys/ptrace.h`/`sys_process.c`.

**Userland / daemon / driver (no WebContent kernel path)**

- SA-26:68 (OpenSSL DTLS), SA-26:73 (caroot), SA-26:78 (`gssd`),
  SA-26:89/98 (`bsnmpd`), SA-26:96 (krb5), SA-26:97 (`pam_xdg`),
  SA-26:76 (`ocs_fc`), SA-26:84 (bhyve), SA-26:79 (NFSv4 **server**).

**Jail / network-isolation only (not memory safety)**

- SA-26:66 (jail filesystem root escapes), SA-26:69 (IPv6 UDP jail
  loopback), SA-26:82 (IPsec IV reuse — needs an SA, on-path attacker).

**Reachable but gated by a 0600 device node**

- SA-26:71 (`CVE-2026-101308`) and SA-26:88 (`CVE-2026-127741`), sound
  buffer UAFs. The 14.00 OSS cdevsw creates `/dev/aout*`, `/dev/dsp*`,
  `/dev/dspW*` with mode `0x180` (0600 root:root) at
  `0xffffffff80a3e9ca`; the WebContent devfs view does not contain them
  and no inherited audio fd is documented. Re-open only if a devfs rule
  or inherited fd is ever observed.

**Already in the landscape report, unchanged**

- SA-26:91 (fdescfs truncate), SA-26:92 (`O_CREAT|O_DIRECTORY` permission
  bypass), SA-26:93 (TCP OOB page-cache write, **confirmed**), SA-26:94
  (tmpfs setgid). The first two are sandbox force multipliers, not kernel
  memory corruption; 94 has no memory-safety impact.

**SysV semaphore (SA-26:64)**

All eight native entries (`semget` 221, `semop` 222, `__semctl` 510,
`msgctl` 511, `shmctl` 512, plus the rest) still resolve to the 10-byte
`sys_nosys` stub at `0xffffffff80b0b180`:

```
ffffffff80b0b180  55           push rbp
ffffffff80b0b181  4889e5       mov  rbp, rsp
ffffffff80b0b184  5d           pop  rbp
ffffffff80b0b185  e9 96 54 96 ff  jmp 0xffffffff80470620
```

No `sysvsem` implementation strings exist in the image. Two 2026 semaphore
CVEs are therefore dead regardless of source-level vulnerability.

---

## 7. Caveats

1. Negative "feature absent" results are based on 11.4 source plus
   syscall-table/string/struct checks in this image, not on a full binary
   diff against a FreeBSD 14.5 tree. The 14.00 kernel is a hybrid (modern
   TCP, 11.x socket/plimit); a feature can be partially backported.
2. The CVE-2026-127762 downgrade rests on the observed 11.x `struct
   socket` layout. If Sony has a second, union-based socket layout behind
   a compile-time option, the instruction path above would not show it;
   no evidence for that exists.
3. The `FIN_WAIT_2` oracle depends on the local peer ACKing the first FIN
   while staying open. A 100 ms sleep is sufficient on loopback; verify
   the second `shutdown` returns 0 before calling `listen`.
4. Do not run the sound, HID, fdescfs-truncate or rtsock probes as part of
   this audit. The only hardware actions proposed here are the scratch
   `sendfile`/OOB regression and the single `listen` state check.
5. Nothing in this report was tested on hardware by this subagent.

---

## 8. Sources

FreeBSD advisories (all fetched 2026-12-06):

- Batch index: https://www.freebsd.org/security/advisories/
- SA-26:102.socket / CVE-2026-127762 —
  https://www.freebsd.org/security/advisories/FreeBSD-SA-26:102.socket.asc
  (patch `socket.patch`; commit `dbd0f4a71210`)
- SA-26:93.tcp / CVE-2026-127748 —
  https://www.freebsd.org/security/advisories/FreeBSD-SA-26:93.tcp.asc
- SA-26:91.fdescfs / CVE-2026-127745
- SA-26:92.vfs / CVE-2026-127746
- SA-26:94.tmpfs / CVE-2026-127749
- SA-26:85.kqueue / CVE-2026-101320, CVE-2026-127750
- SA-26:83.unix / CVE-2026-127751 (Affects: 15.1)
- SA-26:100.unix / CVE-2026-127759 (Affects: 15.x)
- SA-26:101.setrlimit / CVE-2026-127760; SA-26:104.proc / CVE-2026-127763
- SA-26:103.ptrace / CVE-2026-127758
- SA-26:88.sound / CVE-2026-127741; SA-26:71.sound / CVE-2026-101308
- SA-26:70.tcp / CVE-2026-101307 (Affects: 15.1)
- SA-26:64.sysvsem / CVE-2026-58098 (batch 2026-09-29)
- FreeBSD 11.4 source: `releng/11.4`
  `sys/kern/uipc_socket.c` (`solisten_proto_check`),
  `sys/netinet/tcp_usrreq.c` (`tcp_usr_shutdown`, `tcp_usrclosed`),
  `sys/sys/socketvar.h`, `sys/sys/proc.h`, `sys/kern/kern_resource.c`,
  `sys/kern/kern_event.c`, `sys/sys/ptrace.h`.
- FreeBSD 14.4 source: `sys/sys/socketvar.h` (socket union),
  `sys/netinet/tcp_usrreq.c`, `sys/kern/uipc_socket.c`.

Local artefacts:

- `dump/kernel_1400/kernel_1400.elf` (all addresses above)
- `dump/sysent_1400.csv`
- `research/kernel_landscape_1400.md`,
  `research/subagent_1400_diff_deltas.md`
- `PAGE_CACHE_WRITE_CONFIRMED.md`
