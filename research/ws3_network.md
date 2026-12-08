# WS3 — Network stack kernel vulnerabilities (PS5 14.00)

**Status:** research complete — 2026-11-29
**Target:** PS5 14.00 (`Neko.1400`), sandboxed WebContent (`uid 1`, `is_in_sandbox = 1`)
**Inputs:** `PHASE1_REPORT.md`, `PHASE2_PLAN.md`, `SANDBOX_MAP.md`, `KERNEL_ROADMAP.md`
**Scope:** FreeBSD 9/11/12-era socket, `setsockopt`, `getsockopt`, `netgetiflist`,
`sendto`/`recvfrom`, routing-socket and `ifioctl` bugs reachable from the
WebContent sandbox. Research only — no code changed, nothing committed.

---

## 0. TL;DR

1. **The single best candidate is not IPV6_2292PKTOPTIONS.** It is
   **CVE-2026-49412 / FreeBSD-SA-26:29**, a lock-drop use-after-free in the
   **`IPV6_MSFILTER`** `setsockopt(2)` handler. It is unprivileged, it was
   fixed upstream only on **2026-06-09** (FreeBSD 14.x/15.x), it is present
   **verbatim in FreeBSD 11.4** (`sys/netinet6/in6_mcast.c`), and FreeBSD 11
   went EOL in 2021 — so Sony's frozen 11-based kernel probably never received
   the fix. It is a real local privilege-escalation class bug, not a DoS. See §4.
2. A second, independent PS5-specific network info leak exists: the
   **routing-socket `RTM_GET` kernel-stack leak** (PS5 ≤ 13.60, "maybe patched
   in 14.00"). It is cheap to confirm and would hand us KASLR in one shot, but
   third-party 14.10 field reports say route replies are **sanitized** there.
   See §5.
3. `IPV6_2292PKTOPTIONS` (CVE-2020-7457) was still alive on PS5 in **January
   2022** but was patched long before 14.00. Keep it only as an AF_INET6
   reachability/regression probe.
4. The most valuable *non-bug* output of WS3 is a verified **kernel heap-shaping
   toolkit** (`ip6_pktopts`/`mbuf`/route-socket allocations). The public Relapse
   chain itself uses IPv6 socket options to reclaim a freed AIO object, so this
   toolkit directly feeds WS2/WS6.
5. **Hard prerequisite:** CVE-2026-49412 needs a second thread. `thr_new`
   (`0x1c7`) is *not yet confirmed* on 14.00. Confirm it before building any
   race harness.

---

## 1. Evidence rules

- **Confirmed** = reproduced on this console (local log) or present in the
  cited upstream source/advisory.
- **Hypothesis** = inference from the PS5 kernel's FreeBSD lineage. Marked as
  such everywhere.
- Only **positive returns** are trusted: the raw `lk_close+7` stub bypasses
  errno, so `-1` means "blocked or invalid", never a specific errno
  (`PHASE1_REPORT.md` §5, `SANDBOX_MAP.md` "Final probe status").
- No destructive ioctls, no `RTM_ADD`/`RTM_DELETE`/`RTM_CHANGE`, no
  `SIOCSIF*`, no `SIOCAIFADDR`, no `setuid`/`reboot`/`mount` probes.
- One exploit/probe per cold boot (`PHASE2_PLAN.md` §2).

---

## 2. Confirmed local facts (network)

| Fact | Value | Source |
|---|---|---|
| `socket(AF_INET, SOCK_STREAM)` | fd `5` | `PHASE1_REPORT.md` §3.2 |
| `socketpair(AF_UNIX, SOCK_STREAM)` | `0`, fds `8,9` | `PHASE1_REPORT.md` §3.2 |
| `setsockopt(5, SOL_SOCKET, SO_REUSEADDR)` | `0` | `PHASE1_REPORT.md` §3.2 |
| `netgetiflist` | listed as a reachable surface, not yet probed | `PHASE2_PLAN.md` §3 WS3 |
| `getsockopt`, `sendto`, `recvfrom`, `bind`, `connect`, `listen`, `accept` | syscall numbers known, **never probed** | `document/en/ps5/src/core.js` L93–152 |
| `write` / `read` on a socket | **never probed** (only `read_memory`, a userland helper) | `PHASE1_REPORT.md` §5 |
| `thr_new` | **never confirmed** (only `thr_self`) | `PHASE1_REPORT.md` §3.1 |
| `fcntl(5, F_GETFD)` | `-1` — ABI/wrapper mismatch | `SANDBOX_MAP.md` Batch 2 |
| `ioctl` | number known (`0x36`), never probed | `core.js` L109 |
| Kernel address space | not mapped in userland; no kernel leak yet | `KERNEL_ROADMAP.md` §2 |

Relevant constants already in the tree (`document/en/ps5/src/core.js` L80–91):

```js
const AF_INET = 2; const AF_INET6 = 28; const AF_UNIX = 1;
const SOCK_STREAM = 1; const SOCK_DGRAM = 2;
const SOL_SOCKET = 0xffff; const SO_REUSEADDR = 4; const SO_NOSIGPIPE = 0x800;
```

`AF_ROUTE` (17), `IPPROTO_IPV6` (41), `IPPROTO_SCTP` (132) and the option names
below are **not** in the tree yet.

### 2.1 PS5 syscall numbers used in this report

Taken from the local `core.js` table and cross-checked against the public PS5
syscall dump shipped with Relapse
(`ntfargo/Relapse-Exploit`, `src/utils/syscalls.js`):

| Name | Number | Notes |
|---|---:|---|
| `read` / `write` | `0x3` / `0x4` | `write` is the routing-socket send path |
| `close` | `0x6` | close every probe fd |
| `recvfrom` | `0x1d` | preferred over `read` for the leak |
| `getsockname` | `0x20` | unused here |
| `ioctl` | `0x36` | **unverified ABI** (cf. `fcntl` failure) |
| `socket` | `0x61` | confirmed |
| `connect` / `bind` | `0x62` / `0x68` | unprobed |
| `setsockopt` | `0x69` | confirmed |
| `getsockopt` | `0x76` | unprobed |
| `netgetiflist` | `0x7d` | unprobed; Sony custom |
| `sendto` | `0x85` | unprobed |
| `socketpair` | `0x87` | confirmed |
| `socketex` | `0x71` | Sony custom, `(name, domain, type, proto)`; **number from public dump only** |
| `netcontrol` | `0x63` | Poopsploit surface — **do not probe** (patched 12.02) |
| `thr_new` | `0x1c7` | unprobed |
| `cpuset_setaffinity` | `0x1e8` | unprobed |

---

## 3. Kernel baseline

| Claim | Confidence | Source |
|---|---|---|
| PS5 kernel is based on **FreeBSD 11.0**, not 9.0 | high | SpecterDev, *Next-Gen Exploitation: Exploring the PS5 Security Landscape* (2024), slides 7/17: PS4 = "modified FreeBSD 9.0", PS5 = "Based off FreeBSD 11.0" |
| "Core & networking are mostly untouched" on the PS4 line, with custom drivers/syscalls | high (PS4), hypothesis (PS5 inherits the same policy) | ibid., slide 7 |
| PS5 has ~150 custom syscalls and ad-hoc permission checks inside syscalls | high | ibid., slide 7 (PS4) / 17 (PS5) |
| A 14.10 console reports banner `FreeBSD r230171/releases/14.10 Sep 28 2026` | medium (third-party) | `ZigZagBoi1/PS5-14.10-Research`, `docs/INDEPENDENT_EVIDENCE_AUDIT_2026-10-17.md` §"Session-reported console target" |
| Local `KERN_OSRELEASE` is `"0.0-prototype"`, so the console itself will not tell us the branch | confirmed | `PHASE1_REPORT.md` §3.4 |

**Why this matters:** FreeBSD 11.4 was EOL in **September 2021**. Any security
fix published after that date (CVE-2026-49412, CVE-2026-3038, and everything
else in 2022–2026) reaches the PS5 only if Sony cherry-picked it. Sony clearly
does cherry-pick (14.00 patched the AIO/Relapse bug; 14.20 patched the Prolapse
bug), but selectively and late. Late-2025/2026 upstream fixes to *quiet*,
non-publicised code paths are the best hunting ground left.

---

## 4. Candidate #1 — CVE-2026-49412: `IPV6_MSFILTER` use-after-free

### 4.1 What it is (confirmed upstream)

FreeBSD-SA-26:29.ip6_multicast / CVE-2026-49412, announced **2026-06-09**,
credits Andrew Griffiths (Calif.io) and Maik Münch:

> "The kernel handler for `IPV6_MSFILTER` dropped a serializing lock in order to
> copy the source-filter list from userspace, then reacquired the lock. During
> this window another thread could free the multicast filter structure, leaving
> the handler with a stale pointer to freed memory. **An unprivileged local user
> can exploit this use-after-free to escalate privileges.**"

- Advisory: <https://security.FreeBSD.org/advisories/FreeBSD-SA-26:29.ip6_multicast.asc>
- Fix commit (stable/14): `522182827ea1`, "in6_mcast: Fix a race in
  in6p_set_source_filter()", Mark Johnston, 2026-06-09
- Fixed branches: **15.1/15.0/14.4/14.3 only**. FreeBSD 11/12/13 are absent
  because they are EOL — *no backport exists to merge*.
- CVSS 3.1 7.8 (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`), CWE-416.

### 4.2 The vulnerable code is in FreeBSD 11.4 (confirmed by source read)

`sys/netinet6/in6_mcast.c`, `releng/11.4`, `in6p_set_source_filters()`
(fetched from <https://cgit.freebsd.org/src/plain/sys/netinet6/in6_mcast.c?h=releng/11.4>):

```c
imo = in6p_findmoptions(inp);
idx = im6o_match_group(imo, ifp, &gsa->sa);
if (idx == -1 || imo->im6o_mfilters == NULL) { error = EADDRNOTAVAIL; goto out; }
inm = imo->im6o_membership[idx];
imf = &imo->im6o_mfilters[idx];        /* <-- pointer captured under INP lock */

imf->im6f_st[1] = msfr.msfr_fmode;

if (msfr.msfr_nsrcs > 0) {
        INP_WUNLOCK(inp);                            /* <-- lock dropped   */
        kss = malloc(sizeof(struct sockaddr_storage) * msfr.msfr_nsrcs,
                     M_TEMP, M_WAITOK);
        error = copyin(msfr.msfr_srcs, kss,
                       sizeof(struct sockaddr_storage) * msfr.msfr_nsrcs);
        ...
        INP_WLOCK(inp);                              /* <-- lock re-taken  */

        im6f_leave(imf);                             /* stale imf/inm used */
        ...
        error = im6f_get_source(imf, psin, &lims);
```

`IPV6_LEAVE_GROUP` on another thread (`in6p_leave_group`, same file, line 2090)
does `im6f_leave(imf)` + `in6m_release`/`in6_mc_leave_locked(inm, imf)` and then
**memmoves the membership/filter arrays down** (lines 2311–2321), re-initialising
the vacated slot. The stale `imf`/`inm` captured before the unlock is then
dereferenced after re-locking.

A concurrent `close(fd)` is **not** a reliable racer: the thread inside
`setsockopt` holds a `struct file` reference from `fget`, so the socket is not
torn down until that syscall returns. `IPV6_LEAVE_GROUP` (or a second
`IPV6_MSFILTER` that re-sorts the same entry) is the usable partner. This is
exactly the upstream bug, in the exact 11.x source Sony forked.

Required field values (FreeBSD 11.4 headers, verified):

| Item | Value | Source |
|---|---:|---|
| `AF_INET6` | 28 | `sys/sys/socket.h` |
| `IPPROTO_IPV6` | 41 | `netinet/in.h` |
| `IPV6_JOIN_GROUP` / `IPV6_LEAVE_GROUP` | **12 / 13** (not 20/21 — that is Linux) | `netinet6/in6.h` L414–415 |
| `IPV6_MSFILTER` | **74** | `netinet6/in6.h` L504 |
| `MCAST_INCLUDE` / `MCAST_EXCLUDE` | 1 / 2 | `netinet/in.h` L602–603 |
| `struct ipv6_mreq` | 16-byte addr + 4-byte ifindex = **20 bytes** | `netinet6/in6.h` L538 |
| `struct __msfilterreq` | **0x98 bytes**: ifindex@0, fmode@4, nsrcs@8, pad@12, `sockaddr_storage` group@16, `srcs` ptr@0x90 | `netinet/in.h` L570–579 |
| `sockaddr_in6` | len 28, family 28, port@2, flowinfo@4, addr@8 | standard |
| max sources | 128 per socket / 512 per group | `in6.h` L532–533 |

### 4.3 Why it is plausibly still unpatched on 14.00 (hypothesis)

1. The fix is **2026-06-09** — three months before 14.00 (2026-09-16) and after
   FreeBSD 11's 2021 EOL. There is no 11.x/12.x/13.x backport to merge; Sony
   would have had to notice a quiet multicast CVE and port a 40-line
   restructuring by hand.
2. Sony's 14.00 security work was aimed at the **AIO/Relapse** bug (public,
   actively exploited). Nothing suggests a multicast audit.
3. Third-party 14.10 probing reached the handler and was rejected **only** by
   the `ifindex == 0` check — the same check unpatched 11.4 performs *before*
   any of the fixed logic:
   > "The `50e` probe … used `msfr_ifindex=0`. … `ifnet_byindex(0)` returns
   > NULL, so the handler returns `EADDRNOTAVAIL` **before** it ever checks
   > group membership or reaches the vulnerable filter-manipulation code path."
   (`SocialMDev/ps5-14.10-research`, `docs/research/IPV6_CORRECTION_FOR_RESEARCHER.md`)
   That probe therefore *does not* close the lane.
4. Counter-evidence: the 14.10 project lists CVE-2026-3038 as "accepted without
   panic, likely patched" (`README.md` probe `56e`), i.e. Sony does occasionally
   backport 2026 net fixes. So this is a strong lead, not a certainty.

**Confidence:** handler present/unprivileged: **high**. Still vulnerable on
14.00: **medium (~50–60%)**. It is still the highest-value network candidate
because the payoff is a full LPE-class UAF, not a leak.

### 4.4 Exploit shape (for later, not this phase)

- Thread A: `setsockopt(fd, 41, 74, &msfr, 0x98)` with `msfr_nsrcs >= 1`,
  `msfr_srcs` pointing at a user buffer placed so the `copyin` crosses into an
  unmapped page. The fault + `M_WAITOK` malloc widen the unlocked window from
  nanoseconds to microseconds/milliseconds.
- Thread B: `setsockopt(fd, 41, 13, &mreq, 20)` (`IPV6_LEAVE_GROUP`) to
  free/move the membership while A sleeps. (`close(fd)` is ineffective while A
  holds the file reference; see §4.2.)
- Reclaim: `struct in6_multi` / `in6_mfilter` / `ip6_moptions` are allocated from
  small kmalloc zones; socket options and `mbuf`s are the natural groomers
  (§6).
- Confirm the win by a controlled read of the reclaimed object, not by a panic.

### 4.5 Prerequisites / blockers

| Prerequisite | Status |
|---|---|
| `socket(AF_INET6, SOCK_DGRAM, 0)` positive fd | unprobed; almost certainly yes |
| `setsockopt(IPV6_JOIN_GROUP)` returns `0` on a real ifindex | unprobed |
| `IPV6_MSFILTER` with `nsrcs=0` returns `0` (handler present) | unprobed — **this is the decisive cheap test** |
| A valid interface index | need `netgetiflist` parse or `SIOCGIFINDEX`; `ioctl` ABI unverified |
| `thr_new` (`0x1c7`) works, two threads | **unconfirmed** — the real blocker |
| CPU pinning (`cpuset_setaffinity`) | unprobed |
| `thr_new` failure fallback | none obvious: `fork` is not probed and likely blocked; a second WebContent process cannot share the fd |

If `thr_new` is denied, CVE-2026-49412 can still be *validated* (P3 returns 0)
but cannot be driven from this harness yet. Record it and move on.

---

## 5. Candidate #2 — routing-socket `RTM_GET` kernel-stack leak (PS5-specific)

### 5.1 What it is

FreeBSD `rtsock_msg_buffer()` copies a user-supplied `sockaddr` into a
128-byte `sockaddr_storage` and trusts `sa_len` without validating it against
the storage size. Upstream this is **CVE-2026-3038 / FreeBSD-SA-26:05.route**
(2026-02-24), where the 127-byte overflow smashes the stack canary and panics.

On PS5 the observed manifestation is **not** a panic but an **out-of-bounds
copy-out**: the reply carries an `RTA_AUTHOR` record whose `sa_len` is 255, so
127 bytes of adjacent kernel stack are copied into the user reply. Chained by
Nathan Fargo with the AIO bug; documented on the PS5 wiki as
"FW ?1.00?–13.60 — Information leak due to overflow in routing socket
(inspired by CVE-2026-3038)" with "**Patched: Maybe since PS5 FW 14.00**"
(<https://www.psdevwiki.com/ps5/Vulnerabilities>).

Working public implementations:
- `ufm42/wobkot`, `src/ps5/relapse.js` (`leak_kaddrs()`)
- `ntfargo/Relapse-Exploit`, `src/relapse_exploit.js` (`leakKernelBase()`)

### 5.2 Exact primitive (from the two implementations)

```
socket(AF_ROUTE=17, SOCK_RAW=3, 0)                     -> fd
setsockopt(fd, SOL_SOCKET=0xffff, 0x20, &{int 5}, 16)  -> 0   (reference does this)
write(fd, msg, MSG_LEN)                                -> >0  (RTM_GET)
recvfrom(fd, reply, 4096, MSG_DONTWAIT=0x80, 0, 0)     -> len > request
```

`msg` = `struct rt_msghdr` (0x98 bytes) + `RTA_DST` `sockaddr_in` (sa_len 0x58 or
88) + `RTA_AUTHOR` `sockaddr_in6` with `sa_len = 0xff`:

| Field | Offset | Value |
|---|---:|---|
| `rtm_msglen` (u16) | 0 | total length |
| `rtm_version` | 2 | `RTM_VERSION` = 5 |
| `rtm_type` | 3 | `RTM_GET` = 4 |
| `rtm_addrs` (u32) | 12 | `RTA_DST(1)` + `RTA_AUTHOR(0x40)` = `0x41` |
| `rtm_seq` (u32) | 20 | any, e.g. `0x1234` |
| DST `sa_len`/`sa_family` | 0x98 / 0x99 | `88` (or 16) / `AF_INET` |
| DST `sin_addr` | 0x9c | the console's own interface IPv4, or `127.0.0.1` |
| AUTHOR `sa_len` | 0x98 + DST_LEN | **`0xff`** |
| AUTHOR `sa_family` | +1 | `AF_INET6` = 28 |

The reply's author record begins at `0x98 + sockaddrLen(DST_LEN)`; the leaked
return address is at **author + 0xa8** (both implementations agree:
`reply[0x198]`). Expected value: high dword `0xffffffff`, low dword inside
kernel `.text`. For 13.60 the static value is `0xAE2DA0`; 14.00 offsets differ,
but the *shape* of the test does not.

### 5.3 Evidence it is dead on 14.10, and why 14.00 is still worth one run

- `SocialMDev/ps5-14.10-research` `README.md`:
  > "**AF_ROUTE sanitized** | Kernel zeroes all pointers in route messages.
  > Relapse KASLR technique dead on 14.10."
  (probe `53b`; `56e`: "CVE-2026-3038 sa_len=127 overflow | Accepted without
  panic, likely patched").
- `ZigZagBoi1/PS5-14.10-Research` audit: the earlier `af_route` attempt had
  `write ret=-1`, so "patched" was **not established** there; but the
  SocialMDev run apparently did get replies and found them zeroed.

So the prior is low (~15–25%) for 14.00. It stays on the list because:
1. it is the only network path that yields **KASLR** outright;
2. it is **4–5 syscalls, one shot, no race, no heap grooming**;
3. 14.00 ≠ 14.10, and our access path (raw syscall stub) differs from both
   public harnesses;
4. the cost is one cold boot.

**Practical pitfall (confirmed):** the routing-socket `write` fails when the
console has no live network link / route. `ufm42/wobkot` issue #16:
"Relapse requires a network connection at minimum to work… with an active layer
2 Ethernet link … the exploit works as expected." Our exploit is served over
HTTP, so a link exists, but confirm an interface has a non-zero IPv4 before
concluding "patched".

**Risk:** low. `RTM_GET` is read-only and unprivileged by design ("Most routing
socket operations require root privileges, but unprivileged users may send
RTM_GET messages" — SA-26:05). Worst case is a rejected write or an unchanged
reply.

---

## 6. Candidate #3 — socket options as a kernel heap-shaping toolkit

This is not a bug; it is the enabler for every other workstream, and WS3 should
deliver it regardless of CVE outcomes.

**Confirmed rationale from public PS5 work:** Relapse's kernel stage deliberately
lands its dangling AIO chunk "inside an IPV6 structure" and then obtains aliased
socket pairs through "specific socket options" (Lapse/Relapse write-ups). The
allocator behaviour is therefore already load-bearing in a working PS5 chain.

Allocations we can drive from the sandbox:

| Primitive | Kernel object / zone | Size control | Reachability |
|---|---|---|---|
| `socket(AF_INET6, SOCK_DGRAM)` + `setsockopt(IPV6_2292PKTOPTIONS=25, cmsg)` | `struct ip6_pktopts` + `mbuf` chain (`M_IP6OPT`) | payload length (mbuf clusters 256/512/1024/2048/4096) | `setsockopt` confirmed; option path unprobed on AF_INET6 |
| any UDP `sendto` | `mbuf` + `mbuf_cluster` | datagram size | `sendto` unprobed |
| `socket(AF_ROUTE, SOCK_RAW)` | `struct rtentry`/`rtsock` buffers, `M_TEMP` | message size | likely |
| `socketpair(AF_UNIX, SOCK_DGRAM)` + `send` | `mbuf`s, socket buffers | message size | confirmed (`socketpair`) |
| `setsockopt(SO_SNDBUF/SO_RCVBUF)` | socket buffer accounting | 4-byte int | `setsockopt` confirmed |
| `connect`/`bind` on AF_INET | `inpcb`, `tcpcb` | — | unprobed |

Recommended verified-grooming probes (positive return = accepted):
`SO_SNDBUF`/`SO_RCVBUF` = `0`, `1`, `0x10000`, `0x7fffffff`; `IPV6_2292PKTOPTIONS`
with a 4-byte `IPV6_TCLASS` cmsg and with a 0-length value (the CVE-2020-7457
trigger shape — **do not race it**).

Why it matters: the freed objects in CVE-2026-49412 (`struct in6_multi`,
`in6_mfilter`, and the `ip6_moptions` arrays) live in small kmalloc zones, and
the reclaim step is exactly this toolkit.

---

## 7. Full CVE / known-bug table

| ID | Component | Unprivileged reach | FreeBSD 11 affected? | PS5 14.00 status | Verdict |
|---|---|---|---|---|---|
| **CVE-2026-49412** (SA-26:29) | `IPV6_MSFILTER` `setsockopt` lock-drop UAF | **yes** | **yes — code verified in 11.4** | unknown; fix is 2026-06, no 11.x backport | **top candidate** |
| **CVE-2026-3038** (SA-26:05) | `rtsock_msg_buffer()` `sa_len` | yes, `RTM_GET` | code exists since 11.0 | PS5 variant = leak ≤13.60, "maybe patched 14.00"; 14.10 says sanitized | probe, low prior |
| CVE-2020-7457 (SA-20:20) | `IPV6_2292PKTOPTIONS` UAF | yes | yes (11.3/11.4) | **patched** — alive on PS5 7.02 (Jan 2022 report), PS4 fixed 7.50; long dead by 14.00 | reachability only |
| CVE-2021-29627 (SA-21:09) | `accept_filter(9)` double free (`SO_ACCEPTFILTER`) | yes | **no** (12.2+) | n/a; also needs a third-party filter with `accf_create` — base filters unaffected | reject |
| CVE-2019-5611 (SA-19:22) | `m_pulldown` / IPv6 mbufs | no — remote packet | yes (≤11.3) | unknown | reject: remote DoS only |
| CVE-2005-1126 (SA-05:04) | `SIOCGIFCONF` ifconf leak | yes | **no** (fixed 2005) | n/a | reject |
| Poopsploit / "Netctrl" (no CVE) | Sony `sys_netcontrol` = `0x63`, double `fdrop` | needs `f_count` setup | Sony-specific | **patched PS4 12.00 / PS5 12.02** | reject; do not probe |
| — | `netgetiflist` (`0x7d`) | yes | Sony custom, thin copyout | unknown | ifindex oracle / possible leak |

Notes:

- The PS4/PS5 wiki entry for `sys_netcontrol` states the bug precisely:
  "Using invalid ifindex, ifp is null. Before PS4 12.00, the lack of mutexes
  allowed double free as `fdrop` is called unconditionally in
  `bnet_netevent_unset_queue`." Patched 12.02 on PS5 — irrelevant to 14.00, but
  it is the only *public* PS4/PS5 network-adjacent kernel bug besides the two
  above.
- CVE-2024-43102 (umtx SHM) is WS2, not WS3.
- No public writeup was found for an unpatched 14.00 network bug. The
  CVE-2026-49412 lead is a *source-derived* inference, not a public PS5 claim.

---

## 8. Which families / options are most promising, and why

| Family / option | Reachability | Why promising | Priority |
|---|---|---|---|
| **AF_INET6 + `IPPROTO_IPV6`** (`IPV6_MSFILTER` 74, `IPV6_JOIN_GROUP` 12, `IPV6_2292PKTOPTIONS` 25, `IPV6_PKTINFO`, `IPV6_TCLASS`) | socket confirmed for AF_INET; AF_INET6 unprobed but present in the tree | The only family with an **unprivileged LPE-class CVE that postdates FreeBSD 11's EOL** and is present verbatim in 11.4. Also the allocator surface (`ip6_pktopts`, `in6_multi`, `in6_mfilter`) used by Relapse. | **1** |
| **AF_ROUTE (17), `SOCK_RAW`** | public PS5 13.60; 14.10 says sanitized | Unprivileged `RTM_GET`; direct KASLR leak if unpatched; no race. | **2** |
| **SCTP** (`socket(AF_INET/AF_INET6, SOCK_STREAM/SEQPACKET, 132)`) | unknown | Huge, rarely-audited codebase with a long CVE history; a positive fd is free new surface. Cheap to test. | 3 |
| **AF_INET raw** (`SOCK_RAW`, ICMP/`IP_HDRINCL`) | FreeBSD normally requires `PRIV_NET_RAW`; a 14.10 research log claims raw + `IP_HDRINCL` worked in its loader context | If reachable from WebContent, opens ICMP, IP-option and fragment paths. | 4 |
| **`netgetiflist`** (0x7d) | listed as reachable; not probed | Gives the **ifindex** needed for candidate #1; Sony copyout, possible leak/uninitialised padding. | 5 |
| **AF_UNIX** (`socketpair`, `SCM_RIGHTS`) | confirmed | Plumbing (fd passing, heap grooming), few kernel bugs of its own. | 6 |
| `ifioctl` (`SIOCGIFCONF`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`) | `ioctl` ABI unverified (`fcntl` already failed) | `SIOCGIFINDEX` would solve the ifindex problem; `SIOCGIFCONF` leaks were fixed in 2005. | 7 |
| `AF_NETGRAPH`, `AF_DIVERT`, `AF_BLUETOOTH`, `AF_IEEE80211` | root/`PRIV_NET_*` gated | — | reject |

**Why IPv6 beats IPv4 here:** the IPv4 multicast code holds the global
multicast lock across the copyin gap (the fix commit says so explicitly: "In the
v4 code this race is mitigated by holding the global multicast lock across the
gap"). Only the v6 path drops the inpcb lock. That asymmetry is exactly the bug.

**Why not `IPV6_2292PKTOPTIONS`:** it is the most famous PS4/PS5 network bug, so
it is also the most likely to be patched — and it is (PS4 7.50, PS5 long before
14.00). Its value now is that it proves the AF_INET6 option path works, which
candidate #1 needs anyway.

---

## 9. Concrete probes

All probes assume the existing harness shape
(`document/en/ps5/src/poc/payload.probe6.js`):

```js
{ rax: SYSCALL.setsockopt, address: native_context.targets.syscall_wrapper,
  args: [ ... ], tag: 'tag' }
```

`malloc(n)` returns a stage address usable as a syscall argument. Buffers are
zero-filled by the harness (`probe_size`/`arena`); verify before relying on
zeroes. Close every fd you open — WebContent has a small fd table.

> Suggested files: `payload.probe11.js` (IPv6 / msfilter), `payload.probe12.js`
> (AF_ROUTE), `payload.probe13.js` (family sweep). One file per cold boot.

### P1 — AF_INET6 + multicast join (3 calls, low risk)

```
socket(AF_INET6=28, SOCK_DGRAM=2, 0)                      -> fd (positive)
setsockopt(fd, IPPROTO_IPV6=41, IPV6_JOIN_GROUP=12, mreq, 20)  -> 0
close(fd)                                                -> 0
```

`mreq` (20 bytes): `ff02::1` at 0 (`write32(0, 0x000002ff)`,
`write32(12, 0x01000000)`), `ipv6mr_interface` at 16.

Try `ifindex = 1` (usually `lo0`), then `2`, then the value parsed from
`netgetiflist`. A `0` return is the first positive IPv6 signal on this console.
If every index fails, the console may have IPv6 disabled on all interfaces.

**Safety:** joining an all-nodes group is benign; leave or close immediately.
Do not loop.

### P2 — `IPV6_MSFILTER` reachability, `nsrcs = 0` (decisive, low risk)

```js
const buf = malloc(0x98);
write32(buf + 0x00, ifindex);        // msfr_ifindex
write32(buf + 0x04, 1);              // MCAST_INCLUDE
write32(buf + 0x08, 0);              // nsrcs = 0  -> NO lock drop, no race
// group: sockaddr_in6 inside sockaddr_storage at buf+0x10
write32(buf + 0x10, 28 | (28 << 8)); // ss_len=28, ss_family=AF_INET6
write32(buf + 0x18, 0x000002ff);     // ff02::1
write32(buf + 0x24, 0x01000000);
// write64(buf + 0x90, 0);           // msfr_srcs = NULL

{ rax: SYSCALL.setsockopt, args: [fd, 41, 74, buf, 0x98], tag: 'msfilter_n0' }
```

**Expected positive signal:** return `0`.

**Interpretation:** `0` proves the `IPV6_MSFILTER` handler exists, the group
membership matched, and the ifindex is right. `-1` means wrong ifindex, no
membership, IPv6 off, or handler removed — indistinguishable without errno, so
vary one thing at a time (index first, then group).

**Safety:** `nsrcs = 0` skips the `INP_WUNLOCK`/`copyin` path entirely. This
probe cannot trigger the UAF.

### P3 — AF_ROUTE socket only (one call, very low risk)

```js
{ rax: SYSCALL.socket, args: [17, 3, 0], tag: 'af_route' }   // AF_ROUTE, SOCK_RAW
```

**Expected positive:** fd ≥ 0. `-1` = domain blocked (or `route` not compiled —
unlikely).

If `-1`, retry once through Sony's wrapper, whose number is in the public PS5
dump but **not** verified locally:

```js
{ rax: 0x71 /* socketex */, args: [0, 17, 3, 0], tag: 'socketex_route' }
// prototype: socketex(const char *name, int domain, int type, int protocol)
```

**Safety:** creating a routing socket has no side effects.

### P4 — `RTM_GET` stack leak (4–5 calls, low risk, needs a live link)

Sequence: `socket(17,3,0)` → `setsockopt(fd, 0xffff, 0x20, &{int 5}, 16)` →
`write(fd, msg, MSG_LEN)` → `recvfrom(fd, reply, 4096, 0x80, 0, 0)` → `close`.

Build `msg` exactly as §5.2. Use the console's own IPv4 for `RTA_DST`
(`get_current_ip()` already exists in `document/en/ps5/src/userland.js`
L282–317); fall back to `127.0.0.1`.

**Expected positive signals, in order of strength:**

1. `recvfrom` returns a length **greater than the request** (`> 0x98 + DST_LEN + 8`);
2. the reply's `RTA_AUTHOR` record has `sa_len == 0xff`;
3. a qword at `reply + 0x198` with **high dword `0xffffffff`** and a low dword
   that looks like kernel `.text` (page-aligned base + small offset).

1+3 = KASLR break. 1 without 3 = the copyout still over-reads but the stack is
zeroed/sanitized (the 14.10 result). No oversized reply = patched.

**Safety:** read-only request. Do not loop it, do not vary `sa_len` beyond
`0xff`, do not send `RTM_ADD`/`DELETE`.

**If `write` returns -1:** check the interface has an address and is up; this is
the documented failure mode on a link-less console
(`ufm42/wobkot` issue #16).

### P5 — family / protocol sweep (one call per probe, low risk)

Run these as separate one-call chains (not one batch) because each is a
different question:

| Tag | Args | Positive signal means |
|---|---|---|
| `sock_v6_dgram` | `[28, 2, 0]` | IPv6 base socket |
| `sock_sctp_v4` | `[2, 1, 132]` | SCTP compiled in (stream) |
| `sock_sctp_v6` | `[28, 1, 132]` | SCTP over IPv6 |
| `sock_sctp_seq` | `[2, 5, 132]` | SCTP one-to-many |
| `sock_raw_icmp` | `[2, 3, 1]` | raw socket permitted (surprising) |
| `sock_raw_icmp6` | `[28, 3, 58]` | raw ICMPv6 |
| `sock_raw_ip` | `[2, 3, 255]` | raw IP |
| `sock_divert` | `[44, 2, 0]` | divert (should be denied) |
| `sock_ng` | `[32, 2, 0]` | netgraph (should be denied) |
| `sock_pair_dgram` | `socketpair(1, 2, 0, &fds)` | datagram UNIX pair for grooming |

`socketpair` needs an 8-byte output buffer; the rest return an fd.

**Note:** a positive raw-socket result contradicts the FreeBSD privilege model
and would be a finding in itself. It has been reported as working in a 14.10
loader context (`SocialMDev` probes 34–39), but that context may not be the
WebContent sandbox.

### P6 — `netgetiflist` (2 calls, low risk)

```js
const n = syscall(SYSCALL.netgetiflist, 0, 8);   // -> count
const buf = malloc(8 * RECORD);                  // RECORD: 0x1e0 or 0x3c0
syscall(SYSCALL.netgetiflist, buf, 8);
```

**Why:** it is the most likely source of the **ifindex** needed by P1/P2, and
it is Sony custom code (uninitialised padding / copyout bugs are plausible).

**Expected positive:** `n` in `1..8`, second call `0`, and per-record name/IP
visible. Scan each record for a small integer matching the index that made P1
succeed. `RECORD` is firmware-dependent: local `userland.js` uses `0x1e0`,
Relapse uses `0x3c0` on newer firmware. Allocate the larger size and dump
0x100 bytes of the first record to identify the layout.

**Safety:** the kernel is told the buffer holds `count` records, so allocating
that many is safe. Do **not** pass a `count` larger than the allocation.

### P7 — option acceptance / heap shaping (one option per probe)

| Tag | Call | Positive = accepted |
|---|---|---|
| `so_sndbuf_0` | `setsockopt(fd, 0xffff, 0x1001, &{0}, 4)` | `0` |
| `so_rcvbuf_big` | `setsockopt(fd, 0xffff, 0x1002, &{0x100000}, 4)` | `0` |
| `ipv6_tclass` | `setsockopt(fd, 41, 61, &{0}, 4)` on AF_INET6 | `0` |
| `ipv6_pktopt_4` | `setsockopt(fd, 41, 25, cmsg(IPV6_TCLASS, 4), CMSG_LEN(4))` | `0` |
| `ipv6_pktopt_0` | same with valsize `0` | `0` (CVE-2020-7457 shape — **never race**) |

`SO_SNDBUF`/`SO_RCVBUF` are `0x1001`/`0x1002` on FreeBSD. For the cmsg,
`CMSG_LEN(4) = _ALIGN(sizeof(struct cmsghdr)) + 4 = 16 + 4 = 20` on FreeBSD 11
amd64 (8-byte `_ALIGN`) — derive it from the headers rather than hardcoding 24.
`setsockopt` with a `NULL` value and size 0 already returned `0` for
`SO_REUSEADDR` in Phase 1, so a `0` here is weak evidence; the interesting result
is a *difference* between option families (e.g. `IPV6_2292PKTOPTIONS` accepted vs
`ENOPROTOOPT`).

### P8 — `SIOCGIFINDEX` (optional, ABI risk)

Only if `netgetiflist` cannot yield the index. Read-only ioctl on an AF_INET
`SOCK_DGRAM` fd:

```
ioctl(fd, 0xc0206921 /* SIOCGIFINDEX = _IOWR('i',33,struct ifreq) */, ifreq)
```

`ifreq` = 32 bytes: name at 0 (`"eth0"`/`"wlan0"`, NUL-padded), index returned
at +16. **Caveat:** `ioctl` has never been probed and `fcntl` already failed an
ABI check — treat `-1` as "unknown", not "denied". Do not use any `SIOCS*`
(setter) request.

---

## 10. Ranked candidate list

| # | Candidate | Confidence (reachable) | Confidence (vulnerable on 14.00) | Required prerequisites | Next action |
|---|---|---|---|---|---|
| 1 | **CVE-2026-49412** `IPV6_MSFILTER` UAF | high | **medium (50–60%)** | AF_INET6 socket; `IPV6_JOIN_GROUP` on a real ifindex; `IPV6_MSFILTER nsrcs=0` returns 0; **`thr_new` + 2 threads**; cpuset pinning | P1+P2 this cold boot; then a `thr_new` probe; then race harness |
| 2 | **CVE-2026-3038** PS5 `RTM_GET` stack leak | high (13.60), medium (14.00) | low–medium (15–25%) | `socket(17,3,0)`; live link with an IPv4 route; `write`+`recvfrom` on a socket | P3+P4, one cold boot |
| 3 | **Socket heap-shaping toolkit** | high | n/a (enabler) | `setsockopt` (confirmed), AF_INET6 option path, `sendto` | P7; measure which option sizes are accepted; document zones |
| 4 | **SCTP surface** | unknown | unknown | `socket(..., 132)` positive | P5 (`sock_sctp_*`); if positive, audit `sctp_*` option handlers |
| 5 | **Raw socket surface** | low (privilege-gated) | unknown | raw socket positive | P5 (`sock_raw_*`) |
| 6 | **`netgetiflist`** | high (listed in Phase 1) | unknown | none | P6; use as ifindex oracle, inspect padding for leaks |
| 7 | CVE-2020-7457 `IPV6_2292PKTOPTIONS` | high | **~0 (patched)** | AF_INET6 | P7 only; regression/context |
| — | Poopsploit `netcontrol` | high | 0 (patched 12.02) | — | do not probe |

**WS3 kill criterion** (`PHASE2_PLAN.md` §3): if P2 returns `-1` for every valid
ifindex *and* P4 returns an unchanged, zeroed reply *and* P5 yields no new
family, then the reachable network stack has no known-bug path on 14.00 and WS3
reduces to the heap-shaping toolkit (which is still worth delivering to WS2/WS6).

---

## 11. Open questions

1. Does `thr_new` (`0x1c7`) work in WebContent? Without it, candidate #1 is
   validation-only. This is the single most valuable follow-up probe in WS3.
2. Is the `ioctl` ABI usable? Needed for `SIOCGIFINDEX`; `fcntl` suggests the
   libkernel wrappers may be hooked even though the raw syscall numbers are
   FreeBSD-identical.
3. Is IPv6 enabled on `eth0`/`wlan0`/`lo0` on a retail 14.00 console, and does
   `IPV6_JOIN_GROUP` succeed without a global IPv6 address?
4. What is the real `struct iflist` record size/offset on 14.00 (`0x1e0` vs
   `0x3c0`)? Needed for the ifindex parse.
5. Did Sony backport `in6_mcast.c` from 14.3 between 13.60 and 14.00? A kernel
   dump (WS5) or a patch-diff against 13.60 would answer it directly; a
   reachability probe only answers "handler present".

---

## 12. Sources

**Local**

- `PHASE1_REPORT.md` §3.1–3.5, §5 (sandbox returns, errno limitation)
- `SANDBOX_MAP.md` Batch 1/2, "Final probe status"
- `PHASE2_PLAN.md` §3 WS3, §4 M2.3
- `KERNEL_ROADMAP.md` §2, §4 (network stack listed as surface 4)
- `document/en/ps5/src/core.js` L80–152 (constants, `SYSCALL` table)
- `document/en/ps5/src/userland.js` L258–317 (`socketpair`, `netgetiflist`, `get_current_ip`)
- `document/en/ps5/src/poc/payload.probe6.js` (one-call harness template)

**FreeBSD**

- FreeBSD-SA-26:29.ip6_multicast / CVE-2026-49412 —
  <https://security.FreeBSD.org/advisories/FreeBSD-SA-26:29.ip6_multicast.asc>
- Fix commit `522182827ea1` (stable/14), "in6_mcast: Fix a race in
  in6p_set_source_filter()" —
  <https://cgit.freebsd.org/src/commit/?id=522182827ea173e07668b1ac40a8173c620bb99e>
- `sys/netinet6/in6_mcast.c` @ `releng/11.4` (vulnerable code) —
  <https://cgit.freebsd.org/src/plain/sys/netinet6/in6_mcast.c?h=releng/11.4>
- `sys/netinet6/in6.h`, `sys/netinet/in.h` @ `releng/11.4` (option numbers,
  `struct __msfilterreq`, `struct ipv6_mreq`)
- FreeBSD-SA-26:05.route / CVE-2026-3038 —
  <https://www.freebsd.org/security/advisories/FreeBSD-SA-26:05.route.asc>
- FreeBSD-SA-20:20.ipv6 / CVE-2020-7457 —
  <https://www.freebsd.org/security/advisories/FreeBSD-SA-20:20.ipv6.asc>
- FreeBSD-SA-21:09.accept_filter / CVE-2021-29627 —
  <https://www.mail-archive.com/freebsd-security@freebsd.org/msg07660.html>
- FreeBSD-SA-19:22.mbuf / CVE-2019-5611 —
  <https://www.freebsd.org/security/advisories/FreeBSD-SA-19:22.mbuf.asc>
- FreeBSD-SA-05:04.ifconf / CVE-2005-1126 —
  <https://www.freebsd.org/security/advisories/FreeBSD-SA-05:04.ifconf.asc>

**PlayStation**

- HackerOne #826026 (theflow0, PS4 7.02, CVE-2020-7457) —
  <https://hackerone.com/reports/826026>
- HackerOne #1441103 (theflow0, PS5, same bug, Jan 2022) —
  <https://hackerone.com/reports/1441103>
- Andy Nguyen, "PS4 Kernel RCE exploit", RomHack 2024 (PS4 = FreeBSD 9,
  PS5 = FreeBSD 11; mitigation table) —
  <https://romhack.io/wp-content/uploads/2024/10/Andy-Nguyen-PlayStation-4-Remote-Kernel-Exploitation-RomHack-2024.pdf>
- SpecterDev, "Next-Gen Exploitation: Exploring the PS5 Security Landscape"
  (PS5 based off FreeBSD 11.0; "core & networking mostly untouched"; ~150 custom
  syscalls) — <https://www.slideshare.net/slideshow/next-gen-exploitation-exploring-the-ps5-security-landscape-pdf/269866512>
- PS5 Developer Wiki, "Vulnerabilities" (routing-socket leak; "Maybe since PS5
  FW 14.00"; AF_ROUTE works in the 13.60 browser) —
  <https://www.psdevwiki.com/ps5/Vulnerabilities>
- PS5 Developer Wiki, "Non AF_UNIX domain socket creation disabled in PS4 games"
  (PS4 14.00 / PS5 8.00; browser may be privileged) — same page, §9.1
- PS4 Developer Wiki, "Syscalls" (`sys_netcontrol` 99 double-`fdrop`;
  `sys_socketex` 113; `sys_netgetiflist` 125) —
  <https://www.psdevwiki.com/ps4/Syscalls>
- `ntfargo/Relapse-Exploit`, `src/relapse_exploit.js` (`leakKernelBase`,
  `firstInterfaceAddress`), `src/utils/syscalls.js` —
  <https://github.com/ntfargo/Relapse-Exploit>
- `ufm42/wobkot`, `src/ps5/relapse.js` (`leak_kaddrs`) and issue #16 (routing
  socket needs a live link) — <https://github.com/ufm42/wobkot>
- `SocialMDev/ps5-14.10-research` (AF_ROUTE sanitized on 14.10; `IPV6_MSFILTER`
  probe reached the handler but used ifindex 0; RAW socket claims) —
  <https://github.com/SocialMDev/ps5-14.10-research>
- `ZigZagBoi1/PS5-14.10-Research`, evidence audit (the `af_route` test was
  inconclusive: `write ret=-1`) —
  <https://github.com/ZigZagBoi1/PS5-14.10-Research>
- `Gezine/Luac0re` commit `6fa8db6` ("Fix PS4 14.00 socket error": non-AF_UNIX
  `socket()` is gated per-firmware and is routed through a JIT syscall instead)
  — <https://github.com/Gezine/Luac0re/commit/6fa8db6c021e1ae01864455e03e9c86aa5d33d66>
- Gistre blog, "Lapse: the AIO Kernel Exploit Behind the PS5 Jailbreak"
  (dangling AIO chunk landed in an IPv6 structure; aliased socket pairs via
  socket options) —
  <https://blog.gistre.epita.fr/posts/marco.chan-witzel-2026-07-13-lapse-the-aio-kernel-exploit-behind-the-ps5-jailbreak>
- Relapse coverage (7.00–13.60; 14.00 patched the AIO bug) —
  <https://giovannirapa.com/en/blog/relapse-ps5-13-60>
