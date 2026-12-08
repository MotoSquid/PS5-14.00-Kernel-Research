# Socket-option path audit — PS5 14.00 (`Neko.1400`)

**Scope:** `setsockopt` / `getsockopt` (`sysent` 0x69 handler `0xffffffff8073b4f0`,
0x76 handler `0xffffffff8073b600`), the per-level option dispatchers
(`sosetopt`/`sogetopt`, `ip_ctloutput`, `ip6_ctloutput`, `tcp_ctloutput`,
`icmp6_ctloutput`) and every option parser they reach.

**Status:** static audit, local-only. No hardware, nothing committed.

**Artefacts used**

| Artefact | Purpose |
|---|---|
| `dump/sysent_1400.csv`, `dump/ghidra_out/syscalls/*.c` | syscall entry/signatures |
| `dump/ghidra_out/functions.csv` | function boundaries (VAs below are unslid text VAs, image base `0xffffffff80210000`) |
| `dump/ghidra_out/audit/*.c`, `dump/ghidra_out/ffffffff*_*.c` | pre-existing decompilations |
| Ghidra 12.2 headless (read-only copy of the project) | fresh decompilation of handlers not in the corpus (`research/.tmp_decomp/*.c`) |
| `objdump -D -b binary -m i386:x86-64` on extracted slices | ground truth where the decompiler was ambiguous |
| `dump/freebsd/*`, plus releng/11.4 and main sources fetched to `research/.tmp_decomp/` | comparison (`uipc_socket.c`, `ip_output.c`, `ip_options.c`, `in_mcast.c`, `in6_mcast.c`, `ip6_output.c`, `in6.h`, `socket.h`, `socketvar.h`) |

Decompiler file names for the functions added in this audit are in
`research/.tmp_decomp/` (`<VA>.c`). Line numbers quoted below refer to those
files; the VAs are authoritative.

Key structure offsets recovered from the binary (PS5 layout differs from
11.4 stock):

```
struct socket:  so_count +0x000, so_type +0x004, <u16 +0x006>,
                so_options +0x008 (u32), so_linger +0x00c, so_state +0x010,
                so_pcb +0x018, so_proto +0x028, so_rcv +0x088, so_snd +0x1d0,
                so_fibnum +0x368, so_user_cookie +0x36c, so_accf +0x340,
                "socketName" +0x4c0 (32 bytes), family +0x4f4
struct sockbuf: sb_mtx +0x068, sb_hiwat +0x0cc, sb_lowat +0x0e4,
                sb_timeo +0x0e8, sb_flags +0x0f0
struct inpcb:   inp lock +0x180, in6p_outputopts +0x120, in6p_moptions +0x128,
                in6p_icmp6filt +0x130, inp_options +0x108
struct mbuf:    m_next +0x00, m_data +0x10, m_len +0x18, m_flags +0x1c
```

Sony's `sosetopt`/`sogetopt` ABI is `(so, sopt[, td])`, while `sopt` keeps the
FreeBSD 11.4 layout: dir +0x00, level +0x04, name +0x08, val +0x10,
valsize +0x18, td +0x20.

---

## 0. Executive summary

* The classic FreeBSD 11.4 parsers are present and, with three exceptions, are
  faithful to upstream: every user length/count is checked, every heap object
  is allocated with the same length that is later copied into it.
* Two upstream vulnerabilities in this area are **patched** in this kernel and
  are *not* re-reported: CVE-2020-7457 (`IPV6_2292PKTOPTIONS`, `ip6_pcbopts`
  is called under the inp write lock: `0xffffffff8083f58x`) and
  CVE-2026-49412 (`IPV6_MSFILTER`, copyin/malloc now happen before the
  `im6o_match_group` lookup and no lock is dropped:
  `0xffffffff80b0f490`, `0xffffffff80b1d730`).
* **No deterministic, unprivileged heap overflow could be proven.** What was
  found instead:
  1. a genuine **write-after-free** in the multicast membership-array growth
     helpers (`im6o_grow`/`imo_grow`) when one of two `M_NOWAIT` `realloc()`s
     fails — conditional on allocator failure, not deterministic;
  2. a **user-controllable sandbox-filter bypass**: bit 23 of the option name
     is treated as a “trusted” flag by the Sony policy hook, skips the
     socket-option block-list (and the audit log), and is cleared before the
     real handler runs — not memory corruption, but it widens reachability
     (e.g. it re-enables `IPV6_JOIN_GROUP` for sandboxed processes);
  3. a **kernel memory leak** in the RFC2292 destination-option path
     (`ip6_clearpktopts` has no `IPV6_2292DSTOPTS` alias) — leak/DoS only,
     and privilege-gated.
* Everything else is either validated, privileged, a getter, or dead code
  (Sony stubbed `SO_ACCEPTFILTER`). See §3 for explicit negative results.

---

## 1. Audited options and length/count validation

Legend for **Verdict**: OK = validated as upstream; P = privileged
(`PRIV_NETINET_*` / raw socket); G = getter only; D = dead/stubbed;
**C** = candidate (see §2).

### 1.1 `SOL_SOCKET` (level `0xffff`) — `sosetopt 0xffffffff80713b60`, `sogetopt 0xffffffff80714b00`

| name | option | handling / validation | Verdict |
|---|---|---|---|
| `0x0001` | SO_DEBUG | `sooptcopyin(4,4)`, bit set/clear in `so_options` | OK |
| `0x0004` | SO_REUSEADDR | idem | OK |
| `0x0008` | SO_KEEPALIVE | idem | OK |
| `0x0010` | SO_DONTROUTE | idem | OK |
| `0x0020` | SO_BROADCAST | idem | OK |
| `0x0040` | SO_USELOOPBACK | idem | OK |
| `0x0080` | SO_LINGER | `sooptcopyin(8,8)`; `l_linger ∈ [0, min(USHRT_MAX, INT_MAX/hz)]`; stores `so_linger`(+0xc), SO_LINGER bit(+8) | OK |
| `0x0100` | SO_OOBINLINE | `sooptcopyin(4,4)` | OK |
| `0x0200` | SO_REUSEPORT | idem | OK |
| `0x0400` | SO_TIMESTAMP | idem | OK |
| `0x0800` | SO_NOSIGPIPE | idem | OK |
| `0x1000` | SO_ACCEPTFILTER | `FUN_80d2bee0`: `sooptcopyin(0x100,0x100)` into a 0x100 heap buffer, forces NULs at +0xf/+0xff, frees it, **returns ENOENT; never installs a filter** | D (dead) |
| `0x1001` | SO_SNDBUF | `sooptcopyin(4,4)`, `val ≥ 1`, clamped to `MAX_SOCKBUF=0x80000`, `sbreserve(&so_snd, …)` | OK |
| `0x1002` | SO_RCVBUF | idem for `so_rcv` | OK |
| `0x1003` | SO_SNDLOWAT | `sooptcopyin(4,4)`, `min(val, sb_hiwat)`, `sb_mtx` held | OK |
| `0x1004` | SO_RCVLOWAT | idem | OK |
| `0x1005/6` | SO_SND/RCVTIMEO | `sooptcopyin(16,16)`; `tv_sec ≥ 0`, `0 ≤ tv_usec < 1e6` | OK |
| `0x1007` | SO_ERROR | G, 4 bytes from `so_error`(+0x76), cleared | G |
| `0x1008` | SO_TYPE | G, 4 bytes from `so_type`(+4) | G |
| `0x1011/12/13` | SO_LISTENQ* | G, 4 bytes each | G |
| `0x1014` | SO_SETFIB | `sooptcopyin(4,4)`, `0 ≤ val < rt_numfibs`, domain ∈ {PF_INET,PF_ROUTE,PF_INET6} | OK |
| `0x1015` | SO_USER_COOKIE | `sooptcopyin(4,4)` | OK |
| `0x1016` | SO_PROTOCOL | G only (`pr_protocol`) | G |
| `0x1017` | SO_TS_CLOCK | `sooptcopyin(4,4)`, `0 ≤ val ≤ 3` | OK |
| `0xfffe` (custom level) | single-bit set | name must have POPCOUNT 1 and valsize = 4; `so_options`-style 16-bit OR/AND **at `so+0x6`** (not the `so+0x8` option word) | see §3.4 |
| `0x1105/06/08/09` (private) | millisecond timeout | `sooptcopyin(4,4)`, conversion checked (`sec≥0`, `usec<1e6`) | OK |
| `0x1107` (private) | error get | G, `so_error`(+0x76) | G |
| `0x1200` (private) | flag bit | `sooptcopyin(4,4)`, bit 0x100 of `so+0x10` | OK |
| `0x1201` (private) | profile index | `sooptcopyin(4,4)`; negative ⇒ only `-1`; else `val ≤ 0xf + 4*cred_flag`; stored at `so+0x49c`, then `FUN_805593e0` caches `&table[idx]` at `so+0x3a8` | OK |
| `0x1202` (private) | socket name | `sooptcopyin(so+0x4c0, 0x1f, min 1)` + NUL at `so+0x4de` (in-bounds for the 32-byte field) | OK |
| `0x1203` (private) | int | `sooptcopyin(4,4)`; bounds `0x17…0x1f` per credential flag | OK |
| `0x1300` (private) | int | `sooptcopyin(4,4)`, `val ≤ 15` | OK |
| `0x1301` (private) | flag | `sooptcopyin(4,4)`, bit 0x1000000 of `so+0x10` | OK |
| `0x1302/03/04/05` (private) | buffer force | `sooptcopyin(4,4)`, `sbreserve(&so_snd or &so_rcv, …)`, then clears `SB_AUTOSIZE` | OK |

### 1.2 `IPPROTO_IP` (level 0) — `ip_ctloutput 0xffffffff80bc43e0`

| name | option | handling / validation | Verdict |
|---|---|---|---|
| 1 / 8 | IP_OPTIONS / IP_RETOPTS | SET: `valsize ≤ 224`, `m_get` mbuf, `sooptcopyin`, `ip_pcbopts` under inp write lock. GET: `m_copym` of stored mbuf, `sooptcopyout(m_len)`. Parser (`ip_pcbopts 0xffffffff80a6b650`): `m_len % 4 == 0`, `m_data+4+m_len < mbuf+0x100`, per-option `2 ≤ optlen ≤ cnt`, LSRR/SSRR `optlen ≥ 7`, final `m_len ≤ 44`. | OK |
| 2 | IP_HDRINCL | `sooptcopyin(4,4)`, INP_HDRINCL bit | OK |
| 3/4/20/23/24/25/26/… | TOS, TTL, RECV*, DONTFRAG, BINDANY, … | `sooptcopyin(4,4)`, range checks where needed | OK |
| 9/10/11/12/13/14/70/71/72/73/74/80-85 | multicast / `IP_MSFILTER` | `inp_setmoptions 0xffffffff80b1c170`; buffers: `ip_mreq` 8, `ip_mreq_source` 12, `group_req` 0x88, `group_source_req` 0x108 (stack, ends exactly at canary), `__msfilterreq` 0x98; `msfr_nsrcs ≤ 128`, `malloc(nsrcs*128)`, `copyin` before lookup | OK (MSFILTER patched) |
| 19 | IP_PORTRANGE | `sooptcopyin(4,4)`, enum check | OK |

### 1.3 `IPPROTO_IPV6` (level 41) — `ip6_ctloutput 0xffffffff8083f0c0`

SET table extracted from the jump table at `0xffffffff8195b000` (indices =
option − 4, 0…0x51); GET table at `0xffffffff8195ad64`.

| opt | option | handling / validation | Verdict |
|---|---|---|---|
| 4 | IPV6_UNICAST_HOPS | `sooptcopyin(4,4)`, `-1 ≤ v ≤ 255` | OK |
| 9/10/11 | MULTICAST_IF/HOPS/LOOP | `ip6_setmoptions 0xffffffff80b0e3d0`: 4 bytes, ifindex ≤ V_if_index, hop/loop range | OK |
| 12/13 | JOIN/LEAVE_GROUP | `ip6_setmoptions`: `ipv6_mreq` 0x14 validated (family 28, len 28), ifindex, multicast addr; membership array growth (see §2.1) | **C** |
| 19/20/22/23/24 | 2292 PKTINFO/HOPLIMIT/HOPOPTS/DSTOPTS/RTHDR | boolean form only: `sooptcopyin(4,4)` sets IN6P_* flags | OK |
| 25 | IPV6_2292PKTOPTIONS | size capped by `IPV6_PKTOPTIONS_MBUF_LIMIT`; `soopt_getm`/`soopt_mcopyin` (mbuf cluster if >MLEN=224, m_len ≤ MCLBYTES=2048); `ip6_pcbopts` **under inp write lock**; cmsg iterator requires `m_len ≥ 16`, `cmsg_len ≤ m_len`, len = cmsg_len−16 | OK (patched CVE-2020-7457) |
| 35 | IPV6_RTHDRDSTOPTS | advanced buffer path (below), `PRIV_NETINET_SETHDROPTS` unless cred==NULL | P |
| 36-41 | RECV{PKTINFO,HOPLIMIT,RTHDR,HOPOPTS,DSTOPTS,RTHDRDSTOPTS} | `sooptcopyin(4,4)` booleans (privilege for 39/40/41) | OK/P |
| 42 | IPV6_USE_MIN_MTU | `ip6_setpktopt`: 4 bytes, enum | OK |
| 44 | IPV6_PATHMTU | GET only: builds 32-byte `ip6_mtuinfo`, copyout | G |
| 46 | IPV6_PKTINFO | 20-byte fixed; ifindex ≤ V_if_index; ifnet lookup; multicast addr rejected; `malloc(20)`+copy | OK |
| 47 | IPV6_HOPLIMIT | 4 bytes, `-1 ≤ v ≤ 255` | OK |
| 48 | IPV6_NEXTHOP | `PRIV_NETINET_SETHDROPTS`; × cmsg/sockopt: `len ≥ 16`, `len ≥ *buf`, family 28, `sa_len == 28`, unicast; `malloc(sa_len)`+copy | P |
| 49 | IPV6_HOPOPTS | priv; `len == (ip6h_len+1)*8`; `malloc(len)`+copy | P |
| 50 | IPV6_DSTOPTS | priv; `len == (ip6d_len+1)*8`; `malloc(len)`+copy | P |
| 51 | IPV6_RTHDR | priv; type 0 only; `len == (ip6r_len+1)*8`, `len>0`, even, `len/2==segleft`; `malloc(len)`+copy | P |
| 52 | IPV6_PKTOPTIONS | **not in the SET jump table** — falls to default → `ENOPROTOOPT` (Sony only implements the 2292 form) | D |
| 57 | IPV6_RECVTCLASS | 4 bytes | OK |
| 61/62/63 | TCLASS/DONTFRAG/PREFER_TEMPADDR | 4 bytes, enums | OK |
| 64 | IPV6_BINDANY | 4 bytes, `PRIV_NETINET_BINDANY` | P |
| 65 | IPV6_SETFIB | 4 bytes, `< rt_numfibs` | OK |
| 70 | IPV6_USE_MIN_MTU (alias list) | 4 bytes | OK |
| 74 | IPV6_MSFILTER | `ip6_setmsfilter 0xffffffff80b0f490`: `__msfilterreq` 0x98, `nsrcs ≤ 128`, `malloc(nsrcs*128)`, sources copied **before** `im6o_match_group`, no unlock | OK (patched CVE-2026-49412) |
| 80-85 | MCAST_* | `ip6_setmoptions`; 0x88/0x108 structs validated exactly like IPv4 | OK |

GET side of `ip6_ctloutput`: fixed 4-byte booleans; `ip6_getpcbopt`
(35/42/46/48-51/61-63) allocates `(ip6e_len+1)*8` or `sa_len` **derived from the
stored option header** (validated at set time) and copies that exact length
under the inp read lock; `IPV6_MSFILTER` GET (`0xffffffff80b0df80`) clamps
`nsrcs` to 128, `malloc(nsrcs*128)`, walks the RB tree with a remaining-count
guard, `copyout(nsrcs*128)`.

### 1.4 `IPPROTO_TCP` / `IPPROTO_UDP` / `IPPROTO_ICMPV6`

| level | option | handling / validation | Verdict |
|---|---|---|---|
| TCP (6) | `0x2000` TCP_FUNCTION_BLK | `sooptcopyin(0x24,0x24)` (name[32]+pcbcnt); lookup by name, refcount-swap of `tcp_functions` at `inp+0x240` designed as upstream; **name is not required to be NUL-terminated in the last byte of the 32-byte name** (cf. upstream `tcp_usrreq.c` check) → bounded `strnlen` over-read only, no write | OK (minor) |
| TCP | all other names | delegated to `ip_ctloutput`/`ip6_ctloutput`; `IPV6_USE_MIN_MTU` special-case writes `tp->t_maxseg` bounded | OK |
| UDP (17) | — | `udp_ctloutput 0xffffffff80ca45a0` only forwards to IP/IPv6; no UDP-private setsockopt | OK |
| ICMPV6 (58) | 18 ICMP6_FILTER | `icmp6_ctloutput 0xffffffff80d6a220` → `0xffffffff80a625b0`: requires `valsize == 32`, `sooptcopyin(32,32)` into a 32-byte stack buffer, then copies 32 bytes to `*(in6p+0x130)`; **no NULL check on that pointer** | P (raw ICMPv6); see §2.3 |
| ICMPV6 | 26 IPV6_CHECKSUM | `ip6_raw_ctloutput 0xffffffff80840240`: 4 bytes, even/`≥ -1`, ICMPv6 requires 2 | OK |

---

## 2. Ranked candidate bugs

### 2.1 `im6o_grow()` / `imo_grow()` — dangling membership arrays after a partial `realloc()` (write-after-free)

**Where**

* `ip6_setmoptions` = `0xffffffff80b0e3d0` (case 0xc = `IPV6_JOIN_GROUP`/`MCAST_JOIN_GROUP`/`MCAST_JOIN_SOURCE_GROUP`), growth helper `im6o_grow` = **`0xffffffff80b0f8b0`**.
* `inp_setmoptions` = `0xffffffff80b1c170` (case 0xc/0x46/0x50/0x52), growth helper `imo_grow` = **`0xffffffff80b1e460`**.

**Code (decompiled `im6o_grow`, `research/.tmp_decomp/ffffffff80b0f8b0.c`;
`imo_grow` is byte-for-byte the same shape with offsets +0x1c/+0x20/+0x28):**

```c
uVar2 = *(ushort *)(imo + 0xc);                 /* im6o_max_memberships      */
if (uVar2 < 0x800) {
    lVar1 = (u32)uVar2 * 2 + 1;                 /* newmax                    */
    lVar5 = realloc(imo->im6o_membership, lVar1 * 8,   M_IP6MOPTS, M_NOWAIT);
    lVar6 = realloc(imo->im6o_mfilters,   lVar1 * 0x18, M_IN6MFILTER, M_NOWAIT);
    if (lVar6 != 0 && lVar5 != 0) {
        /* init new filter slots, then: */
        imo->im6o_max_memberships = (short)lVar1;
        imo->im6o_membership = lVar5;
        imo->im6o_mfilters    = lVar6;
    }
    if (lVar5 != 0 && lVar6 != 0) return 0;
    if (lVar5 != 0) free(lVar5, M_IP6MOPTS);    /* <-- frees the NEW array   */
    if (lVar6 != 0) free(lVar6, M_IN6MFILTER);
}
return 0x3b;                                    /* ETOOMANYREFS              */
```

**Why it is a write.** `realloc(p, n)` frees `p` on success. If exactly one of
the two reallocations succeeds, the successful new block is freed on the error
path while `imo->im6o_membership` / `imo->im6o_mfilters` still hold the **old**
pointer (or, when `realloc` returned the same address, the just-freed block).
The membership count and max are left unchanged (`num == max`). The very next
join on the same socket enters this path again and calls
`realloc(imo->im6o_membership, …)` on a freed pointer (heap metadata read +
unlink/free), and a leave/join first does
`imo->im6o_membership[idx] = NULL` / `mfilters[idx] = …` — direct stores into
freed memory. Both are writes, not leaves.

**Reachability.** `IPV6_JOIN_GROUP` (12) / `MCAST_JOIN_GROUP` (80) on an
`AF_INET6, SOCK_DGRAM` socket (no privilege), or `IP_ADD_MEMBERSHIP` (12) /
`MCAST_JOIN_GROUP` (80) on `AF_INET, SOCK_DGRAM`. Join distinct groups until
`num == max` (31 → 63 → … → 2047; the helper only grows while `max < 0x800`,
so the last growth is 2047 → 4095), then force one of the two `M_NOWAIT`
reallocations to fail.

**Trigger sketch**

1. `s = socket(AF_INET6, SOCK_DGRAM, 0)` (or `AF_INET`).
2. Join `224.0.0.(1+i)` / `ff02::1:xxxx` groups `i = 0 … 2046`; membership array
   grows 31→63→…→2047.
3. Exhaust/defragment the kernel allocator from a second thread so that one of
   `realloc(32760)` / `realloc(98280)` returns NULL; the two sizes are in
   different malloc buckets (≤4 KiB kmem vs. page-backed), so a targeted
   `M_NOWAIT` failure of only one is possible.
4. The failing join returns `ETOOMANYREFS` but the socket keeps a dangling
   array pointer. The next join retries `realloc(dangling, …)`; a leave then
   writes `imo_membership[idx]`/`imo_mfilters[idx]` through freed memory.

**Confidence:** medium on the bug, low-medium on practical reliability. This
matches no published FreeBSD CVE (the arrays were rewritten after 11.4), and
the window between the two reallocations is small, so it needs heap grooming.
It is nevertheless the only code path found that yields a real kernel *write*
through an unprivileged socket option.

### 2.2 Sandbox socket-option filter is bypassable via bit 23 of the option name (policy bypass, not memory corruption)

**Where:** `FUN_ffffffff80e60080` (called at the top of both
`sosetopt`/`sogetopt`, line 28 of `sys69_setsockopt.c` and line 26 of
`sys76_getsockopt.c`).

**Code** (`research/.tmp_decomp/ffffffff80e60080.c` lines 20–37):

```c
uVar7 = sopt->sopt_level;
if ((((uVar7 < 0x2a) && ((0x20000020041UL >> (uVar7 & 0x3f)) & 1)) ||
     (uVar7 - 0xfffe < 2 || uVar7 == 0xff)) &&
    ((*(byte *)(sopt + 0xa) & 0x80) != 0)) {   /* sopt_name bit 23 */
        *trusted = 1;
        *(byte *)(sopt + 0xa) &= 0x7f;         /* clear the bit  */
}
...
if (*trusted != 0) return 0;                   /* skip block-list + audit */
```

`0x20000020041` covers levels 0 (IP), 6 (TCP), 17 (UDP), 41 (IPV6). For a
sandboxed credential the hook otherwise silently swallows a block-list of
options by returning `0xfffffffe` (which `sosetopt` converts to success without
applying the option) and skips `FUN_809c6240` (the sopt audit). A caller that
passes `name | 0x800000` is treated as trusted and the block-list/audit is
skipped; the bit is cleared, so the real handler sees the unmodified name.

**Impact:** not memory corruption by itself. It re-enables, for a sandboxed
process, options the filter otherwise drops — including `IPV6_JOIN_GROUP` (12)
and `IP_OPTIONS`, which are the entry points for 2.1 and for the classic
option parsers. Any privilege check inside the individual handlers still
applies, so this does not by itself grant `IPV6_HOPOPTS`/`NEXTHOP`/raw sockets.

### 2.3 `ip6_clearpktopts()` misses the `IPV6_2292DSTOPTS` alias — repeated destination-option sets leak kernel memory (leak/DoS, not a write)

**Where:** `ip6_clearpktopts` = `0xffffffff80840380`; `ip6_setpktopt` =
`0xffffffff80840970`, DSTOPTS case at lines 207–242 of
`research/.tmp_decomp/ffffffff80840970.c`.

`ip6_clearpktopts()` implements only `IPV6_PKTINFO(46), HOPLIMIT(47),
NEXTHOP(48), HOPOPTS(49), RTHDRDSTOPTS(35), RTHDR(51), DSTOPTS(50), TCLASS(61),
-1` (confirmed against the 11.4 source, which has the same gap). In
`ip6_setpktopt`, `IPV6_2292DSTOPTS` (23) is handled together with
`IPV6_DSTOPTS`/`IPV6_RTHDRDSTOPTS`:

```c
FUN_80840380(opt, optname);          /* no-op for optname == 23            */
lVar5 = malloc(param_3, zone, 1);    /* always a fresh buffer               */
*plVar6 = lVar5;                     /* overwrite dest1/dest2, old leaked   */
```

Each `sendmsg()` ancillary-data item with `IPV6_2292DSTOPTS` (the sticky
socket-option path treats 23 as a boolean and never reaches `ip6_setpktopt`)
drops the previous 8…2048-byte `M_IP6OPT` allocation.
`PRIV_NETINET_SETHDROPTS` is required (cred != NULL for userland), so this is
privilege-gated. Not a write primitive; recorded because it is a genuine
leak that could be used for heap shaping/DoS.

---

## 3. Explicit “no bug found” conclusions

### 3.1 `sys_setsockopt` / `sys_getsockopt` wrappers

`sys69_setsockopt.c` checks `(val == NULL && valsize != 0)`, rejects
`valsize < 0`, obtains the socket through `getsock_cap`
(`0xffffffff80738140`), builds the 7-word `sockopt` (dir=1), calls
`sosetopt(so,&sopt,td)`, drops the file reference with the standard
`f_count` xadd/free, and (for audited creds) calls `FUN_809c6260`. `sys76`
copies in the user `socklen_t`, rejects negative values, calls `sogetopt`, and
copies the updated length back. No length is used before being checked; no
pointer is used after the `fdrop`. OK.

### 3.2 `sosetopt`/`sogetopt` `SOL_SOCKET` core

Every option uses `sooptcopyin(sopt, dst, len, minlen)` where `minlen == len`
(fixed-size options) or a safe minimum; `sooptcopyin` itself
(`0xffffffff80713ae0`) returns EINVAL when `valsize < minlen`, truncates to
`len`, and updates `sopt_valsize`. `sooptcopyout`
(`0xffffffff80714a80`) truncates to `sopt_valsize`. Per-option checks reproduce
11.4 (`val ≥ 1` for buffers/low-water, linger bounds, timeval bounds, FIB
bounds, TS-clock enum). The Sony-private options store fixed 4-byte values at
fixed socket offsets; `0x1202` is the only string copy and is bounded to 31
bytes into the 32-byte `socketName` field with an in-bounds NUL. No overflow.

### 3.3 IPv4/IPv6 multicast join/leave/block paths (other than 2.1)

Struct sizes and copy targets were checked against the disassembly, not just
the decompiler: `struct group_req` 0x88, `struct group_source_req` 0x108
(stack destinations `rbp-0x180`/`rbp-0x138`, buffers end exactly at the stack
canary), `struct __msfilterreq` 0x98, `ip_mreq` 8, `ip_mreq_source` 12,
`ipv6_mreq` 0x14. Address family/length checks match 11.4. `im6o_match_group`
uses the count stored at `imo+0xa`; the compaction in the leave path
(`0xffffffff80b0e3d0` lines 360–390) is bounded by the current count. `imo`
allocation (`0xffffffff80b0f330`) always allocates the two 31-entry arrays and
sets `max = 31`, so the join path never sees a NULL array.

### 3.4 `level 0xfffe` single-bit interface

`sosetopt` (byte sequence at `0xffffffff80714020`) and `sogetopt`
(`0xffffffff80714bce`) read/modify a 16-bit field at `so+0x6`, selected by a
name with POPCOUNT 1, under the `so+0xf0` lock. This is **not** `so_state`
(`u32` at `so+0x10`, verified in `soshutdown 0xffffffff807138a0`:
`mov r12d,[so+0x10]; test r12b,0xe`) and **not** FreeBSD's `so_options` word
(`u32` at `so+0x8`, verified by the SO_LINGER setter/getter at
`0xffffffff807142d1` / `0xffffffff80714f65`). No code found interprets
`so+0x6` as a pointer, length or state machine; it behaves as an unused /
Sony-private 16-bit word. Reachable unprivileged, but no memory-corruption
effect could be demonstrated, so it is not ranked as a candidate.

### 3.5 IPv6 packet-option parsers (`ip6_setpktopt 0xffffffff80840970`)

All heap writes are `malloc(n)` followed by `memcpy(n)` with the same `n`,
where `n` is one of: 20 (`PKTINFO`), 4 (HOPLIMIT/TCLASS/MINMTU/DONTFRAG/PREF),
`sa_len` with `sa_len == 28` (NEXTHOP), or `(hdr_len+1)*8` with
`len == (hdr_len+1)*8` (HOPOPTS/DSTOPTS/RTHDR). The cmsg iterator
(`0xffffffff80840850`) validates `m_next == NULL`, `m_len ≥ 16`,
`cmsg_len ≤ m_len`, and computes `len = cmsg_len-16`; negative lengths are
rejected by every case (`len == 0` clears, `len < 16`/`len != fixed` returns
EINVAL). GET (`ip6_getpcbopt`, inlined in `ip6_ctloutput`) allocates from the
stored header, which was validated at set time, and copies under the inp read
lock before unlocking. OK.

### 3.6 CVE-2020-7457 and CVE-2026-49412 (already known, verified patched)

* `IPV6_2292PKTOPTIONS` SET: `0xffffffff8083f58x` locks `in6p+0x180`, calls
  `ip6_pcbopts 0xffffffff8083ffc0`, unlocks, then `m_freem`. The 11.4 pre-fix
  code called `ip6_pcbopts` unlocked.
* `IPV6_MSFILTER` SET: `0xffffffff80b0f490` copyins the 0x98 request and the
  128-byte source vector **before** taking the inp lock and doing
  `im6o_match_group`; no unlock happens between lookup and use. IPv4
  `inp_setmsfilter 0xffffffff80b1d730` has the same restructured shape.
* GET variants (`0xffffffff80b0df80`, `0xffffffff80b1bc40`) re-read the
  `im6o_memberships`/`imo_mfilters` pointers from the inpcb after re-locking;
  the stale local is the `ip6_moptions`/`ip_moptions` object, which no
  concurrent setsockopt frees (only socket detach does, and the syscall holds
  the file reference). No exploitable UAF found there.

### 3.7 `SO_ACCEPTFILTER`

`do_setopt_accept_filter 0xffffffff80d2bee0` never installs a filter and
always returns ENOENT; the getter's fast path (`~so_options & 0x1002) == 0`)
cannot become true. CVE-2021-29627 (double free in `accf_create` error path)
is therefore not present. Dead code.

### 3.8 `ICMP6_FILTER`

The 32-byte write at `0xffffffff80a62655` is conditional on
`in6p->in6p_icmp6filt` being non-NULL. `icmp6_attach()` allocates it at attach
time and fails attach if the allocation fails, and this `pr_ctloutput` is only
reachable through the `SOCK_RAW/IPPROTO_ICMPV6` protosw (raw socket creation is
privileged). No NULL-pointer path for an unprivileged user was found. (If a
future change makes the filter lazily allocated, this becomes a fixed-address
NULL write; recorded only for completeness.)

### 3.9 Not-in-scope finds

* `socketex` (`sys0x71`) copies up to 32 bytes of user string into
  `so+0x4c0` with `copyinstr(..., 0x20, ...)` — in-bounds.
* The telemetry function `0xffffffff809c64b0` uses `strnlen(so+0x4c0, 0x40)`
  on the 32-byte field (line 164), i.e. a possible 32-byte kernel-heap
  over-read serialized as `socketName`; this is an info-leak class, not a
  write, and the producer (`sosetopt 0x1202` / `socketex`) always terminates
  the string within the field.
* `tcp_ctloutput` (`0xffffffff80ae8fc0`) `TCP_FUNCTION_BLK` copies 0x24 bytes
  into a 0x24 stack object; the name is looked up by a bounded helper. No
  OOB write; the only deviation from upstream is the lack of the
  “last name byte must be NUL” check, which can only over-read the stack
  buffer inside the name lookup.

---

## 4. Method notes / caveats

* All VAs are unslid text addresses from `dump/ghidra_out/functions.csv`.
  The kernel ELF has no section headers; slices were disassembled with
  `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=<VA>`.
* The Sony kernel is **not** stock 11.4: `struct socket` has `so_count` first,
  a 32-bit `so_options`, a moved `so_family` (+0x4f4) and many Sony-private
  socket fields; `sosetopt`/`sogetopt` take an extra `thread *`. Comparisons
  with 11.4 were therefore done at the level of individual checks and copies,
  not by assuming struct layout.
* The unprivileged reachability conclusions assume the WebContent sandbox
  (`uid 1`): `AF_INET`/`AF_INET6` `SOCK_DGRAM`/`SOCK_STREAM` sockets are
  creatable; raw sockets and `PRIV_NETINET_SETHDROPTS`/`PRIV_NETINET_RAW`
  are not. The sandbox option filter itself is bypassable (§2.2) but the
  per-handler privilege checks are not.
* No claim in §2 is backed only by decompiler output: the realloc sequence,
  the option-name bit test, and the `clearpktopts` case list were all confirmed
  in the disassembly.
