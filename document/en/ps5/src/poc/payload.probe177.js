// probe177 — is the Lapse rthdr/pktopts primitive reachable from this process?
//
// Lapse (Y2JB payloads/lapse.js) uses:
//   socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
//   setsockopt(IPPROTO_IPV6, IPV6_RTHDR, build_rthdr(...))   // stage 1 reclaim
//   setsockopt(IPPROTO_IPV6, IPV6_TCLASS / IPV6_PKTINFO)     // stage 4 ARW
//
// probe175 used a zero 120-byte buffer and got EPERM for the header options.
// This probe uses Lapse's exact socket and a valid build_rthdr, then the two
// later options, and reports the trailing errno (from the rthdr call).
//
// Expected:
//   sock   ret=7 (or another fd; negative = socket failed)
//   tclass ret=0 or -1
//   pktinf ret=0 or -1
//   rthdr  ret=0 or -1
//   errno  = errno of the rthdr call (1 EPERM = privilege gate)
const p177_SOCKET = 97;
const p177_SETSOCKOPT = 105;
const p177_AF_INET6 = 28;
const p177_SOCK_DGRAM = 2;
const p177_IPPROTO_UDP = 17;
const p177_IPPROTO_IPV6 = 41;
const p177_IPV6_RTHDR = 51;
const p177_IPV6_TCLASS = 61;
const p177_IPV6_PKTINFO = 46;
const p177_FD = 5; // observed socket() return in this harness (probe177 run 1)

function poc_run() {
  const W = native_context.targets.syscall_wrapper;

  // build_rthdr(buf, 0x80): len = ((0x80>>3)-1)&~1 = 0x0e, actual = 0x78
  const buf = malloc(0x80);
  const size = 0x80;
  const len = ((size >> 3) - 1) & ~1;
  const actual = (len + 1) << 3;
  write8(buf + 0, 0);
  write8(buf + 1, len);
  write8(buf + 2, 0);
  write8(buf + 3, len >> 1);

  const tclass = malloc(4);
  write32(tclass, 0);

  const pktinfo = malloc(0x14);
  for (let i = 0; i < 0x14; i++) write8(pktinfo + i, 0);

  const calls = [];
  calls.push({
    rax: p177_SOCKET,
    address: W,
    args: [p177_AF_INET6, p177_SOCK_DGRAM, p177_IPPROTO_UDP],
    tag: 'sock',
  });
  calls.push({
    rax: p177_SETSOCKOPT,
    address: W,
    args: [p177_FD, p177_IPPROTO_IPV6, p177_IPV6_TCLASS, tclass, 4],
    tag: 'tclass',
  });
  calls.push({
    rax: p177_SETSOCKOPT,
    address: W,
    args: [p177_FD, p177_IPPROTO_IPV6, p177_IPV6_PKTINFO, pktinfo, 0x14],
    tag: 'pktinf',
  });
  calls.push({
    rax: p177_SETSOCKOPT,
    address: W,
    args: [p177_FD, p177_IPPROTO_IPV6, p177_IPV6_RTHDR, buf, actual],
    tag: 'rthdr',
  });
  calls.push({ address: native_context.targets.errno_fn, args: [], tag: 'errno' });
  return calls;
}
