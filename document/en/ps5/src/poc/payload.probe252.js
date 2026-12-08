// probe252 — /dev/mp3 open gate + safe query (0x400cb400).
// Round 0: open + errno().
// Round 1: capture round-0 open result/errno while POC_PREV still points at
//          round 0; if open failed, emit no calls so the errno value persists.
const P252_SYS_OPEN = 5;
const P252_SYS_IOCTL = 54;
const P252_O_RDWR = 2;
const P252_QUERY = 0x400cb400;

globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;

let P252_path = 0, P252_out = 0, P252_fd = -2;
let P252_open_ret = -2, P252_open_errno = -2, P252_query_ret = -2, P252_query_errno = -2;

function P252_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function P252_prev(i) {
  const v = globalThis.POC_PREV;
  if (!v || v[i] === null || v[i] === undefined) return null;
  return BigInt.asIntN(64, v[i]);
}
function P252_read_errno(ptrBig) {
  if (ptrBig === null || ptrBig <= 0n || ptrBig > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
  try { return read_uint32(read_memory(Number(ptrBig), 4, 'P252_ERRNO'), 0); } catch (e) { return -2; }
}
function poc_prepare() {
  P252_path = P252_str('/dev/mp3');
  P252_out = malloc(0x10);
  for (let i = 0; i < 0x10; i++) write8(P252_out + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const T = native_context.targets;
  const round = globalThis.POC_ROUND;
  if (round === 0) {
    return [
      { rax: P252_SYS_OPEN, address: T.syscall_wrapper, args: [P252_path, P252_O_RDWR], tag: 'open' },
      { address: T.errno_fn, args: [], tag: 'errno' },
    ];
  }
  // POC_PREV here is round 0's result set.
  const opened = P252_prev(1);
  P252_open_ret = opened === null ? -2 : Number(opened);
  let fd = -1;
  if (opened !== null && opened >= 0n && opened <= BigInt(Number.MAX_SAFE_INTEGER)) fd = Number(opened);
  P252_fd = fd;
  if (fd < 0) {
    P252_open_errno = P252_read_errno(P252_prev(2));
    return []; // keep round-0 errno intact for the read above
  }
  P252_open_errno = 0;
  return [
    { rax: P252_SYS_IOCTL, address: T.syscall_wrapper, args: [fd, P252_QUERY, P252_out], tag: 'query' },
    { address: T.errno_fn, args: [], tag: 'errno' },
  ];
}
function poc_done() { return globalThis.POC_ROUND + 1 >= 2; }
function poc_finish() {
  if (P252_fd >= 0) {
    P252_query_ret = stage_view.getUint32(0xc000 + 1 * 8, true) | 0;
    const lo = stage_view.getUint32(0xc000 + 2 * 8, true);
    const hi = stage_view.getUint32(0xc000 + 2 * 8 + 4, true);
    P252_query_errno = P252_read_errno(BigInt(hi) * 4294967296n + BigInt(lo));
  }
  beacon('P252', `fd=${P252_fd}|open_ret=${P252_open_ret}|open_errno=${P252_open_errno}|qret=${P252_query_ret}|qerrno=${P252_query_errno}`);
}
