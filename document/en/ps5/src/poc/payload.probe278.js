// probe278 — full struct stat for fd 7 and /dev/null, to locate st_rdev.
// Both are char devices; the field that differs (beyond times) is st_rdev.
// R0: open("/dev/null") -> fd
// R1: fstat(fd), fstat(7); beacon the full 0x80 stats.
globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;

let P278_path = 0, P278_null = 0, P278_fd7 = 0;

function P278_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function P278_prev(i) {
  const v = globalThis.POC_PREV;
  if (!v || v[i] === null || v[i] === undefined) return null;
  return BigInt.asIntN(64, v[i]);
}
function poc_prepare() {
  P278_path = P278_str('/dev/null');
  P278_null = malloc(0x80);
  P278_fd7 = malloc(0x80);
  for (let i = 0; i < 0x80; i++) { write8(P278_null + i, 0); write8(P278_fd7 + i, 0); }
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  const round = globalThis.POC_ROUND;
  if (round === 0) {
    return [
      { rax: 5, address: t.syscall_wrapper, args: [P278_path, 0], tag: 'open' },
      { address: t.errno_fn, args: [], tag: 'errno' },
    ];
  }
  const fdN = P278_prev(1);
  const fd = fdN === null ? -1 : Number(fdN);
  return [
    { rax: 189, address: t.syscall_wrapper, args: [fd, P278_null], tag: 'stNull' },
    { rax: 189, address: t.syscall_wrapper, args: [7, P278_fd7], tag: 'st7' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}
function poc_done() { return globalThis.POC_ROUND + 1 >= 2; }
function poc_finish() {
  const base = native_context.stage.backing;
  const hex = (addr, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += ('0' + stage_view.getUint8(addr - base + i).toString(16)).slice(-2);
    return s;
  };
  beacon('P278', `null=${hex(P278_null, 0x80)}|fd7=${hex(P278_fd7, 0x80)}`);
}
