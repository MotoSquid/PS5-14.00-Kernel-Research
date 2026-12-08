// probe277 — identify fd 7's char device by comparing its fstat with the jail's
// /dev nodes. R0 opens the nodes; R1 fstats the returned fds + fd 7 + fd 4.
// The stat hex (dev/ino/mode) that matches fd 7 names the device.
const P277_PATHS = ['/dev/rng', '/dev/dce', '/dev/sce_zlib', '/dev/camera', '/dev/dmem0'];

globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;

let P277_paths = [], P277_st = [];

function P277_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function P277_prev(i) {
  const v = globalThis.POC_PREV;
  if (!v || v[i] === null || v[i] === undefined) return null;
  return BigInt.asIntN(64, v[i]);
}
function poc_prepare() {
  P277_paths = P277_PATHS.map(P277_str);
  P277_st = [];
  for (let i = 0; i < 7; i++) {
    const p = malloc(0x80);
    for (let j = 0; j < 0x80; j++) write8(p + j, 0);
    P277_st.push(p);
  }
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  const round = globalThis.POC_ROUND;
  if (round === 0) {
    const calls = [];
    for (let i = 0; i < P277_paths.length; i++) {
      calls.push({ rax: 5, address: t.syscall_wrapper, args: [P277_paths[i], 0], tag: 'op' + i });
    }
    calls.push({ address: t.errno_fn, args: [], tag: 'errno' });
    return calls;
  }
  const calls = [];
  for (let i = 0; i < P277_paths.length; i++) {
    const fdN = P277_prev(1 + i);
    const fd = fdN === null ? -1 : Number(fdN);
    calls.push({ rax: 189, address: t.syscall_wrapper, args: [fd, P277_st[i]], tag: 'st' + i });
  }
  calls.push({ rax: 189, address: t.syscall_wrapper, args: [7, P277_st[5]], tag: 'st7' });
  calls.push({ rax: 189, address: t.syscall_wrapper, args: [4, P277_st[6]], tag: 'st4' });
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });
  return calls;
}
function poc_done() { return globalThis.POC_ROUND + 1 >= 2; }
function poc_finish() {
  const base = native_context.stage.backing;
  const g = (idx) => stage_view.getUint32(0xc000 + idx * 8, true) | 0;
  const hex = (addr, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += ('0' + stage_view.getUint8(addr - base + i).toString(16)).slice(-2);
    return s;
  };
  let opens = '';
  for (let i = 0; i < P277_paths.length; i++) opens += `${i}:${g(1 + i)} `;
  let stats = '';
  for (let i = 0; i < 7; i++) stats += `|s${i}=${hex(P277_st[i], 0x20)}`;
  beacon('P277', `open=${opens}${stats}`);
}
