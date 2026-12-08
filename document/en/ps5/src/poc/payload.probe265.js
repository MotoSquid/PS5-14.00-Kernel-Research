// probe265 — PFS file-operation characterization (benign values).
// R0: create a file in the writable WebKit dir.
// R1: ftruncate/pwrite/sparse/ftruncate-grow/fstat/mmap/rename/mkdir/rmdir/unlink.
// Only reports return values; no edge cases yet.
const P265_PATH = '/user/system/webkit/webbrowser/p265_' + ((typeof KEY_NONCE === 'number' ? KEY_NONCE : 0) >>> 0).toString(16);

globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;

let P265_path = 0, P265_path2 = 0, P265_dir = 0, P265_wbuf = 0, P265_stbuf = 0;
let P265_fd = -1;

function P265_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function P265_prev(i) {
  const v = globalThis.POC_PREV;
  if (!v || v[i] === null || v[i] === undefined) return null;
  return BigInt.asIntN(64, v[i]);
}
function poc_prepare() {
  P265_path = P265_str(P265_PATH);
  P265_path2 = P265_str(P265_PATH + '.r');
  P265_dir = P265_str(P265_PATH + '.d');
  P265_wbuf = malloc(0x100);
  for (let i = 0; i < 0x100; i++) write8(P265_wbuf + i, 0x42);
  P265_stbuf = malloc(0x80);
  for (let i = 0; i < 0x80; i++) write8(P265_stbuf + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  const round = globalThis.POC_ROUND;
  if (round === 0) {
    return [
      { rax: 5, address: t.syscall_wrapper, args: [P265_path, 0x202, 0x1c0], tag: 'open' },
      { address: t.errno_fn, args: [], tag: 'errno' },
    ];
  }
  const fdN = P265_prev(1);
  P265_fd = fdN === null ? -1 : Number(fdN);
  const fd = P265_fd;
  return [
    { rax: 480, address: t.syscall_wrapper, args: [fd, 0], tag: 'trunc0' },
    { rax: 476, address: t.syscall_wrapper, args: [fd, P265_wbuf, 0x100, 0], tag: 'pwrite0' },
    { rax: 480, address: t.syscall_wrapper, args: [fd, 0x2000], tag: 'truncGrow' },
    { rax: 476, address: t.syscall_wrapper, args: [fd, P265_wbuf, 0x100, 0x1800], tag: 'pwriteSparse' },
    { rax: 189, address: t.syscall_wrapper, args: [fd, P265_stbuf], tag: 'fstat' },
    { rax: 477, address: t.syscall_wrapper, args: [0, 0x2000, 3, 1, fd, 0], tag: 'mmap' },
    { rax: 128, address: t.syscall_wrapper, args: [P265_path, P265_path2], tag: 'rename' },
    { rax: 136, address: t.syscall_wrapper, args: [P265_dir, 0x1c0], tag: 'mkdir' },
    { rax: 137, address: t.syscall_wrapper, args: [P265_dir], tag: 'rmdir' },
    { rax: 10, address: t.syscall_wrapper, args: [P265_path2], tag: 'unlink' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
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
  beacon('P265', `fd=${P265_fd}|trunc0=${g(1)}|pw0=${g(2)}|grow=${g(3)}|pwS=${g(4)}|fstat=${g(5)}|mmap=${g(6)}|ren=${g(7)}|mkd=${g(8)}|rmd=${g(9)}|unl=${g(10)}|st=${hex(P265_stbuf, 0x80)}`);
}
