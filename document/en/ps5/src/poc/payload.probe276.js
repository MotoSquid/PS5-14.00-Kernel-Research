// probe276 — stat-layout reference: fstat(/dev/null) vs fstat(fd 4) and fstat(fd 7).
// /dev/null is a known char device (S_IFCHR|0666); its stat reveals the mode and
// st_rdev offsets in Sony's struct stat. Then fd 4/7's values at those offsets
// identify whether they are devices and their rdev.
const P276_FDS = [4, 7];

globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = false;

let P276_st = [], P276_path = 0;

function P276_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function poc_prepare() {
  P276_path = P276_str('/dev/null');
  P276_st = [malloc(0x80), malloc(0x80), malloc(0x80), malloc(0x80)];
  for (const p of P276_st) for (let i = 0; i < 0x80; i++) write8(p + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  const calls = [
    { rax: 5, address: t.syscall_wrapper, args: [P276_path, 0], tag: 'openNull' },
    { rax: 189, address: t.syscall_wrapper, args: [5, P276_st[0]], tag: 'stNull' },
    { rax: 189, address: t.syscall_wrapper, args: [P276_FDS[0], P276_st[1]], tag: 'st4' },
    { rax: 189, address: t.syscall_wrapper, args: [P276_FDS[1], P276_st[2]], tag: 'st7' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const base = native_context.stage.backing;
  const g = (idx) => stage_view.getUint32(0xc000 + idx * 8, true) | 0;
  const hex = (addr, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += ('0' + stage_view.getUint8(addr - base + i).toString(16)).slice(-2);
    return s;
  };
  beacon('P276', `open=${g(1)}|null=${g(2)}|snull=${hex(P276_st[0], 0x40)}|s4=${hex(P276_st[1], 0x40)}|s7=${hex(P276_st[2], 0x40)}`);
}
