// probe263 — identify the filesystem behind the writable WebKit data dir.
// statfs("/user/system/webkit/webbrowser", buf); the struct statfs is 0x1d8.
// f_fstypename is at 0xc8 in the FreeBSD 11 layout; beacon the ASCII there and
// the head of the struct in case the PS5 layout differs.
const P263_PATH = '/user/system/webkit/webbrowser';

globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = false;

let P263_path = 0, P263_buf = 0;

function P263_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function poc_prepare() {
  P263_path = P263_str(P263_PATH);
  P263_buf = malloc(0x1d8);
  for (let i = 0; i < 0x1d8; i++) write8(P263_buf + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  return [
    { rax: 396, address: t.syscall_wrapper, args: [P263_path, P263_buf], tag: 'statfs' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}
function poc_done() { return true; }
function poc_finish() {
  const base = native_context.stage.backing;
  const ascii = (off, n) => {
    let s = '';
    for (let i = 0; i < n; i++) {
      const c = stage_view.getUint8(P263_buf - base + off + i);
      if (c === 0) break;
      s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
    }
    return s;
  };
  const hex = (off, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += ('0' + stage_view.getUint8(P263_buf - base + off + i).toString(16)).slice(-2);
    return s;
  };
  const ret = stage_view.getUint32(0xc000 + 1 * 8, true) | 0;
  beacon('P263', `ret=${ret}|type@c8=${ascii(0xc8, 24)}|mnt@d8=${ascii(0xd8, 32)}|from@4d8=${ascii(0x4d8, 32)}|head=${hex(0, 0x10)}`);
}
