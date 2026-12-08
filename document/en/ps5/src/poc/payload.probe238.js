// probe238 — read kern.version via sysctl to identify the console's exact build.
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
let mib = 0, buf = 0, lenp = 0;
function poc_prepare() {
  mib = malloc(8);
  write32(mib, 1);      // CTL_KERN
  write32(mib + 4, 2);  // KERN_VERSION
  buf = malloc(0x200);
  lenp = malloc(8);
  for (let i = 0; i < 0x200; i++) write8(buf + i, 0);
  write64(lenp, 0x200);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const T = native_context.targets;
  return [{ rax: 202, address: T.syscall_wrapper, args: [mib, 2, buf, lenp, 0, 0], tag: 'sysctl' }];
}
function poc_done() { return true; }
function poc_finish() {
  const base = native_context.stage.backing;
  const len = stage_view.getUint32(lenp - base, true);
  let s = '';
  for (let i = 0; i < 0x100; i++) {
    const c = stage_view.getUint8(buf - base + i);
    if (c === 0) break;
    s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
  }
  beacon('P238', `len=${len}|ver=${s}`);
}
