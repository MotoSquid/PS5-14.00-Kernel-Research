// probe235 — can we register an existing (WebKit) fd 5 at all?
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
let rp = 0;
function poc_prepare() { globalThis.PROBE_OUTPUTS = []; }
function poc_run() {
  const T = native_context.targets;
  const b = Number(T.errno_fn) - OFFSETS.lk_errno;
  const B = native_context.stage.backing + 0xc000;
  const calls = [];
  let n = 0;
  const add = (c) => { calls.push(c); n++; return B + n * 8; };
  const buf = malloc(8);
  write32(buf, 5);
  rp = add({ address: b + 0x1d570, args: [1, 3, buf, 8], tag: 'reg5' });
  add({ address: T.errno_fn, args: [], tag: 'errno' });
  add({ address: b + 0x1d570, args: [1, 7, buf, 8], tag: 'rel5' });
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const g = (x) => stage_view.getUint32(x - native_context.stage.backing, true);
  beacon('P235', `reg5=${g(rp)}`);
}
