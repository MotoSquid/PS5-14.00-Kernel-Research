// probe242 — corrected register: cmd 0x20000003 (NOT 3).
// socketpair -> link24 -> register -> unregister -> errno.
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
const IFX = 1;
let pair = 0, rreg = 0, runreg = 0;
function poc_prepare() {
  pair = malloc(16);
  for (let i = 0; i < 16; i++) write8(pair + i, 0);
  write32(pair + 8, 0xffffffff);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const T = native_context.targets;
  const b = Number(T.errno_fn) - OFFSETS.lk_errno;
  const B = native_context.stage.backing + 0xc000;
  const calls = [];
  let n = 0;
  const add = (c) => { calls.push(c); n++; return B + n * 8; };
  add({ address: b + 0x1cb00, args: [1, 1, 0, pair], tag: 'sp' });
  add({ address: b + 0x1d570, args: [-1, 0x20000024, pair, 12], tag: 'link' });
  rreg = add({ address: b + 0x1d570, args: [IFX, 0x20000003, pair + 4, 8], tag: 'reg' });
  runreg = add({ address: b + 0x1d570, args: [IFX, 0x20000007, pair + 4, 8], tag: 'unreg' });
  add({ address: T.errno_fn, args: [], tag: 'errno' });
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const g = (x) => stage_view.getUint32(x - native_context.stage.backing, true);
  beacon('P242', `pair=${g(pair)},${g(pair + 4)}|reg=${g(rreg)}|unreg=${g(runreg)}`);
}
