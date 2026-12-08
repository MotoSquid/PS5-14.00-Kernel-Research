// probe236 — register a socketpair end against ifindex 5..8.
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
let pair = 0, rs = [];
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
  rs = [];
  for (const ifx of [5, 6, 7, 8]) {
    const r = add({ address: b + 0x1d570, args: [ifx, 3, pair + 4, 8], tag: 'reg' + ifx });
    const u = add({ address: b + 0x1d570, args: [ifx, 7, pair + 4, 8], tag: 'rel' + ifx });
    rs.push([ifx, r, u]);
  }
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const g = (x) => stage_view.getUint32(x - native_context.stage.backing, true);
  let t = `pair=${g(pair)},${g(pair + 4)}`;
  for (const [ifx, r, u] of rs) t += `|i${ifx}=${g(r)},${g(u)}`;
  beacon('P236', t);
}
