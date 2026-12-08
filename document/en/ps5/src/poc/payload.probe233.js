// probe233 — bounded register/release balance test (main plan, no threads).
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
let a = [];
function poc_prepare() { globalThis.PROBE_OUTPUTS = []; }
function poc_run() {
  const T = native_context.targets;
  const B = native_context.stage.backing + 0xc000;
  const MOV = native_context.module + 0x25b5a51;
  const calls = [];
  let n = 0;
  const add = (c) => { calls.push(c); n++; return B + n * 8; };
  a = [];
  for (let i = 0; i < 3; i++) {
    const s = add({ rax: 97, address: T.syscall_wrapper, args: [2, 1, 0], tag: 's' + i });
    const r = add({ rax: 99, address: T.syscall_wrapper, args: [1, 3, s, 8], tag: 'r' + i });
    const u = add({ rax: 99, address: T.syscall_wrapper, args: [1, 7, s, 8], tag: 'u' + i });
    add({ raw: [T.pop_rax, 6, T.pop_rdi, s, MOV, T.syscall_wrapper] });
    a.push([s, r, u]);
  }
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const g = (x) => stage_view.getUint32(x - native_context.stage.backing, true);
  let t = '';
  for (let i = 0; i < a.length; i++) t += `|s${i}=${g(a[i][0])},r${i}=${g(a[i][1])},u${i}=${g(a[i][2])}`;
  beacon('P233', t);
}
