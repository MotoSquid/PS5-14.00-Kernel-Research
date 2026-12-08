// probe541 — cross-origin iframe sibling test (native getpid per context).
// probe_frame.html loads this page from a second origin (port 8443) in an
// iframe. window.name is "frame" in the child. Same pid => one process;
// different pids => WebKit site isolation gives us a sibling.
let p541_pid = -1;
function poc_prepare() { globalThis.POC_ROUNDS = 2; globalThis.PROBE_OUTPUTS = []; }
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const ER = { address: t.errno_fn, args: [], tag: 'errno' };
  if (R === 0) return [
    { rax: 20, address: t.syscall_wrapper, args: [], tag: 'getpid' },
    ER,
  ];
  return [ER];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  if (R === 0) { p541_pid = num(v[1]); return false; }
  const role = (typeof window !== 'undefined' && window.name) ? window.name : 'top';
  beacon('P541', `role=${role}|pid=${p541_pid}|href=${location.port}`);
  return false;
}
function poc_finish() {}
