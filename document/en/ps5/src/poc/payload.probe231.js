// probe231 — bounded test: does socket() -> raw close(fd) reuse the fd?
// Main plan only, no threads. If close works, s1 == s2 == s3.
globalThis.POC_ROUNDS = 1;
globalThis.POC_QUIET = true;
let s1 = 0, s2 = 0, s3 = 0;
function poc_prepare() { globalThis.PROBE_OUTPUTS = []; }
function poc_run() {
  const T = native_context.targets;
  const B = native_context.stage.backing + 0xc000;
  const MOV = native_context.module + 0x25b5a51;
  const calls = [];
  let n = 0;
  const push = (c) => { calls.push(c); n++; return B + n * 8; };
  s1 = push({ rax: 97, address: T.syscall_wrapper, args: [2, 1, 0], tag: 's1' });
  calls.push({ raw: [T.pop_rax, 6, T.pop_rdi, s1, MOV, T.syscall_wrapper] });
  s2 = push({ rax: 97, address: T.syscall_wrapper, args: [2, 1, 0], tag: 's2' });
  calls.push({ raw: [T.pop_rax, 6, T.pop_rdi, s2, MOV, T.syscall_wrapper] });
  s3 = push({ rax: 97, address: T.syscall_wrapper, args: [2, 1, 0], tag: 's3' });
  calls.push({ raw: [T.pop_rax, 6, T.pop_rdi, s3, MOV, T.syscall_wrapper] });
  return calls;
}
function poc_done() { return true; }
function poc_finish() {
  const r = (a) => stage_view.getUint32(a - native_context.stage.backing, true);
  beacon('P231', `s1=${r(s1)}|s2=${r(s2)}|s3=${r(s3)}`);
}
