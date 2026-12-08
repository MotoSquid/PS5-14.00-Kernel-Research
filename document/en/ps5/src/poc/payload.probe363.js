// probe363 — can WebContent fork? This decides whether the resource-table
// double-free (two pids sharing one gc ctx) is reachable.
// R0: open /dev/gc, fork(2), getpid, errno
//   parent: forkret = child pid, pid = parent pid
//   child : forkret = 0,        pid = child pid
// Both continue and beacon; seeing two P363 lines with the same fd and a
// forkret/pid pair proves a real fork with an inherited gc file/ctx.
globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;
let P = 0;
let fd = -1, forkret = -2, pid = -1, e = -9;
function poc_prepare() {
  const s = '/dev/gc'; P = malloc(8);
  for (let i = 0; i < s.length; i++) write8(P + i, s.charCodeAt(i)); write8(P + s.length, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [
    { rax: 5, address: t.syscall_wrapper, args: [P, 2], tag: 'open' },
    { rax: 2, address: t.syscall_wrapper, args: [], tag: 'fork' },
    { rax: 20, address: t.syscall_wrapper, args: [], tag: 'getpid' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  return [{ rax: 20, address: t.syscall_wrapper, args: [], tag: 'getpid2' }, { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  if (R === 0) {
    if (v[1] !== null) fd = Number(BigInt.asIntN(64, v[1]));
    if (v[2] !== null) forkret = Number(BigInt.asIntN(64, v[2]));
    if (v[3] !== null) pid = Number(BigInt.asIntN(64, v[3]));
    return false;
  }
  if (v[1] !== null) pid = Number(BigInt.asIntN(64, v[1]));
  try { e = read_uint32(read_memory(Number(BigInt.asIntN(64, v[2])), 4, 'e'), 0); } catch (x) { e = -3; }
  return true;
}
function poc_finish() {
  beacon('P363', `fd=${fd}|fork=${forkret}|pid=${pid}|e${e}`);
}
