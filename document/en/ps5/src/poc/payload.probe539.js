// probe539 — _umtx_op PI-mutex reachability round-trip (safe, non-racing).
//
// The umtx PI-mutex vs exiting-thread fix (75be7006) is absent in 14.00/14.22,
// but first confirm the PI path is reachable and functional from WebContent:
//   - allocate a umutex with m_flags = UMUTEX_PRIO_INHERIT (0x4);
//   - MUTEX_TRYLOCK (op 4) must set m_owner to the current tid;
//   - MUTEX_UNLOCK (op 6) must clear it.
// Then a contended PI lock (A3) can be built.  No thread exit, no race.
const SYS = { umtx_op: 454, thr_self: 432 };
const OP_TRYLOCK = 4, OP_UNLOCK = 6;
const UMUTEX_PRIO_INHERIT = 0x4;
let p539_m = 0;
let p539_try = -2, p539_owner = 0, p539_un = -2, p539_owner2 = 0, p539_tid = -1;
function poc_prepare() {
  p539_m = malloc(0x20);
  for (let i = 0; i < 0x20; i++) write8(p539_m + i, 0);
  write32(p539_m + 0x04, UMUTEX_PRIO_INHERIT); // m_flags
  globalThis.POC_ROUNDS = 3;
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const ER = { address: t.errno_fn, args: [], tag: 'errno' };
  const u = (op, tag) => ({ rax: SYS.umtx_op, address: t.syscall_wrapper, args: [p539_m, op, 0, 0, 0], tag });
  if (R === 0) return [
    { rax: SYS.thr_self, address: t.syscall_wrapper, args: [], tag: 'self' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
  if (R === 1) return [
    u(OP_TRYLOCK, 'try'),
    { rax: SYS.thr_self, address: t.syscall_wrapper, args: [], tag: 'self2' },
    u(OP_UNLOCK, 'unlock'),
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
  return [ER];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const u32 = (a) => { try { return read_uint32(read_memory(a, 4, 'r'), 0); } catch (e) { return -1; } };
  if (R === 0) {
    p539_tid = num(v[1]);
    beacon('P539R', `tid=${p539_tid}`);
    return false;
  }
  if (R === 1) {
    p539_try = num(v[1]); p539_owner = u32(p539_m); p539_un = num(v[3]); p539_owner2 = u32(p539_m);
    beacon('P539A', `try=${p539_try}|owner=0x${(p539_owner >>> 0).toString(16)}|un=${p539_un}|owner2=0x${(p539_owner2 >>> 0).toString(16)}|tid=${p539_tid}`);
    return false;
  }
  beacon('P539', `try=${p539_try}|owner=0x${(p539_owner >>> 0).toString(16)}|un=${p539_un}|owner2=0x${(p539_owner2 >>> 0).toString(16)}|tid=${p539_tid}`);
  return false;
}
function poc_finish() {}
