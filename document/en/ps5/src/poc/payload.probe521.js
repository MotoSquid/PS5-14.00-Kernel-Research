// probe521 — /dev/notification unit sweep.
//
// Audit: research/subagent_notification_units.md. The driver creates ten
// notification units; the jail exposes 0, 1, 6, 7. Units 6 and 7 are 0666 and
// have no kernel producer in the 14.00 image, so they are candidate
// userland-facing notification channels with an unknown privileged consumer.
// Unit 0 is the known live control; unit 1 is 0600 and is the mode control.
//
// This is a DRAIN test only: one benign 0xc30 type-0x65 record per unit. No
// parser-shaped body, no pointers, no kernel state change. EAGAIN after a 2 s
// settle means a live consumer drained the unit; a positive read means the
// record is still in the ring (no consumer in that window).
//
// Rounds (two per unit so the run-time fd is known before the write):
//   0 open U0 | 1 write/read U0 | 2 open U6 | 3 write/read U6
//   4 open U7 | 5 write/read U7 | 6 open U1 | 7 write/read U1 | 8 summary
// HOLD: index.html uses POC_ROUNDS=1 (round 0 = open unit 0 only).
// Raise to 9 for the full sweep.
const SYS = { open: 5, write: 4, read: 3, nanosleep: 240 };
const O_RDWR_NB = 6;
const UNITS = [0, 6, 7, 1];
let paths = [], rec = 0, rbuf = 0, ts = 0;
let fds = [-2, -2, -2, -2];
let res = [];
function putstr(addr, s, max) {
  for (let i = 0; i < max - 1 && i < s.length; i++) write8(addr + i, s.charCodeAt(i) & 0xff);
  write8(addr + Math.min(max - 1, s.length), 0);
}
function buildRec(unit) {
  for (let i = 0; i < 0xc30; i++) write8(rec + i, 0);
  write32(rec + 0x00, 0x65);
  write32(rec + 0x10, 0xffffffff);
  write32(rec + 0x2c, 1);
  putstr(rec + 0x2d, 'GALB-UNIT' + unit, 0x400);
  putstr(rec + 0x42d, 'cxml://psnotification/tex_icon_system', 0x803);
}
function poc_prepare() {
  for (let i = 0; i < UNITS.length; i++) {
    const p = malloc(32);
    const s = '/dev/notification' + UNITS[i];
    for (let j = 0; j < s.length; j++) write8(p + j, s.charCodeAt(j));
    write8(p + s.length, 0);
    paths.push(p);
  }
  rec = malloc(0xc30);
  rbuf = malloc(0x2000);
  ts = malloc(16);
  write64(ts, 2n);            // tv_sec = 2
  write64(ts + 8, 0n);        // tv_nsec = 0 (must be < 1e9)
  globalThis.POC_ROUNDS = 9;
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R >= 0 && R < UNITS.length * 2) {
    const ui = R >> 1;
    if ((R & 1) === 0) {
      return [
        { rax: SYS.open, address: t.syscall_wrapper, args: [paths[ui], O_RDWR_NB], tag: 'o' + ui },
        { address: t.errno_fn, args: [], tag: 'oe' + ui }];
    }
    if (fds[ui] < 0) return [{ address: t.errno_fn, args: [], tag: 'skip' + ui }];
    buildRec(UNITS[ui]);
    return [
      { rax: SYS.write, address: t.syscall_wrapper, args: [fds[ui], rec, 0xc30], tag: 'w' + ui },
      { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [ts, 0], tag: 's' + ui },
      { rax: SYS.read, address: t.syscall_wrapper, args: [fds[ui], rbuf, 0x2000], tag: 'r' + ui },
      { address: t.errno_fn, args: [], tag: 're' + ui }];
  }
  return [{ address: t.errno_fn, args: [], tag: 'sum' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const n = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const errnoAt = (p) => { try { return read_uint32(read_memory(Number(BigInt.asUintN(64, p)), 4, 'e'), 0); } catch (x) { return -1; } };
  if (R >= 0 && R < UNITS.length * 2) {
    const ui = R >> 1;
    if ((R & 1) === 0) {
      fds[ui] = n(v[1]);
      beacon('P521O' + UNITS[ui], `fd=${fds[ui]}|err=${errnoAt(v[2])}`);
      return false;
    }
    if (fds[ui] < 0) {
      res[ui] = `U${UNITS[ui]}:open=${fds[ui]}|skip`;
      beacon('P521U' + UNITS[ui], res[ui]);
      return false;
    }
    const w = n(v[1]), rd = n(v[3]), re = errnoAt(v[4]);
    res[ui] = `U${UNITS[ui]}:fd=${fds[ui]}|w=${w}|rd=${rd}|re=${re}`;
    beacon('P521U' + UNITS[ui], res[ui]);
    return false;
  }
  beacon('P521', res.join('|'));
  return false;
}
function poc_finish() {}
