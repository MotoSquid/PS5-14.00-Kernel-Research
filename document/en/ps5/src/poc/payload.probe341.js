// probe341 — capture the /dev/mp3 open errno precisely.
// R0: open("/dev/mp3", O_RDWR)  + errno
// R1: open("/dev/mp3", O_RDONLY) + errno
// R2: open("/dev/mp4", O_RDONLY) + errno   (control: absent node)
// poc_done reads each errno pointer right after its round.
globalThis.POC_ROUNDS = 3;
globalThis.POC_QUIET = false;
let P = 0, P4 = 0;
let fd0 = -1, fd1 = -1, fd2 = -1, e0 = -9, e1 = -9, e2 = -9;
function poc_prepare() {
  const s = '/dev/mp3'; P = malloc(24);
  for (let i = 0; i < s.length; i++) write8(P + i, s.charCodeAt(i));
  write8(P + s.length, 0);
  const s4 = '/dev/mp4'; P4 = malloc(24);
  for (let i = 0; i < s4.length; i++) write8(P4 + i, s4.charCodeAt(i));
  write8(P4 + s4.length, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const path = R === 2 ? P4 : P;
  const flags = R === 0 ? 2 : 0;
  return [{ rax: 5, address: t.syscall_wrapper, args: [path, flags], tag: 'open' }, { address: t.errno_fn, args: [], tag: 'errno' }];
}
function readErr(p) { try { return read_uint32(read_memory(Number(BigInt.asIntN(64, p)), 4, 'e'), 0); } catch (x) { return -1; } }
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const fd = v[1] === null ? null : Number(BigInt.asIntN(64, v[1]));
  const er = v[2] === null ? -1 : readErr(v[2]);
  if (R === 0) { fd0 = fd === null ? -1 : fd; e0 = er; }
  else if (R === 1) { fd1 = fd === null ? -1 : fd; e1 = er; }
  else { fd2 = fd === null ? -1 : fd; e2 = er; }
  return false;
}
function poc_finish() {
  beacon('P341', `mp3rw=${fd0}/e${e0}|mp3ro=${fd1}/e${e1}|mp4ro=${fd2}/e${e2}`);
}
