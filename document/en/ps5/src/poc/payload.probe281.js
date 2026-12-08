// probe281 — dmem privileged-mapper discriminator (P-DMEM, zero side effects).
// R0: open /dev/dmem2 (unit 4 target) and /dev/dmem0
// R1: ioctl(dmem2, 0xc030801e, zeros[0x30]) + errno
// R2: ioctl(dmem2, 0xc0288010, zeros[0x28]) + errno
//   e1==25 (ENOTTY) and e2==1 (EPERM) -> unprivileged (alloc-only)
//   e1==22 or e2==22 (EINVAL)           -> the priv gate passed -> mapper live!
const P281_IOCTL_A = 0xc030801e;
const P281_IOCTL_B = 0xc0288010;

globalThis.POC_ROUNDS = 3;
globalThis.POC_QUIET = false;

let P281_path2 = 0, P281_path0 = 0, P281_z30 = 0, P281_z28 = 0;
let P281_fd2 = -1, P281_fd0 = -1, P281_r1 = -2, P281_r2 = -2, P281_e1 = -2, P281_e2 = -2;

function P281_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}
function P281_prev(i) {
  const v = globalThis.POC_PREV;
  if (!v || v[i] === null || v[i] === undefined) return null;
  return BigInt.asIntN(64, v[i]);
}
function P281_read_errno(ptrBig) {
  if (ptrBig === null || ptrBig <= 0n || ptrBig > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
  try { return read_uint32(read_memory(Number(ptrBig), 4, 'P281_E'), 0); } catch (e) { return -3; }
}
function poc_prepare() {
  P281_path2 = P281_str('/dev/dmem2');
  P281_path0 = P281_str('/dev/dmem0');
  P281_z30 = malloc(0x30);
  P281_z28 = malloc(0x28);
  for (let i = 0; i < 0x30; i++) write8(P281_z30 + i, 0);
  for (let i = 0; i < 0x28; i++) write8(P281_z28 + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets;
  const round = globalThis.POC_ROUND;
  if (round === 0) {
    return [
      { rax: 5, address: t.syscall_wrapper, args: [P281_path2, 2], tag: 'op2' },
      { rax: 5, address: t.syscall_wrapper, args: [P281_path0, 2], tag: 'op0' },
      { address: t.errno_fn, args: [], tag: 'errno' },
    ];
  }
  if (round === 1) {
    const f2 = P281_prev(1), f0 = P281_prev(2);
    P281_fd2 = f2 === null ? -1 : Number(f2);
    P281_fd0 = f0 === null ? -1 : Number(f0);
    return [
      { rax: 54, address: t.syscall_wrapper, args: [P281_fd2, P281_IOCTL_A, P281_z30], tag: 'ioctlA' },
      { address: t.errno_fn, args: [], tag: 'errno' },
    ];
  }
  return [
    { rax: 54, address: t.syscall_wrapper, args: [P281_fd2, P281_IOCTL_B, P281_z28], tag: 'ioctlB' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}
function poc_done() {
  const round = globalThis.POC_ROUND;
  if (round === 1) {
    P281_r1 = P281_prev(1) === null ? -2 : Number(P281_prev(1));
    P281_e1 = P281_read_errno(P281_prev(2));
  }
  if (round === 2) {
    P281_r2 = P281_prev(1) === null ? -2 : Number(P281_prev(1));
    P281_e2 = P281_read_errno(P281_prev(2));
  }
  return round + 1 >= 3;
}
function poc_finish() {
  beacon('P281', `fd2=${P281_fd2}|fd0=${P281_fd0}|A=${P281_r1}/e${P281_e1}|B=${P281_r2}/e${P281_e2}`);
}
