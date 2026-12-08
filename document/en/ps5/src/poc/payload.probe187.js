// probe187 — thr_suspend_ucontext / thr_resume_ucontext validation.
//
// The race's worker blocks on a pipe, does one syscall, then exits.  This probe
// uses the same shape and tests suspend deterministically:
//
//   worker: read(pipe) -> nanosleep(50ms) -> getpid -> store marker -> thr_exit
//   main:   round 0 pipe; round 1 thr_new; round 2 write+suspend+150ms;
//           round 3 resume+150ms
//
// If suspend works, `marker` is still 0 after round 2 and becomes the pid only
// after the resume in round 3.
const p187_SYS_SOCKETPAIR = 0x87;
const p187_SYS_READ = 0x3;
const p187_SYS_WRITE = 0x4;
const p187_SYS_GETPID = 0x14;
const p187_SYS_NANOSLEEP = 0xf0;
const p187_SYS_THR_EXIT = 0x1af;
const p187_SYS_SUSPEND = 0x278;
const p187_SYS_RESUME = 0x279;
const p187_SYS_SCHED_YIELD = 0x14b;
const p187_AF_UNIX = 1;
const p187_SOCK_STREAM = 1;
const p187_THR_NEW_STUB = 0x1d470;

globalThis.POC_ROUNDS = 4;
globalThis.POC_QUIET = false;

let p187_pfd = 0;
let p187_rbuf = 0;
let p187_src = 0;
let p187_ts20 = 0;
let p187_ts50 = 0;
let p187_ts150 = 0;
let p187_ctid = 0;
let p187_ptid = 0;
let p187_param = 0;
let p187_tstack = 0;
let p187_tls = 0;
let p187_marker = 0;
let p187_marker_before = 0;
let p187_sus = 0;
let p187_res = 0;

function p187_u32(addr) {
  return stage_view.getUint32(addr - native_context.stage.backing, true);
}

function p187_u64(addr) {
  const off = addr - native_context.stage.backing;
  return BigInt(stage_view.getUint32(off, true)) | (BigInt(stage_view.getUint32(off + 4, true)) << 32n);
}

function p187_call(T, rax, args) {
  const regs = [T.pop_rdi, T.pop_rsi, T.pop_rdx, T.pop_rcx, T.pop_r8, T.pop_r9];
  const raw = [T.pop_rax, rax];
  for (let i = 0; i < args.length; i++) raw.push(regs[i], args[i]);
  raw.push(T.syscall_wrapper);
  return raw;
}

function p187_tid_call(T, syscall, dst) {
  return [
    T.pop_rdi, p187_ctid,
    T.mov_rax_ptr_rdi, T.mov_rdi_rax,
    T.pop_rax, syscall,
    T.syscall_wrapper,
    T.pop_rdi, dst, T.store_rax,
  ];
}

function poc_prepare() {
  p187_pfd = malloc(8);
  p187_rbuf = malloc(0x100);
  p187_src = malloc(8);
  p187_ts20 = malloc(0x10);
  p187_ts50 = malloc(0x10);
  p187_ts150 = malloc(0x10);
  p187_ctid = malloc(8);
  p187_ptid = malloc(8);
  p187_param = malloc(0x68);
  p187_tstack = malloc(0x800);
  p187_tls = malloc(0x1000);
  p187_marker = malloc(8);
  p187_marker_before = malloc(8);
  p187_sus = malloc(8);
  p187_res = malloc(8);

  write64(p187_pfd, 0);
  write8(p187_src, 0x41);
  write64(p187_ts20, 0);
  write64(p187_ts20 + 8, 20000000);
  write64(p187_ts50, 0);
  write64(p187_ts50 + 8, 50000000);
  write64(p187_ts150, 0);
  write64(p187_ts150 + 8, 150000000);
  write64(p187_ctid, 0);
  write64(p187_ptid, 0);
  write64(p187_marker, 0);
  write64(p187_marker_before, 0);
  write64(p187_sus, 0);
  write64(p187_res, 0);

  globalThis.PROBE_OUTPUTS = [];
}

function p187_build_worker(T, read_fd) {
  const H = p187_tstack + 0x400;
  let o = H;
  const q = (v) => {
    write64(o, v);
    o += 8;
  };
  const pair = (g, v) => {
    q(g);
    q(v);
  };
  // read(read_fd, rbuf, 1)  (blocks until the main writes)
  pair(T.pop_rax, p187_SYS_READ);
  pair(T.pop_rdi, read_fd);
  pair(T.pop_rsi, p187_rbuf);
  pair(T.pop_rdx, 1);
  q(T.syscall_wrapper);
  // nanosleep(50ms, 0)
  pair(T.pop_rax, p187_SYS_NANOSLEEP);
  pair(T.pop_rdi, p187_ts50);
  pair(T.pop_rsi, 0);
  q(T.syscall_wrapper);
  // getpid
  pair(T.pop_rax, p187_SYS_GETPID);
  q(T.syscall_wrapper);
  // marker = rax
  pair(T.pop_rdi, p187_marker);
  q(T.store_rax);
  // thr_exit(0)
  pair(T.pop_rax, p187_SYS_THR_EXIT);
  pair(T.pop_rdi, 0);
  q(T.syscall_wrapper);

  for (let i = 0; i < 0x68; i++) write8(p187_param + i, 0);
  write64(p187_param + 0x00, T.pop_rax);
  write64(p187_param + 0x08, 0);
  write64(p187_param + 0x10, p187_tstack);
  write64(p187_param + 0x18, 0x400);
  write64(p187_param + 0x20, p187_tls);
  write64(p187_param + 0x28, 0);
  write64(p187_param + 0x30, p187_ctid);
  write64(p187_param + 0x38, p187_ptid);
  write32(p187_param + 0x40, 0);
  write64(p187_param + 0x48, 0);
}

function poc_run() {
  const T = native_context.targets;
  const round = globalThis.POC_ROUND;
  const base = native_context.stage.backing;

  if (round === 0) {
    // pipe(42) is a compat stub that never writes an fd pair in this harness;
    // socketpair is the working IPC primitive.
    return [
      { raw: p187_call(T, p187_SYS_SOCKETPAIR, [p187_AF_UNIX, p187_SOCK_STREAM, 0, p187_pfd]), tag: 'socketpair' },
    ];
  }

  if (round === 1) {
    const read_fd = stage_view.getUint32(p187_pfd - base, true);
    p187_build_worker(T, read_fd);
    return [
      { address: Number(T.errno_fn) - OFFSETS.lk_errno + p187_THR_NEW_STUB, args: [p187_param, 0x68], tag: 'thr_new' },
      { rax: p187_SYS_NANOSLEEP, address: T.syscall_wrapper, args: [p187_ts20, 0], tag: 'warmup20' },
    ];
  }

  if (round === 2) {
    const write_fd = stage_view.getUint32(p187_pfd - base + 4, true);
    return [
      { rax: p187_SYS_WRITE, address: T.syscall_wrapper, args: [write_fd, p187_src, 1], tag: 'release' },
      { rax: p187_SYS_SCHED_YIELD, address: T.syscall_wrapper, args: [], tag: 'yield' },
      { raw: p187_tid_call(T, p187_SYS_SUSPEND, p187_sus), tag: 'suspend' },
      { rax: p187_SYS_NANOSLEEP, address: T.syscall_wrapper, args: [p187_ts150, 0], tag: 'suspended150' },
      {
        raw: [T.pop_rdi, p187_marker, T.mov_rax_ptr_rdi, T.pop_rdi, p187_marker_before, T.store_rax],
        tag: 'marker_before',
      },
    ];
  }

  return [
    { raw: p187_tid_call(T, p187_SYS_RESUME, p187_res), tag: 'resume' },
    { rax: p187_SYS_NANOSLEEP, address: T.syscall_wrapper, args: [p187_ts150, 0], tag: 'resumed150' },
  ];
}

function poc_done() {
  return globalThis.POC_ROUND + 1 >= 4;
}

function poc_finish() {
  beacon(
    'P187',
    `pfd=${p187_u32(p187_pfd)},${p187_u32(p187_pfd + 4)}|ctid=0x${p187_u64(p187_ctid).toString(16)}|ptid=0x${p187_u64(p187_ptid).toString(16)}|before=0x${p187_u64(p187_marker_before).toString(16)}|after=0x${p187_u64(p187_marker).toString(16)}|sus=0x${p187_u64(p187_sus).toString(16)}|res=0x${p187_u64(p187_res).toString(16)}`,
  );
}
