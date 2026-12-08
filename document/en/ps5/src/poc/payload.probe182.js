// probe182 — multi-pass synchronous loop proof.
//
// Runs POC_ROUNDS rounds of the working stateful raw chain:
//   round 0: socketpair(AF_UNIX, SOCK_STREAM, 0, sv)  -> sv[0], sv[1]
//   round 1: close(sv[1])                             -> 0
//   round 2: close(sv[1])                             -> -1 (EBADF)
//   round 3: close(sv[1])                             -> -1 (EBADF)
//
// `POC_PREV` carries each round's native results into the next poc_run(), and
// the fd pair persists in stage memory.  close=0 then -1 proves the chain
// executes every round and that kernel state survives between rounds.
//
// Expected beacons:
//   STACK_CAPTURED ... |rounds=4
//   P182_ROUND round=0|prev=none
//   POC_RESULT round=0|idx=1|tag=socketpair|ret=0x0000000000000000
//   POC_RESULT round=1|idx=1|tag=close|ret=0x0000000000000000
//   POC_RESULT round=2|idx=1|tag=close|ret=0xffffffffffffffff
//   POC_RESULT round=3|idx=1|tag=close|ret=0xffffffffffffffff
//   POC_OUT round=3|tag=sv|...|hex=<fd0><fd1>
const p182_SYS_CLOSE = 6;
const p182_SYS_SOCKETPAIR = 0x87;
const p182_AF_UNIX = 1;
const p182_SOCK_STREAM = 1;
const p182_ROUNDS = 4;

globalThis.POC_ROUNDS = p182_ROUNDS;

let p182_sv = 0;

function p182_u32(addr) {
  return stage_view.getUint32(addr - native_context.stage.backing, true);
}

function poc_prepare() {
  p182_sv = malloc(8);
  write64(p182_sv, 0);
  globalThis.PROBE_OUTPUTS = [{ addr: p182_sv, length: 8, tag: 'sv' }];
}

function poc_run() {
  const T = native_context.targets;
  const round = globalThis.POC_ROUND;
  const prev = globalThis.POC_PREV;
  const prev_text = prev
    ? prev.map((v) => (v === null ? 'null' : '0x' + v.toString(16))).join(',')
    : 'none';
  beacon('P182_ROUND', 'round=' + round + '|prev=' + prev_text);

  if (round === 0) {
    return [
      {
        rax: p182_SYS_SOCKETPAIR,
        address: T.syscall_wrapper,
        args: [p182_AF_UNIX, p182_SOCK_STREAM, 0, p182_sv],
        tag: 'socketpair',
      },
    ];
  }

  const fd1 = p182_u32(p182_sv + 4);
  return [{ rax: p182_SYS_CLOSE, address: T.syscall_wrapper, args: [fd1], tag: 'close' }];
}

function poc_done() {
  return globalThis.POC_ROUND + 1 >= p182_ROUNDS;
}
