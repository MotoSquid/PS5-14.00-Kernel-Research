// probe92 — benign `netcontrol` reachability (cmd 0x20000003 / 0x20000007).
//
// The diff turned out NOT to be a dedupe fix: 14.00 and Oct both key on
// file->f_data (the socket). The real defect is reference ownership in the
// notifier (cmd 0x20000010): 14.00 drops the locks and then touches a socket
// pointer without a reference; cmd 7 + a timed close can free it in the gap.
// That race is panic-prone and is a NO-GO on the main console.
//
// This probe is the benign part:
//   1. create one AF_INET socket;
//   2. for fds 5..12, cmd 3 (register fd) then cmd 7 (release) immediately --
//      balanced by construction, no close in between;
//   3. cmd 0x20000010 with ifindex 1..8 as an ifindex/notifier reachability
//      oracle.
// No UAF window: every registration is released before any close/notifier.
const P92_LEN = 8;

function poc_run() {
  const t = native_context.targets;
  const lk = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lk + rva;
  const CALL = {
    socket: S(0x1bb10), // 97
    netcontrol: S(0x1d570), // 99
  };

  const data = malloc(8);
  const dummy = malloc(4);
  write32(dummy, 0);

  const calls = [{ address: CALL.socket, args: [2, 1, 0], tag: 'sock' }];
  for (let fd = 5; fd <= 12; fd++) {
    write32(data, fd);
    calls.push({ address: CALL.netcontrol, args: [-1, 0x20000003, data, P92_LEN], tag: 'reg' + fd });
    calls.push({ address: CALL.netcontrol, args: [-1, 0x20000007, data, P92_LEN], tag: 'rel' + fd });
  }
  for (let idx = 1; idx <= 8; idx++)
    calls.push({ address: CALL.netcontrol, args: [idx, 0x20000010, dummy, 4], tag: 'ntf' + idx });
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });

  globalThis.PROBE_OUTPUTS = [];
  return calls;
}
