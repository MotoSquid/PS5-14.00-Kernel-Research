// probe94 — netcontrol cmd 0x20000003 variants: real ifindex and socket type/state.
//
// probe92: netcontrol is reachable (notifier cmd 0x20000010 returns 0 for
// ifindex 1..4) but cmd 3 registration failed on every fd with ifp=NULL
// (ifindex -1). This probe tries real ifindexes 1..4 and three socket shapes.
// Every register is paired with its release; the final baseline register is
// last so POC_ERRNO classifies it. No UAF race, no close.
function poc_run() {
  const t = native_context.targets;
  const lk = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lk + rva;
  const CALL = {
    socket: S(0x1bb10), // 97
    socketpair: S(0x1cb00), // 135
    netcontrol: S(0x1d570), // 99
  };

  const data = malloc(8);
  const sv = malloc(8);
  const calls = [{ address: CALL.socket, args: [2, 1, 0], tag: 'sock' }];

  // AF_INET SOCK_STREAM (fd 5), real ifindexes.
  for (const idx of [-1, 1, 2, 3, 4]) {
    write32(data, 5);
    calls.push({ address: CALL.netcontrol, args: [idx, 0x20000003, data, 8], tag: 'reg_' + idx });
    calls.push({ address: CALL.netcontrol, args: [idx, 0x20000007, data, 8], tag: 'rel_' + idx });
  }

  // AF_INET SOCK_DGRAM (fd 6).
  calls.push({ address: CALL.socket, args: [2, 2, 0], tag: 'dgram' });
  write32(data, 6);
  calls.push({ address: CALL.netcontrol, args: [1, 0x20000003, data, 8], tag: 'reg_dgram' });
  calls.push({ address: CALL.netcontrol, args: [1, 0x20000007, data, 8], tag: 'rel_dgram' });

  // AF_UNIX SOCK_STREAM socketpair (fds 7,8).
  calls.push({ address: CALL.socketpair, args: [1, 1, 0, sv], tag: 'sp' });
  write32(data, 7);
  calls.push({ address: CALL.netcontrol, args: [1, 0x20000003, data, 8], tag: 'reg_unix' });
  calls.push({ address: CALL.netcontrol, args: [1, 0x20000007, data, 8], tag: 'rel_unix' });

  // Baseline last: ifindex 1, the original AF_INET socket.
  write32(data, 5);
  calls.push({ address: CALL.netcontrol, args: [1, 0x20000003, data, 8], tag: 'base' });
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });

  globalThis.PROBE_OUTPUTS = [];
  return calls;
}
