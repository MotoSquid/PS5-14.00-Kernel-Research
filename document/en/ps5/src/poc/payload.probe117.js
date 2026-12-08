// probe117 — map the cpuset mask encoding accepted by setaffinity.
//
// probe116: setaffinity({word 0x0200} = byte1 0x02) returned 0 but the
// read-back stayed 0x00ea. The set path bit-reverses the 16-bit word at
// 0x80a4c858 before applying, so the user encoding may differ. This sweep
// tries several single-bit / subset encodings, reading the affinity back
// after each, to find the encoding that actually sticks.
//
// Candidates are the 16-bit little-endian word at mask[0..1]:
//   A 0x0002 (bytes 02 00)   B 0x0040 (40 00)   C 0x0200 (00 02)
//   D 0x4000 (00 40)         E 0x0001 (01 00)   F 0xe800 (00 e8)
function poc_run() {
  const t = native_context.targets;
  const backing = native_context.stage.backing;
  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const mask = m(16);
  const setByte = (b0, b1) => {
    for (let i = 0; i < 16; i++) write8(mask + i, 0);
    write8(mask, b0);
    write8(mask + 1, b1);
  };

  const cands = [
    [0x02, 0x00, 'a_0002'],
    [0x40, 0x00, 'b_0040'],
    [0x00, 0x02, 'c_0200'],
    [0x00, 0x40, 'd_4000'],
    [0x01, 0x00, 'e_0001'],
    [0x00, 0xe8, 'f_e800'],
  ];
  const outs = cands.map(() => m(16));

  const calls = [];
  const nextSlot = () => backing + RESULT_OFF + (calls.length + 1) * 8;
  const rawSet = (tag) => {
    const self = nextSlot();
    calls.push({
      raw: [
        t.pop_rax, 488,
        t.pop_rdi, 3, t.pop_rsi, 1, t.pop_rdx, -1,
        t.pop_rcx, 16, t.pop_r8, mask, t.pop_r9, 0,
        t.syscall_wrapper,
        t.pop_rdi, self, t.store_rax,
      ],
      tag,
    });
  };
  const rawGet = (out, tag) => {
    const self = nextSlot();
    calls.push({
      raw: [
        t.pop_rax, 487,
        t.pop_rdi, 3, t.pop_rsi, 1, t.pop_rdx, -1,
        t.pop_rcx, 16, t.pop_r8, out, t.pop_r9, 0,
        t.syscall_wrapper,
        t.pop_rdi, self, t.store_rax,
      ],
      tag,
    });
  };

  for (let i = 0; i < cands.length; i++) {
    setByte(cands[i][0], cands[i][1]);
    rawSet('set_' + cands[i][2]);
    rawGet(outs[i], 'get_' + cands[i][2]);
  }
  // restore
  setByte(0x00, 0xea);
  rawSet('restore');

  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });
  const outputs = [{ tag: 'mask', addr: mask, length: 16 }];
  for (let i = 0; i < cands.length; i++) outputs.push({ tag: 'out_' + cands[i][2], addr: outs[i], length: 16 });
  globalThis.PROBE_OUTPUTS = outputs;
  return calls;
}
