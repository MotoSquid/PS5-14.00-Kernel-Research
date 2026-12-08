// probe171 — list the randomized app data dir via randomized_path.
//
// probe170 listed "/" and found the app dir (this boot: MgFI0jekvB), but the
// name changes per boot.  randomized_path (602) copies proc->path
// (proc+0xa38, len proc+0x5c8) into a user buffer; proc->path is the app data
// dir.  Pre-fill a 0x100 buffer, set the in/out length to 0x100, call
// randomized_path(0, buf, &len), then open(buf, O_DIRECTORY) and getdents.
const P171_PATHLEN = 0x100;
const P171_BUF = 0x800;

function poc_run() {
  const t = native_context.targets;
  const b = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => b + rva;

  const RAND_PATH = S(0x1c200); // 602
  const OPEN = S(0x1bed0);      // 5
  const GETDENTS = S(0x1d550);  // 272

  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const pbuf = m(P171_PATHLEN);
  const lenp = m(8);
  write64(lenp, P171_PATHLEN);
  const dirbuf = m(P171_BUF);

  const calls = [];
  calls.push({ address: RAND_PATH, args: [0, pbuf, lenp], tag: 'rpath' });
  calls.push({ address: OPEN, args: [pbuf, 0x20000, 0], tag: 'open' });
  for (let fd = 5; fd <= 8; fd++)
    calls.push({ address: GETDENTS, args: [fd, dirbuf, P171_BUF], tag: 'gd' + fd });
  calls.push({ address: b + OFFSETS.lk_errno, args: [], tag: 'errno' });

  const outputs = [
    { tag: 'path', addr: pbuf, length: 64 },
    { tag: 'len', addr: lenp, length: 8 },
  ];
  for (let off = 0; off < 0x100; off += 0x40)
    outputs.push({ tag: 'dir' + off.toString(16), addr: dirbuf + off, length: 64 });
  globalThis.PROBE_OUTPUTS = outputs;
  return calls;
}
