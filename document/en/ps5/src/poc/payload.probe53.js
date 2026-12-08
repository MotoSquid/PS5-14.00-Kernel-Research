// Filesystem recon: list /, /user, /data, /app0 with getdents.
// fd 5 is the first free fd; 6/7 are pre-existing, so later opens take 8,9,10.
function poc_run() {
  const lkbase = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lkbase + rva;
  const str = (s) => {
    const p = malloc(s.length + 1);
    for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i) & 0xff);
    write8(p + s.length, 0);
    return p;
  };
  const root = str('/'), user = str('/user'), data = str('/data'), app0 = str('/app0');
  const d0 = malloc(0x1000), d1 = malloc(0x1000), d2 = malloc(0x1000), d3 = malloc(0x1000);
  const open = S(0x1bed0), getdents = S(0x1d550);

  const windows = (tag, addr) => {
    const out = [];
    for (let i = 0; i < 8; i++) out.push({ tag: tag + '_' + i, addr: addr + i * 64, length: 64 });
    return out;
  };

  globalThis.PROBE_OUTPUTS = [
    ...windows('root', d0),
    ...windows('user', d1),
    ...windows('data', d2),
    ...windows('app0', d3),
  ];

  return [
    { address: open, args: [root, 0, 0], tag: 'open_root' },
    { address: open, args: [user, 0, 0], tag: 'open_user' },
    { address: open, args: [data, 0, 0], tag: 'open_data' },
    { address: open, args: [app0, 0, 0], tag: 'open_app0' },
    { address: getdents, args: [5, d0, 0x1000], tag: 'getdents_root' },
    { address: getdents, args: [8, d1, 0x1000], tag: 'getdents_user' },
    { address: getdents, args: [9, d2, 0x1000], tag: 'getdents_data' },
    { address: getdents, args: [10, d3, 0x1000], tag: 'getdents_app0' },
  ];
}
