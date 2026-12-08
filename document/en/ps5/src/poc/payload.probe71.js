// Inspect the shell's managed .dll.sprx files: header magic + size.
function poc_run() {
  const lkbase = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lkbase + rva;
  const str = (s) => {
    const p = malloc(s.length + 1);
    for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i) & 0xff);
    write8(p + s.length, 0);
    return p;
  };
  const base = '/RY4BD8rpuW/common_ex/lib/';
  const names = [
    'Sce.Vsh.Registry.dll.sprx',
    'Sce.Vsh.ShellUI.AppSystem.dll.sprx',
    'Sce.Vsh.ShellUI.BGLayer.dll.sprx',
    'Sce.Vsh.ShellCoreUtilWrapper.dll.sprx',
    'Sce.Vsh.SQLite.dll.sprx',
  ];
  const hdrs = names.map(() => malloc(0x10));
  const open = S(0x1bed0), lseek = S(0x1cf50), read = S(0x1b8d0);
  globalThis.PROBE_OUTPUTS = names.map((n, i) => ({ tag: 'h' + i, addr: hdrs[i], length: 16 }));
  const calls = [];
  const fds = [5, 8, 9, 10, 11];
  names.forEach((n, i) => {
    const fd = fds[i];
    calls.push({ address: open, args: [str(base + n), 0, 0], tag: 'o' + i });
    calls.push({ address: lseek, args: [fd, 0, 2], tag: 'sz' + i });
    calls.push({ address: lseek, args: [fd, 0, 0], tag: 'sk' + i });
    calls.push({ address: read, args: [fd, hdrs[i], 0x10], tag: 'h' + i });
  });
  return calls;
}
