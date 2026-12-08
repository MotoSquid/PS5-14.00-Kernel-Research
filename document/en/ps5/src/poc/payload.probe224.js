// probe224 — map what /dev/fd actually exposes.
//
// probe221: open("/dev/fd/0") = 7  (works)
// probe223: open("/dev/fd/<fontfd=5>") = -1  (fails)
//
//   r0: randomized_path -> app dir name
//   r1: open("<app>/common/font/SST-Roman.otf", O_RDONLY) -> ffd
//       open("/dev/fd", O_RDONLY|O_DIRECTORY)             -> dirfd
//   r2: getdents(dirfd, buf, 0x1000) -> n ; parse entry names
//   r3: open("/dev/fd/0"), /1, /2, /<ffd>  (O_RDONLY)
//   r4: beacon
const p224_SYS_OPEN = 5;
const p224_SYS_GETDENTS = 0x110;
const p224_SYS_RANDOMIZED_PATH = 602;

const p224_O_RDONLY = 0;
const p224_O_DIRECTORY = 0x20000;

globalThis.POC_ROUNDS = 5;
globalThis.POC_QUIET = false;

let p224_pbuf = 0;
let p224_lenptr = 0;
let p224_dbuf = 0;
let p224_name = '';
let p224_font_fd = -1;
let p224_dirfd = -1;
let p224_entries = '';

function p224_prev(index) {
  const prev = globalThis.POC_PREV;
  if (!prev || prev[index] === null || prev[index] === undefined) return null;
  const signed = BigInt.asIntN(64, prev[index]);
  if (signed < 0n || signed > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
  return Number(signed);
}

function p224_str(text) {
  const p = malloc(text.length + 1);
  for (let i = 0; i < text.length; i++) write8(p + i, text.charCodeAt(i) & 0xff);
  write8(p + text.length, 0);
  return p;
}

function p224_read_cstr(addr, max) {
  const base = native_context.stage.backing;
  let s = '';
  for (let i = 0; i < max; i++) {
    const c = stage_view.getUint8(addr - base + i);
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

function p224_parse(count) {
  const base = native_context.stage.backing;
  let off = 0;
  let out = '';
  let guard = 0;
  while (off + 8 <= count && guard < 64) {
    const reclen = stage_view.getUint16(p224_dbuf - base + off + 4, true);
    const namlen = stage_view.getUint8(p224_dbuf - base + off + 7);
    let name = '';
    for (let i = 0; i < namlen && i < 32; i++) {
      const c = stage_view.getUint8(p224_dbuf - base + off + 8 + i);
      name += c >= 32 && c < 127 ? String.fromCharCode(c) : '?';
    }
    out += name + ',';
    if (reclen <= 0) break;
    off += reclen;
    guard++;
  }
  return out;
}

function poc_prepare() {
  p224_pbuf = malloc(0x100);
  p224_lenptr = malloc(8);
  p224_dbuf = malloc(0x1000);
  for (let i = 0; i < 0x100; i++) write8(p224_pbuf + i, 0);
  for (let i = 0; i < 0x1000; i++) write8(p224_dbuf + i, 0);
  write64(p224_lenptr, 0x100);
  globalThis.PROBE_OUTPUTS = [];
}

function poc_run() {
  const T = native_context.targets;
  const round = globalThis.POC_ROUND;

  if (round === 0) {
    return [
      { rax: p224_SYS_RANDOMIZED_PATH, address: T.syscall_wrapper, args: [0, p224_pbuf, p224_lenptr], tag: 'rndpath' },
    ];
  }

  if (round === 1) {
    p224_name = p224_read_cstr(p224_pbuf, 0x40);
    const font = '/' + p224_name.replace(/^\/+/, '') + '/common/font/SST-Roman.otf';
    return [
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str(font), p224_O_RDONLY, 0], tag: 'font' },
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str('/dev/fd'), p224_O_RDONLY | p224_O_DIRECTORY, 0], tag: 'devfd_dir' },
    ];
  }

  if (round === 2) {
    p224_font_fd = p224_prev(1);
    p224_dirfd = p224_prev(2);
    beacon('P224_OPEN', `name=${p224_name}|font=${p224_font_fd}|dirfd=${p224_dirfd}`);
    if (p224_dirfd === null || p224_dirfd < 0) return [];
    return [
      { rax: p224_SYS_GETDENTS, address: T.syscall_wrapper, args: [p224_dirfd, p224_dbuf, 0x1000], tag: 'getdents' },
    ];
  }

  if (round === 3) {
    const n = p224_prev(1);
    p224_entries = n !== null && n > 0 ? p224_parse(n) : 'n/a';
    beacon('P224_DIR', `n=${n === null ? 'null' : n}|entries=${p224_entries}`);
    const f = p224_font_fd === null || p224_font_fd < 0 ? 0 : p224_font_fd;
    return [
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str('/dev/fd/0'), p224_O_RDONLY, 0], tag: 'fd0' },
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str('/dev/fd/1'), p224_O_RDONLY, 0], tag: 'fd1' },
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str('/dev/fd/2'), p224_O_RDONLY, 0], tag: 'fd2' },
      { rax: p224_SYS_OPEN, address: T.syscall_wrapper, args: [p224_str('/dev/fd/' + String(f)), p224_O_RDONLY, 0], tag: 'fd_font' },
    ];
  }

  const a = p224_prev(1);
  const b = p224_prev(2);
  const c = p224_prev(3);
  const d = p224_prev(4);
  beacon(
    'P224',
    `fontfd=${p224_font_fd}|fd0=${a === null ? 'null' : a}|fd1=${b === null ? 'null' : b}` +
      `|fd2=${c === null ? 'null' : c}|fd_font=${d === null ? 'null' : d}|entries=${p224_entries}`,
  );
  return [];
}

function poc_done() {
  return globalThis.POC_ROUND + 1 >= 5;
}

function poc_finish() {
  beacon('P224_END', p224_entries);
}
