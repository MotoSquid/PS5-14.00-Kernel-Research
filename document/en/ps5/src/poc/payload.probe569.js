// probe569 — state-aware GC ioctl fuzzer (bounded, kernel-side focus).
//
// Targets the live /dev/gc handlers that allocate/free or mutate kernel state:
//   resource create/query/destroy  0xc0408121 / 0xc010811c / 0xc00c810e
//   queue fields                   0xc030811e
//   frame open raw / close         0xc0488131 / 0xc0088133
//   harmless read/capability set   (10 commands)
// and two orderings the static pass cannot reason about:
//   create -> destroy   and   destroy -> query   and   open -> close
//
// Each round emits ONE synchronous marker with the exact command/args before
// the ioctl, so a kernel panic leaves the offending call on the server.  The
// sequence is seeded/deterministic: rerunning reproduces it.
//
// Edges: resource kind/x/y boundaries (kind 2/3, x 0..3, y 0..7), the create
// flag (data+0x2c <= 1) and size-class tail, frame 0x48 with a zero forced
// register, and query data[3] extremes.
const READ = 0x40108129, FRAME = 0xc0488131, CLOSE = 0xc0088133;
globalThis.POC_ROUNDS = 256;
globalThis.POC_QUIET = true;

let P = 0, fd = -1;
let B16 = 0, B0C = 0, B30 = 0, B40 = 0, B48 = 0, OUT = 0;
let rng = 0x9e3779b9 >>> 0;

function rnd() { rng ^= rng << 13; rng >>>= 0; rng ^= rng >>> 17; rng ^= rng << 5; rng >>>= 0; return rng >>> 0; }
function w32(b, o, v) { write32(b + o, v >>> 0); }
function fill(b, n) { for (let i = 0; i < n; i += 4) write32(b + i, rnd()); }
function h(x) { return (x >>> 0).toString(16); }
function freshFrame(b) {
  fill(b, 0x48);
  w32(b, 0x30, 0x80000000); w32(b, 0x34, 0x80000000);
  w32(b, 0x38, 0xc0001000); w32(b, 0x3c, 0);          // forced type-0 reg 0
  w32(b, 0x04, 0xc0033700); w32(b, 0x08, 0x00000200);  // WRITE_DATA dst_sel=2
  w32(b, 0x0c, 0x00146000); w32(b, 0x10, 0x000000f8);  // scratch 0xf800146000
  w32(b, 0x14, rnd());                                 // value
  w32(b, 0x18, 0xc0001000); w32(b, 0x1c, 0);
}
function poc_prepare() {
  const s = '/dev/gc'; P = malloc(8);
  for (let i = 0; i < s.length; i++) write8(P + i, s.charCodeAt(i)); write8(P + s.length, 0);
  B16 = malloc(0x10); B0C = malloc(0x10); B30 = malloc(0x30);
  B40 = malloc(0x40); B48 = malloc(0x48); OUT = malloc(0x10);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const ER = { address: t.errno_fn, args: [], tag: 'errno' };
  const io = (cmd, buf) => ({ rax: 54, address: t.syscall_wrapper, args: [fd, cmd, buf], tag: 'io' });
  if (R === 0) return [{ rax: 5, address: t.syscall_wrapper, args: [P, 2], tag: 'open' }, ER];

  const kind = 2 + (rnd() & 1);
  const x = rnd() & 3;
  const y = rnd() & 7;
  const sc = rnd() % 12;
  let cmd = 0, buf = B16, note = '';

  if (sc === 0 || sc === 9) { // resource create (+ destroy pairing)
    fill(B40, 0x40);
    w32(B40, 0, kind); w32(B40, 4, x); w32(B40, 8, y);
    w32(B40, 0x0c, rnd());
    w32(B40, 0x2c, rnd() & 1);                              // flag <= 1
    w32(B40, 0x38, [0, 1, 0x7f, 0xffff, 0x7fffffff, rnd()][rnd() % 6]);
    cmd = 0xc0408121; buf = B40; note = `create k${kind} x${x} y${y}`;
    if (sc === 9) {
      beacon('POC', `FUZZ|r=${R}|${note}|then=destroy`);
      flush_beacons();
      const c = io(cmd, buf);
      fill(B0C, 0x10); w32(B0C, 0, kind); w32(B0C, 4, x); w32(B0C, 8, y);
      return [c, io(0xc00c810e, B0C), ER];
    }
  } else if (sc === 1) { // query
    fill(B16, 0x10); w32(B16, 0, kind); w32(B16, 4, x); w32(B16, 8, y);
    w32(B16, 12, [0, 1, rnd(), rnd() & 0xffff][rnd() % 4]);
    cmd = 0xc010811c; note = `query k${kind} x${x} y${y}`;
  } else if (sc === 2) { // destroy
    fill(B0C, 0x10); w32(B0C, 0, kind); w32(B0C, 4, x); w32(B0C, 8, y);
    w32(B0C, 12, rnd());
    cmd = 0xc00c810e; note = `destroy k${kind} x${x} y${y}`;
  } else if (sc === 3) { // queue fields (gate data+0x2c != 0)
    fill(B30, 0x30); w32(B30, 0x2c, 1);
    for (let i = 1; i <= 7; i++) w32(B30, i * 4, rnd() & 0x7f);
    cmd = 0xc030811e; note = 'queue';
  } else if (sc === 5) { // frame open raw 0x48
    freshFrame(B48);
    cmd = FRAME; buf = B48; note = 'frame48';
  } else if (sc === 6) { // frame close
    fill(B0C, 0x10); w32(B0C, 0, 0);
    cmd = CLOSE; buf = B0C; note = 'close';
  } else if (sc === 10) { // open -> close ordering
    freshFrame(B48);
    beacon('POC', `FUZZ|r=${R}|open+close`);
    flush_beacons();
    fill(B0C, 0x10); w32(B0C, 0, 0);
    return [io(FRAME, B48), io(READ, OUT), io(CLOSE, B0C), ER];
  } else if (sc === 11) { // destroy -> query (UAF ordering)
    fill(B0C, 0x10); w32(B0C, 0, kind); w32(B0C, 4, x); w32(B0C, 8, y); w32(B0C, 12, rnd());
    beacon('POC', `FUZZ|r=${R}|destroy+query k${kind} x${x} y${y}`);
    flush_beacons();
    fill(B16, 0x10); w32(B16, 0, kind); w32(B16, 4, x); w32(B16, 8, y); w32(B16, 12, rnd());
    return [io(0xc00c810e, B0C), io(0xc010811c, B16), ER];
  } else { // harmless read / capability set
    const cmds = [0xc010810b, 0xc0048113, 0xc0048114, 0xc0048115, 0xc0048117,
                  0xc0048125, 0xc004812e, 0xc010813b, 0xc0108139, 0xc0288130];
    cmd = cmds[rnd() % cmds.length]; buf = B16; note = 'read';
  }

  beacon('POC', `FUZZ|r=${R}|cmd=0x${h(cmd)}|${note}|a=0x${h(rnd())}`);
  flush_beacons();
  return [io(cmd, buf), ER];
}
function poc_done() {
  const R = globalThis.POC_ROUND;
  if (R === 0) {
    const v = globalThis.POC_PREV;
    fd = v && v[1] !== null && v[1] !== undefined ? Number(BigInt.asIntN(64, v[1])) : -1;
  }
  return false;
}
function poc_finish() { beacon('POC', 'FUZZDONE|all rounds survived'); flush_beacons(); }
