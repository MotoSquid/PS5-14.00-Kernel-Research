// probe151 — diagnostics: which bind forms are accepted in the sandbox?
//
// probe150's six AF_UNIX bind() calls all returned -1 with errno 47
// (EAFNOSUPPORT), even though socket(AF_UNIX, SOCK_DGRAM, 0) returned valid
// fds.  unp_bindat's first check is `byte [nam+1] == 1` and `sun_len <= 0x6a`,
// which our abstract sockaddr_un satisfies, so either the fd is not AF_UNIX,
// or the sandbox rejects AF_UNIX bind.
//
// Binds, each result stored:
//   A: socket(1,1,0) AF_UNIX STREAM, sockaddr_un family 1 len 106 abstract
//   B: socket(1,2,0) AF_UNIX DGRAM,  same
//   C: socket(2,1,0) AF_INET STREAM, sockaddr_in family 2 len 16 port 0 addr 0
//   D: socket(2,2,0) AF_INET DGRAM,  same
//   E: socket(1,1,0) AF_UNIX STREAM, sockaddr_un family 1 len 20 path "/t"
const P151_SA_UN = 106;

function poc_run() {
  const t = native_context.targets;
  const b = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => b + rva;
  const backing = native_context.stage.backing;

  const SOCKET = S(0x1bb10);
  const BIND = S(0x1d210);
  const MOV_EDI = native_context.module + 0x25b5a51;

  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };

  // A/B: abstract sockaddr_un, family 1, len 106
  const saUn = m(P151_SA_UN);
  write8(saUn + 0, P151_SA_UN);
  write8(saUn + 1, 1);
  write8(saUn + 2, 0);
  write8(saUn + 3, 0x41);

  // E: filesystem sockaddr_un, family 1, len 20, path "/t"
  const saFs = m(P151_SA_UN);
  write8(saFs + 0, 20);
  write8(saFs + 1, 1);
  write8(saFs + 2, 0x2f); // '/'
  write8(saFs + 3, 0x74); // 't'

  // C/D: sockaddr_in, family 2, port 0, addr 0.0.0.0
  const saIn = m(16);
  write8(saIn + 0, 16);
  write8(saIn + 1, 2);
  write16(saIn + 2, 0);
  write32(saIn + 4, 0);
  write64(saIn + 8, 0);

  const calls = [];
  const nextSlot = () => backing + RESULT_OFF + (calls.length + 1) * 8;
  const addSock = (tag, args) => {
    const slot = nextSlot();
    calls.push({ address: SOCKET, args, tag });
    return slot;
  };
  const addBind = (tag, fdSlot, sa, len) => {
    const slot = nextSlot();
    calls.push({
      raw: [
        t.pop_rdi, fdSlot, MOV_EDI,
        t.pop_rsi, sa,
        t.pop_rdx, len,
        BIND,
        t.pop_rdi, slot, t.store_rax,
      ],
      tag,
    });
  };

  const fdA = addSock('sockA', [1, 1, 0]);
  const fdB = addSock('sockB', [1, 2, 0]);
  const fdC = addSock('sockC', [2, 1, 0]);
  const fdD = addSock('sockD', [2, 2, 0]);
  const fdE = addSock('sockE', [1, 1, 0]);

  addBind('bindA', fdA, saUn, P151_SA_UN);
  addBind('bindB', fdB, saUn, P151_SA_UN);
  addBind('bindC', fdC, saIn, 16);
  addBind('bindD', fdD, saIn, 16);
  addBind('bindE', fdE, saFs, 20);

  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });
  return calls;
}
