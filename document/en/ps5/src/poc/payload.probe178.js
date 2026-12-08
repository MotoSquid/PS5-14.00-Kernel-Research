// probe178 — Lapse Stage 0 feasibility: stateful AIO/socket syscalls.
//
// The Lapse exploit is a stateful JS program: it creates fds, submits AIO
// requests, and feeds the returned ids/fds into later calls.  The harness's
// `poc_run` plan has static args, so the port must use `native_syscall`
// (synchronous, returns the value) in poc_prepare, like probe99 did for
// sockets.
//
// This probe checks:
//   socketpair(AF_UNIX, SOCK_STREAM, 0, sv)      -> fds
//   socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)    -> fd
//   aio_submit_cmd(AIO_CMD_READ, req, 1, 3, ids) -> id
//   aio_multi_poll(ids, 1, errs)
//   aio_multi_delete(ids, 1, errs)
//
// Beacons:
//   STAGE0    sp=<ret> fds=<a>,<b> sd=<ret> aio=<ret> id=<id> poll=<ret> del=<ret>
//   STAGE0_ERR <message>
const p178_SOCKETPAIR = 0x87;
const p178_SOCKET = 97;
const p178_AIO_SUBMIT_CMD = 0x29d;
const p178_AIO_MULTI_POLL = 0x298;
const p178_AIO_MULTI_DELETE = 0x296;
const p178_AF_UNIX = 1;
const p178_SOCK_STREAM = 1;
const p178_AF_INET6 = 28;
const p178_SOCK_DGRAM = 2;
const p178_IPPROTO_UDP = 17;
const p178_AIO_CMD_READ = 1;

function p178_u32(addr) {
  return stage_view.getUint32(addr - native_context.stage.backing, true);
}

function poc_prepare() {
  const sys = (id, args) => Number(native_syscall(id, args));
  try {
    const sv = malloc(8);
    const sp = sys(p178_SOCKETPAIR, [p178_AF_UNIX, p178_SOCK_STREAM, 0, sv]);
    const fd0 = p178_u32(sv);
    const fd1 = p178_u32(sv + 4);

    const sd = sys(p178_SOCKET, [p178_AF_INET6, p178_SOCK_DGRAM, p178_IPPROTO_UDP]);

    const reqs = malloc(0x28);
    for (let i = 0; i < 0x28; i++) write8(reqs + i, 0);
    write64(reqs + 0x08, 1);          // nbytes = 1
    write32(reqs + 0x20, fd0);        // fd = socketpair read end (blocks)

    const ids = malloc(4);
    write32(ids, 0);
    const aio = sys(p178_AIO_SUBMIT_CMD, [p178_AIO_CMD_READ, reqs, 1, 3, ids]);
    const id = p178_u32(ids);

    const errs = malloc(4);
    write32(errs, 0xffffffff);
    const poll = sys(p178_AIO_MULTI_POLL, [ids, 1, errs]);

    const del = sys(p178_AIO_MULTI_DELETE, [ids, 1, errs]);

    beacon('STAGE0', 'sp=' + sp + ' fds=' + fd0 + ',' + fd1 + ' sd=' + sd +
      ' aio=' + aio + ' id=' + id + ' poll=' + poll + ' del=' + del);
  } catch (e) {
    beacon('STAGE0_ERR', String((e && e.message) || e).slice(0, 120));
  }
}

function poc_run() {
  return [{ rax: SYSCALL.getpid, address: native_context.targets.syscall_wrapper, args: [] }];
}
