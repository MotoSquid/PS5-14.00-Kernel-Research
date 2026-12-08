// probe179 — isolate the native_call failure.
//
// probe178 (Stage 0) failed with NATIVE_RETURN_ADDRESS; the captured "return
// address" was 0x74 (the getpid result), i.e. capture_stack read the result
// slot instead of a real return address.
//
// This probe runs three synchronous syscalls in poc_prepare, each in its own
// try/catch, and beacons each result, so we can see whether native_call is
// broken for all calls or only for some shapes.
function poc_prepare() {
  function attempt(tag, fn) {
    try {
      const v = fn();
      beacon(tag, String(v));
    } catch (e) {
      beacon(tag + '_ERR', String((e && e.message) || e).slice(0, 80));
    }
  }

  attempt('P179_getpid', () => native_syscall(SYSCALL.getpid, []));
  attempt('P179_socket', () => native_syscall(97, [28, 2, 17]));
  attempt('P179_sp', () => {
    const sv = malloc(8);
    return native_syscall(0x87, [1, 1, 0, sv]);
  });
  attempt('P179_getpid2', () => native_syscall(SYSCALL.getpid, []));
}

function poc_run() {
  return [{ rax: SYSCALL.getpid, address: native_context.targets.syscall_wrapper, args: [] }];
}
