// Sandbox attack-surface probe, Batch 4 (Phase 1).
//
// Batch 3 closed the KERN_PROC_* and /dev/mem/kmem paths. This batch targets
// the remaining high-value surfaces:
//   - devfs enumeration through open("/dev") + getdents();
//   - jitshm_create / jitshm_alias (GPU shared memory);
//   - a benign umtx_op wake (futex path);
//   - mprotect / munmap on a fixed MAP_FIXED mapping.
//
// open("/dev") is first so it should keep fd 5, matching the Batch 3 fd order.
// If the open returns another fd, getdents() returns EBADF and the open result
// tells us the actual number. Returns and POC_OUT are the reliable data; the
// raw syscall stub does not update errno.
// Keep the batch small: the ROP chain lives in a fixed 0x1800 window.

globalThis.PROBE_OUTPUTS = [];

function poc_syscall(id, args = []) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args };
}

function poc_call(address, args = []) {
  return { address: address, args: args };
}

function probe_syscall(tag, id, args) {
  const call = poc_syscall(id, args);
  call.tag = tag;
  return call;
}

function probe_call(tag, address, args) {
  const call = poc_call(address, args);
  call.tag = tag;
  return call;
}

function probe_output(tag, addr, length) {
  globalThis.PROBE_OUTPUTS.push({ tag: tag, addr: addr, length: length });
  return addr;
}

function poc_run() {
  const calls = [];
  const sys = (tag, id, args) => {
    calls.push(probe_syscall(tag, id, args));
  };

  // Devfs enumeration. fd 5 is expected from the first open.
  const devdir = alloc_string('/dev');
  sys('open_dev_dir', SYSCALL.open, [devdir, O_RDONLY]);

  const dentbuf = malloc(0x1000);
  sys('getdents_dev', SYSCALL.getdents, [5, dentbuf, 0x1000]);
  probe_output('getdents_dev', dentbuf, 0x80);

  // GPU shared memory. name=0, size, flags; a positive fd is a finding.
  sys('jitshm_create_4k', SYSCALL.jitshm_create, [0, 0x1000, 0]);
  sys('jitshm_create_16k', SYSCALL.jitshm_create, [0, 0x4000, 0]);
  sys('jitshm_create_4k_rwx', SYSCALL.jitshm_create, [0, 0x1000, PROT_RWX]);

  // Invalid alias target: reachability only.
  sys('jitshm_alias_invalid', SYSCALL.jitshm_alias, [0, PROT_READ | PROT_WRITE]);

  // Futex path. UMTX_OP_WAKE_PRIVATE=13, one waiter; returns 0 with no waiters.
  const umtx_obj = malloc(4);
  sys('umtx_op_wake', SYSCALL.umtx_op, [umtx_obj, 13, 1, 0, 0]);

  // Memory management on a fixed, high userland address.
  const fixed = 0x300000000;
  sys('mmap_fixed', SYSCALL.mmap, [fixed, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0]);
  sys('mprotect_fixed', SYSCALL.mprotect, [fixed, 0x1000, PROT_READ]);
  sys('munmap_fixed', SYSCALL.munmap, [fixed, 0x1000]);

  calls.push(probe_call('errno', native_context.targets.errno_fn, []));
  return calls;
}
