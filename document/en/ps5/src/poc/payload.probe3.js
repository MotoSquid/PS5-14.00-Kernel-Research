// Sandbox attack-surface probe, Batch 3 (Phase 1).
//
// Batch 1/2 showed that numeric sysctl, /dev/zero, /dev/urandom, socket and
// socketpair work, while dlsym and the GPU/BPF devices do not. This batch
// targets the confirmed kernel information surface:
//   - KERN_PROC_ALL / KERN_PROC_ARGS / PS5 KERN_PROC subcommand 35;
//   - KERN_BOOTTIME, KERN_NPROCS;
//   - HW_MACHINE / HW_MODEL / HW_NCPU / HW_PHYSMEM / HW_PAGESIZE;
//   - direct /dev/mem and /dev/kmem opens (read-only; a success is a finding).
//
// The chain ends with errno(), but the raw syscall stub does not update errno,
// so the fallback value is not reliable yet. Returns and output buffers are.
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

function probe_mib(values) {
  const addr = malloc(values.length * 4);
  for (let i = 0; i < values.length; i++) write32(addr + i * 4, values[i]);
  return addr;
}

function probe_size(value) {
  const addr = malloc(8);
  write64(addr, value);
  return addr;
}

function poc_run() {
  const calls = [];
  const sys = (tag, id, args) => {
    calls.push(probe_syscall(tag, id, args));
  };

  // KERN_PROC. CTL_KERN=1, KERN_PROC=14, KERN_PROC_ALL=0, KERN_PROC_ARGS=7.
  // 0x8000 is large enough for a partial kinfo_proc table; POC_OUT reads the
  // first 64 bytes of the first entry.
  const proc_all_mib = probe_mib([1, 14, 0, 0]);
  const proc_all_buf = malloc(0x8000);
  const proc_all_len = probe_size(0x8000);
  sys('sysctl_kern_proc_all', SYSCALL.sysctl, [proc_all_mib, 4, proc_all_buf, proc_all_len, 0, 0]);
  probe_output('sysctl_proc_all', proc_all_buf, 0x40);
  probe_output('sysctl_proc_all_len', proc_all_len, 8);

  // PS5 KERN_PROC subcommand 35 (used by userland.js get_title_id).
  const appinfo_mib = probe_mib([1, 14, 35, 1]);
  const appinfo_buf = malloc(0x100);
  const appinfo_len = probe_size(0x58);
  sys('sysctl_kern_proc_appinfo', SYSCALL.sysctl, [appinfo_mib, 4, appinfo_buf, appinfo_len, 0, 0]);
  probe_output('sysctl_proc_appinfo', appinfo_buf, 0x40);
  probe_output('sysctl_proc_appinfo_len', appinfo_len, 8);

  // Process arguments for pid 1.
  const args_mib = probe_mib([1, 14, 7, 1]);
  const args_buf = malloc(0x100);
  const args_len = probe_size(0x100);
  sys('sysctl_kern_proc_args', SYSCALL.sysctl, [args_mib, 4, args_buf, args_len, 0, 0]);
  probe_output('sysctl_proc_args', args_buf, 0x40);
  probe_output('sysctl_proc_args_len', args_len, 8);

  // KERN_BOOTTIME=21, KERN_NPROCS=20.
  const boottime_mib = probe_mib([1, 21]);
  const boottime_buf = malloc(0x10);
  const boottime_len = probe_size(0x10);
  sys('sysctl_kern_boottime', SYSCALL.sysctl, [boottime_mib, 2, boottime_buf, boottime_len, 0, 0]);
  probe_output('sysctl_boottime', boottime_buf, 0x10);

  const nprocs_mib = probe_mib([1, 20]);
  const nprocs_buf = malloc(4);
  const nprocs_len = probe_size(4);
  sys('sysctl_kern_nprocs', SYSCALL.sysctl, [nprocs_mib, 2, nprocs_buf, nprocs_len, 0, 0]);
  probe_output('sysctl_nprocs', nprocs_buf, 4);

  // CTL_HW=6.
  const hw_machine_mib = probe_mib([6, 1]);
  const hw_machine_buf = malloc(0x100);
  const hw_machine_len = probe_size(0x100);
  sys('sysctl_hw_machine', SYSCALL.sysctl, [hw_machine_mib, 2, hw_machine_buf, hw_machine_len, 0, 0]);
  probe_output('sysctl_hw_machine', hw_machine_buf, 0x40);

  const hw_model_mib = probe_mib([6, 2]);
  const hw_model_buf = malloc(0x100);
  const hw_model_len = probe_size(0x100);
  sys('sysctl_hw_model', SYSCALL.sysctl, [hw_model_mib, 2, hw_model_buf, hw_model_len, 0, 0]);
  probe_output('sysctl_hw_model', hw_model_buf, 0x40);

  const hw_ncpu_mib = probe_mib([6, 3]);
  const hw_ncpu_buf = malloc(4);
  const hw_ncpu_len = probe_size(4);
  sys('sysctl_hw_ncpu', SYSCALL.sysctl, [hw_ncpu_mib, 2, hw_ncpu_buf, hw_ncpu_len, 0, 0]);
  probe_output('sysctl_hw_ncpu', hw_ncpu_buf, 4);

  const hw_physmem_mib = probe_mib([6, 5]);
  const hw_physmem_buf = malloc(8);
  const hw_physmem_len = probe_size(8);
  sys('sysctl_hw_physmem', SYSCALL.sysctl, [hw_physmem_mib, 2, hw_physmem_buf, hw_physmem_len, 0, 0]);
  probe_output('sysctl_hw_physmem', hw_physmem_buf, 8);

  const hw_pagesize_mib = probe_mib([6, 7]);
  const hw_pagesize_buf = malloc(4);
  const hw_pagesize_len = probe_size(4);
  sys('sysctl_hw_pagesize', SYSCALL.sysctl, [hw_pagesize_mib, 2, hw_pagesize_buf, hw_pagesize_len, 0, 0]);
  probe_output('sysctl_hw_pagesize', hw_pagesize_buf, 4);

  // Direct kernel-memory devices. Read-only opens; a positive fd is a finding.
  const devmem = alloc_string('/dev/mem');
  sys('open_dev_mem', SYSCALL.open, [devmem, O_RDONLY]);

  const devkmem = alloc_string('/dev/kmem');
  sys('open_dev_kmem', SYSCALL.open, [devkmem, O_RDONLY]);

  const devrandom = alloc_string('/dev/random');
  sys('open_dev_random', SYSCALL.open, [devrandom, O_RDONLY]);

  calls.push(probe_call('errno', native_context.targets.errno_fn, []));
  return calls;
}
