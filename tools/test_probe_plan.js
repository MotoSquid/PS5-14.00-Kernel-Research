#!/usr/bin/env node
// Offline sanity test for the main-chain sandbox probes.
//
// It loads each probe script in a VM with mocked stage primitives and checks:
//   1. the plan contains every probe in order;
//   2. the plan ends with the errno() call used for the fallback errno;
//   3. the expected output buffers are registered;
//   4. the chain stays inside the 0x1800 ROP window.
//
// It does not touch the console and does not validate kernel behavior.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = path.join(__dirname, '..', 'document', 'en', 'ps5', 'src', 'poc');
const PROBE_SOURCE = fs.readFileSync(path.join(SRC, 'payload.probe.js'), 'utf8');
const PROBE2_SOURCE = fs.readFileSync(path.join(SRC, 'payload.probe2.js'), 'utf8');
const PROBE3_SOURCE = fs.readFileSync(path.join(SRC, 'payload.probe3.js'), 'utf8');
const PROBE4_SOURCE = fs.readFileSync(path.join(SRC, 'payload.probe4.js'), 'utf8');
const PROBE5_SOURCE = fs.readFileSync(path.join(SRC, 'payload.probe5.js'), 'utf8');

const SYSCALL = {
  read: 0x3,
  write: 0x4,
  open: 0x5,
  pipe: 0x2a,
  socket: 0x61,
  socketpair: 0x87,
  fcntl: 0x5c,
  setsockopt: 0x69,
  stat: 0xbc,
  sysctl: 0xca,
  nanosleep: 0xf0,
  thr_self: 0x1b0,
  mmap: 0x1dd,
  is_in_sandbox: 0x249,
  dlsym: 0x24f,
  randomized_path: 0x25a,
  getuid: 0x18,
  geteuid: 0x19,
  getdents: 0x110,
  mprotect: 0x4a,
  munmap: 0x49,
  jitshm_create: 0x215,
  jitshm_alias: 0x216,
  umtx_op: 0x1c6,
  thr_new: 0x1c7,
  cpuset_setaffinity: 0x1e8,
};

const BATCH1_TAGS = [
  'getuid',
  'geteuid',
  'is_in_sandbox',
  'thr_self',
  'mmap_anon',
  'socket_inet',
  'socketpair_unix',
  'pipe',
  'nanosleep_zero',
  'open_dev_null',
  'stat_root',
  'randomized_path',
  'dlsym_module_list',
  'sysctl_kern_ostype',
];

const BATCH1_OUTPUTS = [
  'thr_self_tid',
  'socketpair_fds',
  'pipe_fds',
  'stat_root',
  'randomized_path',
  'randomized_path_len',
  'dlsym_out',
  'sysctl_ostype',
  'sysctl_len',
];

const BATCH2_TAGS = [
  'socket_inet',
  'fcntl_getfd_5',
  'setsockopt_reuseaddr_5',
  'open_dev_zero',
  'open_dev_urandom',
  'open_dev_bpf',
  'open_dev_dri_card0',
  'open_dev_ion',
  'open_dev_gpu',
  'sysctl_kern_osrelease',
  'sysctl_kern_version',
  'pipe_0x2b',
  'pipe_0x2c',
  'pipe_0x2d',
  'dlsym_module_list',
];

const BATCH2_OUTPUTS = [
  'sysctl_osrelease',
  'sysctl_osrelease_len',
  'sysctl_version',
  'sysctl_version_len',
  'pipe_fds_0x2b',
  'pipe_fds_0x2c',
  'pipe_fds_0x2d',
  'dlsym_out',
];

const BATCH3_TAGS = [
  'sysctl_kern_proc_all',
  'sysctl_kern_proc_appinfo',
  'sysctl_kern_proc_args',
  'sysctl_kern_boottime',
  'sysctl_kern_nprocs',
  'sysctl_hw_machine',
  'sysctl_hw_model',
  'sysctl_hw_ncpu',
  'sysctl_hw_physmem',
  'sysctl_hw_pagesize',
  'open_dev_mem',
  'open_dev_kmem',
  'open_dev_random',
];

const BATCH3_OUTPUTS = [
  'sysctl_proc_all',
  'sysctl_proc_all_len',
  'sysctl_proc_appinfo',
  'sysctl_proc_appinfo_len',
  'sysctl_proc_args',
  'sysctl_proc_args_len',
  'sysctl_boottime',
  'sysctl_nprocs',
  'sysctl_hw_machine',
  'sysctl_hw_model',
  'sysctl_hw_ncpu',
  'sysctl_hw_physmem',
  'sysctl_hw_pagesize',
];

const BATCH4_TAGS = [
  'open_dev_dir',
  'getdents_dev',
  'jitshm_create_4k',
  'jitshm_create_16k',
  'jitshm_create_4k_rwx',
  'jitshm_alias_invalid',
  'umtx_op_wake',
  'mmap_fixed',
  'mprotect_fixed',
  'munmap_fixed',
];

const BATCH4_OUTPUTS = ['getdents_dev'];

const BATCH5_TAGS = [
  'umtx_shm_creat',
  'umtx_shm_lookup',
  'umtx_shm_alive',
  'umtx_shm_destroy',
  'thr_new_null',
  'thr_new_zeroed',
  'cpuset_setaffinity_16',
  'cpuset_setaffinity_32',
];

const BATCH5_OUTPUTS = [];

// One call costs 18 qwords in build_call_sequence: pop_rax+value, six
// register pairs, the target address, pop_rdi+slot, and store_rax.
const QWORDS_PER_CALL = 18;
const ROP_LIMIT_QWORDS = 0x1800 / 8;

function make_context(source) {
  let heap = 0x1000000000;

  const context = {
    console,
    SYSCALL,
    PROT_READ: 1,
    PROT_WRITE: 2,
    PROT_RWX: 7,
    MAP_PRIVATE: 2,
    MAP_ANONYMOUS: 0x1000,
    MAP_FIXED: 0x10,
    AF_INET: 2,
    SOCK_STREAM: 1,
    AF_UNIX: 1,
    O_RDONLY: 0,
    SOL_SOCKET: 0xffff,
    SO_REUSEADDR: 4,
    LIBKERNEL_HANDLE: 0x2001,
    RESULT_OFF: 0xc000,
    native_context: { targets: { syscall_wrapper: 0x800000000, errno_fn: 0x800001000 } },

    beacon() {},

    malloc(size) {
      const address = heap;
      heap += (size + 15) & ~15;
      return address;
    },

    write32() {},
    write64() {},

    alloc_string(text) {
      return context.malloc(String(text).length + 1);
    },
  };

  vm.createContext(context);
  vm.runInContext(source, context, { filename: 'probe.js' });
  return context;
}

function fail(message) {
  console.error('FAIL: ' + message);
  process.exit(1);
}

function test_plan(name, source, expected_tags, expected_outputs) {
  const context = make_context(source);
  const calls = context.poc_run();

  const probe_calls = calls.filter((call) => call.tag !== 'errno');
  const errno_calls = calls.filter((call) => call.tag === 'errno');

  if (calls.length !== expected_tags.length + 1)
    fail(name + ': expected ' + (expected_tags.length + 1) + ' calls, got ' + calls.length);
  if (probe_calls.length !== expected_tags.length) fail(name + ': expected ' + expected_tags.length + ' probes');
  if (errno_calls.length !== 1) fail(name + ': expected exactly one errno() call');
  if (calls[calls.length - 1].tag !== 'errno') fail(name + ': errno() must be the last call');
  if (calls[calls.length - 1].address !== context.native_context.targets.errno_fn)
    fail(name + ': errno() must call the errno function');

  for (let i = 0; i < expected_tags.length; i++) {
    if (probe_calls[i].tag !== expected_tags[i]) fail(name + ': bad probe order at ' + i + ': ' + probe_calls[i].tag);
    if (!Number.isSafeInteger(probe_calls[i].address)) fail(name + ': bad call address at ' + i);
    if (!Array.isArray(probe_calls[i].args)) fail(name + ': bad call args at ' + i);
  }

  const outputs = context.PROBE_OUTPUTS;
  if (!Array.isArray(outputs) || outputs.length !== expected_outputs.length)
    fail(name + ': expected ' + expected_outputs.length + ' output buffers, got ' + (outputs ? outputs.length : 'none'));
  for (let i = 0; i < expected_outputs.length; i++) {
    if (outputs[i].tag !== expected_outputs[i]) fail(name + ': bad output order at ' + i + ': ' + outputs[i].tag);
  }

  const chain_qwords = calls.length * QWORDS_PER_CALL + 2; // final pop_rsp + c1
  if (chain_qwords > ROP_LIMIT_QWORDS) fail(name + ': chain too long: ' + chain_qwords + ' qwords');

  console.log(
    name +
      ' OK: ' +
      probe_calls.length +
      ' probes, 1 errno call, ' +
      outputs.length +
      ' outputs, ' +
      chain_qwords +
      ' qwords',
  );
}

test_plan('batch 1', PROBE_SOURCE, BATCH1_TAGS, BATCH1_OUTPUTS);
test_plan('batch 2', PROBE2_SOURCE, BATCH2_TAGS, BATCH2_OUTPUTS);
test_plan('batch 3', PROBE3_SOURCE, BATCH3_TAGS, BATCH3_OUTPUTS);
test_plan('batch 4', PROBE4_SOURCE, BATCH4_TAGS, BATCH4_OUTPUTS);
test_plan('batch 5', PROBE5_SOURCE, BATCH5_TAGS, BATCH5_OUTPUTS);
console.log('probe plan test passed');
