// probe176 — batch_map op-4 target test (module text page, prot=R).
//
// Run 7: module base with prot=1 also returned EACCES (13 = commit code 2).
// Since prot=1 is a subset of any readable max-prot, the failing half of code
// 2 is likely the other check, `entry->end & 3`, i.e. the entry at the module
// base is special (submap / non-page-aligned end).  This run targets a normal
// text page at module+0x10000 with prot=1 and keeps the anon page as control.
//
// Expected:
//   anon_r     ret=-1 errno=45   (swap object rejected)
//   mod_text_r ret=0 (vnode accepted) or -1 errno=45 (dmem-only) or 13 (code 2)
const p176_SYS_BATCH_MAP = 548;

function p176_mkdesc(va, len, prot, type, op) {
  const d = malloc(0x20);
  write64(d + 0x00, va);
  write64(d + 0x08, 0);
  write64(d + 0x10, len);
  write8(d + 0x18, prot);
  write8(d + 0x19, type);
  write16(d + 0x1a, 0);
  write32(d + 0x1c, op);
  return d;
}

function poc_run() {
  const W = native_context.targets.syscall_wrapper;
  const cnt = malloc(8);
  const stage = native_context.stage.backing + 0x10000;
  const mod = native_context.module + 0x10000;
  const calls = [];
  const run = (va, prot, type, tag) => {
    calls.push({
      rax: p176_SYS_BATCH_MAP,
      address: W,
      args: [-1, 0, p176_mkdesc(va, 0x4000, prot, type, 4), 1, cnt],
      tag: tag,
    });
  };
  run(stage, 1, 11, 'anon_r');      // control: swap object, expect ENOTSUP
  run(mod, 1, 11, 'mod_text_r');    // vnode text page, R, type 11
  calls.push({ address: native_context.targets.errno_fn, args: [], tag: 'errno' });
  return calls;
}
