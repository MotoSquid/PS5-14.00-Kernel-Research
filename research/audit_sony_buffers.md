# Static audit — Sony buffer/descriptor syscalls, PS5 14.00

Target: `dump/kernel_1400/kernel_1400.elf` (Neko 14.00), `dump/sysent_1400.csv`,
`dump/ghidra_out/syscalls/*.c`.  Local-only, no hardware, no Ghidra (project lock held).

Method: text slice `VA - 0xffffffff80210000 + 0x10000`, `objdump -D -b binary -m i386:x86-64`.
Ghidra output was treated as a hint only; every length/count check below was
re-read from the disassembly because **the decompiler renders several of these
checks inverted-looking** (see §2).

Helper semantics established by disassembly (used throughout):

| helper | meaning | evidence |
|---|---|---|
| `FUN_ffffffff80460e00` | `copyout(kva, uva, n)`, checks `uva+n` (no wrap, `< 0x800000000000`) | 0x80460e00 |
| `FUN_ffffffff80460eb0` | `copyin(uva, kva, n)` | 0x80460eb0 |
| `FUN_ffffffff80461530` | `copyinstr(uva, kva, max, &len)` | 0x80461530 |
| `FUN_ffffffff80461810` | **`bcopy(src, dst, n)`** — first arg is the *source* | 0x80461810 (`xchg rsi,rdi` then `rep movs`) |
| `FUN_ffffffff8085f640` / `8085a910` | APR `copyin` / `copyout` wrappers | 0x8085f640 / 0x8085a910 |
| `FUN_ffffffff80e314c0` | `malloc(size, type, 0x102)` = `M_WAITOK|M_ZERO` | 0x80e314c0 |
| `FUN_ffffffff80644270` | `uma_zalloc(zone, 0, 2)` | 0x80644270 |
| `FUN_ffffffff80810f20` | `(cred->flags60 >> 62) & 1` — "privileged/bit-62" gate | 0x80810f20 |
| `80810fb0/fd0/110a0/110e0/11030/11060` | authid equality tests against `cred+0x58` (`0x4800000000xxxxxx`) | 0x80810f*.c |

---

## 1. Per-syscall table

`P` = privilege gate, `A` = allocation, `C` = copy direction.

| # | syscall | handler | input struct / args | count-len handling | A | C | verdict |
|---|---|---|---|---|---|---|---|
| 0x224 | `batch_map` | `80ce13b0` | op-descriptor array `{va,len,prot,flags,op@+0x1c}`, 0x20 each; `n=args[3]` u32; `flags=args[1]`; `out_n=args[4]` | `(int)n<0` rejected, **no upper cap**; loop index `i` is 64-bit, `desc+i*0x20`; each entry `copyin 0x20` (`0x80ce14b8..e5`) | op 4: `uma_zalloc` 0x28 node/entry at `0x80ce146a`; op 0: mmap core / `mmap_dmem`; op 1 munmap; op 2 mprotect (`CARRY8(len,va)` checked) | copyin 0x20/entry; `bcopy(desc,node+8,0x20)`; count-out 4 bytes | no kernel OOB found. Unbounded `n` ⇒ memory-exhaustion DoS (each op-4 entry allocates a node **before** the dmem gate). dmem/op-4 flush gated by `808114f0/80811530`. |
| 0x23c | `virtual_query` | `80ce01a0` | `addr, flags(u32), out, outlen(u32)` | outlen capped `min(len,0x48)`; `0x20000` variant capped `min(len,0x18)` | none | copyout only, bounded | **safe** (both producers memset their 0x48/0x18 record; 0x80cdfc60 does `memset(rcx,0,0x48)` at 0x80cdfc9b). |
| 0x2a2 | `virtual_query_all` | `80ce0ed0` | `base, stride(u64), count(u64), flags, outcnt` | `copyout_len=min(stride,0x48)`; dst `base+i*stride` | none | copyout to user VAs only (range-checked) | **safe**; stride is not a length bug. Kernel panics (`"Infinite loop is detected"` @80ce129b) if a VM entry fails to advance — DoS only. |
| 0x2d8 | `virtual_query_by_pid` | `80ce0bb0` | pid, addr, flags, out, outlen | outlen `min(len,0x18)`; `0x18` record memset by `80ce0900` | none | copyout bounded | safe, but **dead on retail**: requires boot mode 4 (`80d2d230`) *and* cred bit-62 *and* `flags&0x20000` (`*(byte*)(args+0x12)&2`). |
| 0x223 | `query_memory_protection` | `80cdfa90` | addr, out | none; fixed `copyout 0x18` | none | copyout 0x18 | **safe**: all four fields (`+0x20`, `+0x28`, prot, `+0x60`) are written on every path before 0x80cdfc35. |
| 0x2bc | `apr_submit` | `8084c460` | `name, arg1, type(u32), async(u32), a4, a5` | `type` must be **1..6** (`lea ecx,[r15-7]; cmp ecx,0xfffffffa; jb err`, 0x8084c6c6). App gate only | async: 0x30 node `M_WAITOK|M_ZERO` | no user-length copy in the handler; passes through to `80898af0`/`8084c560` | safe at this layer. Reachable only with app ctx (`proc+0x578`) and appid `<0x1000` or `0x10300`. |
| 0x2bd | `apr_resolve` | `8084c970` | `base, count(u64), array, out_status, out_idx, out_x, out_n, out_tot` | count accepted **1..0x400** (`count-0x401 < 0xfffffffffffffc00`); alloc/copyin `count*8` (64-bit) | 0x400 tmp + `count*8` | copyin array; per-component `copyinstr(...,0x400,&len)`; concat `bcopy(stack_path, base+acc-1, len)` with `len+acc ≤ 0x401`; bounded copyouts | **safe** — re-verified, see §3. |
| 0x2be | `apr_stat` | `8084da00` | appid, `{container:8, slot:24}`, out | slot checked against per-container `base/count` tables; table index is `slot-base+1` | none | copyin 4; ioctl `APR_GETSTAT`; output via fs | no user length. Minor: index can equal `count` (1-based table assumption). Low risk. |
| 0x2bf | `apr_wait` | `8084dbf0` | appid, a1, a2 | no buffer | — | — | forwards to `8084dc70`; no length logic here. |
| 0x2c0 | `apr_ctrl` | `8084df60` | `cmd(u32), ptr(u64), len(u64), 0, 0` | `cmd 1..0x32`; per-cmd **exact** len (4/8/0x10/0x20/0x28/0x30); **cmd 0x32 count `N` has no cap at all** | cmd 0x32: `malloc(N<<4, WAITOK|ZERO)` then `count*0x18`; others fixed 8..0x30 | copyin/copyout per cmd | **candidate**: unbounded 4 GiB `M_WAITOK|M_ZERO` + `copyin N*16` (DoS/OOM panic). Requires cred bit-62 (`80810f20`). |
| 0x2d2 | `workspace_ctrl` | `8085bbd0` | `cmd, a1, ptr(u64), len(u64), 0, 0` | exact len per cmd; case 5 count **1..0x400** (`count-0x401 > 0xfffffbff` ⇒ body); case 4 same; case 10 `copyinstr(...,0x400)` | case 5 `count*8`; case 10 0x400 | copyin bounded, copyout 4/8 to user offsets | **safe** (re-verified). Devkit gate (`80d2d1c0==0 && 80d2d1e0==0` must be false). |
| 0x2c4 | `fsc2h_ctrl` | `80c55d10` | `cmd, target, len(u32), arg, len2(u32)` | none in handler | — | — | **unauditable in this dump**: forwards to `FUN_803d5160`, which lies in the `0xcc`-filled low-text gap (see §4). Historical stack-free bug (≤10.40/11.00). |
| 0x2cb | `ioreq` | `807f8f90` | `mode, ?, ptr` | none | — | mode 0: `copyout 4` bytes from `td+0x3f0`; mode 1: `copyin`-less bitfield write | safe; mode 1 needs bit-62 or a whitelist. |
| 0x2c5 | `streamwrite` | `80eb1cb0` | `op, id(u32), len(u64), data` | len must be **1..0x40**; per-op exact (0x18/8/0x10/8/0x28/0x20/8) | fixed 0x48 stack | `copyin(data, stack, len)` | **safe**: callees read only the exact checked sizes. |
| 0x25a | `randomized_path` | `80c471b0` | newpath, out, outlenp | newpath `copyinstr(...,0x100,&len)`; `len` stored as proc->0x5c8; old len ≤0x100 | — | `bcopy(proc->path, stack, oldlen≤0x100)`; `bcopy(newpath, proc->path, newlen≤0x100)`; `copyout(stack, out, <oldlen)` | **safe**; the 0x100 stack buffer exactly fits the max proc path length. |
| 0x288 | `app_state_change` | `80c06560` | event(u32) | none | — | — | authid 7; sets a global flag only. |
| 0x2c2 | `begin_app_mount` | `80c06600` | fixed 0x178 struct | fixed `copyin 0x178` at `rbp-0x1a8` → ends one byte below the canary at `rbp-0x30`; `app_out` ptr at `rbp-0x1b0` is outside the copied range | appmgr allocations | copyin 0x178; copyout 4 (appid) | safe w.r.t. the stack frame; authid 0x21/0x2d (SysCore). |
| 0x2c3 | `end_app_mount` | `80c0a460` | appid | fixed `copyin 4` | — | — | list unlink/refcount path; authid gated. |
| 0x2c6/0x2c7/0x2c8/0x2ca | `app_save` / `app_restore` / `saved_app_delete` / `notify_app_event` | `80c0d960` / `80c0fd70` / `80c0fdd0` / `80c0b890` | scalars only (appid/event) | none | — | — | no user buffer; authid 0x10/7 (save/restore/delete), event ungated on authid but requires a live appid. |
| 0x295/0x299/0x29c | `aio_submit` / `aio_get_data` / `aio_create` | `805b81c0` / `805b9f50` / `805b81b0` | — | — | — | — | **stubs**: `thunk_FUN_8076aa20(td, 0)` = call syscall-#0 handler / no-op. |
| 0x296/0x297/0x298/0x29a | `aio_multi_delete/wait/poll/cancel` | `805b81f0` / `805b8ae0` / `805b98f0` / `805b9f80` | `id_array, n(u32), out` | `n` must be **1..0x80** everywhere: `lea eax,[n-0x81]; cmp 0xffffff7f; ja <success>` (0x805b82cc, 0x805b8c6f, 0x805b9a66, 0x805ba083) | wait/poll: `alloca(n*4)` ≤ 0x200; delete/cancel: 0x18-byte nodes | `copyin(n*4)`, `copyout(n*4)` | **safe** (the odd decompiled predicate is a correct cap; see §2). |
| 0x29d | `aio_submit_cmd` | `805ba950` → `805ba970` | `cmd, buf, n(u32), mode, a4` | low-12 of `cmd` must be 1 or 2; `n` must be **1..0x80** (same predicate, 0x805baa75); `cmd&0x1000` selects a batch of `n` | batch: `malloc(n*0x58)` with a **32-bit** `imul edi,r12d,0x58`; descriptors `malloc(n*0x28)` (32-bit `lea` chain) | copyin `n*0x28` descriptors; per-command struct init | **safe in practice**: `n ≤ 0x80` so both multiplications cannot truncate. |
| 0x29e | `aio_init` | `805bb1c0` | `{u32×15}` 0x3c bytes | `args[1]` must be 0x3c; fields validated `≤0x80` or `1..0x1000000` | fixed 0x3c copyin | copyin 0x3c into kernel globals | safe; unwritable/unbounded fields are all range-checked. |
| 0x2b0 | `aio_mlock` | `80da7150` | a0 | forwards `(td, a0, 4)` to `80da5800` | — | — | no user length in the handler. |
| 0x2d5 | `mmap2` | `80cde080` → `80cdd9d0` | `addr,len,prot,flags,extra,fd,off` | core rejects `len+off&0x3fff` overflow (`cmp ~(off+0x4000), len`), `flags` high byte, `extra` combos | vm map | — | no bug found; the 7th arg `extra` is only accepted for anon maps / `prot&3==3`. |
| 0x25c | `dl_get_metadata` | `806ffcd0` | `handle, key, buf, buflen(u32), outlen` | `copyout_len = min(obj->size, 0xffffffff)`; user buflen compared to it | none | `copyout(kva=obj->data, uva=buf, len)` | safe if the loader-owned size field is consistent; 4 GiB cap means an inconsistent size field would be a heap over-read, not a fault. Gated by authid 3/6/7. |

---

## 2. The decompiler trap that matters (`(n-1) > max` checks)

Five AIO handlers share this shape in the *disassembly*:

```
41 8d 87 7f ff ff ff   lea eax,[r15-0x81]
3d 7f ff ff ff         cmp eax,0xffffff7f
77 23                  ja   <SUCCESS>
; fallthrough = log + EINVAL
```

`ja` goes **to the success path**. `(unsigned)(n-0x81) > 0xffffff7f` is true
exactly for `n ∈ [1,0x80]`, so this is a correct cap of 1..0x80. Ghidra prints the
same bytes as `if (0xfffffff9 < x - 7) …` in `apr_submit`, which also *passes* only
for 1..6. Anyone reading only the C will conclude the opposite. Instances:
`805b82cc`, `805b8c6f`, `805b9a66`, `805ba083`, `805baa75`.

Likewise `FUN_ffffffff80461810` is **bcopy(src,dst,n)** (first arg source), not
memmove(dst,src,n). `randomized_path` and `apr_resolve` are correct only under that
reading.

---

## 3. Re-verification of the "already safe" list

* **batch_map descriptor copy** — `lVar2 = *(long*)(args+4)` (64-bit user pointer),
  `lVar10 += 0x20` in 64-bit, `copyin(desc + i*0x20, 0x20)`. No wrap. The 0x28
  UMA zone is created as `uma_zcreate(name, 0x28, ...)` at `80ce4010`
  (`mov esi,0x28`), so `bcopy(desc, node+8, 0x20)` is in-bounds.
* **virtual_query_all** — only `copyout`; `copyout` rejects `dst+len` wrap and
  `≥ 0x800000000000`, so no kernel write regardless of stride.
* **workspace_ctrl mode 5** — success only for `count ∈ [1,0x400]`
  (`80d2d...`: `count-0x401 > 0xfffffbff`), `malloc(count*8)` and `copyin(count*8)`
  both 64-bit.
* **apr_resolve** — count 1..0x400; total path length check
  `len + acc ≤ 0x401` at `8084d0b9..c8`, then `bcopy(stack, base+acc-1, len)`
  ends at `total-1 ≤ 0x400` in a 0x400 allocation.  The only unvalidated index is
  the callback-supplied value at `8084d2xx` (`local_4b8[(idx>>5)&0x7ffffff] |= …`),
  which is a 27-bit mask on a 128-byte stack bitmap; it is not derived from the
  user path strings, so I do not rate it user-reachable.

Nothing in the scoped set copies a user-supplied length into a fixed stack buffer
without an exact-size check, and no copyout of a partially initialized stack object
was found (every producer begins with `memset` or is fully filled).

---

## 4. Coverage gap

`fsc2h_ctrl` (0x2c4) does no validation and tail-calls `FUN_ffffffff803d5160`
with `(cmd, a1, a2, a3, a4)`. That address is inside the low-text run that is
`0xcc`-filled in `kernel_1400.elf` (the image only contains real code from about
`0xffffffff8045a6c0`); `functions.csv` records it with size 1. It cannot be audited
from this dump. Given its history (TheFloW's kernel-stack free ≤ 10.40/11.00) and
the absence of any validation in the wrapper, it remains the highest-value
*unaudited* target, but no claim is made here.

---

## 5. Ranked candidates

### 1. `apr_ctrl` cmd 0x32 — unbounded 32-bit count drives a 4 GiB `M_WAITOK|M_ZERO` alloc + copyin
* syscall 0x2c0 `apr_ctrl`, handler `0xffffffff8084df60`
* code: `ffffffff8084e438: mov r14d,[rbp-0x40]` (N, u32 from struct+0x10)
  `ffffffff8084e44e: shl r14,0x4` `…: call 80e314c0 (malloc, 0x102 = WAITOK|ZERO)`
  `ffffffff8084e473: call 8085f640 (copyin, N*16)`
  and later `ffffffff8084e782: shl rax,3; lea r14,[rax+rax*2]` (= N_out*0x18).
* bug class: unchecked length/allocation (kernel OOM / `M_WAITOK` panic), not OOB.
  Every other count-taking handler in the corpus caps at 0x400/0x80; this one has no
  `(N-1) > max` test at all.
* trigger: `apr_ctrl(0x32, &st, 0x28)` with `st.count = 0xffffffff`,
  `st.in = mapped page`, `st.out_count`/`st.out_size` mapped.  `malloc(0xfffffff0,
  M_WAITOK|M_ZERO)` cannot fail gracefully.
* confidence: **code high; reachability medium** — gate is cred `+0x60` bit 62
  (`80810f20`), plus `args[3]==args[4]==0`.

### 2. `batch_map` — `n` only checked for sign, one kernel object per op-4 descriptor before any privilege check
* syscall 0x224, handler `0xffffffff80ce13b0`
* code: `0x80ce13b0: uVar1 = param_2[6]` (u32); only `if ((int)uVar1 < 0)` rejected;
  op 4 at `0x80ce146a` does `uma_zalloc(zone,…)` + `bcopy(&desc, node+8,0x20)` for
  every entry; the dmem privilege test (`808114f0/80811530`) only happens later in
  the flush (`80ce1900`).
* bug class: unbounded count → kernel memory exhaustion / panic (no OOB: index and
  byte offset are both 64-bit).
* trigger: descriptor array mapped for `n = 0x7fffffff` entries, op 4 for each.
* confidence: **code high; reachability medium** (the user must keep a 64 GiB
  descriptor array readable, or fault early; an early `copyin` EFAULT aborts).

### 3. `apr_stat` — table index `slot-base+1` can equal `count`
* syscall 0x2be, handler `0xffffffff8084da00`
* code: `0x8084da41: uVar1 = table[container].base;`
  `0x8084da...: if (slot < base || slot >= base+count) EINVAL;`
  `lVar8 + (slot-base+1)*4` → 4-byte read at index `count`, i.e. one past a
  `count`-entry table.
* bug class: 4-byte OOB read; the value is used as the `APR_GETSTAT` image id, so it
  is at best a constrained info-disclosure.  Likely benign if the table is 1-based.
* trigger: `apr_stat(appid, {container, slot = base+count-1}, out)`.
* confidence: **low** (index arithmetic is real; 1-based-table assumption unproven).
  Also gated by the app-context check `80c06530`.

---

## 6. Bottom line

I did **not** confirm a userland-reachable kernel *write* primitive in the requested
set. The requested count/length classes are, in 14.00, implemented with correct caps
in `virtual_query*`, `streamwrite`, `randomized_path`, `workspace_ctrl`, the AIO
family and `apr_resolve`; the remaining concrete weaknesses are two unbounded
allocations (candidates 1–2) and one table read by one element (candidate 3).
`fsc2h_ctrl` is the only scoped syscall whose real backend is absent from the dump
and should be the next target if the dump can be extended.
