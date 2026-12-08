# Static audit — Sony AIO / APR / VM-object syscalls, PS5 14.00 (lifetime pass)

**Status:** subagent note, 2026-12-01. Static only — no hardware probes, no commits.
**Target:** `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`), text base
`0xffffffff80210000`, file offset = `VA − 0xffffffff80210000 + 0x10000`, `dump/sysent_1400.csv`.
**Later-build oracle:** `dump/kernel.elf` (`J04018345`) via Ghidra project
`dump/tmp_diff/proj_oct` (`OctAudit`), used only as a fix oracle.
**Method:** Ghidra headless decompilation (`/tmp/opencode/decomp_flag.py`,
`research/.tmp_decomp/dec_oct.py`) plus `objdump -D -b binary -m i386:x86-64` on the byte
slice for every claim that matters. Helper semantics are those of
`research/audit_sony_buffers.md` §0; new ones used here:

| helper | meaning | evidence |
|---|---|---|
| `0x80644270` | `uma_zalloc(zone, arg=0, flags=M_WAITOK)` | `0x80ce1478` |
| `0x80644ab0` | `uma_zfree(zone, item, 0)` | `0x80ce1a0c` |
| `0x80643ad0` | `uma_zcreate(name, size, ctor, dtor, init, fini, align, flags)` | `0x80ce4010` |
| `0x80461530` | `copyinstr(udaddr, kaddr, len, done)`; **`done` includes the NUL** | see §6.1 |
| `0x80e19dd0` | reqhdr mutex lock/unlock-with-flags helper | AIO cancel/delete |
| `0x805a2020` | `id_alloc(table,&entry)` → 16-bit handle (or `-1`), entry out | see §2 |
| `0x805a2520` | `id_install(entry,type,data,aux)` (entry from `id_alloc`, not the table) | `0x805bae1c` |
| `0x805a2570` | `id_free(table,handle,entry)` — state=free, `entry->data=0`, gen++ | `0x805b89cc` |
| `0x805a2620` / `0x805a29e0` | `id_lookup` shared / exclusive, validates 13-bit slot + 3-bit gen + type | — |

---

## 0. Bottom line

1. **One new deterministic defect: `batch_map` (548 / `0x224`) leaves its list-tail pointer
   dangling after the op-4 commit.** `0x80ce1900` (the batch VM-op commit) frees the whole node
   list and clears `*head`, but the caller's tail pointer at `rbp-0x70` is not reset. Every
   subsequent op-4 descriptor writes the new node address through that freed pointer
   (`*(freed_node) = new_node`) and links its nodes into a list that is no longer reachable from
   `head`. Deterministic consequences: (a) the post-commit op-4 nodes are **never freed**
   (unbounded, caller-controlled kernel heap leak in the dedicated `bvmop` UMA zone), and
   (b) an 8-byte **UAF write into a freed `0x28` object**, which becomes a cross-thread list
   splice if a concurrent `batch_map` reallocates the node while the new `uma_zalloc`
   (`M_WAITOK`, can sleep) is in flight. It is not a clean arbitrary free; severity is
   moderate. Present in both the 14.00 image and the later `J04018345` oracle.
2. **The rest of the requested set has no new deterministic lifetime bug.** In particular the
   AIO family is well-guarded (shared `sx` across every handler, exclusive only in delete, and
   the "same-id delete twice" path is a documented no-op). Prolapse's identity gap is real but
   race-only and already pinned in `research/subagent_aio_sony.md`; I did not find a
   deterministic variant.
3. **Two prior findings are corrected:** `apr_stat`'s table is 1-based (index
   `slot-base+1` is in range — see §6.2), and `apr_ctrl(0x32)`'s count is capped inside the
   callee to the caller's `N` (no OOB descriptor copy; only the unbounded allocation remains).
4. **`fsc2h_ctrl` (0x2c4) remains unauditable**: the handler tail-calls
   `0xffffffff803d5160`, whose file offset `0x1d5160` is `0xcc`-filled in this dump. It is also
   gated by capability `0x2ab` *and* a devkit/testkit boot predicate, so it is not a WebContent
   surface.

Ranked list in §7. Surface-by-surface verdicts in §5.

---

## 1. Reachability baseline (read this before the ranking)

The prior `audit_sony_buffers.md` labelled the AIO/APR lanes "app-context gated"; a hardware
probe in this repo shows that is too pessimistic for the WebContent harness:

* **probe134 (run 2, 2026-11-30)** executed `aio_submit_cmd`, `aio_multi_cancel`,
  `aio_multi_poll` and `aio_multi_delete` from **uid-1 WebContent** and got `0` from all of
  them, with valid handles (`research/prolapse_build.md` §10). So `proc+0x578` (the app ctx
  read by `0x80c06530`) **is** populated in that context.
* `0x80c06530` is the only gate in front of `apr_submit/resolve/stat/wait` and the AIO
  handlers; it just requires `proc+0x578 != 0` and reads the appid at `+0x118`.
  `aio_*` additionally accept any appid `< 0x1000000`; `apr_submit/stat/wait` accept
  `appid < 0x1000 || appid == 0x10300`.
* `batch_map`, `virtual_query*`, `namedobj_*`, `evf_*`, `osem_*` have **no** app/cred gate.
* `apr_ctrl` (0x2c0) additionally requires cred `+0x60` bit 62 (`0x80810f20`) on every command —
  not a WebContent surface.
* `dl_get_metadata` (0x25c) requires authid ∈ {`0x4800000000010003`, `…0006`, `…0007`}
  (`0x80810fb0/fd0/110a0`); WebContent's authid is not one of them (§6.4).
* `fsc2h_ctrl` requires capability `0x2ab` **and** `0x80d2d1c0()/0x80d2d1e0()` (boot mode
  devkit/testkit) — not WebContent.

So the practical WebContent set is: **AIO 661–670, APR 700–703, batch_map 548,
virtual_query 572/674/728, namedobj 557/558, evf 538–546, osem 549–556**, plus the ioctl
surfaces (out of scope here). That is why the AIO/APR analysis below is not academic.

A note on the authid predicate `0x80811260`, because it is easy to misread: it returns **1**
for the *WebCore family*, not for a system allow-list. The proof is `shm_open`
(`0x80a1c0d0`), whose condition is `if (80811260(cred) == 0 || path starts with "/SceWebCore/")
proceed; else ENOENT` — i.e. a WebCore-family caller is confined to that prefix — and
`mmap_dmem` (`0x80ce2a90`), which logs
`"[KERNEL] nonsecure WebCore process can't map DMEM."` on the `!= 0` branch. Its set is
`0x4800000010000004 + {0,d,e,f}` plus `0x4800000000001010`
(`uVar = authid - 0x4800000010000004; uVar < 0x10 && (0xe001 >> uVar) & 1`).

---

## 2. Candidate 1 — `batch_map`: stale list-tail after the op-4 commit

**Syscall:** 548 / `0x224`, handler `0xffffffff80ce13b0`
(`ulong FUN_80ce13b0(td, args)`). ABI from the argument reads:
`batch_map(fd, flags, desc_array, n, out_count)` — arity 5.
**Later build:** `0xffffffff80ce3940`, same shape.

### 2.1 The list

`batch_map` walks `n = *(u32 *)(args+0x18)` (the 4th argument; only `(int)n < 0` rejected)
0x20-byte descriptors.
Op 4 (`local_84 == 4`) does **not** execute a VM operation immediately; it appends a
`0x28`-byte node to a local singly-linked list:

```
; case 4, 0x80ce146a
mov    0x3155e07(%rip),%rdi      ; zone = 83e37278 ("bvmop")
mov    $0x2,%edx                 ; M_WAITOK
xor    %esi,%esi
call   0xffffffff80644270        ; uma_zalloc
lea    0x8(%rax),%rsi
mov    $0x20,%edx
lea    -0x98(%rbp),%rdi          ; descriptor copy
call   0xffffffff80461810        ; bcopy(desc, node+8, 0x20)
movq   $0x0,(%r12)               ; node->next = NULL
mov    -0x70(%rbp),%rax          ; rax = list TAIL pointer
mov    %r12,(%rax)               ; *tail = node
mov    %r12,-0x70(%rbp)          ; tail = node
```

The head/tail pair is initialised once, before the loop:

```
0x80ce1405  lea  -0x78(%rbp),%rax     ; &head
0x80ce1419  movq $0x0,-0x78(%rbp)     ; head = NULL
0x80ce1428  mov  %rax,-0x70(%rbp)     ; tail = &head
```

The list is committed when a **non-op-4** descriptor is seen, *before* that descriptor is
processed:

```
0x80ce14f2  mov  -0x7c(%rbp),%ecx    ; op of current descriptor
0x80ce14f5  cmp  $0x4,%ecx
0x80ce14f8  je   0x80ce1523          ; op==4 -> no commit
0x80ce14fa  cmpq $0x0,-0x78(%rbp)    ; head == NULL?
0x80ce14ff  je   0x80ce1523
0x80ce1501  lea  -0x78(%rbp),%rdi    ; &head
0x80ce1505  lea  -0x68(%rbp),%rsi    ; &out_count
0x80ce1509  call 0xffffffff80ce1900  ; commit + free the whole list
0x80ce150e  test %eax,%eax
0x80ce1510  jne  0x80ce17ee          ; error -> free/abort
0x80ce1516  mov  -0x7c(%rbp),%ecx    ; reload op
0x80ce1519  movl $0xffffffff,-0x9c(%rbp) ; first_op4_index = -1
```

**`-0x70` (the tail) is not rewritten on either side of the call.** It still points at the
last node of the list that `0x80ce1900` just freed.

### 2.2 The commit really frees the list and clears the head

`0x80ce1900` (later build `0x80ce3e90`) gates on two **silent** cred predicates, then commits
via `0x804d5cf0` and unconditionally frees every node:

```
0x80ce192e  mov  0x140(%r13),%rdi
0x80ce1935  call 0xffffffff808114f0   ; 1 if cred[0x6f]&0x40 && cred[0x82]&0x80
0x80ce193a  mov  $0x1,%r15d
0x80ce1940  test %eax,%eax
0x80ce1942  jne  0x80ce1a34           ; deny -> return 1, list NOT freed
0x80ce1948  mov  0x140(%r13),%rdi
0x80ce194f  call 0xffffffff80811530   ; 1 if cred[0x6f]&0x40 && cred[0x82]&0x40
0x80ce1954  test %eax,%eax
0x80ce1956  jne  0x80ce1a34           ; deny
...
0x80ce19d5  call 0xffffffff804d5cf0   ; commit
0x80ce19e7  lea  0xffffffff81b13634,%rcx
0x80ce19ee  mov  (%rcx,%rax,4),%r15d  ; table[rv]; table[0] == 0
0x80ce19f2  mov  (%r14),%rsi          ; head
...         loop: mov (%rsi),%rbx ; call 0x80644ab0 (uma_zfree) ; rsi=rbx
0x80ce1a19  movq $0x0,(%r14)          ; *head = NULL
0x80ce1a20  mov  %r14,0x8(%r14)       ; head->tail = &head (sentinel)
```

`table[0] == 0` (I read the ten u32s at `0xffffffff81b13634`: `0,0x16,0xd,0x16,0x16,0x2d,
0xc,0x16,0x16,0x10`), so a successful `0x804d5cf0` returns `0` and the caller continues.
The gate is only `808114f0`/`80811530`; **it does not call `80811260`**, i.e. the WebCore
authid check that probe169 observed for `mmap_dmem` is absent from this path. On retail the
two `+0x6f/+0x82` flags are devkit/testkit-style cred bits (they are the same predicate pair
used by every DMEM helper `0x805d9a00/da730/da790/db140/80910a70`), not the WebCore authid; a
plausible reading is that WebContent passes both and only `mmap_dmem`'s third check
(`80811260`) stops it. This is the one reachability point the report cannot prove statically
(discussed in §7.1; a three-descriptor probe settles it).

### 2.3 The dangling tail is then used

```
; next iteration, descriptor op == 4
0x80ce146a  ... uma_zalloc ...
0x80ce1495  movq $0x0,(%r12)          ; new node next = NULL
0x80ce149d  mov  -0x70(%rbp),%rax     ; STALE tail (freed node)
0x80ce14a1  mov  %r12,(%rax)          ; *(freed node) = new node   <-- UAF write
0x80ce14a4  mov  %r12,-0x70(%rbp)     ; tail = new node
```

`head` is still `NULL` (cleared by `0x80ce1900`), so the new nodes are linked only into the
freed node's body and are never reachable from `head`. At the end of the syscall the
`LAB_80ce17a7` commit sees `head == NULL`, returns success and `out_count = n` without freeing
anything (`0x80ce17a7` / `0x80ce17fc`).

### 2.4 Why it is deterministic, and what it is worth

* The stale pointer and the orphaned list are a pure single-threaded control-flow property:
  `local_78 = &head` is set once at `0x80ce1428` and never restored. No timing is needed to
  get the leak: `desc[0] = op4`, `desc[1] = op1` (or op0/op2/op3), `desc[2..] = op4` leaks one
  `0x28` "bvmop" object per op-4 descriptor after the commit, forever, and the syscall returns
  success. `n` is capped only by `(int)n >= 0`, so a single call can ask for up to
  `0x7fffffff` nodes.
* The `bvmop` zone is created with no ctor/dtor/init and with `align=7, flags=0`
  (`0x80ce4010`: `uma_zcreate("bvmop",0x28,0,0,0,0,7,0)`), so a freed object's body is *not*
  used for freelist linkage; overwriting its first 8 bytes is a UAF write into the object
  body, not immediate UMA free-list corruption.
* Single-threaded, the next `uma_zalloc` normally pops the just-freed tail (LIFO per-CPU
  bucket), i.e. `new_node == stale_tail`; the write is a harmless self-link and the following
  nodes form a valid, orphaned chain. The corruption needs a *concurrent* reallocation in the
  same window. That window is real because the `uma_zalloc` is `M_WAITOK` and can sleep
  (`0x80ce1471 mov $0x2,%edx`), and because `0x80ce1900` runs with no per-process lock that
  would exclude a second `batch_map` caller.
* Worst case with a racing `batch_map` in another thread of the same process: our store
  `*(A) = B` lands in that thread's live node A and splices our node B into its list. Its
  commit then frees A and B; our thread still holds B in `-0x70` and keeps writing
  `*(B) = C`, `*(C) = D` into freed memory. This yields repeated UAF writes and can free a node
  under the other thread; it does not (from this store alone) create a cycle, so I did not
  derive a double-free from it.
* **No type confusion**: the zone is dedicated to `batch_map` op-4 nodes.

### 2.5 Not fixed in the later oracle

The Oct build (`FUN_80ce3940`, flush `FUN_80ce3e90`) has the identical shape: the case-4
store is `0x80ce3a2d` (`mov -0x70(%rbp),%rax`) / `0x80ce3a31` (`mov %r12,(%rax)`), the
commit is called at `0x80ce3a99` with only `&-0x78`/`&-0x68`, and the op-4 fast path is
`0x80ce3a85..0x80ce3a88`. `-0x70` is never restored, so `J04018345` did not fix it.

---

## 3. Candidate 2 (known, not new) — `aio_multi_delete` identity gap (Prolapse)

**Syscall:** 662 / `0x296`, handler `0xffffffff805b81f0`.
**Status:** already documented in `research/subagent_aio_sony.md` §4.1 and
`research/subagent_uaf_vm_aio.md` §2; re-verified here only to rank.

Structure (14.00): phase 1 `id_lookup` shared (`0x805b8524`), validate
`reqhdr->state ∈ {3,4}`, `completed != 0`, `remaining == 0`; drop the shared lock
(`0x805b874b`); phase 2 `id_lookup` exclusive (`0x805a29e0`, `0x805b8760`). After the
re-lookup it checks only: object non-NULL (`0x805b8765`), `obj->live == 1`
(`0x805b8787`), `queue_ent[sub] != NULL` (`0x805b8792`). It never compares the object to the
one seen in phase 1. The later build added the token check (`0x805b8bfc`/`0x805b8c26`).

Re-verified negative that makes the public "delete the same id twice" a no-op: in the
whole-object branch 14.00 sets `uVar18 = 0` after the free (`0x805b89d5` region), so a
*duplicate id in the same `n` array* cannot hit the cached-object shortcut
(`uVar19 == uVar18` at `0x805b8538`) after the object is freed; it falls through to a fresh
lookup, which fails on the bumped generation. Likewise the sub-delete branch sets
`uVar18 = uVar19` while the object is still live, and the duplicate's `queue_ent[sub] == 0`
check in the same loop rejects a second free of the same sub. I could not build a
single-threaded double-free; the residual hazard is the 8-cycle 3-bit-generation ABA race.

This is a **race**, so it is ranked below the deterministic batch_map defect even though its
impact is higher.

---

## 4. Candidate 3 (gated) — `apr_ctrl(0x32)` unbounded allocation; `dl_get_metadata` size truncation

### 4.1 `apr_ctrl` cmd `0x32` — `0xffffffff8084df60`

```c
local_5c = local_48;                       /* N = struct+0x10, u32 */
if ((ulong)local_48 != 0) {
    lVar12 = local_48 << 4;                /* 64-bit: up to 64 GiB */
    lVar5 = FUN_80e314c0(lVar12, ..., 0x102);   /* M_WAITOK|M_ZERO */
    uVar4 = FUN_8085f640(user_in_ptr, lVar5, lVar12);  /* copyin N*16 */
    ...
    uVar4 = FUN_807b6ac0(local_58, lVar5, &local_5c);  /* *out_count = m */
    ...
    lVar12 = FUN_80e314c0((ulong)local_5c * 0x18, ..., 0x102);
    do { ... read lVar5 + i*0x10 ... } while (local_5c != i);
    copyout(lVar12, user, local_5c*0x18);
}
```

`0x807b6ac0` caps the returned count to the caller's `N`
(`if (uVar12 < uVar11) uVar11 = uVar12;` before each store) and writes at most `N` descriptors,
so the descriptor read/copy loop is **in bounds** — the prior "unbounded copy" reading does not
hold. The remaining defect is the 64 GiB `M_WAITOK|M_ZERO` allocation and `copyin(N*16)`:
unrecoverable OOM/hang, not OOB. Every `apr_ctrl` command is behind cred `+0x60` bit 62
(`0x8084dfb0` region), so this is **not** a WebContent primitive.

### 4.2 `dl_get_metadata` — `0xffffffff806ffcd0`

After a handle lookup and a name-list walk under `sx`, it reads `data = *(u64 *)(meta+0x98)` and
`size = *(u64 *)(meta+0xa0)` and truncates:

```c
uVar12 = 0xffffffff;
if (*(ulong *)(lVar4 + 0xa0) < 0xffffffff) uVar12 = *(ulong *)(lVar4 + 0xa0);
...
if (buflen < (uint)uVar12) { copyout(&size, outlen_ptr, 4); return 0xc; }
copyout(data, buf, uVar12);
```

So a metadata `size >= 4 GiB` becomes a 4 GiB-1 `copyout` from `data` — a heap over-read if the
loader-owned size/data pair is ever inconsistent. Both are PRX metadata (signature-checked),
not user-controlled, and the handler is gated to authids `0x4800000000010003/6/7`
(`0x80810fb0/fd0/110a0`), so a WebContent process cannot reach it. The copy also happens after
the `sx` is dropped; the module reference taken by `0x806ff060` and released by `0x806ff360`
keeps the module (and its metadata) alive, so I did not count a free-while-copying UAF.

---

## 5. Surface-by-surface verdicts

| # | syscall | handler(s) | verdict / evidence |
|---|---|---|---|
| 0x224 | `batch_map` | `80ce13b0`, commit `80ce1900`, zone `83e37278` | **candidate 1**: deterministic orphan/leak + UAF write via stale `-0x70` tail; unbounded `n` adds a deterministic OOM; node allocation happens before any gate |
| 0x295/0x299/0x29c | `aio_submit` / `aio_get_data` / `aio_create` | `805b81c0` / `805b9f50` / `805b81b0` | syscall-0 stubs (`thunk_FUN_8076aa20(td,0)`); nothing touched |
| 0x296/0x297/0x298/0x29a | `aio_multi_delete/wait/poll/cancel` | `805b81f0` / `805b8ae0` / `805b98f0` / `805b9f80` | `n` capped 1..0x80 (`0x805b82cc`, `0x805b8c6f`, `0x805b9a66`, `0x805ba083`); every handler holds the id-entry `sx` shared for its whole body, delete takes it exclusive before the only frees; poll/cancel/wait cannot observe a free. Duplicate-id paths re-check `obj->count`, `queue_ent[sub]` and `reqhdr->state`; same-id delete is a no-op. **No deterministic bug** (Prolapse is the known race, §3) |
| 0x29d | `aio_submit_cmd` | `805ba950` → `805ba970` | `cmd&0xfff ∈ {1,2}` (`0x805ba9c4`), `mode 1..3`, `n 1..0x80`; all products `n*0x28/0x58/8/4` fit 32 bits. Id array is copied out (`805bc360`) *before* the engine enqueue (`805bc3b0`), but cancel only acts on queue entries with `entry+0x38 == 1` (set at the end of the enqueue iteration, `0x805bc3b0`), and delete needs `reqhdr->state ∈ {3,4}` + `completed` + `remaining == 0`; I could not construct a free before the enqueue of that entry finishes. The EFAULT cleanup re-looks up exclusively and frees a still-installed object exactly once. **No deterministic bug** |
| 0x29e | `aio_init` | `805bb1c0` | `copyin 0x3c` is checked (`805bc840` returns the copyin status); every field range-checked before being written to the per-appid global. **Safe** |
| 0x2bc | `apr_submit` | `8084c460` → `8084c560`/`80898af0` | `type 1..6`; async node `malloc(0x30)` freed on the error path, linked into the completion list and freed by `apr_wait` on success; arguments are scalars, no user length. **Safe** |
| 0x2bd | `apr_resolve` | `8084c970` | count 1..0x400; base path + component lengths checked at `0x8084d0b9..c8` (`copyinstr` `done` includes the NUL; success only for `sum ∈ [1,0x401]`); `bcopy(base, dst=base+baselen-1, complen)` ends at `base+sum-1 ≤ base+0x400` in a `0x400` buffer. Bitmap index `local_4b8[(idx>>5)&0x7ffffff]` is fed by the resolve callback's component indices, bounded by the 0x400-component path cap (bitmap is 1024 bits). **Safe** |
| 0x2be | `apr_stat` | `8084da00` | container `appid>>24` bounded `<0x51`; table read at `tree + (slot-base+1)*4`; **the table is 1-based** (§6.2), so index ≤ `count` is the last element. **Safe (prior "off-by-one" withdrawn)** |
| 0x2bf | `apr_wait` | `8084dbf0` → `8084dc70` | looks up the completion id under the global list mutex, `msleep`s with the caller thread recorded, unlinks under the mutex, copies 4/8 bytes to the user pointer stored by `apr_submit`, frees the node once. **Safe** |
| 0x2c0 | `apr_ctrl` | `8084df60` | cred bit-62 gate + exact per-cmd lengths; cmd 0x32 count is capped by `0x807b6ac0` (no OOB) but the `N<<4` `M_WAITOK|M_ZERO` alloc is unbounded (DoS/OOM, not WebContent); case 6 copies back the same 0x28 user struct; case 0x31 result word initialised before the copyout. **gated DoS only** |
| 0x2c4 | `fsc2h_ctrl` | `80c55d10` → `803d5160` | capability `0x2ab` + devkit/testkit predicate; backend VA is `0xcc`-filled in this dump (file `0x1d5160`). **Unauditable and gated** |
| 0x25c | `dl_get_metadata` | `806ffcd0` | authid 0x…10003/6/7 only; size is u64→u32 truncated, data/size loader-owned. **Gated; over-read only if metadata inconsistent** |
| 0x23c/0x2a2/0x2d8 | `virtual_query*` | `80ce01a0` / `80ce0ed0` / `80ce0bb0` | read-only producers; both records are `memset` before fill (`80ce01a0` uses `FUN_80460c20(&rec,0x48)`; the 0x18 producer `80ce0900` zeroes it), outlen capped to 0x48/0x18; `virtual_query_all` writes only to user VAs through range-checked copyout (stride is not a kernel length); by-pid requires boot mode 4 + bit-62 + `flags & 0x20000`. **Safe** |
| 0x22d/0x22e | `namedobj_create/delete` | `80cec8b0` / `80ceca30` | type = `(u16)subtype | 0x1000` (range 0x1000–0x1fff, disjoint from 0x110/0x120/0x160/0x2000/0x8010); delete does exclusive lookup + `id_free` (which clears `entry->data`) before freeing the record, so there is no persistent raw pointer to the record; a second delete fails the generation check. `rec+0x10` is uninitialised but has no reader in 14.00. **No lifetime bug** |
| 0x21a–0x222 | `evf_*` | `80dd80a0`…`80dd8870` | shared/exclusive id lookups, create-only delete guarded by the `0x805a2560` flag, named objects refcounted under the name-registry lock, unnamed branch reachable only by the creator, waiter drain under the object mutex. **Verified safe** (see `subagent_lifetime_sweep.md` §1.3/§5, `subagent_deterministic_uaf.md` §3.1) |
| 0x225–0x22c | `osem_*` | `80e3e930`…`80e3ef70` | mirror of evf (`80e3e6e0` drain, `+0x45` named, `+0x54` refcount). **Verified safe** |

---

## 6. Decompiler traps that changed a verdict

### 6.1 `copyinstr` `done` includes the NUL (not a 1-byte underflow)

`0x80461530` implements the copy loop itself: after the terminating NUL it computes
`done = copied_bytes` where the loop count includes the NUL byte (the post-loop
`sub $2` on the remaining count makes `done = k`, `k` = bytes stored including NUL). So:
* `apr_resolve` base `""` → `baselen = 1`, `dst = base + 1 − 1 = base` (no underflow);
* component `""` → `complen = 1`, and the dead `if (complen == 0)` check is harmless;
* `sum = baselen + complen` includes both NULs, and `sum ≤ 0x401` leaves one byte of slack in
  the `0x400` buffer.

The assembly at `0x8084d0b9` (`cmp $0xfffffffffffffbfe,%rcx; ja 0x8084d13a`) is the *success*
edge; the decompiler prints it inverted.

### 6.2 `apr_stat`'s table is 1-based

`0x80855510` (the APR container manager, same table) inserts an id with

```c
uVar14 = count;
*(u32 *)(tree + (uVar14 + 1) * 4) = value;   /* index count+1 */
count++;
```

and reads with `tree + 4 + i*4` for `i < count`
(the `if (*(int *)(lVar10 + 4 + (long)(int)uVar14 * 4) == ...)` loop and the
`*(u32 *)(lVar10 + 4 + i*4) = ...` store in `FUN_80855510`). Slot 0 is a sentinel, so
`apr_stat`'s `(slot - base + 1)` is 1..count, the last *valid* element of a
`count+1`-entry array. The previous "reads one past the table" note should be withdrawn.

### 6.3 The `(n-1) > max` caps are correct

As already documented, `lea eax,[n-0x81]; cmp eax,0xffffff7f; ja success` accepts
`n ∈ [1,0x80]`; instances `0x805b82cc`, `0x805b8c6f`, `0x805b9a66`, `0x805ba083`,
`0x805baa75`, and the `apr_submit` type cap `0x8084c6c6`.

### 6.4 `dl_get_metadata`'s gate is an allow-list, not a deny-list

```
iVar8 = 80810fb0(cred);      /* cred+0x58 == 0x4800000000010003 */
if (((iVar8 == 0) && (iVar8 = 80810fd0(cred), iVar8 == 0)) &&
    (iVar8 = 808110a0(cred), iVar8 == 0)) { return 1; }   /* EPERM */
```

It proceeds only when one of the three equality tests succeeds. WebContent's authid is a
`0x48000000100000xx` WebCore id (see §1), so it is not reachable.

---

## 7. Ranking and next step

| rank | finding | class | WebContent reachable? | deterministic? | confidence |
|--:|---|---|---|---|---|
| 1 | `batch_map` stale list tail (§2) | stale pointer → deterministic kernel heap leak; latent UAF write (cross-thread splice) | yes, *if* the `808114f0/80811530` dev/test cred bits are clear (they are not the WebCore authid check probe169 hit) | **yes** for the leak/orphan; the 8-byte victim write needs a concurrent `batch_map` | code confirmed in 14.00 and Oct; gate inference needs one probe |
| 2 | `aio_multi_delete` identity gap (§3) | object free / type confusion (Prolapse) | yes (probe134) | no — 8-cycle generation ABA + `sx` barging; same-id delete is a no-op | known; fixed in Oct |
| 3 | `apr_ctrl(0x32)` unbounded `N<<4` alloc; `dl_get_metadata` u64→u32 size truncation (§4) | OOM/DoS; heap over-read if loader metadata inconsistent | no — bit-62 / authid gate | yes (but gated) | code confirmed; not a sandbox primitive |

### 7.1 The one experiment that settles candidate 1

Not run here (no hardware). From WebContent:

```
p = mmap(0x4000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
q = mmap(0x4000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
/* descriptor layout: { va@0, ?@8, len@0x10, prot@0x18, op@0x1c } */
desc[0] = { va=p,    0, len=0x4000, prot=3, op=4 };
desc[1] = { va=q,    0, len=0x4000, prot=3, op=1 };   /* munmap q: forces the commit */
desc[2] = { va=0, 0, len=0, prot=0, op=4 };            /* op=4 */
r = batch_map(-1, 0, desc, 3, &cnt);
```

* `r == 0 && cnt == 3`: the commit ran; `0x80ce1900` returned 0 and desc[2] wrote through the
  freed tail (the stale-pointer path executed). This also proves the flush gate passes for
  WebContent.
* `r != 0`: the commit was denied (`808114f0/80811530`) and this lane is dev/test-only.

A second variant with `n = 0x1000` and `desc = {op4, op1, op4, op4, …}` and a loop over calls
measures the leak (watch `bvmop` zone/uma or the process `kmem` growth); it should grow by
`(n-2)*0x28` per call and never be reclaimed.

---

## 8. Address appendix

```
batch_map 548
  80ce13b0 handler (14.00)       80ce3940 handler (Oct)
  80ce1405/1428 head/tail init   80ce14f2..1520 flush call site
  80ce146a op4 alloc             80ce149d/14a1/14a4 stale-tail store
  80ce1900 commit (14.00)        80ce19d5 call 804d5cf0   80ce19f2 free loop
  80ce1a19 *head=0               80ce1a20 tail=&head
  80ce1935 808114f0 gate         80ce194f 80811530 gate
  80ce4010 uma_zcreate("bvmop",0x28,...)   zone 83e37278
  81b13634 return table (0,0x16,0xd,0x16,0x16,0x2d,0xc,0x16,0x16,0x10)

AIO / APR
  805b81f0 delete  805b8ae0 wait  805b98f0 poll  805b9f80 cancel  805ba970 submit_cmd
  805b89d5 delete whole-object branch tail (uVar18=0)   805b8538 duplicate-id shortcut
  805a2620 shared lookup   805a29e0 exclusive lookup   805a2570 id_free
  8084c460 apr_submit  8084c970 apr_resolve  8084da00 apr_stat
  8084dbf0 apr_wait   8084df60 apr_ctrl
  8084d0b9 length check        8084d13a bcopy(file+baselen-1)
  80855510 apr container manager (1-based: insert at index count+1)
  807b6ac0 apr_ctrl 0x32 core (count capped to N)

gates
  808114f0 = cred[0x6f]&0x40 && cred[0x82]&0x80
  80811530 = cred[0x6f]&0x40 && cred[0x82]&0x40
  80811260 = WebCore authid set (4800000010000004 + {0,d,e,f}, 4800000000001010)
  80810fb0/fd0/110a0 = authid 4800000000010003 / 0006 / 0007
  80810f20 = (cred[0x60]>>62)&1
  80c06530 = proc+0x578 != 0 -> appid at proc+0x578+0x118

unauditable
  fsc2h_ctrl 80c55d10 -> 803d5160 ; file 0x1d5160.. is 0xcc
```
