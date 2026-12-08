# AIO fresh-lifetime audit — PS5 14.00 (non-Bagagwa, non-Prolapse)

**Status:** read-only static subagent pass, 2026-12-06. No hardware, no commits, no
console access. Only this file was written.
**Image:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`, Sep 9 2026).
VA→file = `VA − 0xffffffff80200000`; text is `0xffffffff80210000 @ 0x10000`
(`0x805b81b0` → file `0x3b81b0`). `dump/sysent_1400.csv`; capstone 5.0.7
(`/tmp/opencode/d14.py` written for this pass, because `research/kd.py` does the
pointer subtraction with unbounded Python ints and returns a negative offset).
Ghidra bodies from `research/scratch/tmpopencode/decomp1400/` cross-checked
against raw disassembly for every address cited.

---

## 0. Verdict

**One fresh lifetime candidate, and it is not the Bagagwa or Prolapse shape.**
The AIO **process-exit teardown** — registered as the generic
`process_exit_fd_closed` handler — frees **in-flight (`qe->state == 2`) queue
entries, their request headers, descriptor arrays and the AIO object itself**
with no reference on those objects and no drain, while the per-appid aiod worker
can still be holding the in-flight `qe`/reqhdr through the device completion
path. This is the exact "request freed while a queued completion can still touch
it" pattern in the brief.

The important correction to the project's current state: `hardware_results.md`
(2026-12-04, "AIO deterministic cancel audit") closed this route with
*"`0x805bcef0` (no syscall caller)"*. **`0x805bcef0` has a caller.** It is reached
through `0x805a33b0`, which is registered at boot as the
`process_exit_fd_closed` event handler (`0x805a31a0` → `0x8094a0b0`) and is
invoked with `(ctx, exiting_proc)` from `fdescfree()` at `0x80e0fd4c..53`.
It is therefore reachable from any process, including uid-1 WebContent, by
simply exiting (or taking a fatal signal) with an AIO request outstanding.

**Confidence:** the call chain and the unconditional free are **PROVEN**
(instruction-level). That the aiod completion actually runs *after* the free is
**INFERRED** — it is a lifetime-ordering property, not a same-instruction race,
but it still needs the device completion path decoded (or the oracle in §6 run)
before it is called an exploit primitive.

Everything else in the requested set is closed; the per-target closing check is
named in §4.

---

## 1. What the five prior reports already covered (do not re-litigate)

| file | already covered |
|---|---|
| `subagent_aio_sony.md` | Full object model + id-table (`805a2020/2520/2570/2620/2830/29e0`); shared-`sx`-for-the-whole-call scheme; **Prolapse** identity gap in `aio_multi_delete` and the later-build token fix; the same-id delete is a no-op; `aio_submit`/`aio_get_data`/`aio_create` are `syscall(0)` stubs; `aio_init` validates all fields; 726/727 bounded; `kqueueex`, `budget`, `ipmimgr` side findings. |
| `subagent_aio_osem_deep.md` | Error paths for 661–670 and 549–556; `aio_submit_cmd` post-install cleanup NULL-deref (latent, unreachable because `remaining>0`); correctly notes that `805a3250` has no type-0x160 branch, but misses the *separate* `process_exit_fd_closed` handler `805a33b0` that does tear AIO down; wait `msleep` interlock resolved; osem namespace unscoped. |
| `subagent_aio_apr_audit.md` | `batch_map` stale list-tail; APR family; re-verified delete no-op; `apr_ctrl` gated; `dl_get_metadata` gated. |
| `subagent_uaf_vm_aio.md` | Prolapse reclaim plan (qe `malloc(0x58)` → zone 128, `IP_MSFILTER`/bind reclaim); aiod completion field uses; POSIX AIO `cap_check(0x2ab)` gate. |
| `subagent_evfilt_aio_reclaim.md` | Allocator: class 3 = 63..126 bytes, 120/104/112-byte requests land in zone 128; `bind(120)` is the practical carrier; AIO `count=3` descriptor is a persistent zone-128 allocation; qe is `M_ZERO`. |

Also relevant: `hardware_results.md` 2026-12-04 declares the deterministic AIO
route closed **specifically on the claim that `0x805bcef0` has no caller**. This
report overturns that one premise.

The five reports above did **not** examine the event-registration path
(`805a31a0` / `8094a0b0` / `fdescfree`), which is where the fresh bug lives.

---

## 2. AIO object model and lifetime (14.00, re-verified)

### 2.1 Per-process id table (`proc+0xc48`, created by `process_ctor`)

```
idt+0x000  u64 *block[0x80 entries/block]      (block = malloc 0x1800)
idt+0x218  mtx       entry alloc/free + lookups
idt+0x220  u32 pages (blocks allocated)
idt+0x224  u32 next-free slot (low 13 bits)
idt+0x228  u32 max slots (0x1000)
idt+0x22c  u32 live count
idt+0x250  sx        per-table
entry+0x00 sx*       entry+0x08 aux      entry+0x10 data (object)
entry+0x18 thread    entry+0x20 u16 type entry+0x22 u16 busy
entry+0x24 u16 nextfree/gen spill         entry+0x26 u16 state (1 free, 3 live)
entry+0x28 u16 generation
```

`id_install 805a2520` stores type/data/aux and **busy=0**; `id_free 805a2570`
sets `state=1`, pushes the slot on `next-free`, `live--`, `gen++`, `data=0`
(`805a25a0 / 805a25c9 / 805a25d2`). `id_lookup 805a2620` (shared) and
`805a29e0` (exclusive) validate `state==3`, type, and the 16-bit handle
`(gen&7)<<13 | slot`. Generation wraps every 8 frees — that is the Prolapse
window and is *not* what this report uses.

The table has three global process handlers, registered once at boot by
`805a31a0` through `8094a0b0`:

| event | handler | body |
|---|---|---|
| `process_ctor` | `8046daf8` → `805a3230` | `805a1e00`; `proc+0xc48 = idt` |
| `process_dtor` | `8046db00` → `805a3250` | walk live slots, per-type dtor, free blocks, free idt |
| `process_exit_fd_closed` | `8046db08` → **`805a33b0`** | walk live slots of type `0x160`/`0x150`, call `805bcef0`, clear state bit |

`fdescfree()` at `0x80e0fd4c` does `mov rdi,[rbx+0x18]; mov rsi,r14;
call [rbx+0x28]` — i.e. it calls the handler with **`rsi = exiting proc`**,
which is exactly what `805a33b0` consumes (`mov rbx,[rsi+0xc48]`, `0x805a33ba`).
The earlier "no caller" conclusion came from scanning only direct `call`
instructions and not parsing the `RELA`/event table.

### 2.2 AIO object (type `0x160`, `malloc(0x30)`, `M_WAITOK|M_ZERO`)

```
obj+0x00 u16 count        obj+0x02 u16 live         obj+0x04 u32 mode (1..3)
obj+0x08 u32 id (handle)  obj+0x10 reqhdr array      obj+0x18 engine ctx
obj+0x20 descriptor array (n*0x28)                   obj+0x28 queue_ent array (n*8)
```

Single mode (`cmd & 0x1000 == 0`): one shared `reqhdr(0x58)` with `n`/`remaining
= caller `n`, `obj->count = obj->live = 1`, `n` qes all pointing at it.
Batch mode: `n` reqhdrs of `n=1/remaining=1`, `obj->count = obj->live = n`.

### 2.3 Request header (0x58) and queue entry (0x58)

```
reqhdr: +0x00 u32 n     +0x04 u32 remaining   +0x08 u32 state (1..4)
        +0x0c u8 completed (poll/wait)        +0x0d u8 cancelled (cancel/worker)
        +0x20 mtx "AIO req hd lock"           +0x50 waiter-list head (0x38 nodes)
qe:     +0x00 u32 cmd (1|2)  +0x04 u32 per-mode index  +0x08 u64 engine token
        +0x10 desc* (into obj+0x20)  +0x18 common*  +0x20 reqhdr*
        +0x28 split* (in-flight only)  +0x30 u32/64 error
        +0x38 u32 state (1 queued, 2 in-flight, 3 done, 4 cancelled)
        +0x40 struct file* (fget ref)   +0x48/+0x50 list links
common: +0x00 td  +0x08 proc  +0x10 ucred (crhold)  +0x20 fd  +0x28 obj
```

### 2.4 Normal lifetime rules (the ones that are correct)

* `aio_submit_cmd` installs the object, then submits; `qe->0x40` holds an
  `fget` reference, `common->0x10` holds a `crhold`.
* The aiod (`805bd3b0`, two kthreads per appid engine, created by
  `805bbd30`) dequeues a queued qe under `engine+0xd8+mode*0x20`, sets
  `qe->0x38=2` (`805bd6ee`), then at `805bda30` loads `r13 = qe->0x20` (hdr);
  completion locks `hdr+0x20`, does `hdr->remaining--` (`805be205`), sets
  `qe->0x38=3` (`805be209`), drops `qe->0x40` (`805be219..233`), and finally
  publishes `hdr->state` only when `remaining==0` (`805be240..258`).
* `aio_multi_delete` frees only qes whose `hdr->state∈{3,4}`,
  `hdr->remaining==0`, `hdr->completed!=0`, no waiters — i.e. after the aiod's
  last qe use. `aio_multi_cancel` only unlinks `state==1` qes and refuses
  `state==2` (returns 3 from `805bcac0`). Those two paths are closed.
* **The exit path is the exception** (§5): it never asks whether a qe is
  `state==2` before freeing it.

---

## 3. Per-target user-input tracing (14.00)

| # | syscall | handler | user fields → validation | object touched | status |
|---:|---|---|---|---|---|
| 661 | `aio_submit` | `805b81c0` | — | none | **stub**: `xor esi,esi; jmp 8076aa20` (`sysent[0]`) |
| 664 | `aio_multi_poll` | `805b98f0` | `ids[]`, `n`, `out[]` — `n-0x81 < 0xffffff80` ⇒ `n∈[1,0x80]` (`805b9a66`); `copyin(ids,n*4)` checked (`805b9b1a`); per id `sub=(id>>16)` unsigned `<0x80` at `805b9c27`, `handle!=0`; `sub<obj->count` at `805b9c7d..80`; `qe!=NULL`; `id_lookup_shared` held to end | obj/qe/hdr read | **closed** (§4.1) |
| 665 | `aio_get_data` | `805b9f50` | — | none | **stub** (`syscall(0)`) |
| 666 | `aio_multi_cancel` | `805b9f80` | same `n`/`ids` bounds (`805ba083`); `sub<0x80` (`805ba229`), `sub<count` (`805ba283`); `qe->0x38∈{1,2}` gates the cancel body (`805ba4fb`); user `desc+0x18` only used as a **copyout destination** (`805ba51a..57a`) | qe/hdr, engine list | **closed** (§4.2) |
| 668 | `aio_create` | `805b81b0` | — | none | **stub** (`syscall(0)`) |
| 669 | `aio_submit_cmd` | `805ba970` | `cmd&0xfff∈{1,2}` (`805baa16/aa1f`), `mode∈[1,3]` (`805baa9a..aa3`), `n∈[1,0x80]` (`805baa75`); `malloc(n*0x28)` + checked `copyin`; products `n*0x28/0x58/8/4` ≤ 32-bit; `id_alloc → id_install → copyout(handle) → submit` | creates obj/qe/hdr | **closed** except exit (§4.3) |
| 670 | `aio_init` | `805bb1c0` | `uap[1]==0x3c`, `uap[2]==uap[3]==0`; `copyin(0x3c)` checked (`805bc840`); `cfg[0]≤0x80`, `cfg[1]≤0x80`, `cfg[2]∈{0,1}`, mode-1 pairs in `[0x1000001,0x10000000]`; only once (`*(u32*)(ctx+0x4a0)==0` under `sx 8370f300`) | per-appid global ctx | **closed** (§4.4) |
| 726 | `get_aio_debug_submit_info` | `805bb640` | `pid` → `pget(pid,0x15)` (`80744ac0`) + `p_cansee` + reject `proc+0xb1&0x20`; `count∈[1,idt->max]` (`805bb712..71e`); `malloc(count*0x10, M_ZERO)`; store guarded `ebx<count` (`805bb88d`); copyout `min(ebx,count)*0x10` (`805bb920`) | target proc's idt | **closed** as a read; info-only (§4.5) |
| 727 | `get_aio_debug_request_info` | `805bb980` | same `pget`; `count∈[1,max]`; `sub=(id>>16)` unsigned `<0x80` (`805bbac4`); `sub<obj->count` (`805bbbd9`); descriptor index `sub+i`, `i<hdr->n`; copyout `min(count,hdr->n)*0x18` | target qe/desc | **closed** (§4.5) |
| 315 | `aio_suspend` | `80da6980` | first insn: `mov esi,0x2ab; call 80d052d0` = `cap_check(cred,0x2ab)` | POSIX aio | **gated** |
| 316 | `aio_cancel` | `80da6c00` | `cap_check(0x2ab)` (`80da6c2f`) | POSIX aio | **gated** |
| 359 | `aio_waitcomplete` | `80da7170` | `cap_check(0x2ab)` (`80da719a`) | POSIX aio | **gated** |
| 314/317/255/256/465 | `aio_return/error/read/write/fsync` | — | same `0x2ab` gate (prior audit) | POSIX aio | **gated** |
| 688 | `aio_mlock` | `80da7150` | ungated, but only `vm_map_wire`/`kaiocb` submit; all reap calls are `0x2ab`-gated | POSIX aio | **not a lifetime write** (prior) |

`662 aio_multi_delete` and `663 aio_multi_wait` were already covered
(Prolapse / Bagagwa) and are not re-litigated.

### 3.1 Why each "obvious" hypothesis in the brief is not the bug

* **count vs array** (poll/cancel/wait): the id array is `copyin(n*4)` with the
  same `n` used for the loop; `n` is 1..0x80 before any copy. No inconsistency.
* **handle/index reuse / generation**: the only gap is Prolapse's object-identity
  gap (delete) — known and race-only; the `get_aio_debug_*` index path
  (`id_lookup_index 805a2830`) *does* validate state and type and takes the
  entry `sx` shared.
* **copyout of uninitialised data**: 726 allocates `M_ZERO` (`edx=0x102`) and
  writes only within `ebx<count`; 727 allocates `M_ZERO` too and copies at most
  `min(count,hdr->n)`. Poll/cancel output arrays are `memset` for `n>1` and a
  zeroed local for `n==1`.
* **double submit / submit-after-cancel**: `aio_submit_cmd` always allocates a
  fresh object and installs a fresh handle; the post-install error path is
  serialised by the exclusive id lookup, and at that point `remaining>0`, so no
  delete can free the entry (prior `aio_osem_deep` §3.2 confirmed).
* **re-init of a live context**: the "once" flag is checked and set under
  `sx 8370f300`; a second init returns 0x10 from `805bbd30` without touching the
  live engine.

So the only unexplored lifetime edge is the one the whole family shares:
**process exit**.

---

## 4. Named closing check per target

**4.1 `aio_multi_poll` (664).** The shared `sx` on the id entry is taken at
`805b9c6a` (and held via the cached-handle shortcut) until
`805b9ec0`; the hdr state/completed update is inside `mtx_lock(hdr+0x20)`
(`805b9def..805b9e56`); the only free path (`aio_multi_delete`) needs the
exclusive `sx`. `hdr->completed=1` is set only in the `state>=3` branch
(`805b9e36`), and the worker publishes `state` only when `remaining==0`
(`805be240..258`), so poll cannot manufacture a "deletable" pending request.
The post-pass `805bc880` runs after the lock but re-looks up every id, so it
cannot use a stale object.

**4.2 `aio_multi_cancel` (666).** Same `n`/`ids` bounds and shared `sx`. The
cancel body runs only for `hdr->state∈{1,2}` (`else` of `1 < state-3`); the
helper `805bcac0` takes `engine+0xd8+mode*0x20`, re-checks
`qe->0x38 == param_3`, sets it to 4 and unlinks it from the per-mode TAILQ
before returning; a `state==2` qe is already dequeued so it returns 3 and is not
touched. `remaining` is decremented once per successful cancel and `hdr->state`
is published only at 0. No free.

**4.3 `aio_submit_cmd` (669).** Closing check is the pair
`(id_lookup_exclusive 805a29e0, checked copyout 805bc360)`: the only post-install
error path calls `id_free` under the exclusive lock *after* the request is
queued (`remaining=n`, `completed=0`), so `aio_multi_delete` rejects it with
0x80020010. The known latent NULL-deref (`805bafeb`) is unreachable for the same
reason.

**4.4 `aio_init` (670).** `sx_xlock(8370f300)` + `ctx+0x4a0==0` + checked
`copyin(0x3c)` + per-field ranges. Nothing attacker-controlled becomes a length
or a pointer.

**4.5 726/727.** `count` is clamped to `idt->max` (726) / `1..max` (727);
726's write is `if (ebx < count)` and its copyout is `if (ebx <= count)`;
727's descriptor index is `sub+i` with `sub<obj->count` and `i<hdr->n` and the
single/batch layouts make those factors mutually exclusive. Both only copy
`obj->id`, `obj->mode`, `qe->cmd`, `qe->state` and descriptor fields — no kernel
pointers. They are an information surface, not a write primitive.

**4.6 POSIX `aio_cancel/suspend/waitcomplete`.** `cap_check(cred,0x2ab)` is the
first thing each does (evidence in §3); WebContent does not hold it.

---

## 5. The fresh bug — process-exit teardown frees in-flight AIO requests

### 5.1 Chain (PROVEN)

```
exit1 / fdescfree (0x80e0f9f0)
  0x80e0fd4c  mov rdi,[rbx+0x18]
  0x80e0fd50  mov rsi,r14              ; r14 = exiting proc
  0x80e0fd53  call [rbx+0x28]          ; -> 0x805a33b0
0x805a33b0(proc)                        ; process_exit_fd_closed
  0x805a33ba  rbx = [rsi+0xc48]        ; idt
  0x805a33f0  and byte [entry+0x26],0xfd   ; state 3 -> 1 (no gen bump, no id_free)
  0x805a33eb  call 0x805bcef0(obj, type, aux)   ; for each live type 0x160
0x805bcef0(obj, type, slot)
  ... type==0x160 check 0x805bcf01
  0x805bcf7b  r13 = obj->qe[i]
  0x805bd008  esi = obj->mode
  0x805bd00e  edx = qe->0x38
  ; -- pass 1: "cancel" (attempted interlock) --
  0x805bcfe3  call 0x805bcac0(qe, mode, state, engine)
              ; 805bcac0 locks engine+0xd8+mode*0x20, then searches
              ;   qe+4==0  -> engine+0x80 in-flight list
              ;   qe+4!=0  -> engine+0x40 pending list
              ; and unlinks only if qe->0x38 == param_3. aio_multi_cancel passes
              ; param_3=1, so a state-2 qe is refused there; the exit path passes
              ; param_3=qe->0x38, so it can unlink a state-2 qe from the +0x80 list.
  0x805bd018..805bd062  state 2: split cleanup, qe->0x28 = 0, then call 805bcac0 again
  ; -- pass 2: unconditional free (state is not re-tested) --
  0x805bd0fd  qe = obj->qe[i]
  0x805bd151  mtx_destroy(hdr+0x20)          ; live!=1 branch
  0x805bd186  lock xadd [file+0x28],-1 ; if 1 -> fdrop(file)   ; qe->0x40
  0x805bd0d9  free(qe)                       ; MALLOC type 0x81cf5df0
  0x805bd348/350  mtx_destroy(hdr+0x20)      ; count==1 branch
  0x805bd355  free(obj->reqhdr array)
  0x805bd365  free(obj->descriptor array)
  0x805bd375  free(obj->queue_ent array)
  0x805bd388  free(obj)
  0x805bd2c9..2e0  crfree(common->ucred); free(common)
```

There is **no `qe->0x38 == 2` test and no reference count on the qe/hdr**
before the pass-2 frees. The split (`qe+0x28`) is refcounted, but the exit code
just clears `qe->0x28` and frees the qe anyway; the qe, reqhdr, descriptor array
and obj have no protection at all.

### 5.2 The use after free (PROVEN that the worker uses these fields; INFERRED
that it runs after the teardown)

The aiod worker is `0x805bd3b0` (labelled twice by `805bbd30` as the two
"SceFsstAIO" kthreads). Its in-flight/completion path uses exactly the freed
memory:

| use | address | effect |
|---|---|---|
| load hdr from qe | `805bda30` `mov r13,[rbx+0x20]` | with a reclaimed qe this is an attacker-chosen pointer |
| lock hdr | `805be1da` `lea r12,[r13+0x20]; call 80e19dd0` | `mtx_lock(controlled+0x20)` |
| decrement | `805be205` `dec dword [r13+4]` | dword decrement at `controlled+4` |
| qe state write | `805be209` `mov dword [rbx+0x38],3` | 4-byte write into the freed qe |
| file drop | `805be210..233` `rax=[rbx+0x40]; lock xadd [rax+0x28],-1; if 1 -> fdrop(rax)` | arbitrary `[ptr+0x28]--`, and a `struct file` release through the fake `f_ops` when it hits 1 |
| state/waiter | `805be240..258` `cmp [r13+4],0; cmp byte [r13+0xd],1; mov [r13+8],eax; walk [r13+0x50]` | dword write at `controlled+8`, list walk at `controlled+0x50` |
| descriptor copyout | `805be032..0ea` `r14=[rbx+0x10]; ... copyout(&status,[r14+0x18],0x10)` | only a user-VA copyout (leak oracle) |

The exit handler `805be8e0` ("process_exit") tries to drain the workers by
comparing `engine+0x4c0` / `engine+0x538` to the exiting proc and `msleep`ing
(`805be9b3`, `805bea0d`, `805bea15`, `805bea7d`). Those two fields are
`thread_arg+0x10` inside the two worker context structs at `engine+0x4b0` /
`engine+0x528`: the worker sets `thread_arg+0x10 = qe->common->proc` at
`805bd5d1..d9` while it walks a queue entry, and zeroes it at `805bdd07` before
it `msleep`s (`805bdd37`). That is a **single per-thread "currently processing a
qe of this proc" slot**, not a count of outstanding requests:

* it cannot represent more than one proc/request per worker;
* it is zero while the request is in-flight in the device (`state==2` qes sit in
  the `engine+0x80` in-flight list, not the `engine+0x40` pending list the field
  is set from);
* it is not set for a `state==2` qe the worker has already handed off.

So the drain covers the *completion-processing* window only. It does not cover
an asynchronous in-flight qe, and it does not take `entry->sx` either. That is
why the previous "deterministic AIO closed" conclusion does not follow from this
path.

### 5.3 Determinism — be precise

This is **free-before-use ordering**, not a two-instruction race:

* The free is unconditional on `qe->state` and happens during process teardown
  (pass 1 may unlink the qe from the in-flight/pending list, but pass 2 frees the
  qe, its reqhdr, its descriptor array and the object regardless).
* `aio_submit_cmd` takes an `fget` reference in `qe->0x40` (`805bc3b0`), so
  closing the process's fd only drops the fd-table reference; the AIO request
  (and its split) survives to the teardown and is still `state==2` there.
* The teardown therefore frees the qe while the request is outstanding. If the
  device/split completion path still references the qe or its reqhdr (the open
  obligation in §6.1), that completion uses freed memory.
* The attacker controls **when** the completion fires (e.g. an AIO read on a
  pipe/socket that is drained later), so the ordering is controllable. What is
  *not* yet proven statically is that the completion path dereferences the qe
  rather than only the refcounted split; that is the one open obligation (§6).

Practically: without reclaim the result is a UAF write into a 120-byte zone-128
chunk and almost certainly a fault/panic in the aiod. With reclaim it is the
same primitive class as the Prolapse qe reclaim (controlled `qe+0x20` →
lock/write; controlled `qe+0x40` → decrement/fdrop), but reached from exit
instead of a 3-bit generation ABA. Reclaim must be done by another actor
(a sibling same-appid WebContent process, or — if `sigexit` lets a sibling
thread run during `fdescfree` — a sibling thread). That is the remaining
practical question, not a static one.

### 5.4 Secondary observation (race-only)

`805a33b0` walks the id table **without taking `entry->sx`** and only clears
`entry+0x26` *after* `805bcef0` returns. Between the first free inside
`805bcef0` and the `and 0xfd`, the entry still reads `state==3` with
`data` pointing at freed memory. A second same-uid process can hold the shared
`sx` through `id_lookup_index 805a2830` (used by 726 at `805bb84e` and 727 at
`805bbbc1`) and read the freed obj/qes/descriptors. That is a cross-process
UAF-read window, subordinate to §5.1 and timing-dependent.

---

## 6. Oracle

### 6.1 Static obligation first (must be done before any hardware run)

Decode the AIO file operation that was invoked by
`805bc3b0` (`f_ops+0x18` with `0x80089169`) and its completion callback
(the `805c0c50` / `805bf120` / `806f5750` cluster, and the split at
`qe+0x28`). The only thing left to prove is: **the completion runs on the aiod
side after the request was queued, and dereferences the qe/reqhdr.** If it
turns out the completion is always synchronous inside `805bef70`/the submit
ioctl (so `state==2` never survives into exit), the finding collapses to a
"teardown assumes the aiod drained" robustness bug, not a primitive.

### 6.2 Hardware oracle O1 — read-only, no reclaim, no write target

Goal: prove the teardown path runs at exit on an in-flight request, without
touching freed memory.

1. Helper process **P** (uid 1, same appid as the target) opens a pipe/socketpair,
   calls `aio_submit_cmd(cmd=1, desc={buf, len, fd=read_end}, n=1, mode=1, &h)`
   with a read that cannot complete (no writer data yet), then `_exit(0)`.
2. Peer process **Q** (uid 1, `p_cansee`-allowed) polls
   `get_aio_debug_submit_info(pid=P, out, count=0x10, &n)` before/while/after
   P exits, and separately `get_aio_debug_request_info(pid=P, id=h, ...)`.
3. Peers must not keep an fd to P's pipe; hold the writer end in a third helper.

Beacons:
* before exit: `n>=1` (P's AIO object is visible through the debug syscall);
* after exit while P is still a zombie: `n==0` and no new handle reuses `h`
  (state was cleared to 1 but `gen` was not bumped and `id_free` was not called)
  — this is the signature of `805a33b0`, and it **confirms the teardown path was
  reached**, which is the correction to `hardware_results.md`;
* if P's handle reappears with the same generation in a later `aio_submit_cmd`,
  the "mark free without id_free" behaviour is confirmed.

O1 does not dereference the freed object (726/727 re-check `state==3`), so it
should not panic. It is the safe, decisive beacon for §5.1.

### 6.3 Hardware oracle O2 — panic-class, only after §6.1

Same as O1, but after P exits, the writer helper writes one byte / closes the
pipe end so the aiod completion fires. Expected first symptom if the finding is
real: a kernel fault in `805bda30`/`805be1da` (lock on a destroyed/controlled
`hdr`), `805be205` (decrement), or `805be219` (fdrop) — not a clean errno.
Run with a control (same flow with the request allowed to complete *before*
exit) so a panic is attributable. Do **not** run O2 before §6.1 and without a
recovery plan.

---

## 7. Ranked result and next surface

| rank | item | class | reachable from WebContent | confidence |
|---:|---|---|---|---|
| 1 | Proc-exit teardown frees `state==2` qes/hdr/desc/obj, aiod completion writes them | UAF write / type confusion (controlled `qe+0x20`, `qe+0x40`) | yes — exit/fatal signal with an in-flight `aio_submit_cmd` | chain+free PROVEN; completion-after-free INFERRED (§6.1) |
| 2 | `805a33b0` clears state without `id_free`/gen bump, no `entry->sx` | cross-process UAF read window via 726/727 | needs a second same-uid process | PROVEN code; race-only |
| 3 | `aio_submit_cmd` cleanup NULL-deref `805bafeb` | latent panic | no trigger found (`remaining>0`) | known, unchanged |
| 4 | 661/665/668 | inert `syscall(0)` stubs | yes but no AIO code | PROVEN |
| 5 | 664/666/669/670/726/727 | see §4 | yes | closed |

**Next step (single):** decompile the `0x80089169` file-ioctl completion path
(`f_ops+0x18`, the `805c0c50` cluster, and the `qe+0x28` split) and prove whether
a `state==2` qe can outlive the request submit. That is the one fact that turns
§5 from INFERRED into a deterministic free-then-use primitive; if it fails, the
next fresh surface is not AIO (the remaining lifetime question outside the exit
path is closed), and the candidate list in `research/unaudited_surface.md` §3
should move to the next family.

---

## 8. Address appendix (14.00)

```
event registration (boot)
  805a31a0  registers process_ctor/process_dtor/process_exit_fd_closed
  8094a0b0  FUN_8094a0b0(0, name, handler, desc, 0, 10000)
  8046daf8 -> 805a3230 (ctor)   8046db00 -> 805a3250 (dtor)   8046db08 -> 805a33b0
  8159b54e "process_ctor"  815703f6 "process_dtor"  814aad82 "process_exit_fd_closed"
  80e0fd4c/50/53  fdescfree: rdi=[node+0x18], rsi=proc, call [node+0x28]
idt
  805a1e00 create  805a2020 alloc  805a2520 install  805a2570 free
  805a2620 shared lookup  805a2830 index lookup  805a29e0 exclusive lookup
  805a31a0 register  805a3230 ctor  805a3250 dtor  805a33b0 fd_closed
exit AIO teardown
  805bcef0  type==0x160 805bcf01;  qe loop 805bcf7b;  pass-1 cancel 805bcfe3
  805bd018..062 split/qe->0x28=0;  pass-2 free 805bd0c3
  mtx_destroy(hdr+0x20) 805bd151 / 805bd350;  fdrop(qe->0x40) 805bd186..1ac
  free(qe) 805bd0d9;  free(reqhdr) 805bd355; free(desc) 805bd365; free(qe arr) 805bd375;
  free(obj) 805bd388;  crfree(common) 805bd2d1..2e0
  805a33f0  and byte [entry+0x26],0xfd
aiod
  805bd3b0 worker (two kthreads from 805bbd30 via 80b34d00)
  805bd6e9 split setup 805bef70;  805bd6ee qe->0x38=2;  805bda30 r13=qe->0x20
  805be1da lock hdr+0x20; 805be205 remaining--; 805be209 qe->0x38=3
  805be219..233 fdrop(qe->0x40); 805be240..258 publish state + waiter walk
  process_exit drain 805be8e0: 805be9b3/805bea15 cmp engine+0x4c0/+0x538, msleep 805bea0d/7d
handlers
  805b81b0/805b81c0/805b9f50 = xor esi,esi; jmp 8076aa20  (sysent[0])
  805b98f0 poll   805b9f80 cancel   805ba970 submit_cmd   805bb1c0 init
  805bb640 726    805bb980 727
POSIX aio
  80da6810 return  80da6980 suspend  80da6c00 cancel  80da7170 waitcomplete
  cap_check 80d052d0(cred,0x2ab)
```
