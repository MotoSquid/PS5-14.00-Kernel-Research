# AIO / osem error-path audit — PS5 14.00 (uid‑1 WebContent)

**Status:** static subagent pass, 2026‑12‑01. No hardware run, nothing committed or uploaded.
**Image:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`, Sep 9 2026), `sysent` from
`dump/sysent_1400.csv`. VA→file = `VA − 0xffffffff80210000 + 0x10000`; helper
`research/dis14.py` (capstone 5.0.7), scanner `research/scan14.py`.
**Focus:** gates, user pointers, object lifetimes, **error paths** — not the happy path that
`research/subagent_aio_sony.md`, `research/audit_sony_objects.md` and `research/subagent_deterministic_uaf.md`
already cover. Where I re-derive one of their results I say so; where I disagree I say why.

---

## 0. Bottom line (honest)

* **No new single-call memory-corruption primitive was found** in 661–670 or 549–556.
  The AIO lifetime again reduces to the shared/exclusive `sx` scheme on the per‑process id
  table, and the osem family is refcounted correctly, including on process exit.
* **One new latent defect** in `aio_submit_cmd`'s post‑install error path (unchecked
  `id_lookup_exclusive` → NULL deref, plus `id_free` on a stale entry). I could **not**
  construct a reachable trigger; the only path that reaches the cleanup still has the request
  "queued", so delete refuses it. Reported as DoS‑class at best, with the exact reason.
* **One new sandbox‑policy finding**: the Sony semaphore **name registry is global and
  ungated** — `osem_create/open/post/cancel` have no cred, appid, uid or pid check anywhere.
  A uid‑1 process can open (and post to / cancel) a named semaphore created by *another*
  process, and can squat names. Not memory corruption; an integrity/DoS boundary bug.
* **`aio_multi_wait`'s msleep path is coherent** (I initially mis-read the interlock; see §3.6 —
  `mtx_init` takes `&m->mtx_lock`, so `ctx` and `ctx+0x18` are the same object). Recorded so
  nobody re-opens it.
* 671–676 / 700–734 are listed for completeness; they are not AIO/osem and were **not**
  torn down here (the only two in that range that touch AIO are 726/727, both handled).

---

## 1. Handler table

`gate` = what the handler checks before touching the object; "none" means no credential,
capability, appid, uid or pid test at all (any uid‑1 process that can issue the syscall).
Hardware reachability for 662/664/666/669 is already measured (`research/hardware_results.md`,
probe134: submit→cancel→poll→delete works with ids `0x9f..0xa09f`).

| # | syscall | handler VA | body | gate | user inputs | verdict |
|---:|---|---|---|---|---|---|
| 668 | `aio_create` | `805b81b0` | — | — | — | dead: `syscall(0)` (`jmp 80470620` with `esi=0`) |
| 661 | `aio_submit` | `805b81c0` | — | — | — | dead: `syscall(0)` |
| 665 | `aio_get_data` | `805b9f50` | — | — | — | dead: `syscall(0)` |
| 662 | `aio_multi_delete` | `805b81d0` (shim) | `805b81f0` | none; per‑appid engine `80c064f0/80c06530`, auto‑init `805bbd30` | `ids[] u32` (lo16 handle, hi16 sub), `n 1..0x80`, `out u32[n]` | **clean error paths**; phase‑2 identity gap (known Prolapse; §3.1) |
| 663 | `aio_multi_wait` | `805b8ac0` (shim) | `805b8ae0` | none | `ids[]`, `n`, `out[]`, `mode∈{0,1,2}` (0 ⇒ n==1), `timeout_ptr` (4 B) | sound; msleep interlock resolved (§3.6); waiters refuse to attach to done reqs |
| 664 | `aio_multi_poll` | `805b98d0` (shim) | `805b98f0` | none | `ids[]`, `n 1..0x80`, `out u32[n]` | clean; **side effect**: marks `hdr->completed=1` at `805b9e36` |
| 666 | `aio_multi_cancel` | `805b9f60` (shim) | `805b9f80` | none | `ids[]`, `n`, `out u32[n]` | clean; copies a 0x10 status struct to `desc[+0x18]` (fixed len) |
| 669 | `aio_submit_cmd` | `805ba950` (shim) | `805ba970` | none | `cmd` (1\|2, +0x1000 batch, mode 1..3), `desc[n]` 0x28 each, `n 1..0x80`, `out` | **new latent bug** on the post‑install cleanup (§3.2) |
| 670 | `aio_init` | `805bb1c0` | `805bc840` copyin | none, plus "only once per appid" (`cfg+0x4a0==0`) | ptr→{cfg ptr, 0x3c, 0, 0}; 0x3c bytes validated | sound; the tunables are range‑checked (§3.7) |
| 726 | `get_aio_debug_submit_info` | `805bb640` | — | `pget(pid, 0x15)`: ref + `p_cansee` + reject system‑proc flag | `pid`, out buf, count ≤ idt->max | no OOB write (prior audit holds); cross‑process read (§3.5) |
| 727 | `get_aio_debug_request_info` | `805bb980` | — | same `pget(pid,0x15)` | `pid`, out buf, count, id (lo16 handle/hi16 sub) | index math **bounded** — unsigned sub check at `805bbac4`, `sub<count` at `805bbbd9` (§3.5) |
| 549 | `osem_create` | `80e3e930` | — | **none** | `name` (≤0x20), `flags⊆0x103`, `(flags&3)!=3`, `0<=init<=max` | sound; publishes to a **global** namespace (§3.3) |
| 550 | `osem_delete` | `80e3eb80` | — | none (requires entry `busy==0`, i.e. a *created* handle) | `id` | sound; `busy==0` only comes from `id_install 805a2520` |
| 551 | `osem_open` | `80e3f030` | — | **none** — name looked up in the global registry | `name` | sound refcount; namespace not scoped (§3.3) |
| 552 | `osem_close` | `80e3f190` | — | none (requires `busy!=0`, i.e. an *opened* handle) | `id` | sound |
| 553 | `osem_wait` | `80e3ece0` | `80e3df10` | none | `id`, `n>0`, `timeout ptr` (4 B in/out) | sound; dead‑object check returns `0xd` |
| 554 | `osem_trywait` | `80e3ee00` | — | none | `id`, `n>0` | sound; ignores the dead bit (logic only) |
| 555 | `osem_post` | `80e3eee0` | `80e3e3b0` | none | `id`, `n>0` | sound; dead bit tested (`obj+0x45 & 0x10`), signed overflow test |
| 556 | `osem_cancel` | `80e3ef70` | `80e3e530` | none | `id`, `n`, `out ptr` (4 B) | sound; copies out after releasing the entry lock |

671 `get_page_table_stats`, 672 `dynlib_get_list_for_libdbg`, 673 `blockpool_move`,
674 `virtual_query_all`, 675 `reserve_2mb_page`, 676 `cpumode_yield`, 700 `apr_submit`,
701 `apr_resolve`, 702 `apr_stat`, 703 `apr_wait`, 704 `apr_ctrl`, 705 `get_phys_page_size`,
706/707 `begin/end_app_mount`, 708 `fsc2h_ctrl`, 709 `streamwrite`, 710/711/712 `app_save/
restore/delete`, 713 `get_ppr_sdk_compiled_version`, 714 `notify_app_event`, 715 `ioreq`,
716 `openintr`, 717 `dl_get_info_2`, 718–720 `acinfo_*`, 721 `ampr_ctrl_debug`,
722 `workspace_ctrl`, 723 `notify_a53_bind_progress`, 724 `dynlib_get_lid_mid_info`,
725 `mmap2`, 726/727 AIO debug, 728 `virtual_query_by_pid`, 729–731 `fgcinfo_*`,
732 `cffmgr_call`, 733 `get_resident_fmem_count2`, 734 `trace_ctrl` — **out of this audit's
object families**; handler VAs are in `dump/sysent_1400.csv`. No AIO/osem handle is involved,
so an error‑path bug there would need a different subagent.

### 1.1 ABI note (matters for every probe)

The `sysent` thunk is a bare `jmp` to the handler, and every handler takes `(td, uap)`.
For 662/663/664/666/669 the published handler is a 6‑instruction **shim** that unpacks
`uap` into the body's real register arguments:

```
662: rax=[rsi]; edx=[rsi+8]; rcx=[rsi+0x10]; rsi=rax; jmp 805b81f0   (ids,n,out)
663: + r8=[rsi+0x18]; r9=[rsi+0x20]                                  (ids,n,out,mode,timeout)
669: eax=[rsi]; rdx=[rsi+8]; ecx=[rsi+0x10]; r8=[rsi+0x18]; r9=[rsi+0x20]  (cmd,desc,n,mode,out)
```

The osem handlers read `uap` directly: `id=[uap+0]`, `n/flags=[uap+8]`, `init/timeout/out=[uap+0x10]`,
`max=[uap+0x18]`.

---

## 2. The object models (14.00, re-verified)

### 2.1 Id table (`proc+0xc48`, created lazily by `805a1e00`)

```
idt+0x000  u64 *blocks            (128 entries × 0x30 per 0x1800-byte block)
idt+0x218  mtx   (entry alloc/free)
idt+0x220  u32 pages             idt+0x224 u32 next-free slot
idt+0x228  u32 max slots (0x1000) idt+0x22c u32 live count
idt+0x250  sx    (per-table, used by alloc/free)
entry+0x00 sx*   entry+0x08 name    entry+0x10 data    entry+0x18 owner thread
entry+0x20 u16 type   +0x22 u16 busy   +0x24 u16 nextfree/gen   +0x26 u16 state   +0x28 u16 gen
```

`805a2520(entry,type,data,aux)` installs with **busy=0**; `805a2540` with **busy=1**;
`805a2560(entry)` returns `busy&1`; `805a2620` = shared lookup (state==3, type match);
`805a29e0` = exclusive lookup/unlink; `805a2570` = id_free; `805a1f30` = "list handles by type";
`805a2830` = raw index lookup (debug only).

**Exit teardown `805a3250`** is worth knowing: it walks every live slot *without* taking the
entry `sx`, dispatches on type (`0x120`→`80e3e860`, `0x110`→`80dd7fd0`, `type&0x1000`→`80cec880`),
then frees the blocks. **Type `0x160` (AIO) has no destructor** → AIO objects, their
`common` (which holds a `crhold` on the ucred) and their `sx` are simply leaked at exit. That
is why the exit path cannot be used to free an AIO entry under a racing `aio_submit_cmd`.
(0x805a32ca–0x805a3330; free of blocks at 0x805a3356.)

### 2.2 AIO object (type `0x160`, `malloc(0x30)`)

```
+0x00 u16 count      +0x02 u16 live      +0x04 u32 mode (1..3)   +0x08 u32 handle
+0x10 ptr hdr array  +0x18 ptr engine    +0x20 ptr desc[n]       +0x28 ptr qe[n]
reqhdr(0x58): +0 count +4 remaining +8 state(1..4) +0xc completed(u8) +0x20 mtx +0x50 waiter head
qe(0x58):     +0x00 cmd&0xfff  +0x08 ?  +0x10 desc  +0x18 common  +0x20 hdr  +0x30 err  +0x38 state  +0x40 file*
common(0x30): +0 td +8 proc +0x10 ucred(crhold) +0x20 fd +0x28 obj
```

### 2.3 osem object (type `0x120`, `malloc(0x60)`)

```
+0x18 struct mtx (init via 805a…→806d06b0 with &m->mtx_lock = obj+0x18; lock word at +0x18, class at +0x1b)
+0x20 cv          +0x30/+0x38 TAILQ of 0x38-byte waiter nodes
+0x40 u32 value   +0x44 u32 attr (bit8 = named, bit12 = dead)
+0x48 u32 initial +0x4c u32 max       +0x50 u32 sleepers
+0x54 u32 refcount (creator counts 1 iff named, opened handles +1 each)
+0x58 u32 creator pid
```
`osem_drain 80e3e6e0`: locks `obj+0x18`, idempotent via `attr|=0x1000`, unlinks every waiter
(list integrity panics on corruption: `ud2` at `80e3e81a/80e3e857`), then
`while (obj+0x50) cv_wait(cv, mtx)` — i.e. it returns only after every woken waiter has stopped
touching the object.

Global name registry (shared by osem/evf/namedobj): hash table behind **`80ba2aa0` = lock,
`80ba2ac0` = unlock**; `80ba2af0(name,obj,type)` insert (node `0x28`: next,prev,obj,name,hash,type);
`80ba3000(name,type,&out)` lookup **returns with the lock held**; `80ba2c90(name,obj,type)`
remove (returns with the lock held); `80ba2e60` = the exit‑time remove variant.

---

## 3. Per‑target error‑path analysis

### 3.1 `aio_multi_delete` (662) — the known Prolapse gap, re‑derived (not new)

Phase 1 (`805b8464`..`805b874b`), per id `i`:

1. `sub = (s32)id >> 16`, `handle = id & 0xffff`; reject if `handle==0` or `(u32)sub >= 0x80`
   (`805b84a8 cmp r14d,0x80; setb` — **unsigned**, so negative subs are rejected);
2. cached‑handle shortcut, else release previous + `id_lookup_shared` (`805b851f`);
3. `sub >= obj->count` → `0x80020003` (`805b8538`, `movsx` from `u16`);
4. entry busy → `0x80020001`; else read `qe = obj->qe[sub]` (`805b85ec`);
5. `hdr = qe->hdr`; require `hdr->state ∈ {3,4}` (`805b865a`) else `0x80020010`; lock `hdr+0x20`;
   require `hdr->completed != 0` (`805b868a`) else `0x80020010`; require `hdr+0x50 == NULL`
   (no sleepers, `805b86bc`) else `0x80020010`; unlock;
6. re‑read `hdr->remaining == 0 && hdr->completed != 0` (`805b8733/805b873d`) **outside** the
   hdr mutex; only then release the shared sx (`805b874b`) and take the exclusive lookup
   (`805b8760`).

Phase 2 (`805b8765`+): accepts the object if non‑NULL, `obj->live == 1`, and
`obj->qe[sub] != NULL` (`805b8783` uses the **phase‑1** `sub` from `[rbx+0x30]`), then frees
`common` (crfree+free), the queue entries, `mtx_destroy(hdr+0x20)`, `obj+0x10`, `obj+0x20`,
`obj+0x28`, `obj`, and finally `id_free` (`805b89c7`). The `live!=1` path decrements `live`
and frees only that `qe` (`805b88a0`).

**Error paths are balanced** (each early exit releases the shared sx exactly once via
`[rbx+0x28]`; `805b88f` handles the not‑last‑sub case). The only gap is that **object identity
is never re‑checked** between `805b874b` and `805b8760`; the later build (`dump/kernel.elf`,
`J04018345`) adds `r14=*obj` at `805b8bfc` + `cmp *obj,r14` at `805b8c26`. That is the
Prolapse fix and matches the repo's retraction: the obvious same‑id double delete is a no‑op
because phase 2 sees `qe[sub]==NULL` and jumps straight to the release at `805b89cc`.

**New detail for any retry of the ABA:** phase 2 does **not** re‑read `hdr->state`,
`hdr->remaining`, `hdr->completed` or `hdr->+0x50`; after the exclusive re‑lookup it trusts all
phase‑1 conclusions. If a slot could be wrapped 8 times inside the `sx_sunlock→sx_xlock`
window, the second object would be freed with the first object's `sub` and without any of the
state gates. No new way to create that window was found (no CPU affinity/rtprio control,
`research/prolapse_build.md` §10).

### 3.2 `aio_submit_cmd` (669) — **new latent bug in the post‑install cleanup**

Install order (`805ba970`..`805baedc`): validate → `id_alloc` (`805baab5`, entry ptr saved at
`[rbx+0x70]`, handle at `[rbx+0x7c]`) → `malloc(n*0x28)` + checked `copyin` of the descriptors
→ headers → `malloc(0x30)` object → `malloc(n*8)` qe array → qes → `common` (`crhold`) →
`id_install(entry,0x160,obj,0)` (`805baece`) → release entry (`805baed7`) → **copy the handle
out** (`805bc360` = thin wrapper over `copyout`; single mode copies 4 bytes at `805baf4a`,
batch builds an `n*4` VLA of `handle|i<<16` and copies that) → submit
`805bc3b0(n, mode, cmd&0xfff, desc, engine)` at `805baf81`.

If either the copyout or the submit fails, the cleanup at `805bafae` runs:

```
805bafb9  id_lookup_exclusive(idt, handle, 0x160, &[rbx+0x70])
805bafc6  esi=[rbx+0x7c] ; rdx=[rbx+0x70] ; r14=rax        ; RAX (lookup result) NOT tested
805bafd3  id_free(idt, [rbx+0x7c], [rbx+0x70])
805bafd8  id_release([rbx+0x70])
805bafe1  cmp [rbx+0xc],0                                ; batch?
805bafeb  mov rax,[r14+0x28]                             ; r14 = lookup result, may be 0
```

* If the lookup failed, `r14 == 0` and `805bafeb` (`batch` branch: `805bb11d` likewise) is a
  **NULL dereference → kernel page fault**. Before the fault, `id_free` has already been called
  with the **phase‑1 entry pointer** (the out‑param is only written on success). On an entry
  that another thread already freed, that is the classic double‑push: `state=1`, `gen++`,
  `idt->nextfree = slot`, `entry->next = old_nextfree` (`805a25a0`..`805a25cd`) — two
  subsequent `id_alloc`s would hand out the **same slot twice**.
* If the lookup *succeeds*, the path is correct (it frees `common`/qe/hdr/obj/arrays via the
  re‑looked‑up object, including the batch `mtx_destroy` walk at `805bb109`).

**Reachability, honestly:** only two things reach the cleanup.
(a) copyout EFAULT (unmapped `out`): at that point `hdr->remaining == n`, `completed == 0`, so
`aio_multi_delete` returns `0x80020010` and cannot free the entry.
(b) `mode == 3`: the validator accepts `mode ∈ 1..3` (`805baa9a`: `dec eax; cmp eax,3; jae`),
but the engine rejects 3 with `EINVAL` on the first loop iteration (`805bc785 mov r14d,0x16`),
before any request is touched — same story, `remaining == n`.
The id entry is therefore still live at the cleanup, the lookup succeeds, and the NULL deref
cannot fire. The only freer that does not need the request to be completed is the exit teardown
(§2.1) — and it deliberately **does not free AIO entries**. So I classify this as a **latent
defect, not a reachable primitive**; it would become interesting if any future path frees an
AIO entry without the completed/remaining gates.

### 3.3 osem: refcount/lifetime is correct, the **namespace is not scoped**

Lifetime (all paths re‑verified):

* create `80e3e930`: validation at `80e3e955`–`80e3e9b0` (`flags & ~0x103` → EINVAL;
  `flags&3==3` → EINVAL; `init<0`/`max<=0`/`init>max` → EINVAL; NULL name → EINVAL);
  `malloc(0x20)` name + `copyinstr(...,0x20)` checked (`80e3ea1f` frees and returns the error);
  `malloc(0x60)` + init `80e3deb0`; `id_alloc` fail → free both, `0x23` (`80e3ea8c`);
  if `flags&0x100`: `obj+0x54 = 1` + register `80ba2af0` (`80e3eac7`), on failure `id_free` +
  release + free both (`80e3ead8`); else `obj+0x54 = 0` (`80e3ea7e`); `obj+0x58 = proc->pid`;
  `id_install 805a2520` (busy=0) at `80e3eb36`.
* open `80e3f030`: `copyinstr` into a 0x20 stack buffer, checked; `80ba3000` returns the object
  **with the registry lock held**; `inc [obj+0x54]` at `80e3f0bf`; unlock `80ba2ac0`; `id_alloc`
  (fail → lock, `dec`, unlock, free at 0: `80e3f132`); `id_install 805a2540` (busy=1).
* close `80e3f190`: exclusive lookup; **`busy==0` → return 1 (EPERM)** (`80e3f1e8`); else
  `id_free`, release, then under the registry lock `dec refcount` (`80e3f20c`), and at 0 drain +
  `free(name)` + `free(obj)`.
* delete `80e3eb80`: shared lookup; **`busy!=0` → return 1** (`80e3ebd4`); drain `80e3e6e0`;
  release; exclusive lookup; `id_free`; release; if named → remove node `80ba2c90` (panic
  `ud2` at `80e3ecac` if it reports "not found"), then `dec refcount`; free at 0.
* exit `80e3e860`: lock registry; if `busy==0 && named` → `80ba2e60` (panic `ud2` at
  `80e3e8f2` on failure); `dec refcount` (under the lock, so exactly one of {exit, close,
  delete} can reach 0); unlock; then drain+free.

That is sound: unpublish and the last decrement happen under one lock, so `open` cannot
resurrect an object that is being freed, and a destroyed object is drained before free.

**What is *not* sound is the policy boundary.** There is **no uid/appid/pid/cred test anywhere**
in create (`80e3e930`), register (`80ba2af0`), lookup (`80ba3000`) or open (`80e3f030`).
Consequences reachable from uid‑1 WebContent with one process:

1. **Name squatting**: `osem_create(name, flags|0x100, ...)` succeeds for any free name; a
   second create of the same name fails `EEXIST` (`80ba2af0` returns 1 → `80e3eac7` path).
   Anyone who knows a name a system component will use can pre‑empt it (integrity/DoS).
2. **Cross‑process attach** (needs a second process, i.e. not pure WebContent): `osem_open`
   of a name created by a privileged process returns a live handle, and `osem_post`,
   `osem_trywait`, `osem_cancel` then act on that process's semaphore. `obj+0x58` (creator pid)
   is *stored* but never compared.
3. **A named semaphore outlives its creator's exit if someone has it open** (refcount), and the
   *last* holder — creator delete, opener close, or either process's exit — frees it. I looked
   specifically for the "exit frees without unpublishing" UAF and it is **not** there: the exit
   cleanup (`80e3e860`) does the unpublish and the last decrement while holding the registry
   lock, so a concurrent `open` cannot resurrect the object (`80ba3000` returns with the same
   lock held, and its `inc` happens before the unlock at `80e3f0c7`). This closes the
   exit‑vs‑open hypothesis; there is no leak either, because the remaining refs are openers who
   decrement on close/exit.

Two panic‑class inputs exist but need an impossible/racy state: the `ud2`s at `80e3e8f2` and
`80e3ecac` fire if the remove helper cannot find the node it is asked to remove. The only way I
can see to reach them from a legitimate handle is the delete/exit ABA on the object pointer
(same 8‑wrap problem as Prolapse). Not reported as a primitive.

### 3.4 osem wait/post/trywait/cancel — no OOB, all bounds fixed

* `osem_wait` `80e3ed10`–`80e3edc9`: `n<=0` → EINVAL (`80e3ecfe`); lookup shared; optional
  4‑byte `copyin` of the timeout (checked, `80e3ed42`); core `80e3df10` (dead → `0xd` at
  `80e3df89`; `value-n >= 0` → subtract and return; `max < n` → EINVAL; else sleep on the
  object cv); `copyout` 4 bytes **after** the entry lock is released (`80e3ed88` release,
  `80e3edb9` copyout). Fixed sizes only.
* `osem_trywait` `80e3ee00`: value check under `obj+0x18`; does not test the dead bit, but the
  only effect is a count change on a drained object.
* `osem_post` `80e3e3b0`: dead bit (`byte [obj+0x45] & 0x10`) → return 0; `value+n` with a signed
  overflow test (`add; js`, `80e3e3ee`), then `> max` → EINVAL; wakes sleepers with status 0/1.
* `osem_cancel` `80e3ef70`: core `80e3e530`, then a fixed 4‑byte `copyout` after the entry lock
  is released (`80e3efc4`/`80e3effd`).
* The waiter nodes are `malloc(n*0x38, M_WAITOK|M_ZERO)` and are linked in `hdr/obj+0x50` under
  the object mutex; the waker (`80e3e43e`..) unlinks under the same mutex, so the stack/heap
  redirection through `node+0x10` cannot outlive the node.

### 3.5 726/727 — cross‑process AIO debug readers (info leak, same‑uid)

Both take a **pid** from the uap and resolve it with `80744ac0(pid, flags=0x15, &proc)`:
`0x15 = 1|4|0x10` = refcount++, `p_cansee` (`804b2c60`), and reject the "system process" bit
`proc+0xb1 & 0x20`. They then walk *that process's* id table for type `0x160`. So a uid‑1
process can read *another uid‑1 process's* AIO debug records (the request descriptors are
copies of the target's own user data; the queue state is small integers). No kernel pointers,
no writes — a cross‑process information leak of limited value, not R/W.

727's index math is safe: `sub = (s32)id>>16` is sign‑extended, then checked
**unsigned** `< 0x80` at `805bbac4` (`cmp ecx,0x80; jb`), then `sub < obj->count` at
`805bbbd9`, and the loop bound is `hdr->n` (`805bbc09`); descriptor index = `sub+i` is therefore
inside `desc[n]` in both single (`count=1 ⇒ sub=0`, `hdr->n=n`) and batch (`hdr->n=1`,
`sub<count=n`) mode. The output buffer is `count*0x18` and the copyout is exactly
`min(hdr->n,count)*0x18` (`805bbcdd`..`805bbcf0`). I disagree with nothing in the prior audit
here, I just could not reproduce the "mode exclusivity only" argument — the unsigned sub check
is the real first line of defence.

### 3.6 `aio_multi_wait` — interlock resolved (false alarm, recorded)

The wait handler allocates `struct mtx` at frame `0xe0` with `mtx_init(rbx+0xf8,...)`
(`805b8e8c`). `806d06b0` does `lea rdi,[rbx-0x18]` before initialising the lock object — i.e.
**`mtx_init` takes `&m->mtx_lock`**, and the lock object starts 0x18 earlier. So:
`ctx = rbx+0xe0` is the `struct mtx`, `ctx+0x18 = rbx+0xf8` is its lock word, and
`msleep(chan=&ctx->count, mtx=ctx, ...)` (`805b951f`, `805b95e2`) is correct. The waker
(`805ba5fc`: `mtx_lock([node+0x10] + 0x18)`, `wakeup([node])`) uses exactly the same object.
No bug. (I flag this because it reads like a mismatch until you know `mtx_init`'s calling
convention; anyone repeating this audit will hit it.)

### 3.7 `aio_init` — validation is real

`805bb1c0`: requires `uap[1]==0x3c`, `uap[2]==0`, `uap[3]==0` (`805bb253`/`805bb272`), then
`copyin(uap[0], &cfg, 0x3c)` via `805bc840` (return value tested at `805bb38d`), then
`cfg[0] <= 0x80` (`805bb40c`), `cfg[1] >= 0x81` (`805bb430`), `cfg[2] ∈ {0,1}` (`805bb459`),
and for mode 1: `cfg[3]`, `cfg[4]` each in `1..0x1000000` (`805bb469`/`805bb497`). It writes
into the per‑appid global selected by `80c06530`. There is no cred test, but the write is
"only once" (`*(cfg+0x4a0)==0`) and every field is range‑checked — a process can pin its own
appid's AIO tunables, nothing more.

### 3.8 `aio_multi_poll` (664) — clean, but note the side effect

Per id: unsigned `sub<0x80` (`805b9c27`), `sub<count` (`805b9c86`), cached‑handle shortcut,
`qe = obj->qe[sub]`, `hdr = qe->hdr`, `mtx_lock(hdr+0x20)`, `out[i]=hdr->state`, and
**if `state>=3` and `completed==0` it sets `hdr->completed=1`** (`805b9e36`) — this is the
documented reason probe134's "submit→cancel→poll→delete" flow can delete (`research/prolapse_build.md`).
Unlock uses `0x100000` (not `0x80000`) at `805b9e3e`; the entry cache is released exactly once
(`805b9ea3`), the final `copyout` length is `n*4` into an `n*4` buffer (`805b9ef1`), and every
early exit jumps to the single common return (`805b9b3e`).

---

## 4. Ranked shortlist

| rank | finding | class | reachable from uid‑1 WebContent? | confidence |
|---:|---|---|---|---|
| 1 | `aio_submit_cmd` cleanup: unchecked `id_lookup_exclusive` → NULL deref (`805bafeb`, `805bb11d`) + `id_free` on a stale entry (`805bafd3`) | latent double‑free of an id‑table slot / kernel panic | copyout‑EFAULT and mode‑3 paths reach the code, but the request is still queued so the entry cannot be freed; **no trigger found** | code confirmed; reachability argued closed |
| 2 | `aio_multi_delete` phase 2 does not re‑validate object identity / `hdr` state after the exclusive re‑lookup (`805b8783`) | UAF/type confusion if the 3‑bit ABA window can be held | same as Prolapse — hardware says no (no affinity/rtprio) | confirmed missing check (fixed in the later build) |
| 3 | osem global name registry is ungated and unscoped (`80ba3000`/`80ba2af0`/`80e3f030`); creator pid stored at `obj+0x58` but never compared | cross‑process semaphore integrity/DoS (post/cancel/squat), name squatting | yes (create/squat/self‑open); cross‑process needs a second process | confirmed by code; impact is not memory safety |
| 4 | `get_aio_debug_*` take an arbitrary `pid` behind `p_cansee` only (`80744ac0` flags 0x15) | cross‑process kernel‑heap info leak (AIO descriptor copies + state) | same‑uid processes yes | confirmed; low value (no kernel pointers) |
| 5 | osem `ud2` panics when the remove helper cannot find the registry node (`80e3e8f2`, `80e3ecac`) | kernel panic | only via the same 8‑wrap/ABA or a corrupted registry | code confirmed; trigger not constructed |

What I explicitly did **not** find, despite looking: an attacker‑controlled copyin/copyout
length in any of these handlers (all are 4, 0x10, 0x18·count, 0x20, 0x28·n, 0x3c with the
count bounded); a reference dropped twice on an error path; a handle freed and left installed
(all frees go through `id_free`, which bumps `gen` and sets `state=1`).

---

## 5. Hardware probe designs (top 3)

All probes are read‑only/non‑destructive except P1b, which is expected to panic if my
reachability argument is wrong. Use the existing ROP harness; nothing here is committed.

### P1 — `aio_submit_cmd` cleanup shape (669)

**Goal:** measure what the post‑install cleanup does, and whether the id entry really survives.

Sequence (one thread):
1. `r = aio_submit_cmd(cmd=3, desc=NULL, n=1, mode=1, &out)`.
   Handler accepts `mode 3` (`805baa9a`), installs the object, copies the handle out at
   `805bc360`, then `805bc3b0` returns `EINVAL` at the first iteration → cleanup.
   **Expected:** `r == 0x16` (EINVAL) and `out` holds a 16‑bit handle `H`
   (`(gen&7)<<13 | slot`, first call ⇒ `0x9f` + gen 0 in the current probe process).
2. Because the cleanup ran, `slot(H)` should be free again. Verify with:
   `aio_multi_poll(&H, 1, &st)` → **expect** `0x80020003` in `st[0]` (bad handle) and
   `aio_multi_delete(&H, 1, &st2)` → `0x80020003`.
3. Then `aio_submit_cmd(cmd=1, desc, 1, 1, &out2)` → **expect** `out2 == H`
   (same slot, gen 0) if the cleanup freed the entry, or `H` with gen unchanged if not.
   The gen in `out2` is the oracle: `out2 == H` ⇒ entry was freed; `out2 == H|0x2000` ⇒ it
   was freed and re‑allocated with gen 1.
4. Repeat with a **bad `out` pointer** (unmapped page): `aio_submit_cmd(1, desc, 1, 1, (void*)0xdead000)`
   → **expect** `EFAULT` (`0xE`) after the cleanup, and the next submit reuses the slot
   (proves the cleanup path ran and freed correctly).

**Positive / interesting:** a panic during step 1–4 means the cleanup hit the NULL deref
(my §3.2 argument is wrong, i.e. the entry *can* be made to disappear). If step 3 returns a
handle with a *skipped* generation, the slot was double‑freed.

**P1b (only if you want to chase the panic):** start a sibling thread that has already called
`exit` (`SYS_exit`) while the main thread is inside step 1 with `cmd=3`. Since the AIO exit
teardown does not free type‑0x160 entries, I expect **no** crash; if the console panics here,
that is new information about the teardown.

### P2 — osem ABI + namespace boundary (549–556)

Struct layout for the probe (all checkable by return codes):
`create(name, flags, init, max)`; `open(name)`; `post(id, n)`; `wait(id, n, &timeout_us)`;
`trywait(id, n)`; `close(id)` (opened handle); `delete(id)` (created handle).

1. `c1 = osem_create("gbrk_osem_1", 0x101, 0, 4)` → **expect** `c1` valid (named+shared).
   `c2 = osem_create("gbrk_osem_1", 0x101, 0, 4)` → **expect** `1` (EPERM/EEXIST from
   `80ba2af0`).
2. `h = osem_open("gbrk_osem_1")` → **expect** a *different* handle value; `busy=1` entry.
3. `osem_close(c1)` → **expect** `1` (EPERM: close only accepts opened handles,
   `80e3f1e8`); `osem_delete(h)` → **expect** `1` (delete only accepts created handles,
   `80e3ebd4`).
4. `osem_post(c1, 4)`, `osem_wait(h, 2, &tv)` with `tv=100000` → **expect** `0`, and `tv`
   written back as 4 (proves both handles reach one object and the wait path works end‑to‑end).
5. `osem_delete(c1)` → **expect** `0`; now the refcount is 1 (the opener). A second
   `osem_open("gbrk_osem_1")` → **expect** `3` (ESRCH: the name was removed).
   `osem_close(h)` → **expect** `0`, and this is the last reference (drain + free).
6. `osem_delete(0xffff)` / `osem_wait(0,1,NULL)` / `osem_post(0,1)` → **expect** `3` (ESRCH),
   `0x16` (EINVAL for n=0), `0x16`.
7. Cross‑process (only outside WebContent, e.g. two harness processes): P_A creates
   `"gbrk_xproc"`, P_B (same uid) opens it and posts; a privileged creator would demonstrate
   the §3.3 boundary. Also try `osem_create("gbrk_xproc", ...)` from a *second* uid‑1 process
   while the first holds it → EEXIST proves the namespace is kernel‑global, not per‑process.

**Positive:** step 4 returning 0 with the value written back proves the object is shared
across handles; step 7's success proves the namespace is not scoped by appid/uid.
`ETIMEDOUT` (`0x3c`) from step 4 with `tv` updated would prove the msleep interlock path is
exercised (timeout is the only safe way to hit it without a waker).

### P3 — wait/delete gate map (663/664/662) — prerequisite for any wait‑based race

The delete gate is the most useful thing to nail down empirically before any UAF attempt:

| step | call | expected |
|---|---|---|
| 1 | submit READ (cmd=1, valid fd, mode=1) → `H` | `0` |
| 2 | `delete(H,1,&st)` while queued | `0x80020010` (state/completed) |
| 3 | `wait(&H,1,&st,1,NULL)` | blocks; with a completed request returns `0` and `st[0]` state |
| 4 | `cancel(&H,1,&st)` | may return `1` (cancel refused; see probe134) |
| 5 | `poll(&H,1,&st)` | `0`, `st[0]` = state; **sets `completed`** |
| 6 | `delete(H,1,&st)` | `0` (freed) |
| 7 | repeat 1 six more times with the same `H` pattern | handles step through `gen` `0→1→…→7` (already measured) |

New measurements this adds: (a) whether a **blocking** `aio_multi_wait` returns cleanly
(the msleep path, §3.6) — `tv=20000` on a request that never completes must yield `0x3c`
`ETIMEDOUT`; (b) `delete` return code when `hdr->+0x50 != 0` (a live waiter) — feed a
mode‑1 wait from a sibling thread and delete the same id; expect `0x80020010` from
`805b86bc`; (c) `wait` with `mode=0,n=2` → `0x16` (`805b8cf8`), `mode=3` → `0x16`
(`805b8ca0`), `n=0`/`n=0x81` → `0x16`, id with `sub=0x80` → `0x80020003`.

---

## 6. What is closed vs unknown

**Closed (static, and in most cases consistent with earlier work):**
* 661/665/668 are `syscall(0)` stubs. 670 validates every field and checks its `copyin`.
* `aio_multi_poll`, `aio_multi_cancel`, `aio_multi_wait` hold the id‑entry `sx` shared for the
  whole call (wait across the sleep), so delete's exclusive re‑lookup cannot overtake a live
  user; the waiter list is always manipulated under the reqhdr mutex.
* delete/close on the *wrong* handle kind (`busy` bit) is rejected; every error path releases
  the shared lock exactly once and never drops a reference twice.
* osem objects are refcounted under the registry lock, unpublish‑before‑free, drain‑before‑free;
  process exit decrements/removes the creator entry; waiters are drained before free.
* the osem/evf/namedobj/in‑scope copies are fixed size and bounded (`0x20`, `4`, `0x10`,
  `0x18·count`, `0x3c`); no attacker‑controlled length.
* 727's descriptor index is bounded three ways (unsigned `<0x80`, `<count`, `<hdr->n`).

**Unknown / not proven:**
* whether the 3‑bit handle ABA can be held long enough for delete (needs `sx` writer barging;
  hardware probes so far say no).
* whether the `aio_submit_cmd` cleanup can be reached with a freed entry (all paths I can
  construct still hold `remaining>0`; the exit teardown does not free type 0x160).
* the real behaviour of the aiod's completion list vs `hdr->completed` (the Relapse‑class
  question): I did not decompile the kernel AIO worker (`805b6ec5`/`805b7739` region) far
  enough to prove that the aiod never touches a `qe` after setting `state=3`. That is the one
  place where a *new* UAF could still hide, and it is in the worker, not in the syscall
  handlers.
* 671–676 and 700–734 were not inspected (out of family).

## 7. Address appendix

```
shims / stubs
805b81d0 delete shim   805b8ac0 wait shim   805b98d0 poll shim   805b9f60 cancel shim
805ba950 submit_cmd shim   805b81b0/805b81c0/805b9f50 = syscall(0)
idt
805a1e00 create   805a2020 id_alloc   805a2520 install(busy0)   805a2540 install(busy1)
805a2560 busy     805a2570 id_free     805a25f0 release          805a2620 lookup_shared
805a2830 lookup_index   805a29e0 lookup_exclusive   805a3250 exit teardown
delete
805b8464 loop start 805b84a8 sub<0x80  805b8538 sub<count  805b865a state{3,4}
805b868a completed  805b86bc no waiters  805b8733/805b873d recheck  805b874b shared unlock
805b8760 exclusive lookup  805b8783 qe[sub] (no identity check)  805b8792 qe==NULL -> 805b89cc
805b87e2 count==1 branch   805b88a0 live!=1 branch   805b89c7 id_free
submit_cmd
805baab5 id_alloc  805baece id_install  805baf4a copyout  805baf81 submit(805bc3b0)
805bafc1 id_lookup_exclusive  805bafd3 id_free(stale)  805bafeb / 805bb11d NULL deref
805bc785 mode 3 -> EINVAL  805bc360 copyout wrapper  805bc3b0 engine submit
poll/wait
805b9e36 poll sets hdr->completed   805b9efd copyout n*4
805b951f / 805b95e2 msleep(chan, ctx, pri, wmesg, timo)   805b8e8c mtx_init(&ctx->mtx_lock)
805ba5fc waker mtx_lock(node->ctx+0x18)   805ba5c4 wakeup(node->chan)
debug
805bb640 726  805bb980 727  80744ac0 pget(pid,flags,&proc)  804b2c60 p_cansee
osem
80e3e930 create  80e3eb80 delete  80e3f030 open  80e3f190 close  80e3ece0 wait
80e3ee00 trywait 80e3eee0 post   80e3ef70 cancel
80e3deb0 init    80e3df10 wait core   80e3e3b0 post core   80e3e530 cancel core
80e3e6e0 drain   80e3e860 exit cleanup
80ba2aa0 reg lock  80ba2ac0 reg unlock  80ba2af0 register  80ba3000 lookup(locked)
80ba2c90 unregister(locked)  80ba2e60 exit unregister
```
