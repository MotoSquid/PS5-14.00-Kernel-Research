# Subagent report — why a freed EVFILT `-15` hook is not handed to a later same-size `malloc`

Status: **read-only static audit.** No hardware run, no commit, no upload.
Target: PS5 retail 14.00, `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`; `file_off = VA - 0xffffffff80200000` for both the
text and the RW/BSS image; RW base `0xffffffff81c95000`).

Tags: **PROVEN** = re-derived from the dump bytes / instruction semantics here.
**INFERRED** = follows from the code but needs a run. **HYPOTHESIS** = plausible,
not established.

Inputs cross-checked: `research/subagent_evfilt_aio_reclaim.md`,
`research/subagent_evfilt_dump_probe.md`,
`research/subagent_evfilt_single_kevent.md`,
`research/subagent_evfilt_reclaim_discrepancy.md`,
`research/hardware_results.md` (probe530–548, runs 1533–1555),
`document/en/ps5/src/poc/payload.probe548.js`.

---

## 0. Short verdict

1. **The hook's free never goes directly to the zone free list or to the
   per-CPU allocation bucket.** `free 0x80e31770` → `uma_zfree_arg 0x80644ab0`
   → insert helper `0x80645840` appends the 0x68 chunk to the **calling CPU's
   Sony per-CPU freelist `cache[0]`** at
   `zone + 0x180 + cpu*0x40 + 0x00`. This object is a Sony extension, not the
   stock `uma_bucket`: header `{u16 cap @0, u16 count @2, u16 low @4}`, item
   array at `+0x10`. For the 126/128-byte class the selected entry is
   **`24 Freelist`, capacity 23, low water 17** (PROVEN).
2. A chunk in `cache[0]` is **invisible to `uma_zalloc` while `cache[0].count
   < 17`**, even on the same CPU. It becomes visible only when (a) a *later
   free* finds `cache[0].count == 23` and **dumps up to 7 random entries**
   (exactly 7 when `cache[1]` has room) into `cache[1]` (the stock
   `uma_bucket`, normally 125 entries for this class, popped LIFO by malloc),
   or (b) `cache[1]` is empty **and** `cache[0].count >= 17`, in which case
   malloc pops one random `cache[0]` entry, or (c) the whole full `cache[1]`
   is stranded onto the zone-global list at `zone+0x60` and another CPU's
   zalloc slow path picks it up (PROVEN).
3. **The per-CPU 48-free/serial model is not consistent with the observed
   miss.** From any plausible starting count, 48 frees on *one* CPU produce
   at least 4 dumps and promote at least 28 chunks out of `cache[0]` (into
   `cache[1]`, or to the zone-global list if `cache[1]` fills); 200 binds on
   that CPU would then pop them. So the bucket thresholds alone cannot
   explain "no write". The remaining allocator-consistent explanation is
   **CPU split**: the 48 frees and/or the bind mallocs did not all execute on
   the same CPU. The process may run on five CPUs
   (`{9,11,13,14,15}`, `cpuset_getaffinity`, hardware-proven) and
   `cpuset_setaffinity` does not stick (probe117), so this cannot be pinned
   from WebContent. The delete batch contains several sleep-capable blocking
   points (kqueue mutex unlock/relock per knote, the global timer-wheel mutex
   in `sony_timer_cancel`, and the `"kq hrt"` log between cancel and free), so
   the 48 frees are not one atomic per-CPU batch (PROVEN locations; sleeping
   is INFERRED).
4. **Consequence for exploitability:** a *controlled* reclaim (bind(120),
   `IP_MSFILTER` 128-byte list, AIO descriptor array) is always a *separate
   syscall* from the `EV_DELETE`. There is no same-syscall 120-byte
   user-content allocation after a hook free, so the free→content-malloc pair
   can never be pinned to one CPU. A deterministic controlled reclaim of the
   `-15` hook from WebContent is therefore **not achievable with the current
   carriers**; only a probabilistic same-CPU race is, and the per-CPU
   low-water quarantine (17) makes small per-CPU batches permanently
   invisible. The concrete, testable variants are in §7.

---

## 1. Zone identity (re-confirmed, PROVEN)

`malloc 0x80e314c0` picks the zone by **size class only**:

```
80e31582  lea   rax,[rip+0x31d9ed7]   ; 0xffffffff8400b460, size -> class byte (BSS, built at boot)
80e31592  movzx r14d,byte [r14+rax]   ; r14 = request size, class
80e315a8  lea   rdx,[rip+0x200ade1]   ; 0xffffffff82e3c390, class descriptor table (stride 0x30)
80e31589  mov   rbx,[r15+0x18]        ; malloc_type->ks_handle
80e315ce  movzx eax,byte [rbx+8]      ; slot index; malloc_type_init writes 0 here (0x80e31a62)
80e315c3  shl   ecx,4                 ; class*0x30 (ecx = 3*class)
80e315d8  add   rsi,rcx
80e315e1  mov   rbx,[rsi+rax*8]       ; zone = class_table[class].slot[0]
80e315ea  call  0xffffffff80644270   ; uma_zalloc_arg(zone, 0, flags)
```

Class table:

| class | descriptor | size field `+0` | zone name | zone slot (`+0x20`) |
|---|---|---|---|---|
| 0 | `0x82e3c390` | 0x0e (14) | `"16"` | `0x82e3c3b0` |
| 1 | `0x82e3c3c0` | 0x1e (30) | `"32"` | `0x82e3c3e0` |
| 2 | `0x82e3c3f0` | 0x3e (62) | `"64"` | `0x82e3c410` |
| **3** | **`0x82e3c420`** | **0x7e (126)** | **`"128"`** | **`0x82e3c440`** |
| 4 | `0x82e3c450` | 0xfe (254) | `"256"` | `0x82e3c470` |

`0x80e32475` passes the class descriptor's `+0` field as the `uma_zcreate`
size, so the class-3 zone (`"128"`) is created with `uz_size = 0x7e` (126).
Even if `uma_zcreate` rounds that to 0x80, the freelist selection is
unchanged: both 126 and 128 are `<= 0x80` and select the same `24 Freelist`.
Both the hook (`malloc(0x68)` = 104) and `bind(120)` are in `63..126`, i.e.
class 3. `bind(128)` would be class 4 and wrong. (PROVEN)

`malloc_type_init 0x80e31a30`:

```
80e31a52  call uma_zalloc(stats zone)
80e31a5e  mov  [rbx+0x18],rax   ; type->ks_handle
80e31a62  mov  byte [rax+8],0   ; slot = 0
```

A full-image scan finds no other writer of `ks_handle+8`. Both `kqueue` and
`soname` therefore select the same class-3 slot `0x82e3c440`. (PROVEN)

> The hook's `free` does not even use the type: it resolves the zone from the
> slab (`free` wrapper below), so a wrong-type free cannot re-zone the chunk.
> The type is used only for the per-type statistics block at the end of the
> wrapper.

---

## 2. The exact free path

### 2.1 `free 0x80e31770`

```
80e31770  test rdi,rdi ; je 0x80e317e3              ; free(NULL) no-op
80e31789  call 0xffffffff80aecce0                   ; VA -> PA (pmap_kextract)
80e31791  call 0xffffffff8081d9a0                   ; PA -> vm_page
80e31799  movzx r12d,byte [rax+0x6b]                ; page flag byte
80e3179e  and  r14,~0x3fff                          ; page base
80e317a8  call 0xffffffff80aecce0
80e317b0  call 0xffffffff80db1010                   ; page -> slab
80e317b5  mov  rdi,[rax+8]                          ; slab
80e317b9  test rdi,rdi ; je 0x80e3187a              ; not malloced -> panic
80e317c2  test byte [rdi+0x4a],0x20                  ; UMA_SLAB_MALLOC (large alloc)?
80e317c6  jne  0x80e317f2                            ; yes -> 0x80646b10 large free
80e317c8  mov  rax,[rdi]                             ; slab->us_keg
80e317cb  mov  rsi,r15                               ; item
80e317ce  mov  rdx,rbx                               ; malloc_type (stats only)
80e317d1  mov  rdi,[rax+0x50]                        ; keg->uk_zone == class-3 zone
80e317d5  mov  r14d,[rax+0x80]                       ; slab item size
80e317dc  call 0xffffffff80644ab0                    ; uma_zfree_arg(zone,item,type)
```

The 0x68 hook is a normal slab chunk (`[slab+0x4a] & 0x20 == 0`), so the
large-alloc `0x80646b10` path is not taken. (PROVEN)

### 2.2 `uma_zfree_arg 0x80644ab0` — per-CPU fast path

```
80644ad8  r14 = [zone+0x98]                 ; optional per-zone release/free hook
80644ae8  test r14,r14 ; je 0x80644b15
80644af4..80644b12  CFI-check r14 against 13 pointers at 0xffffffff80e26580, then
                    call r14(item, zone->uz_size, udata)
80644b15  test byte [zone+0xcb],0x40         ; Sony flag bit 30; 0 for the malloc zone
80644b29  jne  0x80645551                    ; else -> release path
80644b2f  call 0xffffffff808ad800            ; critical_enter
80644b34  mov  eax,dword [gs:0x34]           ; *** current CPU ***
80644b40  movsxd rbx,eax
80644b4b  shl  rbx,6                         ; cpu * 0x40
80644b4f  mov  rdi,[zone+rbx+0x180]          ; cache[0]  (Sony freelist)
80644b57  mov  rsi,[zone+rbx+0x188]          ; cache[1]  (stock uma_bucket)
80644b5f  mov  rdx,item
80644b62  mov  rcx,udata
80644b65  call 0xffffffff80645840            ; insert(cache0,cache1,item,udata)
80644b6a  test eax,eax
80644b6c  je   0x806455f0                    ; inserted -> fast return
80644b72  ...                                ; non-zero -> slow path (§2.6)
```

Fast return `0x806455f0`:

```
806455f0  lea rbx,[zone+rbx+0x180]
806455f8  cmp byte [zone+0x126],0            ; debug/verify flag
80645600  je  0x8064567c
80645602..80645676  item-pointer "belongs to slab" check (hash), else 0x806457eb
8064567c  inc qword [cache+0x18]              ; per-CPU free counter
80645680..8064568e  stack-cookie check
80645694..806456a2  return via critical_exit
```

So the **fast free is a single per-CPU append**; it does not touch
`zone->uz_buckets`, the slab, or any global structure. (PROVEN)

### 2.3 The insert helper `0x80645840`

Call contract: `rdi = cache[0]`, `rsi = cache[1]`, `rdx = item`, `rcx = udata`.
Return: `0` = inserted, `5` = cache0 full *and* cache1 full/NULL,
`6` = cache0 NULL.

```
80645840  mov eax,6 ; test rdi,rdi ; je ret
8064585c  movzx r8d,word [rdi+2]        ; cache0->count
80645864  cmp   r8w,word [rdi]          ; count == capacity ?
80645868  jne   0x806459a3              ; not full -> append
8064586e  test  rsi,rsi ; je ret(5)     ; full but no alloc bucket -> 5
8064587c  movzx edx,word [rsi+0x10]     ; cache1->count
80645880  cmp   dx,word [rsi+0x12]      ; cache1 full ?
80645884  jge   ret(5)
; ---- dump loop -------------------------------------------------------------
806458a0  movzx r8d,word [rdi+2]        ; cache0->count
806458a5  test  r8w,r8w ; je stop
806458af  cmp   r8w,word [rdi+4]        ; count < low water ?
806458b4  jb    stop                    ; yes -> stop
806458ba  mov   eax,dword [gs:0x34]     ; CPU for the PRNG
806458c4  imul  rax,rax,0x3d
806458c8  lea   r12,[0xffffffff8373a950+rax]   ; per-CPU 20-byte permutation state
...
80645902..8064591e  state = (state+1) % 20  (0xccd reciprocal magic)
80645924  movzx r8d,word [rdi+2]        ; count (changes if cache1 filled)
80645929  movzx eax,byte [r12+state+0x29]      ; perm[state]
8064592f  div   r8w                     ; index = perm[state] % count
8064593a  mov   rdx,[rdi+rax*8+0x10]    ; moved item = entries[index]
8064595d  mov   r9,[rdi+count*8+8]      ; parallel array / last item slot
80645962  mov   [rdi+rax*8+0x10],r9     ; entries[index] = last  (swap-with-last)
80645967  mov   word [rdi+2],count-1
80645976  mov   [rsi+alloc_cnt*8+0x18],rdx  ; append moved item to cache1
80645984  cmp   alloc_cnt,word [rsi+0x12]   ; cache1 full ?
80645988  jl    loop
; ---------------------------------------------------------------------------
8064599d  cmp   r8w,word [rdi]          ; cache0 still full ?
806459a1  je    ret(5)                  ; yes -> caller must take the slow path
806459a3  ; append path
806459be  lea   eax,[r8+1]
806459c2  mov   [rdi+r8*8+0x10],rcx     ; entries[count] = item
806459c7  mov   word [rdi+2],ax
806459cb  xor   eax,eax
806459cd  ret
```

Key consequences (PROVEN):

* A free **always** goes to `cache[0]`; it never goes straight to `cache[1]`
  or to the zone.
* The dump trigger is a free that *finds* `cache[0].count == capacity`.
  The triggering free itself is appended **after** the dump and is never in
  that dump.
* The dump moves items until `count < low water`, i.e. exactly
  `capacity - low + 1` per trigger (7 for 23/17), or fewer if `cache[1]`
  fills first.
* The dump order is a per-CPU pseudo-random swap sequence, not FIFO/LIFO:
  state byte at `0x8373a950 + cpu*0x3d`, 20-byte permutation at `+0x29`,
  `index = perm[state] % count`, `state = (state+1) % 20`. The permutation is
  lazily built by `0x80e0c4f0` (Fisher–Yates). This is a Sony addition; stock
  11.4 has no per-CPU random dump.
* `cache[0].count` is a `u16` at `+2`; the header's capacity/low are read at
  *run time* from the object, so the thresholds are those of the installed
  object, not of a constant table.

### 2.4 Where the 23/17 freelist comes from (PROVEN)

`uma_zfree` slow path, `0x80644d06`:

```
80644d06  rax = zone
80644d0a  r14 = 0xffffffff81d01f50            ; Sony "N Freelist" table
80644d11  eax = [zone+0xcc]                   ; uz_size (0x7e = 126 for class 3)
80644d20  ecx = [r14+0x14]                    ; entry.limit
80644d24  r14 += 0x18
80644d28  test ecx,ecx ; je exit              ; limit 0 = end
80644d2c  cmp eax,ecx ; jbe 0x80644d20        ; while size <= limit, continue
80644d30  ...
80644d52  cmp word [r14-8],0                  ; previous entry cap == 0 ?
80644d5b  cmove rbx,-0x18                     ; fall back one entry
80644d5f  rdi = [rbx+r14-0x18]                ; zone to allocate the freelist from
80644d64  r13d = word [rbx+r14-8]             ; capacity
80644d6a  r12d = word [rbx+r14-6]             ; low water
80644d70  call 0x80644270                     ; uma_zalloc(bucket zone, ...)
80644d88  mov word [rax+0],r13w               ; cap
80644d8c  mov word [rax+4],r12w               ; low
80644d91  mov word [rax+2],0                  ; count
```

Table bytes (`0xffffffff81d01f50`, stride 0x18, `{u64 zone@0, char* name@8,
u16 cap@0x10, u16 low@0x12, u32 limit@0x14}`):

```
81d01f50: 00000000 00000000  7d da 4f 81 ff ff ff ff   ; name "4 Freelist"
81d01f60: 0400 0300  00200000                          ; cap 4  low 3  limit 0x2000
81d01f68: ...        c5 c6 53 81 ...                    ; "8 Freelist"
81d01f78: 0800 0600  00080000                          ; cap 8  low 6  limit 0x800
81d01f80: ...        b1 85 50 81 ...                    ; "16 Freelist"
81d01f90: 0f00 0b00  80000000                          ; cap 15 low 11 limit 0x80
81d01f98: ...        47 d0 51 81 ...                    ; "24 Freelist"
81d01fa8: 1700 1100  00000000                          ; cap 23 low 17 limit 0
```

With `uz_size = 0x7e`, the loop continues through limits `0x2000, 0x800,
0x80` (126 <= 128) and exits at the zero-limit entry, so the selected object
is **`24 Freelist`, capacity 23, low water 17**. (PROVEN)

Consequence: **dump size = 23 - 17 + 1 = 7**.

### 2.5 What the per-CPU cache actually contains (PROVEN)

```
zone+0x180 + cpu*0x40  (cpu = gs:[0x34], stride 0x40)
  +0x00  cache[0]   Sony freelist            {u16 cap, u16 count, u16 low, ...,
                                              void *parallel@+8, void *entries@+0x10}
  +0x08  cache[1]   stock uma_bucket         {int16 count@+0x10, int16 max@+0x12,
                                              void *entries@+0x18}
  +0x10  u64 alloc counter  ->  lock add zone+0x100
  +0x18  u64 free counter   ->  lock add zone+0x110
```

The counters at `+0x10/+0x18` are **statistics only** (they are zeroed into the
zone totals on the slow path at `0x80644c13..0x80644c3a`); they are not
thresholds.

### 2.6 Free slow path — the only way a chunk leaves the CPU

Entered only when `insert` returns non-zero (`0x80644b72`):

```
80644b90  critical_enter
80644bf8  eax = gs:[0x34] ; rax <<= 6
80644c0a  r12 = [zone+0x180+cpu*0x40]      ; reload cache0
80644c0e  r15 = [zone+0x188+cpu*0x40]      ; reload cache1
80644c13  lock add [zone+0x100], [cache+0x10] ; drain stats
80644c24  lock add [zone+0x110], [cache+0x18]
80644c31/3a  [cache+0x10] = 0 ; [cache+0x18] = 0
80644c4b  call 0x80645840                  ; retry insert
80644c58  je   0x806456a7                  ; success -> fast return path
80644c5e  test r12,r12 / test r15,r15      ; both caches non-NULL ?
80644c71  rax = &zone->uz_buckets          ; zone+0x60
80644c75  [cache+0x08] = 0                 ; detach cache1 from the CPU
80644c7d  rax = [zone+0x60]
80644c80  [r15] = rax                      ; cache1->next = list head
80644c8c  [zone+0x60] = r15                ; push the FULL cache1 onto the global list
80644c93  [r15+8] = &zone->uz_buckets
80644c97  critical_exit
...
80644d06  build a fresh cache[0] (23/17) and a fresh cache[1] (§2.4)
80645318  cmp qword [zone+cpu*0x40+0],0   ; cache0 slot empty?
8064531d  je  0x80645510                  ; yes -> install the new cache0
80645352..80645387  no: free the just-allocated cache0 object back to its zone
806453bf..8064543f  build the new cache1 (ub_entries from the N Bucket ladder)
8064545c  cmp qword [zone+cpu*0x40+8],0   ; cache1 slot empty?
80645523  install the new cache1
80645535  retry insert
```

The existing full `cache[0]` is **not** discarded: if the slot is non-NULL the
new freelist is freed (`0x8064537e`) and the retry (`0x806454f5`) dumps the
old cache0 into the new `cache[1]`. So the slow path cannot "lose" a batch of
victims either; it only re-shuffles them through the same CPU's caches.
(PROVEN from `0x80645318..0x806454fc`.)

So **a partial `cache[1]` is never moved across CPUs**. The only cross-CPU
transfer on the free side is a **full** `cache[1]` (up to its `max`) pushed
onto `zone->uz_buckets` when `insert` fails twice (cache0 full **and** cache1
full). If cache0 is full but cache1 is NULL, the slow path builds both and
retries; the full cache0 is preserved and the retry dumps into the new
cache1. (PROVEN)

The `0x80645551` release path (zone flag bit 30, or the slow path's
`0x10000`/global-flag checks, or a bucket-allocation failure) calls
`zone->uz_release` (`[zone+0xb8]`, arg `[zone+0xc0]`) with the item and
`cnt=1`; that would put the chunk on the keg/slab free list and make it
globally visible. The malloc zones do not have that flag (`uma_zcreate` flags
for class 3 are `0x80010`; `0x80010 & 0x40000000 == 0`), so it is not taken.
(PROVEN for the flag value; the exact Sony flag name is INFERRED.)

---

## 3. `uma_zalloc 0x80644270` — when does a freed chunk come back?

```
806442a8  eax = gs:[0x34] ; rax <<= 6
806442ce  r14 = zone + rax + 0x180
8064430b  r12 = [r14]              ; cache[0]
8064430e  rax = [r14+8]            ; cache[1]
80644312  test rax,rax ; je 0x80644337
80644317  ecx = word [rax+0x10]    ; cache1 count
8064431b  cmp cx,0 ; jle 0x80644337
80644320  dec ecx ; [rax+0x10]=cx
80644329  r13 = [rax+rcx*8+0x18]   ; *** LIFO pop from cache1 ***
8064432e  test r13,r13 ; jne return
80644337  test r12,r12 ; je 0x80644410        ; no cache0 -> slow
80644340  eax = word [r12+2]       ; cache0 count
80644346  test ax,ax ; je 0x80644410
8064434f  cmp ax,word [r12+4]      ; count >= low water (17) ?
80644355  jb  0x80644410           ; *** below low water -> cache0 ignored ***
8064435b..806443f4  random pop from cache0:
   state/perm at 0x8373a950+cpu*0x3d, index = perm[state] % count,
   swap-with-last, count--
806443fa  test r13,r13 ; jne return
80644410  slow path:
80644410  r12 = [r14+8] ; [r14+8] = 0     ; detach cache1
8064441c  critical_exit
80644421  if r12 != NULL: uma_zfree(bucket zone, r12)  ; free the empty bucket object
8064447e  if zone has special flags -> 0x806449b6
80644529  rax = &zone->uz_buckets (zone+0x60)
8064452d  r12 = [zone+0x60]
80644530  if r12 == NULL -> slab refill (0x8064455f)
80644535..80644554  unlink the head bucket from zone+0x60
806442e4  [cache+8] = r12                  ; install it as cache1
806442f8  lock zone, then fill/pop it
8064455f  slab refill:
80644564..80644578  uz_bucket_size++ (word at zone+0x120, max 0xfc)
806445c4..8064461c  pick the first "N Bucket" entry with cap >= uz_bucket_size
8064462d..80644682  allocate a bucket object from that entry's zone, set
                     ub_entries = entry.cap, ub_cnt = 0, then zone_import()
80644804  return item
```

Answers to the precise questions:

* **`cache[1]` empty ⇒ random pop from `cache[0]` *or* refill?** Both, in
  this order: the fast path tries the `cache[0]` random pop **only if
  `cache[0].count >= 17`**; if the count is 0..16 it goes to the slow path
  and refills `cache[1]` from `zone->uz_buckets` (or a fresh slab import),
  leaving `cache[0]` untouched (PROVEN).
* **Exact visibility conditions on the same CPU:** a chunk in `cache[0]` is
  returned by a later `uma_zalloc` iff
  (a) a dump moved it into `cache[1]` (then LIFO), or
  (b) it is still in `cache[0]` and `cache[0].count >= 17` at the moment
  malloc finds `cache[1]` empty (random `1/count` per pop, at most
  `count-16` pops before the count drops below the low water).
* **Cross-CPU:** never on the fast path. The only routes are (i) a full
  `cache[1]` stranded to `zone+0x60` by the free slow path, then pulled by
  another CPU's zalloc slow path; (ii) a zone drain / `uma_reclaim` (VM low
  memory), which walks and frees the per-CPU caches; nothing in the normal
  syscall path does this. CPU idle does not drain the caches (no idle hook
  was found). (PROVEN for the fast/slow paths; INFERRED for the reclaim
  trigger.)

### 3.1 Bucket capacities for the 126/128 class

* free side `cache[0]`: **23 entries, low water 17** (Sony `24 Freelist`);
  dump = 7.
* alloc side `cache[1]`: `ub_entries` is chosen from the **"N Bucket" ladder**
  at `0xffffffff81d01bb0`, not fixed:

```
entry  cap  size-limit
 0      1    0x1000     "4 Bucket"
 1      3    0x0c00
 2      5    0x0800
 3      9    0x0600
 4     13    0x0400
 5     29    0x0200
 6     61    0x0100
 7    125    0x0080     "128 Bucket"   <-- the entry named for this class
 8    253    0x0040
```

  `0x806445c4` (zalloc) and `0x806453bf` (zfree slow path) scan capacities
  (`0x806445f0` / `0x806453f0 cmp eax,[zone+0x120]`) and pick the first
  `cap >= zone->uz_bucket_size`; `zone->uz_bucket_size` starts at 1 and is
  incremented at `0x80644569` (capped at `0xfc`, so the last value is 253)
  each time a per-CPU alloc bucket is replaced. So early in a process's life
  `cache[1]` is 1/3/5 entries; under sustained bind churn it grows through
  29/61/125 and can reach 253. **For modelling the dumps, assume 125** (the
  `128 Bucket` entry); the exact installed `ub_entries` is dynamic.
  (PROVEN for the ladder and selection; the current value is INFERRED.)

* The **PRNG** used for both the dump and the `cache[0]` pop lives at
  `0xffffffff8373a950 + cpu*0x3d`; `+0` = state (0..19), `+0x29..+0x3c` =
  20-byte permutation. It is rot/seeded per CPU; the order is not
  controllable from userland.

---

## 4. What 48 victim frees actually do (same CPU)

Let `c` be `cache[0].count` when the victim frees begin. Dumps trigger on the
free that finds `count == 23`; each dump moves 7. (PROVEN arithmetic from
§2.3; the starting `c` is INFERRED from prior zone activity.)

| start `c` | dumps in 48 frees | chunks promoted out of `cache[0]` | `cache[0]` after |
|---|---|---|---|
| 0 | frees 24, 31, 38, 45 | 28 | 20 |
| 17 (equilibrium) | frees 7, 14, 21, 28, 35, 42 | 42 | 23 |
| 20 | frees 4, 11, 18, 25, 32, 39, 46 | 49 | 19 |
| 23 (full) | frees 1, 8, 15, 22, 29, 36, 43 | 49 | 22 |

**On one CPU, 48 frees always produce at least 4 dumps and promote at least
28 chunks out of `cache[0]`** (7 per dump into `cache[1]`; if `cache[1]` is
small/full the free slow path strands it to `zone+0x60`, which is even more
visible). A subsequent bind loop pops `cache[1]` LIFO; the
first 28 binds take those chunks (all victims or a victim-heavy mix), and the
binds' own frees keep `cache[0]` cycling so more victims follow. So the
per-CPU quarantine **cannot** hide a 48-free batch that ran on the same CPU
as the binds. This is the central negative result of this audit.

Corollary: because each bind(120) **also frees** its chunk into the same
`cache[0]`, a bind loop on the same CPU as even *one* victim would fill
`cache[0]` to 23 within ~23 binds and force a dump containing that victim;
200 binds give many such cycles. Therefore "zero reclaim in 200 binds" is
only consistent with **zero victims in the bind CPU's `cache[0]`** (or with
the stale tasks not being queued — see §10).

### 4.1 How many same-CPU operations for a *specific* hook

A dump selects each of the `count` (`<=23`) entries with probability
`7/23 = 0.304` when `count == 23` (slightly higher when `count < 23` because
`div count` and the loop stops at low water). If the hook is still in the
pool, the probability it survives `n` dumps is `(16/23)^n`:

| dumps `n` | P(a specific victim moved) |
|---|---|
| 1 | 30% |
| 2 | 51% |
| 4 | 77% |
| 8 | 95% |
| 12 | 98.8% |
| 16 | 99.7% |

Each dump needs `23 - count + 1` frees once the pool is at equilibrium, i.e.
**7 frees per dump**; from an empty `cache[0]` the first dump is the 24th
free. So:

* **to promote *some* victim into `cache[1]`:** free **24** zone-128 chunks
  on the CPU. If all 23 entries in `cache[0]` are victims, the first dump's
  7 are all victims. The next `bind(120)` on that CPU pops one of the 7 with
  certainty.
* **to promote a *specific* victim:** accumulate **~8 dumps ≈ 56–60 frees**
  after it (95%), or **~16 dumps ≈ 115 frees** (99.7%). The alternative is
  the `cache[0]` random pop: a malloc that finds `cache[1]` empty at
  `count >= 17` draws one of `count`; after a dump the pool is 17, giving
  exactly 1 draw before it drops to 16; a full pool (23) gives up to 7 draws.
  Repeating the fill/dump cycle is what the bind loop does.
* **allocations:** `cache[1]` is popped LIFO, one per malloc; 7–125
  allocations drain a full bucket. The `cache[0]` path needs the count
  `>= 17` at the moment `cache[1]` is empty.

None of these counts is the blocker for a same-CPU 48-free batch. They are
the blocker for a *single* free or a *small per-CPU residue* — which is what
a migrated batch leaves behind.

---

## 5. The per-CPU split in the delete path

### 5.1 No way to pin (PROVEN on hardware)

* `cpuset_getaffinity` works and reports the allowed mask
  **`{9, 11, 13, 14, 15}`** (probe113). The process is not single-CPU.
* `cpuset_setaffinity` returns 0 but the read-back mask never changes
  (probe117). `rtprio` is `EINVAL`. There is no supported pin.

So a syscall-to-syscall migration is always possible, and nothing in the
WebContent sandbox can prevent it.

### 5.2 The free is synchronous, but the *batch* is not one CPU

`EV_DELETE` → `kqueue_register` (found knote) → `0x8051af92`:

```
8051af92  or eax,0x10                     ; kn_status |= KN_INFLUX
8051afa1  [knote+0x50] = eax
8051afa5  call 0x806cf8a0                 ; mtx_unlock(kq->kq_lock)
8051afaa  test byte [knote+0x50],8        ; already KN_DETACHED?
8051afb7  jne  skip_detach
8051afb9  rax = [knote+0x68]              ; kn_fop
8051afbd  rbx = [rax+0x10]                ; f_detach
8051afde  call rbx                        ; = 0x8051f8c0 for EVFILT -15
8051afe7  call 0x8051c940                 ; knote_drop (knote zone 256)
```

`-15` `f_detach 0x8051f8c0`:

```
8051f8ce  rdi = [knote+0x28]              ; kn_kq
8051f8d8  rbx = [knote+0x70]              ; kn_hook = the 0x68 malloc
8051f8dc..e0  lock(kq+0x18)               ; mtx_lock again
8051f8e8  call 0x80cece10                 ; sony_timer_cancel(hook)
8051f8ed  test eax,eax
8051f8ef  je   0x8051f916                 ; 0 => no log
8051f8f1..911  log 0x80e2ebe0(..., fmt=0xffffffff8153b3d8 "kq hrt", ...)
8051f916  or byte [knote+0x50],8          ; KN_DETACHED
8051f929  call 0x806cf8a0                 ; mtx_unlock(kq+0x18)
8051f940  jmp  0x80e31770                 ; free(hook, "kqueue")
```

`sony_timer_cancel 0x80cece10` takes the **global timer-wheel mutex**
(`0x80cece3d call 0xffffffff806cfa90`) and returns `-1` iff the pre-cancel
state had bit 3 set (`0x80cecf6a shl 1c; sar 1f`); the timer fire path sets
bit 3 (`0x80ced1f5 or byte [hook+0x40],8`, from the prior audit). Therefore **every delete of an
already-fired victim takes the `"kq hrt"` log path** (0x8051f911), i.e. 48
logging calls inside the changelist. (PROVEN for the calls and the return
semantics; the log's ability to block is INFERRED.)

The `"kq hrt"` logger `0x80e2ebe0` is a varargs log function that itself
takes mutexes (`0x806cf300` / `0x806cf8a0` / `0x806cfa90` appear in its body);
those are the same sleep-capable mutex primitives used for the kq and timer
locks (`0x806cf300` has a `lock cmpxchg` fast path and a slow path at
`0x806cf3f0`; `0x806cf8a0` is the matching unlock). If the console/log or the
timer wheel is contended, the delete thread can sleep and resume on a
different CPU. (PROVEN for the lock calls; INFERRED for the migration.)

Additionally, `kqueue_close 0x8051d5c0` shows the same pattern per knote:
unlock kq (`0x8051d825`), `f_detach` (`0x8051d854`), `knote_drop`
(`0x8051d861`), relock kq (`0x8051d86f`) — i.e. 3–4 mutex round-trips per
victim on top of the global timer lock and the log.

Net: the 48 victim frees are a sequence of individually-synchronous frees
with several blocking points between them. They can end up **spread over
several CPUs**, and even a single migration in the middle of the batch leaves
each CPU with only a fraction (<23) of the victims. The frees that landed on
the final CPU before the bind loop may be fewer than 17, in which case they
are invisible to malloc and the 200 binds cannot see them.

### 5.3 Why the binds cannot rescue a split

If the bind loop runs on CPU `B` and **no** victim was freed on `B`:
`cache[0]` on `B` contains only bind chunks (and older unrelated chunks); the
bind frees fill it, dumps move only those, and the victims remain in
`cache[0]` on CPUs `A`/`C`/… — invisible to `B` forever (no cross-CPU fast
path; a partial `cache[0]`/`cache[1]` is never stranded). This exactly matches
"the free and the bind malloc do not meet in the same per-CPU bucket."

If **one or more** victims were freed on `B`, the bind loop's own frees would
force a dump within ~23 binds and the victim would be recycled with high
probability (§4 corollary). So the observation "no write with 200 binds"
implies, under the allocator model, that the bind CPU received **zero** of the
48 frees — a migration in the window between the last free and the first bind
(or an oracle confound, §10).

---

## 6. Can the delete and the allocation be kept on one CPU without sleeping?

| Route | Same CPU guaranteed? | Controlled 120-byte content? | Verdict |
|---|---|---|---|
| `EV_DELETE` then `bind(120)` (separate syscalls) | **No** (scheduler, 5 CPUs) | yes (copyin of 120 bytes) | probabilistic only |
| `EV_DELETE` then `IP_MSFILTER` 128-byte list (separate syscall) | **No** | yes | probabilistic only, and 128 B is class 4 (wrong); use 120 |
| `EV_DELETE` then `aio_submit_cmd` descriptor array (separate syscall) | **No** | yes | probabilistic only |
| one `kevent` = `EV_DELETE` victims + `EV_ADD` fresh `-15` primers | **Yes** (one syscall, no user boundary) | **No** (attach writes fixed `ta_func=0x80472120`, `ta_context=new knote`, `+0x50=0`) | good *reclaim oracle*, not a write primitive |
| `close(kq)` (frees hooks inside one syscall) + anything | close is one syscall but the next allocation is not | — | no |

No syscall was found that (a) frees the `-15` hook and then (b) performs a
**120-byte user-content** allocation later in the *same* syscall. The `kevent`
change path copies its changelist in 8-entry batches into a stack buffer
(`0x8051bb20..0x8051bb42`, `kevent_copyin 0x8051bde0`), not into a heap
allocation, so even `nchanges*0x20` cannot be used as an in-syscall spray.
`getsockaddr`'s malloc/copyin/free is entirely inside `bind`, which does not
free kqueue hooks. (PROVEN for the paths examined.)

Therefore: **a deterministic, content-controlled reclaim of the `-15` hook
from WebContent is not achievable with the current carriers.** The bind (or
any other content carrier) is inherently a different syscall and therefore
unpinnable. What remains is a probabilistic recipe, or the non-content
same-syscall primer oracle.

Two user-reachable ways to avoid a *sleep between the free and the bind* do
exist, but neither removes scheduler migration:

* delete the victims **after** the timer wheel has gone quiet (all callouts
  fired, worker held), so `callout_stop`'s global mutex is uncontended; and
* keep the kq uncontended (only the deleting thread touches `kqV`; the held
  worker is busy on the other kqueue), so the per-knote relock is a fast-path
  `cmpxchg`.
These reduce the chance the *delete loop itself* migrates; they do not stop
the scheduler from moving the thread between the `kevent` return and the
first `bind`. (INFERRED from the lock code and the absence of affinity.)

---

## 7. Concrete, testable recipes

### R1 — same-syscall reclaim oracle (PROVEN mechanics; no controlled write)

Purpose: prove that the 0x68 hook is reclaimed at all and that the per-CPU
mechanics work, independent of bind.

1. Arm `V >= 24` `EVFILT -15` victims with a past-due timer (`tv_sec = -1`,
   `tv_nsec = 0`), `EV_ADD|EV_ONESHOT` (the probe's `F15V = 0x0019fff1`).
2. Settle **> the fire bound** (use 3.5 ms; probe532 showed the fire occurs
   between 0.1 and 3 ms) while a `-12` walk holds `SceFastTaskq`.
3. One `kevent` changelist, in this order:
   `[V x EV_DELETE victim idents]`, then `[P x EV_ADD fresh -15 idents with a
   far-future timeout]` (`P >= 32`).
4. Sleep past the hold and poll the primer kqueue.

If any primer's hook is a freed victim hook, the stale task at `hook+0x48`
reads the primer's *legitimate* `ta_func=0x80472120` /
`ta_context=primer knote` and runs the timer-expire path on the primer, which
activates it. A non-zero poll is proof of same-syscall reclaim. (This is the
probe531/542 shape, but with the 3.5 ms settle that those runs lacked; their
0.1/0.8 ms settle is before the fire window, so their `count=0` is not
allocator evidence.)

### R2 — CPU-robust controlled reclaim (best available bind recipe; INFERRED)

The failure mode is a per-CPU batch smaller than the quarantine. Make each
*group* self-contained so a migration between groups does not matter:

```
for i in 0 .. V-1:                      # V = 48 fired victims
    kevent(kqV, [ EV_DELETE victim_i ]) # one delete, one free
    for j in 0 .. B-1:                  # B = 32
        bind(sock, sa120)               # malloc(120)+copyin(120)+free
```

with `sa120` carrying the fake task at `+0x48..+0x67`
(`+0x48=0`, `+0x50=pending`, `+0x58=write32 thunk+slide`,
`+0x60=target+slide`) and `namelen = 120` (not 128).

Why: each group's `B` bind frees add `B` entries to the *same* `cache[0]`
that holds victim_i (if no migration inside the group). With `B >= 23` the
group fills `cache[0]` to 23 and the next free triggers a 7-item dump; the
dumped items are popped LIFO by the following binds. Repeating for 48 groups
gives ~48 independent chances; even if only one group in five stays coherent,
the miss probability is small. `B = 32` also covers the case where `cache[0]`
starts non-empty. This is still probabilistic (each group has a migration
window at its single `kevent` boundary), but it no longer needs the entire
48-free batch and all 200 binds to share one CPU.

A cheaper variant if `V` is fixed at 48: single `kevent` with all 48 deletes,
then `B = 256` binds; this works only if the last free and the binds share a
CPU, which is exactly what the hardware miss suggests they did not.

### R3 — cross-CPU flush via the global bucket list (INFERRED; expensive)

To move victims off the free CPU without a same-CPU bind:

1. Free the `V` victims on the free CPU.
2. On that same CPU, free **>= ~150 additional zone-128 chunks** (e.g. more
   `EV_DELETE` of armed `-15` hooks with far-future timeouts; they free
   without the `"kq hrt"` log because `callout_stop` returns 0). This fills
   `cache[0]` and dumps 7 at a time until `cache[1]` reaches its
   `ub_entries` (normally 125; 253 is also reachable); the next dump attempt makes
   `insert` return 5 twice, and the free slow path strands the **full**
   `cache[1]` (victims included) onto `zone+0x60`.
3. Any CPU's `bind(120)` loop will eventually empty its own `cache[1]`, take
   the slow path, and pull the stranded bucket from `zone+0x60`, popping the
   victims LIFO.

Caveat: step 2 must run on the *same* CPU as step 1, so it has the same
migration exposure; and the dummies must be real class-3 chunks. It is the
only mechanism by which a freed hook ever becomes visible on another CPU
without a zone drain.

### R4 — what is impossible

* A deterministic controlled reclaim in one syscall: no such syscall exists.
* Pinning the free and the bind to one CPU: `cpuset_setaffinity` does not
  stick; `rtprio` is rejected; `fork`/`rfork` are blocked.
* Forcing a zone drain/`uma_reclaim` from WebContent: only VM memory
  pressure (OOM-adjacent) can trigger it; not deterministic and not safe.
* Making a single free (or a <17 batch) visible without a dump: no.

---

## 8. Candidate kernel addresses to instrument

All VAs are for this image (KASLR slide must be added at run time).

| VA | What to read / break on |
|---|---|
| `0xffffffff806442a8` | zalloc: `mov eax, gs:[0x34]` — the alloc CPU |
| `0xffffffff806442ce` | zalloc: `lea r14,[zone+rax+0x180]` — cache base |
| `0xffffffff8064430b/0e` | zalloc: `cache[0]` / `cache[1]` loads |
| `0xffffffff80644329` | zalloc: LIFO pop from `cache[1]` |
| `0xffffffff8064434f` | zalloc: `count >= low(17)` test for `cache[0]` |
| `0xffffffff806443b9` | zalloc: PRNG `div` for the `cache[0]` pop |
| `0xffffffff80644410` | zalloc slow path |
| `0xffffffff80644529` | zalloc: pull from `zone+0x60` |
| `0xffffffff806445c4` | zalloc: `N Bucket` capacity ladder |
| `0xffffffff80644ab0` | zfree entry |
| `0xffffffff80644b34` | zfree: `mov eax, gs:[0x34]` — the free CPU |
| `0xffffffff80644b4f/57` | zfree: `cache[0]` / `cache[1]` |
| `0xffffffff80644b65` | zfree: `insert` call |
| `0xffffffff80644c71..93` | zfree slow path: strand full `cache[1]` to `zone+0x60` |
| `0xffffffff80644d0a` | zfree slow path: `N Freelist` table base |
| `0xffffffff80644d52..6a` | zfree slow path: selected cap/low (23/17) |
| `0xffffffff80644d88/8c/91` | zfree slow path: init `{cap,low,count}` |
| `0xffffffff80645510` | zfree: install `cache[0]` |
| `0xffffffff80645523` | zfree: install `cache[1]` |
| `0xffffffff80645840` | insert helper entry |
| `0xffffffff80645864` | dump trigger: `count == capacity` |
| `0xffffffff806458af` | dump stop: `count < low` |
| `0xffffffff8064592f` | dump index: `perm % count` |
| `0xffffffff80645976` | dump: append moved item to `cache[1]` |
| `0xffffffff806459c2` | dump: append the triggering item to `cache[0]` |
| `0xffffffff80e31770` | `free` wrapper |
| `0xffffffff80e317d1` | `free`: zone = `keg->uk_zone` |
| `0xffffffff80e317dc` | `free`: `uma_zfree_arg` call |
| `0xffffffff80e31582..15ea` | `malloc`: class/zone selection |
| `0xffffffff82e3c390` | class descriptor table (stride 0x30) |
| `0xffffffff82e3c440` | class-3 zone pointer slot (runtime value) |
| `0xffffffff81d01f50` | Sony `N Freelist` table |
| `0xffffffff81d01fa8` | `24 Freelist` cap/low (`0x00110017`) |
| `0xffffffff81d01bb0` | `N Bucket` ladder |
| `0xffffffff81d01c68` | `128 Bucket` cap 125 / limit 0x80 |
| `0xffffffff8373a950` | per-CPU PRNG state (+`cpu*0x3d`) |
| `0xffffffff8051f8c0` | `-15` `f_detach` |
| `0xffffffff8051f8e8` | detach: `sony_timer_cancel` call |
| `0xffffffff8051f911` | detach: `"kq hrt"` log call (fired victims only) |
| `0xffffffff8051f940` | detach: tail `jmp free` |
| `0xffffffff8051af92..afe7` | `kqueue_register` delete: unlock / `f_detach` / `knote_drop` |
| `0xffffffff80cece10` | `sony_timer_cancel`; `0x80cece3d` takes the global wheel mutex |
| `0xffffffff806cf300` | mtx_lock (sleep-capable slow path at `0x806cf3f0`) |
| `0xffffffff806cf8a0` | mtx_unlock |
| `0xffffffff80e2ebe0` | `"kq hrt"` logger (takes locks) |

The most decisive single instrument is a breakpoint at `0x80644b34` and
`0x806442a8` recording `gs:[0x34]`, plus the runtime class-3 zone pointer
read from `0x82e3c440` (then `zone+0x180+cpu*0x40` gives the cache object and
its headers).

---

## 9. Sony vs stock FreeBSD 11.4 (what the code shows)

* Stock 11.4 `uma_zfree_internal` has a per-CPU *free bucket*
  (`uc_freebucket`); when it fills, the whole bucket is handed to the zone
  (`uz_buckets`) and is therefore visible to other CPUs. It has no
  per-CPU low-water list.
* 14.00 instead has a **per-CPU Sony freelist** (`cache[0]`, header
  `{cap,count,low}`) with capacity 23 / low 17 for small classes, and a
  **partial dump** of 7 entries into a stock `uma_bucket` (`cache[1]`) on a
  full-bucket free. The dump order is a per-CPU random permutation.
  The `N Freelist` table (`0x81d01f50`) has no stock equivalent in the image.
* Net effect: 14.00 has a **quarantine of up to 16 chunks per CPU** that
  `malloc` cannot see, and a free batch must reach **23 on one CPU** before
  anything is promoted. Stock 11.4 would have promoted at the first full
  bucket to a zone-global list.

---

## 10. Caveat / alternative explanation (labelled, not a re-litigation)

The allocator model in §4 is strong: a same-CPU 48-free batch is visible.
If a future run proves the free batch really did execute on the bind CPU and
still sees no write, then the remaining explanation is **not allocator
placement** but the oracle: the stale tasks must exist *and* still be queued
when the worker drains.

* `probe532` proves the `-12` walk blocks the `SceFastTaskq` worker and that
  enabled, non-deleted victims activate only after the walk (count1=0,
  count2=48). So the hold is real and the tasks are queued. (PROVEN on
  hardware.)
* `probe548` used a 3.5 ms settle, above the <=3 ms fire bound from
  `probe532`, and the helper-completion beacon `sb=0x37`; so the
  fire/task side is as strong as the current evidence allows. (PROVEN on
  hardware.)
* The one unverified step is whether the final `EV_DELETE` free and the
  first `bind` malloc execute on one CPU. Nothing in the probe records
  `gs:[0x34]`, so that step is **INFERRED**, not proven.

If instrumenting `0x80644b34`/`0x806442a8` shows the frees and binds on the
same CPU, then the allocator analysis in this report is wrong at the
"same zone" level and the next suspect is the zone pointer actually installed
in `0x82e3c440` at run time (it is BSS in the static image). That can be
checked in one boot: read `[0x82e3c440]`, then read
`[zone+0xcc]` and `[zone+0x180+cpu*0x40]` for the two CPUs. Until then, the
per-CPU split is the only allocator-consistent explanation.

---

## 11. Bottom line

* Free goes to the **calling CPU's Sony freelist `cache[0]` (23/17)**; malloc
  pops the **same CPU's `cache[1]` LIFO**, and only pops `cache[0]` when
  `count >= 17`. A chunk in `cache[0]` below 17 is invisible; a partial
  `cache[1]` never crosses CPUs. That is the exact reason a *single* freed
  hook (or any per-CPU batch <17) is never reclaimed by the next same-size
  malloc.
* **48 frees on one CPU are not a small batch**: 4–7 dumps, 28–49 chunks
  promoted. The hardware miss therefore cannot be explained by the bucket
  thresholds alone; it requires the frees and the bind mallocs to be split
  across CPUs (allowed set `{9,11,13,14,15}`, no working pin), with the
  delete path's blocking global-timer/kq/log locks as the migration points.
* There is **no same-syscall content carrier** for 120 bytes and **no
  affinity**, so a deterministic *controlled* hook reclaim from WebContent is
  not achievable. The best available is the group-interleaved bind loop
  (R2) or the cross-CPU strand (R3); the same-syscall `EV_ADD` primer (R1)
  proves the allocator but cannot write controlled bytes.

---

## Appendix A — instruction excerpts (copy-ready)

```
# free wrapper
80e317c2   f6 47 4a 20             test byte [rdi+0x4a],0x20
80e317d1   48 8b 78 50             mov rdi,[rax+0x50]        ; zone
80e317dc   e8 cf 32 81 ff          call 0x80644ab0

# uma_zfree_arg
80644b34   65 8b 04 25 34 00 00 00 mov eax, gs:[0x34]
80644b4b   48 c1 e3 06             shl rbx,6
80644b4f   49 8b bc 1d 80 01 00 00 mov rdi,[r13+rbx+0x180]  ; cache0
80644b57   49 8b b4 1d 88 01 00 00 mov rsi,[r13+rbx+0x188]  ; cache1
80644b65   e8 d6 0c 00 00          call 0x80645840

# insert: full test / dump trigger
8064585c   44 0f b7 47 02          movzx r8d,word [rdi+2]     ; count
80645864   66 44 3b 07             cmp r8w,word [rdi]         ; == capacity
80645868   0f 85 35 01 00 00       jne 0x806459a3
80645880   66 3b 56 12             cmp dx,word [rsi+0x12]     ; cache1 full
80645884   0f 8d 43 01 00 00       jge 0x806459cd             ; return 5
806458af   66 44 3b 47 04          cmp r8w,word [rdi+4]       ; < low
806458b4   0f 82 de 00 00 00       jb 0x80645998
8064592f   66 41 f7 f0             div r8w                    ; perm % count
8064593a   48 8b 54 c7 10          mov rdx,[rdi+rax*8+0x10]   ; moved item
80645976   48 89 54 c6 18          mov [rsi+rax*8+0x18],rdx   ; -> cache1
806459c2   4c 89 74 cf 10          mov [rdi+rcx*8+0x10],r14   ; trigger appended

# uma_zalloc
80644329   4c 8b 6c c8 18          mov r13,[rax+rcx*8+0x18]   ; LIFO cache1
8064434f   66 41 3b 44 24 04       cmp ax,word [r12+4]        ; count vs low
80644355   0f 82 b5 00 00 00       jb 0x80644410              ; below -> slow
806443b9   66 f7 f1                div cx                     ; random cache0 pop

# detach
8051f8e8   e8 23 d5 7c 00          call 0x80cece10            ; sony_timer_cancel
8051f911   e8 ca f2 90 00          call 0x80e2ebe0            ; "kq hrt" log
8051f940   e9 2b 1e 91 00          jmp  0x80e31770            ; free(hook)
```

## Appendix B — the two tables (bytes)

```
# Sony freelist table, 0xffffffff81d01f50, stride 0x18
81d01f50: 00000000 00000000 | 7dda4f81 ffffffff   ; "4 Freelist"
81d01f60: 0400 0300 00200000                     ; cap 4  low 3  limit 0x2000
81d01f68: 00000000 00000000 | c5c65381 ffffffff   ; "8 Freelist"
81d01f78: 0800 0600 00080000                     ; cap 8  low 6  limit 0x800
81d01f80: 00000000 00000000 | b1855081 ffffffff   ; "16 Freelist"
81d01f90: 0f00 0b00 80000000                     ; cap 15 low 11 limit 0x80
81d01f98: 00000000 00000000 | 47d05181 ffffffff   ; "24 Freelist"
81d01fa8: 1700 1100 00000000                     ; cap 23 low 17 limit 0

# N Bucket ladder, 0xffffffff81d01bb0, stride 0x18 (cap@+0x10, limit@+0x14)
81d01bb0: ... | a26a5681 ffffffff ; "4 Bucket"
81d01bc0: 01000000 00100000       ; cap 1   limit 0x1000
81d01bc8: ... | 0f584b81 ffffffff ; "6 Bucket"
81d01bd8: 03000000 000c0000       ; cap 3   limit 0xc00
...
81d01c58: ... | 1a0e5781 ffffffff ; "128 Bucket"
81d01c68: 7d000000 80000000       ; cap 125 limit 0x80
```
