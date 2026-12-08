# netevent / 0xa0-slot audit (14.00, Sep 9 2026 image)

Static only. Inputs: `dump/kernel_1400/kernel_1400.elf`; Ghidra decompiles of the
roots into `/tmp/opencode/{netevent,decomp2}` (scratch, not committed) plus
`dump/ghidra_out/netctl1000/`. VA→file offset as in AGENT.md.

## Short version

The **0xa0 descriptor surface is memory-safe**: it is pure bounded data, the only
pointer in it is the per-socket `socket+0x3a8` cache, and that cache is
mutex-synchronised with the single entry-free path. The historical
pre-12.02 double-`fdrop` (`bnet_netevent_unset_queue`) does **not** exist: the
14.00 "unset" command drops no reference at all.

The one real UAF left in this subsystem is the already-known
`cmd 0x20000010` notify race (`0x80cf3b40` copies `slot[+8]`, `0x80cf3bac`
unlocks, `0x80cf3bce` uses it; no `fhold`).

Correction to `research/hardware_results.md` 2026-11-30 and
`research/subagent_netcontrol.md` §7.4: the `cmd 0x20000024` peer link **is**
torn down when either socket is released — `0x807107c0` (called from `sorele`
`0x80710cc0` when `so_count` hits 0) stops/drains the callout and zeroes both
`+0x448` links. probe100's silence is the mitigation, not a silent write.

## 1. Entry lifecycle

`netcontrol` handler `0x80cf40a0`; entry = 0xa38 bytes, list head
`0x8369f450`, mutex `0x8369f448`.

* **alloc**: `process_exec_end` hook `0x80651a80` → `0x80557920`:
  `malloc(0xa38, 0x101)`, `entry+0x10 = [proc+0xbc]`, list insert at head under
  `0x8369f448`. (`proc+0xbc` = `p_pid`; `getpid` `0x804b0848` returns
  `[proc+0xbc]`.)
* **free**: `process_exit` hook `0x80651af0` → `0x80558200`: unlink under
  `0x8369f448` (`0x80558221`), then walk the 6 inet pcb lists clearing
  `sock+0x3a8` when `sock+0x498 == pid` (e.g. `0x8055833e`, `0x8055837b`),
  then `free(entry)` at `0x805587ae`. Only free site for the entry (scan of
  `0x80e31770` calls in `0x8055xxxx`).
* Key is the PID, so entries are per-process. Duplicate keys only arise from
  PID reuse / multiple `execve`; they free head-first and leak, they do not
  free a live process's entry.
* Every list walk / slot read / slot write in `0x80557ac0`, `0x80558130`,
  `0x80558f10`, `0x80558fd0`, `0x805591f0`, `0x805592d0`, `0x805593e0` holds
  `0x8369f448` for the whole access. `0x80558200` unlinks under the same mutex
  **before** freeing, so a netevent command can never find the entry while/after
  it is freed.

## 2. The 0xa0 slot write/read

Layout (validator `0x80558840`): `+0x00` u16 type, `+0x04` flags,
`+0x08` u32 slot index, `+0x10..+0x2f` six u16/u32 numbers,
`+0x30..+0x4f` must be zero, `+0x50..+0x6f` second number block,
`+0x70..+0x8f` must be zero, `+0x90` u32 PID/selector. No strings, no pointers.

`cmd 0x20000012` (`0x80557ac0`):
* gate `0x80557b03`; flag whitelist `0x80557cd8`: non-privileged user may only
  set bits `0`/`0x100` (`and 0xfffffeff`, any other bit → `EINVAL`). The
  broadcast/global-template path needs bits `0x10000/0x20000`, i.e. `is_priv`
  (`ucred+0x60` bit 62, `0x80e5f870`).
* index bound at `0x80557b74`: `<= 0xf` (or `<= 0x13` privileged); slot pointer
  `0x80557be8` / global table `0x8369f500 + (idx-0x10)*0xa0`; `<= 3`.
* writes are `memcpy(slot, desc, 0xa0)` at `0x80558092` / `0x80557fe5`, slot is
  exactly 0xa0. Broadcast memcpy `0x80557f40` targets the 0xa0 global template
  at `0x8369f460`; loops cover exactly 16 slots (`entry+0x14 .. +0xa13`).

`cmd 0x20000025` (`0x80558130`): copies 0x20 to `entry+0xa14`; dword0 <= 0x13
(<=0xf if not `is_priv|ucred+0x68 bit63`), dword1 in 1..0x1f / 8..0x17.
Reachable unprivileged. The only consumers of `entry+0xa14` are
`0x805591f0` (read back into the temp buffer) and socket create
`0x8070fc9e..0x8070fcb3` which stores dword0→`sock+0x49c`, dword1→`sock+0x4a0`.

Consumers of `+0x49c`/`+0x4a0`:
* `0x805593e0` maps `+0x49c` to `entry + idx*0xa0 + 0x14` (idx<0x10) or the
  static global table (0x10..0x13); `-1`→NULL. Value is {-1} ∪ [0,0x13].
* `+0x4a0` is a 0..0x1f row index into the static stats array `0x8369f780`
  (`0x8055b980`, `0x80559650`, `0x8055bd20`). All writers bound it to
  1..0x1f.

`cmd 0x10000012/0x10000025/0x10000026/0x10000028` are copy-out/query; all
writes are into the 0xa0 `malloc` temp buffer and copyout is clipped to
`len <= 0xa0`.

## 3. Historical double-fdrop

`cmd 0x10000002` `0x80cf48e0` ("unset queue" shape) matches a 3-slot entry by
the stored fd, copies the mask out, clears `slot+0`, writes `u16 0` to the
stored socket `+0x76`, and returns. It contains **no** `f_count`/`fdrop`
(`0x80937700`) call and never clears slot occupancy. So no second drop and no
reference ownership bug.

`cmd 0x20000003` keeps its `fget` reference; `cmd 0x20000007` drops exactly two
(`0x80738daa` slot ref + `0x80738dcc` fget ref). Balanced.

## 4. Remaining issues (ranked)

1. `cmd 0x20000010` notify UAF (`0x80cf3a70`): socket copied at `0x80cf3b40`,
   locks dropped `0x80cf3bac`, used `0x80cf3bce` (`[s+0x76]=4`), `0x80cf3be8`
   (`lock s+0xf0`), peer read `0x80cf3be1`. No `fhold`. Race with cmd 7 +
   `close`.
2. Latent: `0x8055942b` uses a signed `cmp ecx,0xf; jg` on `sock+0x49c`. A
   negative value other than -1 would compute `entry + negative*0xa0 + 0x14`
   (OOB). Not reachable today: every writer stores only -1 or 0..0x13
   (`0x80713b60` case 0x1201 / 0x4000000, `0x80714979`, `0x807102cc`,
   `0x8070fca9`).
3. `cmd 0x10000012` `0x80558fd0` accepts `desc+0x90` as a PID selector with
   **no** privilege check (only the index is bounded), so any process can read
   another PID's 0xa0 config. Access-control bug, bounded read, no pointer.

Checked safe: entry alloc/free refcount; list lifetime vs. all commands; slot
index bounds (both signed and unsigned paths); descriptor field ranges; the
global template broadcast (privileged-only, in-bounds); `socket+0x3a8`
set/clear locking; `cmd 0x20000024` peer teardown (`0x807107c0`); cmd 7 double
drop (balanced); dst/source sizes of every 0xa0/0x20/0x88 copy.
