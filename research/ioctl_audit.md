# Socket ioctl audit — PS5 14.00 (first pass)

**Scope:** `ioctl(2)` on the fds WebContent actually holds. This is P1 in
`research/unaudited_surface.md` and has had no static pass yet.
**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 build).
**Mode:** static only. No hardware, no commits.

---

## 1. Why this surface

- `ioctl` (syscall 54) is **confirmed reachable**; sockets and `/dev/zero`,
  `/dev/urandom`, `/dev/random` are open in WebContent (`PHASE1_REPORT.md`).
- The generic layer takes a **user-controlled size field** out of the command
  and decides whether the handler works on a 128-byte stack buffer, a
  `malloc(size)` buffer, or the user pointer directly. A handler that writes a
  fixed struct larger than the declared size is a deterministic kernel
  stack/heap overflow. That is the class this audit is looking for.
- Unlike the `imo_grow` write-after-free, this needs no allocator failure.

---

## 2. Generic ioctl layer (verified from the dump)

`sys_ioctl` handler: `0xffffffff806f59a0`
(`dump/ghidra_out/syscalls/sys36_ioctl.c`). Dispatch helper:
`FUN_ffffffff806f5ba0`.

```
cmd  = args[1]
size = (cmd >> 16) & 0x1fff
if ((cmd & 0xe0000000) == 0) return ENOTTY
if ((cmd & 0xc0000000) && size == 0) return EINVAL
if (cmd & IOC_VOID) {
    size must be 0 or 4; a 4-byte arg is copied by value
} else if (size == 0) {
    buf = user arg pointer            // handler writes user memory directly
} else if (size < 0x81) {
    buf = 128-byte stack buffer       // local_b8[32]
} else {
    buf = malloc(size, M_WAITOK|M_ZERO?)
}
if (cmd & IOC_IN)  copyin(user_ptr, buf, size)    // (int)cmd < 0
if (!(cmd & IOC_IN) && (cmd & IOC_OUT)) bzero(buf, size)
ret = fo_ioctl(fp, cmd, buf, td)
if (ret == 0 && (cmd & IOC_OUT)) copyout(buf, user_ptr, size)
if (size > 0x80) free(buf)
```

- `fo_ioctl` is fileops `+0x18`; the indirect call is CFI-checked against the
  bitmap at `0xffffffff80468e20` (18 entries).
- The handler sees only `buf` and `cmd`; it does **not** receive `size`.
  Therefore every handler must assume the size encoded in `cmd`.
- The size field is part of the command number, and most switches match the
  full 32-bit command, so a caller normally cannot shrink it. The audit
  targets the exceptions:
  1. handlers that switch on a **masked** command (`cmd & 0xff`, group byte),
  2. commands whose `_IOW/_IOR` size in the constant is **smaller than the
     struct the handler writes**,
  3. `size == 0` paths that write through the user pointer while treating it
     as a kernel struct.

---

## 3. Socket fileops and `soo_ioctl`

Found from `sys_socket` (`0xffffffff80738280`): the fileops table passed to
`fd_install` is

```
socketops = 0xffffffff81cf9ce8
```

Entries are CFI thunks in the `0x8047xxxx` region:

| fileops slot | address | target |
|---|---|---|
| `+0x00` fo_read | `0xffffffff80472938` | thunk |
| `+0x08` fo_write | `0xffffffff80472940` | thunk |
| `+0x10` fo_truncate | `0xffffffff80472cf0` | thunk |
| **`+0x18` fo_ioctl** | **`0xffffffff80468da0`** | `jmp 0xffffffff805fc5f0` |
| `+0x20` fo_poll | `0xffffffff80473528` | thunk |
| `+0x28` fo_kqfilter | `0xffffffff804706a0` | thunk |
| `+0x30` fo_stat | `0xffffffff80474450` | thunk |
| `+0x38` fo_close | `0xffffffff804706a0` | thunk |

`soo_ioctl` = **`0xffffffff805fc5f0`**, size `0x38e` (911 bytes),
`dump/ghidra_out/functions.csv` start/end `805fc5f0..805fc97e`.

First-pass control flow:

- Commands are grouped by the byte at `cmd >> 8`. Observed groups:
  - `0x66` (`'f'`) — `FIO*` file ioctls; jump table at `0xffffffff8174e0d8`
    indexed by `cmd - 0x40046676` (10 entries),
  - `0x73` (`'s'`) — socket-level commands, incl. `0x40047307/08/09`,
  - `0x50` (`'P'`) and `0x93` — special groups checked before the switch.
- Callees in the handler: `0xffffffff80e5f870` (lock/enter),
  `0xffffffff806cf300`, `0xffffffff806cf8a0` (called in pairs — likely
  interface ioctl helpers), `0xffffffff80938200` (called twice near the
  `'s'` group), and `0xffffffff806582d0` (diagnostic/panic path).

The socket-specific cases are now mapped. The ten `'f'` commands
(`0x40046676..0x4004667f`) and the `'s'` commands all write exactly 4 bytes
(`mov %eax,(%r14)`), matching the encoded size. `FIONBIO`
(`0x80047308`) sets/clears `so+0x10`; `0x40047309`/`0x40047307` return 4-byte
socket values. No mismatch in this block.

Commands in group `'i'` (interface ioctls) tail-jump to **`ifioctl` =
`0xffffffff806c77a0`** (0x903 bytes). Explicitly handled constants in the
first pass:

| constant | dir/size | FreeBSD 11.4 name |
|---|---|---|
| `0x80206979` | IN / 0x20 | (num 121, driver-specific) |
| `0xc0106914` | INOUT / 0x10 | (num 20) |
| `0xc0106923` | INOUT / 0x10 | `SIOCGIFBRDADDR` (std is 0x20) |
| `0xc0106924` | INOUT / 0x10 | `SIOCGIFCONF` (`struct ifconf` = 16) |
| `0xc0106978` | INOUT / 0x10 | (num 120) |
| `0xc020697a` | INOUT / 0x20 | (num 122) |
| `0xc020697b` | INOUT / 0x20 | `SIOCGDRVSPEC` (`struct ifdrv` = 32) |
| `0xc020697c` | INOUT / 0x20 | (num 124) |
| `0xc028698a` | INOUT / 0x28 | (num 138) |

The `0x10` size on `SIOCGIFBRDADDR` is the interesting-looking one, but note
the generic layer's stack buffer: **any size < 0x81 uses the same 128-byte
stack buffer**, and the copyout length is the encoded size. A handler writing a
32-byte `ifreq` therefore stays inside the 128-byte stack buffer and only 16
bytes are copied out — a truncated result, not an overflow. This shrinks the
stack-mismatch class considerably.

The generic-layer write class now requires either:

- a command with encoded size **>= 0x81** (heap buffer of exactly `size`) where
  the handler writes more, or
- an `IOC_INOUT` path where `copyin` fills only `size` bytes and the handler
  consumes fields beyond `size` (uninitialised stack, logic/leak), or
- a `size == 0` command whose handler writes through the user pointer while
  treating it as a kernel object.

The function is small enough for a full Ghidra decompile; the first pass did
not finish the per-case audit.

---

## 4. Audit questions (next)

For each reachable command:

1. Which `cmd` constant reaches the case (full 32-bit or masked)?
2. What is the encoded size (`(cmd >> 16) & 0x1fff`)?
3. What does the handler write into `buf`, and how many bytes?
4. Is the write bounded by the encoded size, or by a fixed struct?
5. Does a `size == 0` command dereference `buf` as a kernel pointer?

Priority cases:

- the 10 `'f'` commands in the jump table (FIONREAD/FIONBIO/FIOASYNC class),
- the `'s'` commands around `0x40047307..09`,
- the `'P'` and `0x93` groups (likely Sony/PS5 additions),
- any path that falls through to `ifioctl` / `if_ioctl` (interface ioctls
  usually use `ifreq` = 32 bytes).

Devfs handlers for `/dev/zero`, `/dev/urandom`, `/dev/random` are a second
pass; `/dev/null` and `/dev/zero` are expected to return `ENOTTY`, while
`random_ioctl` has a small fixed command set.

---

## 5. Status

- `socketops` and `soo_ioctl` located and verified.
- Generic layer mechanics verified from the disassembly.
- No candidate size mismatch confirmed yet; per-case decompile is the next
  step.
- Do not spend a console boot on ioctl fuzzing until at least one case has a
  concrete size/struct mismatch or a masked switch.
