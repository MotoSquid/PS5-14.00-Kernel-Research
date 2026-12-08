# 0x55a `DidGetImageForFindMatch` — exact wire format and handler decode

Read-only static analysis of `dump/libSceNKWebKit.sprx` (PS5 14.00, plain ELF,
base 0). **file offset = VA + 0x4000; runtime = load base + VA.** All addresses
are module-relative VAs. Key VAs: handler 0x514b90; leading-struct decoder
0x5a5490 (encoder 0x5a53b0); bitmap decoder 0x583830 (encoders 0x5c8740 shm +
0x583730 metadata); shm decoder 0x5c8770; handle builder 0x717790; assembly
0x717d10; validate+map 0x717940; mmap wrapper 0x43c4e0; delivery thunk 0x40b610
-> 0x78b950 -> 0x726ac0 -> 0x881280.

## 0. TL;DR — three corrections to the earlier audit

1. **The last u32 of the bitmap blob is NOT an fd.** It is `bytesPerRow` (`B`);
   0x583ac5–0x583ae0 and 0x717987–0x7179a0 do
   `if (B * height > sharedMemorySize) fail`. It is never closed.
2. **The 8-byte value after the image data is the SharedMemory `size`**, not a
   token and not an fd. The fd is out-of-band: 0x5c8740 calls
   `Encoder::addAttachment` (0x7113b0) with `[handle+0]`; 0x5c8770 calls
   `Decoder::takeAttachment` (0x710d20). `SharedMemory::Handle = {int fd; size_t
   size;}` (fd @+0, size @+8).
3. **probe511 sent fd 0, not fd 3.** `mem` was zero-filled; only `mem+8` was
   set, so 0x7113b0 read `[mem+0] == 0`. The `3` at `bm+0x18` became
   `bytesPerRow`, i.e. it only relaxed the size check.

Consequence: the `close(fd)` at 0x514c40 can only close an fd the kernel
delivered over the IPC attachment channel; no wire integer selects it.

## 1. Exact wire body, in order

Sender 0x8f4f00: `0x5a53b0(img)`, `0x5c8740(shm)`, `0x583730(bm)`,
`0x711420(4,4)`+store u32 index, then `[sender_vtbl+0x10]`.
`0x711420(enc,size,align)` = `Encoder::reserve`; align==size at every call site
here. It zero-fills only the alignment padding between fields, **not** the field
bytes it returns (0x7114f9–0x711501 memsets `aligned-oldpos`). The body usually
lives in the encoder's inline storage at `enc+0x10` (0x710dc0), so probe511's
`0x240`-byte pre-zeroing is what made its unwritten matchIndex 0.

```
off   size field                    constraints (decoder)
0x00  4    f32  a                   any
0x04  4    f32  b                   any
0x08  4    f32  c                   any
0x0c  1    u8   d                   must be 0   (0x5a55b4)
0x0d  1    u8   e                   must be <5  (0x5a55f1)
0x0e  1    u8   f                   must be <8  (0x5a562d)
0x0f  1    --   pad (zero)
0x10  8    u64  sharedMemorySize    mmap length and size bound
      (fd)  --   out-of-band SCM_RIGHTS / Encoder attachment
0x18  4    u32  width               <= 0x7fffffff (0x583913)
0x1c  4    u32  height              signed >= 0   (0x583920)
0x20  1    u8   hasFormat           0|1 (0x583955)
0x21  1    u8   format              only if hasFormat==1, must be 0
0x21/0x22 1 u8  isBackingStore      0|1 (0x5839c3)
       pad to 4
0x24  4    u32  A                   unvalidated, never an fd
0x28  4    u32  B = bytesPerRow     B*height <= sharedMemorySize
0x2c  4    u32  matchIndex          handler's trailing u32
```
Total body = **0x30 (48) bytes** for either `hasFormat` value (the optional
format byte replaces padding, so A/B/index stay at 0x24/0x28/0x2c).

Reconciliation: 0x5a53b0 writes floats at +0/+4/+8 then bytes at +0xc/+0xd/+0xe
(15 bytes); 0x5a5490 consumes exactly those 15 (success at out+0x10). 0x5c8740
moves `[handle+0]` into the attachment list (`[handle+0] = -1`), then writes
`[handle+8]` as u64; 0x5c8770 pops one attachment -> fd and reads the u64 -> size
(success at out+0x10). 0x583730 then writes the metadata the second half of
0x583830 reads. The 8-byte value therefore precedes width/height, which is why
0x583830 starts with 0x5c8770: the "bitmap blob" is a SharedMemory handle
followed by a `ShareableBitmap::Handle`.

`ShareableBitmap` produced by 0x583830 (out): `+0 i32 fd`, `+8 u64 size`,
`+0x10 IntSize`, `+0x17 dword BitmapFormat/hasFormat/isBackingStore`,
`+0x1c bool`, `+0x20 u32 A`, `+0x24 bool`, `+0x28 u32 B`, `+0x30 u8 success`.

## 2. Handler 0x514b90: exact control flow

```
0x514bad  0x5a5490(&[rbp-0x6c], dec)
0x514bc0  if byte [rbp-0x5c] != 1 -> 0x514c56   ; leading struct failed
0x514bd1  0x583830(&[rbp-0x58], dec)            ; shm handle + bitmap metadata
0x514bd6  if byte [rbp-0x28] != 1 -> 0x514c56   ; bitmap failed
```
Nothing runs between the bitmap decode and the trailing u32; it is inline at
0x514bdc:

```
rax = [dec+8] (pos); rax = (rax+3) & ~3
invalid = (pos>end) | ([dec+0]>pos) | (end-pos<4)
if invalid: edx = 0; goto store                  ; 0x514dcd
rdx = rax+4
store: [dec+8] = rdx
       if (rax != 0 && !invalid) -> 0x514c63    ; SUCCESS
```
* **0x514dcd** is only `xor edx,edx ; jmp 0x514c0f`; it rejoins the store and,
  because the invalid flag is already set, always falls to 0x514c20. It is the
  read-failure trampoline, not an independent path.
* **0x514c20 (cleanup)**: `[dec+8]=0`; `ebx=[rbp-0x58]` (ShareableBitmap.fd =
  attachment); if `ebx<0` -> 0x514c56; `[rbp-0x58]=-1`; `0x514c40` loop
  `close(ebx)` while `ret==-1 && errno==EINTR`; 0x514c56 returns.
* **0x514c63 (success)**: `ecx = *(u32*)rax` (matchIndex); repacks the leading
  struct + bitmap into `[rbp-0x88]`; `[rbp-0xb8] = -1`; `0x514d52 call
  0x40b610(this,&obj,&bitmap)`. Afterwards `0x514d57 close([rbp-0x58])` is a
  no-op (0x726ac0 already moved it to -1) and `0x514d86..0x514db4
  close([rbp-0xb8])` always sees -1 (dead). 0x514cdd..0x514d04 is a
  whitelist/CFI compare whose four `lea` values all resolve to 0x40b610, so it
  always passes (else `ud2` at 0x514ddb).

**Valid trailing u32 -> 0x514c63 (delivery + mmap); missing/short -> 0x514c20
(close + return, no delivery).**

## 3. Why the full payload does not return: it is not a wait

0x514b90 has no blocking primitive. The only fd syscall it can reach is

```
0x40b610 -> 0x78b950 -> 0x726ac0 -> 0x881280 -> 0x717940 -> 0x43c4e0
0x43c4e0: addr=0, len=[bitmap+8] (the u64), prot=3, flags=1 (MAP_SHARED),
          fd=[bitmap+0], off=0 ; call 0x2adc370 (mmap) ; -1 -> null
0x43c560 / 0x2ad79f0 = munmap
```
No `read`, no `ftruncate`, no poll, and no sync IPC in 0x514b90/0x78b950/
0x726ac0/0x881280/0x717940/0x6f460 (no call to 0x70b210/0x70b850 in any of
them). mmap on socket/FIFO/`/dev/null` = ENODEV; huge length = ENOMEM; neither
blocks. If the map fails, 0x881280 returns null, 0x726ac0 skips image creation,
0x78b950 never calls the client, and the handler closes and returns.

So the probe511 symptom (send returns, no `P511B`, page reloads) is a
**fault/teardown after delivery**, not a wait. probe511 gave the image path an
inconsistent bitmap: `width=1` but `bytesPerRow (B)=3` (must be >=4 for 32bpp)
with `size=4`; the only check is `B*height<=size`, so 3*1<=4 passes and
0x881280/0x726ac0/0x6f460 build a BitmapImage from a 3-byte row. Candidates, in
order: (a) a release assert/abort in that image path kills the UIProcess ->
connection drop -> page reload; (b) mmap of the transferred fd (fd 0 in
probe511) faults later. Both are crashes, not blocks — the earlier "blocks on
fd 3 or mapping" reading was wrong (there is no fd 3 and no wait).

## 4. Is close(0x514c40) reachable with an attacker-chosen fd?

No wire bytes pick the close target. `[rbp-0x58]` is `ShareableBitmap.fd`,
filled only from the value 0x710d20 popped out of the decoder attachment list
(populated by the connection from received SCM_RIGHTS fds). The bitmap's u32s
are A and B; neither is used as an fd by 0x583830/0x717d10/0x717940.

Minimum payload to run the close **without mmap**: (1) one real fd attached by
the sender (`mem[0]` = an open fd before 0x5c8740); (2) the whole bitmap blob
decodes (all fields present, `[bm+0xc]==0`, `[bm+0x14]==0`, product check
passes); (3) the body ends **before** the trailing u32 (length 0x2c) so the
read at 0x514bdc fails and control reaches 0x514c20. With the trailing u32
present the handler's close is a no-op and the real close is inside 0x726ac0
(0x726b80) **after** mmap.

## 5. Corrected concrete payloads

Common prefix, `hasFormat=0` (identical to the generated sender):

```
00: 00*15                                              ; img (15 used + pad)
10: 04 00 00 00 00 00 00 00                            ; shm size = 4
18: 01 00 00 00                                        ; width  = 1
1c: 01 00 00 00                                        ; height = 1
20: 00 00 00 00                                        ; hasFmt/isBacking/pad
24: 04 00 00 00                                        ; A = 4
28: 04 00 00 00                                        ; B = bytesPerRow = 4 (was 03)
2c: 00 00 00 00                                        ; matchIndex = 0
```
Store a real, mmap-able fd in `mem+0` (e.g. `/dev/zero` or a shm/memfd of
>= 0x1000 bytes) **before** 0x5c8740 and set `mem+8 = 0x1000` so `B*height <=
size` and the map length agree.

* **Close path, no mmap**: same prefix, omit the final `0x711420(enc,4,4)`, so
  the body is 0x2c bytes -> 0x514dcd -> 0x514c20 -> close(attachment fd). Use a
  harmless fd you own; avoid 0/1.
* **Success path (mmap)**: keep 0x2c and append `00 00 00 00` -> 0x514c63.
  With `B=4` and a real fd this should no longer hit the probe511 image fault.

Uncertainty: whether the UIProcess sees the same integer you stored or a
kernel-assigned duplicate depends on the transport (SCM_RIGHTS vs a serialized
int list). 0x7113b0/0x710d20 only move ints; the transfer lives in the
connection writer, not resolved here. With SCM_RIGHTS the target is fresh and
not attacker-chosen (lowest free fd); with raw ints, `close(N)` can hit a
UIProcess fd, but N must already be open there, not in the WebProcess.

## 6. fd 0..3, negative, huge

None of these change blocking behaviour in the decoder: 0x710d20 does not
validate the popped value before storing it as the SharedMemory fd (it only
skips a close for the slot it already overwrote with -1). A negative fd gives
`mmap(...,-1,...)` = EBADF and is skipped by every `test ebx,ebx; js` close
guard (0x514c2d, 0x514d5a, 0x726b62). fd 0/1/2 are UIProcess stdio, 3 is
whatever it opened third (in practice an IPC/event fd) — only meaningful if raw
ints are passed. A huge fd is plain EBADF and the close loop exits because
errno != EINTR. What gates behaviour is the **presence of at least one
attachment** (0x710d20 fails -> 0x5c8770 ok=0 -> 0x58385d -> return at 0x514c56)
and the size check `B*height <= [shm size]`.

## 7. Residual uncertainty

u32 A (handle+0x10 -> ShareableBitmap+0x20) is not an fd and is unused by the
size check; it is almost certainly a pixel/format word (unconfirmed, stripped
binary). Whether the PS5 transport wraps Encoder attachments in SCM_RIGHTS
decides "chosen UIProcess fd" vs "fresh duplicate"; probe511 fits either. The
fault that ended probe511 is most likely the inconsistent
`bytesPerRow=3`/`width=1` bitmap in the BitmapImage path; a rerun with `B=4`,
`size=0x1000` and a real fd separates image-path from transport/fd faults.
