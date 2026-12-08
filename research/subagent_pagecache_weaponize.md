# Subagent report — weaponizing the `tcp_pulloutofband` page-cache deletion

**Date:** 2026-12-01
**Target:** retail PS5 14.00 (`26.06-14.00.00`), WebContent (uid 1, `is_in_sandbox=1`)
**Kernel image:** `dump/kernel_1400/kernel_1400.elf` (text base `0xffffffff80210000`,
VA→file = `VA - 0xffffffff80210000 + 0x10000`)
**Primitive:** CVE-2026-127748 (`tcp_pulloutofband` + loopback `sendfile`),
confirmed on hardware 2026-11-30 (probe64/65).
**Scope:** analysis + probe design only. Nothing was run in this report; no file
outside `research/` was touched; nothing was committed, pushed, uploaded or
published.

**Verdict up front.** The primitive is more precise than the earlier
"16 KiB tail shift" framing: the shift is bounded by one **mbuf page piece**
(at most 0x4000 bytes), and by choosing a target two bytes before a 16 KiB page
boundary the bcopy length is **1**. That turns the primitive into a clean
single-byte write `file[T] := file[T+1]`, or, at other page offsets, a
page-tail left shift of chosen length with the last byte duplicated. A right
shift, insertion, or arbitrary-value write is impossible with any argument
combination. On the current jail the strongest *confirmed* effect is a
deterministic, permission-bypassing page-cache edit of a readable asset
(fonts/certs) — a DoS or parser-confusion primitive, not code execution. The
only route to a check bypass or code execution is a **privileged consumer of a
plaintext, page-resident file** (a config, a string table, or a managed IL
image); the visible code containers are SELF and, per the working model, are
materialized into anonymous memory by the loader, so their page cache is not
the executed code.
Section 5 gives the safe shm validation probe and the exact recipe to apply to
a real target once the consumer map names one.

---

## 0. Evidence rules

- **Confirmed (local):** instruction bytes read out of the 14.00 image with
  Capstone; addresses are file-backed text unless stated.
- **Confirmed (upstream):** FreeBSD `releng/11.4` source and the
  `FreeBSD-SA-26:93` patch (2026-11-17).
- **Confirmed (hardware):** probe64/65 result recorded in
  `research/hardware_results.md` (2026-11-30), and the calibration in
  `PAGE_CACHE_WRITE_CONFIRMED.md` §8.
- **Hypothesis:** explicitly labelled.

---

## 1. The primitive, exactly

### 1.1 Disassembly (verified, not quoted)

`tcp_pulloutofband` at `0xffffffff809eb210`:

```
809eb210  55                          push rbp
809eb211  4889e5                      mov  rbp, rsp
809eb214  53                          push rbx
809eb215  50                          push rax
809eb216  4889d3                      mov  rbx, rdx            ; m
809eb219  0fb75612                    movzx edx, word [rsi+12h] ; th->th_urp
809eb21d  01ca                        add  edx, ecx            ; cnt = off + urp
809eb21f  ffca                        dec  edx                 ; cnt = off + urp - 1
809eb221  781e                        js   panic
809eb223  89d0                        mov  eax, edx
loop:
809eb230  2b4318                      sub  eax, [rbx+18h]      ; eax = cnt - m_len
809eb233  7c32                        jl   found               ; cnt < m_len
809eb235  780a                        js   panic
809eb237  488b1b                      mov  rbx, [rbx]          ; m = m->m_next
809eb23a  89c2                        mov  edx, eax            ; cnt -= m_len
809eb23c  4885db                      test rbx, rbx
809eb23f  75ef                        jne  loop
809eb241  ...                         panic("tcp_pulloutofband")
found:
809eb267  488b7f18                    mov  rdi, [rdi+18h]      ; so->so_pcb (inpcb)
809eb26b  488b4310                    mov  rax, [rbx+10h]      ; m->m_data
809eb26f  89d1                        mov  ecx, edx            ; cnt (within this mbuf)
809eb271  f7d2                        not  edx
809eb273  488b7f30                    mov  rdi, [rdi+30h]      ; inp->inp_ppcb (tcpcb)
809eb277  440fb60408                  movzx r8d, byte [rax+rcx] ; deleted byte
809eb27c  488d3408                    lea  rsi, [rax+rcx]      ; bcopy dst = cp
809eb280  448887fd000000              mov  [rdi+0fdh], r8b     ; tp->t_iobc
809eb287  808ffc00000001              or   byte [rdi+0fch], 1   ; TF_OOB
809eb28e  488d7c0801                  lea  rdi, [rax+rcx+1]    ; bcopy src = cp+1
809eb293  035318                      add  edx, [rbx+18h]      ; edx = m_len - cnt - 1
809eb296  e87565a7ff                  call 0xffffffff80461810  ; bcopy
809eb29b  ff4b18                      dec  dword [rbx+18h]     ; m_len--
809eb29e  f6431d02                    test byte [rbx+1dh], 2   ; M_PKTHDR
809eb2a2  7403                        je   ret
809eb2a4  ff4b30                      dec  dword [rbx+30h]     ; m_pkthdr.len--
809eb2a7  ...                         add rsp,8; pop rbx; pop rbp; ret
```

Register order at the `bcopy` call: `rdi = cp+1`, `rsi = cp`, `rdx = len`.
FreeBSD's `bcopy` is `bcopy(const void *src, void *dst, size_t len)` — source
first, unlike `memcpy` — and it handles overlap with `memmove` semantics (the
observed hardware result is a clean shift, not a naive byte-propagation). The
call is therefore exactly

```c
bcopy(cp + 1, cp, m_len - cnt - 1);   /* src = cp+1, dst = cp */
m_len--;
```

which is a left shift: the byte at `cp` is deleted and the window shifts left
by one. (Reading the registers as `memcpy(dst, src, len)` would incorrectly
predict a right shift; the hardware result and the FreeBSD signature both
confirm the left shift.)

### 1.2 How `cnt` is derived

`cnt` starts at `off + th_urp - 1`, where `off` = the caller's `drop_hdrlen`
(the IP + TCP header length; 40 for plain IPv4). The loop subtracts each
`m_len` and advances `m_next` until `cnt < m_len`. At the carrier mbuf, `cnt`
is therefore the **offset within that mbuf's `m_data`**. Equivalently, in TCP
payload coordinates, the target is at `th_urp - 1` from the start of the
segment's payload. `off` cancels out; it only accounts for the header bytes.

### 1.3 The shift length

With `cnt` the carrier-relative offset and `m_len` the carrier length,

```
L = m_len - cnt - 1
```

and the write is `d[T+i] = d[T+i+1]` for `i = 0 .. L-1`, where `T = m_data+cnt`.
Since `cnt < m_len`, `L >= 0`. The byte at `T+L` (the end of the window) is
**not written**; it is the source of the last write and therefore appears twice
(at `T+L-1` and at `T+L`). The byte originally at `T` is lost.

Special cases:

| `cnt` | `L` | Effect on the page cache |
|---|---:|---|
| `m_len-1` | 0 | none (only `m_len--`) |
| `m_len-2` | 1 | `file[T] := file[T+1]`, exactly one byte changes |
| `0` | `m_len-1` | whole page piece shifts left, last byte duplicated |

### 1.4 The carrier is one page piece, not the whole file

`vn_sendfile` (`0xffffffff80a413e0`) builds the sendfile mbuf chain one
**16 KiB page** at a time. The relevant instructions:

```
80a4205f  4181e0ff3f0000      and  r8d, 3fffh          ; off & PAGE_MASK
80a42085  b800400000          mov  eax, 4000h          ; PAGE_SIZE = 16 KiB
80a4208a  482b8520feffff      sub  rax, [rbp-1e0h]     ; 0x4000 - page offset
80a42098  4839d0              cmp  rax, rdx
80a420a2  480f4cd0            cmovl rdx, rax           ; min(len, page remaining)
...
80a4219e  41c7878800000000400000  mov dword [r15+88h], 4000h ; ext_size
80a42219  4d85ed              test r13, r13
80a4221c  480f448d20feffff    cmove rcx, [rbp-1e0h]    ; first piece: page offset
80a42227  49894f10            mov  [r15+10h], rcx      ; m_data
80a4222b  4d85ed              test r13, r13
80a4222e  7413                je   ...
80a42230  84c0                test al, al
80a42232  4489c0              mov  eax, r8d
80a42235  b900400000          mov  ecx, 4000h
80a4223a  0f45c1              cmovne eax, ecx
80a4223d  41894718            mov  [r15+18h], eax      ; m_len
```

So on the send side the chain is one mbuf per 16 KiB page (the first mbuf is
shortened to the page offset; the last by the file tail). `m_copym`
(`0xffffffff80c28e20`) preserves the `M_EXT|M_RDONLY` page reference, so the
receive-side segment is a chain of page pieces. **The carrier mbuf therefore
ends at `min(segment end, page end)`**, and `L` is the distance from the target
to that end minus one:

```
E = min(seg_end, page_end)
L = E - T - 1
```

This corrects two earlier statements:

- The collateral is **not** always "the rest of the 16 KiB page". It is the
  rest of the *segment mbuf*, which is at most the page tail.
- The observed calibration at file offset `0x5ffe` (`4d 3a bb 12` →
  `4d 3a 12 b6`) is exactly `L = 2` with `E = 0x6001`. `0x6000` is **inside**
  the 16 KiB page `0x4000..0x7fff` (the older note calling `0x5000` a page is
  4 KiB thinking), so this is a direct hardware measurement of a segment end
  inside a page — not a page boundary — and it confirms `L = E - T - 1`.

### 1.5 The target formula (and the 64 KiB unsent window)

Let `X` be the `sendfile` file offset, `F` the number of file bytes sent, `P`
an optional normal-data prefix before the `sendfile`, and `Q` an optional
normal-data suffix after it. The urgent byte is at stream offset
`S = P + F + Q`. `tcp_output` writes

```c
th_urp = (u_short)(snd_up - snd_nxt);   /* = (S + 1 - snd_nxt) mod 2^16 */
```

for each segment with `snd_up > snd_nxt`, with no `difference < 65536` guard.
Let `s0` be `snd_nxt` when the OOB is queued (the initial in-flight; the
empirical `W` below). As the drain advances the segment start `s` from `s0`
upward, the first segment that passes the caller's `th_urp <= tlen` test is the
first one where `S + 1 - s` crosses a multiple of 65536 from above. Its target
stream offset is

```
t* = S - m*65536,     m = floor((S - s0) / 65536)
```

so

```
t*  in  [s0, s0 + 65536)
```

**The deletion always lands in the first 64 KiB of stream data that was
unsent when the OOB was queued.** This is the central spatial constraint. The
earlier shorthand "target = S - 65536" is only the `m = 1` special case; for a
deep `S` the first wrap is at a higher `m`, and the target is still within
64 KiB of `s0`, not 64 KiB below `S`.

The file offset is `T = X + (t* - P)`. Given a desired `T`, choose
`t* in [s0, s0+65536)` and `P, X >= 0` with `t* = P + T - X`, then

```
S     = t* + 65536            (m = 1; any S = t* + m*65536 works)
F + Q = S - P = T - X + 65536
```

A simple placement that works for every `T` is to put the target at
`t* = s0`:

```
if T <  s0:   X = 0,        P = s0 - T,   t* = s0
if T >= s0:   X = T - s0,   P = 0,        t* = s0
S = s0 + 65536,  F + Q = S - P
```

For `T >= s0` this starts the `sendfile` at file offset `X = T - s0`, so the
target is the byte at file-relative offset `s0` (the first unsent byte), and
the urgent byte is 64 KiB later. For `T < s0` the same target stream offset is
reached with a normal-data prefix of `s0 - T` bytes and `X = 0`. The file
extent must contain `T`; if it does not contain `T + 65536`, append normal
filler `Q` (the target formula only needs `F + Q`).

The confirmed run had `P = Q = 0`, `X = 0`, `F = S = 0x154e8`; with
`s0 <= 0x54e8`, `m = 1`, `t* = 0x54e8`, and the hardware showed exactly that.
The calibration run `S = 0x15ffe` gave `t* = 0x5ffe`, consistent with the same
`m = 1` and `s0 <= 0x5ffe`.

**Empirical `s0` (the initial in-flight window).** `T = 0x54e8` worked and
`T = 0x2ffe/0x3000` did not (probe64/65 and the calibration), so
`s0 ≈ W ∈ (0x3000, 0x54e9]` on the confirmed socket shape. This is the only
constraint on the placement; the `X`/`P` rules above lift it, so any file
offset is reachable, including offset 0.

### 1.6 Page size and mapping

`PAGE_SIZE = 0x4000` (16 KiB) is used by `sendfile`, `madvise`, and the VM
(`research/hardware_results.md` 2026-11-30, `free_stack` section). The sf_buf
KVA computation at `0x80a4214b..0x80a42190` uses the direct-map base
`0xffff800000000000` and the vm_page field at `[r14+0x30]`; it is the KVA of
the page-cache page, not a copy. `M_RDONLY` is set on the mbuf by design
(`or eax, 0x900` at `0x80a420d2`) and is preserved by `m_copym`, and
`tcp_pulloutofband` never tests it. That is the bug.

---

## 2. Controllability and precision

### 2.1 Spatial precision

- **1 byte.** `T` is chosen by `X`, `F`, `Q`, and `m`; all are byte-granular.
- Reachable in any readable regular file (vnode or POSIX shm; `vn_sendfile`
  accepts `DTYPE_SHM` at `0x80a4141a`).
- The file must contain the target `T`; if it does not extend 64 KiB past it,
  append `Q` normal bytes. The `sendfile` offset `X` places the target at the
  first unsent stream offset `s0` (§1.5), so deep file offsets are reached by
  starting the `sendfile` at `X = T - s0`, not by sending more file bytes.

**Precision summary**

| dimension | achievable |
|---|---|
| target offset | 1 byte, any readable file offset (prefix or `sendfile` offset lifts the 64 KiB window limit) |
| shift length `L` | `0 .. 0x3fff`; `L = 1` at `page_end - 2` (or via §2.4) |
| written value | `file[T+1]` (the right neighbour) only |
| number of edits | unbounded (one connection + OOB per edit) |
| right shift / insert / arbitrary value | **impossible** (see §2.5) |

### 2.2 The clean single-byte write (`L = 1`)

The page-tail anchor: choose `T` two bytes before a 16 KiB page boundary,

```
T = page_base + 0x3ffe      (i.e. page_end - 2)
```

Then the carrier page piece ends at `E = page_end` unless the segment boundary
happens to be exactly `page_end - 1`. In the normal case `L = 1` and

```
file[page_end-2] := file[page_end-1]
```

with **no other byte in the file changed**. The only failure mode is
`seg_end = page_end - 1` (then `L = 0`, no change). Segment ends are set by
`tcp_output` (`len = min(MSS, sbavail, window)`), so the failure is a
~`1/MSS` coincidence (~1/16 000 for a 16 KiB MSS); a retry on a new connection
(or the next page) clears it. The hardware calibration already shows that
segment ends can land inside a page (`E = 0x6001`), so this is a real
constraint, not a hypothetical.

This is the strongest form of the primitive: a deterministic one-byte write
whose value is the right neighbour's byte.

### 2.3 The page-tail shift (`L = k`)

For a target at page offset `t`, the normal `L` is `page_end - T - 1`, which is:

```
file[T+i] = file[T+i+1]   for i = 0 .. L-1
file[T+L] unchanged        (so file[T+L-1] == file[T+L], a duplicate)
```

So the operation deletes `file[T]`, shifts the page tail left by one, and
duplicates the page's last byte at the end. If the page tail after the target
is zero padding (common at EOF or in string heaps), the duplicate is `0x00`
and the collateral is invisible. This is the form to use for a **NUL
terminator deletion**: the NUL at `T` is overwritten by the first byte of the
next string, the whole tail shifts, and the strings merge. The tail must fit
inside the same 16 KiB page (the shift cannot cross a page boundary).

### 2.4 `L = 1` at an arbitrary offset (advanced)

Two ways, both need calibration but no new bug:

1. **Window-edge / cwnd alignment.** `tcp_output` starts the next segment at
   `snd_nxt`. If the target is placed exactly at `snd_nxt` and the sender is
   allowed to send only 2 bytes (a 2-byte window opening / cwnd slot), the
   segment is `[T, T+1]`, `m_len = 2`, `cnt = 0`, `L = 1`. This needs the
   in-flight window `W` and the ACK/window dynamics to be measured per boot;
   it is a refinement, not required for the page-tail anchor.
2. **Calibrated two-shot.** Do a first deletion on a scratch object at a known
   target near a page boundary, read the run length and recover the segment
   lattice phase `E mod MSS` for that connection, then choose the prefix `P`
   for a second `send(OOB)` on the *same* connection so that
   `P + T - X = E - 2`. The lattice is fixed for the connection, so the second
   shot gets `L = 1`. This is more code but gives arbitrary-offset `L = 1`
   without relying on the page boundary.

Both are optional. The page-tail anchor is enough for the validation and for
the string-merge recipe.

### 2.5 Impossible operations

- **Right shift / insertion:** the only memory write is
  `bcopy(cp+1, cp, L)` with `L >= 0`; every written byte comes from its right
  neighbour. `m_len--` only shrinks. There is no path that writes `cp+L+1` or
  grows `m_len`. No combination of `off`, `th_urp`, `m_len`, `m_data`, or
  `M_PKTHDR` changes the direction. So no right shift, no insert, no
  arbitrary-value write.
- **Cross-page shift:** the carrier mbuf is a page piece; the shift stops at
  `min(seg_end, page_end)`. A string/struct that crosses a 16 KiB boundary
  cannot be shifted as one unit.
- **Out-of-file write:** the sf_buf maps a page of the file; the shift stays
  in that page. There is no adjacent-object overwrite.
- **Value synthesis:** the reachable byte values at a position are copies of
  bytes that already existed to the right. The multiset of bytes in the page
  can only lose distinct values (the deleted byte) and duplicate others. No
  new byte value can be created.

### 2.6 Amplification: repeated deletions and the duplicated byte

- **Idempotence at `L = 1`:** applying `file[T] := file[T+1]` repeatedly at the
  same `T` does nothing new.
- **Prefix shift with padding:** apply `r` deletions at the same `T` with the
  same window end `E` (fresh connection per shot, same `T`/`E`). After `r`
  shots:

  ```
  [T .. E-1] = orig[T+r .. E-1] + orig[E-1] * r      (r <= L+1)
  ```

  So `r` bytes at `T` are deleted and the last `r` bytes of the window become
  the window's last byte. If `E-1` is zero padding, this is a clean multi-byte
  deletion with zero fill. If `E-1` is a chosen byte `b`, this is a way to
  **paint a suffix with repeated `b`** — useful for zeroing a flag/length
  region, but the value is not arbitrary.
- **Composing `L = 1` shots:** applying `L = 1` at `T`, `T+1`, ..., `T+r-1`
  is equivalent to one left shift of `[T, T+r]` with the last byte duplicated.
  It is the same reachable set as one `L = r` shot, at the cost of `r`
  connections. It does not add capability, only a way to build a shift when
  only `L = 1` is available.
- **"Synthesize a sequence by shifting an existing one left":** yes, but only
  in the weak sense that a subsequence already present at `T+d` can be moved to
  `T` by `d` deletions at `T`, with the window tail padded/duplicated. The
  sequence must already exist in the same page; no new byte values appear.
  This is enough to *promote an allowed value over a denied one* when both
  are present in the page (e.g. a `0x01` flag later in the page), but it is not
  an arbitrary write.

---

## 3. Trick survey: what has been built from page-cache edits

The reusable ideas, and how they transfer to a one-byte left-copy:

### 3.1 Dirty COW (CVE-2016-5195) and Dirty Pipe (CVE-2022-0847)

Both are page-cache writes to files the caller may only read. Public exploits
target `/etc/passwd`, `authorized_keys`, and setuid binaries: the write
bypasses file permissions because it happens in the page cache, and a
privileged consumer later reads/executes the cached page. Dirty Pipe is the
closest analogy: a controlled offset write into a read-only file's page cache,
no race needed.

**Transfer:** our primitive has the same *position* in the system (permission
bypass, coherent with mmap, visible to a later consumer) but a far weaker
*value* channel (one byte, neighbour copy / left shift). The exploitable
pattern is therefore not "write a script into a setuid file" but "change one
field that a privileged consumer trusts".

### 3.2 NUL-terminator deletion / string merge

Classic uses: append to a path (`"/data\0" + "/../.."` → `"/data/../.."`),
defeat an exact-match or suffix check (`".txt\0"` + `".php"`), merge a command
or MIME string, or turn a denied name into an allowed one when the strings are
adjacent in a string pool. With a one-byte left-copy the NUL at `T` is
overwritten by `string2[0]`, and the rest of `string2` is already contiguous,
so the merge is complete and the tail after `string2` is unchanged. With a
page-tail shift the NUL is deleted and the whole tail shifts, which is the
same result plus tail padding.

**Transfer:** excellent, *if* the string is in a page a privileged consumer
parses. The page-tail shift gives a clean merge when the tail is zero padding.
This is the best one-byte trick for our value channel.

### 3.3 Length and flag bytes

- `len: u8` 0x01 followed by 0x02 → copy-left gives 0x02 (off-by-one).
- `enabled: u8` 0x00 followed by 0x01 → gives 0x01 (feature on).
- A parser that trusts a table length (font/save/media header) can be pushed
  into an over-read/over-allocate by a length byte change to the neighbour.

**Transfer:** good, and the neighbour value can be chosen if the attacker
controls the file layout (e.g. a user-owned save/shm file read by a privileged
service). Without control of the neighbour, it is a 1-in-256 guess.

### 3.4 Pointer low byte / code-opcode adjacency

A one-byte copy can change a function-pointer/vtable low byte to the next
byte, redirecting within a 256-byte window, or change an opcode to the next
instruction byte. For code, the useful pairs are rare: `jne` (0x75) → `je`
(0x74) is a **decrement**, not a neighbour copy, and the following byte is the
branch displacement, not the other opcode. A `L > 1` shift desynchronizes
variable-length x86-64 and destroys everything after the target. There is no
systematic branch/check patch.

**Transfer:** essentially none for code; only a targeted pointer-low-byte
change in a *data* table with a favourable neighbour.

### 3.5 Verify-then-use / page-cache poisoning

If a verifier reads a file, then a consumer reads it again later, a persistent
page-cache edit in between bypasses the check (a TOCTOU without a race). This
is the classic "package verified, then executed" pattern. On PS5 the SELF
loader verifies and maps inside one `exec`/load path, so there is no window;
a userland config/asset verifier that re-opens the file later would be
vulnerable to a persistent edit.

**Transfer:** relevant only to a userland verifier/consumer split; not to the
SELF loader.

### 3.6 What does not transfer

- Arbitrary byte/string write (Dirty COW/Pipe can write chosen bytes; we can
  only copy-left/delete).
- Writes that grow a file, cross a page, or insert data.
- Kernel R/W: the write targets a file-backed page, not kernel metadata; the
  page is mapped by sf_buf only because `sendfile` chose it.
- Disk persistence: the app tree is read-only; the edit lives in the page
  cache until eviction/reboot. That is enough for a consumer that reads soon,
  but not for a later cold boot.

---

## 4. Applying it to the PS5 jail

### 4.1 What is readable

From probe170–174 (`research/hardware_results.md` 2026-12-01):

```
/                         MgFI0jekvB (random app dir), system_tmp, dev, user, av_contents
<app>/common              font2  lib  cert  font
<app>/common_ex           font2  lib
```

`/user` contains `system` and `home`; `/system_tmp`, `/av_contents`, `/dev`
have not been enumerated at file granularity. There is no `/system`, so the
RCMgr registry DB (debug menu) is not in the jail. A separate subagent is
mapping which privileged process consumes which file; this report does not
duplicate that and treats the consumer as a parameter.

### 4.2 The SELF problem, quantified

Every code container in the tree starts with `54 14 f5 ee` (SELF/PRX):
`libSceAgc.sprx` 0x17f5a, `citroncore.elf` 0x7aad4, the five managed
`Sce.Vsh.*.dll.sprx` files, and `libSceNKWebKit.sprx` (0x18e524e container vs
0x3963c10 decrypted ELF). The working model — from the container-vs-decrypted
size evidence and the standard PS4/PS5 `selfimgact` shape — is that the loader
decrypts/decompresses segments into memory before mapping, so the page cache
holds the *container*, not the executed image. Therefore:

- A page-cache edit of a SELF container is **not** a code patch. It can only
  change what the loader decrypts on a *future* load, and the SELF signature
  (over the header and segment digests; the exact algorithm is not verified
  here) rejects the change. A 1-byte edit cannot repair the signature; the
  header signature and the per-segment hashes are many bytes and are not in
  the same page as most targets.
- A running privileged process's SELF code is anonymous decrypted memory, so
  the edit is invisible to it.
- `libSceNKWebKit.sprx` is compressed as well (0x18e524e → 0x3963c10), so even
  a signature bypass would need a decompressor-consistent edit.

**Quantified code-patching verdict:** hopeless for the visible tree. Even if a
container were plaintext and file-backed, a mid-page target gives `E[L] ≈
0x1fff` bytes of shifted x86-64, which is a desynchronized instruction stream,
not a patch; the `L = 1` form only copies the neighbour byte, which has no
systematic ability to flip a branch (the opcode delta is ±1, not a copy) and
the branch displacement changes anyway. There is no reliable one-byte
code patch.

### 4.3 Fonts and certificates

Fonts (`common/font`, `common/font2`) are plaintext OTF/TTF (the confirmed
probe read `SST-Roman.otf` directly). They are parsed by FreeType/HarfBuzz in
the browser process. A page-tail shift in a font table is a data-only edit:
it can change a glyph, a name, or a length field, causing a parse error or a
render glitch. A *security* effect requires a font-parser bug; the primitive
can supply a malformed table, but no such bug is in hand, and the parser runs
at the same privilege as WebContent unless the browser's UI process parses it.

Certificates (`common/cert`) are DER/PEM. A shift corrupts the DER length
structure or a signature, which makes verification fail (DoS), not bypass.
A trust anchor is self-signed and often not signature-checked, but changing
its public key breaks every chain; changing its name does not affect trust;
removing a name constraint could broaden trust only for a leaf the attacker
already has from that CA. Not a practical bypass.

**Verdict:** same-privilege DoS/parser-confusion only. The strongest
*confirmed* effect on the current tree is here.

### 4.4 Managed shell DLLs (`common_ex/lib`)

This is the most interesting conditional target. The five `Sce.Vsh.*.dll.sprx`
files are the managed shell library set. If (a) the SELF payload is plaintext
IL (`MZ`/`BSJB` visible in the page cache, not encrypted), (b) the runtime maps
the assembly file-backed rather than decompressing it into anonymous memory,
and (c) a method is JIT-compiled *after* the edit (Mono JITs lazily), then a
page-cache edit of the IL/string heap is live code/data in a process that may
be more privileged than WebContent. The managed `Sce.Vsh.Registry.dll.sprx`
name makes a registry-path/string edit especially attractive.

None of (a)–(c) is confirmed. The first step is a read-only reconnaissance
probe (Section 5.4): read the first 4 KiB and the last 8 KiB of each
`Sce.Vsh.*.sprx`, and look for `MZ`, `BSJB`, `PE\0\0`, printable config
strings, NUL runs, and `\0/` / `\0..` adjacencies. If the payload is
high-entropy/encrypted, close the lane.

### 4.5 Config-like files (`/user/system`, `/system_tmp`, `av_contents`)

The root listing shows `/user` with `system` and `home`, and a `system_tmp`
directory. These are the only plausible homes for a privileged config/key
file in the jail. They have not been enumerated. If a text/registry-like file
lives there, is readable from WebContent, and is re-read by a privileged
service, the NUL-merge / flag-byte recipes apply directly. This is the
consumer-map subagent's question; the page-cache recipe is ready for it.

### 4.6 Verdict: strongest achievable effect

1. **Confirmed, no new consumer:** a deterministic, permission-bypassing,
   1-byte page-cache write (`file[T] := file[T+1]`) or a page-tail left shift
   of chosen length in a readable asset. Effect: asset corruption, parser
   confusion, DoS. Not code execution, not a privilege bypass.
2. **Conditional on a privileged consumer of a plaintext page-resident file:**
   a check bypass via NUL merge (path/extension/key), a length/flag flip, or a
   pointer-low-byte redirect in a data table. This is a real data-only sandbox
   escape primitive, but it needs the consumer to exist and to read the file
   after the edit.
3. **Code execution:** only with a plaintext file-backed executable/IL image
   (not a SELF) or a separate parser bug. Not achievable from the visible
   tree as it stands.
4. **Kernel R/W:** no. The write is confined to a file page.

This is an honest ceiling: the primitive is a precise page-cache byte editor,
not a code-execution primitive.

---

## 5. Concrete plan

### 5.1 Stage 0 — safe shm validation (`payload.probe199.js`, designed)

Goal: prove `L = 1` at a page-tail target on a self-owned object, with a
prediction that can be checked byte-for-byte. No system file is touched.

Shape (single round; fd base 5/8/9/10 as in probe64/65; use the dynamic-fd
variant if the base shifts):

```
shm_unlink("/p199")
socket(AF_INET, SOCK_STREAM)                  -> srv = 5
bind(srv, 127.0.0.1:0); listen(srv, 1); getsockname(srv, saOut, &len)
socket(AF_INET, SOCK_STREAM)                  -> cli = 8
connect(cli, saOut, 16); accept(srv)          -> conn = 9
shm_open("/p199", O_CREAT|O_RDWR=0x202, 0600) -> fd = 10
ftruncate(fd, 0x1c000)
write(fd, pat, 0x8000) x3; write(fd, pat, 0x4000)   # 0x1c000 bytes
fchmod(fd, 0444)                               # soft; ignore error
close(fd); shm_open("/p199", O_RDONLY=0, 0)    -> fd = 10
setsockopt(cli,  SOL_SOCKET, SO_SNDBUF, &(0x1bffe+0x10000), 4)
setsockopt(conn, SOL_SOCKET, SO_RCVBUF, &0x10000, 4)
setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &{1s,0}, 16)
sendfile(fd, cli, 0, 0x1bffe, NULL, &sbytes, 0)   # stack_args:[0]
sendto(cli, "A", 1, MSG_OOB=1, NULL, 0)
close(cli)
recvfrom(conn, drain, 0x4000, 0, NULL, 0) x9      # 0x24000 >= S
lseek(fd, 0x8000, 0); read(fd, after, 0x4000)
shm_unlink("/p199")
```

`pat(i) = (i*73 + 0x5a) & 0xff`. `S = 0x1bffe`, `m = 1`, target
`T = S - 0x10000 = 0xbffe` — the second-to-last byte of page `0x8000`, which
is sf_buf-backed and well beyond the initial in-flight window. The page-tail
anchor predicts `L = 1`.

**Expected readback at `0xbffc..0xbfff`:**

```
before:  36 7f c8 11
after :  36 7f 11 11
```

(`pat(0xbffe) = 0xc8`, `pat(0xbfff) = 0x11`.) The only mismatch is at file
offset `0x3ffe` within the read page, with the value `0x11`. `NO_CHANGE` means
either `L = 0` (a segment boundary landed at `0xbfff`) or the shm path did not
produce an sf_buf-backed page; retry on a new connection or on page `0xc000`
(target `0xfffe`).

### 5.2 Stage 1 — NUL-merge validation on shm (`payload.probe200.js`)

Craft one page (`0x8000..0xbfff`) with a path prefix and a traversal suffix,
then delete the NUL:

```
0xbf00:  "/data\0"
0xbf06:  "/../../system\0"
rest of the page: 0x00
```

Target `T = 0xbf05` (the NUL after `/data`), `F = T + 0x10000 = 0x1bf05`
(file size 0x1c000). The page-tail shift has `L = 0xbfff - 0xbf05 = 0xfa`
(250). Expected after the edit at `0xbf00`:

```
"/data/../../system\0"   followed by zeros
```

This proves the exact security-relevant transformation — a safe path prefix
merged with a traversal suffix — on a self-owned object, with no consumer.
It also proves that the page-tail shift reaches a mid-page target and that the
zero padding absorbs the `L` bytes of collateral.

### 5.3 Stage 2 — calibration

On a scratch page, vary the target offset (`0x8ffe`, `0x9ffe`, `0xaffe`,
`0xbffe`) with the same `S`/`F` and record the first mismatch and the run
length. `E = T + L + 1` gives the segment-end lattice for that connection.
This is needed only for the advanced arbitrary-offset `L = 1` methods
(Section 2.4); the page-tail anchor needs no calibration.

### 5.4 Stage 3 — real target selection

**Chosen target (conditional on the consumer map).** The target class is a
**NUL terminator at the end of a path/key string in a page-resident plaintext
file that a privileged process re-reads**. The default candidate is the managed
shell registry wrapper `common_ex/lib/Sce.Vsh.Registry.dll.sprx` (its IL or
string heap) if the recon finds plaintext IL; the alternate is a text/key file
under `/user/system`. The concrete offset is the NUL itself, and the edit is a
page-tail shift (`T = NUL`, `E = page_end`), so the two adjacent strings merge
with zero padding as the collateral. **Unconditional validation target:** the
self-owned shm page at `0xbffe` (probe199), which proves `L = 1` with the
predicted `c8 11 → 11 11`.

Reconnaissance (read-only, safe):

1. Open each candidate under `<app>/common/cert`, `<app>/common/font`,
   `<app>/common_ex/lib`, `/user/system`, `/system_tmp`, `/av_contents`.
2. Read the first 4 KiB and the last 8 KiB, and dump them to `POC_OUT`.
3. In the stage, scan for:
   - `MZ` / `BSJB` / `PE\0\0` → plaintext PE/IL (managed DLL lane live);
   - `\0/` or `\0..` → a NUL followed by a path/traversal (NUL-merge target);
   - long `0x00` runs after a string → page-tail padding for a clean shift;
   - printable key/value text → config lane.
4. Pick the first candidate where the NUL/string and at least the string tail
   are in the **same 16 KiB page**, and the page tail after the string is zero
   or benign.

The chosen edit is then, with `s0 ≈ W` bounded from above (the probe64/65
bound `s0 <= 0x54e8` is safe; overestimating `s0` is harmless, underestimating
puts the target in already-sent data):

```
T = offset of the NUL
if T <  s0:  X = 0;          P = s0 - T
else:        X = T - s0;     P = 0
S = s0 + 0x10000
F + Q = S - P
```

For a deep `T` (e.g. a string at 0x5a000), `X = T - s0` starts the
`sendfile` just before the string, so the string lands at the first unsent
stream offset; sending from offset 0 instead would target `T - k*0x10000`,
not `T`. Use `Q` normal bytes if the file ends within 64 KiB after `T`.

The same socket shape as probe199 is used (small receive window, OOB after the
sendfile, close, drain). The expected bytes: `string1 + string2` merged, the
NUL gone, zeros shifted, page last byte duplicated (0x00 if padding).

Consumer/effect, by target class:

| target | edit | expected effect |
|---|---|---|
| config path prefix + traversal | delete NUL | prefix check passes, resolved path escapes |
| extension allowlist | delete NUL | `".txt"` + `".php"` merges to `".txt.php"` (check-dependent) |
| registry/key name pool | delete NUL | lookup lands on a different key |
| length byte (neighbour known) | `L=1` at page_end-2 of its page | parser over/under-reads |
| flag byte (neighbour 0x01) | `L=1` | feature/check enabled |
| managed IL string/token | delete NUL or `L=1` | method/branch/string changed at next JIT |

If the recon finds no plaintext file with a useful adjacency, stop: the
strongest effect is Stage 0/1 asset corruption, not escalation.

### 5.5 Safety and rollback

- Stage 0/1 only touch an shm object created and unlinked by the probe.
- Never target a font/cert/SELF that the browser is currently using for a
  first test; a page-tail shift of a live page can crash the consumer.
- The edit is page-cache only; there is no disk writeback on the read-only
  app tree. A reboot (or page eviction) restores the file. Keep the target
  page resident until the consumer reads it.
- Use `SO_RCVTIMEO`/`MSG_DONTWAIT` so a failed setup cannot hang the ROP
  chain; use the `POC_PREV`/dynamic-fd pattern if the fd base shifts.
- The `sendfile` 7th argument is on the stack; use `stack_args:[0]` and the
  corrected `pop_rdi` bridge (probe48/50+), not the pre-fix chain.

### 5.6 Validation checklist

- [ ] probe199: `HIT off=0xbffe|got=0x11|run=1`, no other mismatch.
- [ ] probe200: `"/data/../../system"` visible at `0xbf00` after the edit.
- [ ] calibration: `E = T + L + 1` consistent across targets.
- [ ] recon: at least one plaintext candidate with a NUL/string in one page.
- [ ] consumer map (other subagent): a privileged process reads/maps that
      file after the edit.
- [ ] only then: the real edit, with a rollback/reboot plan.

---

## 6. Open questions and dependencies

1. **Consumer map.** The whole escalation depends on a privileged process
   directly reading/mapping a jail file. That is `subagent_jail_consumers.md`;
   this report treats it as a parameter.
2. **Managed DLL plaintext.** Are the `Sce.Vsh.*.dll.sprx` payloads plaintext
   IL, and does Mono map them file-backed with lazy JIT? The recon probe in
   §5.4 answers the first half; the second needs the consumer map.
3. **`/user/system` and `/system_tmp` contents.** Not enumerated; the most
   likely home of a privileged config/key file. A read-only `getdents` walk is
   the next safe step.
4. **`open` path filter.** If `open` (5) bypasses the Sony path filter (it is
   not cap-gated; `openat` checks cap 0x2ab), the target set expands to
   `/system`. Those libraries are SELF too, so the SELF problem remains, but a
   `/system` config/key file would change the picture.
5. **Initial window `W` and MSS.** `W ∈ (0x3000, 0x54e9]` is inferred from the
   probe64/65 and calibration runs; a per-boot calibration is cheap.
6. **Page-cache eviction.** A long delay between the edit and the consumer
   read can evict the dirty page (no writeback on the read-only mount), losing
   the edit. Keep the target page resident (the consumer should read soon).

---

## 7. References / local artefacts

- `research/subagent_sendfile_oob.md` — kernel verification, trigger shape,
  probe198 design.
- `research/hardware_results.md` 2026-11-30 — probe64/65 confirmation and the
  `0x5ffe` calibration.
- `PAGE_CACHE_WRITE_CONFIRMED.md` — confirmed primitive and §8 calibration.
- `research/pivot_findings.md` — jail inventory and the consumer question.
- `research/prolapse_build.md` §31–35 — app-tree walk.
- `document/en/ps5/src/poc/payload.probe64.js`, `payload.probe65.js` — the
  confirmed trigger.
- `dump/kernel_1400/kernel_1400.elf` — 14.00 image (text base
  `0xffffffff80210000`).
- FreeBSD `releng/11.4`: `sys/netinet/tcp_input.c` (`tcp_pulloutofband`,
  `tcp_do_segment`), `sys/netinet/tcp_output.c` (`th_urp`),
  `sys/kern/kern_sendfile.c`, `sys/kern/uipc_mbuf.c` (`m_copym`).
- FreeBSD-SA-26:93 / CVE-2026-127748 (2026-11-17) and the `tcp-14.patch` fix.
