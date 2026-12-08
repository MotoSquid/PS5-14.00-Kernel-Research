# netcontrol 0x2xxxxxxx + rtsock request side — second pass (PS5 14.00)

**Status:** static only, 2026-12-01. No hardware, no probes, no commits.
**Image:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, `J03984597`).
Text `0xffffffff80210000` @ file `0x10000`; R/O `0xffffffff80ef0000` @ `0xcf0000`;
RW `0xffffffff81c95000` @ `0x1a95000`. `FUN_80461810(src,dst,n)` = `bcopy`;
`FUN_80460ce0(dst,src,n)` = `memcpy`; `FUN_80460c20(p,n)` = `bzero`.
**Prior work:** `subagent_lifetime_sweep.md` §4, `subagent_uaf_field_frees.md`,
`subagent_netcontrol.md`, `subagent_netevent_audit.md`, `subagent_rtm_leak.md`,
`hardware_results.md` 2026-12-01.
**Scope asked:** (1) every `0x2xxxxxxx` netcontrol command, looking for a
*deterministic* write / type confusion / handle-refcount error / OOB that is not
the known `cmd 0x20000024` peer race; (2) the rtsock `route_output`
request/copy-in side — is CVE-2026-3038 a write on 14.00 or only the over-read.

---

## 0. Bottom line

* **netcontrol: no new deterministic memory-safety bug.** I re-derived the whole
  `0x2xxxxxxx` jump table (it is `0x20000002..0x20000027`, 0x26 entries — the
  bound is `cmp eax,0x25` at `0xffffffff80cf4248`, table `0xffffffff81b143a0`).
  Only 8 of those commands do anything; each is audited in §2. The writes they
  perform are: bounded `bcopy` from the 0xa0 M_TEMP buffer into two small global
  config structs (`0x28`/`0x40`), a `socket+0x490 = ifp` store, a `bzero` of one
  0x20 slot, the netevent `memcpy(slot,desc,0xa0)` (validator is read-only, index
  check is unsigned), and the peer-link stores. The only dangling-pointer use is
  still the **slot table consumer** (`0x80cf3a70`, and the second, less-known
  consumer `0x80cf48e0` = `cmd 0x10000002`), and neither can be made to write
  through a freed socket without a free that is itself protocol/race gated.
* **rtsock: the reply builder is write-bounded — CVE-2026-3038 on 14.00 is the
  over-read, not a stack smash.** The fill copy is guarded by
  `SA_SIZE(sa_len) <= remaining_capacity` (`0x80d07830` / `0x80d07833`, copy at
  `0x80d07884`), so `sa_len=0xff` can only copy *from* the 128-byte stack
  `sockaddr_storage` (the 0xe4-byte leak), never past the reply buffer.
  **But the request/copy-in side does have two write sites the earlier
  "read-only" verdict missed**, both reached before any route lookup:
  1. **`sa6_recoverscope` fixed-offset write** on a *short* `AF_INET6`
     `sockaddr` at the tail of the `M_TEMP` request copy: unconditional
     `movbe word [sa+0x0a]` and `mov dword [sa+0x18],0`, i.e. up to `+0x10`
     bytes past the allocation (heap OOB write). Deterministic write site;
     the *guard* (4 OOB bytes must read as a valid ifindex) needs adjacent-heap
     grooming.
  2. **`FUN_80d061e0` stack zero-write** driven by a route `dst->sa_len > 0x80`
     inside `route_output`'s RTM_GET reply (`bzero(&ss, dst_len)` into a
     128-byte stack buffer). Fully deterministic and user-length-controlled,
     but `sa_len` is a byte (max 255) and the frame has `0x100` bytes to the
     canary, so it stops **2 bytes short** of the canary; it only zeroes the
     live `struct rt_addrinfo` (`rti_info[]`), then the reply degenerates back
     into the same over-read. Enabling fact: RTM_ADD/RTM_CHANGE have **no**
     `sa_len` bound (only RTM_DELETE does, `cmp rdi,0x80` at `0x805f9dc6`).
* **No clean deterministic arbitrary-write / control-flow primitive was found.**
  The three best write sites are ranked in §4; all are weak (zero/2-byte writes,
  or interior-object writes), and the netcontrol one is the already-known
  socket-slot lifetime family.

---

## 1. netcontrol ABI / dispatch (re-verified)

`netcontrol` = syscall 99; thunk `0xffffffff80738670` → handler
`0xffffffff80cf40a0`. `(int ifindex, u32 cmd, void *data, u32 len)`, `len<=0xa0`,
`buf = malloc(0xa0, M_TEMP, M_ZERO)`; copy-in iff `cmd & 0x30000000`; copy-out
iff `(cmd & 0x30000000) != 0x20000000`. `ifindex<0` or no match ⇒ `ifp=NULL`
(global table `0xffffffff83f018e0`).

The `0x2xxxxxxx` switch is entered only for `(int)cmd > 0x20000001`:

```
80cf4240  lea  eax,[r12-0x20000002]
80cf4248  cmp  eax,0x25          ; 0x26 entries
80cf424b  ja   80cf43d8          ; default
80cf4251  lea  rcx,[rip+0xe20148] ; = 0xffffffff81b143a0
80cf4258  movsxd rax,[rcx+rax*4]
80cf425c  add  rax,rcx
80cf425f  jmp  rax
```

Decoded table (`cmd → target`):

| cmd | target | effect |
|---|---|---|
| `0x20000002` | `0x80cf4261` | `bcopy(buf → 0x83f01870, 0x28)` if `buf[8]&0xfffcffff==0` and bit `0x10000` clear; else a mode-gated read |
| `0x20000003` | `0x80cf4418` | register fd in slot table (`FUN_80738c20`) |
| `0x20000007` | `0x80cf449d` | unregister (`FUN_80738d10`) |
| `0x20000010` | `0x80cf4432` | notify slot consumer (`FUN_80cf3a70`, event 4/8) |
| `0x20000012` | `0x80cf4462` | netevent 0xa0 descriptor write (`FUN_80557ac0`) |
| `0x20000024` | `0x80cf44b7` | peer link (`FUN_80738860`) |
| `0x20000025` | `0x80cf4481` | netevent 0x20 block (`FUN_80558130`) |
| `0x20000027` | `0x80cf43ba` | no-op return (needs ifp) |
| all others `…04..26` | `0x80cf463d` | `break` (returns `EINVAL 0x16`) |

(My first read of `cmp eax,0x2f` was a mis-aligned decode; the real bound is
`0x25`, and entries `0x26..` are the next table, so there is **no** OOB
indirect-jump in the dispatcher.)

---

## 2. Per-command audit of `0x2xxxxxxx`

### 2.1 `cmd 0x20000002` — global config write (`0xffffffff80cf4261`)

```
80cf4276  mov  eax,[rbx+8]          ; user dword +0x08
80cf4279  test eax,0xfffcffff
80cf427e  jne  default
80cf4284  test eax,0x10000
80cf4289  jne  0x80cf47f4           ; mode-gated
80cf428f  lea  rsi,[rip+…]          ; = 0xffffffff83f01870
80cf4296  mov  edx,0x28
80cf429b  jmp  0x80cf4410           ; bcopy(buf, dst, 0x28)
```
`bcopy(src=buf, dst=0x83f01870, n=0x28)`. Bounded: source is the 0xa0 buffer,
`0x28` fits. `0x83f01870+0x28 = 0x83f01898` is the next config object (layout
`…870` `0x28` bytes, `…898` `0x40` bytes, `…8d8` flag, `…8e0` slot table), and
the only references to `0x83f01870`/`0x83f01898` in the whole text are inside
this netcontrol module (`0x80cf428f/44f1/480e/483c` and
`0x80cf4404/46d5/4860`), all of which read them as a scalar config. **No
pointer is stored, no OOB.** Not a primitive.

### 2.2 `cmd 0x20000003` — register (`0xffffffff80738c20` → `0xffffffff80cf3cc0`)

```
80cf3d67  mov  [rax+rdx+8],r14    ; slot[+8] = fp->f_data  (bare struct socket *)
80cf3d73  mov  [r14+0x490],rbx    ; socket+0x490 = ifp     (write into the socket)
```
`uVar4` (slot byte offset) is `{0,0x20,0x40}` from the three occupancy bits, so
the store is in `ifp+0x570..0x5c8` or the global `0x83f018e0..0x83f0193f`.
`+0x490` is a socket field, so the store is in-object. Reference model:
`fget` +1 is deliberately kept on success (see `subagent_netcontrol.md` §3.1);
the count is balanced by `cmd 7`. **No handle/refcount error in the normal
path.** (The only theoretical under-count needs two distinct `struct file`s
with the same `f_data`, which no PS5 allocation path produces.)

### 2.3 `cmd 0x20000007` — unregister (`0xffffffff80738d10` → `0xffffffff80cf3dc0`)

Two `lock xadd [fp+0x28],-1` / `fdrop` (`0x80738daa`, `0x80738dcc`): one for the
slot's leaked reference, one for the `fget`. On `not found` (`5`) only the
`fget` reference is dropped, so the file count is unchanged. `FUN_80cf3dc0`
`bzero(slot,0x20)` is bounded. **Balanced.**

### 2.4 `cmd 0x20000010` — notify consumer (`0xffffffff80cf3a70`)

Known UAF: `rbx = slot[+8]` is copied under `0x83f01840` (`0x80cf3b40`), the
lock is dropped (`0x80cf3bac`), then `word [rbx+0x76]=4` (`0x80cf3bce`),
`lock rbx+0xf0`, read `rbx+0x178/0x448`, and `call 0x80b2d650(rbx)`. The
writes are in-object *if the socket is alive*; the free is protocol-driven
(`sodealloc` only after `SS_NOFDREF`) or the `cmd7`+`close` race. Audited in
`subagent_lifetime_sweep.md` §4 — unchanged. **Not a deterministic write.**

### 2.5 `cmd 0x20000012` — netevent descriptor (`0xffffffff80557ac0`)

Re-checked the two things that would make it deterministic:

* **Index bound is unsigned.** `uVar4 = *(u32*)(desc+4)`;
  `if ((uint)(nonpriv_priv) * 4 + 0xf < uVar4) return 0x16;` — a negative
  (large u32) index is rejected. Slot pointer is computed *before* the check
  but is only dereferenced after it, so no OOB slot write.
* **Validator is read-only.** `FUN_80558840(desc, slot)` returns an error offset
  in `uVar1` and never writes `slot`; the only store to the slot is
  `memcpy(slot, desc, 0xa0)` and the slot is exactly `0xa0`. (Global broadcast
  path is privileged-only and `0x10` slots in-bounds.)

**No OOB / type confusion.**

### 2.6 `cmd 0x20000025` — netevent 0x20 block (`0xffffffff80558130`)

`memcpy(entry+0xa14, buf, 0x20)`; `entry` is `malloc(0xa38)` and `+0xa14..+0xa33`
is the reserved block. Field bounds (`dword0<=0x13`, `dword1 in 1..0x1f`) hold.
**Bounded.**

### 2.7 `cmd 0x20000027` — no-op (`0xffffffff80cf43ba`)

Returns 0 iff `len>0x1f` and `ifp!=NULL`; no memory access.

### 2.8 `cmd 0x20000024` — peer link (`0xffffffff80738860`)

The only writes through a pointer that is not the caller's object:

```
8073896b  mov  rax,[r13+0x448]      ; A->peer
80738977  mov  qword [rax+0x448],0  ; A->peer->peer = 0   (unlink old)
80738982  mov  rax,[r15+0x448]      ; B->peer
8073898e  mov  qword [rax+0x448],0  ; B->peer->peer = 0
80738999  mov  qword [r15+0x448],r13; B->peer = A
807389aa  mov  dword [r13+0x444],eax; A->peerfd = fd_B
807389xx  mov  qword [r13+0x448],r15; A->peer = B
```
Both pointers come from `fget(fd)->f_data` (type mask `0x48004` = f_type
2/15/18, `f_data != NULL`, flag byte `&8 == 0`), so they are live `struct
socket`s. Serialised by `0xffffffff837c8128`, the same mutex `sodealloc` takes
before clearing. `socreate` (`0x8070fcd7`) initialises `peerfd=-1, peer=0`;
`sodealloc` (`0x807108d6..0x807108fc`) stops/drains the callout and zeroes both
directions. All consistent — **no deterministic write**.

One *state* bug found, not memory-unsafe: relinking (`link(A,B); link(A,C)`, or
`link(A,B); link(B,C)`) clears `B.peer` but does **not** stop the callout that
the earlier `link` armed on `B` (`0x80dc3280(B+0x450,…,0x8046aa98,B,…)`). The
displaced socket keeps an armed callout with `peer==0`. The callback
(`0x80738a90`) tests `peer!=0` before use (`0x80738aa8`), so it only writes
`[B+0x12]|=4` and locks `B`; and `sodealloc(B)` drains `B+0x450`
unconditionally. **Benign (extra timer/work, not corruption).**

### 2.9 `cmd 0x10000002` — the *second* slot consumer (`0xffffffff80cf48e0`)

Not in the `0x2xxxxxxx` table but the only other command that touches the same
bare socket pointer, so it belongs in this audit:

```
80cf4966  mov  rcx,[rax]            ; slot[+0x00] mask
80cf4970  mov  ecx,[rax+0x18]       ; slot[+0x18] metadata
80cf4977  mov  qword [rax],0        ; mask = 0     (pointer NOT cleared)
80cf497e  mov  rax,[rax+8]          ; slot[+8] = bare struct socket *
80cf4982  mov  word [rax+0x76],0    ; <-- write through the slot pointer
```
It matches on the **stored fd value** (`slot+0x10 == *userdata`) with **no
`fget`**, holds `0x83f01840`, but the socket free does not take that lock. It is
therefore a second deterministic-looking write site in the same family; the
only thing standing between it and a freed socket is again `sodealloc`'s
`SS_NOFDREF` requirement. Register's leaked file reference normally keeps
`SS_NOFDREF` clear, so the same race/protocol condition is required.
**Same class as §2.4; not an independent deterministic bug.**

---

## 3. rtsock request side (`route_output 0xffffffff80d079d0`)

### 3.1 Request header and copy (confirmed)

```
80d07a3b  mov  r13d,[rdi+0x30]        ; mbuf m_len
80d07a50  cmp  r13,0x98 ; jb  error
80d07a5d  mov  rax,[rdi+0x10]         ; m_data
80d07a61  movzx eax,word [rax]
80d07a64  cmp  r13d,eax ; jne error   ; m_len == *(u16*)m_data (rtm_msglen)
80d07a74  lea  r12d,[r13+0x3ff]
80d07a83  and  r12d,0xfffffc00        ; malloc size = round_up_1024(m_len)
80d07a8d  call malloc
80d07aa9  call m_copydata(m,0,m_len,buf)
80d07aae  bzero(rbp-0xb0,0x80)        ; struct rt_addrinfo (rti_info etc.)
```
`m_len` is compared as a 32-bit value to a 16-bit field, so `m_len <= 0xffff`;
`round_up_1024` cannot overflow. The `M_TEMP` allocation is **exactly `m_len`**
when `m_len` is a multiple of `0x400` (important below).

### 3.2 The sockaddr loop (`0x80d07b40…`)

```
80d07b40  eax = rti_addrs
80d07b46  bt  eax,r15d ; jae skip
80d07b4c  movzx eax,byte [r12]        ; sa_len
80d07b51  lea rcx,[r12+rax]
80d07b55  cmp rcx,r13                 ; r13 = buf+m_len
80d07b58  ja  error                   ; **only** check: sa_len <= remaining
80d07b5e  test al,al ; je  zero-sa
80d07b66  cmp byte [r12+1],0x1c       ; sa_family == AF_INET6
80d07b6c  jne 0x80d07b80
80d07b6e  mov rdi,r12
80d07b71  mov esi,1
80d07b76  call 0xffffffff80daa520     ; sa6_recoverscope(sa, 1)  <-- in place
80d07b80  local_b0[r15] = r12 ; advance by SA_SIZE(sa_len)
```
The check uses `sa_len` but the advance uses `SA_SIZE(sa_len)`
(`((n-1)&~7)+8`). A `sa_len` of `0xf9..0xff` advances `0x100`, so the cursor can
land up to 7 bytes past the value it validated — but the loop breaks as soon as
`cursor >= end`, so there is no cursor OOB. Index is bounded by `cmp r15,6`
*before* increment, plus a top bit-test, so `local_b0[0..7]` is the max index.

### 3.3 Candidate R1 — `sa6_recoverscope` OOB heap write

`FUN_80daa520` is `sa6_recoverscope` in the "embedded scope" mode (the
`param_2==1` call). It never looks at `sa_len`; it treats the input as a full
`struct sockaddr_in6`:

```
80daa541  mov  r15d,[rbx+0x18]        ; uVar7 = *(u32*)(sa+0x18)  (may be OOB)
…
80daa64f  cmp  [max_ifindex],r15d ; jb  out
80daa65c  call 0xffffffff806c26b0     ; ifp lookup by ifindex
80daa669  test rcx,rcx ; je  out
80daa66e  movbe word [rbx+0x0a],r15w  ; 2-byte write   sa+0x0a
80daa677  mov  dword [rbx+0x18],0     ; 4-byte zero    sa+0x18
```
Because only `sa_len <= remaining` is checked, an `AF_INET6` sockaddr with
`sa_len` ≤ 8 and `remaining` = 8 (`sa = buf+m_len-8`) passes, then the function
writes:
* 2 bytes at `buf+m_len+2` (OOB, 2 bytes past the allocation),
* 4 zero bytes at `buf+m_len+0x10` (OOB, 0x10 past).

With `remaining=0x10` (`sa_len ≤ 0x10`) the 4-byte zero lands at
`buf+m_len+0x08`.

The write is *conditional*: `uVar7` (the 4 bytes at `sa+0x18`, i.e. 8/0x10 bytes
past the buffer) must be a valid ifindex (`<= max_ifindex`, `ifp != NULL`), or
zero and the embedded-scope path must resolve a valid zone from the two bytes at
`sa+8`. So it is a **deterministic write site with a heap-content guard**. If the
guard is met, the primitive is: 4-byte NULL write (and a 2-byte `byteswap(ifindex)`
write) into the next heap item / zone metadata of a `0x400..0x10000` `M_TEMP`
allocation. Grooming: make the next chunk an `M_TEMP` buffer whose bytes
`+0x10..+0x13` are `1` (ifindex 1) — e.g. a second routing-socket message — and
the guard is met.

Reachability: `socket(AF_ROUTE=17, SOCK_RAW=3, 0)` then `write()` — exactly the
sequence already known to work from WebContent (`subagent_rtm_leak.md` §2).
This runs before the `rtm_type` switch, so no route/GET success is needed.

### 3.4 Candidate R2 — `FUN_80d061e0` stack zero-write (RTM_GET reply)

`route_output`'s RTM_GET reply computes NETMASK with

```
80d084a2  lea  rdx,[rbp-0x130]       ; struct sockaddr_storage ss (128 B)
80d084a9  mov  rax,[r12+0x18]        ; rt->rt_dst (rn_Key)
80d084ae  mov  [rbp-0xa8],rax        ; rti_info[0]
80d084b5  mov  rax,[r12+0x60]        ; rt_gateway
80d084ba  mov  [rbp-0xa0],rax        ; rti_info[1]
80d084c1  mov  rdi,[r12+0x18]        ; dst
80d084c6  mov  rsi,[r12+0x20]        ; rt_mask (rn_Mask)
80d084cb  call 0xffffffff80d061e0
```
and `FUN_80d061e0(dst, mask, out)` is:

```
80d061f6  movzx eax,byte [rdi]        ; eax = dst->sa_len
80d061ff  mov  rdi,rdx                ; out = &ss (rbp-0x130)
80d06205  call 0xffffffff80460c20     ; bzero(out, dst->sa_len)   <-- stack write
80d0620d  movzx edx,byte [r14]        ; edx = mask->sa_len
80d06217  call 0xffffffff80460ce0     ; memcpy(out, mask, mask_len)
```
Stack math: `out = rbp-0x130`, canary at `rbp-0x30` ⇒ **0x100 bytes** to the
guard. `sa_len` is a byte, so `bzero` writes at most `0xff` bytes: the last byte
is `rbp-0x32`, **2 bytes short of the canary**. It therefore does not smash the
canary; it zeroes the whole live `struct rt_addrinfo` at `rbp-0xb0..rbp-0x31`
(`rti_info[0..7]`, `rti_addrs`) plus the scratch locals `local_70..local_40`.

`mask->sa_len` cannot exceed `0x20`: `rn_addmask` (`0x80aa9d10`) caps the copy
length at `0x20` and rewrites the stored key's length byte
(`mov eax,0x20; movzx r8d,[rdi]; cmp r8b,0x20; cmovb eax,r8d` at
`0x80aa9d2f..0x80aa9d3c`; `local_58[0]=uVar5` in the decomp). So the `memcpy`
is ≤ `0x20` and cannot carry 255 bytes of user netmask into the frame.

**How to get `dst->sa_len > 0x80`.** The route's `rt_dst` is built by
`FUN_805faa10(rt, rti_info[RTAX_DST], rti_info[RTAX_GATEWAY])`
(`malloc(SA_SIZE(dst_len)+SA_SIZE(gw_len))`, `bcopy` each), so the stored key
legitimately keeps the user `sa_len` up to `0xff`. `rt+0x20` is the radix mask
key set by `rn_addaddr` (`0x80aaa290`: `plVar20[4] = pbVar25`, the mask node's
key), so it is non-NULL whenever the route has a netmask. Crucially,
`FUN_805f9a00` (the `rtrequest` core) has exactly one `sa_len` bound,
`cmp rdi,0x80` at `0x805f9dc6`, and it is only in the **RTM_DELETE** case. The
RTM_ADD path (`0x805f9a93 → 0x805f9b41 → 0x805fa0fd`) performs
`movzx edx,[dst]; bcopy(dst, rt_dst, dst_len)` with no bound. So:

```
socket(AF_ROUTE, SOCK_RAW, 0)
write(RTM_ADD: DST sa_len=0xff, family=AF_INET, GATEWAY normal, NETMASK normal)
write(RTM_GET: same DST)          -> bzero(ss, 0xff); reply degenerates to the over-read
```
i.e. a deterministic 0x81..0xff-byte zero-write over the live `rt_addrinfo`
inside `route_output`. It is *not* a canary/return-address write, and the
resulting reply is well-formed (`rti_info[0..1]` zeroed, `rti_info[2]=&ss`) and
queued normally, so it is a corruption-of-locals / hardening-bypass building
block, not on its own a control-flow primitive.

Caveat: this requires RTM_ADD to succeed, which requires a gateway sockaddr and
a netmask (the ADD/CHANGE case bails if `rti_info[RTAX_GATEWAY]==0`). RTM_ADD is
not privilege-gated in `route_output`/`rtrequest` (no `priv_check` call in
either function in this image); the only gate is the AF_ROUTE raw-socket
creation, already confirmed allowed from WebContent. Whether the WebContent
*syscall filter* allows a route *write* (as opposed to the GET used for the
leak) is unprobed.

### 3.5 Why the reply side is *not* a stack overflow

`rtsock_msg_buffer` (`0x80d076f0`):

```
80d0780e  movzx ecx,byte [rbx]       ; sa_len
80d07811  lea  r15d,[rcx-1] ; and r15d,~7 ; add 8   ; SA_SIZE
80d07828  mov  r12d,eax              ; remaining capacity
80d07830  sub  r12d,r15d
80d07833  jl   0x80d077ea            ; skip copy if SA_SIZE > remaining
80d07835  cmp  byte [rbx+1],0x1c
80d07854  call bcopy(sa, rbp-0xb0, 0x1c)   ; AF_INET6 deembed into stack ss
80d07860  call 0xffffffff80daa690          ; sa6_recoverscope(ss)
80d07884  call bcopy(src=ss, dst=reply, n=SA_SIZE)
```
`dst` is the reply buffer and `remaining` is `w_tmemsize - header - Σ copies`,
so the **destination** copy is bounded. The only exceeding access is the
*source*: for `AF_INET6`, `src` is the 128-byte stack `ss` (`rbp-0xb0`), and a
`sa_len` of `0xff` copies `0x100` bytes → `0x80` bytes of stack (`canary`,
saved `rbx/r12/r13/r14/r15`, `rbp`, return address) into the reply. That is
exactly the 0xe4-byte leak in `subagent_rtm_leak.md`, and **nothing more**.

---

## 4. Ranked candidates

Legend: **C** = confirmed by disassembly; **H** = conditional/grooming needed.

| # | Surface / cmd | Handler | Write site | Determinism | Reach | Primitive shape | Conf. |
|---:|---|---|---|---|---|---|---|
| 1 | rtsock RTM_ADD→RTM_GET, route `dst->sa_len>0x80` | `route_output 0x80d079d0`; add `FUN_805f9a00`; write `FUN_80d061e0` | `0x80d06205` `bzero(rbp-0x130, dst_len)` (len 0x81..0xff); `0x80d06217` `memcpy(…, mask, ≤0x20)` | **Fully deterministic, no race.** Length chosen by the user; `sa_len` is a byte so ≤0xff. Needs one RTM_ADD with no `sa_len` bound (only RTM_DELETE checks `0x80` at `0x805f9dc6`). | AF_ROUTE socket + RTM_ADD + RTM_GET; ADD unprivileged in code, syscall-filter unprobed | 0x81..0xff zero bytes at fixed frame offset `rbp-0x130`; zeroes live `rt_addrinfo` (`rti_info[]`); **stops 2 bytes before the canary** (0x100 gap) → no canary/ret smash. Reclaim: stack-local corruption only; useful as a building block | **C** (write/bound), **H** (impact) |
| 2 | rtsock parse, short `AF_INET6` sa at tail | `route_output 0x80d079d0`, call `0x80d07b76` | `0x80daa66e` `movbe word [sa+0x0a]`; `0x80daa677` `mov dword [sa+0x18],0` | Deterministic **site** (runs for any RTM type before the type switch). The *guard* needs the 4 bytes at `sa+0x18` (8/0x10 past the `M_TEMP` alloc) to be a valid ifindex — groom with an adjacent controlled `M_TEMP` chunk. | Confirmed GET path (`socket(17,3,0)`+`write`); no route needed | 2-byte write at `buf_end+2` and 4-byte NULL at `buf_end+0x08`/`+0x10` for an exactly-sized (`m_len % 0x400 == 0`) request buffer → adjacent heap item / zone metadata. Groom-dependent | **C** (site), **H** (guard) |
| 3 | netcontrol `cmd 0x20000010` / `0x10000002` slot pointer | `0x80cf3a70` / `0x80cf48e0` | `0x80cf3bce` `word [socket+0x76]=4`; `0x80cf4982` `word [slot_socket+0x76]=0` | Write site is deterministic, but the target object's free is **not**: the slot's leaked `fget` keeps `SS_NOFDREF` clear, so `sodealloc` needs either the `cmd7`+`close` race or a protocol-driven close. `0x10000002` needs no `fget` but the same free condition. | Register via `cmd 3` (WebContent-reachable, per prior notes); notify needs a real `if_index`, unset-queue needs the stored fd value | 2-byte write into `struct socket` (+0x76) of a possibly-freed socket; socket UMA zone is `M_ZERO` on reclaim, so a reclaimer yields in-object writes + `mtx_lock(+0xf0)`, not a controlled object. Known family (Oct adds `fhold`/`fdrop`) | **C**, free race-gated |

**Rejected as deterministic (documented negatives):**

* netcontrol `cmd 0x20000002` / `0x20000101`: bounded `0x28`/`0x40` writes into
  globals `0x83f01870` / `0x83f01898`; consumed only as scalars inside this
  module; no pointer, no overflow.
* netcontrol `cmd 0x20000003`: `socket+0x490 = ifp`, in-object, refcount
  balanced; `cmd 0x20000007` drops exactly two refs for a slot that owns one.
* netcontrol `cmd 0x20000012` / `0x20000025`: unsigned index bound, read-only
  validator, `0xa0`/`0x20` exact-size `memcpy`.
* netcontrol `cmd 0x20000024`: peer stores/`peer->peer=0` are serialised by the
  same mutex `sodealloc` uses and the pointers come from validated `fget`;
  relinking leaves an armed callout on the displaced peer but the callback
  NULL-checks the peer (`0x80738aa8`) and `sodealloc` drains it → benign.
* rtsock reply fill: destination-bounded (`0x80d07830/33`); only the source
  over-read.
* rtsock `FUN_80d061e0` netmask `memcpy`: `mask->sa_len` capped at `0x20` by
  `rn_addmask` (`0x80aa9d2f..3c`).
* rtsock `rtmask`/`ifa` lookup `FUN_805fad20`: destination length checked
  against the stack sockaddr's own `sa_len` (`*pbVar4 < bVar1` → `0xc`), and
  the buffer is seeded with `sa_len=0x80`.
* rtsock RTM_DELETE netmask AND (`0x805f9db0`): `dst_len ≤ 0x80` enforced
  (`0x805f9dc6`) and the AND/bzero loop is clamped to `min(dst_len,mask_len)`.

---

## 5. Address quick reference

| Item | VA |
|---|---|
| netcontrol handler / 0x2xxxxxxx bound / table | `0x80cf40a0` / `0x80cf4248` (`0x25`) / `0x81b143a0` |
| register / slot store / `+0x490` store | `0x80738c20`, `0x80cf3cc0` / `0x80cf3d67` / `0x80cf3d73` |
| unregister / double drop | `0x80738d10`, `0x80cf3dc0` / `0x80738daa`, `0x80738dcc` |
| notify / unlocked use | `0x80cf3a70` / `0x80cf3bce`, `0x80cf3be1` |
| unset-queue (`cmd 0x10000002`) / its slot write | `0x80cf48e0` / `0x80cf4977` (mask), `0x80cf4982` (`[sock+0x76]=0`) |
| peer link / peer stores / callout | `0x80738860` / `0x80738977`,`0x8073898e`,`0x80738999`,`0x807389aa` / `0x80dc3280` |
| peer callback / NULL guard | `0x80738a90` / `0x80738aa8` |
| `socreate` peerfd/peer init | `0x8070fcd7` (`peerfd=-1`, `peer=0`) |
| `sodealloc` peer clear | `0x807108d6`, `0x807108ea`, `0x807108fc` |
| `route_output` | `0x80d079d0` |
| request malloc / copyin / rt_addrinfo bzero | `0x80d07a74..8d` / `0x80d07aa9` / `0x80d07aae` (`rbp-0xb0`, 0x80) |
| sockaddr loop bound / AF_INET6 call | `0x80d07b55..58` / `0x80d07b76` |
| `sa6_recoverscope` / scope writes | `0x80daa520` / `0x80daa66e`, `0x80daa677` |
| RTM_ADD core (`rtrequest`) / only `sa_len≤0x80` check | `0x805f9a00` / `0x805f9dc6` (RTM_DELETE only) |
| `FUN_805faa10` rt_dst/rt_gateway alloc+copy | `0x805faa10` |
| `rn_addaddr` / rt_mask store (`+0x20`) / `rn_addmask` cap | `0x80aaa290` / `0x80aaa564` (`[rt+0x20]=mask_key`) / `0x80aa9d10` (`0x80aa9d2f`) |
| RTM_GET netmask / `FUN_80d061e0` | `0x80d084cb` / `0x80d061e0` (`bzero` `0x80d06205`, `memcpy` `0x80d06217`) |
| `route_output` frame: ss / rt_addrinfo / canary | `rbp-0x130` / `rbp-0xb0` (0x80) / `rbp-0x30` |
| `rtsock_msg_buffer` / capacity check / over-read copy | `0x80d076f0` / `0x80d07830`,`0x80d07833` / `0x80d07854`,`0x80d07884` |

---

## 6. Verdict

* **netcontrol:** deterministic surface is clean. The only memory-safety issue
  is the known bare-`struct socket *` slot and its two consumers
  (`0x80cf3a70`, `0x80cf48e0`); both need a free that 14.00 only reaches via the
  `cmd7`+`close` race or a protocol-driven `SS_NOFDREF` close. No new
  deterministic write / type confusion / refcount error / OOB.
* **rtsock:** not "only the leak" in the strict sense — there are two
  request-side write sites — but **no CVE-2026-3038-shaped stack smash**: the
  reply fill is destination-bounded, and the one true stack write
  (`FUN_80d061e0`) is a zero-only, ≤0xff-byte write that stops 2 bytes before
  the canary. The strongest *new* finding is the short-`AF_INET6`
  `sa6_recoverscope` heap OOB write; it is a deterministic site but the useful
  variant needs adjacent-heap grooming. If a firmware-diff lane opens, the
  cheap check is whether the Oct/14.10 build added a `sa_len >= 0x1c` check
  around `0x80d07b76` or a `dst->sa_len <= 0x80` check in the RTM_ADD path.
