# Netcontrol fix pattern and sibling instances in 14.00

Static analysis only. 14.00 = `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026),
Oct = `dump/kernel.elf` (Oct 27 2026). Addresses are 14.00 unless stated.
Nothing committed.

## 1. The exact Oct fix (instruction level)

The diff was re-run as a *resolved-call multiset* diff over all 403 changed
function pairs (canonicalising Oct callees through the exact-hash map). Across
the whole image, exactly **three** functions gain/lose a *reference-count*
primitive (`fdrop`/`fhold`), and all three are the netcontrol slot helpers.
The only other free-related delta is the app-mount leak fix in §3.

| 14.00 | Oct | change |
|---|---|---|
| `0x80cf3cc0` register | `0x80cf62a0` | slot payload becomes `struct file *` |
| `0x80cf3a70` notify | `0x80cf6000` | `+fhold`, `+fdrop` |
| `0x80cf3dc0` unregister | `0x80cf63f0` | `+fdrop` of the stored file |
| `0x80cf3e90` clear-by-socket | `0x80cf6520` | `+fdrop` of the stored file |

Evidence:

* 14.00 register stores the socket: `0x80cf3d67 mov [rax+rdx+8], r14` where
  `r14 = fp->f_data`. Oct stores the file: `0x80cf6387 mov [rax+rdx+8], r15`
  where `r15 = fp`, and membership becomes `0x80cf630a mov rdx,[rdx]` /
  `0x80cf630d cmp rdx,r13` (`r13 = [fp] = socket`).
* Oct notify, at the slot read: `0x80cf60d2 mov rbx,[slot+8]`;
  `0x80cf60dc lock add dword [rbx+0x28],1` (**fhold**);
  `0x80cf60e1 mov r13,[rbx]` (pin the socket). End of the slot iteration:
  `0x80cf625d lock xadd dword [rbx+0x28],-1; cmp eax,1; jne`;
  `0x80cf627c call 0x80939110` (**fdrop**).
* Oct unregister: `0x80cf64b1 mov r15,[slot+8]`; memset slot;
  `0x80cf64f6 lock xadd [r15+0x28],-1`; `0x80cf6507 call fdrop`.
* Oct clear-by-socket: same pattern, drop at `0x80cf662e`.
* 14.00 unregister `0x80cf3dc0` does only
  `0x80cf3e45 call 0x80460c20` (memset 0x20) and never touches `+0x28`.
  14.00 clear-by-socket `0x80cf3e90` likewise has no refcount access.

Net effect: the slot now owns a **refcounted file** and every unlocked consumer
takes/drops a reference; the bare `struct socket *` is gone.

## 2. Sibling instances that survive in 14.00 (and in Oct)

The fixed primitive is "pointer read out of a shared table, locks dropped, then
the object is used with no reference". The same shape exists on
`socket+0x448` (`so_peer`), which `netcontrol cmd 0x20000024`
(`0xffffffff80738860`) deliberately creates while dropping **both** file
references:

```
0x80738999 mov [r15+0x448], r13      ; A->so_peer = B
0x807389a3 mov [r13+0x444], eax      ; A->so_peerfd = fd(B)
0x807389aa mov [r13+0x448], r15      ; B->so_peer = A
0x807389c2 lea rdi,[r13+0x450]       ; A->so_callout
0x80738a0f call 0x80dc3280           ; callout_reset, delay = user u32 at +8 (ms)
0x80738a2f lock xadd [fileB+0x28],-1 ; drop B's fget ref
0x80738a46 lock xadd [fileA+0x28],-1 ; drop A's fget ref
```

`sodealloc` (`0x807107c0`) does partially defend: it stops A's callout
(`0x807108d6 call 0x80dc3810`, `esi=0` = `callout_stop`, *not* drain), clears
the peer in both directions under the bnet global mutex
(`0x807108ea mov [peer+0x448],0`), then drains B's own callout with `esi=1`
(`0x80710920`). So a *quiescent* peer link is safe; the surviving bug is the
unlocked read/use on the consumer side, which no common lock serialises with
`sodealloc`.

### 2a. `0xffffffff80715b40` — socket wakeup/disconnect state machine (best)

Byte-identical in Oct (`0xffffffff80716110`). Reachable from **`shutdown(134)`**,
**`netabort(101)`** and `netcontrol(99)` through the exported call graph:

```
134 shutdown 0x8073b420 -> 0x807138a0 -> 0x807139b0 -> 0x80b2d870
             -> 0x80b2d7c0 -> 0x80b2d650 -> 0x80715b40
101 netabort  0x80738690 -> 0x8089b6c0 -> 0x80b2d650 -> 0x80715b40
 99 netcontrol 0x80cf40a0 -> 0x80cf3a70 -> 0x80b2d650 -> 0x80715b40
```

Read/use split (first block):

```
0x80715c79 call unlock(global 0x83f01840)
0x80715c8b lea rdi,[rbx+0x74] ; call 0x80e2f2a0
0x80715c94 mov r14,[rbx+0x448]        ; peer captured, no reference
0x80715ca4 call lock(rbx+0xf0)
0x80715cb0 test word [rbx+0x178],0x1bc
0x80715cc1 call 0x80b2d650            ; <-- long call while r14 is stale
0x80715d2b test byte [rbx+0x10],1
0x80715d3c mov word [r14+0x76],0xa5   ; write to freed/reused peer
0x80715d4c call lock(r14+0xf0)
0x80715d6e call 0x80b2d650(r14, r14+0x88)  ; CFI-checked indirect call
```

Second block repeats at `0x80715e82 mov r14,[rbx+0x448]`,
`0x80715ee2 mov word [r14+0x76],0xa5`, `0x80715ef2 lock(r14+0x238)`,
`0x80715f1e jmp 0x80b2d650`.

Object: `struct socket` (UMA zone, ~0x4c0+). Stale field: `+0x448` (`so_peer`).
Operation after free: fixed 2-byte write `0xa5` at `+0x76`, `mtx_lock` on
`+0xf0`/`+0x238`, and an indirect call whose target is read from the freed
object (`[peer+0x190]` via `0x80b2d650`, range-checked against the CFI
function-pointer table at `0x80b2d650+0x...`). Trigger: `netcontrol cmd
0x20000024` to link A<->B, then `shutdown(A)` (or `netabort(A, cmd)`, narg 2: fd, cmd<=7) racing
`close(B)`. Race-gated, but the read→use window spans a full
`0x80b2d650` wakeup call, so it is far wider than the fixed notifier's
2-instruction window.

### 2b. `0xffffffff80738a90` — callout armed by cmd `0x20000024`

Byte-identical in Oct (`0xffffffff80739120`). Reached only as a callout
(`0x8046aa98 jmp 0x80738a90` is the thunk passed to `callout_reset`).

```
0x80738aa1 mov rax,[rdi+0x448]        ; no lock held
0x80738af8 mov r14,[rbx+0x448]
0x80738b16 mov word [r14+0x76],0xa5
0x80738b26 call lock(r14+0xf0)
0x80738b77 call 0x80b2d650(r14, r14+0x1d0)
0x80738bb9 mov word [r14+0x76],0xa5
0x80738bc9 call lock(r14+0x238)
```

Same object/fields/primitive as 2a. `sodealloc` only `callout_stop`s A's
callout (no drain), so an already-running callback races the peer clear.
Delay is attacker-chosen in ms, so timing is easy; the callback body itself has
no blocking call before the write, so the window is small.

### 2c. `0x80cf3a70` notify — the *peer* half is unfixed

Oct pins the slot's file (`0x80cf60dc`) but still does
`0x80cf618c mov r14,[r13+0x448]` and writes `0xa5` at `0x80cf61e0` with no peer
reference. Same defect class, tiny window.

### 2d. Socket-family clones (systemic)

The `so_peer` idiom (write `0xa5` at `+0x76`, lock `+0xf0`/`+0x238`, call
`0x80b2d650`) appears in 11 functions; mnemonic 4-gram similarity to the
notifier ranks `0x80738a90` 0.207, then `0x80c7b4c0` 0.197, `0x80b9ba60`
0.191, `0x80ad92e0` 0.190, `0x80715b40` 0.182, `0x805f67a0` 0.174, … Only
`0x80715b40` has call-graph ancestors from a syscall; the rest are reached
through `protosw`/indirect calls that the export does not resolve. All are
present unchanged in Oct (e.g. `0x80b9ba60` reads `[r15+0x448]` at
`0x80b9baf8` under the socket's send lock, unlocks at `0x80b9bb31`, then writes
`[r14+0x76]` at `0x80b9bb57`).

### 2e. Slot-clear-on-teardown leak (deterministic, not corruption)

`0x80cf3e90` clears a slot by socket pointer using `[socket+0x490]`, but never
drops the slot's file reference. Oct adds the drop (2nd table above). On
14.00, any teardown that reaches this helper clears the slot but leaks the
file forever; with three slots and a shared global table this is a permanent
pin/DoS. No memory-safety effect.

## 3. Checked and cleared

* `so_peer` clearing in `sodealloc` (`0x807108ea`) and the `callout_stop`
  ordering — a quiescent peer cannot dangle; the earlier claim that "sofree
  never clears +0x448" is wrong.
* `sodealloc` early-out paths (`0x8071081b`) leak the socket, they do not free
  it, so they do not create a dangling peer.
* `socket+0x490` back-pointer: written only by register (`0x80cf3d73`), read
  only by `0x80cf3e90`; never used as a free-standing pointer.
* The 403 changed pairs: only the three netcontrol helpers add/remove a
  refcount call. Everything else is the `0x8c0->0x8d0` struct growth, log-line
  shifts, the `0x8004501d` ifioctl removal, PSLINK null checks, the USB 32 KiB
  cap, the VM enum remap, and `uma_zfree` leak fixes in the app-mount path
  (`0x8081e850`, `0x8087e4a0`; syscalls 706/707 only).
* `fget` (13 call sites) / `fdrop`: no other function parks a bare
  `f_data` pointer in a long-lived table; the rest are per-call socket
  syscalls.
* kqueue `EVFILT -15` detach race: already closed in `PHASE2_PLAN.md` §12
  (callout→task window sub-microsecond).

## 4. Concrete trigger for 2a

```
a,b = socketpair(AF_UNIX, SOCK_STREAM, 0)      # oracle/tested with AF_INET too
netcontrol(1, 0x20000024, {a, b, delay_ms}, 0xc)
#   fd1=a -> B=socket(a) (slave),  fd2=b -> A=socket(b) (master)
#   A+0x444=a, A+0x448=B, B+0x448=A; both fget refs dropped
# widen B's receive queue so the 0x80b2d650 call between read and use is long, then:
T1: shutdown(a, SHUT_RDWR)          # operates on B; B->so_peer = A
T2: close(b)                        # sodealloc(A): callout_stop(A+0x450), clear A+0x448/B+0x448, free A
```

If T1 is inside the `0x80715c94`→`0x80715d3c` window (or the second block at
`0x80715e82`) when `close(b)` runs, the write/lock/indirect-call operate on
freed `A`. Expected first observable is a
panic or silent corruption of whatever reuses the socket slab; no arbitrary
R/W without controlling the socket-zone reclaim.
