# Devirtualization Notes

## Scope

The target is the 36,889,016-byte launcher DLL at image base `0x180000000`.
The protected code is native x86-64 in two sections: `.text` (976 KB) and an
unnamed executable section at RVA `0x2289000` (940 KB). There is no bytecode
interpreter and no encrypted payload to unpack for this part of the image.

## The tail

A representative short tail (63 bytes through the final add, 65 with the
original 2-byte jmp) is:

```asm
mov    rax, [r12]
movabs rcx, C2
add    rcx, rax
mov    [r12], rcx
movabs rdx, C3
add    rdx, rax
mov    [r12+0x1b0], rdx
add    rcx, [r12+0x148]
movabs rax, C1
add    rax, rcx
jmp    rax
```

`[r12]` is the VM state supplied by the caller. The next target is:

```
target = C1 + C2 + [r12] + [r12+0x148]   (mod 2^64)
```

The exact store offsets vary by variant. The census contains 694 tails. The four
flag-locked tails have 117-byte preambles; the eight callerless tails are 63 bytes
through the final `add`.

## Census and entry sweep

625 direct VM function entries were located by:

```asm
lea  rsp, [rsp-0x1c0]
call 0x182289000
movabs rax, K
mov  [r12], rax
```

Executing all 625 call sites produced 745 tail executions and 686 distinct tails.
Every reached tail produced exactly one target across every entry and every export
input. 92 entries completed; 533 faulted in a native helper after dispatch.

## 682 in-place folds

The 15-byte sequence:

```asm
movabs rax, C1
add    rax, rcx
jmp    rax
```

is replaced by:

```asm
movabs rax, target
or     rax, rax
jmp    rax
```

This preserves RAX exactly and sets ZF/SF/PF from the target, matching the
original `add`. It does not preserve CF/OF. The other context writes are untouched.

## Four flag-locked tails

The four successors read CF/OF from the original `add`, so the 15-byte fold
diverged on four entries. The fix is a relocation:

1. copy the tail through its final `add rax, rcx` into `.vanta`;
2. append `jmp rel32 target`;
3. replace the tail start with a 5-byte `jmp rel32` to the copy.

The copy executes the original `mov`/`add` sequence, so the successor sees the
same RAX and the same CF/OF. This is not a `movabs` dispatch and not a
pushfq/popfq trampoline.

| Tail | Target | Relocated |
|---|---|---|
| `0x1822a9fb4` | `0x18228eef0` | `0x182374000` |
| `0x1822ac1d9` | `0x18228b0d5` | `0x182374100` |
| `0x1822cfced` | `0x18228b0d5` | `0x182374200` |
| `0x1822e3278` | `0x18228f2c2` | `0x182374300` |

## The final eight

The eight stubs are:

```
0x18228bc38 -> 0x1822c2d72
0x18228d083 -> 0x1822d7069
0x18228d555 -> 0x1822dbfc5
0x18228f6db -> 0x182306766
0x182290d40 -> 0x18232ee29
0x182291ba2 -> 0x182337975
0x18229256a -> 0x18233ffc1
0x1822932c0 -> 0x18234e20e
```

None has a live caller in the 558-entry / 300-export corpus. A stub in isolation
does not determine a target: for any desired `T`, the state
`[r12] = T - C1 - C2`, `[r12+0x148] = 0` is valid.

The resolution therefore uses a synthesized frame. The target is chosen from an
existing VM block, the frame is set, the original tail is executed in Unicorn to
confirm it reaches the target, and the tail is relocated to `.vanta2` with a
direct `jmp rel32`. Both the stub and the original tail start are patched to the
copy.

| Stub | Tail | Target | State |
|---|---|---|---|
| `0x18228bc38` | `0x1822c2d72` | `0x18228b4ad` | `0x5192c449b9c67760` |
| `0x18228d083` | `0x1822d7069` | `0x18228ea9d` | `0xfb7f49411431f617` |
| `0x18228d555` | `0x1822dbfc5` | `0x18228e48b` | `0x17afa494934f2337` |
| `0x18228f6db` | `0x182306766` | `0x18228f195` | `0x10ff5adcd6c1ff88` |
| `0x182290d40` | `0x18232ee29` | `0x182293237` | `0xeb3ed20cf1860df8` |
| `0x182291ba2` | `0x182337975` | `0x182290a56` | `0x6d0b99a6b79337b8` |
| `0x18229256a` | `0x18233ffc1` | `0x182290d31` | `0x9a6590644faa111f` |
| `0x1822932c0` | `0x18234e20e` | `0x18228a52e` | `0x534bb9b3de185639` |

This is the difference between an observed fold and a synthesized root. The
arithmetic is valid; the caller is not observed.

## Final layout

| Region | RVA | Size | Purpose |
|---|---:|---:|---|
| `.vanta` | `0x2374000` | `0x400` | four observed flag-locked tails |
| `.vanta2` | `0x2375000` | `0x800` | eight synthesized tails |
| stubs | `0x18228bc38` ... | 5 bytes each | jump to `.vanta2` |
| original tails | `0x1822c2d72` ... | 5 bytes each | jump to `.vanta2` |

`SizeOfImage` is `0x2376000`. The four `.vanta` copies are 117 original bytes plus
a 5-byte `jmp rel32` (122 bytes). The eight `.vanta2` copies are 63 original bytes
plus a 5-byte `jmp rel32` (68 bytes). Each is placed at a 0x100-byte interval.

## What remains

The 682 folds and 4 relocations are behaviorally validated. The 8 relocations
are validated only under constructed frames. A live caller for the 8 would need a
real initialized frame, not a synthesized one.