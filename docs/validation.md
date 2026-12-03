# Validation

## Corpus

- **Exports:** five exports (`a`-`e`), 60 cases each: null, lengths 1..4096,
  all-zero, all-ff, counting, A-pattern and random buffers. 300 cases.
- **Entries:** 558 unique entry addresses from 625 direct call sites.
- **Synthetic:** eight constructed frames from the stubs and the same eight from
  the original tail starts.

Each case is executed twice: original image and stage 7. The comparison is
`(RAX, error text, fault RIP)` for the corpus. The synthetic cases compare the
reached target and RAX.

## Results

| Test | Count | Mismatch |
|---|---:|---:|
| Export cases | 300 | 0 |
| Entry calls | 558 | 0 |
| Synthetic stub frames | 8 | 0 |
| Synthetic direct-tail frames | 8 | 0 |
| Stage-5 patch hashes | 682 | 0 |

## Synthetic frames

For each final tail:

```
r12         = 0x6200000
[r12]       = T - C1 - C2
[r12+0x148] = 0
```

Both the original tail and the stage-7 copy reach `T` and leave `RAX = T`.

## Limits

- The 558 entries are not all possible callers. A hidden caller for the eight
  remains possible.
- Many entries fault early in the native helper at `0x1800bfaac`; the runtime
  indirect-edge log is therefore incomplete as a reachability proof.
- The synthetic frames choose `T`. They prove the arithmetic and the relocation,
  not that the game ever produces that frame.
- The image is a research artefact, not a production build.

## Reference commands

```bash
# 682 patch hashes
python tools/verify_stage7.py

# 300 exports + 558 entries + 8 synthetic frames
python tools/validate_stage7.py
```

The scripts use Windows paths in this snapshot. Point `D` at the directory that
contains the original, stage 6 and stage 7 images before running.
