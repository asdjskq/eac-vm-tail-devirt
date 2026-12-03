# artifacts

## `packed.devirt.stage7.dll`

| | |
|---|---|
| Size | 36,892,088 bytes |
| SHA-256 | `638829a05e8a5974ce8db5d9094120ee30708c6b20d662fc7724eeb856754b73` |
| Derived from | `EasyAntiCheat.packed.dll` (36,889,016 bytes, SHA-256 `df602fd4b6f79dce3e06e1987f46f3458cccbaa05669f580b900d61efce74616`) |
| Result | 694/694 tails resolved (682 folded, 4 relocated observed, 8 relocated synthesized-frame) |
| Storage | Git LFS |

### What this file is

This is a **research artefact**, not a working anti-cheat component. It is a copy of
the original launcher DLL with:

- 682 tails rewritten in place to a 15-byte `movabs`/`or`/`jmp` form;
- `.vanta` added at RVA `0x2374000` for the four observed flag-locked tails;
- `.vanta2` added at RVA `0x2375000` for the eight callerless tails;
- the eight stubs and their original tail starts patched to `.vanta2`;
- `SizeOfImage` raised to `0x2376000`.

Each relocated tail ends in a direct `jmp rel32` produced by Keystone. No `movabs`
dispatch remains at those sites.

### What this file is not

- **Not signed.** The Authenticode certificate table still covers the original
  bytes. Windows will treat this image as tampered.
- **Not loadable in a protected game.** EAC's catalogue, page hashing and section
  checks flag it immediately. The two added executable sections are the first
  signal.
- **Not a claim of undetectability.** See `docs/detection-vectors.md`.
- **Not safe to install into a game directory.** Doing so violates Epic's terms
  of service and the anti-cheat license.

### How to verify it

```bash
sha256sum artifacts/packed.devirt.stage7.dll
# 638829a05e8a5974ce8db5d9094120ee30708c6b20d662fc7724eeb856754b73

# inspect the added sections and patched stubs
python tools/verify_stage7.py
python tools/validate_stage7.py
```

### How to rebuild it

From a copy of the original `EasyAntiCheat.packed.dll`, run
`tools/stage7_eight.py`. The patch bytes for every site are recorded in
`stage7-patch-manifest.csv` (final eight) and `../data/stage5_final_patches.csv`
(682 folds).

## `stage7-patch-manifest.csv`

Stub, tail, target, synthesized state, relocated VA and the exact `E9` bytes for
each of the final eight tails.

## `SHA256SUMS`

Hashes of all research artefacts. The binaries at the top of the file are listed
for identification, not redistribution by the upstream license.

## License note

The code in this repository is MIT. The binary in this directory is a derivative
of a file owned by Epic Games. It is published here for analysis and
reproducibility. It is not licensed for use, distribution or installation into any
product.
