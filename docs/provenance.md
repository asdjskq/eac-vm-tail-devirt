# Provenance and Hashes

## Binaries

| File | Bytes | SHA-256 |
|---|---:|---|
| `EasyAntiCheat.packed.dll` (original) | 36,889,016 | `df602fd4b6f79dce3e06e1987f46f3458cccbaa05669f580b900d61efce74616` |
| `packed.devirt.final.dll` (682-fold base) | 36,889,016 | `dc592640dde67bf02fa1aa52494ef24b9b942f97bc5228bcf366389ea757da68` |
| `packed.devirt.stage6.dll` (686/694) | 36,890,040 | `ac21e4d9679be5f19824baa2aaaa54e7b31d4348c2bc1f7a0e0e2e7c2dd7b2ef` |
| `packed.devirt.stage7.dll` (694/694) | 36,892,088 | `638829a05e8a5974ce8db5d9094120ee30708c6b20d662fc7724eeb856754b73` |

The original and the modified DLLs are not included in this repository. The
hashes identify the research artefacts; they do not grant redistribution rights.

## Related EOS files

From the static survey:

| File | Bytes | SHA-256 |
|---|---:|---|
| `EasyAntiCheat_EOS.dll` | 24,366,080 | `93f439c5c805e995d225accd68a40c2e573217f50d0be36be80b59a1c71aa46c` |
| `EasyAntiCheat_EOS.sys` | 46,939,296 | `2b194091250b0fe2564ee15212915376db0e5d0e426704e58bd70ab7d2c4aff4` |
| `EasyAntiCheat_EOS.exe` | 1,043,896 | `8f4a4434f796c183b11cdfa281db4d1bc44e09f0ad9cd22db917cfdc485458bf` |

## Toolchain

- Python 3.14 on Windows
- angr 10.0.8 (bundled `angr.claripy` AST)
- claripy 9.3.7 (external; not AST-compatible with angr 10)
- z3-solver 4.13.0.0
- LIEF 1.0.0
- Keystone 0.9.2
- Capstone 5.0.7
- Unicorn 2.1.4
- pefile

## Claim tags

`[E]` directly observed, `[I]` inferred, `[P]` public/background. The reports use
these tags so a reader can separate measurement from interpretation.
