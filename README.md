# EAC VM Tail Devirtualization

Static and dynamic analysis of a VM-obfuscated Easy Anti-Cheat launcher DLL.
The project maps 694 computed-jump tails, replaces 682 with constant targets,
relocates four flag-locked tails into an executable cave, and resolves the final
eight with synthesized frames. It also documents the detection surfaces the
resulting image exposes.

> Research and defensive engineering only. This repository does not contain the
> original anti-cheat binaries, does not provide a cheat, and does not describe
> how to bypass a protected game. Do not use it to violate a game's terms or an
> anti-cheat license.

## Headline result

| Metric | Value |
|---|---:|
| VM tails in census | 694 |
| Observed target, folded in place | 682 |
| Flag-locked, relocated and observed | 4 |
| Callerless, relocated with synthesized frame | 8 |
| Total resolved | 694 |
| Export validation | 300/300 |
| Entry validation | 558/558 |
| Synthetic-frame validation | 8/8 stubs and 8/8 tail starts |
| Final image | `packed.devirt.stage7.dll` |
| Size | 36,892,088 bytes |
| SHA-256 | `638829A05E8A5974CE8DB5D9094120EE30708C6B20D662FC7724EEB856754B73` |

### The one caveat that matters

682 tails have an observed target and 4 flag-locked tails have an observed target.
The final 8 have no live caller in the 558-entry / 300-export corpus. Their roots
are synthesized frames: a valid stack frame is constructed, the original tail is
executed in Unicorn to confirm the chosen target, and the relocated copy is
patched to jump there.

So `694/694` means every tail has a resolved target under a constructed frame. It
does not mean all eight were observed in a live game process. That distinction is
the most important lesson in this repository.

## What you can learn

- The protection is native-code obfuscation, not an encrypted bytecode VM. The
  sections decode as x86-64 and the dispatcher is a normal `jmp rax`.
- Every tail follows a small affine formula:

  ```
  target = C1 + C2 + [r12] + [r12+0x148]   (mod 2^64)
  ```

  `[r12]` is the caller-provided VM state. The tail is underdetermined without
  that state.
- A 15-byte rewrite can preserve RAX but still break the successor when the
  successor reads CF/OF from the original `add rax, rcx`. Four tails prove this.
- Moving the whole tail through its final `add` into an executable cave, then
  ending in `jmp rel32`, preserves the context writes and the flags. This is how
  the four observed flag-locked tails were resolved.
- A behavior-identical validation corpus is not an evasion proof. The image has
  new sections, changed hashes and new branch bytes; an integrity system sees
  those long before it sees a behavioral difference.
- Detecting this work is layered: section geometry, code hashes, VM-shape
  statistics, launch gates, service/TPM attestation, a kernel minifilter, module
  catalogues, handle scanning and telemetry.

## Detection vectors at a glance

| Vector | Layer | What it observes | Why it matters |
|---|---|---|---|
| PE section/header integrity | static | section count, names, RVA/size, `SizeOfImage`, checksum | `.vanta` and `.vanta2` are executable sections that do not exist in the signed image. |
| Code hash and patch signatures | static | page/file hashes, byte patterns, catalogue entries | A behavior-identical patch still changes every hash covering the patched bytes. |
| VM-shape statistics | static | `r12` density, `movabs` density, `imul`, missing `ret`, computed `jmp` | The obfuscator's own instruction mix is a fingerprint. |
| Dispatcher/tail invariants | static | the 11-instruction tail shape and the affine target formula | Tails can be enumerated without executing the game. |
| Launch gates | runtime | debugger, kernel debug, DSE, Driver Verifier, Safe Mode, DTrace, VM, DotLocal, UNC, boot-loader/KPP checks | The client attests the environment before the game starts and reports failures. |
| Service and TPM attestation | runtime | TBS commands, EK certificate, quote-key registry state, Authenticode | Hardware identity and service trust are part of the launch decision. |
| Driver/minifilter | runtime | file create/write, image load, volume identity, certificate policy | Artefacts around a dump are visible even if the read is not. |
| Module catalogue | runtime | loaded image hashes and known-problem module names | `executable_not_hashed` is the catalogue's own vocabulary for an unlisted image. |
| Handle/process enumeration | runtime | `NtQuerySystemInformation`, `NtQueryObject`, `QueryDosDeviceW`, final path by handle | External handles can be resolved to a device path and correlated. |
| Telemetry | remote | launch, integrity violation, bugcheck, abnormal shutdown, driver init | Local events become server-side evidence with timestamps and identity. |
| Cross-view consistency | static+runtime | disk file vs mapped image, raw vs virtual bytes, header vs memory | A cave that exists only in memory is still visible to page hashing and section inspection. |
| Validation oracle | method | differential RAX/error/RIP, entry coverage, synthetic frames | Coverage is not reachability; the synthetic eight are the proof. |

Detailed notes, evidence and limits for each vector are in
[`docs/detection-vectors.md`](docs/detection-vectors.md).

### What each vector teaches

1. **PE geometry:** an added executable section is visible without running the
   image; behavioral equivalence does not hide it.
2. **Code hashes:** a patch that preserves behavior still changes every hash
   covering the patched bytes.
3. **VM statistics:** the obfuscator's instruction mix identifies protected code
   before any function is understood.
4. **Tail invariants:** the affine dispatcher is a semantic fingerprint; the 694
   tails are enumerable statically.
5. **Launch gates:** environment attestation runs before gameplay and fails
   closed, so a test harness must model it explicitly.
6. **TPM/service:** hardware identity and quote state make trust a service
   decision, not only a client boolean.
7. **Driver/minifilter:** artefacts around a read are observable even when the
   read itself is not.
8. **Module catalogue:** an image that is not in the catalogue is a violation by
   definition, regardless of behavior.
9. **Handles:** external access leaves a handle, a process and a resolvable device
   path.
10. **Telemetry:** local events become remote evidence with timestamps and
    identity.
11. **Cross-view consistency:** disk, mapped image, page hashes and section table
    must agree; a cave breaks that agreement.
12. **Validation:** coverage is not reachability; the eight synthesized roots are
    the clearest example.


## How the devirtualization works

### 1. Census

Tails are found by the dispatch shape:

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

Store offsets vary by variant. The census contains 694 tails.

### 2. Observed folds

682 tails had one observed target across all entry and export runs. The 15-byte
sequence:

```asm
movabs rax, C1
add    rax, rcx
jmp    rax
```

becomes:

```asm
movabs rax, target
or     rax, rax
jmp    rax
```

This preserves RAX and ZF/SF/PF. It does not preserve CF/OF.

### 3. Four flag-locked tails

The four successors read CF/OF from the original `add`. A shorter rewrite changed
control flow on four entries. The fix copies the tail through its final
`add rax, rcx` into `.vanta`, then appends `jmp rel32 target`. The original slot
becomes a 5-byte `jmp rel32` to the copy.

### 4. The final eight

Each has an E9 stub and no observed caller. The stub cannot determine the state.
A frame is constructed:

```
r12         = mapped stack
[r12]       = T - C1 - C2
[r12+0x148] = 0
```

Unicorn confirms the original tail reaches `T`. The tail is copied to `.vanta2`
with a direct `jmp rel32 T`, and both the stub and the original tail start are
patched to the copy.

## Validation

- 300 export cases: original vs stage 7, 0 mismatches on RAX, error text and fault
  RIP.
- 558 unique entry calls: same comparison, 0 mismatches.
- 8 synthesized stub frames: original and stage 7 both reach the chosen target
  with RAX = target.
- 8 synthesized direct-tail frames: same.
- 682/682 stage-5 rewritten SHA-1 values survive in stage 7.

See [`docs/validation.md`](docs/validation.md).

## Repository layout

```
.
├── README.md
├── LICENSE
├── requirements.txt
├── .gitignore
├── docs/
│   ├── detection-vectors.md
│   ├── devirtualization.md
│   ├── validation.md
│   └── provenance.md
├── data/
│   ├── stage5_694_map.csv
│   ├── stage5_final_patches.csv
│   ├── entry_sweep.csv
│   └── vm_tails.csv
├── tools/
│   ├── vmtools.py
│   ├── stage7_eight.py
│   ├── validate_stage7.py
│   ├── verify_stage7.py
│   ├── xref8.py
│   └── hook_indirect.py
└── artifacts/
    ├── SHA256SUMS
    └── stage7-patch-manifest.csv
```

## Files to upload

Upload the text and data files:

| File | Purpose |
|---|---|
| `README.md` | project overview and detection summary |
| `LICENSE` | code license; reports are cited separately |
| `requirements.txt` | Python analysis stack |
| `.gitignore` | keeps proprietary binaries out of git |
| `docs/detection-vectors.md` | detailed detection analysis |
| `docs/devirtualization.md` | tail census and rewrite method |
| `docs/validation.md` | 300/558/8 results and limits |
| `docs/provenance.md` | hashes and provenance |
| `data/stage5_694_map.csv` | 694-tail census |
| `data/stage5_final_patches.csv` | 682 patch hashes |
| `data/entry_sweep.csv` | 625 call sites / 558 unique entries |
| `data/vm_tails.csv` | tail list |
| `tools/*.py` | reference analysis and validation scripts |
| `tools/README.md` | script path notes and caveats |
| `artifacts/SHA256SUMS` | hashes of the research artefacts |
| `artifacts/stage7-patch-manifest.csv` | final eight patch records |

Do **not** upload:

- the original `EasyAntiCheat*.dll`, `.sys` or `.exe` files;
- `packed.devirt.stage7.dll` or any other modified anti-cheat DLL unless you have
  explicit redistribution rights;
- `eac_strings.txt`, dumped memory, or any proprietary string table;
- credentials, certificates, game keys or customer data.

If you have redistribution rights, publish the DLL as a GitHub Release asset, not
as a repository file, and include its SHA-256 in the release notes.

## Reproduce

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

The scripts are reference implementations and currently use Windows paths. Edit
the `D`/`DLL` constant at the top of each script to point at your local copy of the
binaries and CSV data. The tools do not download or bundle
the protected files.

## Limits

- The 4 observed relocations are behaviorally validated. The 8 synthetic roots are
  validated only under constructed frames.
- The 558-entry corpus is broad but not exhaustive. A hidden live caller remains
  possible for any of the 8.
- The harness faults early on many entries; the runtime indirect-edge log closes
  only the observed edges, not the whole static edge set.
- The image is a research artefact. It is not a production devirtualizer and not a
  claim of undetectability.

## License and provenance

Code is MIT. Reports are CC BY 4.0. The names Easy Anti-Cheat, Epic Online
Services and Epic Games are trademarks of their owners. No affiliation or
endorsement is implied.

(let me know if this is helpful, also this was done with shitty ai models all I did was smart prompt)
