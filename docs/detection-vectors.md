# Detection Vectors

This document describes what the protected launcher exposes to an integrity or
anti-cheat system, and what this devirtualization project changes. It is written
from the defender's side: each section states what is observed, the evidence in
this build, and the limit of the observation.

Tags: `[E]` directly observed, `[I]` inferred, `[P]` public/background knowledge.

## Scorecard

| # | Vector | Layer | Strength in this build |
|---|---|---|---|
| 1 | PE section and header geometry | static | strong |
| 2 | Code hash and patch signatures | static | strong |
| 3 | VM-shape statistics | static | medium |
| 4 | Dispatcher/tail invariants | static | strong for this obfuscator |
| 5 | Launch environment gates | runtime | strong, fail-closed |
| 6 | Service and TPM attestation | runtime/remote | strong where TPM exists |
| 7 | Driver/minifilter | runtime | strong for file/image events |
| 8 | Module catalogue | runtime | strong for loaded images |
| 9 | Handle/process enumeration | runtime | medium to strong |
| 10 | Telemetry | remote | strong for correlation |
| 11 | Cross-view consistency | static+runtime | strong |
| 12 | Validation coverage | method | limited by reachability |

## 1. PE section and header geometry

**Observation.** A signed image has a fixed section table, a fixed `SizeOfImage`,
and a fixed relationship between raw data, virtual data and the certificate
table. Any added executable region changes at least one of those.

**Evidence in this build.** The protected launcher has `.text` (RVA `0x1000`, size
`0xee5ca`) and a large executable unnamed section at RVA `0x2289000`, size
`0xeb000`. Stage 6 adds `.vanta` at RVA `0x2374000`, size `0x400`. Stage 7 adds
`.vanta2` at RVA `0x2375000`, size `0x800`, and raises `SizeOfImage` to
`0x2376000`. Both new sections are `CNT_CODE | MEM_EXECUTE | MEM_READ`. `[E]`

**What it teaches.** Section geometry is the cheapest check. It does not require
executing the game and it catches every cave-based rewrite. A checker can compare
the section count, names, characteristics, virtual/raw sizes, `SizeOfImage`,
checksum and certificate coverage against the signed baseline.

**Limit.** A runtime-only patch that allocates private executable memory instead
of adding a section is invisible to the on-disk section table. It is still
visible to page hashing, working-set inspection and CFG checks.

## 2. Code hash and patch signatures

**Observation.** Integrity systems hash files, pages or both. A byte rewrite that
preserves behavior still changes every hash covering the rewritten byte.

**Evidence in this build.** The 682 observed tails were rewritten in 15-byte
units. Each site has an original SHA-1 and a rewritten SHA-1 in
`data/stage5_final_patches.csv`. The four flag-locked tails and the eight
callerless tails add more `E9` patches and executable-cave bytes. The base image
hash and the stage-7 hash differ:

```
base    dc592640dde67bf02fa1aa52494ef24b9b942f97bc5228bcf366389ea757da68
stage7  638829a05e8a5974ce8db5d9094120ee30708c6b20d662fc7724eeb856754b73
```

**What it teaches.** Behavioral equivalence is not integrity equivalence. A patch
can pass 300/300 and 558/558 and still fail every hash check. This is the
strongest static signal in the project and the easiest to explain to a defender.

**Limit.** A hash catalogue can be defeated only by colliding the hash or by
changing what is hashed. That is a different class of attack and is outside this
work.

## 3. VM-shape statistics

**Observation.** The obfuscator leaves a measurable instruction mix: heavy use of
the VM context register, many 64-bit constants, many `imul`, and almost no
`ret`.

**Evidence in this build.** From the static census:

| Module/section | Instructions | `r12` | `jmp reg` | `movabs` | `imul` | `ret` |
|---|---:|---:|---:|---:|---:|---:|
| launcher `.text` | 176,950 | 5.3% | 0.1% | 10.6% | 8.4% | 0.32% |
| launcher unnamed | 214,574 | 7.9% | 0.5% | 11.9% | 10.0% | 0.02% |
| EOS DLL unnamed | 3,653,461 | 6.6% | 0.2% | 8.8% | 9.2% | 0.01% |
| EOS driver unnamed | 5,003,168 | 6.7% | 0.2% | 8.8% | 9.4% | 0.02% |

The 64-bit LCG multiplier `0x5851f42d4c957f2d` appears 563 times in the
launcher's `.text` alone. `[E]`

**What it teaches.** A classifier can separate this obfuscator from normal x64
code without knowing any single function. The missing `ret` is the strongest
single feature: normal code returns; these blocks all end in computed jumps.

**Limit.** Statistics are not proof. Optimized or generated code can look similar;
the detector needs a second signal such as the tail invariant or a hash.

## 4. Dispatcher and tail invariants

**Observation.** Every protected block ends in the same affine dispatch:

```
target = C1 + C2 + [r12] + [r12+0x148]   (mod 2^64)
```

The short form is an 11-instruction sequence; longer variants add stores at
`+0x198`, `+0x1a0` and `+0x1a8`. The census has 694 tails. `[E]`

**What it teaches.** The tail shape is a semantic fingerprint. A scanner can find
the `movabs` constants, the two memory reads and the final `jmp rax` without
running the image. It can also classify a tail as flag-sensitive if the successor
reads CF/OF.

**Limit.** A devirtualized image removes the original tail but the `.vanta` copy
retains the same bytes. The invariant therefore survives relocation and still
identifies the cave.

## 5. Launch environment gates

**Observation.** The client checks the machine before the game starts and fails
closed with specific messages.

**Evidence.** Strings from this build include:

- `Debugger has been detected...`
- `Easy Anti-Cheat cannot run if Kernel Debugging is enabled`
- `...if Driver Signature Enforcement has been disabled`
- `...with Driver Verifier enabled`
- `...under Windows Safe Mode`
- `...if Dynamic Tracing (DTrace) is enabled`
- `Cannot run under Virtual Machine.`
- `DotLocal DLL redirection detected.`
- `Cannot run the game through a network share. (UNC path)`
- `Patched Windows boot loader detected. (Kernel Patch Protection disabled)`
- `Forbidden Windows kernel modification detected`
- `The driver {0} is loaded without valid signature...`
- `An incompatible Easy Anti-Cheat driver version is already running...`
- `Maximum simultaneous game instances reached!`
- `'%s' (pid: %i) is preventing EAC from starting`

`[E]`

**What it teaches.** The first detection layer is environmental attestation, not
gameplay analysis. It runs before the protected title has a chance to load. A
research harness that ignores these gates is not reproducing the real launch
environment.

**Limit.** The strings prove the checks exist; they do not prove every check is
enforced on every build. The service and driver can add checks the client strings
do not mention.

## 6. Service and TPM attestation

**Observation.** The service host is a separate trust domain. It exposes TBS/TPM
operations, Authenticode verification and event-log collection.

**Evidence.** Recovered service functions include:

- TBS context create/submit/cancel/close and `Tbsi_GetDeviceInfo`;
- TPM EK certificate retrieval (`TpmRetrieveEkCertificate`,
  `PcpTpmPersistentKeyBlob`);
- `AttestationKey` and `QuoteKeyStatus` registry state;
- `WinVerifyTrust`, `CryptQueryObject`, `CryptMsgGetParam`;
- `dbgeng.dll` / `DebugCreate`;
- WER event rendering and JSON telemetry.

`[E]` strings and imports, `[I]` role.

**What it teaches.** Hardware identity is not only local. A TPM quote can bind a
launch to a hardware key; the service can cache quote state and verify signatures
before the game trusts the client. On a machine without a TPM, those paths cannot
complete.

**Limit.** This analysis did not execute the service's TPM paths. The function map
is static. The build on the test machine differs from the supplied files.

## 7. Driver and minifilter

**Observation.** The kernel component registers a minifilter and verifies its own
certificate chain.

**Evidence.** `DriverEntry` is a short thunk; the real initialization is in the
43 MB VM section. The only static import is `fltmgr!FltRegisterFilter`. Strings and
imports include `WintrustCertificateTrust`, `SoftpubCheckCert`,
`SoftpubLoadSignature`, `TrustedAppRoot`, `AuthRoot`, `FlightRoot`, policy names
`DriverInitializePolicy`/`DriverFinalPolicy`/`DriverCleanupPolicy`, and disk
identity material (`MBR:%08x`, `:lun=%llx`, `%016llx-%016llx`). `[E]`

**What it teaches.** A minifilter sees file create, write and image-load events on
the volume. It can correlate a dropped DLL, a dump file and a module load without
ever reading the game's memory. Disk identity strings show the driver can bind
events to a volume/LUN.

**Limit.** Static analysis cannot prove which events are uploaded or retained.
The driver was not loaded.

## 8. Module catalogue and image integrity

**Observation.** The catalogue vocabulary is explicit about unlisted or modified
images.

**Evidence.** Strings include `Unknown file version`, `Missing required file`,
`Unknown game file`, `Untrusted system file`, `Forbidden module`, `Corrupted memory`,
`Forbidden tool`, `Easy Anti-Cheat Hash Catalogue not found`,
`Corrupt Easy Anti-Cheat Hash Catalogue`, and localisation id
`executable_not_hashed`. `[E]`

**What it teaches.** The baseline is the loaded image set, not only the game EXE.
An image that is not in the catalogue is a violation by definition. A devirtualized
launcher is an unlisted image even if its behavior matches.

**Limit.** The catalogue contents are not public in this build. The strings prove
the mechanism; the exact hash list is server/build supplied.

## 9. Handle and process enumeration

**Observation.** The service enumerates handles and resolves them to device paths.

**Evidence.** `NtQuerySystemInformation`, `NtQueryObject`, `QueryDosDeviceW`,
`GetFinalPathNameByHandleW`, `GetSystemDirectoryW`; the service function at
`0x431e80` is a handle/device enumeration routine. `[E]` imports and role `[I]`.

**What it teaches.** An external process that opens a handle to the game can be
resolved to a device path and reported. The read itself is not the only artefact;
the handle, the process and the path are.

**Limit.** An in-process dump has no external handle. It still creates a module
load and a dump file, which the minifilter can see.

## 10. Telemetry

**Observation.** Local events are packaged and sent to Epic endpoints.

**Evidence.** Event names include `AntiCheat.Error.IntegrityViolation`,
`.GameTrust`, `.Bugcheck`, `.BugcheckDetailed`, `.Launch`, `.AbnormalShutdown`,
`.Info.DriverInitResult`, `.Info.DriverInitTime`, `.Info.DriverUnloadDuration`.
Endpoints include `api.epicgames.dev/telemetry/data/datarouter/...` and
`datarouter.ol.epicgames.com/...`. `[E]` strings.

**What it teaches.** Detection is not only a local boolean. Events carry
timestamps, identity and sequence; a server can correlate a launch, a driver
load, a crash and a later abnormal shutdown. A local bypass that leaves no trace
in the client can still leave a telemetry gap.

**Limit.** No live traffic was captured. The schema is inferred from strings and
the JSON envelope code.

## 11. Cross-view consistency

**Observation.** The same image can be viewed on disk, in the mapped image, in
page hashes and in the section table. These views must agree.

**Evidence in this build.** Stage 7 has two executable caves that are not in the
base image. The stubs and tail starts contain `E9` bytes that are not in the
signed file. The `.vanta2` copy contains the original tail bytes plus a new
`jmp rel32`. `[E]`

**What it teaches.** A checker does not need to understand the VM. Comparing the
on-disk file with the mapped image, or the mapped image with the catalogue hash,
finds the cave and the patched bytes. The strongest cross-view check is a page
hash of executable memory against the signed page hash.

**Limit.** A runtime-only patch in private memory has no on-disk section to
compare. Page hashing still sees it if the checker walks the working set.

## 12. Validation coverage and the synthetic-root caveat

**Observation.** A differential harness can prove behavioral equivalence for a
corpus without proving reachability for all inputs.

**Evidence.** Stage 7 passes 300 export cases and 558 entry calls with 0
mismatches. The final eight also pass under constructed frames. But the eight
have no observed live caller; their frames set `[r12]` and `[r12+0x148]` directly.
`[E]`

**What it teaches.** Coverage is not reachability. A root that is synthesized
from the target is circular if it is presented as a live path. The honest claim is
`694/694 under synthesized frames`, not `694/694 observed in a game process`.

**Limit.** A real caller could reach the eight with a different frame and a
different target. The synthetic frame proves the arithmetic, not the caller.

## Why this matters for detection engineering

1. Integrity checks are cheaper and stronger than behavioral checks for this
   class of modification.
2. A devirtualized image is still an unlisted image. The catalogue is the
   backstop.
3. The cave is visible in three places: section table, file hash and page hash.
4. The kernel minifilter sees the artefacts around a dump even when it cannot see
   the read.
5. Telemetry turns a local event into a cross-time, cross-machine signal.

## What this document does not cover

- No instructions for disabling, bypassing or evading any check.
- No live game process, no driver load, no service installation.
- No claim that the research image is undetectable.