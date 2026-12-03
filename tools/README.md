# Tools

Reference implementations for the tail census, the 682 in-place folds, the four
`.vanta` relocations and the eight `.vanta2` relocations.

| File | Purpose |
|---|---|
| `vmtools.py` | image map, import stubs, `tail_meta`, Unicorn harness |
| `stage7_eight.py` | build `.vanta2`, patch the eight stubs and tail starts |
| `validate_stage7.py` | 300 exports, 558 entries, 8 synthetic stub/tail frames |
| `verify_stage7.py` | verify the 682 rewritten SHA-1 values |
| `xref8.py` | direct branch and qword xref scan for the eight |
| `hook_indirect.py` | Unicorn hook over all indirect transfer sites |
| `frame_fuzz.py` | random frame fuzzing from the VM prologue |
| `sat_frame.py` | one synthesized frame, original tail reaches target |

## Paths

The scripts in this snapshot use absolute Windows paths in the `D`/`DLL`
constants. Edit those constants, or set them from your shell, before running.
The scripts do not download or bundle the protected files.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

# edit D at the top of the script, then
python tools/verify_stage7.py
python tools/validate_stage7.py
```

## Notes

- `angr` 10.0.8 must use its bundled `angr.claripy` AST. The external `claripy`
  9.3.7 AST cannot be stored in angr memory.
- `stage7_eight.py` writes `packed.devirt.stage7.dll` next to the input image.
- `validate_stage7.py` compares the original and stage 7 images, then runs the
  eight synthesized stub and direct-tail frames.
