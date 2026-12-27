# Bad input

A user passes a file that is not a PE, is cut short, is corrupt or does not exist, and gets a Python exception to catch. The interpreter never crashes.

## Sub-features

- `not-pe` raises `peoxide.PEFormatError` for empty, foreign and truncated data.
- `missing` raises `FileNotFoundError` for a path that does not exist.
- `arguments` raises `TypeError` for neither or both of `name` and `data`.
- `corrupted` parses a corrupt file or raises `PEFormatError`, and nothing else.

## How to get to it (user POV)

- `peoxide.PE(path)` or `peoxide.PE(data=...)` inside `try`
- Any `DIRECTORY_ENTRY_*` attribute of a corrupt file that did parse

## Driving it with verify.py

Preconditions: baseline. Fixture `sample64.dll`.

Run `python $V drive --run $RUN bad-input`.

- **Invalid data.** Five `[not-pe]` lines, each a `PEFormatError`.
- **Missing file.** `[missing]` shows `FileNotFoundError`.
- **Wrong arguments.** Two `[arguments]` lines, each a `TypeError`.
- **Corrupt files.** `[corrupted]` counts 2,000 corrupt copies from seed 1, all parsed or rejected. Both counts are above zero, with `0 panicked`.
- **Proof.** Exit code 0 and `PASS`. A negative or very large exit code without a traceback is a crash of the interpreter, which is the worst failure here.

## Gotchas

- A Rust panic reaches Python as a `PEFormatError` that starts with `internal peoxide error`. It looks like a clean rejection, but it is a bug. The drive fails on it. Check for that text in your own scripts too.
- Keep corrupt files in memory with `data=`. Antivirus on a developer's machine may remove them from disk.
- Error messages are not stable. Check the exception's type.
- The message for a missing file comes from the system and depends on its language.
