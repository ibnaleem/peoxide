# Open and identify

A user opens a PE file from a path or from bytes, reads its headers and sections, and asks whether it is an EXE, a DLL or a driver.

## Sub-features

- `open-path` parses a file by path.
- `open-data` parses bytes, a bytearray, a memoryview or an mmap, with the same result.
- `open-with` works as a context manager.
- `identify` separates EXE, DLL and driver, and PE32 from PE32+.

## How to get to it (user POV)

- `peoxide.PE(path)` or `peoxide.PE(name=path)`
- `peoxide.PE(data=...)`
- `with peoxide.PE(path) as pe:`
- Then `pe.OPTIONAL_HEADER`, `pe.FILE_HEADER`, `pe.sections`, `pe.is_exe()`, `pe.is_dll()`, `pe.is_driver()`, `pe.PE_TYPE`

## Driving it with verify.py

Preconditions: baseline. Fixtures `sample64.dll`, `sample32.exe` and `driver.sys`.

Run `python $V drive --run $RUN open-and-identify`.

- **Open by path.** `[open-path]` shows image base `0x180000000`, machine `0x8664`, and `.text`, `.rdata` and `.rsrc`. Only `.text` is executable.
- **Open from memory.** `[open-data]` prints once all four sources gave the `[open-path]` result.
- **Context manager.** `[open-with]` prints before the block, and the values inside it are checked against `[open-path]`.
- **Identify.** Three `[identify]` lines. Each has exactly one `True`: `dll` with `0x20b`, `exe` with `0x10b`, `driver` with `0x20b`.
- **Proof.** Exit code 0 and `PASS`.

## Gotchas

- Section names are 8 raw bytes with padding. Strip `b"\0"` before comparing.
- `is_exe()` is `False` for DLLs and drivers.
- `sections` is ordered by `VirtualAddress`, not by position in the section table.
