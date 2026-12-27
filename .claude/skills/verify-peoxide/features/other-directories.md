# Other directories

A user reads the less common tables: the PDB path, TLS callbacks, the load config, exception functions, relocations and the Rich header.

## Sub-features

- `codeview` gives the PDB file name and signature.
- `tls` gives the TLS directory.
- `misc` gives the data of MISC debug records.
- `load-config` gives the load config fields.
- `exceptions` lists the function ranges in `.pdata`.
- `relocations` lists each base relocation.
- `rich` gives the Rich header and its hash. Windows only.

## How to get to it (user POV)

- `pe.DIRECTORY_ENTRY_DEBUG`, `pe.DIRECTORY_ENTRY_TLS`, `pe.DIRECTORY_ENTRY_LOAD_CONFIG`
- `pe.DIRECTORY_ENTRY_EXCEPTION`, `pe.DIRECTORY_ENTRY_BASERELOC`
- `pe.RICH_HEADER`, `pe.get_rich_header_hash()`

## Driving it with verify.py

Preconditions: baseline. Fixtures `sample64.dll`, `debug_misc32.exe`, `load_config64.dll`, `exceptions64.dll` and `strings.dll`. For `rich`, `kernel32.dll` in System32.

Run `python $V drive --run $RUN other-directories`.

- **PDB name.** `[codeview]` shows `sample64.pdb`.
- **TLS.** `[tls]` shows `0x180002138`.
- **MISC records.** `[misc]` shows seven values. Some are `debug_misc32.exe`, as bytes or as UTF-16.
- **Load config.** `[load-config]` shows the size and security cookie, equal to pefile's.
- **Exceptions.** `[exceptions]` shows a list of start and end addresses, equal to pefile's.
- **Relocations.** `[relocations]` shows type and RVA pairs, equal to pefile's.
- **Rich header.** `[rich]` shows a hash and a count of values, equal to pefile's.
- **Proof.** Exit code 0 and `PASS`, with no `NOT COVERED`.

## Gotchas

- A debug record that cannot be read has `entry` set to `None`, or an `entry` whose `Data` is `None`. pefile leaves `Data` undefined there. Read both with `getattr`.
- The drive compares a few fields of each table. After a parser change, compare the fields you changed with an `exec` script, and run `scripts/parity_sweep.py`.
- Exceptions, relocations and load config are built on first access. Read them, or nothing was parsed.
- The drive does not read unwind codes, `dynamic_relocations`, or type 20 debug records.
