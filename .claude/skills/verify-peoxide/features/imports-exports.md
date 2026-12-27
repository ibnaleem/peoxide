# Imports and exports

A user lists the functions that a file imports and exports, and gets the imphash and exphash that identify it.

## Sub-features

- `imports` lists each DLL with function names, ordinals and IAT addresses.
- `exports` lists names, ordinals, addresses and forwarders.
- `hashes` gives pefile's imphash and exphash.
- `bound` lists bound imports.
- `none` gives empty lists and empty hashes when a file has no tables.
- `delay` lists delay-loaded DLLs. Windows only.
- `forwarders` resolves forwarded exports to their target. Windows only.

## How to get to it (user POV)

- `pe.DIRECTORY_ENTRY_IMPORT`, `pe.DIRECTORY_ENTRY_DELAY_IMPORT`, `pe.DIRECTORY_ENTRY_BOUND_IMPORT`
- `pe.DIRECTORY_ENTRY_EXPORT.symbols`
- `pe.get_imphash()`, `pe.get_exphash()`

## Driving it with verify.py

Preconditions: baseline. Fixtures `sample64.dll`, `bound_imports.dll` and `strings.dll`. For the Windows-only parts, `shell32.dll` and `kernel32.dll` in System32.

Run `python $V drive --run $RUN imports-exports`.

- **List imports.** `[imports]` shows `ntdll.dll` with `RtlAllocateHeap` and `RtlFreeHeap`.
- **List exports.** `[exports]` shows `Alpha` at ordinal 1, `Gamma` at 3, and an unnamed export at 2.
- **Hash them.** `[hashes]` starts with imphash `33095f95e860975c2327fa3ead39954e`.
- **Bound imports.** `[bound]` shows `KERNEL32.dll` and `USER32.dll`.
- **No tables.** `[none]` shows `[] [] ''`.
- **Delay imports.** `[delay]` shows the number of DLLs in `shell32.dll`, which matches pefile's.
- **Forwarders.** `[forwarders]` shows an entry such as `NTDLL.RtlAcquireSRWLockExclusive`.
- **Proof.** Exit code 0 and `PASS`, with no `NOT COVERED`.

## Gotchas

- pefile invents names for ordinal imports from OLEAUT32 and WS2_32. peoxide leaves `name` as `None`. Compare those by ordinal only.
- pefile leaves the import and export attributes undefined when a file has none. Read them from pefile with `getattr`.
- pefile stops after 8192 ordinal-only exports and cuts long names, so exports and exphash differ on such files.
- Named exports come first, then unnamed ones. The list is not in ordinal order.
- No fixture covers an import by ordinal. For that, `exec` a script on a system DLL.
