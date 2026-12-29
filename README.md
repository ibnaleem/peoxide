<h1 align="center">peoxide</h1>

<p align="center">
  <b>A fast PE file parser library for Python, written in Rust.</b><br>
  Read the headers, sections, imports and exports of Windows executables,
  with the same attribute names as <a href="https://github.com/erocarrera/pefile">pefile</a>.
</p>

<p align="center">
  <a href="https://github.com/ibnaleem/peoxide/actions/workflows/CI.yml"><img src="https://github.com/ibnaleem/peoxide/actions/workflows/CI.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/license-GPLv3-green" alt="GPLv3">
</p>

---

```python
import peoxide

pe = peoxide.PE("C:/Windows/System32/kernel32.dll")

print(hex(pe.OPTIONAL_HEADER.ImageBase))
for section in pe.sections:
    print(section.Name.rstrip(b"\0"), hex(section.VirtualAddress))

for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(entry.dll, len(entry.imports))

for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    print(symbol.ordinal, symbol.name, hex(symbol.address))
```

## Why peoxide

pefile is the standard way to read PE files from Python, and it is written in pure Python.
peoxide parses the file in Rust (on top of [goblin](https://github.com/m4b/goblin)) and hands
Python finished objects. It makes one call into Rust per file, and one more for each directory
it builds on first access, not one per field, which is where the speedup comes from.

- **Fast.** See [Benchmark](#benchmark).
- **Familiar.** Attribute names, types and values match pefile, so most read-only pefile code works unchanged.
- **Safe on bad input.** Truncated, corrupted or non-PE data either parses as far as it can be read or raises `peoxide.PEFormatError`. It never crashes the interpreter.

## Install

```sh
pip install peoxide
```

The current release, 0.0.1, ships one wheel, for CPython 3.14 on 64-bit Windows. On any other platform or Python version pip builds from the source distribution, which needs a [Rust toolchain](https://rustup.rs/).

To build from a clone instead, use a Rust toolchain and [uv](https://docs.astral.sh/uv/):

```sh
git clone https://github.com/ibnaleem/peoxide
cd peoxide
uv venv
uv pip install maturin
uv run maturin develop --uv --release
```

## Supported platforms

peoxide needs Python 3.8 or newer. CI builds these wheels:

| OS | Architectures |
| --- | --- |
| Linux (manylinux) | x86_64, x86, aarch64, armv7, s390x, ppc64le |
| Linux (musllinux 1.2) | x86_64, x86, aarch64, armv7 |
| Windows | x64, x86, arm64 |
| macOS | x86_64 |

macOS arm64 wheels are not built right now. Apple Silicon users can build from source, as in [Install](#install). The Rust tests run on Windows and Linux against synthetic PE files in `tests/fixtures`. The pefile parity tests also read Windows system binaries, so they run on Windows only.

## API

`peoxide.PE(name=None, data=None, fast_load=None)` parses a file path or a bytes-like object. Pass exactly one.
Base relocations, exceptions, bound imports and the load config are parsed on first access, and
everything else is parsed up front. Every `PE` attribute below is read-only.

`fast_load`, `parse_data_directories()`, `full_load()`, `close()` and `with` are accepted so that
pefile code runs unchanged. They have no effect.

| Attribute | Contents |
|---|---|
| `DOS_HEADER` | Every field, from `e_magic` to `e_lfanew`. `e_res` and `e_res2` are raw bytes. |
| `NT_HEADERS` | `Signature`, and `FILE_HEADER` and `OPTIONAL_HEADER`, the same objects as below. |
| `FILE_HEADER` | `Machine`, `NumberOfSections`, `TimeDateStamp`, `PointerToSymbolTable`, `NumberOfSymbols`, `SizeOfOptionalHeader`, `Characteristics` |
| `OPTIONAL_HEADER` | Every PE32 and PE32+ field, from `Magic` to `NumberOfRvaAndSizes`. `BaseOfData` is `None` on PE32+. `DATA_DIRECTORY` lists each directory's `name`, `VirtualAddress` and `Size`. |
| `sections` | List of sections with `Name` (8 raw bytes), `Misc_VirtualSize`, `VirtualAddress`, `SizeOfRawData`, `PointerToRawData`, `PointerToRelocations`, `PointerToLinenumbers`, `NumberOfRelocations`, `NumberOfLinenumbers`, `Characteristics`. `Misc` and `Misc_PhysicalAddress` are other names of `Misc_VirtualSize`. `PointerToRawData_adj` and `VirtualAddress_adj` are the two addresses after the rounding described below. The section holds the RVAs from `section_min_addr` up to, but not including, `section_max_addr`, and `next_section_virtual_address` is the `VirtualAddress` of the section after it, or `None` for the last. |
| `DIRECTORY_ENTRY_IMPORT` | List of imported DLLs, each with `dll` (bytes), `struct` (`OriginalFirstThunk`, also named `Characteristics`, `TimeDateStamp`, `ForwarderChain`, `Name`, `FirstThunk`) and `imports`. Each import has `name` (bytes or `None`), `hint`, `ordinal`, `import_by_ordinal` and `address` (the IAT slot's virtual address). `bound` is the import's address table entry where it differs from its lookup table entry, and `None` where they are the same or there is only one table. In a bound import that is the function's address in the other DLL, but like pefile, peoxide doesn't check that it is an address. `struct_table` is the import's lookup table entry, and `struct_iat` its address table entry, which is `None` when `bound` is. Both have one value under four names: `AddressOfData`, `Ordinal`, `Function` and `ForwarderString`. `thunk_offset`, `ordinal_offset` (the same number) and `thunk_rva` say where the lookup table entry is, and `name_offset` and `hint_name_table_rva` where the name and its hint are, or are `None` for an import by ordinal. |
| `DIRECTORY_ENTRY_DELAY_IMPORT` | Delay-loaded DLLs, in the same shape as `DIRECTORY_ENTRY_IMPORT`, but `struct` has `grAttrs`, `szName`, `phmod`, `pIAT`, `pINT`, `pBoundIAT`, `pUnloadIAT` and `dwTimeStamp`. Old 32-bit files hold virtual addresses there, which read as RVAs, as in pefile. In those files `phmod` isn't the file's own value: pefile works it out from `pUnloadIAT`, and so does peoxide. Empty when the file has none. |
| `DIRECTORY_ENTRY_DEBUG` | Debug records, each with `struct` (`Characteristics`, `TimeDateStamp`, `MajorVersion`, `MinorVersion`, `Type`, `SizeOfData`, `AddressOfRawData`, `PointerToRawData`) and `entry`. CodeView records decode to `entry.PdbFileName`, `entry.Age`, the GUID fields and pefile's `entry.Signature_String`. In the older NB10 format they have `entry.Signature` instead of the GUID fields and `Signature_String`. MISC records (type 4) decode to `entry.DataType`, `entry.Length`, `entry.Unicode` and the raw `entry.Data` bytes, and type 20 decodes to `entry.ExDllCharacteristics` with its `IMAGE_DLLCHARACTERISTICS_EX_*` flags. Other types have `entry` set to `None`. |
| `DIRECTORY_ENTRY_BASERELOC` | Base relocation blocks, each with `struct` (`VirtualAddress`, `SizeOfBlock`) and `entries`. Each entry has `struct` (`Data`), `type`, `rva` and `base_rva`. Built on first access, because large DLLs carry tens of thousands of entries. Empty when the file has none. |
| `DIRECTORY_ENTRY_BOUND_IMPORT` | Bound DLLs, each with `struct` (`TimeDateStamp`, `OffsetModuleName`, `NumberOfModuleForwarderRefs`), `name` (bytes) and `entries`. Each entry is a forwarder reference with `struct` (`TimeDateStamp`, `OffsetModuleName`, `Reserved`) and `name`. Built on first access. Empty when the file has none. |
| `DIRECTORY_ENTRY_EXCEPTION` | The function table of x64 and Itanium files. Each entry has `struct` (`BeginAddress`, `EndAddress`, `UnwindData`) and `unwindinfo`, which is `None` when the lowest bit of `UnwindData` is set. `unwindinfo` has `Version`, `Flags`, `SizeOfProlog`, `CountOfCodes`, `FrameRegister`, `FrameOffset`, the `UNW_FLAG_*` booleans and `UnwindCodes`. `ExceptionHandler`, `FunctionEntry` and `SizeOfEpilog` exist only on records that carry them, and a record cut short after its header has no `UnwindCodes`, so check with `hasattr`. `get_chained_function_entry()` returns the entry that `FunctionEntry` points to, or `None`. Each unwind code has `struct`, `is_valid()` and `str()`, and the codes that hold a size or an offset have `get_alloc_size()` or `get_offset()`. Built on first access. Empty when the file has none or is for another machine. |
| `DIRECTORY_ENTRY_TLS` | Has `struct` (`StartAddressOfRawData`, `EndAddressOfRawData`, `AddressOfIndex`, `AddressOfCallBacks`, `SizeOfZeroFill`, `Characteristics`), or is `None` when the file has no readable TLS directory. |
| `DIRECTORY_ENTRY_LOAD_CONFIG` | Has `struct` and `dynamic_relocations`, or is `None` when the file has no readable load config. `struct` has pefile's fields, from `Size` to `GuardMemcpyFunctionPointer`. A structure whose `Size` stops early lacks the later ones, so check with `hasattr`. `dynamic_relocations` is a list, or `None` when there are none to read. Each item has `struct` (`Symbol`, `BaseRelocSize`), `symbol` and `relocations`, which are blocks as in `DIRECTORY_ENTRY_BASERELOC`. For symbols 3, 4 and 5 the entries have pefile's bit fields in `struct` and no `type`. Symbol 7, function overrides, has `func_relocs` and `bdd_relocs` instead of `relocations`. Built on first access. |
| `DIRECTORY_ENTRY_RESOURCE` | The resource tree's root, or `None` when the file has no readable resource directory. A directory has `struct` (`Characteristics`, `TimeDateStamp`, `MajorVersion`, `MinorVersion`, `NumberOfNamedEntries`, `NumberOfIdEntries`) and `entries`. Each entry has `struct` (`Name`, `OffsetToData`, `NameOffset`, `Id`, `DataIsDirectory`, `OffsetToDirectory`), `name` (or `None` for ID entries), `id`, and either `directory` or `data`. A `data` leaf has `struct` (`OffsetToData`, `Size`, `CodePage`, `Reserved`), `lang` and `sublang`. A name has `string`, `decode()`, `str()` and `rva_ptr`, the RVA of its length, which comes before its characters. Read a leaf's bytes with `pe.get_data(leaf.data.struct.OffsetToData, leaf.data.struct.Size)`. The per-block directories under RT_STRING also have `strings`, a dict from string ID to text, as in pefile. Built on first access. |
| `VS_VERSIONINFO`, `VS_FIXEDFILEINFO`, `FileInfo` | Version information from RT_VERSION, as in pefile. `VS_VERSIONINFO` entries have `Length`, `ValueLength`, `Type` and `Key`. `VS_FIXEDFILEINFO` entries have the 13 fixed fields, from `Signature` to `FileDateLS`. `FileInfo` holds one list per version resource of StringFileInfo and VarFileInfo blocks, each with `Length`, `ValueLength`, `Type` and `Key`. A StringFileInfo block has `StringTable`, whose tables have `LangID` and `entries` (a dict of bytes to bytes). Under the same keys, `entries_offsets` has the file offsets of the key and the value, and `entries_lengths` their lengths. As in pefile, those count the bytes in `entries`, not in the file. A VarFileInfo block has `Var`, whose entries have `entry` (for example `{b'Translation': '0x0409 0x04b0'}`). Like pefile, these attributes are missing when the file has no readable version information, so check with `hasattr`. |
| `RICH_HEADER` | The decoded Rich header, with `checksum`, `values` (flattened `comp_id, count` pairs), `key`, `raw_data` and `clear_data`, or `None` when the file has none. |
| `DIRECTORY_ENTRY_EXPORT` | Has `struct` (`Characteristics`, `TimeDateStamp`, `MajorVersion`, `MinorVersion`, `Name`, `Base`, `NumberOfFunctions`, `NumberOfNames`, `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals`), `name` (the module's own name, as bytes) and `symbols`, a list where each symbol has `name` (bytes or `None`), `ordinal`, `address` (RVA) and `forwarder` (bytes or `None`). In a damaged file `address` is `None` for a function that the table counts but has no data for. A symbol with a name also has the file offsets `ordinal_offset` and `address_offset` (its entries in the ordinal and function tables), `name_offset`, and `forwarder_offset`, which is `None` when it has no forwarder. As in pefile, a symbol without a name lacks these four, so check with `hasattr`. `struct` and `name` are `None` when the file has no readable export directory. |
| `PE_TYPE` | `0x10b` for PE32 or `0x20b` for PE32+, and `None` when `OPTIONAL_HEADER.Magic` is anything else. |
| `header` | The file's first bytes, up to where the first section's data starts, or to the end of the section table when that is later. |
| `FileAlignment_Warning`, `SectionAlignment_Warning` | `True` when `FileAlignment` is 0x200 or more and not a power of two, and when `SectionAlignment` is below 0x1000 and differs from `FileAlignment`. As in pefile, both are `False` in a file without a section header. |
| `dynamic_relocation_format_by_symbol` | The bit fields of a dynamic relocation's entries for symbols 3, 4 and 5, as a dict from symbol to pefile's description of the structure. Reading it gives a new dict, so changing one has no effect. |
| `__data__` | The whole file as `bytes`. |

Flags read as booleans, as in pefile. `FILE_HEADER.IMAGE_FILE_DLL`,
`OPTIONAL_HEADER.IMAGE_DLLCHARACTERISTICS_NX_COMPAT` and `section.IMAGE_SCN_MEM_EXECUTE` are
examples, and every `IMAGE_FILE_*`, `IMAGE_DLLCHARACTERISTICS_*` and `IMAGE_SCN_*` name works.

The module also has pefile's constants, under the same names. They include the lookup tables
(`peoxide.MACHINE_TYPE`), the `(name, value)` lists those are built from (`peoxide.machine_types`),
the signatures and magic numbers (`peoxide.IMAGE_NT_SIGNATURE`), the `UWOP_*` unwind codes and the
`MAX_*` limits.

| Method | Returns |
|---|---|
| `is_dll()` | `True` when `FILE_HEADER` has `IMAGE_FILE_DLL` set. |
| `is_driver()` | `True` when the image imports a kernel module such as `ntoskrnl.exe`, or has imports, a `PAGE` or `PAGED` section and a native subsystem. Uses pefile's heuristic. |
| `is_exe()` | `True` when the image is marked executable and is neither a DLL nor a driver. |
| `get_data(rva=0, length=None)` | Bytes at an RVA, read from the section that holds it, or from the headers or raw file when no section does. Raises `PEFormatError` when the RVA is past the end of the file. |
| `get_offset_from_rva(rva)` | The file offset an RVA maps to. Raises `PEFormatError` like `get_data`. |
| `get_rva_from_offset(offset)` | The RVA a file offset maps to, or `None`. |
| `get_section_by_rva(rva)`, `get_section_by_offset(offset)` | The section containing the address, or `None`. |
| `get_overlay()`, `get_overlay_data_start_offset()` | Data appended after everything the headers describe, and where it starts, or `None`. |
| `get_imphash(algorithm="md5")` | pefile's imphash: a hash of the lowercase `dll.function` import list, or `""` when nothing is imported. Ordinal imports from OLEAUT32, WS2_32 and WSOCK32 are named with pefile's tables, so the MD5 matches pefile's. Pass any `hashlib` name, such as `"sha256"`, for a different digest of the same input. |
| `get_exphash(algorithm="md5")` | The same over the lowercase names of the named exports, or `""` when there are none. |
| `get_rich_header_hash(algorithm="md5")` | A hash of `RICH_HEADER.clear_data`, or `""` when the file has no Rich header. |
| `get_word_at_rva(rva)`, `get_dword_at_rva(rva)`, `get_qword_at_rva(rva)` | The little-endian 16, 32 or 64-bit integer at an RVA, or `None` when it can't be read or the RVA is negative. |
| `get_word_from_offset(offset)`, `get_dword_from_offset(offset)`, `get_qword_from_offset(offset)` | The same at a file offset. |
| `get_string_at_rva(rva, max_length=None)` | The bytes at an RVA up to the first NUL, at most `max_length` of them (1 MiB by default). `None` when the RVA is `None` or negative. |
| `get_string_u_at_rva(rva, max_length=65536, encoding=None)` | The UTF-16 string at an RVA, as bytes in `encoding` (UTF-8 by default). Raises `PEFormatError` when the RVA can't be read. |
| `get_physical_by_rva(rva)` | Like `get_offset_from_rva`, but `None` instead of an exception. |
| `get_memory_mapped_image(max_virtual_address=0x10000000, ImageBase=None)` | The headers and sections laid out at their RVAs, with zeros between them. peoxide does not apply relocations, so an `ImageBase` other than the file's own raises `NotImplementedError`. |
| `has_relocs()` | `True` when `DIRECTORY_ENTRY_BASERELOC` is not empty. |
| `has_dynamic_relocs()` | `True` when the load config's `dynamic_relocations` is a list with at least one item. |
| `get_resources_strings()` | A list of every string in the RT_STRING tables. |
| `get_warnings()` | pefile's warnings about the headers, the sections, and the import, delay import, bound import, export and resource directories, version information included, as a list of strings with pefile's text and order. **The list is incomplete**: pefile's warnings about the other data directories (relocations, debug records, TLS and the rest) are not in it yet, so an empty list does not mean that pefile has nothing to say about the file. The first call reads those directories again and the whole file, to count how often each byte occurs. Every call returns the same list. |
| `show_warnings()` | Prints the same warnings, each after `> `. |
| `generate_checksum()`, `verify_checksum()` | The checksum the file should have, and whether `OPTIONAL_HEADER.CheckSum` holds it. |
| `normalize_import_va(va)` | The RVA of a virtual address inside the image. Any other value comes back unchanged. |
| `dword_align(offset, base)` | `offset + base` rounded up to a multiple of 4, minus `base` rounded down to one. As in pefile, both terms are cut to 32 bits. |
| `get_word_from_data(data, offset)`, `get_dword_from_data(data, offset)`, `get_qword_from_data(data, offset)` | Item `offset` of `data`, read as an array of little-endian integers, or `None` when `data` is too short. |
| `get_bytes_from_data(offset, data)`, `get_string_from_data(offset, data)` | `data` from `offset` to its end, or to the first NUL. |
| `get_data_from_word(word)`, `get_data_from_dword(dword)`, `get_data_from_qword(word)` | The integer as 2, 4 or 8 little-endian bytes. |

Sections have methods too:

| Method | Returns |
|---|---|
| `get_data(start=None, length=None, ignore_padding=False)` | The section's bytes, or a slice starting at RVA `start`. `ignore_padding` stops at `Misc_VirtualSize`. |
| `get_entropy()` | Shannon entropy of the section's bytes, in bits per byte. |
| `entropy_H(data)` | The same for any bytes you pass. |
| `get_hash_md5()`, `get_hash_sha1()`, `get_hash_sha256()`, `get_hash_sha512()` | Hex digest of the section's bytes. |
| `contains_rva(rva)`, `contains_offset(offset)` | Whether the address falls inside the section. |
| `get_offset_from_rva(rva)`, `get_rva_from_offset(offset)` | Address conversion within this section. |
| `get_PointerToRawData_adj()`, `get_VirtualAddress_adj()` | The same numbers as `PointerToRawData_adj` and `VirtualAddress_adj`. |

Every section and every structure (the headers, each data directory, each `struct`, a debug record's
`entry`, `unwindinfo` and the version blocks) also has these, with pefile's results. They are worked
out when called:

| Method | Returns |
|---|---|
| `name` | The structure's name, such as `"IMAGE_FILE_HEADER"`. An attribute, not a method. |
| `sizeof()` | Its size in the file, in bytes. |
| `get_file_offset()` | Where it starts in the file. |
| `get_field_absolute_offset(field_name)`, `get_field_relative_offset(field_name)` | Where a field starts, in the file and in the structure. Raises `KeyError` when the structure has no such field. |
| `all_zeroes()` | Whether every byte of it is zero. |
| `dump()`, `str(structure)` | Its fields as text, as a list of lines and as one string. |
| `dump_dict()` | Its fields as a dict, each with `FileOffset`, `Offset` and `Value`. |

Address math follows pefile's rules exactly, including its rounding of `PointerToRawData` to
512 bytes and of `VirtualAddress` to the section alignment. Like pefile, `sections` is ordered
by `VirtualAddress`.

Errors:

| Situation | Exception |
|---|---|
| The headers can't be read as a PE file (truncated, corrupted, wrong magic) | `peoxide.PEFormatError` |
| The path cannot be read | `OSError` (for example `FileNotFoundError`) |
| Neither or both of `name` and `data` given | `TypeError` |

## Differences from pefile

peoxide reports what is in the file. pefile adds a few conveniences and safety limits on top, so
the two disagree in these cases:

- **Ordinal imports from OLEAUT32, WS2_32 and WSOCK32.** pefile looks up a name from its built-in table. peoxide leaves `name` as `None`, because the file contains only the ordinal.
- **Very large export tables.** pefile stops after 8192 named exports, after 8192 ordinal-only ones, or after 120 ordinal-only ones that share one address, and treats the rest as corrupt. Some real DLLs, such as `mfc100.dll`, export more than that, and peoxide returns all of them. So `PE()` does not take pefile's `max_symbol_exports` and `max_repeated_symbol` arguments, and a PE object lacks the attributes of those names, which would report limits that peoxide does not have.
- **Very long export names.** pefile truncates names longer than `MAX_SYMBOL_NAME_LENGTH`. peoxide returns the full name, and so does not count long names that differ only past that length as repeats.
- **`get_exphash()` on those two kinds of file.** It hashes the full export list, so it differs from pefile's wherever pefile capped the table or truncated a name.
- **Export entries that share long strings.** In a crafted file, thousands of names or forwarders can point into one long string, which pefile copies for each. peoxide limits the bytes it copies in all, then cuts strings at 512 bytes, and then stops. No valid file reaches the limit.
- **Files with no imports or exports.** pefile leaves `DIRECTORY_ENTRY_IMPORT` and `DIRECTORY_ENTRY_EXPORT` undefined. peoxide always defines them, as an empty list and an object with an empty `symbols` list, whose `struct` and `name` are `None`, so loops work without a `hasattr` check.
- **Section reads that start before the section.** `section.get_data(start)` with `start` far enough below the section's address gives pefile a negative offset, which Python treats as counting from the end of the file. peoxide clamps it to the start of the file instead.
- **Section addresses that pefile has not needed yet.** pefile works out `PointerToRawData_adj`, `VirtualAddress_adj`, `section_min_addr` and `section_max_addr` during the first lookup that reaches the section, and they are `None` until then. That is rare after a full parse, but common with `fast_load=True`. peoxide always has the numbers.
- **`section.entropy_H()` of an integer.** Both raise `TypeError` for a positive one, but pefile first allocates that many bytes. peoxide allocates nothing, and raises `TypeError` for a negative or huge one too.
- **No delay imports, debug records, relocations, bound imports or exceptions.** Their `DIRECTORY_ENTRY_*` attributes are empty lists, not undefined, when the file has none.
- **No resource, TLS or load config directory.** `DIRECTORY_ENTRY_RESOURCE`, `DIRECTORY_ENTRY_TLS` and `DIRECTORY_ENTRY_LOAD_CONFIG` are `None`, not undefined, when the file has no readable one.
- **Version blocks whose offsets wrap past 4 GiB.** pefile aligns version offsets with a 32-bit mask, and on a crafted resource that wraps it can loop forever. peoxide stops reading that block instead.
- **Offsets of an unwind record's last field.** pefile keeps one table of offsets for all unwind records, so `get_field_relative_offset("ExceptionHandler")` can fail, or return another record's offset, until that record is dumped. The same goes for `FunctionEntry` and `get_field_absolute_offset`. peoxide always returns the record's own offset, and raises `KeyError` when the record has no such field.
- **Assigning to a module constant.** pefile reads settings such as `pefile.fast_load` and `pefile.MAX_IMPORT_SYMBOLS` each time it parses a file. peoxide has the same names with the same values, but never reads them, so `peoxide.fast_load = True` or a higher `peoxide.MAX_IMPORT_SYMBOLS` does not change parsing. `MAX_SYMBOL_EXPORT_COUNT` and `MAX_SYMBOL_NAME_LENGTH` are pefile's limits only. peoxide does not stop at them.
- **Warnings.** `get_warnings()` and `show_warnings()` cover the headers, the sections, and the import, delay import, bound import, export and resource directories, and leave out pefile's warnings about the other directories for now. They also leave out the ones that say pefile stopped at a limit that peoxide does not have: 8192 named exports, 8192 ordinal-only ones, 120 ordinal-only ones that share one address, and more than 10 repeats of a name that repeats only because pefile truncated it. What peoxide finds past such a limit is not reported either, because pefile never got there, and neither is a stop at peoxide's own limit on copied strings. In version information, peoxide stops after 16 MiB of strings in one file, counting 64 bytes more for each string, and at an offset that wraps past 4 GiB. pefile's warnings about what comes after either are not in the list. They have the same warnings with `fast_load=True` as without it, where pefile then leaves out the byte frequencies and the Rich header. pefile also adds to its list when you parse a directory again, and peoxide does not.
- **A writable and executable section named `PAGE`.** While it reads the section table, pefile checks whether such a file is a driver, which may have one. If the file has an import directory, that check fails with `AttributeError`, so pefile cannot load the file. peoxide loads it, and `get_warnings()` reports the section unless `is_driver()` is `True`.
- **Scope.** peoxide cannot modify or write PE files.

## Correctness

`tests/test_parity.py` and `tests/test_dropins.py` compare the fields and methods above against
pefile on a set of system binaries, both 64-bit and 32-bit. `scripts/parity_sweep.py` runs a
shorter version of that comparison over a whole folder, with the differences listed above
normalized away:

| Folder | Files | Match |
|---|---:|---:|
| `C:\Windows\System32` | 4,275 | 4,275 |
| `C:\Windows\SysWOW64` (32-bit) | 2,730 | 2,730 |
| `C:\Windows\System32\drivers` | 493 | 493 |

The sweep skipped 6 more SysWOW64 files because pefile could not parse them.
`tests/test_errors.py` feeds peoxide empty, garbage, truncated and 2,000 randomly corrupted
files, and checks that every one either parses or raises `PEFormatError`.

## Benchmark

`scripts/benchmark.py` times each parser on the same in-memory bytes. The timer covers parsing
and then reading every header, section, import and export back out, so a parser can't look fast
by deferring that work. Before timing, it checks that peoxide's results equal pefile's on every file.
Garbage collection is disabled while timing, parser order is shuffled per file, one warm-up round
is discarded, and the median round is reported. pefile is timed twice. Once it is limited to the
directories peoxide parses (imports, delay imports, bound imports, exports, exceptions, debug,
relocations, TLS, load config and resources with their string tables and version info), and once
it runs its default full parse. peoxide parses relocations, exceptions, bound imports and the load
config on first access, which the timer does not reach, so both pefile times include work that
the peoxide time does not.

Results for the 75 DLLs in `C:\Windows\System32\wbem` (25 MB, 5 rounds, release build, one Windows 11 machine):

| Parser | Total | Per file | vs peoxide |
|---|---:|---:|---:|
| peoxide | 25.0 ms | 0.334 ms | 1.0x |
| pefile (same work as peoxide) | 1,003.7 ms | 13.383 ms | 40.1x |
| pefile (default full parse) | 3,039.2 ms | 40.523 ms | 121.4x |

These numbers are from an earlier version, which parsed relocations up front and did not parse
exceptions, TLS, load config or bound imports. The scoped row left those four out too, so it is the
fair comparison. The full-parse row is what you get from a plain `pefile.PE(path)`, which parses
everything.
To run the benchmark, build in release mode first:

```sh
uv pip install pefile
uv run maturin develop --uv --release
uv run python scripts/benchmark.py C:\Windows\System32\wbem 5
```

## Development

```sh
cargo clippy --all-targets -- -D warnings
cargo test                                     # Rust parser tests (peoxide-core)
uv pip install pefile pytest
uv run maturin develop --uv
uv run pytest -q tests                         # Python parity and error tests
uv run python scripts/parity_sweep.py C:\Windows\System32
```

The repository is a Cargo workspace with two crates:

- `peoxide-core` is the parser. It is plain Rust with no Python dependency, so you can test it with `cargo test`.
- `peoxide-py` holds the PyO3 bindings. maturin builds it into the `peoxide` Python module.

## Versioning

peoxide follows [Semantic Versioning](https://semver.org). Both crates and the Python package share one version, set in `[workspace.package]` in the root `Cargo.toml`. maturin reads it from there, so there is no second place to edit. While the version is 0.x, a minor release may break the API.

## License

[GPL-3.0](LICENSE)
