# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

peoxide has not been released yet. Everything below is on `main`.

### Added

- Headers: every DOS, FILE and OPTIONAL header field, `DATA_DIRECTORY`, flag booleans, and `is_exe()`, `is_dll()` and `is_driver()`.
- Header details: `NT_HEADERS.FILE_HEADER`, `NT_HEADERS.OPTIONAL_HEADER`, `header`, `FileAlignment_Warning` and `SectionAlignment_Warning`.
- Warnings: `get_warnings()` and `show_warnings()`, with pefile's text and order. They cover the headers, the sections, imports, delay imports, bound imports, exports, resources and version information. The warnings about the other data directories are not there yet.
- Sections: section parsing with `get_data`, `get_entropy`, hashes and `contains_*` helpers. The list ends where pefile's does: before a section header that is all zeros or has three faults, and after 2,048 sections.
- Section details: `Misc`, `Misc_PhysicalAddress`, `PointerToRawData_adj`, `VirtualAddress_adj`, `section_min_addr`, `section_max_addr`, `next_section_virtual_address`, `get_PointerToRawData_adj()`, `get_VirtualAddress_adj()` and `entropy_H()`. `get_entropy()` equals pefile's to the last bit.
- Structures: `name`, `sizeof()`, `get_file_offset()`, `get_field_absolute_offset()`, `get_field_relative_offset()`, `all_zeroes()`, `dump()`, `dump_dict()` and `str()` on every structure and section.
- Address helpers: `get_data`, RVA and file offset conversion, section lookup and overlay detection.
- Imports: `DIRECTORY_ENTRY_IMPORT`. Damaged tables, delay imports included, are read as far as pefile reads them: a name cut off by the end of the file is kept as far as it goes, an import with nothing left of its name is skipped, and the rest of its table is kept.
- Exports: `DIRECTORY_ENTRY_EXPORT`, rebuilt from the raw export tables so ordinals and ordinal-only exports are kept. Damaged tables are read as far as pefile reads them: the name table ends at a name with characters pefile refuses or at one repeated more than ten times, and `address` is `None` for a function the table has no data for.
- Export details: `struct` and `name` on the export directory, and `ordinal_offset`, `address_offset`, `name_offset` and `forwarder_offset` on every export with a name. The offsets are read from the file on access.
- Hashes: `get_imphash()` and `get_exphash()`, MD5 by default with an `algorithm=` argument.
- Delay imports: `DIRECTORY_ENTRY_DELAY_IMPORT`.
- Import details: `struct` on every imported and delay-loaded DLL, and `struct_table`, `struct_iat`, `bound`, `hint_name_table_rva`, `name_offset`, `ordinal_offset`, `thunk_offset` and `thunk_rva` on every import. They are read from the file on access.
- Debug: `DIRECTORY_ENTRY_DEBUG` with CodeView, MISC and EX DLL characteristics entries.
- Rich header: `RICH_HEADER` and `get_rich_header_hash`.
- Relocations: `DIRECTORY_ENTRY_BASERELOC`.
- Dynamic relocations: `has_dynamic_relocs()` and `dynamic_relocation_format_by_symbol`.
- Resources: `DIRECTORY_ENTRY_RESOURCE`, built on first access, with `rva_ptr` on an entry's name.
- Strings: RT_STRING tables in the resource directory.
- Version info: RT_VERSION decoded into `VS_VERSIONINFO`, `VS_FIXEDFILEINFO` and `FileInfo`, with `entries_offsets` and `entries_lengths` on each string table.
- Constants: pefile's module-level lookup tables, such as `peoxide.MACHINE_TYPE` and `peoxide.SUBLANG`, the `(name, value)` lists behind them, and its other module-level data: signatures, magic numbers, `MAX_*` limits, `UWOP_*` codes, `allowed_filename`, `allowed_function_name`, `STRUCT_SIZEOF_TYPES` and `fast_load`.
- Input: `PE(data=...)` accepts in-memory bytes.
- Errors: a file whose headers pefile refuses raises `PEFormatError`. One with a damaged Rich header, an unknown optional header magic (`PE_TYPE` is then `None`), more than 16 data directories, a section name such as `/nope`, or an optional header or section table cut off by the end of the file parses wherever it does in pefile.
- CI: clippy and tests on Windows, the fixture-based Rust and Python tests on Linux, plus wheel builds for Linux, musllinux, Windows and macOS x86_64.

[Unreleased]: https://github.com/ibnaleem/peoxide/commits/main
