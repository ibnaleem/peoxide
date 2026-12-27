# Read data

A user reads bytes at an address, converts between addresses and file offsets, hashes sections, and finds data appended to a file.

## Sub-features

- `map` converts RVA to offset and back, and reads the bytes there.
- `section` gives a section's bytes, SHA-256 and entropy.
- `overlay` finds data appended after the image.
- `checksum` computes the PE checksum and checks the stored one.
- `past-end` raises for an address outside the file.

## How to get to it (user POV)

- `pe.get_data(rva, length)`, `pe.get_offset_from_rva(rva)`, `pe.get_rva_from_offset(offset)`, `pe.get_section_by_rva(rva)`
- `section.get_data()`, `section.get_entropy()`, `section.get_hash_sha256()`
- `pe.get_overlay()`, `pe.get_overlay_data_start_offset()`
- `pe.generate_checksum()`, `pe.verify_checksum()`

## Driving it with verify.py

Preconditions: baseline. Fixture `sample64.dll`.

Run `python $V drive --run $RUN read-data`.

- **Convert and read.** `[map]` shows `.text` at `0x1000 -> 0x400`, `.rdata` at `0x2000 -> 0x600` and `.rsrc` at `0x3000 -> 0x800`. The bytes equal that slice of the file.
- **Hash a section.** A `[section]` line for each section, equal to pefile's hash and entropy.
- **Append data.** `[overlay] before` shows `None None`. `[overlay] after` shows `2560 b'appended'`.
- **Checksum.** `[checksum]` shows `0xa486 False`. The fixture stores no valid checksum, so `False` is right.
- **Read past the end.** `[past-end]` shows a `PEFormatError`.
- **Proof.** Exit code 0 and `PASS`.

## Gotchas

- Address conversion rounds `PointerToRawData` to 512 bytes, as pefile does. Do not compute the expected offset from the raw header field.
- Entropy is a float. Compare with a tolerance.
- No drive covers a `True` from `verify_checksum()`. For that, `exec` a script on a signed system DLL.
