import os
from pathlib import Path

import pefile

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])
data = (fixtures / "sample64.dll").read_bytes()
ours, theirs = peoxide.PE(data=data), pefile.PE(data=data)

for section, reference in zip(ours.sections, theirs.sections, strict=True):
    rva = section.VirtualAddress
    offset = ours.get_offset_from_rva(rva)
    print("[map]", section.Name.rstrip(b"\0"), hex(rva), "->", hex(offset), ours.get_data(rva, 8).hex())
    assert offset == theirs.get_offset_from_rva(rva) and ours.get_rva_from_offset(offset) == rva
    assert ours.get_data(rva, 8) == data[offset : offset + 8]
    assert ours.get_section_by_rva(rva).Name == section.Name
    print("[section]", section.get_hash_sha256()[:16], round(section.get_entropy(), 6))
    assert section.get_data() == reference.get_data()
    assert section.get_hash_sha256() == reference.get_hash_sha256()
    assert abs(section.get_entropy() - reference.get_entropy()) < 1e-9

print("[overlay] before", ours.get_overlay_data_start_offset(), ours.get_overlay())
assert ours.get_overlay() is None
extended = peoxide.PE(data=data + b"appended")
print("[overlay] after", extended.get_overlay_data_start_offset(), extended.get_overlay())
assert extended.get_overlay() == b"appended" and extended.get_overlay_data_start_offset() == len(data)

print("[checksum]", hex(ours.generate_checksum()), ours.verify_checksum())
assert ours.generate_checksum() == theirs.generate_checksum()
assert ours.verify_checksum() == theirs.verify_checksum()

try:
    ours.get_data(0x7FFFFFFF, 4)
except peoxide.PEFormatError as error:
    print("[past-end]", repr(error))
else:
    raise AssertionError("an RVA past the end of the file did not raise")
print("PASS")
