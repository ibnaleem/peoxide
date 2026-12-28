"""What pefile's Structure offers on every structure and section: its name, size, offsets and dumps."""

import struct
from functools import cache
from pathlib import Path

import pefile
import pytest
from test_parity_walk import WALK

import peoxide

FIXTURES = Path(__file__).parent / "fixtures"
FILES = sorted(p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*") if p.is_file())
# Names past these files' copy limit read as None (tests/parity_gaps.txt says why).
SHARED_NAMES = {"crafted/shared_codeview.dll", "crafted/shared_misc.dll"}
CALLS = {
    "name": lambda s: s.name,
    "sizeof": lambda s: s.sizeof(),
    "get_file_offset": lambda s: s.get_file_offset(),
    "all_zeroes": lambda s: s.all_zeroes(),
    "dump": lambda s: s.dump(),
    "dump(4)": lambda s: s.dump(4),
    "dump(indentation=4)": lambda s: s.dump(indentation=4),
    "dump_dict": lambda s: list(s.dump_dict().items()),
    "str": str,
}


def structures(data):
    """Every (pefile, peoxide) pair of structures in the file."""
    pairs = WALK.walk_bytes(data).visited.values()
    return [(theirs, ours) for theirs, ours in pairs if isinstance(theirs, pefile.Structure)]


@cache
def fixture_structures(name):
    return structures((FIXTURES / name).read_bytes())


def field_offsets(structure):
    """The offset of each field. pefile shares one table between all unwind records, so a
    trailer in it can be another record's."""
    offsets = {
        name: (structure.get_field_relative_offset(name), structure.get_field_absolute_offset(name))
        for names in structure.__keys__
        for name in names
        if not name.startswith("~")
    }
    if isinstance(structure, pefile.UnwindInfo):
        for name in ("ExceptionHandler", "FunctionEntry"):
            offsets.pop(name, None)
            if hasattr(structure, name):
                offset = structure.sizeof() - 4
                offsets[name] = offset, structure.get_file_offset() + offset
    return offsets


def check(pairs):
    for theirs, ours in pairs:
        # A record cut short has no codes, and there pefile's dump fails.
        cut_short = isinstance(theirs, pefile.UnwindInfo) and not hasattr(theirs, "UnwindCodes")
        for name, call in CALLS.items():
            if cut_short and (name.startswith("dump(") or name in ("dump", "str")):
                with pytest.raises(AttributeError, match="UnwindCodes"):
                    call(theirs)
                with pytest.raises(AttributeError, match="UnwindCodes"):
                    call(ours)
                continue
            assert WALK.typed(call(ours)) == WALK.typed(call(theirs)), (theirs.name, name)
        for name, offsets in field_offsets(theirs).items():
            found = ours.get_field_relative_offset(name), ours.get_field_absolute_offset(name)
            assert found == offsets, (theirs.name, name)


@pytest.mark.parametrize("name", [name for name in FILES if name not in SHARED_NAMES])
def test_structures_match_pefile(name):
    pairs = fixture_structures(name)
    assert pairs
    check(pairs)


def test_the_fixtures_hold_every_kind_of_structure():
    """A kind no fixture holds would pass unseen."""
    kinds = {theirs.name for name in FILES for theirs, _ in fixture_structures(name)}
    formats = {value[0] for name, value in vars(pefile.PE).items() if name.endswith("_format__")}
    assert formats - kinds == {
        # peoxide has no `struct` for these yet.
        "IMAGE_EXPORT_DIRECTORY",
        "IMAGE_IMPORT_DESCRIPTOR",
        "IMAGE_DELAY_IMPORT_DESCRIPTOR",
        "IMAGE_THUNK_DATA",
        # pefile reads or defines these, but no PE holds one.
        "IMAGE_DATA_DIRECTORY",  # each is renamed after its place in the list
        "IMAGE_DYNAMIC_RELOCATION_TABLE",
        "IMAGE_DYNAMIC_RELOCATION_V2",
        "IMAGE_DYNAMIC_RELOCATION64_V2",
        "IMAGE_FUNCTION_OVERRIDE_HEADER",
        "IMAGE_BDD_INFO",
        "String",
    }


@pytest.mark.parametrize("name", ["sample64.dll", "exceptions64.dll", "load_config64.dll"])
def test_an_unknown_field_raises_key_error(name):
    for _, ours in fixture_structures(name):
        for method in (ours.get_field_relative_offset, ours.get_field_absolute_offset):
            for field in ("nope", "", "\ud800", 5):
                with pytest.raises(KeyError) as error:
                    method(field)
                assert error.value.args == (field,)
            with pytest.raises(TypeError):
                method([])


def test_an_unwind_record_without_a_trailer_has_no_offset_for_it():
    pe = peoxide.PE(str(FIXTURES / "exceptions64.dll"))
    infos = [entry.unwindinfo for entry in pe.DIRECTORY_ENTRY_EXCEPTION if entry.unwindinfo]
    plain = [info for info in infos if info.Flags == 0]
    assert plain
    for info in plain:
        with pytest.raises(KeyError):
            info.get_field_relative_offset("ExceptionHandler")


def headers(data):
    """The offsets of the NT, optional and section headers."""
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    optional = nt + 24
    return nt, optional, optional + struct.unpack_from("<H", data, nt + 20)[0]


def edited(name, *edits):
    data = bytearray((FIXTURES / name).read_bytes())
    for offset, value in edits:
        data[offset : offset + len(value)] = value
    return bytes(data)


@pytest.mark.parametrize("timestamp", [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x5F5E1009])
def test_dates_match_pefile(timestamp):
    data = (FIXTURES / "sample64.dll").read_bytes()
    nt, _, _ = headers(data)
    check(structures(edited("sample64.dll", (nt + 8, struct.pack("<I", timestamp)))))


@pytest.mark.parametrize("name", ["sample32.exe", "sample64.dll"])
def test_section_names_are_escaped_as_pefile_does(name):
    data = (FIXTURES / name).read_bytes()
    _, _, table = headers(data)
    for text in (b"\0\0\0\0\0\0\0\0", b"a\0b\0\0\0\0\0", b"\t \n\r\x0b\x0c~\x7f", b"\x80\xff'\"\\%s ", b"\0\0\0\0\0\0\0a"):
        check(structures(edited(name, (table, text))))


def test_an_all_zero_section_header_and_its_neighbours():
    data = (FIXTURES / "sample64.dll").read_bytes()
    nt, _, table = headers(data)
    count = struct.unpack_from("<H", data, nt + 6)[0]
    for index in range(count):
        check(structures(edited("sample64.dll", (table + 40 * index, bytes(40)))))


def test_sections_keep_the_offset_of_their_own_header():
    """pefile sorts sections by address, so the list and the table can be in different orders."""
    data = (FIXTURES / "sample64.dll").read_bytes()
    _, _, table = headers(data)
    first, second = data[table : table + 40], data[table + 40 : table + 80]
    swapped = edited("sample64.dll", (table, second + first))
    offsets = [section.get_file_offset() for section in peoxide.PE(data=swapped).sections]
    assert offsets[:2] == [table + 40, table]
    check(structures(swapped))
    same_address = edited("sample64.dll", (table + 40 + 12, first[12:16]))
    check(structures(same_address))


@pytest.mark.parametrize("name", ["sample32.exe", "sample64.dll"])
def test_optional_headers_pefile_pads(name):
    """pefile fills up an optional header that the file ends in, or that is too short."""
    data = (FIXTURES / name).read_bytes()
    nt, optional, _ = headers(data)
    for size in range(60, 260, 7):
        cut = data[: optional + size]
        try:
            pefile.PE(data=cut)
        except pefile.PEFormatError:
            continue
        check(structures(cut))
    for size in (0, 1, 96, 112, 0x80, 0xFFFF):
        check(structures(edited(name, (nt + 20, struct.pack("<H", size)))))


@pytest.mark.parametrize("name", ["sample32.exe", "sample64.dll"])
@pytest.mark.parametrize("count", [0, 1, 5, 16, 17, 0xFFFFFFFF])
def test_data_directories_match_whatever_their_count(name, count):
    data = (FIXTURES / name).read_bytes()
    _, optional, _ = headers(data)
    at = optional + (92 if name == "sample32.exe" else 108)
    check(structures(edited(name, (at, struct.pack("<I", count)))))


@pytest.mark.parametrize("name", ["load_config32.dll", "load_config64.dll"])
def test_load_configs_of_every_size_match_pefile(name):
    at = pefile.PE(str(FIXTURES / name)).DIRECTORY_ENTRY_LOAD_CONFIG.struct.get_file_offset()
    sizes = set()
    for size in range(0, 330, 2):
        data = edited(name, (at, struct.pack("<I", size)))
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"])
        except AttributeError:
            continue  # README: pefile fails on a size that cuts the dynamic relocation fields off
        ours = peoxide.PE(data=data).DIRECTORY_ENTRY_LOAD_CONFIG.struct
        check([(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct, ours)])
        sizes.add(ours.sizeof())
    assert len(sizes) == 52 - 3  # every number of fields but the three pefile fails on


@pytest.mark.parametrize("name", ["exceptions64.dll", "crafted/exceptions.dll"])
def test_unwind_records_with_any_flags_match_pefile(name):
    data = (FIXTURES / name).read_bytes()
    offsets = {
        ours.get_file_offset() for theirs, ours in fixture_structures(name) if theirs.name == "UNWIND_INFO"
    }
    for offset in offsets:
        for flags in (*range(8), 8, 31):
            first = bytes([data[offset] & 7 | flags << 3])
            check(structures(edited(name, (offset, first))))


def test_an_extended_dll_characteristics_record():
    data = (FIXTURES / "debug_misc32.exe").read_bytes()
    entry = pefile.PE(data=data).DIRECTORY_ENTRY_DEBUG[0].struct
    kind = entry.get_file_offset() + 12
    pairs = structures(edited("debug_misc32.exe", (kind, struct.pack("<I", 20))))
    assert "IMAGE_DEBUG_EX_DLLCHARACTERISTICS" in {theirs.name for theirs, _ in pairs}
    check(pairs)


def test_a_pdb20_record():
    data = (FIXTURES / "sample64.dll").read_bytes()
    record = data.index(b"RSDS")
    pairs = structures(edited("sample64.dll", (record, b"NB10")))
    assert "CV_INFO_PDB20" in {theirs.name for theirs, _ in pairs}
    check(pairs)


def test_a_version_block_before_the_start_of_the_file():
    """pefile's 32-bit alignment mask turns an offset near 4 GiB into a negative one."""
    name = "sample64.dll"
    data = (FIXTURES / name).read_bytes()
    _, _, table = headers(data)
    pe = pefile.PE(data=data)
    leaf = pe.DIRECTORY_ENTRY_RESOURCE
    leaf = next(entry for entry in leaf.entries if entry.id == 16)
    while hasattr(leaf, "directory"):
        leaf = leaf.directory.entries[0]
    leaf = leaf.data.struct
    # The first section moves to the last page of the address space, with the version resource in
    # its last bytes. The file grows so that the section's data is all there.
    start, version = 0xFFFFF000, 0xFFFFFFDC
    pointer = pe.sections[0].PointerToRawData
    size = 0x1000
    grown = bytearray(data.ljust(pointer + size + 0x200, b"\0"))
    grown[table + 8 : table + 24] = struct.pack("<4I", size, start, size, pointer)
    grown[leaf.get_file_offset() : leaf.get_file_offset() + 4] = struct.pack("<I", version)
    at = pointer + version - start
    text = struct.pack("<3H", 100, 52, 0) + "VS_VERSION_INFO".encode("utf-16-le")
    grown[at : at + len(text)] = text
    pairs = structures(bytes(grown))
    assert min(theirs.get_file_offset() for theirs, _ in pairs) < 0
    check(pairs)


def test_structures_of_files_cut_short():
    for name in ("sample64.dll", "exceptions64.dll", "load_config64.dll", "bound_imports32.exe"):
        data = (FIXTURES / name).read_bytes()
        for size in range(0x200, len(data), max(len(data) // 25, 1)):
            cut = data[:size]
            if WALK.parse(pefile.PE, cut) is not None and WALK.parse(peoxide.PE, cut) is not None:
                check(structures(cut))


def test_structures_stay_read_only():
    section = peoxide.PE(str(FIXTURES / "sample64.dll")).sections[0]
    with pytest.raises(AttributeError):
        section.name = "x"


def test_a_record_whose_name_was_not_copied_still_has_its_fields():
    """The name past the copy limit reads as None, so sizes and dumps leave it out."""
    for name in sorted(SHARED_NAMES):
        entries = [e.entry for e in peoxide.PE(str(FIXTURES / name)).DIRECTORY_ENTRY_DEBUG if e.entry]
        tails = {"CV_INFO_PDB70": "PdbFileName", "IMAGE_DEBUG_MISC": "Data"}
        dropped = [e for e in entries if getattr(e, tails[e.name]) is None]
        assert dropped
        entry = dropped[0]
        assert tails[entry.name] not in entry.dump_dict()
        assert len(entry.dump()) == len(entry.dump_dict())
        with pytest.raises(KeyError):
            entry.get_field_relative_offset(tails[entry.name])
