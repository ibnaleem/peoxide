"""The small read-only names pefile has besides the parsed tables: the header bytes, the alignment
warnings, where names and version strings are, and what a dynamic relocation looks like."""

import struct
import weakref

import pefile
import pytest
from test_headers import (
    FIXTURES,
    NUMBER_OF_SECTIONS,
    OPTIONAL_HEADER,
    PE32,
    PE64,
    SECTION_TABLE_64,
    SECTION_TABLE_END_64,
    patched,
)
from test_imports import GEN, TEXT, build
from test_parity_walk import WALK
from test_section_details import sections_dll

import peoxide

SECTION_ALIGNMENT, FILE_ALIGNMENT = OPTIONAL_HEADER + 32, OPTIONAL_HEADER + 36
WARNINGS = ["FileAlignment_Warning", "SectionAlignment_Warning"]
STRING_DICTS = ["entries", "entries_offsets", "entries_lengths"]
SUBDIRECTORY = 0x80000000
SECTION = (0x100, 0x1000, 0x200, 0x400)


def both(data):
    return pefile.PE(data=data), peoxide.PE(data=data)


# The nested headers.


@pytest.mark.parametrize("data", [PE64, PE32], ids=["64-bit", "32-bit"])
def test_nt_headers_hold_the_other_headers(data):
    theirs, ours = both(data)
    for name in ("FILE_HEADER", "OPTIONAL_HEADER"):
        assert getattr(theirs.NT_HEADERS, name) is getattr(theirs, name)
        assert getattr(ours.NT_HEADERS, name) is getattr(ours, name)
    assert ours.NT_HEADERS.sizeof() == theirs.NT_HEADERS.sizeof() == 4
    assert ours.NT_HEADERS.dump() == theirs.NT_HEADERS.dump()
    assert ours.NT_HEADERS.dump_dict() == theirs.NT_HEADERS.dump_dict()
    assert str(ours.NT_HEADERS) == str(theirs.NT_HEADERS)


class Tracked(bytes):
    """Bytes that can hold another object. Python has no weak references to bytes themselves."""


def test_nothing_keeps_the_file_alive():
    data = Tracked(PE64)
    data.held = type("Held", (), {})()
    freed = weakref.ref(data.held)
    pe = peoxide.PE(data=data)
    kept = [pe.header, pe.NT_HEADERS, pe.FileInfo[0][0].StringTable[0]]
    del data
    assert freed() is not None
    del pe
    assert freed() is None, "a reference cycle, or one of these holds the PE object"
    assert kept[1].FILE_HEADER.NumberOfSections == 3
    assert kept[2].entries_lengths == {b"CompanyName": (11, 7)}


# The header bytes.

HEADERS = {
    "64-bit": (PE64, 0x400),
    "32-bit": (PE32, 0x400),
    "no sections": (patched(PE64, (NUMBER_OF_SECTIONS, "H", 0)), SECTION_TABLE_64),
    "more sections than the table has": (patched(PE64, (NUMBER_OF_SECTIONS, "H", 4)), 0x400),
    "the lowest pointer comes last": (
        sections_dll((0x10, 0x1000, 0x200, 0x800), (0x10, 0x2000, 0x200, 0x600)),
        0x600,
    ),
    "a pointer is rounded down": (sections_dll((0x10, 0x1000, 0x100, 0x5FF)), 0x400),
    "a pointer rounded to zero": (sections_dll((0x10, 0x1000, 0x100, 0x1FF)), SECTION_TABLE_64 + 40),
    "a pointer inside the section table": (
        sections_dll(*[(0x10, 0x1000 * i, 0x200, 0x200) for i in range(1, 9)]),
        SECTION_TABLE_64 + 40 * 8,
    ),
    "no pointers": (sections_dll((0x10, 0x1000, 0, 0)), SECTION_TABLE_64 + 40),
    "a pointer past the end of the file": (sections_dll((0x10, 0x1000, 0, 0x7FFFFE00)), len(PE64)),
    "a table longer than the file": (
        patched(PE64, (SECTION_TABLE_END_64, "40s", bytes(40)), (NUMBER_OF_SECTIONS, "H", 0xFFFF))[
            :SECTION_TABLE_END_64 + 40
        ],
        SECTION_TABLE_END_64 + 40,
    ),
}


@pytest.mark.parametrize("data, size", HEADERS.values(), ids=HEADERS)
def test_header(data, size):
    theirs, ours = both(data)
    assert type(ours.header) is bytes
    assert ours.header == theirs.header == data[:size]
    assert ours.header is ours.header


# The alignment warnings.


def section_free(alignment, file_alignment, count=0, header=b""):
    """A file without sections, whose table claims `count` and starts with `header`."""
    return patched(
        PE64,
        (SECTION_TABLE_64, "120s", header),
        (NUMBER_OF_SECTIONS, "H", count),
        (SECTION_ALIGNMENT, "I", alignment),
        (FILE_ALIGNMENT, "I", file_alignment),
    )


# Three faults, so that pefile reads the section and then leaves it out.
REFUSED = b"refused\0" + struct.pack("<6I2HI", *[0xFFFFFFFF] * 4, 0, 0, 0, 0, 0)
ALIGNMENTS = {
    "usual": (sections_dll(SECTION), (False, False)),
    "odd file alignment": (sections_dll(SECTION, file_alignment=0x300), (True, False)),
    "just above the least file alignment": (sections_dll(SECTION, file_alignment=0x201), (True, False)),
    "odd file alignment below the least": (sections_dll(SECTION, file_alignment=0x1FF), (False, False)),
    "largest file alignment": (sections_dll(SECTION, file_alignment=0xFFFFFFFF), (True, False)),
    "no file alignment": (sections_dll(SECTION, file_alignment=0), (False, False)),
    "low section alignment": (sections_dll(SECTION, alignment=0x400), (False, True)),
    "low section alignment equal to the other": (sections_dll(SECTION, alignment=0x200), (False, False)),
    "just below a page": (sections_dll(SECTION, alignment=0xFFF), (False, True)),
    "no section alignment": (sections_dll(SECTION, alignment=0), (False, True)),
    "no alignment at all": (sections_dll(SECTION, alignment=0, file_alignment=0), (False, False)),
    "both": (sections_dll(SECTION, alignment=0x400, file_alignment=0x300), (True, True)),
    "both odd and equal": (sections_dll(SECTION, alignment=0x300, file_alignment=0x300), (True, False)),
    "without raw data": (sections_dll((0x10, 0x1000, 0, 0), alignment=0x400, file_alignment=0x300), (True, True)),
    "no sections": (section_free(0x400, 0x300), (False, False)),
    "an empty section header": (section_free(0x400, 0x300, count=3), (False, False)),
    "a refused section header": (section_free(0x400, 0x300, count=1, header=REFUSED), (True, True)),
    "a section header no section counts": (section_free(0x400, 0x300, header=REFUSED), (False, False)),
    "a table at the end of the file": (
        section_free(0x400, 0x300, count=3)[:SECTION_TABLE_64],
        (False, False),
    ),
}


@pytest.mark.parametrize("data, expected", ALIGNMENTS.values(), ids=ALIGNMENTS)
def test_alignment_warnings(data, expected):
    theirs, ours = both(data)
    assert tuple(getattr(theirs, name) for name in WARNINGS) == expected
    assert tuple(getattr(ours, name) for name in WARNINGS) == expected


@pytest.mark.parametrize("data, expected", ALIGNMENTS.values(), ids=ALIGNMENTS)
def test_alignment_warnings_do_not_depend_on_lookups(data, expected):
    """pefile sets them while it reads the section table, so they are final after any parse."""
    pe = pefile.PE(data=data, fast_load=True)
    assert tuple(getattr(pe, name) for name in WARNINGS) == expected
    for address in (0, 0x400, 0x1000, 0x7FFFFFFF):
        pe.get_section_by_rva(address)
        pe.get_section_by_offset(address)
        pe.get_rva_from_offset(address)
    pe.get_memory_mapped_image()
    assert tuple(getattr(pe, name) for name in WARNINGS) == expected


# The names of resource entries.


def name_dll(offsets, strings=b"", cut=None):
    """A resource directory with one leaf for each name offset. `strings` follows the leaves'
    shared data entry. `cut` leaves off the file's last bytes."""

    def fill(section):
        leaf = 16 + 8 * len(offsets)
        root = struct.pack("<2I4H", 0, 0, 0, 0, len(offsets), 0)
        root += b"".join(struct.pack("<2I", offset, leaf) for offset in offsets)
        root += struct.pack("<4I", section.rva, 4, 0, 0) + strings
        return {GEN.DIR_RESOURCE: (section.put(root), len(root))}

    data = build([TEXT, (b".rsrc", GEN.DATA, fill)])
    return data[:cut]


def names(pe):
    return [
        (e.name and e.name.string, e.name and e.name.rva_ptr, e.id) for e in pe.DIRECTORY_ENTRY_RESOURCE.entries
    ]


def test_resource_name_addresses():
    first, second = 16 + 8 * 3 + 16, 16 + 8 * 3 + 16 + 8
    strings = struct.pack("<H", 3) + "ABC".encode("utf-16-le") + struct.pack("<H", 2) + "DE".encode("utf-16-le")
    data = name_dll([SUBDIRECTORY | first, SUBDIRECTORY | second, 7], strings)
    theirs, ours = both(data)
    base = ours.OPTIONAL_HEADER.DATA_DIRECTORY[GEN.DIR_RESOURCE].VirtualAddress
    assert names(ours) == names(theirs) == [
        (b"ABC", base + first, None),
        (b"DE", base + second, None),
        (None, None, 7),
    ]


@pytest.mark.parametrize("offset", [0x7FFFFFFF, 0x10000, 0x1F0, 0x1FE, 0])
def test_resource_name_at_an_odd_address(offset):
    """The first two are past the end of the file, the third runs over it."""
    theirs, ours = both(name_dll([SUBDIRECTORY | offset], b"\xff" * 0x200))
    assert names(ours) == names(theirs)
    assert ours.DIRECTORY_ENTRY_RESOURCE.entries[0].name.rva_ptr == 0x2000 + offset


# The strings of version information.


def version_dll(*tables, cut=None):
    """Version information with `tables` in one StringFileInfo block, cut to `cut` bytes."""
    info = GEN.version_block("StringFileInfo", children=tables, text=True)
    data = GEN.version_block("VS_VERSION_INFO", struct.pack("<13I", 0xFEEF04BD, *[0] * 12), [info])
    return build([TEXT, (b".rsrc", GEN.DATA, lambda s: {GEN.DIR_RESOURCE: GEN.resources(s, data=data[:cut])})])


def text(key, value, length=None):
    raw = value.encode("utf-16-le") + b"\0\0"
    return GEN.version_block(key, raw, text=True, value_length=len(raw) // 2 if length is None else length)


def table(*strings):
    return GEN.version_block("040904B0", children=strings, text=True)


def string_tables(pe):
    """Each StringTable's dicts, with the order of their items."""
    blocks = [block for blocks in getattr(pe, "FileInfo", []) for block in blocks]
    tables = [t for block in blocks if hasattr(block, "StringTable") for t in block.StringTable]
    return [[list(getattr(t, name).items()) for name in STRING_DICTS] for t in tables]


def assert_same_strings(data):
    theirs, ours = both(data)
    assert string_tables(ours) == string_tables(theirs)
    return string_tables(ours)


def test_version_strings_are_where_the_offsets_say():
    data = version_dll(table(text("CompanyName", "caf\xe9"), text("Empty", "")), table(text("Other", "x" * 60)))
    first, second = assert_same_strings(data)
    entries, offsets, lengths = map(dict, first)
    assert entries == {b"CompanyName": "caf\xe9".encode(), b"Empty": b""}
    assert lengths == {b"CompanyName": (11, 5), b"Empty": (5, 0)}  # of the UTF-8, as in pefile
    key, value = offsets[b"CompanyName"]
    assert data[key : key + 22] == "CompanyName".encode("utf-16-le")
    assert data[value : value + 8] == "caf\xe9".encode("utf-16-le")
    assert list(dict(second[1])) == [b"Other"]


def test_a_repeated_key_has_its_last_place():
    same = [text("Key", "first"), text("Between", "b"), text("Key", "the second")]
    ((entries, offsets, lengths),) = assert_same_strings(version_dll(table(*same)))
    assert entries == [(b"Key", b"the second"), (b"Between", b"b")]
    assert lengths == [(b"Key", (3, 10)), (b"Between", (7, 1))]
    assert offsets[0][1] > offsets[1][1]


@pytest.mark.parametrize(
    "strings",
    [
        [],
        [text("", "value"), text("", "")],
        [text("Short", "value", length=2)],
        [text("None", "value", length=0)],
        [text("Long", "value", length=0xFFFF), text("Next", "n")],
        [struct.pack("<3H", 0, 1, 1) + "Zero\0".encode("utf-16-le"), text("Next", "n")],
        [struct.pack("<3H", 4, 1, 1) + "Overlap\0".encode("utf-16-le"), text("Next", "n")],
    ],
    ids=["none", "empty keys", "short value", "no value", "long value", "no length", "overlapping"],
)
def test_odd_version_strings(strings):
    assert len(assert_same_strings(version_dll(table(*strings)))) == 1


def test_cut_version_blocks():
    whole = GEN.version_block(
        "VS_VERSION_INFO",
        bytes(52),
        [GEN.version_block("StringFileInfo", children=[table(text("A", "b"), text("C", "d"))], text=True)],
    )
    counts = set()
    for cut in range(0, len(whole) + 1, 2):
        found = assert_same_strings(version_dll(table(text("A", "b"), text("C", "d")), cut=cut))
        counts.add(sum(len(entries) for entries, _, _ in found))
    assert counts == {0, 1, 2}


def test_the_string_dicts_keep_changes():
    """As in pefile, they are the table's own, not copies."""
    for pe in both(PE64):
        found = pe.FileInfo[0][0].StringTable[0]
        for name in STRING_DICTS:
            assert getattr(found, name) is getattr(found, name)
            getattr(found, name)[b"New"] = b"value"
            assert getattr(found, name)[b"New"] == b"value"


# Dynamic relocations.


def test_has_dynamic_relocs():
    found = {}
    for name in WALK.fixture_names():
        theirs, ours = both((FIXTURES / name).read_bytes())
        found[name] = ours.has_dynamic_relocs()
        assert (name, found[name]) == (name, theirs.has_dynamic_relocs())
    assert found["load_config64.dll"] and found["load_config32.dll"]
    assert not found["sample64.dll"], "it has no load config"
    assert not found["crafted/load_config_short_size.dll"], "its load config names no table"


@pytest.mark.parametrize("wide", [True, False], ids=["64-bit", "32-bit"])
@pytest.mark.parametrize("entries, expected", [([], False), ([(1, b"")], False), ([(6, b"")], True)])
def test_has_dynamic_relocs_of_an_empty_table(wide, entries, expected):
    layout = GEN.load_config_layout(wide, GEN.dynamic_relocations(wide, entries))
    theirs, ours = both(build(layout, GEN.AMD64 if wide else GEN.I386, wide))
    assert ours.DIRECTORY_ENTRY_LOAD_CONFIG.struct.Size
    assert ours.has_dynamic_relocs() is theirs.has_dynamic_relocs() is expected


def test_dynamic_relocation_formats():
    theirs, ours = both((FIXTURES / "load_config64.dll").read_bytes())
    formats = ours.dynamic_relocation_format_by_symbol
    assert WALK.typed(formats) == WALK.typed(theirs.dynamic_relocation_format_by_symbol)
    # They are what peoxide reads: each entry has the structure its symbol's format describes.
    seen = set()
    for relocation in ours.DIRECTORY_ENTRY_LOAD_CONFIG.dynamic_relocations:
        if relocation.symbol in formats:
            seen.add(relocation.symbol)
            name, fields = formats[relocation.symbol]
            entry = relocation.relocations[0].entries[0].struct
            assert entry.name == name
            assert list(entry.dump_dict())[1:] == [field.split(",")[1] for field in fields]
    assert seen == set(formats)


# The export limits.


def test_export_limits_are_not_claimed():
    """README: peoxide has no such limits and takes no such arguments."""
    pe = pefile.PE(data=PE64, max_symbol_exports=5, max_repeated_symbol=6)
    assert (pe.max_symbol_exports, pe.max_repeated_symbol) == (5, 6)
    ours = peoxide.PE(data=PE64)
    for name in ("max_symbol_exports", "max_repeated_symbol"):
        assert not hasattr(ours, name)
        with pytest.raises(TypeError, match=name):
            peoxide.PE(data=PE64, **{name: 5})


def test_details_are_read_only():
    pe = peoxide.PE(data=PE64)
    for obj, name in [
        (pe, "header"),
        (pe, "FileAlignment_Warning"),
        (pe, "SectionAlignment_Warning"),
        (pe, "dynamic_relocation_format_by_symbol"),
        (pe.NT_HEADERS, "FILE_HEADER"),
        (pe.FileInfo[0][0].StringTable[0], "entries_offsets"),
    ]:
        getattr(obj, name)
        with pytest.raises(AttributeError):
            setattr(obj, name, 1)
