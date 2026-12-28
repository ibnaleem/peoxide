"""What pefile tells about exports besides the symbols: the directory's structure and name, and where
each named export's parts are in the file."""

import struct

import pefile
import pytest
from test_exports import (
    DIRECTORY,
    FIELDS,
    FUNCTION,
    HEADER_END,
    NAMES,
    REPEATS,
    TABLES,
    TO_FILE,
    UNMAPPED,
    VALID,
    export_dll,
    functions,
    patched,
)
from test_parity_walk import WALK
from test_structures import check

import peoxide

OFFSETS = ("ordinal_offset", "address_offset", "name_offset", "forwarder_offset")
# README: peoxide keeps the whole of a name that pefile cuts.
CUT_NAME = "with a bad byte after pefile's length limit"
DAMAGED = {**TABLES, **REPEATS, **{key: data for key, data in NAMES.items() if key != CUT_NAME}}


def assert_same_details(data):
    """Compares everything in the export directory, and returns peoxide's."""
    walk = WALK.walk_bytes(data)
    assert not [gap for gap in walk.gaps if gap[0] == "refused" or "_ENTRY_EXPORT" in gap[1]]
    check([pair for pair in walk.visited.values() if isinstance(pair[0], pefile.Structure)])
    theirs = getattr(pefile.PE(data=data), "DIRECTORY_ENTRY_EXPORT", None)
    ours = peoxide.PE(data=data).DIRECTORY_ENTRY_EXPORT
    if theirs is None:
        assert (ours.struct, ours.name, ours.symbols) == (None, None, [])
        return ours
    # The walk passes over a name that only peoxide has.
    for a, b in zip(theirs.symbols, ours.symbols):
        assert [hasattr(b, name) for name in OFFSETS] == [hasattr(a, name) for name in OFFSETS]
    return ours


def offsets(symbol):
    return tuple(getattr(symbol, name) for name in OFFSETS)


@pytest.mark.parametrize("data", DAMAGED.values(), ids=DAMAGED)
def test_damaged_tables(data):
    assert_same_details(data)


def test_files_cut_short():
    for size in range(DIRECTORY - TO_FILE - 8, len(VALID), 3):
        assert_same_details(VALID[:size])


def test_every_field_of_the_structure():
    data = export_dll([(b"Alpha", 0)], functions(1), unused=1, time=0x5F5E1009, version=0x00030002, base=7)
    directory = assert_same_details(data).struct
    assert directory.name == "IMAGE_EXPORT_DIRECTORY"
    assert directory.get_file_offset() == DIRECTORY - TO_FILE
    assert (directory.Characteristics, directory.TimeDateStamp) == (1, 0x5F5E1009)
    assert (directory.MajorVersion, directory.MinorVersion, directory.Base) == (2, 3, 7)
    assert (directory.NumberOfFunctions, directory.NumberOfNames) == (1, 1)


@pytest.mark.parametrize(
    "fields, defined",
    [({"base": 0, "functions": 0, "names": 0, "ordinals": 0}, False), ({}, True)],
    ids=["all zeros", "not all zeros"],
)
def test_a_directory_without_exports(fields, defined):
    """pefile leaves the directory undefined only where its structure is all zeros too."""
    directory = assert_same_details(export_dll([], [], **fields))
    assert directory.symbols == []
    assert (directory.struct is not None) == (directory.name is not None) == defined


def test_a_file_without_an_export_directory():
    assert assert_same_details((WALK.FIXTURES / "sample32.exe").read_bytes()).struct is None


def named_module(text):
    """A DLL whose module name is `text`, up to the end of the file where that has no NUL."""
    at = 0x9000
    return export_dll([(b"Alpha", 0)], functions(1), dll=at).ljust(at, b"\0") + text


@pytest.mark.parametrize(
    "data, name",
    [
        (named_module(b"some.dll\0rest"), b"some.dll"),
        (named_module(b"cut.d"), b"cut.d"),
        (named_module(b"\0"), b""),
        (named_module(b"\xff not a name\n\0"), b"\xff not a name\n"),
        (named_module(b"A" * 0x100000 + b"B"), b"A" * 0x100000),
        (export_dll([(b"Alpha", 0)], functions(1), dll=UNMAPPED), b""),
        (export_dll([(b"Alpha", 0)], functions(1), dll=0xFFFFFFFF), b""),
        (export_dll([(b"Alpha", 0)], functions(1), dll=0), b"MZ"),
    ],
    ids=["valid", "cut short", "empty", "odd bytes", "too long", "unmapped", "last RVA", "RVA 0"],
)
def test_module_names(data, name):
    assert assert_same_details(data).name == name


def test_forwarders():
    text = DIRECTORY + 40 + 4 * 3
    data = export_dll([(b"NTDLL.Alpha", 0), (b"Beta", 1)], [text, FUNCTION, text + 6], size=0x100)
    forwarded, code, by_ordinal = assert_same_details(data).symbols
    assert (forwarded.forwarder, forwarded.forwarder_offset) == (b"NTDLL.Alpha", text - TO_FILE)
    assert (code.forwarder, code.forwarder_offset) == (None, None)
    assert (by_ordinal.name, by_ordinal.forwarder) == (None, b"Alpha")


def test_an_empty_forwarder_has_an_offset():
    """The function's RVA is that of the NUL after the first name, inside the directory."""
    nul = DIRECTORY + 40 + 4 + len(b"Alpha")
    (symbol,) = assert_same_details(export_dll([(b"Alpha", 0)], [nul], size=0x100)).symbols
    assert (symbol.forwarder, symbol.forwarder_offset) == (b"", nul - TO_FILE)


def test_exports_by_ordinal_have_no_offsets():
    symbols = assert_same_details(export_dll([(b"Beta", 1)], functions(3))).symbols
    assert [s.ordinal for s in symbols] == [2, 1, 3]
    for symbol in symbols[1:]:
        for name in OFFSETS:
            with pytest.raises(AttributeError, match=name):
                getattr(symbol, name)


def test_names_of_one_function_have_their_own_offsets():
    """The name table is longer than the function table, and an entry it skips takes a place."""
    names = [(b"One", 0), (b"Skipped", 1), (b"Two", 0), (b"Three", 2), (b"Four", 0)]
    one, two, three, four = assert_same_details(export_dll(names, [FUNCTION, 0, FUNCTION + 4])).symbols
    assert one.address_offset == two.address_offset == four.address_offset == three.address_offset - 8
    assert [s.ordinal_offset - one.ordinal_offset for s in (two, three, four)] == [4, 6, 8]


def moved(field, layout, at):
    """VALID with the table that `field` points to copied to the file offset `at`, which `field`
    then gives as its RVA."""
    place = DIRECTORY - TO_FILE + 4 * FIELDS.index(field)
    (rva,) = struct.unpack_from("<I", VALID, place)
    size = struct.calcsize("<" + layout)
    table = VALID[rva - TO_FILE : rva - TO_FILE + size]
    return patched(patched(VALID, place, "I", at).ljust(at + size, b"\0"), at, f"{size}s", table)


@pytest.mark.parametrize("field, layout", [("functions", "3I"), ("names", "3I"), ("ordinals", "3H")])
@pytest.mark.parametrize(
    "at",
    [HEADER_END - 12, 0x9000, FUNCTION - 4],
    ids=["in the headers", "past every section", "running into a section"],
)
def test_tables_outside_the_sections(field, layout, at):
    """pefile reads a table in one piece, but maps each entry's RVA on its own. So the offset of an
    entry whose RVA is in a section is not where the entry was read from."""
    symbols = assert_same_details(moved(field, layout, at)).symbols
    assert [s.name for s in symbols] == [b"Alpha", b"Beta", b"Gamma"]


def test_details_last_as_long_as_the_export():
    directory = peoxide.PE(data=VALID).DIRECTORY_ENTRY_EXPORT
    first = directory.symbols[0]
    assert directory.struct is directory.struct
    expected = offsets(first)
    del directory
    assert offsets(first) == expected


def test_details_are_read_only():
    directory = peoxide.PE(data=VALID).DIRECTORY_ENTRY_EXPORT
    for obj, names in [
        (directory, ["struct", "name", "symbols"]),
        (directory.struct, ["Name"]),
        (directory.symbols[0], ["name", "ordinal", "address", "forwarder", *OFFSETS]),
    ]:
        for name in names:
            with pytest.raises(AttributeError):
                setattr(obj, name, 1)
