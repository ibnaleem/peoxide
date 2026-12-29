"""Damaged headers must be read, or refused, exactly as pefile does."""

import importlib.util
import struct
from pathlib import Path

import pefile
import pytest

import peoxide

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def _load_walk():
    spec = importlib.util.spec_from_file_location("parity_walk", ROOT / "scripts" / "parity_walk.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WALK = _load_walk()
KNOWN_GAPS = set().union(*WALK.listed_lines(WALK.GAP_LIST.read_text(encoding="ascii")).values())

PE64 = (FIXTURES / "sample64.dll").read_bytes()
PE32 = (FIXTURES / "sample32.exe").read_bytes()
# Where scripts/gen_fixtures.py puts each header.
NT_HEADERS = 0x40
NUMBER_OF_SECTIONS = NT_HEADERS + 6
SIZE_OF_OPTIONAL_HEADER = NT_HEADERS + 20
OPTIONAL_HEADER = NT_HEADERS + 24
DIRECTORIES_64, DIRECTORIES_32 = OPTIONAL_HEADER + 112, OPTIONAL_HEADER + 96
SECTION_TABLE_64 = DIRECTORIES_64 + 16 * 8
SECTION_COUNT_64 = 3
SECTION_TABLE_END_64 = SECTION_TABLE_64 + 40 * SECTION_COUNT_64


def patched(data, *edits):
    """`data` with each (offset, format, value) packed over it."""
    out = bytearray(data)
    for offset, layout, value in edits:
        struct.pack_into("<" + layout, out, offset, value)
    return bytes(out)


def with_stub(stub):
    """PE64 with its NT headers moved to 0x100 and `stub` at 0x80, where a Rich header goes."""
    headers = PE64[NT_HEADERS:SECTION_TABLE_END_64]
    out = bytearray(PE64)
    out[NT_HEADERS:0x400] = bytes(0x400 - NT_HEADERS)
    out[0x80 : 0x80 + len(stub)] = stub
    out[0x100 : 0x100 + len(headers)] = headers
    struct.pack_into("<I", out, 0x3C, 0x100)
    return bytes(out)


def rich(*dwords, key=0x11223344):
    return struct.pack(f"<{len(dwords)}I", *(d ^ key for d in dwords)) + b"Rich" + struct.pack("<I", key)


DANS = 0x536E6144

READABLE = {
    "rich header": with_stub(rich(DANS, 0, 0, 0, 0x01020304, 5)),
    "rich header without DanS": with_stub(rich(0, 0, 0, 0, 0x01020304, 5)),
    "rich header that is only the footer": with_stub(rich()),
    "rich header of an odd length": with_stub(b"\1" + rich(DANS, 0, 0, 0)),
    "rich marker against the NT headers": with_stub(bytes(0x7C) + b"Rich"),
    "unknown magic": patched(PE32, (OPTIONAL_HEADER, "H", 0xFFFF)),
    "zero magic": patched(PE32, (OPTIONAL_HEADER, "H", 0)),
    "17 directories": patched(PE64, (DIRECTORIES_64 - 4, "I", 17)),
    "2**32 - 1 directories": patched(PE64, (DIRECTORIES_64 - 4, "I", 0xFFFFFFFF)),
    "2**31 directories": patched(PE64, (DIRECTORIES_64 - 4, "I", 0x80000000)),
    "2 directories": patched(PE32, (DIRECTORIES_32 - 4, "I", 2)),
    "no optional header size": patched(PE64, (SIZE_OF_OPTIONAL_HEADER, "H", 0), (NUMBER_OF_SECTIONS, "H", 0)),
    "section table past the end": patched(PE64, (SIZE_OF_OPTIONAL_HEADER, "H", 0xFFFF)),
    "section name with a bad decimal offset": patched(PE64, (SECTION_TABLE_64, "8s", b"/nope")),
    "section name with a bad base64 offset": patched(PE64, (SECTION_TABLE_64, "8s", b"//!!")),
    "section name that is not UTF-8": patched(PE64, (SECTION_TABLE_64, "8s", b"/\xff\xfe")),
    "section count past the end": patched(PE64[:SECTION_TABLE_END_64], (NUMBER_OF_SECTIONS, "H", 0xFFFF)),
    "file ending before the section table": PE64[:SECTION_TABLE_64],
    "file ending inside the directories": PE64[: DIRECTORIES_64 + 12],
    "file ending at a directory": PE64[: DIRECTORIES_64 + 16],
    "file ending at the directories": PE64[:DIRECTORIES_64],
    "shortest PE32+ optional header": PE64[: OPTIONAL_HEADER + 73],
    "shortest PE32 optional header": PE32[: OPTIONAL_HEADER + 69],
}


def long_section_table(count):
    """`count` copies of .text's section header, then one byte of another."""
    head = patched(PE64[:SECTION_TABLE_64], (NUMBER_OF_SECTIONS, "H", 0xFFFF))
    return head + PE64[SECTION_TABLE_64 : SECTION_TABLE_64 + 40] * count + b"\1"


ZERO_FIRST_SECTION = patched(PE64, (SECTION_TABLE_64, "40s", b""))

# pefile leaves out the section header it stops at, and every one after it.
STOPS_EARLY = {
    "at a zero section header before the end": patched(PE64, (NUMBER_OF_SECTIONS, "H", 0xFFFF))[
        : SECTION_TABLE_END_64 + 41
    ],
    "at a section header with three faults before the end": patched(
        PE64[: SECTION_TABLE_END_64 - 1], (SECTION_TABLE_64 + 48, "I", 0x10000001)
    ),
    "at 2,048 sections before the end": long_section_table(2048),
    "at 2,048 of 3,000 sections": long_section_table(3000),
    "at a zero first section header": ZERO_FIRST_SECTION,
    "at a zero first section header before the end": ZERO_FIRST_SECTION[: SECTION_TABLE_64 + 41],
    "at a zero second section header": patched(PE64, (SECTION_TABLE_64 + 40, "40s", b"")),
}

UNREADABLE = {
    "file ending inside the DOS header": PE64[:63],
    "ZM signature": patched(PE64, (0, "2s", b"ZM")),
    "NT headers past the end": patched(PE64, (0x3C, "I", len(PE64) + 1)),
    "NT headers at the end": patched(PE64, (0x3C, "I", len(PE64))),
    "NT headers at 2**32 - 1": patched(PE64, (0x3C, "I", 0xFFFFFFFF)),
    "NE signature": patched(PE64, (NT_HEADERS, "4s", b"NE")),
    "file ending inside the signature": PE64[: NT_HEADERS + 3],
    "file ending inside the file header": PE64[: OPTIONAL_HEADER - 1],
    "PE32+ optional header too short": PE64[: OPTIONAL_HEADER + 72],
    "PE32 optional header too short": PE32[: OPTIONAL_HEADER + 68],
    "file ending inside a section header": PE64[: SECTION_TABLE_END_64 - 1],
    "file ending inside the first section header": PE64[: SECTION_TABLE_64 + 1],
    "file ending inside the section header after 2,047": long_section_table(2047),
}


def assert_no_new_gaps(data):
    theirs = pefile.PE(data=data)
    peoxide.PE(data=data)
    walk = WALK.walk_bytes(data)
    gaps = WALK.gap_lines({"input": walk.gaps}, walk.present) - KNOWN_GAPS
    if len(theirs.write()) > len(data):
        # pefile writes a header the file cuts short back in full, and then takes the checksum
        # of that longer file.
        gaps = {gap for gap in gaps if " pe.generate_checksum() " not in gap}
    assert gaps == set()


@pytest.mark.parametrize("data", READABLE.values(), ids=READABLE)
def test_reads_damaged_headers_like_pefile(data):
    assert_no_new_gaps(data)


@pytest.mark.parametrize("data", STOPS_EARLY.values(), ids=STOPS_EARLY)
def test_stops_reading_sections_where_pefile_does(data):
    assert peoxide.PE(data=data).get_data(0) == pefile.PE(data=data).get_data(0)
    assert_no_new_gaps(data)


@pytest.mark.parametrize("raw_pointer", [0x600, 0x601, len(PE64), 0x7FFFFE00, 0x7FFFFE01])
def test_stops_at_a_section_header_with_as_many_faults_as_pefile(raw_pointer):
    second = SECTION_TABLE_64 + 40
    for raw_size in (0, len(PE64) - 0x600, len(PE64)):
        for virtual_size in (0x10000000, 0x10000001):
            for address in (0x2000, 0x10000FFF, 0x10001000):
                fields = (virtual_size, address, raw_size, raw_pointer)
                data = patched(PE64, *((second + 8 + 4 * i, "I", v) for i, v in enumerate(fields)))
                theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
                assert [s.Name for s in ours.sections] == [s.Name for s in theirs.sections], fields
                assert ours.get_data(0) == theirs.get_data(0), fields


@pytest.mark.parametrize("data", UNREADABLE.values(), ids=UNREADABLE)
def test_refuses_what_pefile_refuses(data):
    with pytest.raises(pefile.PEFormatError):
        pefile.PE(data=data)
    with pytest.raises(peoxide.PEFormatError):
        peoxide.PE(data=data)
