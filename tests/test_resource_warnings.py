"""get_warnings() for the resource tree and the version information in it: pefile's texts, in its
order."""

import struct
import time

import pefile
import pytest
from test_directory_warnings import corrupt
from test_headers import DIRECTORIES_64, SECTION_TABLE_64
from test_imports import GEN, PAGE, TEXT, UNMAPPED, build, patched
from test_parity_walk import WALK
from test_small_details import table, text
from test_warnings import assert_same_warnings, without_byte_counts

import peoxide

BASE = 2 * PAGE  # the RVA of the section after .text, and of the root directory in it
START = GEN.HEADERS_SIZE + GEN.FILE_ALIGN  # its file offset
SUB = NAMED = 0x80000000
FAR = 0x7FFFFF00  # an offset from the root that is in no section
RT_STRING, RT_VERSION = 6, GEN.RT_VERSION
DIRECTORY, ENTRY, LEAF = "IMAGE_RESOURCE_DIRECTORY", "IMAGE_RESOURCE_DIRECTORY_ENTRY", "IMAGE_RESOURCE_DATA_ENTRY"

BAD_BLOCK = "Error parsing StringFileInfo/VarFileInfo struct"
INVALID_VERSION = "Invalid VS_VERSION_INFO block: "


def too_deep(level):
    return f"Error parsing the resources directory. Excessively nested table depth {level} (>32)"


def unreadable_directory(rva):
    return f"Invalid resources directory. Can't read directory data at RVA: {rva:#x}"


def short_directory(rva):
    return f"Invalid resources directory. Can't parse directory data at RVA: {rva:#x}"


def too_many_entries(count):
    return f"Error parsing the resources directory. The directory contains {count} entries (>4096)"


def too_many_in_all(count):
    return f"Error parsing the resources directory. The file contains at least {count} entries (>32768)"


def too_many_bytes(size, file_size):
    return f"Resource size {size:#x} exceeds file size {file_size:#x}, overlapping resources found."


def invalid_entry(index, rva):
    return f"Error parsing the resources directory, Entry {index} is invalid, RVA = {rva:#x}. "


def names_overlap(rva):
    return (
        "Error parsing the resources directory, attempting to read entry name. "
        f"Entry names overlap {rva:#x}"
    )


def unreadable_name(rva):
    return f"Failed rendering pascal string, attempting to read from RVA {rva:#x}"


def unreadable_leaf(rva):
    return f"Error parsing a resource directory data entry, the RVA is invalid: {rva:#x}"


def unreadable_strings(rva, size):
    return f"Error parsing resource of type RT_STRING at RVA {rva:#x} with size {size}"


def unreadable_version(rva):
    return f"Error parsing the version information, attempting to read OffsetToData with RVA: {rva:#x}"


def unreadable_string(what, rva):
    return (
        f"Error parsing the version information, attempting to read {what} string. "
        f"Can't read unicode string at offset {rva:#x}"
    )


# The tree.


def directory(*entries):
    """A resource directory with these (name or ID, offset) pairs."""
    return struct.pack("<2I4H", 0, 0, 0, 0, 0, len(entries)) + b"".join(struct.pack("<2I", *e) for e in entries)


def leaf(rva=BASE, size=0):
    return struct.pack("<4I", rva, size, 0, 0)


def resource_dll(tree, end=None):
    """A DLL with `tree` at `BASE`. Its section stops after `end` bytes."""
    data = build([TEXT, (b".rsrc", GEN.DATA, lambda s: {GEN.DIR_RESOURCE: (s.put(tree), len(tree))})])
    if end is not None:
        data = patched(data, SECTION_TABLE_64 + 40 + 8, "I", end)
        data = patched(data, SECTION_TABLE_64 + 40 + 16, "I", end)
    return data


def one_name(length, end):
    """A root whose only entry has a name of `length` units, 40 bytes in, and an intact leaf."""
    tree = directory((NAMED | 40, 24)) + leaf() + struct.pack("<H", length) + b"A\0" * length
    return resource_dll(tree, end)


def nested(count):
    """`count` directories, each in the one before it."""
    return b"".join(directory((1, SUB | 24 * (i + 1))) for i in range(count - 1)) + directory()


def tables_in_one(count):
    """A root that lists one table of 4,096 leaves `count` times."""
    start = 16 + 8 * count
    leaves = start + 16 + 8 * 4096
    return directory(*[(1, SUB | start)] * count) + directory(*[(1, leaves)] * 4096) + leaf()


def leaves(size, count):
    return directory(*[(1, 16 + 8 * count)] * count) + leaf(size=size)


FILE_SIZE = START + GEN.FILE_ALIGN  # that of a file with a small tree
STRINGS = directory((RT_STRING, SUB | 24)) + directory((3, SUB | 48))
TREES = {
    "none": (resource_dll(directory((1, 24)) + leaf()), []),
    "no entries": (resource_dll(directory()), []),
    "33 levels": (resource_dll(nested(33)), []),
    "34 levels": (resource_dll(nested(34)), [too_deep(33)]),
    "root outside the file": (
        patched(resource_dll(directory()), DIRECTORIES_64 + 8 * GEN.DIR_RESOURCE, "I", UNMAPPED),
        [unreadable_directory(UNMAPPED)],
    ),
    "directory outside the file": (
        resource_dll(directory((1, SUB | FAR), (1, FAR))),
        [unreadable_directory(BASE + FAR)],
    ),
    "root cut by a byte": (resource_dll(directory(), end=15), [corrupt(DIRECTORY, START), short_directory(BASE)]),
    "directory cut by a byte": (
        resource_dll(directory((1, SUB | 24)) + directory(), end=39),
        [corrupt(DIRECTORY, START + 24), short_directory(BASE + 24)],
    ),
    "directory that holds itself": (resource_dll(directory((1, SUB))), []),
    "4,096 entries": (resource_dll(leaves(0, 4096)), []),
    "4,097 entries": (resource_dll(leaves(0, 4097)), [too_many_entries(4097)]),
    "28,679 entries in all": (resource_dll(tables_in_one(7)), []),
    "32,776 entries in all": (resource_dll(tables_in_one(8)), [too_many_in_all(32776)]),
    "leaves as large as the file": (resource_dll(leaves(FILE_SIZE, 1)), []),
    "leaves larger than the file, with none after": (resource_dll(leaves(FILE_SIZE + 1, 1)), []),
    "two leaves as large as the file": (resource_dll(leaves(FILE_SIZE, 2)), []),
    "leaves larger than the file": (
        resource_dll(leaves(FILE_SIZE + 1, 3)),
        [too_many_bytes(FILE_SIZE + 1, FILE_SIZE)],
    ),
    "leaves of 4 GiB": (
        resource_dll(leaves(0xFFFFFFFF, 3)),
        [too_many_bytes(0xFFFFFFFF, FILE_SIZE)],
    ),
    "names larger than the file": (
        resource_dll(
            directory((NAMED | 56, 40), (NAMED | 56, 40), (1, 40)) + leaf() + struct.pack("<H", 0x500) + b"A\0B\0"
        ),
        [too_many_bytes(0xA00, FILE_SIZE)],
    ),
    "table outside the file": (resource_dll(directory((1, 0), (1, 0)), end=24), [invalid_entry(1, BASE + 24)]),
    "table cut by a byte": (
        resource_dll(directory((1, 0), (1, 0)), end=31),
        [corrupt(ENTRY, START + 24), invalid_entry(1, BASE + 24)],
    ),
    "leaf outside the file": (resource_dll(directory((1, FAR), (1, FAR))), [unreadable_leaf(BASE + FAR)]),
    "leaf cut by a byte": (resource_dll(directory((1, 24)) + leaf(), end=39), [corrupt(LEAF, START + 24)]),
    "strings outside the file": (
        resource_dll(STRINGS + directory((1, 88), (2, 104), (3, 88)) + leaf(UNMAPPED, 77) + leaf(BASE, 4)),
        [unreadable_strings(UNMAPPED, 77)] * 2,
    ),
    "strings of a named block": (
        resource_dll(
            directory((RT_STRING, SUB | 24)) + directory((NAMED | 88, SUB | 48)) + directory((1, 72)) + leaf(UNMAPPED, 77)
        ),
        [],
    ),
}


@pytest.mark.parametrize("data, expected", TREES.values(), ids=TREES)
def test_trees(data, expected):
    assert assert_same_warnings(data) == expected
    assert without_byte_counts(pefile.PE(data=data).get_warnings()) == expected


# The names, which pefile reads when it is through with their directory.

NAMES = {
    "outside the file": (resource_dll(directory((NAMED | FAR, 24)) + leaf()), []),
    "of no length at the end of its section": (one_name(0, 42), []),
    "at the end of its section": (one_name(1, 42), [unreadable_name(BASE + 42)]),
    "cut by the end of its section": (one_name(4, 44), []),
    "128 units at the end of its section": (one_name(128, 42 + 256), []),
    "129 units after 128": (one_name(129, 42 + 256), [unreadable_name(BASE + 42)]),
    "at the end, of a leaf outside the file": (
        resource_dll(directory((NAMED | 24, FAR)) + struct.pack("<H", 1), 26),
        [unreadable_leaf(BASE + FAR), unreadable_name(BASE + 26)],
    ),
    "in two directories": (
        resource_dll(
            directory((NAMED | 64, SUB | 24)) + directory((NAMED | 64, 48)) + leaf() + struct.pack("<H", 1), 66
        ),
        [unreadable_name(BASE + 66)] * 2,
    ),
    "overlapping": (
        resource_dll(directory((NAMED | 48, 32), (NAMED | 52, 32)) + leaf() + struct.pack("<H", 4) + b"A\0" * 8),
        [names_overlap(BASE + 52)],
    ),
    "one after the other": (
        resource_dll(directory((NAMED | 48, 32), (NAMED | 53, 32)) + leaf() + struct.pack("<H", 4) + b"A\0" * 8),
        [],
    ),
    "overlapping one at the end": (
        resource_dll(directory((NAMED | 48, 32), (NAMED | 49, 32)) + leaf() + struct.pack("<H", 1), 50),
        [names_overlap(BASE + 49)],
    ),
}


@pytest.mark.parametrize("data, expected", NAMES.values(), ids=NAMES)
def test_names(data, expected):
    assert assert_same_warnings(data) == expected


# Version information. Its data starts 88 bytes into the section.

DATA = 88
FIXED = struct.pack("<13I", 0xFEEF04BD, *[0] * 12)
WHOLE = GEN.version_block(
    "VS_VERSION_INFO",
    FIXED,
    [
        GEN.version_block("StringFileInfo", children=[table(text("A", "b"), text("C", ""))], text=True),
        GEN.version_block("VarFileInfo", children=[GEN.version_block("Translation", bytes(4))], text=True),
    ],
)
INFO, TABLE, STRING, VALUE = 92, 128, 152, 164  # where the first of each kind starts
VARS = WHOLE.index("VarFileInfo".encode("utf-16-le")) - 6
VAR = VARS + 32


def version_dll(data=WHOLE, size=None, end=None, languages=1):
    """A DLL with this version information. The resource has the first `size` bytes of it, and the
    section stops after `end` bytes of it."""
    size = len(data) if size is None else size
    tree = directory((RT_VERSION, SUB | 24)) + directory((1, SUB | 48))
    start = 48 + 16 + 8 * languages
    tree += directory(*[(1, start)] * languages) + leaf(BASE + start + 16, size) + data
    return resource_dll(tree, None if end is None else start + 16 + end)


def at(offset):
    return BASE + DATA + offset


def short(name, offset):
    return corrupt(name, START + DATA + offset)


def with_value_length(length):
    out = bytearray(WHOLE)
    struct.pack_into("<H", out, STRING + 2, length)
    return bytes(out)


VERSIONS = {
    "none": (version_dll(), []),
    "outside the file": (
        patched(version_dll(), START + 72, "I", UNMAPPED),
        [unreadable_version(UNMAPPED)],
    ),
    "header cut by a byte": (version_dll(size=5), [short("VS_VERSIONINFO", 0)]),
    "key outside the section": (
        version_dll(end=6),
        [unreadable_string("VS_VERSION_INFO", at(6)), INVALID_VERSION + "None"],
    ),
    "one byte of a key": (version_dll(end=7), [INVALID_VERSION]),
    "fixed part cut by a byte": (version_dll(size=91), [short("VS_FIXEDFILEINFO", 40)]),
    "block cut by a byte": (version_dll(size=INFO + 5), [short("StringFileInfo", INFO), BAD_BLOCK]),
    "second block cut by a byte": (version_dll(size=VARS + 5), [short("StringFileInfo", VARS), BAD_BLOCK]),
    "block key outside the section": (
        version_dll(end=INFO + 6),
        [unreadable_string("StringFileInfo", at(INFO + 6))],
    ),
    "table cut by a byte": (
        version_dll(size=TABLE + 5),
        [short("StringTable", TABLE), short("StringFileInfo", VARS), BAD_BLOCK],
    ),
    "table key outside the section": (
        version_dll(end=TABLE + 6),
        [unreadable_string("StringTable", at(TABLE + 6)), unreadable_string("StringFileInfo", at(VARS + 6))],
    ),
    "string cut by a byte": (
        version_dll(size=STRING + 5),
        [short("String", STRING), short("StringFileInfo", VARS), BAD_BLOCK],
    ),
    "string key outside the section": (
        version_dll(end=STRING + 6),
        [unreadable_string("StringTable Key", at(STRING + 6)), unreadable_string("StringFileInfo", at(VARS + 6))],
    ),
    "value outside the section": (
        version_dll(end=VALUE),
        [unreadable_string("StringTable Value", at(VALUE)), unreadable_string("StringFileInfo", at(VARS + 6))],
    ),
    "value of no length outside the section": (
        version_dll(with_value_length(0), end=VALUE),
        [unreadable_string("StringTable Value", at(VALUE)), unreadable_string("StringFileInfo", at(VARS + 6))],
    ),
    "var cut by a byte": (version_dll(size=VAR + 5), [short("Var", VAR)]),
    "var key outside the section": (version_dll(end=VAR + 6), [unreadable_string("VarFileInfo Var", at(VAR + 6))]),
    "three languages": (version_dll(size=5, languages=3), [corrupt("VS_VERSIONINFO", START + 104)] * 3),
}


@pytest.mark.parametrize("data, expected", VERSIONS.values(), ids=VERSIONS)
def test_versions(data, expected):
    assert assert_same_warnings(data) == expected


@pytest.mark.parametrize(
    "key, shown",
    [
        ("", ""),
        ("VS_VERSION_INF", "VS_VERSION_INF"),
        ("vs_version_info", "vs_version_info"),
        ("'\"\\n\n\x7f", "'\"\\n\n\x7f"),
        ("caf\xe9\x80\xff", "caf\\xe9\\x80\\xff"),
        ("\u0100\uffff", "\\u0100\\uffff"),
        ("\U0001f600", "\\ud83d\\ude00"),
        ("B" * 128, "B" * 128),
        # pefile cuts off what may be half of an escape, and otherwise one character too many.
        ("B" * 129, "B" * 127 + " ... (129 bytes, too long to display)"),
        ("\xe9" * 33, "\\xe9" * 31 + "\\xe ... (132 bytes, too long to display)"),
        ("\u0100" * 21, "\\u0100" * 21),
        ("\u0100" * 22, "\\u0100" * 21 + " ... (132 bytes, too long to display)"),
        ("\u0100" + "B" * 200, " ... (206 bytes, too long to display)"),
        ("\\u" + "B" * 200, " ... (202 bytes, too long to display)"),
        ("\U0001f600" * 20, "\\ud83d\\ude00" * 10 + "\\ud83d ... (240 bytes, too long to display)"),
    ],
)
def test_a_version_key_that_is_not_the_right_one(key, shown):
    assert assert_same_warnings(version_dll(GEN.version_block(key, FIXED))) == [INVALID_VERSION + shown]


def test_every_cut():
    """The resource, and then the section, ends at each byte in turn."""
    seen = set()
    for cut in range(len(WHOLE) + 1):
        seen.update(assert_same_warnings(version_dll(size=cut)))
        seen.update(assert_same_warnings(version_dll(end=cut)))
    for cut in range(DATA):
        seen.update(assert_same_warnings(resource_dll(STRINGS + directory((1, 72)) + leaf(BASE + 88, 8), end=cut)))
    assert len(seen) > 40


# All of them together.


def lone_leaf(at, rva, size):
    """What goes below an entry of the root, at this offset: two directories, then a leaf."""
    return directory((1, SUB | at + 24)) + directory((1, at + 48)) + leaf(rva, size)


def test_order():
    """The version information is read as soon as its entry is, and the names after all entries."""
    strings, version, name = 56, 120, 184
    tree = directory(
        (NAMED | name, strings + 48),
        (RT_STRING, SUB | strings),
        (RT_VERSION, SUB | version),
        (NAMED | RT_VERSION, SUB | version),  # the low half of its name's offset passes for an ID
        (1, FAR),
    )
    tree += lone_leaf(strings, UNMAPPED, 5) + lone_leaf(version, UNMAPPED, 9) + struct.pack("<H", 1)
    assert assert_same_warnings(resource_dll(tree, name + 2)) == [
        unreadable_strings(UNMAPPED, 5),
        unreadable_version(UNMAPPED),
        unreadable_version(UNMAPPED),
        unreadable_leaf(BASE + FAR),
        unreadable_name(BASE + name + 2),
    ]


# README: peoxide stops at a limit on version strings, and where an offset wraps past 4 GiB.


def test_what_stops_at_the_limit_on_version_strings_is_not_reported():
    """Each language has the same key of 65,536 characters, which is not the right one."""
    data = version_dll(bytes(6) + "\u0100".encode("utf-16-le") * 0x10000, size=6, languages=300)
    theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
    count = len(without_byte_counts(ours.get_warnings()))
    assert 16 < count < len(without_byte_counts(theirs.get_warnings())) == 300
    assert assert_same_warnings(data) == without_byte_counts(theirs.get_warnings())[:count]


def test_a_warning_is_only_left_out_when_the_limit_is_reached():
    data = version_dll(size=5, languages=3)

    class Fewer:
        def get_warnings(self):
            return peoxide.PE(data=data).get_warnings()[:-1]

    expected, _ = WALK.covered_warnings(pefile.PE(data=data), Fewer(), pefile.PE, data)
    assert len(without_byte_counts(expected)) == 3


def test_what_comes_after_an_offset_that_wraps_is_not_reported():
    high = 0xFFFFE000
    block = GEN.version_block("Other")
    data = GEN.version_block("VS_VERSION_INFO", FIXED, [struct.pack("<H", 0xF000) + block[2:]])

    def fill(section):
        return {GEN.DIR_RESOURCE: GEN.resources(section, data=data)}

    dll = build([TEXT, (b".rsrc", GEN.DATA, fill, high)])
    wrapped = (high + DATA + INFO + 0xF000) % (1 << 32)
    theirs = without_byte_counts(pefile.PE(data=dll).get_warnings())
    assert theirs[-1] == unreadable_string("StringFileInfo", wrapped + 6)
    assert assert_same_warnings(dll) == theirs[:-1]


def test_a_crafted_file_does_not_take_long():
    """Every language reads the rest of the section as its key."""
    data = version_dll(bytes(6) + b"A\0" * 0x80000, size=6, languages=4096)
    began = time.perf_counter()
    warnings = peoxide.PE(data=data).get_warnings()
    assert time.perf_counter() - began < 2
    assert 16 < len(warnings) < 64
