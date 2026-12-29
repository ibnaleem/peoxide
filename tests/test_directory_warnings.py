"""get_warnings() for the import, export, delay import and bound import directories: pefile's texts,
in its order."""

import struct
import time

import pefile
import pytest
from test_exports import (
    DIRECTORY,
    FUNCTION,
    HEADER_END,
    TO_FILE,
    VALID,
    export_dll,
    functions,
    functions_in_headers,
    with_names,
)
from test_headers import DIRECTORIES_64, NUMBER_OF_SECTIONS, SECTION_TABLE_64, rich
from test_imports import GEN, INVALID, NAMES, ORDINAL, PAGE, TEXT, UNMAPPED, build, import_dll, invalid, patched
from test_warnings import RAW_SIZE, RICH, assert_same_warnings, without_byte_counts

import peoxide

IMPORT, DELAY = GEN.DIR_IMPORT, GEN.DIR_DELAY
DESCRIPTOR_SIZE = {IMPORT: 20, DELAY: 32}
BASE = 2 * PAGE  # the RVA of the section after .text
FIVE = ORDINAL | 5

PACKED = "Imported symbols contain entries typical of packed executables."
OUT_OF_BOUNDS = "Error parsing the import table. Entries go beyond bounds."
INVALID_ENTRIES = "Invalid entries, aborting parsing."
INVALID_NAMES = "Too many invalid names, aborting parsing."
CANNOT_PARSE_BOUND = "The Bound Imports directory exists but can't be parsed."
REF_FAILED = (
    'Failed to process directory "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT": '
    "'IMAGE_BOUND_FORWARDER_REF cannot be read'"
)
SYMBOL_LIMIT = "Export directory contains more than 8192 symbol entries. Assuming corrupt."
ORDINAL_LIMIT = "Export directory contains more than 8192 ordinal entries. Assuming corrupt."
ONE_FUNCTION_LIMIT = "Export directory contains more than 120 repeated ordinal entries (0x1000). Assuming corrupt."


def bad_directory(kind, rva):
    name = {IMPORT: "import", DELAY: "Delay import"}[kind]
    return f"Error parsing the {name} directory at RVA: {rva:#x}"


def bad_import(kind, rva, reason):
    start = {
        IMPORT: "Error parsing the import directory. Invalid Import data",
        DELAY: "Error parsing the Delay import directory. Invalid import data",
    }[kind]
    return f"{start} at RVA: {rva:#x} ({reason})"


def too_many_errors(kind, rva):
    name = {IMPORT: "import", DELAY: "Delay import"}[kind]
    return f"Too many errors parsing the {name} directory. Invalid import data at RVA: {rva:#x}"


def excessive(count):
    return f"Excessive number of imports {count} (>8192)"


def too_many_symbols(count):
    return f"Error, too many imported symbols {count} (>8192)"


def bad_table(rva):
    return f"Error parsing the import table. Invalid data at RVA: {rva:#x}"


def overlap(rva):
    return f"Error parsing the import table. AddressOfData overlaps with THUNK_DATA for THUNK at RVA {rva:#x}"


def damaged(lookup, addresses):
    return (
        "Damaged Import Table information. ILT and/or IAT appear to be broken. "
        f"OriginalFirstThunk: {lookup:#x} FirstThunk: {addresses:#x}"
    )


def corrupt(name, offset):
    return (
        f'Corrupt header "{name}" at file offset {offset}. '
        "Exception: 'Data length less than expected header length.'"
    )


def bad_exports(rva):
    return f"Error parsing export directory at RVA: {rva:#x}"


def bad_names(rva):
    return f"RVA AddressOfNames in the export directory points to an invalid address: {rva:x}"


def bad_functions(rva):
    return f"RVA AddressOfFunctions in the export directory points to an invalid address: {rva:x}"


def repeated(name, address):
    return f"Export directory contains more than 10 repeated entries ({name!r}, {address:#x}). Assuming corrupt."


def not_fetched(directory, rva):
    return f'Failed to process directory "IMAGE_DIRECTORY_ENTRY_{directory}": "data at RVA {rva:#x} can\'t be fetched"'


def invalid_address(rva):
    return f"RVA of IMAGE_BOUND_IMPORT_DESCRIPTOR points to an invalid address: {rva:x}"


# Imports and delay imports.


def data_dll(fill, **options):
    """A DLL whose section at `BASE` holds what `fill(section)` puts there."""
    return build([TEXT, (b".rdata", GEN.DATA, fill)], **options)


def descriptor(kind, dll, lookup, addresses):
    if kind == IMPORT:
        return struct.pack("<5I", lookup, 0, 0, dll, addresses)
    return struct.pack("<8I", 1, dll, 0, addresses, lookup, 0, 0, 0)


def tables_dll(kind, tables):
    """A DLL with one descriptor per (lookup table RVA, address table RVA) in `tables`."""

    def fill(section):
        dll = section.put(b"a.dll\0")
        blob = b"".join(descriptor(kind, dll, *rvas) for rvas in tables) + bytes(DESCRIPTOR_SIZE[kind])
        return {kind: (section.put(blob), len(blob))}

    return data_dll(fill)


def thunks_dll(kind, lookup, addresses=None):
    """A DLL with one descriptor. Its lookup table is at `BASE`, and its address table comes next,
    unless `addresses` is None."""

    def fill(section):
        assert GEN.thunk_table(section, True, lookup) == BASE
        iat = 0 if addresses is None else GEN.thunk_table(section, True, addresses)
        blob = descriptor(kind, section.put(b"a.dll\0"), BASE, iat) + bytes(DESCRIPTOR_SIZE[kind])
        return {kind: (section.put(blob), len(blob))}

    return data_dll(fill)


def rva_of(data, kind):
    return struct.unpack_from("<I", data, DIRECTORIES_64 + 8 * kind)[0]


def after_descriptor(data, kind, count=1):
    """The RVA pefile names a descriptor by: that of the next one."""
    return rva_of(data, kind) + count * DESCRIPTOR_SIZE[kind]


each_kind = pytest.mark.parametrize("kind", [IMPORT, DELAY], ids=["import", "delay"])


def test_intact_imports():
    assert assert_same_warnings(import_dll([FIVE])) == []


def test_a_directory_outside_the_file():
    data = import_dll([FIVE])
    for kind in (IMPORT, DELAY):
        data = patched(data, DIRECTORIES_64 + 8 * kind, "I", UNMAPPED)
    assert assert_same_warnings(data) == [bad_directory(IMPORT, UNMAPPED), bad_directory(DELAY, UNMAPPED)]


@pytest.mark.parametrize(
    "kind, name",
    [(IMPORT, "IMAGE_IMPORT_DESCRIPTOR"), (DELAY, "IMAGE_DELAY_IMPORT_DESCRIPTOR")],
    ids=["import", "delay"],
)
@pytest.mark.parametrize("missing", [0, 1])
def test_a_descriptor_cut_by_the_end_of_the_file(kind, name, missing):
    """It would be the zero descriptor that ends the directory."""
    data = data_dll(lambda section: {kind: (section.put(bytes(0x100)), 0x100)})
    offset = len(data) - DESCRIPTOR_SIZE[kind] + missing
    rva = BASE + GEN.FILE_ALIGN - DESCRIPTOR_SIZE[kind] + missing
    data = patched(data, DIRECTORIES_64 + 8 * kind, "I", rva)
    assert assert_same_warnings(data) == ([corrupt(name, offset)] if missing else [])


@each_kind
def test_empty_tables(kind):
    assert assert_same_warnings(thunks_dll(kind, [], [])) == [damaged(BASE, BASE + 8)]
    assert assert_same_warnings(thunks_dll(kind, [], [FIVE])) == []
    assert assert_same_warnings(thunks_dll(kind, [FIVE], [])) == []


@each_kind
def test_tables_outside_the_file(kind):
    assert assert_same_warnings(tables_dll(kind, [(UNMAPPED, UNMAPPED + 8)])) == [
        bad_table(UNMAPPED),
        bad_table(UNMAPPED + 8),
        damaged(UNMAPPED, UNMAPPED + 8),
    ]


@each_kind
def test_a_hint_outside_the_file(kind):
    data = thunks_dll(kind, [UNMAPPED])
    assert assert_same_warnings(data) == [bad_import(kind, after_descriptor(data, kind), INVALID_ENTRIES)]


@pytest.mark.parametrize("count", [1001, 1002])
def test_many_invalid_names(count):
    data = import_dll([*invalid(count), NAMES], INVALID)
    expected = [bad_import(kind, after_descriptor(data, kind), INVALID_NAMES) for kind in (IMPORT, DELAY)]
    assert assert_same_warnings(data) == (expected if count > 1001 else [])


@each_kind
def test_a_thunk_that_points_into_its_own_table(kind):
    assert assert_same_warnings(thunks_dll(kind, [FIVE, BASE + 8])) == [overlap(BASE + 8)]
    assert assert_same_warnings(thunks_dll(kind, [FIVE, BASE + 16])) == []


FLAG = 0x80000000  # the top half of an ordinal's thunk, and an RVA outside the file


def test_an_import_table_that_reaches_the_next_descriptor():
    """The table is made of its own descriptor's last 16 bytes, from TimeDateStamp on."""

    def fill(section):
        dll = section.put(b"a.dll\0")
        at = section.put(bytes(4)) + 4
        blob = struct.pack("<5I", at + 4, 5, FLAG, dll, FLAG)
        assert section.put(blob + bytes(20)) == at
        return {IMPORT: (at, 40)}

    assert assert_same_warnings(data_dll(fill)) == [OUT_OF_BOUNDS, bad_table(FLAG)]


@pytest.mark.parametrize("last", [(0, 0), (5, FLAG)], ids=["with an end", "without an end"])
def test_a_delay_import_table_that_reaches_the_next_descriptor(last):
    """The table is made of its own descriptor's last 16 bytes, from pINT on."""

    def fill(section):
        dll = section.put(b"a.dll\0")
        at = section.put(bytes(8), 8) + 8
        blob = struct.pack("<8I", 1, dll, 0, FLAG, at + 16, FLAG, *last)
        assert section.put(blob + bytes(32)) == at
        return {DELAY: (at, 64)}

    expected = [bad_table(FLAG)] if last == (0, 0) else [OUT_OF_BOUNDS, bad_table(FLAG)]
    assert assert_same_warnings(data_dll(fill)) == expected


@pytest.mark.parametrize(
    "lookup, addresses, expected",
    [
        (8191, None, {IMPORT: [], DELAY: []}),
        (8192, None, {IMPORT: [], DELAY: [too_many_symbols(8193)]}),
        (8193, None, {IMPORT: [excessive(8193)], DELAY: [excessive(8193), too_many_symbols(8193)]}),
        (4095, 4095, {IMPORT: [], DELAY: []}),
        (4096, 4096, {IMPORT: [excessive(8193)], DELAY: [excessive(8193), too_many_symbols(8193)]}),
    ],
)
@each_kind
def test_the_limit_on_imports(kind, lookup, addresses, expected):
    """The end of a table counts as an entry."""
    data = thunks_dll(kind, [FIVE] * lookup, None if addresses is None else [FIVE] * addresses)
    assert assert_same_warnings(data) == expected[kind]


@pytest.mark.parametrize("count", [6, 7])
@each_kind
def test_descriptors_without_imports(kind, count):
    data = tables_dll(kind, [(0, 0)] * count)
    expected = [damaged(0, 0)] * count
    if count > 6:
        expected.append(too_many_errors(kind, after_descriptor(data, kind, count)))
    assert assert_same_warnings(data) == expected


def test_an_old_delay_descriptor_is_named_by_rvas():
    def fill(section):
        base = GEN.IMAGE_BASE_32
        # The address table is at RVA 0x10, where the DOS header has a zero.
        blob = struct.pack("<8I", 0, base + section.put(b"a.dll\0"), 0, base + 0x10, base, 0, 0, 0)
        return {DELAY: (section.put(blob + bytes(32)), 64)}

    assert assert_same_warnings(data_dll(fill, machine=GEN.I386, wide=False)) == [damaged(0, 0x10)]


BOTH = [b"LoadLibraryA", b"GetProcAddress"]


@pytest.mark.parametrize(
    "names, others, expected",
    [
        (BOTH, 0, [PACKED]),
        (BOTH, 17, [PACKED]),
        (BOTH, 18, []),
        (BOTH[:1], 0, []),
        (BOTH[:1] * 2, 0, [PACKED]),
        ([*BOTH, b"LoadLibraryExW"], 0, []),
        ([b"loadlibrary", b"GetProcAddress"], 0, []),
        ([b"LoadLibrary", b"GetProcAddressForCaller"], 0, [PACKED]),
    ],
)
def test_the_imports_of_a_packed_file(names, others, expected):
    def fill(section):
        tables = [(b"KERNEL32.dll", GEN.hint_names(section, names))]
        tables.append((b"OLEAUT32.dll", [ORDINAL | i for i in range(1, others + 1)]))
        # Only the import directory counts.
        delayed = [(b"KERNEL32.dll", GEN.hint_names(section, BOTH))]
        return {
            IMPORT: GEN.import_directory(section, True, tables if others else tables[:1]),
            DELAY: GEN.delay_directory(section, delayed),
        }

    assert assert_same_warnings(data_dll(fill)) == expected


# Exports.


def field(data, name):
    """The export directory's AddressOfFunctions, AddressOfNames or AddressOfNameOrdinals."""
    index = ["functions", "names", "ordinals"].index(name)
    return struct.unpack_from("<I", data, DIRECTORY - TO_FILE + 28 + 4 * index)[0]


def cut_section(data, end):
    """The RVAs of .rdata end at `end`. Its raw size is not trusted, because the file is shorter."""
    header = SECTION_TABLE_64 + 40
    data = patched(data, header + 8, "I", end - DIRECTORY)
    return patched(data, header + 16, "I", 0x10000)


BAD_NAME = with_names(b"Alpha", b"Be ta", b"Gam ma")
FIVE_UNMAPPED = with_names(*[UNMAPPED] * 5, b"Gamma")
SHORT_NAME_TABLE = patched(
    export_dll([(b"Alpha", 0)], functions(1), names=HEADER_END - 4, name_count=3),
    HEADER_END - 4,
    "I",
    DIRECTORY + 44,
)
ORDINALS_CUT = cut_section(VALID, field(VALID, "ordinals") + 2)
FUNCTIONS_LAST = export_dll([(b"Alpha", 0), (b"Beta", 1)], functions(2), functions=DIRECTORY + 0x100)
FUNCTIONS_LAST = patched(FUNCTIONS_LAST, DIRECTORY + 0x100 - TO_FILE, "2I", FUNCTION, FUNCTION + 4)
FUNCTIONS_CUT = cut_section(FUNCTIONS_LAST, DIRECTORY + 0x104)

EXPORTS = {
    "none": (VALID, []),
    "directory outside the file": (patched(VALID, DIRECTORIES_64, "I", UNMAPPED), [bad_exports(UNMAPPED)]),
    "directory cut by a byte": (
        VALID[: DIRECTORY - TO_FILE + 39],
        [RAW_SIZE.format(1), corrupt("IMAGE_EXPORT_DIRECTORY", DIRECTORY - TO_FILE)],
    ),
    "name table outside the file": (export_dll([], functions(1), names=UNMAPPED), [bad_exports(DIRECTORY)]),
    "ordinal table outside the file": (export_dll([], functions(1), ordinals=UNMAPPED), [bad_exports(DIRECTORY)]),
    "function table outside the file": (export_dll([], functions(1), functions=UNMAPPED), [bad_exports(DIRECTORY)]),
    "all tables outside the file": (
        export_dll([], functions(1), names=UNMAPPED, ordinals=UNMAPPED, functions=UNMAPPED),
        [bad_exports(DIRECTORY)],
    ),
    "bad name": (BAD_NAME, [bad_names(field(BAD_NAME, "names"))]),
    "four names outside the file": (with_names(*[UNMAPPED] * 4, b"Gamma"), []),
    "five names outside the file": (FIVE_UNMAPPED, [bad_names(field(FIVE_UNMAPPED, "names"))]),
    "name table cut by the end of the headers": (SHORT_NAME_TABLE, [bad_names(HEADER_END - 4)]),
    "ordinal past the functions": (export_dll([(b"Alpha", 9)], functions(1)), []),
    "entry in the ordinal table outside its section": (
        ORDINALS_CUT,
        [RAW_SIZE.format(1), not_fetched("EXPORT", field(VALID, "ordinals") + 2)],
    ),
    "entry in the function table outside its section": (
        FUNCTIONS_CUT,
        [RAW_SIZE.format(1), not_fetched("EXPORT", DIRECTORY + 0x104)],
    ),
    "nine functions past the headers": (functions_in_headers(9), []),
    "ten functions past the headers": (functions_in_headers(10), [bad_functions(HEADER_END - 8)]),
    "one name 10 times": (export_dll([(b"Same", 0)] * 10, functions(1)), []),
    "one name 11 times at a low address": (export_dll([(b"Same", 0)] * 11, [1]), [repeated(b"Same", 1)]),
    **{
        f"{name[:20]} 11 times": (export_dll([(name, 0)] * 11, functions(1)), [repeated(name[:0x200], FUNCTION)])
        # pefile reports no more than 512 bytes of a name.
        for name in [b"Same", b"", b"it's", b'"it"', b'"it\'s"', b"a\\b", b"?f@@YAXPEAD@Z", b"A" * 0x201]
    },
}


@pytest.mark.parametrize("data, expected", EXPORTS.values(), ids=EXPORTS)
def test_exports(data, expected):
    assert assert_same_warnings(data) == expected
    assert without_byte_counts(pefile.PE(data=data).get_warnings()) == expected


# README: peoxide does not stop at pefile's limits on exports, so it does not report them. What it
# finds past the place where pefile stopped is not in pefile's list, so not in its own either.


def numbered(count, *more):
    """That many names of one function, then the names in `more`."""
    return export_dll([(name, 0) for name in [*(b"N%d" % i for i in range(count)), *more]], functions(1))


def functions_after_names(count):
    """That many names of one function, one of another, and ten functions past the headers."""
    start = HEADER_END - 8
    names = [(b"N%d" % i, 0) for i in range(count)] + [(b"Last", 1)]
    data = export_dll(names, [], functions=start, function_count=12)
    return patched(data, start, "2I", FUNCTION, FUNCTION + 4)


def functions_before_the_end(count):
    """`count` times one function at the end of the headers, and ten functions past them."""
    start = HEADER_END - 4 * count
    data = export_dll([], [], functions=start, function_count=count + 10)
    return patched(data, start, f"{count}I", *[FUNCTION] * count)


LONG = [b"A" * 0x200 + b"%02d" % i for i in range(12)]
CUT_TO_ONE = repeated(b"A" * 0x200, FUNCTION)
LIMITS = {
    "8,192 names": (numbered(8192, b"Be ta"), 1, 1),
    "8,193 names": (numbered(8193), [SYMBOL_LIMIT], []),
    "bad name after 8,193 names": (numbered(8193, b"Be ta"), [SYMBOL_LIMIT], []),
    "one name 11 times after 8,193 names": (numbered(8193, *[b"Same"] * 11), [SYMBOL_LIMIT], []),
    "functions past the headers after 8,193 names": (functions_after_names(8192), 2, [bad_functions(HEADER_END - 8)]),
    "120 ordinals of one function": (export_dll([], [FUNCTION] * 120), [], []),
    "121 ordinals of one function": (export_dll([], [FUNCTION] * 121), [ONE_FUNCTION_LIMIT], []),
    "8,192 functions": (export_dll([], functions(8192)), [], []),
    "8,193 functions": (export_dll([], functions(8193)), [ORDINAL_LIMIT], []),
    "functions past the headers after 120 of one": (
        functions_before_the_end(120),
        [bad_functions(HEADER_END - 480)],
        [bad_functions(HEADER_END - 480)],
    ),
    "functions past the headers after 121 of one": (functions_before_the_end(121), [ONE_FUNCTION_LIMIT], []),
    "long names cut to one": (with_names(*LONG), [], []),
    "long names of one function cut to one": (
        export_dll([(name, 0) for name in LONG], functions(1)),
        [CUT_TO_ONE],
        [],
    ),
    "bad name after long names cut to one": (
        export_dll([(name, 0) for name in [*LONG, b"Be ta"]], functions(1)),
        [CUT_TO_ONE],
        [],
    ),
}


@pytest.mark.parametrize("data, theirs, ours", LIMITS.values(), ids=LIMITS)
def test_limits_that_only_pefile_has(data, theirs, ours):
    """A number stands for that many warnings."""
    for warnings, expected in [
        (without_byte_counts(pefile.PE(data=data).get_warnings()), theirs),
        (assert_same_warnings(data), ours),
    ]:
        assert (len(warnings) if isinstance(expected, int) else warnings) == expected


# Bound imports.


def bound_dll(blob, at=GEN.BOUND_OFFSET):
    return build([TEXT], bound=(blob, at))


SIZE = len(bound_dll(bytes(8)))


def bound_at_end(blob):
    """The directory is the last `len(blob)` bytes of the file."""
    return bound_dll(bytes(8), SIZE - len(blob))[: SIZE - len(blob)] + blob


ENTRY = struct.pack("<I2H", 0x41, 0, 0)  # its own first bytes, "A", are its name
WITH_REFS = struct.pack("<I2H", 0x41, 0, 9)
VALID_BOUND = bound_dll(GEN.bound_imports(GEN.VALID_BOUND))
BOUND = {
    "none": (VALID_BOUND, []),
    "directory outside the file": (
        bound_dll(ENTRY, UNMAPPED),
        [corrupt("IMAGE_BOUND_IMPORT_DESCRIPTOR", UNMAPPED), CANNOT_PARSE_BOUND],
    ),
    "descriptor cut by a byte": (
        bound_at_end(ENTRY[:7]),
        [corrupt("IMAGE_BOUND_IMPORT_DESCRIPTOR", SIZE - 7), CANNOT_PARSE_BOUND],
    ),
    "end cut by a byte": (
        bound_at_end(bytes(7)),
        [corrupt("IMAGE_BOUND_IMPORT_DESCRIPTOR", SIZE - 7), CANNOT_PARSE_BOUND],
    ),
    "end at the end of the file": (bound_at_end(bytes(8)), []),
    "descriptor at the end of the file": (bound_at_end(ENTRY), [not_fetched("BOUND_IMPORT", SIZE)]),
    "no section after the directory": (
        patched(VALID_BOUND, NUMBER_OF_SECTIONS, "H", 0),
        [
            "AddressOfEntryPoint lies outside the sections' boundaries. AddressOfEntryPoint: 0x1000",
            invalid_address(GEN.BOUND_OFFSET + 8),
        ],
    ),
    # These end the directory too, but pefile says nothing about them.
    "bad name": (bound_dll(GEN.bound_imports([(1, b"bad\x01.dll", [])])), []),
    "name of 257 bytes": (bound_dll(GEN.bound_imports([(1, b"a" * 257, [])])), []),
}


@pytest.mark.parametrize("data, expected", BOUND.values(), ids=BOUND)
def test_bound_imports(data, expected):
    assert assert_same_warnings(data) == expected


@pytest.mark.parametrize("left, failed", [(24, False), (23, True)])
def test_a_forwarder_ref_cut_by_the_end_of_the_file(left, failed):
    """The section after the refs starts past the end, so the refs seem to have room."""
    data = bound_dll(WITH_REFS + ENTRY * 2)[: GEN.BOUND_OFFSET + left]
    second = GEN.BOUND_OFFSET + (16 if failed else 24)
    assert assert_same_warnings(data)[-2:] == [corrupt("IMAGE_BOUND_FORWARDER_REF", second), REF_FAILED]


def test_what_stops_at_the_copy_limit_is_not_reported():
    """README: names that overlap are copied up to the file's size in all. pefile copies them all,
    and then finds the end of the file."""
    count = 1000
    name = b"a" * 252 + b".dll\0"
    text_at = 8 * (count + 1)
    refs = b"".join(struct.pack("<I2H", i + 1, text_at, 0) for i in range(count))
    blob = struct.pack("<I2H", 1, text_at + 252, count) + refs + name
    blob += struct.pack("<I2H", 1, text_at, 0) * 3

    def fill(section):
        return {GEN.DIR_BOUND: (section.offset(section.put(blob)), len(blob))}

    data = build([TEXT, (b".data", GEN.DATA, fill)])
    assert without_byte_counts(peoxide.PE(data=data).get_warnings()) == []


# All of them together.


def everything():
    """Each directory has a fault, and so have the ones pefile reads between them."""

    def fill(section):
        broken = (b"broken.dll", [UNMAPPED])
        packed = (b"KERNEL32.dll", GEN.hint_names(section, BOTH))
        between = (GEN.DIR_RESOURCE, GEN.DIR_DEBUG, GEN.DIR_RELOC, GEN.DIR_TLS, GEN.DIR_LOAD_CONFIG)
        return {
            IMPORT: GEN.import_directory(section, True, [broken, packed]),
            DELAY: GEN.delay_directory(section, [broken]),
            GEN.DIR_EXPORT: GEN.exports(section, b"a.dll", [FUNCTION], [(b"Be ta", 0)]),
            **{kind: (UNMAPPED, 0x40) for kind in between},
        }

    return data_dll(fill, bound=(ENTRY, UNMAPPED))


def with_rich_header(data):
    """`data` with its NT headers moved to 0x100, and a damaged Rich header before them."""
    end = SECTION_TABLE_64 + 2 * 40
    out = bytearray(data)
    out[0x40:0x300] = bytes(0x2C0)
    out[0x100 : 0x100 + end - 0x40] = data[0x40:end]
    out[0x80:0x88] = rich()
    struct.pack_into("<I", out, 0x3C, 0x100)
    return bytes(out)


def test_order_across_directories():
    data = with_rich_header(everything())
    warnings = assert_same_warnings(data)
    starts = [
        "Error parsing the import directory. Invalid Import data",
        PACKED,
        "RVA AddressOfNames",
        "Invalid resources directory. Can't read",
        "Error parsing the Delay import directory. Invalid import data",
        'Corrupt header "IMAGE_BOUND_IMPORT_DESCRIPTOR"',
        CANNOT_PARSE_BOUND,
        RICH,
    ]
    assert len(warnings) == len(starts)
    assert all(warning.startswith(start) for warning, start in zip(warnings, starts))
    # pefile has others in between, about the directories that are not covered yet.
    theirs = without_byte_counts(pefile.PE(data=data).get_warnings())
    places = [theirs.index(warning) for warning in warnings]
    assert places == sorted(places)
    assert places[4] > places[3] + 1


def test_a_file_with_few_directories():
    """pefile stops at the first directory that is not there, in its own order."""
    counts = [
        len(assert_same_warnings(patched(everything(), DIRECTORIES_64 - 4, "I", count))) for count in range(17)
    ]
    assert counts == [0] * 2 + [3] + [4] * 11 + [7] * 3


def test_a_crafted_file_does_not_make_a_huge_list():
    """The import limit bounds the descriptors read, and so the list."""
    count = 20000

    def fill(section):
        dll = section.put(b"a.dll\0")
        # Every table ends after one import, at a thunk that points back into it.
        table = section.put(struct.pack("<2Q", FIVE, BASE + 8), 8)
        assert table == BASE + 8
        blob = descriptor(IMPORT, dll, table, table) * count
        return {IMPORT: (section.put(blob), len(blob))}

    data = data_dll(fill)
    began = time.perf_counter()
    warnings = without_byte_counts(peoxide.PE(data=data).get_warnings())
    assert time.perf_counter() - began < 2
    assert 4000 < len(warnings) < 2 * 8193
    assert assert_same_warnings(data) == warnings
