"""Damaged import and delay-import directories must be read as far as pefile reads them."""

import importlib.util
import struct
from pathlib import Path

import pefile
import pytest

import peoxide

ROOT = Path(__file__).resolve().parent.parent


def _load_generator():
    spec = importlib.util.spec_from_file_location("gen_fixtures", ROOT / "scripts" / "gen_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _load_generator()
PAGE = GEN.SECTION_ALIGN
SECTION_TABLE = GEN.E_LFANEW + 24 + 240  # 64-bit files only
KINDS = {"DIRECTORY_ENTRY_IMPORT": GEN.DIR_IMPORT, "DIRECTORY_ENTRY_DELAY_IMPORT": GEN.DIR_DELAY}
NAMES = 0x100000  # the RVA of the last section
UNMAPPED = 0x7FFFFFF0
ORDINAL = 1 << 63
TEXT = (b".text", GEN.CODE, GEN.code)


def build(layout, machine=GEN.AMD64, wide=True, **options):
    return GEN.build(machine, wide, 0x2022, GEN.GUI, layout, **options)


def import_dll(values, names=b""):
    """A DLL whose import and delay-import directories list broken.dll, with the thunks `values`,
    and then ntdll.dll, which is intact. `names` fills the last section, at `NAMES`."""

    def fill(section):
        tables = [(b"broken.dll", values), (b"ntdll.dll", GEN.hint_names(section, [b"Good"]))]
        return {
            GEN.DIR_IMPORT: GEN.import_directory(section, True, tables),
            GEN.DIR_DELAY: GEN.delay_directory(section, tables),
        }

    def fill_names(section):
        section.put(names)
        return {}

    return build([TEXT, (b".rdata", GEN.DATA, fill), (b".names", GEN.DATA, fill_names, NAMES)])


def patched(data, offset, layout, *values):
    out = bytearray(data)
    struct.pack_into("<" + layout, out, offset, *values)
    return bytes(out)


def listing(pe, kind):
    return [
        (d.dll, [(None if i.import_by_ordinal else i.name, i.ordinal, i.hint, i.address) for i in d.imports])
        for d in getattr(pe, kind, [])
    ]


def assert_same_imports(data):
    """What both libraries read, as {DLL: [names or ordinals]} per directory."""
    theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
    for kind in KINDS:
        assert listing(ours, kind) == listing(theirs, kind), kind
    assert ours.get_imphash() == theirs.get_imphash()
    return [{dll: [s[0] or s[1] for s in symbols] for dll, symbols in listing(ours, kind)} for kind in KINDS]


GOOD = {b"ntdll.dll": [b"Good"]}
TWO_NAMES = b"\x07\0Alpha\0\x09\0Beta\0"
LAST_NAME = b"\x09\0Beta\0"


def cut(left):
    """Alpha and Beta end the file, and only `left` bytes of Beta's hint and name are there."""
    data = import_dll([NAMES, NAMES + 8], TWO_NAMES)
    start = len(data) - GEN.align(len(TWO_NAMES), GEN.FILE_ALIGN)
    return data[: start + 8 + left]


@pytest.mark.parametrize("left", range(-8, len(LAST_NAME) + 1))
def test_reads_a_file_cut_inside_a_hint_or_name(left):
    alpha, beta = b"Alpha"[: max(0, left + 6)], b"Beta"[: max(0, left - 2)]
    names = [name for name in (alpha, beta) if name]
    assert assert_same_imports(cut(left)) == [({b"broken.dll": names} if names else {}) | GOOD] * 2


def test_keeps_a_name_whose_hint_is_cut_by_its_section():
    """One byte of the hint is left in the section, and the name starts in the next one."""
    hint = NAMES + PAGE - 1

    def fill(section):
        directories = {}
        tables = [(b"broken.dll", [hint])]
        directories[GEN.DIR_IMPORT] = GEN.import_directory(section, True, tables)
        directories[GEN.DIR_DELAY] = GEN.delay_directory(section, tables)
        return directories

    def put(blob):
        return lambda section: section.put(blob) and {}

    layout = [
        TEXT,
        (b".rdata", GEN.DATA, fill),
        (b".hint", GEN.DATA, put(bytes(PAGE)), NAMES),
        (b".name", GEN.DATA, put(b"\0Alpha\0"), NAMES + PAGE),
    ]
    data = build(layout)
    assert assert_same_imports(data) == [{b"broken.dll": [b"Alpha"]}] * 2
    assert peoxide.PE(data=data).DIRECTORY_ENTRY_IMPORT[0].imports[0].hint is None


def test_drops_a_table_with_a_hint_mapped_nowhere():
    data = import_dll([NAMES, UNMAPPED, NAMES + 8], TWO_NAMES)
    assert assert_same_imports(data) == [GOOD] * 2


INVALID = b"\0\0Alpha\0\0" + b"\0\0\0\0" + b" " * 2000  # Alpha at 0, an empty name at 8


def invalid(count):
    return [NAMES + 12 + i for i in range(count)]


@pytest.mark.parametrize("count, kept", [(1000, True), (1001, True), (1002, False)])
def test_drops_a_table_that_starts_with_over_1001_invalid_names(count, kept):
    data = import_dll([*invalid(count), NAMES], INVALID)
    assert assert_same_imports(data) == [({b"broken.dll": [b"Alpha"]} if kept else {}) | GOOD] * 2


@pytest.mark.parametrize("first", [NAMES, NAMES + 8, ORDINAL | 5, ORDINAL], ids=["name", "empty", "ordinal", "0"])
def test_keeps_a_table_with_many_invalid_names_after_another_entry(first):
    data = import_dll([first, *invalid(1002), NAMES], INVALID)
    assert all(b"broken.dll" in dlls for dlls in assert_same_imports(data))


def test_reads_a_name_past_the_end_of_the_headers():
    """pefile reads a name outside every section from the whole file, not only the headers."""
    data = import_dll([GEN.HEADERS_SIZE - 6])
    data = patched(data, GEN.HEADERS_SIZE - 6, "12s", b"\0\0LongName\0")
    assert assert_same_imports(data) == [{b"broken.dll": [b"LongName"]} | GOOD] * 2


def test_reads_a_dll_name_past_the_end_of_the_headers():
    data = patched(import_dll([ORDINAL | 5]), GEN.HEADERS_SIZE - 4, "12s", b"long.dll\0")
    pe = pefile.PE(data=data)
    for kind, name_field in [(GEN.DIR_IMPORT, 12), (GEN.DIR_DELAY, 4)]:
        directory = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.DATA_DIRECTORY[kind].VirtualAddress)
        data = patched(data, directory + name_field, "I", GEN.HEADERS_SIZE - 4)
    assert assert_same_imports(data) == [{b"long.dll": [5]} | GOOD] * 2


@pytest.mark.parametrize("kind, size", [(GEN.DIR_IMPORT, 20), (GEN.DIR_DELAY, 32)], ids=["import", "delay"])
def test_stops_at_a_descriptor_split_between_two_sections(kind, size):
    """pefile reads a descriptor from one section, so the second is cut short."""
    descriptors = []

    def fill(section):
        for dll in (b"first.dll", b"second.dll"):
            args = (section, True, dll) if kind == GEN.DIR_IMPORT else (section, dll)
            make = GEN.import_descriptor if kind == GEN.DIR_IMPORT else GEN.delay_descriptor
            descriptors.append(make(*args, [ORDINAL | 5]))
        section.put(bytes(PAGE - len(section.data) - size - 12), 1)
        return {kind: (section.put(descriptors[0] + descriptors[1][:12], 1), 3 * size)}

    def fill_rest(section):
        section.put(descriptors[1][12:] + bytes(size))
        return {}

    data = build([TEXT, (b".rdata", GEN.DATA, fill), (b".rest", GEN.DATA, fill_rest)])
    assert {b"first.dll": [5]} in assert_same_imports(data)


def aliased(fill, rest):
    """Three sections in a row that map the same page of the file, then `rest`."""
    nothing = [(b".same", GEN.DATA, lambda section: {}, 2 * PAGE + PAGE * i) for i in (1, 2)]
    data = build(
        [TEXT, (b".same", GEN.DATA, fill, 2 * PAGE), *nothing, (b".rdata", GEN.DATA, rest, 5 * PAGE)]
    )
    header = data[SECTION_TABLE + 40 : SECTION_TABLE + 80]
    raw = struct.unpack_from("<I", header, 20)[0]
    for i in (2, 3):
        data = patched(data, SECTION_TABLE + 40 * i + 8, "4I", PAGE, PAGE * (i + 1), PAGE, raw)
    assert len(data) < 3 * PAGE
    return data


def test_reads_a_thunk_table_longer_than_the_file():
    def fill(section):
        section.put(struct.pack("<Q", ORDINAL | 5) * (PAGE // 8))
        return {}

    def rest(section):
        section.put(bytes(8))
        dll = section.put(b"many.dll\0", 1)
        table = 2 * PAGE
        return {
            GEN.DIR_IMPORT: (section.put(struct.pack("<5I", table, 0, 0, dll, table) + bytes(20)), 40),
            GEN.DIR_DELAY: (section.put(struct.pack("<8I", 1, dll, 0, table, table, 0, 0, 0) + bytes(32)), 64),
        }

    assert assert_same_imports(aliased(fill, rest)) == [{b"many.dll": [5] * (3 * PAGE // 8)}] * 2


def test_reads_a_descriptor_table_longer_than_the_file():
    names, table = 5 * PAGE + 32, 5 * PAGE + 48

    def fill(section):
        section.put(struct.pack("<8I", 1, names, 0, table, table, 0, 0, 0) * (PAGE // 32))
        return {GEN.DIR_DELAY: (2 * PAGE, 3 * PAGE)}

    def rest(section):
        section.put(bytes(32) + b"many.dll".ljust(16, b"\0") + struct.pack("<2Q", ORDINAL | 5, 0))
        return {}

    data = aliased(fill, rest)
    assert_same_imports(data)
    assert len(peoxide.PE(data=data).DIRECTORY_ENTRY_DELAY_IMPORT) == 3 * PAGE // 32


def va_delay_dll(values, iat_values, base, wide=False):
    """An x86 DLL with one old delay descriptor, whose tables hold VAs. `values` are RVAs, or
    None for the RVA of a readable name."""

    def fill(section):
        (name,) = GEN.hint_names(section, [b"Alpha"])

        def table(rvas):
            return GEN.thunk_table(section, wide, [base + (name if rva is None else rva) for rva in rvas])

        ilt, iat = table(values), table(iat_values)
        dll = section.put(b"old.dll\0", 1)
        # A descriptor's fields are 32-bit, so above 4 GiB they can only be RVAs.
        shift = 0 if wide else base
        descriptor = struct.pack("<8I", 0, dll + shift, 0, iat + shift, ilt + shift, 0, 0, 0)
        return {GEN.DIR_DELAY: (section.put(descriptor + bytes(32)), 64)}

    return build([TEXT, (b".rdata", GEN.DATA, fill)], GEN.I386, wide, image_base=base)


ALPHA = {b"old.dll": [b"Alpha"]}


@pytest.mark.parametrize(
    "values, iat_values, expected",
    [([None], [None], ALPHA), ([None, 0], [None], {}), ([0], [None], {}), ([], [None, 0], {}), ([], [None], ALPHA)],
    ids=["no base", "after a name", "alone", "in the address table", "empty lookup table"],
)
def test_a_va_equal_to_the_image_base_drops_the_table(values, iat_values, expected):
    """It becomes RVA 0, which is an unreadable entry and not the end of the table."""
    data = va_delay_dll(values, iat_values, GEN.IMAGE_BASE_32)
    assert assert_same_imports(data) == [{}, expected]


def test_reads_vas_in_the_top_half_of_the_address_space():
    data = va_delay_dll([None], [None], 1 << 63, wide=True)
    assert assert_same_imports(data) == [{}, ALPHA]
