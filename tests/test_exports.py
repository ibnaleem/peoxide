"""Damaged export directories must be read as far as pefile reads them."""

import importlib.util
import struct
import time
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
OPTIONAL_HEADER = GEN.E_LFANEW + 24
DIRECTORY_COUNT, DIRECTORIES = OPTIONAL_HEADER + 108, OPTIONAL_HEADER + 112
DIRECTORY = GEN.TEXT_RVA + GEN.SECTION_ALIGN
TO_FILE = DIRECTORY - GEN.HEADERS_SIZE - GEN.FILE_ALIGN  # an .rdata RVA minus its file offset
FIELDS = "unused time version dll base function_count name_count functions names ordinals".split()
FUNCTION = GEN.TEXT_RVA
UNMAPPED = 0x7FFFFFFF


def export_dll(names, functions, /, size=None, **fields):
    """A DLL whose .rdata starts with an export directory. `names` holds (name, function index)
    pairs, each name bytes or an RVA. `size` and `fields` override what the directory says."""

    def fill(section):
        directory = section.put(bytes(40))
        assert directory == DIRECTORY
        table = section.put(struct.pack(f"<{len(functions)}I", *functions))
        rvas = [n if isinstance(n, int) else section.put(n + b"\0", 1) for n, _ in names]
        name_table = section.put(struct.pack(f"<{len(names)}I", *rvas))
        ordinals = section.put(struct.pack(f"<{len(names)}H", *(index for _, index in names)))
        values = [0, 0, 0, 0, 1, len(functions), len(names), table, name_table, ordinals]
        values = {**dict(zip(FIELDS, values)), **fields}
        section.data[:40] = struct.pack("<10I", *values.values())
        return {GEN.DIR_EXPORT: (directory, size or 40)}

    layout = [(b".text", GEN.CODE, GEN.code), (b".rdata", GEN.DATA, fill)]
    return GEN.build(GEN.AMD64, True, 0x2022, GEN.GUI, layout)


def patched(data, offset, layout, *values):
    out = bytearray(data)
    struct.pack_into("<" + layout, out, offset, *values)
    return bytes(out)


def exports(pe):
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    return [(s.name, s.ordinal, s.address, s.forwarder) for s in (directory.symbols if directory else [])]


def assert_same_exports(data):
    theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
    assert exports(ours) == exports(theirs)
    assert ours.get_exphash() == theirs.get_exphash()
    return exports(ours)


def functions(count):
    return [FUNCTION + 4 * i for i in range(count)]


def with_names(*names):
    """One function per name, in order."""
    return export_dll([(name, i) for i, name in enumerate(names)], functions(len(names)))


VALID = with_names(b"Alpha", b"Beta", b"Gamma")
NO_SECTIONS = patched(
    pefile.PE(data=VALID).get_memory_mapped_image(), OPTIONAL_HEADER + 0xF0, "40s", b""
)

NAMES = {
    "with a space": with_names(b"Alpha", b"Be ta", b"Gamma"),
    "with a high byte": with_names(b"Alpha", b"Bet\xe9", b"Gamma"),
    "that is empty": with_names(b"", b"Beta"),
    "at RVA 0": with_names(b"Alpha", 0, b"Gamma"),
    "outside the file": with_names(b"Alpha", UNMAPPED, b"Gamma"),
    "outside the file four times": with_names(*[UNMAPPED] * 4, b"Gamma"),
    "outside the file five times": with_names(*[UNMAPPED] * 5, b"Gamma"),
    "with a bad byte after pefile's length limit": with_names(b"A" * 0x200 + b" ", b"Beta"),
}

ONE_NAME_TWICE = [(b"Same", 0), (b"Other", 1)]
REPEATS = {
    "10 times": export_dll([(b"Same", 0)] * 10 + [(b"Zeta", 1)], functions(2)),
    "11 times": export_dll([(b"Same", 0)] * 11 + [(b"Zeta", 1)], functions(2)),
    "11 times between others": export_dll(ONE_NAME_TWICE * 11 + [(b"Zeta", 2)], functions(3)),
    "11 times through several ordinals": export_dll(
        [(b"Same", i) for i in range(12)] + [(b"Zeta", 12)], [FUNCTION] * 12 + [FUNCTION + 4]
    ),
    "11 times for different functions": export_dll(
        [(b"Same", i) for i in range(12)] + [(b"Zeta", 12)], functions(13)
    ),
}

HEADER_END = len(pefile.PE(data=VALID).header)


def functions_in_headers(missing):
    """The function table is the last two dwords of the headers, and the count claims more."""
    data = export_dll([], [], functions=HEADER_END - 8, function_count=2 + missing)
    return patched(data, HEADER_END - 8, "2I", FUNCTION, FUNCTION + 4)


TABLES = {
    "no sections": NO_SECTIONS,
    "a directory outside the file": patched(VALID, DIRECTORIES, "I", UNMAPPED),
    "a directory cut off by the end of the file": VALID[: DIRECTORY - TO_FILE + 39],
    "a directory at RVA 0": patched(VALID, DIRECTORIES, "I", 0),
    "one data directory": patched(VALID, DIRECTORY_COUNT, "I", 1),
    "two data directories": patched(VALID, DIRECTORY_COUNT, "I", 2),
    "a name table outside the file": export_dll([(b"Alpha", 0)], functions(1), names=UNMAPPED),
    "an unused name table outside the file": export_dll([], functions(1), names=UNMAPPED),
    "an ordinal table outside the file": export_dll([(b"Alpha", 0)], functions(1), ordinals=UNMAPPED),
    "a function table outside the file": export_dll([(b"Alpha", 0)], functions(1), functions=UNMAPPED),
    "an ordinal past the functions": export_dll([(b"Alpha", 0), (b"Beta", 9)], functions(2)),
    "an ordinal past the functions after a bad name": export_dll(
        [(b"Alpha", 0), (b"Be ta", 1), (b"Gamma", 9)], functions(2)
    ),
    "a zero function": export_dll([(b"Alpha", 0), (b"Beta", 1)], [0, FUNCTION, 0]),
    "a name count past the section": export_dll([(b"Alpha", 0)], functions(1), name_count=0x7FFFFFFF),
    "a name count of 2**32 - 1": export_dll([(b"Alpha", 0)], functions(1), name_count=0xFFFFFFFF),
    "a function count past the section": export_dll([(b"Alpha", 0)], functions(1), function_count=0xFFFFFFFF),
    "nine functions past the headers": functions_in_headers(9),
    "ten functions past the headers": functions_in_headers(10),
    "forwarders": export_dll([(b"Alpha", 0)], [DIRECTORY + 12, DIRECTORY + 36, FUNCTION], size=0x100),
    "forwarders outside the file": export_dll(
        [(b"Alpha", 0), (b"Beta", 1)], [UNMAPPED - 1, FUNCTION, UNMAPPED - 2], size=UNMAPPED
    ),
}


@pytest.mark.parametrize("data", NAMES.values(), ids=NAMES)
def test_reads_a_name_like_pefile(data):
    theirs, ours = exports(pefile.PE(data=data)), exports(peoxide.PE(data=data))
    # README: peoxide does not cut a name at pefile's length limit.
    assert [(n and n[: pefile.MAX_SYMBOL_NAME_LENGTH], *rest) for n, *rest in ours] == theirs


def test_accepts_the_same_name_bytes_as_pefile():
    for byte in range(1, 256):
        assert_same_exports(with_names(b"Alpha", b"B" + bytes([byte]), b"Gamma"))


@pytest.mark.parametrize("data", REPEATS.values(), ids=REPEATS)
def test_stops_at_a_repeated_name_like_pefile(data):
    assert assert_same_exports(data)


@pytest.mark.parametrize("data", TABLES.values(), ids=TABLES)
def test_reads_damaged_tables_like_pefile(data):
    assert_same_exports(data)


def test_reads_exports_without_sections():
    """With no section to map it, pefile takes the export directory's RVA as a file offset."""
    assert peoxide.PE(data=NO_SECTIONS).sections == []
    assert [name for name, *_ in assert_same_exports(NO_SECTIONS)] == [b"Alpha", b"Beta", b"Gamma"]


def test_long_names_that_share_a_start_are_not_repeats():
    """pefile cuts these to one name and stops at the eleventh. README: peoxide keeps them."""
    names = [b"A" * pefile.MAX_SYMBOL_NAME_LENGTH + b"%02d" % i for i in range(12)]
    data = export_dll([(name, 0) for name in names], functions(1))
    assert len(exports(pefile.PE(data=data))) == 10
    assert [name for name, *_ in exports(peoxide.PE(data=data))] == names


def test_keeps_a_long_forwarder_whose_name_is_refused():
    """The name table and the ordinal-only pass both reach the function, but it is one export."""
    text = b"F" * 0x2000
    start = DIRECTORY + 40 + 4 + len(b"Bad Name\0")
    data = export_dll([(b"Bad Name\0" + text, 0)], [start], size=0x4000)
    assert assert_same_exports(data) == [(None, 1, start, text)]


def test_keeps_the_exports_pefile_stops_within():
    """pefile stops at a repeated function before it sees that the table runs off the headers."""
    count = 130
    table = HEADER_END - 4 * count
    data = export_dll([], [], functions=table, function_count=count + 10)
    data = patched(data, table, f"{count}I", *[FUNCTION] * count)
    assert len(exports(pefile.PE(data=data))) == 120
    assert len(exports(peoxide.PE(data=data))) == count


def test_keeps_more_than_120_ordinals_of_one_function():
    """README: pefile stops at the 121st. Real DLLs such as mfc100.dll share one that often."""
    data = export_dll([], [FUNCTION] * 200)
    assert len(exports(pefile.PE(data=data))) == 120
    assert len(exports(peoxide.PE(data=data))) == 200


@pytest.mark.parametrize("forwarded", [False, True], ids=["names", "forwarders"])
def test_entries_sharing_one_long_string_stay_small(forwarded):
    """Copied whole, the string would take 60,000 entries x 1 MB."""
    text, count = b"A" * 1_000_000, 60_000
    start = DIRECTORY + 40 + 4 * count
    if forwarded:
        data = export_dll([(text, 0)], [start + i for i in range(count)], size=UNMAPPED)
    else:
        names = [(text, 0)] + [(start + i, i) for i in range(1, count)]
        data = export_dll(names, functions(count))
    began = time.perf_counter()
    symbols = exports(peoxide.PE(data=data))
    assert time.perf_counter() - began < 5
    assert sum(len(name or b"") + len(forwarder or b"") for name, _, _, forwarder in symbols) < 20_000_000
