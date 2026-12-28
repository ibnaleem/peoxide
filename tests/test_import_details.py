"""What pefile tells about an import besides its name: its structures, offsets and bound address."""

import struct

import pefile
import pytest
from test_imports import GEN, KINDS, PAGE, TEXT, aliased, build, patched, va_delay_dll
from test_parity_walk import WALK
from test_structures import check

import peoxide

# An address in another module, as a bound import table holds.
LOADED = {True: 0x7FF812340000, False: 0x77001000}


def assert_same_details(data):
    """Compares everything in both import directories, and returns peoxide's imports in each."""
    walk = WALK.walk_bytes(data)
    assert not [gap for gap in walk.gaps if gap[0] == "refused" or "_IMPORT" in gap[1]]
    check([pair for pair in walk.visited.values() if isinstance(pair[0], pefile.Structure)])
    ours = peoxide.PE(data=data)
    return [[i for dll in getattr(ours, kind) for i in dll.imports] for kind in KINDS]


def bound_dll(wide, values, iat_values):
    """Imports with separate lookup and address tables. Both arguments make a table's thunks from
    the RVAs of two names. A 64-bit file has the same delay imports."""

    def fill(section):
        names = GEN.hint_names(section, [b"Alpha", b"Beta"])
        tables = [(b"bound.dll", values(names), iat_values(names))]
        directories = {GEN.DIR_IMPORT: GEN.import_directory(section, wide, tables)}
        if wide:
            directories[GEN.DIR_DELAY] = GEN.delay_directory(section, tables)
        return directories

    return build([TEXT, (b".rdata", GEN.DATA, fill)], GEN.AMD64 if wide else GEN.I386, wide)


@pytest.mark.parametrize("wide", [True, False], ids=["64-bit", "32-bit"])
@pytest.mark.parametrize(
    "addresses, bound",
    [
        ([0, 8, 16], [0, 8, 16]),
        ([0], [0, None, None]),
        ([0, 8, 16, 24, 32], [0, 8, 16]),
        ([], [None, None, None]),
    ],
    ids=["every", "a shorter table", "a longer table", "an empty table"],
)
def test_bound_imports(wide, addresses, bound):
    base = LOADED[wide]
    ordinal = 1 << (63 if wide else 31) | 5
    data = bound_dll(
        wide, lambda names: [names[0], ordinal, names[1]], lambda names: [base + a for a in addresses]
    )
    for imports in assert_same_details(data)[: 2 if wide else 1]:
        assert [i.bound for i in imports] == [a if a is None else base + a for a in bound]
        assert [i.struct_iat and i.struct_iat.AddressOfData for i in imports] == [i.bound for i in imports]


@pytest.mark.parametrize("wide", [True, False], ids=["64-bit", "32-bit"])
@pytest.mark.parametrize(
    "values, iat_values",
    [
        (lambda n: n, lambda n, loaded: n),
        (lambda n: n, lambda n, loaded: n[::-1]),
        # Too far apart in a 32-bit file, where pefile drops the table.
        (lambda n: n, lambda n, loaded: [n[0], loaded]),
        (lambda n: n, lambda n, loaded: [GEN.SELF]),
        (lambda n: n, lambda n, loaded: [1 << 31 | 7, 1 << 31 | 8]),
        (lambda n: [], lambda n, loaded: n),
        (lambda n: [GEN.SELF], lambda n, loaded: n),
    ],
    ids=[
        "equal",
        "swapped",
        "partly bound",
        "overlapping addresses",
        "ordinals",
        "no lookup table",
        "overlapping lookup table",
    ],
)
def test_tables_that_differ(wide, values, iat_values):
    data = bound_dll(wide, values, lambda names: iat_values(names, LOADED[wide]))
    assert assert_same_details(data)[0]


def test_an_import_after_a_skipped_one_keeps_its_own_thunk():
    """The second entry is ordinal 0, which pefile leaves out."""

    def values(names):
        return [names[0], 1 << 63, names[1]]

    data = bound_dll(True, values, lambda names: [LOADED[True] + 8 * i for i in range(3)])
    for imports in assert_same_details(data):
        first, last = imports
        assert last.thunk_rva - first.thunk_rva == 16
        assert last.bound == LOADED[True] + 16


@pytest.mark.parametrize("iat", [[None], [0x10], [0], [], [None, 0x20]])
def test_old_delay_imports_hold_rvas_where_the_file_has_vas(iat):
    data = va_delay_dll([None], iat, GEN.IMAGE_BASE_32)
    (imported,) = assert_same_details(data)[1]
    assert imported.struct_table.AddressOfData == imported.hint_name_table_rva < GEN.IMAGE_BASE_32
    assert imported.bound == (iat[0] if iat else None)


def test_an_address_that_becomes_zero_is_not_an_all_zero_structure():
    """The file holds ImageBase there, and pefile looks for zeros before it takes that away."""
    (imported,) = assert_same_details(va_delay_dll([None], [0], GEN.IMAGE_BASE_32))[1]
    assert imported.struct_iat.AddressOfData == 0
    assert not imported.struct_iat.all_zeroes()


def test_the_module_handle_of_an_old_delay_descriptor():
    """pefile sets `phmod` from `pUnloadIAT`, which it has already turned into an RVA. With an
    ImageBase this low the RVA is again an address inside the image."""
    data = va_delay_dll([None], [None], 0x1000)
    offset = pefile.PE(data=data).DIRECTORY_ENTRY_DELAY_IMPORT[0].struct.get_file_offset()
    data = patched(patched(data, offset + 8, "I", 0x1234), offset + 20, "2I", 0x1500, 0x2800)
    assert_same_details(data)
    descriptor = peoxide.PE(data=data).DIRECTORY_ENTRY_DELAY_IMPORT[0].struct
    assert (descriptor.phmod, descriptor.pBoundIAT, descriptor.pUnloadIAT) == (0x800, 0x500, 0x1800)


def imports_from(table, names):
    """A DLL with one import, whose lookup and address table is at the RVA `table`."""

    def fill(section):
        dll = section.put(b"far.dll\0", 1)
        return {GEN.DIR_IMPORT: (section.put(struct.pack("<5I", table, 0, 0, dll, table) + bytes(20)), 40)}

    thunks = struct.pack("<2Q", names, 0)
    return build([TEXT, (b".rdata", GEN.DATA, fill)]), thunks


def test_a_table_in_the_headers():
    at = GEN.HEADERS_SIZE - 32
    data, thunks = imports_from(at, at + 16)
    (imported,) = assert_same_details(patched(data, at, "32s", thunks + b"\x07\0Alpha"))[0]
    assert imported.thunk_rva == imported.thunk_offset == imported.ordinal_offset == at


def test_a_table_past_every_section_has_no_rva():
    at = 0x9000
    data, thunks = imports_from(at, at + 16)
    (imported,) = assert_same_details(data.ljust(at, b"\0") + thunks + b"\x07\0Alpha\0")[0]
    assert (imported.thunk_offset, imported.thunk_rva, imported.name_offset) == (at, None, at + 18)


def test_a_table_in_a_section_that_repeats_another():
    """`thunk_rva` comes from the offset, so it is in the first section at that offset."""

    def fill(section):
        section.put(struct.pack("<2Q", 3 * PAGE + 16, 0) + b"\x07\0Alpha\0")
        return {}

    def rest(section):
        dll = section.put(b"same.dll\0", 1)
        thunks = 3 * PAGE
        return {GEN.DIR_IMPORT: (section.put(struct.pack("<5I", thunks, 0, 0, dll, thunks) + bytes(20)), 40)}

    (imported,) = assert_same_details(aliased(fill, rest))[0]
    assert imported.hint_name_table_rva == 3 * PAGE + 16
    assert imported.thunk_rva == 2 * PAGE


def test_details_last_as_long_as_the_import():
    data = bound_dll(True, lambda names: names, lambda names: [LOADED[True], LOADED[True] + 8])
    (dll,) = peoxide.PE(data=data).DIRECTORY_ENTRY_IMPORT
    first, second = dll.imports
    assert dll.struct is dll.struct
    assert first.struct_table is first.struct_table is not second.struct_table
    assert first.struct_iat is first.struct_iat is not second.struct_iat
    del dll, second
    assert first.struct_iat.AddressOfData == first.bound == LOADED[True]


def test_details_are_read_only():
    data = bound_dll(True, lambda names: names, lambda names: names)
    (dll,) = peoxide.PE(data=data).DIRECTORY_ENTRY_IMPORT
    for obj, names in [
        (dll, ["struct"]),
        (dll.struct, ["Name"]),
        (dll.imports[0], ["bound", "struct_table", "struct_iat", "thunk_rva", "name", "address"]),
        (dll.imports[0].struct_table, ["Ordinal"]),
    ]:
        for name in names:
            with pytest.raises(AttributeError):
                setattr(obj, name, 1)
