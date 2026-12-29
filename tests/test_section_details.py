"""What pefile works out about a section besides its header's fields: the addresses it rounds them
to, the range of RVAs it maps, and the entropy of any data."""

import array
import random

import pefile
import pytest
from test_headers import FIXTURES, NUMBER_OF_SECTIONS, OPTIONAL_HEADER, PE64, SECTION_TABLE_64, patched
from test_parity_walk import WALK

import peoxide

SECTION_ALIGNMENT, FILE_ALIGNMENT = OPTIONAL_HEADER + 32, OPTIONAL_HEADER + 36
ADDRESSES = [
    "PointerToRawData_adj",
    "VirtualAddress_adj",
    "section_min_addr",
    "section_max_addr",
    "next_section_virtual_address",
]
UNION = ["Misc", "Misc_PhysicalAddress", "Misc_VirtualSize"]
SIZE = len(PE64)


def sections_dll(*sections, alignment=0x1000, file_alignment=0x200):
    """PE64 with a section table of (VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData)."""
    edits = [
        (NUMBER_OF_SECTIONS, "H", len(sections)),
        (SECTION_ALIGNMENT, "I", alignment),
        (FILE_ALIGNMENT, "I", file_alignment),
    ]
    for i, fields in enumerate(sections):
        header = SECTION_TABLE_64 + 40 * i
        edits.append((header, "8s", b"s%d" % i))
        edits += [(header + 8 + 4 * j, "I", value) for j, value in enumerate(fields)]
    return patched(PE64, *edits)


def assert_same_details(data):
    """Compares every section's details, and returns peoxide's addresses as tuples."""
    theirs, ours = pefile.PE(data=data).sections, peoxide.PE(data=data).sections
    assert [s.Name for s in ours] == [s.Name for s in theirs]
    for a, b in zip(theirs, ours):
        a.contains_rva(0)  # pefile fills in the addresses on the first lookup that needs them
        for name in ADDRESSES + UNION:
            assert (name, getattr(b, name)) == (name, getattr(a, name))
            assert type(getattr(b, name)) is type(getattr(a, name)), name
        assert b.get_PointerToRawData_adj() == a.get_PointerToRawData_adj()
        assert b.get_VirtualAddress_adj() == a.get_VirtualAddress_adj()
        assert b.get_entropy() == a.get_entropy()
    return [tuple(getattr(s, name) for name in ADDRESSES) for s in ours]


CASES = {
    "low alignment, pointer equal to address": (
        sections_dll((0x100, 0x450, 0x100, 0x450), alignment=0x200),
        [(0x450, 0x400, 0x400, 0x500, None)],
    ),
    "low alignment, pointer unlike address": (
        sections_dll((0x100, 0x450, 0x100, 0x650), alignment=0x200),
        [(0x600, 0x400, 0x400, 0x500, None)],
    ),
    "page alignment, pointer equal to address": (
        sections_dll((0x100, 0x450, 0x100, 0x450)),
        [(0x400, 0, 0, 0x100, None)],
    ),
    "alignment just below a page": (
        sections_dll((0x100, 0x450, 0x100, 0x450), alignment=0xFFF),
        [(0x450, 0x400, 0x400, 0x500, None)],
    ),
    "odd file alignment": (
        sections_dll((0x100, 0x1000, 0x100, 0x450), alignment=0x200, file_alignment=0x333),
        [(0x400, 0xFFF, 0xFFF, 0x10FF, None)],
    ),
    "no file alignment": (
        sections_dll((0x100, 0x1234, 0x100, 0x450), alignment=0x200, file_alignment=0),
        [(0x400, 0x1234, 0x1234, 0x1334, None)],
    ),
    "no alignment at all": (
        sections_dll((0x100, 0x1234, 0x100, 0x450), alignment=0, file_alignment=0),
        [(0x400, 0x1234, 0x1234, 0x1334, None)],
    ),
    "odd section alignment": (
        sections_dll((0x100, 0x5000, 0x100, 0x400), alignment=0x1801),
        [(0x400, 0x4803, 0x4803, 0x4903, None)],
    ),
    "unsorted": (
        sections_dll((0x10, 0x3000, 0x200, 0x400), (0x10, 0x1000, 0x200, 0x600), (0x10, 0x2000, 0, 0)),
        [
            (0x600, 0x1000, 0x1000, 0x1200, 0x2000),
            (0, 0x2000, 0x2000, 0x2010, 0x3000),
            (0x400, 0x3000, 0x3000, 0x3200, None),
        ],
    ),
    "overlapping": (
        sections_dll((0x5000, 0x1000, 0x200, 0x400), (0x5000, 0x2100, 0x200, 0x400)),
        [(0x400, 0x1000, 0x1000, 0x2100, 0x2100), (0x400, 0x2000, 0x2000, 0x7000, None)],
    ),
    "at one address": (
        sections_dll((0x5000, 0x1000, 0x200, 0x400), (0x10, 0x1000, 0x200, 0x600)),
        [(0x400, 0x1000, 0x1000, 0x6000, 0x1000), (0x600, 0x1000, 0x1000, 0x1200, None)],
    ),
    "raw data up to the end of the file": (
        sections_dll((0x10, 0x1000, SIZE - 0x400, 0x400)),
        [(0x400, 0x1000, 0x1000, 0x1000 + SIZE - 0x400, None)],
    ),
    "raw data past the end of the file": (
        sections_dll((0x10, 0x1000, SIZE - 0x3FF, 0x400)),
        [(0x400, 0x1000, 0x1000, 0x1010, None)],
    ),
    "pointer past the end of the file": (
        sections_dll((0x10, 0x1000, 0, 0x7FFFFE00)),
        [(0x7FFFFE00, 0x1000, 0x1000, 0x1010, None)],
    ),
    "zero pointer": (
        sections_dll((0x3000, 0x1000, 0, 0), (0, 0x9000, 0, 0)),
        [(0, 0x1000, 0x1000, 0x4000, 0x9000), (0, 0x9000, 0x9000, 0x9000, None)],
    ),
    "range past 32 bits": (
        sections_dll((0xFFFFFFFF, 0xFFFFFFFF, 0x200, 0x400)),
        [(0x400, 0xFFFFF000, 0xFFFFF000, 0x1FFFFEFFF, None)],
    ),
}


@pytest.mark.parametrize("data, expected", CASES.values(), ids=CASES)
def test_addresses(data, expected):
    assert assert_same_details(data) == expected


def test_addresses_of_random_sections():
    rng = random.Random(0)
    numbers = [0, 1, 0x10, 0x200, 0x450, 0x600, 0x1000, 0x1234, 0x2000, SIZE - 0x400, SIZE, 0x10000000, 0xFFFFFFFF]
    alignments = [0, 1, 0x80, 0x200, 0x333, 0xFFF, 0x1000, 0x1801, 0x10000, 0xFFFFFFFF]
    for _ in range(400):
        sections = [[rng.choice(numbers) for _ in range(4)] for _ in range(rng.randint(1, 4))]
        assert_same_details(
            sections_dll(*sections, alignment=rng.choice(alignments), file_alignment=rng.choice(alignments))
        )


@pytest.mark.parametrize("name", WALK.fixture_names())
def test_fixtures(name):
    assert_same_details((FIXTURES / name).read_bytes())


def test_addresses_do_not_depend_on_lookups():
    """README: no lookup reaches this file's second section, so pefile has not worked its range out."""
    data = (FIXTURES / "crafted" / "bound_in_section.dll").read_bytes()
    theirs, ours = pefile.PE(data=data).sections[1], peoxide.PE(data=data).sections[1]
    assert (theirs.section_min_addr, theirs.section_max_addr) == (None, None)
    assert ours.section_min_addr == ours.VirtualAddress_adj == theirs.get_VirtualAddress_adj()
    assert ours.section_max_addr > ours.section_min_addr


DATA = {
    "empty": b"",
    "one byte": b"a",
    "one value": b"aaaa",
    "every value": bytes(range(256)),
    "text": b"the order of the bytes changes how the sum is rounded",
    "random": bytes(random.Random(1).choices(range(200), k=5000)),
    "bytearray": bytearray(b"some bytes"),
    "empty bytearray": bytearray(),
    "memoryview": memoryview(b"some bytes"),
    "every other byte": memoryview(b"some bytes")[::2],
    "list": [1, 2, 2, 3],
    "range": range(10),
    "items of four bytes": array.array("I", [1, 2, 2, 3]),
    "None": None,
    "empty text": "",
    "zero": 0,
}


@pytest.mark.parametrize("data", DATA.values(), ids=DATA)
def test_entropy_of_data(data):
    theirs, ours = pefile.PE(data=PE64).sections[0], peoxide.PE(data=PE64).sections[0]
    assert repr(ours.entropy_H(data)) == repr(theirs.entropy_H(data))  # repr tells 0.0 from -0.0


def test_entropy_of_random_data():
    theirs, ours = pefile.PE(data=PE64).sections[0], peoxide.PE(data=PE64).sections[0]
    rng = random.Random(2)
    for _ in range(300):
        data = bytes(rng.choices(range(rng.randint(1, 256)), k=rng.randint(1, 3000)))
        assert ours.entropy_H(data) == theirs.entropy_H(data=data)


@pytest.mark.parametrize(
    "data",
    ["text", 5, 1.5, [1, 256], [-1], ["a"], iter(b"some bytes"), object()],
    ids=["text", "int", "float", "too large", "negative item", "list of text", "iterator", "object"],
)
def test_entropy_refuses(data):
    theirs, ours = pefile.PE(data=PE64).sections[0], peoxide.PE(data=PE64).sections[0]
    with pytest.raises((TypeError, ValueError)) as expected:
        theirs.entropy_H(data)
    with pytest.raises(expected.type):
        ours.entropy_H(data)


def lying(base, length=None, truth=None):
    """A subclass of `base` with its own `len()` or truth value."""
    own = {"__len__": lambda self: length, "__bool__": lambda self: truth}
    return type("Lying", (base,), {k: f for k, f in own.items() if f(None) is not None})


@pytest.mark.parametrize("base", [bytes, bytearray])
def test_entropy_follows_a_subclass(base):
    theirs, ours = pefile.PE(data=PE64).sections[0], peoxide.PE(data=PE64).sections[0]
    for data in (lying(base, length=2)(b"aaab"), lying(base, truth=False)(b"ab")):
        assert ours.entropy_H(data) == theirs.entropy_H(data)
    for section in (theirs, ours):
        with pytest.raises(ZeroDivisionError):
            section.entropy_H(lying(base, length=0, truth=True)(b"aab"))


@pytest.mark.parametrize("data", [-1, 2**40, 2**100])
def test_entropy_of_a_number_takes_no_memory(data):
    """README: pefile first makes a bytearray of that many zeros."""
    with pytest.raises(TypeError, match="has no len"):
        peoxide.PE(data=PE64).sections[0].entropy_H(data)


def test_details_are_read_only():
    section = peoxide.PE(data=PE64).sections[0]
    for name in ADDRESSES + UNION:
        getattr(section, name)
        with pytest.raises(AttributeError):
            setattr(section, name, 1)
