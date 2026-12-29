"""get_warnings() and show_warnings(), and the warnings about the headers and sections: pefile's texts,
in its order."""

import contextlib
import io
import struct

import pefile
import pytest
from test_headers import (
    DANS,
    DIRECTORIES_32,
    DIRECTORIES_64,
    FIXTURES,
    NT_HEADERS,
    NUMBER_OF_SECTIONS,
    OPTIONAL_HEADER,
    PE32,
    PE64,
    READABLE,
    SECTION_TABLE_64,
    SECTION_TABLE_END_64,
    SIZE_OF_OPTIONAL_HEADER,
    STOPS_EARLY,
    patched,
    rich,
    with_stub,
)
from test_parity_walk import WALK
from test_section_details import SIZE, sections_dll

import peoxide

ENTRY_POINT = OPTIONAL_HEADER + 16
SIZE_OF_HEADERS = OPTIONAL_HEADER + 60
SECTION_TABLE_32 = DIRECTORIES_32 + 16 * 8
IMPORT_DIRECTORY = DIRECTORIES_64 + 8
MOVED = 0x100 - 0x40  # how far with_stub() moves the headers
WRITE, EXECUTE = 0x80000000, 0x20000000

FILE_ALIGNMENT = "If FileAlignment > 0x200 it should be a power of 2. Value: "
SECTION_ALIGNMENT = "If SectionAlignment(0x{:x}) < 0x1000 it should equal FileAlignment(0x{:x})"
WINDOWS_8 = "SizeOfHeaders is smaller than AddressOfEntryPoint: this file cannot run under Windows 8."
RICH = "Rich Header is not in Microsoft format, possibly malformed"
ABORTED = "Too many warnings parsing section. Aborting."
MISALIGNED = (
    "Error parsing section {}. PointerToRawData should normally be a multiple of FileAlignment, "
    "this might imply the file is trying to confuse tools which parse this incorrectly."
)
RAW_SIZE = "Error parsing section {}. SizeOfRawData is larger than file."
RAW_POINTER = "Error parsing section {}. PointerToRawData points beyond the end of the file."
VIRTUAL_SIZE = "Suspicious value found parsing section {}. VirtualSize is extremely large > 256MiB."
ADDRESS = "Suspicious value found parsing section {}. VirtualAddress is beyond 0x10000000."
FLAGS = (
    "Suspicious flags set for section {}. Both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE are set. "
    "This might indicate a packed executable."
)
NULLS = "Invalid section {}. Contents are null-bytes."
NO_DATA = "Invalid section {}. No data in the file (is this corkami's virtsectblXP?)."


def directories(count):
    return (
        "Suspicious NumberOfRvaAndSizes in the Optional Header. "
        f"Normal values are never larger than 0x10, the value is: {count:#x}"
    )


def corrupt(name):
    return (
        f'Corrupt header "{name}" at file offset {OPTIONAL_HEADER}. '
        "Exception: 'Data length less than expected header length.'"
    )


def outside_sections(address):
    return f"AddressOfEntryPoint lies outside the sections' boundaries. AddressOfEntryPoint: {address:#x}"


def outside_file(address):
    return (
        "Possibly corrupt file. AddressOfEntryPoint lies outside the file. "
        f"AddressOfEntryPoint: {address:#x}"
    )


def without_byte_counts(warnings):
    return [warning for warning in warnings if not warning.startswith("Byte 0x")]


def assert_same_warnings(data):
    """Compares the whole list, and returns it without the byte frequencies, which most of these
    small files have."""
    theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
    warnings = ours.get_warnings()
    assert warnings == WALK.covered_warnings(theirs, ours, pefile.PE, data)[0]
    assert WALK.is_subsequence(warnings, theirs.get_warnings())
    assert {type(warning) for warning in warnings} <= {str}
    return without_byte_counts(warnings)


def without_sections(*edits):
    return patched(PE64, (NUMBER_OF_SECTIONS, "H", 0), *edits)


def flagged(characteristics, name=b"packed", *edits):
    """PE64 with these characteristics and name on its first section."""
    header = SECTION_TABLE_64
    return patched(PE64, (header, "8s", name), (header + 36, "I", characteristics), *edits)


def many_sections(count, table=2048):
    """A table of `table` section headers in a file that claims `count` and ends after it."""
    head = patched(PE64[:SECTION_TABLE_64], (NUMBER_OF_SECTIONS, "H", count))
    header = patched(PE64[SECTION_TABLE_64 : SECTION_TABLE_64 + 40], (16, "8s", b""))
    return head + header * table


SOUND = (0x100, 0x1000, 0x200, 0x400)


def without_directories(data):
    """The same headers and sections, but no imports and so on. Most of the cases below move the
    sections away from them, and pefile warns about that too."""
    start = struct.unpack_from("<I", data, 0x3C)[0] + DIRECTORIES_64 - NT_HEADERS
    if data[start - 112 : start - 110] != b"\x0b\x02":
        start -= 16
    end = min(start + 128, len(data))
    return data[:start] + bytes(max(0, end - start)) + data[end:]


CASES = {
    "none": (PE64, []),
    "none, 32-bit": (PE32, []),
    "a sound section table": (sections_dll(SOUND), []),
    # The optional header.
    "unknown magic": (patched(PE32, (OPTIONAL_HEADER, "H", 0xFFFF)), ["Invalid type 0xffff in Optional Header."]),
    "small unknown magic": (patched(PE32, (OPTIONAL_HEADER, "H", 7)), ["Invalid type 0x0007 in Optional Header."]),
    "entry point just inside the headers": (
        patched(PE64, (ENTRY_POINT, "I", 0x1000), (SIZE_OF_HEADERS, "I", 0x1001)),
        [WINDOWS_8],
    ),
    "entry point at the end of the headers": (
        patched(PE64, (ENTRY_POINT, "I", 0x1000), (SIZE_OF_HEADERS, "I", 0x1000)),
        [],
    ),
    "17 directories": (patched(PE64, (DIRECTORIES_64 - 4, "I", 17)), [directories(17)]),
    "2**32 - 1 directories": (patched(PE32, (DIRECTORIES_32 - 4, "I", 0xFFFFFFFF)), [directories(0xFFFFFFFF)]),
    "PE32 optional header cut by a byte": (
        patched(PE32, (NUMBER_OF_SECTIONS, "H", 0))[: DIRECTORIES_32 - 1],
        [corrupt("IMAGE_OPTIONAL_HEADER"), outside_sections(0x1000)],
    ),
    "PE32 optional header at the end": (
        patched(PE32, (NUMBER_OF_SECTIONS, "H", 0))[:DIRECTORIES_32],
        [outside_sections(0x1000)],
    ),
    "PE32+ optional header cut by a byte": (
        without_sections()[: DIRECTORIES_64 - 1],
        [corrupt("IMAGE_OPTIONAL_HEADER64"), outside_sections(0x1000)],
    ),
    "PE32+ optional header at the end": (without_sections()[:DIRECTORIES_64], [outside_sections(0x1000)]),
    "PE32+ optional header as long as a PE32 one": (
        without_sections()[: OPTIONAL_HEADER + 96],
        [corrupt("IMAGE_OPTIONAL_HEADER64"), outside_sections(0x1000)],
    ),
    "PE32+ optional header shorter than a PE32 one": (
        without_sections()[: OPTIONAL_HEADER + 95],
        [corrupt("IMAGE_OPTIONAL_HEADER"), corrupt("IMAGE_OPTIONAL_HEADER64"), outside_sections(0x1000)],
    ),
    # One section's faults, each at its limit and just past it.
    "raw data up to the end of the file": (sections_dll((0x100, 0x1000, SIZE - 0x400, 0x400)), []),
    "raw data past the end of the file": (sections_dll((0x100, 0x1000, SIZE - 0x3FF, 0x400)), [RAW_SIZE.format(0)]),
    "raw data past 32 bits": (sections_dll((0x100, 0x1000, 0xFFFFFFFF, 0x400)), [RAW_SIZE.format(0)]),
    "raw pointer at the end of the file": (sections_dll((0x100, 0x1000, 0, SIZE)), []),
    "raw pointer rounded to the end of the file": (
        sections_dll((0x100, 0x1000, 0, SIZE + 0x1FF)),
        [RAW_SIZE.format(0), MISALIGNED.format(0)],
    ),
    "raw pointer past the end of the file": (
        sections_dll((0x100, 0x1000, 0, SIZE + 0x200)),
        [RAW_SIZE.format(0), RAW_POINTER.format(0), outside_file(0x1000)],
    ),
    "virtual size of 256 MiB": (sections_dll((0x10000000, 0x1000, 0x200, 0x400)), []),
    "virtual size above 256 MiB": (sections_dll((0x10000001, 0x1000, 0x200, 0x400)), [VIRTUAL_SIZE.format(0)]),
    "address rounded to the limit": (sections_dll(SOUND, (0x100, 0x10000FFF, 0x200, 0x400)), []),
    "address past the limit": (sections_dll(SOUND, (0x100, 0x10001000, 0x200, 0x400)), [ADDRESS.format(1)]),
    "misaligned raw pointer": (sections_dll((0x100, 0x1000, 0x100, 0x401)), [MISALIGNED.format(0)]),
    "misaligned raw pointer without an alignment": (
        sections_dll((0x100, 0x1000, 0x100, 0x401), file_alignment=0),
        [],
    ),
    "two faults": (
        sections_dll((0x10000001, 0x1000, 0x100, 0x401)),
        [VIRTUAL_SIZE.format(0), MISALIGNED.format(0)],
    ),
    "three faults": (
        sections_dll((0x10000001, 0x1000, SIZE, 0x401), SOUND),
        [RAW_SIZE.format(0), VIRTUAL_SIZE.format(0), MISALIGNED.format(0), ABORTED, outside_sections(0x1000)],
    ),
    # The alignment warnings come once, among the first section's own.
    "every fault and both alignments": (
        sections_dll([0xFFFFFFFF] * 4, alignment=0x400, file_alignment=0x300),
        [
            RAW_SIZE.format(0),
            FILE_ALIGNMENT + "300",
            RAW_POINTER.format(0),
            VIRTUAL_SIZE.format(0),
            SECTION_ALIGNMENT.format(0x400, 0x300),
            ADDRESS.format(0),
            MISALIGNED.format(0),
            ABORTED,
            outside_sections(0x1000),
        ],
    ),
    "alignments with two faulty sections": (
        sections_dll(
            (0x10000001, 0x1000, 0x200, 0x600),
            (0x10000001, 0x2000, 0x200, 0x600),
            alignment=0xFFF,
            file_alignment=0x201,
        ),
        [
            FILE_ALIGNMENT + "201",
            VIRTUAL_SIZE.format(0),
            SECTION_ALIGNMENT.format(0xFFF, 0x201),
            MISALIGNED.format(0),
            VIRTUAL_SIZE.format(1),
            MISALIGNED.format(1),
        ],
    ),
    "least file alignment": (sections_dll(SOUND, file_alignment=0x200), []),
    "odd file alignment below the least": (sections_dll((0x100, 0x1000, 0x200, 0x3FE), file_alignment=0x1FF), []),
    "section alignment of a page": (sections_dll(SOUND, alignment=0x1000), []),
    "no section alignment": (sections_dll(SOUND, alignment=0), [SECTION_ALIGNMENT.format(0, 0x200)]),
    "low section alignment equal to the other": (sections_dll(SOUND, alignment=0x200), []),
    "alignments without a section": (
        without_sections((OPTIONAL_HEADER + 32, "I", 0x400), (OPTIONAL_HEADER + 36, "I", 0x300)),
        [outside_sections(0x1000)],
    ),
    # Where the table ends.
    "null first section": (patched(PE64, (SECTION_TABLE_64, "40s", b"")), [NULLS.format(0), outside_sections(0x1000)]),
    "null last section": (patched(PE64, (SECTION_TABLE_64 + 80, "40s", b"")), [NULLS.format(2)]),
    "table past the end of the file": (
        patched(PE64, (SIZE_OF_OPTIONAL_HEADER, "H", 0xFFFF)),
        [NO_DATA.format(0), outside_sections(0x1000)],
    ),
    "2,048 sections": (many_sections(2048), []),
    "2,049 sections": (many_sections(2049), ["Too many sections 2049 (>=2048)"]),
    "2,049 sections, 2,047 in the file": (many_sections(2049, 2047), [NO_DATA.format(2047)]),
    # Sections are numbered as in the file, not by address.
    "sections out of order": (
        sections_dll((0x10000001, 0x3000, 0x200, 0x400), (0x100, 0x1000, 0x200, 0x401)),
        [VIRTUAL_SIZE.format(0), MISALIGNED.format(1)],
    ),
    # Section flags.
    "writable": (flagged(WRITE), []),
    "executable": (flagged(EXECUTE), []),
    "writable and executable": (flagged(WRITE | EXECUTE), [FLAGS.format(0)]),
    "writable and executable section named PAGE, without imports": (
        flagged(WRITE | EXECUTE, b"PAGE", (IMPORT_DIRECTORY, "I", 0)),
        [FLAGS.format(0)],
    ),
    "writable and executable section named page": (flagged(WRITE | EXECUTE, b"page"), [FLAGS.format(0)]),
    "writable and executable section with more after PAGE": (
        flagged(WRITE | EXECUTE, b"PAGE\0a"),
        [FLAGS.format(0)],
    ),
    # The entry point.
    "entry point outside the sections": (
        patched(PE64, (ENTRY_POINT, "I", 0xFFFFFFFF)),
        [outside_sections(0xFFFFFFFF)],
    ),
    "entry point at the end of the file": (
        patched(sections_dll((0x1000, 0x1000, 0x200, SIZE - 0x200)), (ENTRY_POINT, "I", 0x1200)),
        [],
    ),
    "entry point past the end of the file": (
        patched(sections_dll((0x1000, 0x1000, 0x200, SIZE - 0x200)), (ENTRY_POINT, "I", 0x1201)),
        [outside_file(0x1201)],
    ),
    # The Rich header.
    "rich header": (with_stub(rich(DANS, 0, 0, 0, 1, 5)), []),
    "rich header without DanS": (with_stub(rich(0, 0, 0, 0, 1, 5)), [RICH]),
    "rich header without the first padding": (with_stub(rich(DANS, 1, 0, 0, 1, 5)), [RICH]),
    "rich header without the last padding": (with_stub(rich(DANS, 0, 0, 1, 1, 5)), [RICH]),
    "rich header that is only the footer": (with_stub(rich()), [RICH]),
    "rich header that ends in its padding": (with_stub(rich(DANS, 0, 0)), [RICH]),
    "all kinds together": (
        patched(
            with_stub(rich(1, 2)),
            (MOVED + ENTRY_POINT, "I", 0x10),
            (MOVED + DIRECTORIES_64 - 4, "I", 0x11),
            (MOVED + SECTION_TABLE_64 + 8, "I", 0x10000001),
            (MOVED + SECTION_TABLE_64 + 36, "I", WRITE | EXECUTE),
            (MOVED + SECTION_TABLE_64 + 80, "40s", b""),
        ),
        [
            WINDOWS_8,
            directories(0x11),
            VIRTUAL_SIZE.format(0),
            FLAGS.format(0),
            NULLS.format(2),
            outside_sections(0x10),
            RICH,
        ],
    ),
}


@pytest.mark.parametrize("data, expected", CASES.values(), ids=CASES)
def test_warnings(data, expected):
    assert assert_same_warnings(without_directories(data)) == expected
    assert_same_warnings(data)


@pytest.mark.parametrize("name", WALK.fixture_names())
def test_fixtures(name):
    assert_same_warnings((FIXTURES / name).read_bytes())


DAMAGED = dict(READABLE, **STOPS_EARLY)


@pytest.mark.parametrize("data", DAMAGED.values(), ids=DAMAGED)
def test_damaged_headers(data):
    assert_same_warnings(data)


@pytest.mark.parametrize(
    "data, end", [(PE64, SECTION_TABLE_END_64), (PE32, SECTION_TABLE_32 + 3 * 40)], ids=["64-bit", "32-bit"]
)
def test_files_cut_at_every_byte_of_the_headers(data, end):
    read = 0
    for size in range(end + 2):
        cut = data[:size]
        try:
            pefile.PE(data=cut)
        except pefile.PEFormatError:
            with pytest.raises(peoxide.PEFormatError):
                peoxide.PE(data=cut)
        else:
            assert_same_warnings(cut)
            read += 1
    assert read > 100


# pefile asks is_driver() about a writable and executable PAGE section while it reads the table.
# That reads the imports too early, and fails with AttributeError in any file that has some.


@pytest.mark.parametrize("index", [0, 1])
def test_a_driver_may_have_a_writable_and_executable_page_section(index):
    driver = (FIXTURES / "driver.sys").read_bytes()
    header = pefile.PE(data=driver).sections[index].get_file_offset()
    data = patched(driver, (header, "8s", b"PAGE"), (header + 36, "I", WRITE | EXECUTE))
    with pytest.raises(AttributeError):
        pefile.PE(data=data)
    pe = peoxide.PE(data=data)
    assert pe.is_driver()
    assert without_byte_counts(pe.get_warnings()) == []


def test_a_page_section_outside_a_driver_is_suspicious():
    data = flagged(WRITE | EXECUTE, b"PAGE")
    with pytest.raises(AttributeError):
        pefile.PE(data=data)
    pe = peoxide.PE(data=data)
    assert not pe.is_driver()
    assert without_byte_counts(pe.get_warnings()) == [FLAGS.format(0)]


# The byte frequencies.


def filled(size, counts):
    """PE64 with data after it, `size` bytes in all, where each byte in `counts` occurs that often
    and none but those is frequent."""
    tail = b"".join(bytes([byte]) * (count - PE64.count(byte)) for byte, count in counts.items())
    others = bytes(byte for byte in range(1, 256) if byte not in counts)
    missing = size - len(PE64) - len(tail)
    return PE64 + tail + (others * (missing // len(others) + 1))[:missing]


def share(byte, percent):
    return (
        f"Byte 0x{byte:02x} makes up {percent}% of the file's contents. "
        "This may indicate truncation / malformation."
    )


FREQUENCIES = {
    "half zeros": (filled(20000, {0: 10000}), []),
    "more than half zeros": (filled(20000, {0: 10001}), [share(0, "50.0050")]),
    "15% of another byte": (filled(20000, {0xFE: 3000}), []),
    "more than 15% of another byte": (filled(20000, {0xFE: 3001}), [share(0xFE, "15.0050")]),
    # Halfway between two numbers of four decimals. Python rounds to the even one.
    "rounded down": (filled(12800, {0xFE: 2564}), [share(0xFE, "20.0312")]),
    "rounded up": (filled(12800, {0xFE: 2572}), [share(0xFE, "20.0938")]),
    "in order of appearance": (
        filled(20000, {0xFE: 3200, 0xFC: 3300, 0xFD: 3400, 0x4D: 3500}),
        [share(0x4D, "17.5000"), share(0xFE, "16.0000"), share(0xFC, "16.5000"), share(0xFD, "17.0000")],
    ),
}


@pytest.mark.parametrize("data, expected", FREQUENCIES.values(), ids=FREQUENCIES)
def test_byte_frequencies(data, expected):
    assert assert_same_warnings(data) == []
    assert peoxide.PE(data=data).get_warnings() == expected


def test_byte_frequencies_come_first():
    data = patched(PE64, (DIRECTORIES_64 - 4, "I", 17))
    warnings = peoxide.PE(data=data).get_warnings()
    assert warnings == pefile.PE(data=data).get_warnings()
    assert warnings[0].startswith("Byte 0x00 ")
    assert warnings[1:] == [directories(17)]


# The methods.


def test_fast_load_changes_nothing():
    data = with_stub(rich(0))
    expected = peoxide.PE(data=data).get_warnings()
    assert len(expected) == 2
    assert peoxide.PE(data=data, fast_load=True).get_warnings() == expected


def test_the_list_is_the_same_object_each_time():
    """As in pefile, so what a caller adds stays in it."""
    for pe in (pefile.PE(data=PE64), peoxide.PE(data=PE64)):
        warnings = pe.get_warnings()
        assert type(warnings) is list
        warnings.append("mine")
        assert pe.get_warnings() is warnings
        assert pe.get_warnings()[-1] == "mine"


def shown(pe):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert pe.show_warnings() is None
    return output.getvalue()


def test_show_warnings():
    data = patched(PE64, (DIRECTORIES_64 - 4, "I", 17))
    theirs, ours = pefile.PE(data=data), peoxide.PE(data=data)
    assert shown(ours) == shown(theirs)
    assert shown(ours).splitlines()[1] == "> " + directories(17)
    for pe in (theirs, ours):
        pe.get_warnings()[:] = ["caf\xe9", 5]
        assert shown(pe) == "> caf\xe9\n> 5\n"


def test_show_warnings_of_a_file_without_any():
    data = filled(20000, {})
    assert shown(pefile.PE(data=data)) == shown(peoxide.PE(data=data)) == ""


def test_show_warnings_is_captured_like_print(capsys):
    peoxide.PE(data=PE64).show_warnings()
    assert capsys.readouterr().out.startswith("> Byte 0x00 makes up ")
