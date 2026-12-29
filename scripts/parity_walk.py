"""Check that peoxide's known gaps from pefile are exactly the ones in tests/parity_gaps.txt.

Usage: python scripts/parity_walk.py [--prune]

Parses every file in tests/fixtures with both libraries and walks pefile's whole object tree,
so a name or value peoxide lacks shows up without anyone listing the fields to compare.
Exits with 1 and prints the lines to add and delete when the list and the walk disagree.

--prune deletes the lines whose gap is gone. It never adds one, so a new gap always needs a
person to fix it or list it.
"""

import argparse
import ast
import inspect
import re
import sys
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pefile

import peoxide

TESTS = Path(__file__).resolve().parent.parent / "tests"
FIXTURES = TESTS / "fixtures"
GAP_LIST = TESTS / "parity_gaps.txt"

MISSING = object()
SCALARS = (int, float, str, bytes, bytearray, type(None))
DIRECTORIES = [name.replace("IMAGE_", "", 1) for name in pefile.DIRECTORY_ENTRY if isinstance(name, str)]
STRUCTURE_METHODS = ["sizeof", "get_file_offset", "all_zeroes", "dump", "dump_dict", "__str__"]
PE_METHODS = [
    "get_imphash",
    "get_exphash",
    "get_rich_header_hash",
    "get_overlay_data_start_offset",
    "generate_checksum",
    "is_exe",
    "is_dll",
    "is_driver",
    "has_relocs",
    "has_dynamic_relocs",
    "dump_dict",
    "dump_info",
    "get_resources_strings",
]


def read(obj, name):
    return getattr(obj, name, MISSING)


def call(obj, name):
    method = read(obj, name)
    if method is MISSING:
        return MISSING
    try:
        return method()
    except Exception as error:
        return f"raises {type(error).__name__}"


def children(obj):
    """Public attribute names pefile gives this object, whatever class it is."""
    names = set(getattr(obj, "__dict__", ())) | set(getattr(type(obj), "__slots__", ()))
    names |= {name for name, value in inspect.getmembers(type(obj)) if isinstance(value, property)}
    if isinstance(obj, pefile.Structure):
        names -= {"name", "next_entry"}  # bookkeeping, not file contents
        names |= {name for keys in obj.__keys__ for name in keys}
    names -= {"pe", "parent"}  # links back up the tree
    return sorted(n for n in names if not n.startswith(("_", "~")))  # "~": packed bitfield units


def describe(value):
    if value is MISSING:
        return "undefined"
    if not isinstance(value, (*SCALARS, dict)):
        return type(value).__name__  # the repr of an object can hold its address
    text = ascii(value)
    if len(text) <= 80:
        return text
    return f"{text[:40]}... ({len(text)} characters, crc32 {zlib.crc32(text.encode()):08x})"


def typed(value):
    """The value with the type of every part and the order of dicts, so that `1 == 1.0` or a
    reordering cannot pass."""
    if isinstance(value, dict):
        return dict, [(typed(k), typed(v)) for k, v in value.items()]
    if isinstance(value, (list, tuple)):
        return type(value), [typed(v) for v in value]
    return type(value), value


class Walk:
    """The gaps found so far, as (kind, path, detail). List indexes are left out of paths."""

    def __init__(self):
        self.gaps = []
        self.present = set()  # paths peoxide has
        self.compared = 0
        self.visited = {}  # ids of a compared pair -> the pair; holding it keeps the ids from being reused

    def gap(self, kind, path, theirs, ours):
        self.gaps.append((kind, path, f"pefile {describe(theirs)} peoxide {describe(ours)}"))

    def compare(self, theirs, ours, path):
        if ours is MISSING:
            if theirs is not MISSING:
                self.gap("missing", path, theirs, ours)
            return
        self.present.add(path)
        if theirs is MISSING:
            # README: where pefile leaves an absent directory undefined, peoxide's is empty.
            if getattr(ours, "symbols", ours):
                self.gap("extra", path, theirs, ours)
        elif isinstance(theirs, SCALARS):
            self.compared += 1
            if type(theirs) is not type(ours) or theirs != ours:
                self.gap("value", path, theirs, ours)
        elif isinstance(theirs, dict):
            self.compared += 1
            if typed(theirs) != typed(ours):
                self.gap("value", path, theirs, ours)
        elif isinstance(theirs, (list, tuple)):
            self.compare_items(theirs, ours, path)
        elif (id(theirs), id(ours)) not in self.visited:
            self.visited[id(theirs), id(ours)] = theirs, ours
            self.compare_object(theirs, ours, path)

    def compare_items(self, theirs, ours, path):
        try:
            ours = list(ours)
        except TypeError:
            return self.gap("value", path, theirs, ours)
        if len(theirs) != len(ours):
            self.gap("length", path, len(theirs), len(ours))
        for a, b in zip(theirs, ours):
            self.compare(a, b, f"{path}[]")

    def compare_object(self, theirs, ours, path):
        for name in children(theirs):
            value = read(ours, name)
            if name == "name" and value is None and getattr(theirs, "import_by_ordinal", False):
                continue  # README: ordinal imports from OLEAUT32 and WS2_32 keep name None
            self.compare(read(theirs, name), value, f"{path}.{name}")
        if isinstance(theirs, pefile.Structure):
            for name in STRUCTURE_METHODS:
                self.compare(call(theirs, name), call(ours, name), f"{path}.{name}()")


# peoxide raises PEFormatError for a panic of its own too. Only the message tells it from a refusal.
INTERNAL_ERROR = "internal peoxide error"


def parse(pe_class, data):
    try:
        return pe_class(data=data)
    except (pefile.PEFormatError, peoxide.PEFormatError) as error:
        if str(error).startswith(INTERNAL_ERROR):
            raise
        return None


def walk_bytes(data):
    return walk_parsed(parse(pefile.PE, data), parse(peoxide.PE, data), pefile.PE, data)


# The directories whose warnings peoxide has.
WARNED_DIRECTORIES = [
    pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"]
    for name in ("IMPORT", "EXPORT", "RESOURCE", "DELAY_IMPORT", "BOUND_IMPORT")
]
# README: peoxide reads on past pefile's limits on exports, so it has no warnings about them.
EXPORT_LIMIT = re.compile(
    r"Export directory contains more than "
    r"(8192 symbol entries|8192 ordinal entries|120 repeated ordinal entries \(0x[0-9a-f]+\))"
    r"\. Assuming corrupt\."
)
REPEATED_NAME = re.compile(
    r"Export directory contains more than 10 repeated entries \((b.+), 0x[0-9a-f]+\)\. Assuming corrupt\."
)


def is_deliberate(warning, ours):
    """Whether peoxide leaves out this warning of pefile's on purpose."""
    if EXPORT_LIMIT.fullmatch(warning):
        return True
    # pefile also cuts names, and then takes different ones for repeats. peoxide keeps them whole.
    found = REPEATED_NAME.fullmatch(warning)
    cut = found and ast.literal_eval(found[1])
    if not cut or len(cut) < pefile.MAX_SYMBOL_NAME_LENGTH:
        return False
    names = {s.name for s in ours.DIRECTORY_ENTRY_EXPORT.symbols if s.name and s.name.startswith(cut)}
    return len(names) > 1 and warning not in ours.get_warnings()


# README: peoxide stops reading version information at a limit on its strings, and where an offset
# wraps past 4 GiB. VERSION_BUDGET and STRING_OVERHEAD in peoxide-core/src/version.rs.
VERSION_BUDGET = 16 << 20
STRING_OVERHEAD = 64
VERSION_WARNING = re.compile(
    r"Error parsing the version information, .*|Invalid VS_VERSION_INFO block: .*"
    r"|Error parsing StringFileInfo/VarFileInfo struct"
    r'|Corrupt header "(VS_VERSIONINFO|VS_FIXEDFILEINFO|StringFileInfo|StringTable|String|Var)" .*',
    re.DOTALL,
)


def watch_version_limits(pe):
    """Makes `pe` note what its version information has that peoxide stops at. The returned function
    says whether there was any of it."""
    parse, read_string, align = pe.parse_version_information, pe.get_string_u_at_rva, pe.dword_align
    left, wrapped = VERSION_BUDGET, False

    def counting_read(*args, **options):
        nonlocal left
        string = read_string(*args, **options)
        left -= len(string) + STRING_OVERHEAD
        return string

    def watching_align(offset, base):
        nonlocal wrapped
        wrapped = wrapped or offset + base + 3 > 0xFFFFFFFF
        return align(offset, base)

    def parse_version_information(version_struct):
        # Only here, because pefile reads the names in the resource tree with the same method.
        pe.get_string_u_at_rva, pe.dword_align = counting_read, watching_align
        try:
            parse(version_struct)
        finally:
            pe.get_string_u_at_rva, pe.dword_align = read_string, align

    pe.parse_version_information = parse_version_information
    return lambda: left < 0 or wrapped


def without_unread_versions(warnings, ours):
    """`warnings` without those about version information that `ours`, in the same order, lacks."""
    rest = list(reversed(ours))
    kept = []
    for warning in warnings:
        if rest and rest[-1] == warning:
            kept.append(rest.pop())
        elif not VERSION_WARNING.fullmatch(warning):
            kept.append(warning)
    return kept


def covered_warnings(theirs, ours, pefile_class, data):
    """Those of `theirs.get_warnings()` that peoxide should have too, and all that pefile has about
    the same parts of the file, both in pefile's order. pefile starts with how often each byte
    occurs, and reads the Rich header after the directories."""
    quick = pefile_class(data=data, fast_load=True)
    stops_in_versions = watch_version_limits(quick)
    quick.parse_data_directories(directories=WARNED_DIRECTORIES)
    quick.parse_rich_header()
    known = [w for w in theirs.get_warnings() if w.startswith("Byte 0x")] + quick.get_warnings()
    expected = [w for w in known if not is_deliberate(w, ours)]
    if stops_in_versions():
        expected = without_unread_versions(expected, ours.get_warnings())
    return expected, known


def is_subsequence(items, whole):
    rest = iter(whole)
    return all(item in rest for item in items)


def compare_warnings(walk, theirs, ours, pefile_class, data):
    """Those about the other directories, which peoxide does not have yet, make one gap."""
    expected, known = covered_warnings(theirs, ours, pefile_class, data)
    walk.compare(expected, call(ours, "get_warnings"), "pe.get_warnings()")
    if not is_subsequence(known, theirs.get_warnings()):
        walk.gap("value", "pe.get_warnings()[order]", theirs.get_warnings(), known)
    others = list((Counter(theirs.get_warnings()) - Counter(known)).elements())
    if others:
        walk.gap("missing", "pe.get_warnings()[directories]", others, MISSING)


def walk_parsed(theirs, ours, pefile_class, data):
    """The walk over what `pefile_class`, pefile's PE or a subclass, and peoxide made of `data`."""
    walk = Walk()
    if theirs is None or ours is None:
        if theirs is not ours:
            walk.gap("refused", "pe", theirs, ours)
        return walk
    for section in theirs.sections:
        # pefile leaves a section's adjusted addresses None until a lookup needs them. README:
        # peoxide always has them, so compare them as pefile works them out.
        section.contains_rva(0)
    walk.compare_object(theirs, ours, "pe")
    for name in DIRECTORIES:
        if read(theirs, name) is MISSING:
            walk.compare(MISSING, read(ours, name), f"pe.{name}")
    compare_warnings(walk, theirs, ours, pefile_class, data)
    for name in PE_METHODS:
        source = theirs
        if name == "generate_checksum":
            # After a full parse pefile writes unwind records back changed, or fails to write them.
            source = pefile_class(data=data, fast_load=True)
        walk.compare(call(source, name), call(ours, name), f"pe.{name}()")
    return walk


def fixture_names():
    return sorted(p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*") if p.is_file())


def walk_fixture(name):
    walk = walk_bytes((FIXTURES / name).read_bytes())
    return walk.gaps, walk.present, walk.compared


def gap_lines(gaps, present):
    """The gaps as list lines. `gaps` maps a fixture to what its walk found, `present` holds the
    paths peoxide has on any fixture. A name it has on none takes one line, with `*` as the
    fixture; every other gap names its fixture, so the same path going wrong elsewhere is new."""
    lines = set()
    for fixture, found in gaps.items():
        for (kind, path, detail), count in Counter(found).items():
            if kind == "missing" and path not in present:
                lines.add(f"missing * {path}")
            else:
                lines.add(f"{kind} {fixture} {path} {count}x {detail}")
    return lines


def listed_lines(text):
    """The lines of each section of the gap list, without comments and blank lines."""
    sections = {"open": set(), "deliberate": set()}
    lines = None
    for line in filter(None, map(str.strip, text.splitlines())):
        if line.startswith("["):
            lines = sections[line.strip("[]")]
        elif not line.startswith("#"):
            lines.add(line)
    return sections


def mismatch(found, listed):
    """What to change so that the list matches the walk, or an empty string."""
    new, gone = sorted(found - listed), sorted(listed - found)
    report = []
    if new:
        report.append(
            f"New gaps ({len(new)}). Fix peoxide, or add these lines to tests/{GAP_LIST.name}, under [open], or"
            " under [deliberate] with the reason:"
        )
        report += [f"+ {line}" for line in new]
    if gone:
        report.append(
            f"Closed gaps ({len(gone)}). Delete these lines from tests/{GAP_LIST.name}, by hand or with"
            " scripts/parity_walk.py --prune:"
        )
        report += [f"- {line}" for line in gone]
    return "\n".join(report)


def prune(text, found):
    """The gap list without the lines whose gap is gone."""
    sections = listed_lines(text)
    gone = (sections["open"] | sections["deliberate"]) - found
    return "".join(line for line in text.splitlines(keepends=True) if line.strip() not in gone)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--prune", action="store_true", help="delete the lines whose gap is gone")
    args = parser.parse_args()
    fixtures = fixture_names()
    # pefile is pure Python, so threads would serialise on the GIL; processes run it in parallel.
    with ProcessPoolExecutor() as pool:
        walks = dict(zip(fixtures, pool.map(walk_fixture, fixtures)))
    present = set().union(*(paths for _, paths, _ in walks.values()))
    found = gap_lines({fixture: gaps for fixture, (gaps, _, _) in walks.items()}, present)

    text = GAP_LIST.read_text(encoding="ascii")
    if args.prune:
        text = prune(text, found)
        with GAP_LIST.open("w", encoding="ascii", newline="\n") as file:
            file.write(text)
    sections = listed_lines(text)
    compared = sum(count for _, _, count in walks.values())
    print(
        f"{len(walks)} files, {compared:,} values compared, "
        f"{len(sections['open'])} open and {len(sections['deliberate'])} deliberate gaps listed"
    )
    report = mismatch(found, sections["open"] | sections["deliberate"])
    if report:
        print(report)
    return bool(report)


if __name__ == "__main__":
    sys.exit(main())
