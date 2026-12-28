"""Check that peoxide still agrees with pefile on damaged copies of the files in tests/fixtures.

Usage: python scripts/parity_fuzz.py [FIXTURE...] [--seed S] [--rounds N | --round R]

Damages each fixture in N ways and compares both libraries on every copy with the walk in
parity_walk.py. Names that tests/parity_gaps.txt lists as missing are left out. Each copy depends
only on (seed, fixture, round). Exits with 1 when a copy has a gap, and prints the gaps with the
command that replays that copy alone.

Without a FIXTURE it takes all but two kinds. One that the gap list names differs from pefile
before any damage, so a new gap in a copy of it could not be told from the listed one. One larger
than MAX_FIXTURE_SIZE repeats a structure thousands of times, and takes 30 times as long.
"""

import argparse
import gc
import random
import re
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from functools import lru_cache
from itertools import repeat

import pefile

import parity_walk
import peoxide

SEED = 0
ROUNDS = 400
MAX_FIXTURE_SIZE = 0x2000
MAX_REPORTED = 10


class SteadyPE(pefile.PE):
    """pefile without two effects that have nothing to do with how it reads a damaged file."""

    # pefile tries the section it found last before it searches the list. Where sections overlap,
    # its answer then depends on the lookups before it. Always search the list.
    _get_section_by_rva_last_used = property(lambda self: None, lambda self, section: None)

    def write(self, filename=None):
        # generate_checksum() sums what write() returns. That is not the file where headers were
        # padded because the file ends inside them, or where parsed structures overlap.
        return bytearray(self.__data__)


def below(rng, limit):
    """A number in range(limit). Python keeps only random() the same from version to version."""
    return int(rng.random() * limit)


def pick(rng, items):
    return items[below(rng, len(items))]


@lru_cache(maxsize=1)  # the copies of one fixture come one after another
def layout(data):
    """Where to damage a file, and addresses worth writing there: the offsets of each kind of
    structure pefile reads from it, then the end of the file and of each section."""
    pe = pefile.PE(data=data)
    offsets = defaultdict(set)
    for structure in pe.__structures__:
        start = structure.get_file_offset()
        offsets[structure.name].update(range(start, start + structure.sizeof()))
    # Export tables and all names are no structures of pefile's. A directory's range has some.
    for directory in pe.OPTIONAL_HEADER.DATA_DIRECTORY:
        try:
            start = pe.get_offset_from_rva(directory.VirtualAddress)
        except pefile.PEFormatError:
            continue
        offsets[directory.name].update(range(start, min(start + directory.Size, len(data))))
    # The rest, without the padding between structures.
    offsets["rest"] = {offset for offset, byte in enumerate(data) if byte}
    kinds = [sorted(o for o in found if o < len(data)) for found in offsets.values()]
    ends = [len(data)] + [s.VirtualAddress + s.SizeOfRawData for s in pe.sections]
    return [kind for kind in kinds if kind], ends


def mutate(data, rng):
    """A copy of `data` that is cut short, or has one to three numbers changed in one kind of
    structure."""
    kinds, ends = layout(data)
    if below(rng, 4) == 0:
        return data[: pick(rng, kinds[-1])]
    offsets = pick(rng, kinds)
    damaged = bytearray(data)
    for _ in range(1 + below(rng, 3)):
        size = pick(rng, [1, 2, 4, 4])
        at = pick(rng, offsets) // size * size
        old = int.from_bytes(damaged[at : at + size], "little")
        copied = pick(rng, kinds[-1]) // 4 * 4
        value = pick(
            rng,
            [
                0,
                1,
                (1 << (8 * size - 1)) - 1,
                1 << (8 * size - 1),
                (1 << (8 * size)) - 1,
                pick(rng, ends) - below(rng, 4),
                old + 1,
                old - 1,
                old ^ (1 << below(rng, 8 * size)),
                int.from_bytes(data[copied : copied + 4], "little"),
                below(rng, 1 << (8 * size)),
            ],
        )
        damaged[at : at + size] = (value % (1 << (8 * size))).to_bytes(size, "little")
    return bytes(damaged)


def damaged_copy(fixture, seed, number):
    data = (parity_walk.FIXTURES / fixture).read_bytes()
    return mutate(data, random.Random(f"{seed}:{fixture}:{number}"))


def compare(data):
    """The walk over one input, or None where pefile crashes and there is nothing to compare."""
    ours = parity_walk.parse(peoxide.PE, data)
    # Built on first use. The walk would take an error that pefile raises too as agreement.
    for name in parity_walk.DIRECTORIES + parity_walk.PE_METHODS:
        value = parity_walk.read(ours, name)
        if callable(value):
            value()
    try:
        theirs = parity_walk.parse(SteadyPE, data)
    except Exception:  # such as AttributeError in parse_dynamic_relocations
        return None
    return parity_walk.walk_parsed(theirs, ours, SteadyPE, data)


def at_any_depth(line):
    """A name peoxide lacks on one level of the resource tree is the same gap on every level."""
    return line.replace(".directory.entries[]", "") if line.startswith("missing * ") else line


def is_saturated(line):
    """Whether pefile's import address is above 2**64 - 1 and peoxide's stops there, which the gap
    list has as deliberate. Damage to ImageBase can bring it out in any 64-bit file."""
    found = re.search(r"\.imports\[\]\.address \d+x pefile (\d+) peoxide (\d+)$", line)
    return found is not None and int(found[1]) > int(found[2]) == 2**64 - 1


def check(copy, seed, listed):
    """The gaps on one damaged copy that the list does not have, and how many values it compared."""
    fixture, number = copy
    try:
        walk = compare(damaged_copy(fixture, seed, number))
    except BaseException as error:  # a Rust panic is not an Exception
        return [f"crash {fixture} {type(error).__name__}: {error}"], 0
    if walk is None:
        return [], 0
    lines = parity_walk.gap_lines({fixture: walk.gaps}, walk.present)
    new = [line for line in lines if at_any_depth(line) not in listed and not is_saturated(line)]
    return sorted(new), walk.compared


def check_all(copies, seed, listed, workers=None):
    """What `check` returns for each copy."""
    results = []
    chunk = 1 if workers == 1 else 8
    try:
        # gc.freeze: pefile runs a full collection on every checksum and every file it refuses.
        with ProcessPoolExecutor(workers, initializer=gc.freeze) as pool:
            results.extend(pool.map(check, copies, repeat(seed), repeat(listed), chunksize=chunk))
    except BrokenProcessPool:
        if workers != 1:
            return check_all(copies, seed, listed, workers=1)
        # One worker takes the copies in order, so it died on the first one without a result.
        fixture, _ = copies[len(results)]
        results.append(([f"crash {fixture} the process died"], 0))
    return results


def report(failures, seed):
    """`failures` maps (fixture, round) to the gaps found there."""
    lines = []
    for (fixture, number), gaps in list(failures.items())[:MAX_REPORTED]:
        lines.append(f"python scripts/parity_fuzz.py {fixture} --seed {seed} --round {number}")
        lines += [f"  {gap}" for gap in gaps]
    if len(failures) > MAX_REPORTED:
        lines.append(f"... and {len(failures) - MAX_REPORTED} more copies")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("fixtures", nargs="*", metavar="FIXTURE", help="path under tests/fixtures")
    parser.add_argument("--seed", type=int, default=SEED)
    rounds = parser.add_mutually_exclusive_group()
    rounds.add_argument("--rounds", type=int, default=ROUNDS, help="copies of each fixture")
    rounds.add_argument("--round", type=int, help="check only this copy")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")

    sections = parity_walk.listed_lines(parity_walk.GAP_LIST.read_text(encoding="ascii"))
    lines = sections["open"] | sections["deliberate"]
    already_differ = {line.split()[1] for line in lines}
    listed = set(map(at_any_depth, lines))
    fixtures = args.fixtures or [
        name
        for name in parity_walk.fixture_names()
        if name not in already_differ
        and (parity_walk.FIXTURES / name).stat().st_size <= MAX_FIXTURE_SIZE
    ]
    numbers = range(args.rounds) if args.round is None else [args.round]
    copies = [(fixture, number) for fixture in fixtures for number in numbers]
    results = check_all(copies, args.seed, listed)
    failures = {copy: gaps for copy, (gaps, _) in zip(copies, results) if gaps}
    compared = sum(count for _, count in results)
    print(f"{len(copies)} damaged copies of {len(fixtures)} files, {compared:,} values compared")
    if failures:
        print(report(failures, args.seed))
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
