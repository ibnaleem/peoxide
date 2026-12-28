"""peoxide must differ from pefile only where tests/parity_gaps.txt says so."""

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "parity_walk.py"


def _load():
    spec = importlib.util.spec_from_file_location("parity_walk", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WALK = _load()


def test_the_gap_list_matches_the_walk():
    # A process of its own, because the script's worker processes have to import it by name.
    result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "theirs, ours, gap",
    [
        (1, 2, "value a.dll pe.x 1x pefile 1 peoxide 2"),
        (1, True, "value a.dll pe.x 1x pefile 1 peoxide True"),
        (b"a", None, "value a.dll pe.x 1x pefile b'a' peoxide None"),
        ({1: "a"}, {1: "b"}, "value a.dll pe.x 1x pefile {1: 'a'} peoxide {1: 'b'}"),
        ({1: "a"}, {1.0: "a"}, "value a.dll pe.x 1x pefile {1: 'a'} peoxide {1.0: 'a'}"),
        ([1, 2], [1], "length a.dll pe.x 1x pefile 2 peoxide 1"),
        ([1, 1, 2], [3, 3, 2], "value a.dll pe.x[] 2x pefile 1 peoxide 3"),
        ([1], None, "value a.dll pe.x 1x pefile list peoxide None"),
        (SimpleNamespace(y=1), SimpleNamespace(y=2), "value a.dll pe.x.y 1x pefile 1 peoxide 2"),
        (SimpleNamespace(y=1), SimpleNamespace(), "missing * pe.x.y"),
        (WALK.MISSING, [1], "extra a.dll pe.x 1x pefile undefined peoxide list"),
    ],
)
def test_a_difference_becomes_a_line(theirs, ours, gap):
    walk = WALK.Walk()
    walk.compare(theirs, ours, "pe.x")
    assert WALK.gap_lines({"a.dll": walk.gaps}, walk.present) == {gap}


def test_an_object_pefile_shares_is_compared_with_each_of_ours():
    shared = SimpleNamespace(y=1)
    walk = WALK.Walk()
    walk.compare([shared, shared], [SimpleNamespace(y=1), SimpleNamespace(y=2)], "pe.x")
    assert WALK.gap_lines({"a.dll": walk.gaps}, walk.present) == {
        "value a.dll pe.x[].y 1x pefile 1 peoxide 2"
    }


def test_long_values_that_differ_give_different_lines():
    assert WALK.describe(b"a" * 5000 + b"b") != WALK.describe(b"a" * 5000 + b"c")


def test_a_name_missing_on_some_fixtures_only_names_them():
    walks = {"a.dll": WALK.Walk(), "b.dll": WALK.Walk()}
    walks["a.dll"].compare(1, WALK.MISSING, "pe.x")
    walks["b.dll"].compare(1, 1, "pe.x")
    lines = WALK.gap_lines({name: walk.gaps for name, walk in walks.items()}, walks["b.dll"].present)
    assert lines == {"missing a.dll pe.x 1x pefile 1 peoxide undefined"}


def test_prune_deletes_closed_gaps_and_adds_nothing():
    text = "# why\n[open]\nmissing * pe.closed\nmissing * pe.kept\n\n[deliberate]\n# reason\nold\n"
    assert WALK.prune(text, {"missing * pe.kept", "new"}) == (
        "# why\n[open]\nmissing * pe.kept\n\n[deliberate]\n# reason\n"
    )
