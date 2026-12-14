"""peoxide's module-level lookup tables are pefile's, and the generated source is current."""

import importlib.util
from pathlib import Path

import pefile
import pytest

import peoxide

ROOT = Path(__file__).resolve().parent.parent


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_constants", ROOT / "scripts" / "gen_constants.py")
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    return generator


GENERATOR = load_generator()


def typed_items(table):
    """Items with their types and order, so that `1 == True` or a reordering cannot pass."""
    return [
        (type(k), k, type(v), [(type(n), n) for n in v] if isinstance(v, list) else v)
        for k, v in table.items()
    ]


@pytest.mark.parametrize("name", GENERATOR.TABLES)
def test_table_matches_pefile(name):
    ours, theirs = getattr(peoxide, name), getattr(pefile, name)
    assert type(ours) is dict
    assert typed_items(ours) == typed_items(theirs)


def test_every_pefile_lookup_table_is_exposed():
    tables = {k for k, v in vars(pefile).items() if k.isupper() and isinstance(v, dict)}
    # pefile's struct-format size table, used by its own parser, not a PE lookup table.
    assert tables - set(GENERATOR.TABLES) == {"STRUCT_SIZEOF_TYPES"}


def test_lookup_reads_like_pefile():
    pe = peoxide.PE(str(ROOT / "tests" / "fixtures" / "sample64.dll"))
    assert peoxide.MACHINE_TYPE[pe.FILE_HEADER.Machine] == "IMAGE_FILE_MACHINE_AMD64"


def test_generated_source_matches_the_generator():
    committed = (ROOT / "peoxide-py" / "src" / "constants.rs").read_text(encoding="utf-8")
    assert committed == GENERATOR.source(), "rerun scripts/gen_constants.py"
