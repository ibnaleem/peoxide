"""peoxide's module-level data is pefile's, and the generated source is current."""

import importlib.util
import types
from pathlib import Path

import pefile
import pytest

import peoxide

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = str(ROOT / "tests" / "fixtures" / "sample64.dll")

# Public data in pefile that peoxide leaves out, and why.
EXCLUDED = {
    "sublang_name": "left over from the loop that builds SUBLANG",
    "sublang_value": "left over from the loop that builds SUBLANG",
}


def is_data(name, value):
    """Everything public in pefile except its functions, classes and imported modules."""
    return not name.startswith("_") and not callable(value) and not isinstance(value, types.ModuleType)


PEFILE_DATA = [name for name, value in vars(pefile).items() if is_data(name, value)]


def typed(value):
    """The value with the type of every part and the order of dicts, so that `1 == True`, a
    list in place of a tuple or a reordering cannot pass."""
    if isinstance(value, dict):
        return dict, [(typed(k), typed(v)) for k, v in value.items()]
    if isinstance(value, (list, tuple)):
        return type(value), [typed(v) for v in value]
    return type(value), value


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_constants", ROOT / "scripts" / "gen_constants.py")
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    return generator


@pytest.mark.parametrize("name", [name for name in PEFILE_DATA if name not in EXCLUDED])
def test_constant_matches_pefile(name):
    assert name in peoxide.__all__
    assert typed(getattr(peoxide, name)) == typed(getattr(pefile, name))


def test_exclusions_are_pefile_data():
    assert set(EXCLUDED) <= set(PEFILE_DATA)


def test_lookup_reads_like_pefile():
    pe = peoxide.PE(SAMPLE)
    assert peoxide.MACHINE_TYPE[pe.FILE_HEADER.Machine] == "IMAGE_FILE_MACHINE_AMD64"
    assert pe.PE_TYPE == peoxide.OPTIONAL_HEADER_MAGIC_PE_PLUS


def test_assigning_to_a_constant_does_not_change_parsing(monkeypatch):
    def imports():
        return [(d.dll, [i.name for i in d.imports]) for d in peoxide.PE(SAMPLE).DIRECTORY_ENTRY_IMPORT]

    expected = imports()
    assert expected
    monkeypatch.setattr(peoxide, "fast_load", True)
    monkeypatch.setattr(peoxide, "MAX_IMPORT_SYMBOLS", 0)
    assert imports() == expected


def test_generated_source_matches_the_generator():
    committed = (ROOT / "peoxide-py" / "src" / "constants.rs").read_text(encoding="utf-8")
    assert committed == load_generator().source(), "rerun scripts/gen_constants.py"
