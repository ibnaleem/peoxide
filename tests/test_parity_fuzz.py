"""peoxide must agree with pefile on damaged copies of the fixtures too."""

import subprocess
import sys
import zlib
from pathlib import Path

import pefile
import pytest

import peoxide

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "parity_fuzz.py"


@pytest.fixture
def fuzz(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import parity_fuzz

    return parity_fuzz


def raising(error):
    def parse(data, **options):
        raise error

    return parse


def test_damaged_fixtures_match_pefile():
    # A process of its own, because the script's worker processes have to import it by name.
    result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_every_system_and_python_version_damages_a_file_in_the_same_way(fuzz):
    copies = [fuzz.damaged_copy("sample64.dll", 0, number) for number in range(200)]
    # Update the number when sample64.dll or mutate() changes, never for a Python version.
    checksum = zlib.crc32(b"".join(copies))
    assert checksum == 1112457925


def test_a_wrong_value_is_reported(fuzz, monkeypatch):
    other = peoxide.PE(data=fuzz.damaged_copy("driver.sys", 0, 0))
    monkeypatch.setattr(peoxide, "PE", lambda data: other)
    gaps, _ = fuzz.check(("sample64.dll", 1), 0, set())
    assert any(gap.startswith("value sample64.dll pe.") for gap in gaps)


def test_a_file_only_one_library_refuses_is_reported(fuzz, monkeypatch):
    monkeypatch.setattr(peoxide, "PE", raising(peoxide.PEFormatError("no")))
    assert fuzz.check(("sample64.dll", 1), 0, set())[0] == [
        "refused sample64.dll pe 1x pefile SteadyPE peoxide None"
    ]


def test_an_error_of_peoxide_is_reported_even_where_pefile_crashes(fuzz, monkeypatch):
    monkeypatch.setattr(fuzz, "SteadyPE", raising(AttributeError("pefile")))
    assert fuzz.check(("sample64.dll", 1), 0, set()) == ([], 0)
    monkeypatch.setattr(peoxide, "PE", raising(BaseException("panic")))
    assert fuzz.check(("sample64.dll", 1), 0, set())[0] == ["crash sample64.dll BaseException: panic"]


def test_a_panic_is_reported_even_where_pefile_refuses_the_file(fuzz, monkeypatch):
    binding = (ROOT / "peoxide-py" / "src" / "pe.rs").read_text(encoding="utf-8")
    message = fuzz.parity_walk.INTERNAL_ERROR
    assert f'"{message}' in binding
    monkeypatch.setattr(fuzz, "SteadyPE", raising(pefile.PEFormatError("no")))
    monkeypatch.setattr(peoxide, "PE", raising(peoxide.PEFormatError(message)))
    assert fuzz.check(("sample64.dll", 1), 0, set())[0] == [
        f"crash sample64.dll PEFormatError: {message}"
    ]


def test_a_run_without_copies_is_refused():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--rounds", "0"], capture_output=True, text=True
    )
    assert result.returncode == 2
    assert "--rounds must be at least 1" in result.stderr


def test_a_report_names_the_command_that_replays_the_copy(fuzz):
    assert fuzz.report({("crafted/a.dll", 7): ["value"]}, 3) == (
        "python scripts/parity_fuzz.py crafted/a.dll --seed 3 --round 7\n  value"
    )


@pytest.mark.parametrize(
    "theirs, ours, hidden", [(2**64, 2**64 - 1, True), (2**64, 5, False), (5, 2**64 - 1, False)]
)
def test_only_an_address_that_saturates_is_left_out(fuzz, theirs, ours, hidden):
    line = f"value a.dll pe.DIRECTORY_ENTRY_IMPORT[].imports[].address 1x pefile {theirs} peoxide {ours}"
    assert fuzz.is_saturated(line) == hidden
