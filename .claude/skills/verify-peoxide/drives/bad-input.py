import os
import random
from pathlib import Path

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])
data = (fixtures / "sample64.dll").read_bytes()


def is_panic(error):
    """The bindings turn a Rust panic into a PEFormatError with this text (no_panic in lib.rs)."""
    return "internal peoxide error" in str(error)


def raised(*args, **kwargs):
    try:
        peoxide.PE(*args, **kwargs)
    except Exception as error:
        assert not is_panic(error), error
        return error
    raise AssertionError(f"no exception for {args} {list(kwargs)}")


cases = {"empty": b"", "only MZ": b"MZ", "text": b"not a pe file", "zeros": bytes(4096), "truncated": data[:0x80]}
for name, content in cases.items():
    print("[not-pe]", name, "->", repr(error := raised(data=content)))
    assert type(error) is peoxide.PEFormatError

print("[missing]", repr(error := raised(str(fixtures / "no-such-file.exe"))))
assert isinstance(error, FileNotFoundError)
for kwargs in ({}, {"name": "a.exe", "data": data}):
    print("[arguments]", sorted(kwargs), "->", repr(error := raised(**kwargs)))
    assert isinstance(error, TypeError)

# Corrupt files stay in memory: written to disk, antivirus may remove them.
seed, parsed, rejected, panics = 1, 0, 0, 0
rng = random.Random(seed)
for _ in range(2000):
    corrupt = bytearray(data)
    for _ in range(rng.randint(1, 16)):
        corrupt[rng.randrange(len(corrupt))] = rng.randrange(256)
    try:
        pe = peoxide.PE(data=bytes(corrupt))
    except peoxide.PEFormatError as error:
        rejected += 1
        panics += is_panic(error)
        continue
    # Some directories are built on first access, so read them all.
    for attribute in dir(pe):
        if attribute.startswith("DIRECTORY_ENTRY_"):
            getattr(pe, attribute)
    parsed += 1
print(f"[corrupted] seed {seed}: {parsed} parsed, {rejected} raised PEFormatError, {panics} panicked")
assert parsed and rejected and not panics
print("PASS")
