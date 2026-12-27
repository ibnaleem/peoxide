import os
from pathlib import Path

import pefile

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])


def both(path):
    return peoxide.PE(str(path)), pefile.PE(str(path))


def imports(entries):
    return [(d.dll, [(i.name, i.ordinal, hex(i.address)) for i in d.imports]) for d in entries]


def exports(pe):
    return [(s.name, s.ordinal, hex(s.address), s.forwarder) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols]


ours, theirs = both(fixtures / "sample64.dll")
print("[imports]", found := imports(ours.DIRECTORY_ENTRY_IMPORT))
assert found == imports(theirs.DIRECTORY_ENTRY_IMPORT)
assert found[0][0] == b"ntdll.dll" and [i[0] for i in found[0][1]] == [b"RtlAllocateHeap", b"RtlFreeHeap"]

print("[exports]", found := exports(ours))
assert found == exports(theirs)
assert [(e[0], e[1]) for e in found] == [(b"Alpha", 1), (b"Gamma", 3), (None, 2)]

print("[hashes]", ours.get_imphash(), ours.get_exphash())
assert ours.get_imphash() == theirs.get_imphash() == "33095f95e860975c2327fa3ead39954e"
assert ours.get_exphash() == theirs.get_exphash() != ""

bound, reference = both(fixtures / "bound_imports.dll")
print("[bound]", names := [d.name for d in bound.DIRECTORY_ENTRY_BOUND_IMPORT])
assert names == [d.name for d in reference.DIRECTORY_ENTRY_BOUND_IMPORT] and len(names) == 2

empty = peoxide.PE(str(fixtures / "strings.dll"))
print("[none]", empty.DIRECTORY_ENTRY_IMPORT, empty.DIRECTORY_ENTRY_EXPORT.symbols, repr(empty.get_imphash()))
assert empty.DIRECTORY_ENTRY_IMPORT == [] and empty.DIRECTORY_ENTRY_EXPORT.symbols == []
assert empty.get_imphash() == empty.get_exphash() == ""

system32 = Path(os.environ.get("WINDIR", "")) / "System32"
if (system32 / "shell32.dll").exists():
    ours, theirs = both(system32 / "shell32.dll")
    delay = imports(ours.DIRECTORY_ENTRY_DELAY_IMPORT)
    print("[delay] shell32.dll", len(delay), "DLLs, first", delay[0][0])
    assert [(d, len(i)) for d, i in delay] == [
        (d.dll, len(d.imports)) for d in theirs.DIRECTORY_ENTRY_DELAY_IMPORT
    ]
    ours, theirs = both(system32 / "kernel32.dll")
    forwarded = [e for e in exports(ours) if e[3]]
    print("[forwarders] kernel32.dll", len(forwarded), "forwarded, first", forwarded[0])
    assert exports(ours) == exports(theirs)
else:
    print("[delay] [forwarders] NOT COVERED: needs Windows system DLLs")
print("PASS")
