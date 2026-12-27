import os
from pathlib import Path

import pefile

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])


def both(path):
    return peoxide.PE(str(path)), pefile.PE(str(path))


ours, theirs = both(fixtures / "sample64.dll")
entry, reference = ours.DIRECTORY_ENTRY_DEBUG[0].entry, theirs.DIRECTORY_ENTRY_DEBUG[0].entry
print("[codeview]", entry.PdbFileName, entry.Signature_String)
assert (entry.PdbFileName, entry.Signature_String) == (reference.PdbFileName, reference.Signature_String)

tls = ours.DIRECTORY_ENTRY_TLS.struct
print("[tls]", hex(tls.AddressOfCallBacks))
assert tls.AddressOfCallBacks == theirs.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks

ours, theirs = both(fixtures / "debug_misc32.exe")


def misc(pe):
    # A record that cannot be read has no entry, or Data that is None here and undefined in pefile.
    return [getattr(d.entry, "Data", None) for d in pe.DIRECTORY_ENTRY_DEBUG]


print("[misc]", [data and data.rstrip(b"\0") for data in misc(ours)])
assert misc(ours) == misc(theirs) and any(misc(ours))

ours, theirs = both(fixtures / "load_config64.dll")
config, reference = ours.DIRECTORY_ENTRY_LOAD_CONFIG.struct, theirs.DIRECTORY_ENTRY_LOAD_CONFIG.struct
print("[load-config]", config.Size, hex(config.SecurityCookie))
assert (config.Size, config.SecurityCookie) == (reference.Size, reference.SecurityCookie)


def functions(pe):
    return [(e.struct.BeginAddress, e.struct.EndAddress) for e in pe.DIRECTORY_ENTRY_EXCEPTION]


ours, theirs = both(fixtures / "exceptions64.dll")
print("[exceptions]", found := functions(ours))
assert found and found == functions(theirs)


def relocations(pe):
    return [(e.type, e.rva) for block in pe.DIRECTORY_ENTRY_BASERELOC for e in block.entries]


ours, theirs = both(fixtures / "strings.dll")
print("[relocations]", found := relocations(ours))
assert found and found == relocations(theirs)

kernel32 = Path(os.environ.get("WINDIR", "")) / "System32" / "kernel32.dll"
if kernel32.exists():
    ours, theirs = both(kernel32)
    print("[rich] kernel32.dll", ours.get_rich_header_hash(), len(ours.RICH_HEADER.values))
    assert ours.get_rich_header_hash() == theirs.get_rich_header_hash() != ""
    assert list(ours.RICH_HEADER.values) == list(theirs.RICH_HEADER.values)
else:
    print("[rich] NOT COVERED: needs a Windows system DLL")
print("PASS")
