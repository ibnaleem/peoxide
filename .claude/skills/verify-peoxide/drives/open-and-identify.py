import mmap
import os
from pathlib import Path

import pefile

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])
path = fixtures / "sample64.dll"


def summary(pe):
    return (
        hex(pe.OPTIONAL_HEADER.ImageBase),
        hex(pe.FILE_HEADER.Machine),
        [(s.Name.rstrip(b"\0"), hex(s.VirtualAddress), s.IMAGE_SCN_MEM_EXECUTE) for s in pe.sections],
    )


print("[open-path]", expected := summary(peoxide.PE(str(path))))
assert expected == summary(pefile.PE(str(path)))
assert [name for name, _, _ in expected[2]] == [b".text", b".rdata", b".rsrc"]

print("[open-data] bytes, bytearray, memoryview, mmap")
data = path.read_bytes()
for source in (data, bytearray(data), memoryview(data)):
    assert summary(peoxide.PE(data=source)) == expected, type(source)
with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
    assert summary(peoxide.PE(data=mapped)) == expected

print("[open-with] context manager")
with peoxide.PE(str(path)) as pe:
    assert summary(pe) == expected

for name, kind in [("sample64.dll", "dll"), ("sample32.exe", "exe"), ("driver.sys", "driver")]:
    pe, reference = peoxide.PE(str(fixtures / name)), pefile.PE(str(fixtures / name))
    found = {"exe": pe.is_exe(), "dll": pe.is_dll(), "driver": pe.is_driver()}
    print("[identify]", name, found, hex(pe.PE_TYPE))
    assert [k for k, v in found.items() if v] == [kind]
    assert pe.PE_TYPE == reference.PE_TYPE
print("PASS")
