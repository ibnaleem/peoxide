import os
from pathlib import Path

import pefile

import peoxide

fixtures = Path(os.environ["PEOXIDE_FIXTURES"])


def leaves(pe):
    return [
        (
            kind.id,
            item.id,
            language.data.lang,
            pe.get_data(language.data.struct.OffsetToData, language.data.struct.Size),
        )
        for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries
        for item in kind.directory.entries
        for language in item.directory.entries
    ]


def version(pe):
    fixed = pe.VS_FIXEDFILEINFO[0]
    strings = [
        dict(table.entries)
        for info in pe.FileInfo
        for block in info
        if hasattr(block, "StringTable")
        for table in block.StringTable
    ]
    return hex(fixed.Signature), fixed.FileVersionMS, fixed.FileVersionLS, strings


def both(name):
    return peoxide.PE(str(fixtures / name)), pefile.PE(str(fixtures / name))


ours, theirs = both("sample64.dll")
found = leaves(ours)
print("[tree]", [(kind, name, lang, len(data)) for kind, name, lang, data in found])
assert found == leaves(theirs) and found[0][0] == pefile.RESOURCE_TYPE["RT_VERSION"]

print("[version]", found := version(ours))
assert found == version(theirs) and found[0] == "0xfeef04bd" and found[3]

ours, theirs = both("strings.dll")
print("[strings]", found := ours.get_resources_strings())
assert found == theirs.get_resources_strings() and found[:2] == ["Hello", "caf\u00e9"]

none = peoxide.PE(str(fixtures / "driver.sys"))
print("[none]", none.DIRECTORY_ENTRY_RESOURCE, hasattr(none, "VS_VERSIONINFO"))
assert none.DIRECTORY_ENTRY_RESOURCE is None and not hasattr(none, "VS_VERSIONINFO")
print("PASS")
