# Resources and version

A user walks a file's resources, reads its embedded strings, and gets its version details such as the company name.

## Sub-features

- `tree` walks type, name and language, and reads each leaf's bytes.
- `version` gives the fixed version numbers and the string table.
- `strings` lists the text in the string tables.
- `none` handles a file without resources.

## How to get to it (user POV)

- `pe.DIRECTORY_ENTRY_RESOURCE.entries`, then `.directory` or `.data`
- `pe.get_data(leaf.data.struct.OffsetToData, leaf.data.struct.Size)`
- `pe.VS_VERSIONINFO`, `pe.VS_FIXEDFILEINFO`, `pe.FileInfo`
- `pe.get_resources_strings()`

## Driving it with verify.py

Preconditions: baseline. Fixtures `sample64.dll`, `strings.dll` and `driver.sys`.

Run `python $V drive --run $RUN resources-version`.

- **Walk the tree.** `[tree]` shows one leaf, `(16, 1, 9, 268)`: type RT_VERSION, id, language and size. Its bytes match pefile's.
- **Read the version.** `[version]` shows `0xfeef04bd` and `CompanyName` as `peoxide`.
- **Read strings.** `[strings]` shows `Hello` and `café`.
- **No resources.** `[none]` shows `None False`.
- **Proof.** Exit code 0 and `PASS`.

## Gotchas

- With no resources, `DIRECTORY_ENTRY_RESOURCE` is `None`, where pefile leaves it undefined.
- The version attributes are missing, not `None`, without version information. Use `hasattr`.
- An entry has `directory` or `data`. Reading the other raises `AttributeError`.
- The Python objects of the tree are built on first access. Read them: a `PE()` call that succeeds does not prove them.
