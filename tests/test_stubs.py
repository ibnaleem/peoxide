"""peoxide.pyi lists every attribute of the classes reachable from PE.

mypy.stubtest checks PE and PEFormatError. The other classes are not importable, so it skips
the stub's private `_Name` classes; this test checks those against live objects instead.
"""

import ast
import os
from pathlib import Path

import peoxide

STUB = Path(__file__).parent.parent / "peoxide.pyi"
WINDIR = Path(os.environ.get("WINDIR", r"C:\Windows"))
FIXTURES = Path(__file__).parent / "fixtures"
SYSTEM = [WINDIR / "System32" / name for name in ("kernel32.dll", "user32.dll")]
SYSTEM = [path for path in SYSTEM if path.exists()]
# Classes that no fixture produces, only the system DLLs above.
SYSTEM_ONLY = {"ExDllCharacteristics", "RichHeader"}
SAMPLES = SYSTEM + [
    FIXTURES / "sample64.dll",
    FIXTURES / "sample32.exe",
    # Every unwind code layout, which the system DLLs above do not all have.
    FIXTURES / "exceptions64.dll",
    # Every kind of dynamic relocation.
    FIXTURES / "load_config64.dll",
    FIXTURES / "bound_imports.dll",
    FIXTURES / "debug_misc32.exe",
    # Delay imports.
    FIXTURES / "crafted" / "shared_delay_thunks.dll",
    # Named resource entries.
    FIXTURES / "crafted" / "shared_resource_names.dll",
]


def stub_attributes():
    """`{class name without the underscore: names}` for the stub's private classes. The base
    class of the structures is left out, and its names are added to each of them."""
    classes = {}
    for node in ast.parse(STUB.read_text()).body:
        if isinstance(node, ast.ClassDef) and node.name.startswith("_"):
            classes[node.name[1:]] = {
                (item.target.id if isinstance(item, ast.AnnAssign) else item.name)
                for item in node.body
                if isinstance(item, (ast.AnnAssign, ast.FunctionDef))
            }
            for base in node.bases:
                classes[node.name[1:]] |= classes[base.id[1:]]
    del classes["Structure"]
    return classes


def runtime_classes():
    """`{class name: (class, public attribute names)}` for every peoxide object reachable from
    PE."""
    # `seen` holds each object, so a value built on access can't be freed and its id reused.
    found, seen = {}, {}

    def walk(obj):
        if id(obj) in seen:
            return
        seen[id(obj)] = obj
        if isinstance(obj, list):
            for item in obj:
                walk(item)
            return
        if type(obj).__module__ != "peoxide":
            return
        _, names = found.setdefault(type(obj).__name__, (type(obj), set()))
        for name in dir(obj):
            if name.startswith("__"):
                continue
            # Some attributes exist on only some instances, such as a resource entry's
            # `directory` or `data`; count them wherever they appear.
            try:
                value = getattr(obj, name)
            except AttributeError:
                continue
            names.add(name)
            walk(value)

    # Held until the walk ends, so a freed object's id cannot be reused and look already seen.
    pes = [peoxide.PE(str(path)) for path in SAMPLES]
    for pe in pes:
        walk(pe)
    found.pop("PE", None)
    return found


def test_private_stub_classes_match_runtime():
    stub, runtime = stub_attributes(), runtime_classes()
    assert set(runtime) == (set(stub) if SYSTEM else set(stub) - SYSTEM_ONLY)
    for name, (cls, names) in runtime.items():
        assert names <= stub[name], f"attributes missing from _{name}"
        # Attributes no sample produced must still be defined on the class.
        extra = {attr for attr in stub[name] - names if not hasattr(cls, attr)}
        assert not extra, f"_{name} lists names peoxide does not define"
