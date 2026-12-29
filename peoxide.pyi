"""Type stubs for peoxide. Classes with a leading underscore are not importable from
peoxide; they name the types of PE's attributes."""

import os
from collections.abc import Iterable, Sequence
from types import TracebackType
from typing import Any, Final, final

from typing_extensions import Self

__all__ = [
    "DEBUG_TYPE",
    "DIRECTORY_ENTRY",
    "DLL_CHARACTERISTICS",
    "EX_DLL_CHARACTERISTICS",
    "IMAGE_CHARACTERISTICS",
    "IMAGE_DOSZM_SIGNATURE",
    "IMAGE_DOS_SIGNATURE",
    "IMAGE_LE_SIGNATURE",
    "IMAGE_LX_SIGNATURE",
    "IMAGE_NE_SIGNATURE",
    "IMAGE_NT_SIGNATURE",
    "IMAGE_NUMBEROF_DIRECTORY_ENTRIES",
    "IMAGE_ORDINAL_FLAG",
    "IMAGE_ORDINAL_FLAG64",
    "IMAGE_TE_SIGNATURE",
    "LANG",
    "MACHINE_TYPE",
    "MAX_DLL_LENGTH",
    "MAX_IMPORT_NAME_LENGTH",
    "MAX_IMPORT_SYMBOLS",
    "MAX_RESOURCE_DEPTH",
    "MAX_RESOURCE_ENTRIES",
    "MAX_SECTIONS",
    "MAX_STRING_LENGTH",
    "MAX_SYMBOL_EXPORT_COUNT",
    "MAX_SYMBOL_NAME_LENGTH",
    "MIN_VALID_FILE_ALIGNMENT",
    "OPTIONAL_HEADER_MAGIC_PE",
    "OPTIONAL_HEADER_MAGIC_PE_PLUS",
    "PE",
    "PEFormatError",
    "REGISTERS",
    "RELOCATION_TYPE",
    "RESOURCE_TYPE",
    "SECTION_CHARACTERISTICS",
    "SECTOR_SIZE",
    "STRUCT_SIZEOF_TYPES",
    "SUBLANG",
    "SUBSYSTEM_TYPE",
    "UNWIND_INFO_FLAGS",
    "UWOP_ALLOC_LARGE",
    "UWOP_ALLOC_SMALL",
    "UWOP_EPILOG",
    "UWOP_PUSH_MACHFRAME",
    "UWOP_PUSH_NONVOL",
    "UWOP_SAVE_NONVOL",
    "UWOP_SAVE_NONVOL_FAR",
    "UWOP_SAVE_XMM128",
    "UWOP_SAVE_XMM128_FAR",
    "UWOP_SET_FPREG",
    "allowed_filename",
    "allowed_function_name",
    "debug_types",
    "directory_entry_types",
    "dll_characteristics",
    "ex_dll_characteristics",
    "fast_load",
    "image_characteristics",
    "lang",
    "machine_types",
    "registers",
    "relocation_types",
    "resource_type",
    "section_characteristics",
    "sublang",
    "subsystem_types",
    "unwind_info_flags",
]

class PEFormatError(Exception): ...

# pefile's lookup tables: each maps names to values and values to names.
DIRECTORY_ENTRY: dict[str | int, str | int]
IMAGE_CHARACTERISTICS: dict[str | int, str | int]
SECTION_CHARACTERISTICS: dict[str | int, str | int]
DEBUG_TYPE: dict[str | int, str | int]
SUBSYSTEM_TYPE: dict[str | int, str | int]
MACHINE_TYPE: dict[str | int, str | int]
RELOCATION_TYPE: dict[str | int, str | int]
DLL_CHARACTERISTICS: dict[str | int, str | int]
EX_DLL_CHARACTERISTICS: dict[str | int, str | int]
UNWIND_INFO_FLAGS: dict[str | int, str | int]
REGISTERS: dict[str | int, str | int]
RESOURCE_TYPE: dict[str | int, str | int]
LANG: dict[str | int, str | int]
# Names map to values; values map to the list of names that share them.
SUBLANG: dict[str | int, int | list[str]]
# The (name, value) pairs each table is built from.
directory_entry_types: list[tuple[str, int]]
image_characteristics: list[tuple[str, int]]
section_characteristics: list[tuple[str, int]]
debug_types: list[tuple[str, int]]
subsystem_types: list[tuple[str, int]]
machine_types: list[tuple[str, int]]
relocation_types: list[tuple[str, int]]
dll_characteristics: list[tuple[str, int]]
ex_dll_characteristics: list[tuple[str, int]]
unwind_info_flags: list[tuple[str, int]]
registers: list[tuple[str, int]]
resource_type: list[tuple[str, int]]
lang: list[tuple[str, int]]
sublang: list[tuple[str, int]]

# Final, because peoxide never reads these back: assigning to one does not change parsing.
MAX_STRING_LENGTH: Final[int]
MAX_IMPORT_SYMBOLS: Final[int]
MAX_IMPORT_NAME_LENGTH: Final[int]
MAX_DLL_LENGTH: Final[int]
MAX_SYMBOL_NAME_LENGTH: Final[int]
MAX_SECTIONS: Final[int]
MAX_RESOURCE_ENTRIES: Final[int]
MAX_RESOURCE_DEPTH: Final[int]
MAX_SYMBOL_EXPORT_COUNT: Final[int]
IMAGE_DOS_SIGNATURE: Final[int]
IMAGE_DOSZM_SIGNATURE: Final[int]
IMAGE_NE_SIGNATURE: Final[int]
IMAGE_LE_SIGNATURE: Final[int]
IMAGE_LX_SIGNATURE: Final[int]
IMAGE_TE_SIGNATURE: Final[int]
IMAGE_NT_SIGNATURE: Final[int]
IMAGE_NUMBEROF_DIRECTORY_ENTRIES: Final[int]
IMAGE_ORDINAL_FLAG: Final[int]
IMAGE_ORDINAL_FLAG64: Final[int]
OPTIONAL_HEADER_MAGIC_PE: Final[int]
OPTIONAL_HEADER_MAGIC_PE_PLUS: Final[int]
MIN_VALID_FILE_ALIGNMENT: Final[int]
SECTOR_SIZE: Final[int]
UWOP_PUSH_NONVOL: Final[int]
UWOP_ALLOC_LARGE: Final[int]
UWOP_ALLOC_SMALL: Final[int]
UWOP_SET_FPREG: Final[int]
UWOP_SAVE_NONVOL: Final[int]
UWOP_SAVE_NONVOL_FAR: Final[int]
UWOP_EPILOG: Final[int]
UWOP_SAVE_XMM128: Final[int]
UWOP_SAVE_XMM128_FAR: Final[int]
UWOP_PUSH_MACHFRAME: Final[int]
allowed_filename: Final[bytes]
allowed_function_name: Final[bytes]
# The size in bytes of each `struct` format character.
STRUCT_SIZEOF_TYPES: dict[str, int]
# Accepted so pefile code runs unchanged, and ignored, like PE's argument of the same name.
fast_load: bool

class _Structure:
    """What every structure and section has, as in pefile."""

    @property
    def name(self) -> str: ...
    def sizeof(self) -> int: ...
    def get_file_offset(self) -> int: ...
    def get_field_absolute_offset(self, field_name: str) -> int: ...
    def get_field_relative_offset(self, field_name: str) -> int: ...
    def all_zeroes(self) -> bool: ...
    def dump(self, indentation: int = 0) -> list[str]: ...
    def dump_dict(self) -> dict[str, Any]: ...

@final
class _DosHeader(_Structure):
    e_magic: int
    e_cblp: int
    e_cp: int
    e_crlc: int
    e_cparhdr: int
    e_minalloc: int
    e_maxalloc: int
    e_ss: int
    e_sp: int
    e_csum: int
    e_ip: int
    e_cs: int
    e_lfarlc: int
    e_ovno: int
    e_res: bytes
    e_oemid: int
    e_oeminfo: int
    e_res2: bytes
    e_lfanew: int

@final
class _NtHeaders(_Structure):
    Signature: int
    FILE_HEADER: _FileHeader
    OPTIONAL_HEADER: _OptionalHeader

@final
class _FileHeader(_Structure):
    Machine: int
    NumberOfSections: int
    TimeDateStamp: int
    PointerToSymbolTable: int
    NumberOfSymbols: int
    SizeOfOptionalHeader: int
    Characteristics: int
    IMAGE_FILE_RELOCS_STRIPPED: bool
    IMAGE_FILE_EXECUTABLE_IMAGE: bool
    IMAGE_FILE_LINE_NUMS_STRIPPED: bool
    IMAGE_FILE_LOCAL_SYMS_STRIPPED: bool
    IMAGE_FILE_AGGRESIVE_WS_TRIM: bool
    IMAGE_FILE_LARGE_ADDRESS_AWARE: bool
    IMAGE_FILE_16BIT_MACHINE: bool
    IMAGE_FILE_BYTES_REVERSED_LO: bool
    IMAGE_FILE_32BIT_MACHINE: bool
    IMAGE_FILE_DEBUG_STRIPPED: bool
    IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP: bool
    IMAGE_FILE_NET_RUN_FROM_SWAP: bool
    IMAGE_FILE_SYSTEM: bool
    IMAGE_FILE_DLL: bool
    IMAGE_FILE_UP_SYSTEM_ONLY: bool
    IMAGE_FILE_BYTES_REVERSED_HI: bool

@final
class _DataDirectory(_Structure):
    VirtualAddress: int
    Size: int

@final
class _OptionalHeader(_Structure):
    Magic: int
    MajorLinkerVersion: int
    MinorLinkerVersion: int
    SizeOfCode: int
    SizeOfInitializedData: int
    SizeOfUninitializedData: int
    AddressOfEntryPoint: int
    BaseOfCode: int
    BaseOfData: int | None
    ImageBase: int
    SectionAlignment: int
    FileAlignment: int
    MajorOperatingSystemVersion: int
    MinorOperatingSystemVersion: int
    MajorImageVersion: int
    MinorImageVersion: int
    MajorSubsystemVersion: int
    MinorSubsystemVersion: int
    Reserved1: int
    SizeOfImage: int
    SizeOfHeaders: int
    CheckSum: int
    Subsystem: int
    DllCharacteristics: int
    SizeOfStackReserve: int
    SizeOfStackCommit: int
    SizeOfHeapReserve: int
    SizeOfHeapCommit: int
    LoaderFlags: int
    NumberOfRvaAndSizes: int
    DATA_DIRECTORY: list[_DataDirectory]
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: bool
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: bool
    IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: bool
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT: bool
    IMAGE_DLLCHARACTERISTICS_NO_ISOLATION: bool
    IMAGE_DLLCHARACTERISTICS_NO_SEH: bool
    IMAGE_DLLCHARACTERISTICS_NO_BIND: bool
    IMAGE_DLLCHARACTERISTICS_APPCONTAINER: bool
    IMAGE_DLLCHARACTERISTICS_WDM_DRIVER: bool
    IMAGE_DLLCHARACTERISTICS_GUARD_CF: bool
    IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE: bool

@final
class _Section(_Structure):
    Name: bytes
    Misc: int
    Misc_PhysicalAddress: int
    Misc_VirtualSize: int
    VirtualAddress: int
    SizeOfRawData: int
    PointerToRawData: int
    PointerToRelocations: int
    PointerToLinenumbers: int
    NumberOfRelocations: int
    NumberOfLinenumbers: int
    Characteristics: int
    IMAGE_SCN_TYPE_REG: bool
    IMAGE_SCN_TYPE_DSECT: bool
    IMAGE_SCN_TYPE_NOLOAD: bool
    IMAGE_SCN_TYPE_GROUP: bool
    IMAGE_SCN_TYPE_NO_PAD: bool
    IMAGE_SCN_TYPE_COPY: bool
    IMAGE_SCN_CNT_CODE: bool
    IMAGE_SCN_CNT_INITIALIZED_DATA: bool
    IMAGE_SCN_CNT_UNINITIALIZED_DATA: bool
    IMAGE_SCN_LNK_OTHER: bool
    IMAGE_SCN_LNK_INFO: bool
    IMAGE_SCN_LNK_OVER: bool
    IMAGE_SCN_LNK_REMOVE: bool
    IMAGE_SCN_LNK_COMDAT: bool
    IMAGE_SCN_MEM_PROTECTED: bool
    IMAGE_SCN_NO_DEFER_SPEC_EXC: bool
    IMAGE_SCN_GPREL: bool
    IMAGE_SCN_MEM_FARDATA: bool
    IMAGE_SCN_MEM_SYSHEAP: bool
    IMAGE_SCN_MEM_PURGEABLE: bool
    IMAGE_SCN_MEM_16BIT: bool
    IMAGE_SCN_MEM_LOCKED: bool
    IMAGE_SCN_MEM_PRELOAD: bool
    IMAGE_SCN_ALIGN_1BYTES: bool
    IMAGE_SCN_ALIGN_2BYTES: bool
    IMAGE_SCN_ALIGN_4BYTES: bool
    IMAGE_SCN_ALIGN_8BYTES: bool
    IMAGE_SCN_ALIGN_16BYTES: bool
    IMAGE_SCN_ALIGN_32BYTES: bool
    IMAGE_SCN_ALIGN_64BYTES: bool
    IMAGE_SCN_ALIGN_128BYTES: bool
    IMAGE_SCN_ALIGN_256BYTES: bool
    IMAGE_SCN_ALIGN_512BYTES: bool
    IMAGE_SCN_ALIGN_1024BYTES: bool
    IMAGE_SCN_ALIGN_2048BYTES: bool
    IMAGE_SCN_ALIGN_4096BYTES: bool
    IMAGE_SCN_ALIGN_8192BYTES: bool
    IMAGE_SCN_ALIGN_MASK: bool
    IMAGE_SCN_LNK_NRELOC_OVFL: bool
    IMAGE_SCN_MEM_DISCARDABLE: bool
    IMAGE_SCN_MEM_NOT_CACHED: bool
    IMAGE_SCN_MEM_NOT_PAGED: bool
    IMAGE_SCN_MEM_SHARED: bool
    IMAGE_SCN_MEM_EXECUTE: bool
    IMAGE_SCN_MEM_READ: bool
    IMAGE_SCN_MEM_WRITE: bool
    def get_data(
        self, start: int | None = None, length: int | None = None, ignore_padding: bool = False
    ) -> bytes: ...
    PointerToRawData_adj: int
    VirtualAddress_adj: int
    section_min_addr: int
    section_max_addr: int
    next_section_virtual_address: int | None
    def get_PointerToRawData_adj(self) -> int: ...
    def get_VirtualAddress_adj(self) -> int: ...
    def get_entropy(self) -> float: ...
    def entropy_H(self, data: bytes | bytearray | memoryview | Sequence[int] | None) -> float: ...
    def get_hash_md5(self) -> str: ...
    def get_hash_sha1(self) -> str: ...
    def get_hash_sha256(self) -> str: ...
    def get_hash_sha512(self) -> str: ...
    def contains_rva(self, rva: int) -> bool: ...
    def contains(self, rva: int) -> bool: ...
    def contains_offset(self, offset: int) -> bool: ...
    def get_offset_from_rva(self, rva: int) -> int: ...
    def get_rva_from_offset(self, offset: int) -> int: ...

@final
class _ImageImportDescriptor(_Structure):
    OriginalFirstThunk: int
    Characteristics: int
    TimeDateStamp: int
    ForwarderChain: int
    Name: int
    FirstThunk: int

@final
class _ImageDelayImportDescriptor(_Structure):
    grAttrs: int
    szName: int
    phmod: int
    pIAT: int
    pINT: int
    pBoundIAT: int
    pUnloadIAT: int
    dwTimeStamp: int

@final
class _ImageThunkData(_Structure):
    ForwarderString: int
    Function: int
    Ordinal: int
    AddressOfData: int

@final
class _ImportData:
    name: bytes | None
    hint: int | None
    ordinal: int | None
    import_by_ordinal: bool
    address: int
    struct_table: _ImageThunkData
    struct_iat: _ImageThunkData | None
    bound: int | None
    hint_name_table_rva: int | None
    name_offset: int | None
    ordinal_offset: int
    thunk_offset: int
    thunk_rva: int | None

@final
class _ImportDescData:
    struct: _ImageImportDescriptor | _ImageDelayImportDescriptor
    dll: bytes
    imports: list[_ImportData]

@final
class _ImageExportDirectory(_Structure):
    Characteristics: int
    TimeDateStamp: int
    MajorVersion: int
    MinorVersion: int
    Name: int
    Base: int
    NumberOfFunctions: int
    NumberOfNames: int
    AddressOfFunctions: int
    AddressOfNames: int
    AddressOfNameOrdinals: int

@final
class _ExportData:
    name: bytes | None
    ordinal: int
    address: int | None
    forwarder: bytes | None
    # Only on an export with a name.
    ordinal_offset: int
    address_offset: int
    name_offset: int
    forwarder_offset: int | None

@final
class _ExportDirData:
    struct: _ImageExportDirectory | None
    name: bytes | None
    symbols: list[_ExportData]

@final
class _DebugDirectory(_Structure):
    Characteristics: int
    TimeDateStamp: int
    MajorVersion: int
    MinorVersion: int
    Type: int
    SizeOfData: int
    AddressOfRawData: int
    PointerToRawData: int

@final
class _CvInfoPdb70(_Structure):
    CvSignature: bytes
    Signature_Data1: int
    Signature_Data2: int
    Signature_Data3: int
    Signature_Data4: int
    Signature_Data5: int
    Signature_Data6: bytes
    Signature_Data6_value: int
    Signature_String: str
    Age: int
    PdbFileName: bytes

@final
class _ExDllCharacteristics(_Structure):
    ExDllCharacteristics: int
    IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: bool
    IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE: bool
    IMAGE_DLLCHARACTERISTICS_EX_CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE: bool
    IMAGE_DLLCHARACTERISTICS_EX_CET_DYNAMIC_APIS_ALLOW_IN_PROC: bool
    IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_1: bool
    IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_2: bool

@final
class _ImageDebugMisc(_Structure):
    DataType: int
    Length: int
    Unicode: int
    Reserved1: int
    Reserved2: int
    Data: bytes | None

@final
class _DebugData:
    struct: _DebugDirectory
    entry: _CvInfoPdb70 | _ImageDebugMisc | _ExDllCharacteristics | None

@final
class _RichHeader:
    checksum: int
    values: list[int]
    key: bytes
    raw_data: bytes
    clear_data: bytes

@final
class _TlsDirectory(_Structure):
    StartAddressOfRawData: int
    EndAddressOfRawData: int
    AddressOfIndex: int
    AddressOfCallBacks: int
    SizeOfZeroFill: int
    Characteristics: int

@final
class _TlsData:
    struct: _TlsDirectory

@final
class _BaseRelocation(_Structure):
    VirtualAddress: int
    SizeOfBlock: int

@final
class _BaseRelocationEntry(_Structure):
    Data: int

@final
class _ImportControlTransferDynamicRelocation(_Structure):
    PageRelativeOffset: int
    IndirectCall: int
    IATIndex: int

@final
class _IndirControlTransferDynamicRelocation(_Structure):
    PageRelativeOffset: int
    IndirectCall: int
    RexWPrefix: int
    CfgCheck: int
    Reserved: int

@final
class _SwitchtableBranchDynamicRelocation(_Structure):
    PageRelativeOffset: int
    RegisterNumber: int

@final
class _RelocationData:
    # Only on base relocation entries; the dynamic relocation bitfield formats raise
    # AttributeError.
    @property
    def type(self) -> int: ...
    rva: int
    base_rva: int
    @property
    def struct(
        self,
    ) -> (
        _BaseRelocationEntry
        | _ImportControlTransferDynamicRelocation
        | _IndirControlTransferDynamicRelocation
        | _SwitchtableBranchDynamicRelocation
    ): ...

@final
class _BaseRelocationData:
    struct: _BaseRelocation
    entries: list[_RelocationData]

@final
class _RuntimeFunction(_Structure):
    BeginAddress: int
    EndAddress: int
    UnwindData: int

@final
class _UnwindCodeStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    OpInfo: int

@final
class _UnwindCodeRegStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    Reg: int

@final
class _AllocLargeQwordsStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    OpInfo: int
    AllocSizeInQwords: int

@final
class _AllocLargeStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    OpInfo: int
    AllocSize: int

@final
class _AllocSmallStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    AllocSizeInQwordsMinus8: int

@final
class _SaveNonvolStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    Reg: int
    OffsetInQwords: int

@final
class _SaveXmm128Struct(_Structure):
    CodeOffset: int
    UnwindOp: int
    Reg: int
    OffsetIn2Qwords: int

@final
class _SaveFarStruct(_Structure):
    CodeOffset: int
    UnwindOp: int
    Reg: int
    Offset: int

@final
class _EpilogFirstStruct(_Structure):
    OffsetLow: int
    Size: int
    UnwindOp: int
    Flags: int

@final
class _EpilogFirstLongStruct(_Structure):
    Size: int
    UnwindOp: int
    Flags: int
    OffsetLow: int
    Unused: int
    OffsetHigh: int

@final
class _EpilogStruct(_Structure):
    OffsetLow: int
    UnwindOp: int
    OffsetHigh: int

@final
class _PrologEpilogOpPushReg:
    struct: _UnwindCodeRegStruct
    def is_valid(self) -> bool: ...

@final
class _PrologEpilogOpAllocLarge:
    struct: _AllocLargeQwordsStruct | _AllocLargeStruct
    def is_valid(self) -> bool: ...
    def get_alloc_size(self) -> int: ...

@final
class _PrologEpilogOpAllocSmall:
    struct: _AllocSmallStruct
    def is_valid(self) -> bool: ...
    def get_alloc_size(self) -> int: ...

@final
class _PrologEpilogOpSetFP:
    struct: _UnwindCodeStruct
    def is_valid(self) -> bool: ...

@final
class _PrologEpilogOpSaveReg:
    struct: _SaveNonvolStruct
    def is_valid(self) -> bool: ...
    def get_offset(self) -> int: ...

@final
class _PrologEpilogOpSaveRegFar:
    struct: _SaveFarStruct
    def is_valid(self) -> bool: ...
    def get_offset(self) -> int: ...

@final
class _PrologEpilogOpSaveXMM:
    struct: _SaveXmm128Struct
    def is_valid(self) -> bool: ...
    def get_offset(self) -> int: ...

@final
class _PrologEpilogOpSaveXMMFar:
    struct: _SaveFarStruct
    def is_valid(self) -> bool: ...
    def get_offset(self) -> int: ...

@final
class _PrologEpilogOpPushFrame:
    struct: _UnwindCodeStruct
    def is_valid(self) -> bool: ...

@final
class _PrologEpilogOpEpilogMarker:
    struct: _EpilogFirstStruct | _EpilogFirstLongStruct | _EpilogStruct
    def is_valid(self) -> bool: ...
    def get_offset(self) -> int: ...

_UnwindCode = (
    _PrologEpilogOpPushReg
    | _PrologEpilogOpAllocLarge
    | _PrologEpilogOpAllocSmall
    | _PrologEpilogOpSetFP
    | _PrologEpilogOpSaveReg
    | _PrologEpilogOpSaveRegFar
    | _PrologEpilogOpSaveXMM
    | _PrologEpilogOpSaveXMMFar
    | _PrologEpilogOpPushFrame
    | _PrologEpilogOpEpilogMarker
)

@final
class _UnwindInfo(_Structure):
    Version: int
    Flags: int
    SizeOfProlog: int
    CountOfCodes: int
    FrameRegister: int
    FrameOffset: int
    UNW_FLAG_EHANDLER: bool
    UNW_FLAG_UHANDLER: bool
    UNW_FLAG_CHAININFO: bool
    # Set only on a record read in full; elsewhere these raise AttributeError.
    UnwindCodes: list[_UnwindCode]
    # Only with UNW_FLAG_EHANDLER or UNW_FLAG_UHANDLER, without UNW_FLAG_CHAININFO.
    ExceptionHandler: int
    # Only with UNW_FLAG_CHAININFO.
    FunctionEntry: int
    # Only when the record has an epilog code.
    SizeOfEpilog: int
    def get_chained_function_entry(self) -> _ExceptionsDirEntryData | None: ...

@final
class _ExceptionsDirEntryData:
    struct: _RuntimeFunction
    unwindinfo: _UnwindInfo | None

@final
class _LoadConfigDirectory(_Structure):
    # A structure whose Size stops early lacks the later fields, which raise AttributeError.
    Size: int
    TimeDateStamp: int
    MajorVersion: int
    MinorVersion: int
    GlobalFlagsClear: int
    GlobalFlagsSet: int
    CriticalSectionDefaultTimeout: int
    DeCommitFreeBlockThreshold: int
    DeCommitTotalFreeThreshold: int
    LockPrefixTable: int
    MaximumAllocationSize: int
    VirtualMemoryThreshold: int
    ProcessHeapFlags: int
    ProcessAffinityMask: int
    CSDVersion: int
    DependentLoadFlags: int
    EditList: int
    SecurityCookie: int
    SEHandlerTable: int
    SEHandlerCount: int
    GuardCFCheckFunctionPointer: int
    GuardCFDispatchFunctionPointer: int
    GuardCFFunctionTable: int
    GuardCFFunctionCount: int
    GuardFlags: int
    CodeIntegrityFlags: int
    CodeIntegrityCatalog: int
    CodeIntegrityCatalogOffset: int
    CodeIntegrityReserved: int
    GuardAddressTakenIatEntryTable: int
    GuardAddressTakenIatEntryCount: int
    GuardLongJumpTargetTable: int
    GuardLongJumpTargetCount: int
    DynamicValueRelocTable: int
    CHPEMetadataPointer: int
    GuardRFFailureRoutine: int
    GuardRFFailureRoutineFunctionPointer: int
    DynamicValueRelocTableOffset: int
    DynamicValueRelocTableSection: int
    Reserved2: int
    GuardRFVerifyStackPointerFunctionPointer: int
    HotPatchTableOffset: int
    Reserved3: int
    EnclaveConfigurationPointer: int
    VolatileMetadataPointer: int
    GuardEHContinuationTable: int
    GuardEHContinuationCount: int
    GuardXFGCheckFunctionPointer: int
    GuardXFGDispatchFunctionPointer: int
    GuardXFGTableDispatchFunctionPointer: int
    CastGuardOsDeterminedFailureMode: int
    GuardMemcpyFunctionPointer: int

@final
class _DynamicRelocation(_Structure):
    Symbol: int
    BaseRelocSize: int

@final
class _DynamicRelocationData:
    struct: _DynamicRelocation
    symbol: int
    relocations: list[_BaseRelocationData]

@final
class _FunctionOverrideDynamicRelocation(_Structure):
    OriginalRva: int
    BDDOffset: int
    RvaSize: int
    BaseRelocSize: int

@final
class _FunctionOverrideDynamicRelocationData:
    struct: _FunctionOverrideDynamicRelocation
    func_rva: int
    override_rvas: list[int]
    relocations: list[_BaseRelocationData]

@final
class _BddDynamicRelocation(_Structure):
    Left: int
    Right: int
    Value: int

@final
class _BddDynamicRelocationData:
    struct: _BddDynamicRelocation

@final
class _FunctionOverrideData:
    struct: _DynamicRelocation
    symbol: int
    bdd_relocs: list[_BddDynamicRelocationData]
    func_relocs: list[_FunctionOverrideDynamicRelocationData]

@final
class _LoadConfigData:
    struct: _LoadConfigDirectory
    @property
    def dynamic_relocations(self) -> list[_DynamicRelocationData | _FunctionOverrideData] | None: ...

@final
class _BoundImportDescriptor(_Structure):
    TimeDateStamp: int
    OffsetModuleName: int
    NumberOfModuleForwarderRefs: int

@final
class _BoundForwarderRef(_Structure):
    TimeDateStamp: int
    OffsetModuleName: int
    Reserved: int

@final
class _BoundImportRefData:
    struct: _BoundForwarderRef
    name: bytes

@final
class _BoundImportDescData:
    struct: _BoundImportDescriptor
    name: bytes
    entries: list[_BoundImportRefData]

@final
class _ResourceDirectoryStruct(_Structure):
    Characteristics: int
    TimeDateStamp: int
    MajorVersion: int
    MinorVersion: int
    NumberOfNamedEntries: int
    NumberOfIdEntries: int

@final
class _ResourceEntryStruct(_Structure):
    Name: int
    OffsetToData: int
    NameOffset: int
    Id: int
    DataIsDirectory: int
    OffsetToDirectory: int

@final
class _ResourceDataStruct(_Structure):
    OffsetToData: int
    Size: int
    CodePage: int
    Reserved: int

@final
class _ResourceName:
    string: bytes | None
    rva_ptr: int
    def decode(self, *args: Any) -> str: ...

@final
class _ResourceDataEntryData:
    struct: _ResourceDataStruct
    lang: int
    sublang: int

@final
class _ResourceDirEntryData:
    struct: _ResourceEntryStruct
    id: int | None
    name: _ResourceName | None
    # Exactly one of these is set; the other raises AttributeError.
    directory: _ResourceDirData
    data: _ResourceDataEntryData

@final
class _ResourceDirData:
    struct: _ResourceDirectoryStruct
    entries: list[_ResourceDirEntryData]
    # Only on RT_STRING directories; elsewhere it raises AttributeError.
    strings: dict[int, str]

@final
class _VersionInfoStruct(_Structure):
    Length: int
    ValueLength: int
    Type: int
    Key: bytes

@final
class _FixedFileInfoStruct(_Structure):
    Signature: int
    StrucVersion: int
    FileVersionMS: int
    FileVersionLS: int
    ProductVersionMS: int
    ProductVersionLS: int
    FileFlagsMask: int
    FileFlags: int
    FileOS: int
    FileType: int
    FileSubtype: int
    FileDateMS: int
    FileDateLS: int

@final
class _StringTableStruct(_Structure):
    Length: int
    ValueLength: int
    Type: int
    LangID: bytes
    entries: dict[bytes, bytes]
    # Of the key and the value.
    entries_offsets: dict[bytes, tuple[int, int]]
    entries_lengths: dict[bytes, tuple[int, int]]

@final
class _VarStruct(_Structure):
    Length: int
    ValueLength: int
    Type: int
    entry: dict[bytes, str]

@final
class _FileInfoStruct(_Structure):
    Length: int
    ValueLength: int
    Type: int
    Key: bytes
    # StringFileInfo has StringTable and VarFileInfo has Var; the other raises AttributeError.
    StringTable: list[_StringTableStruct]
    Var: list[_VarStruct]

@final
class PE:
    """A parsed PE file. Everything is parsed once, up front, in Rust."""

    DOS_HEADER: _DosHeader
    NT_HEADERS: _NtHeaders
    FILE_HEADER: _FileHeader
    OPTIONAL_HEADER: _OptionalHeader
    sections: list[_Section]
    DIRECTORY_ENTRY_DEBUG: list[_DebugData]
    RICH_HEADER: _RichHeader | None
    DIRECTORY_ENTRY_TLS: _TlsData | None
    def __new__(
        cls,
        name: str | os.PathLike[str] | None = None,
        data: bytes | bytearray | memoryview | None = None,
        fast_load: object = None,
    ) -> Self: ...
    @property
    def DIRECTORY_ENTRY_IMPORT(self) -> list[_ImportDescData]: ...
    @property
    def DIRECTORY_ENTRY_EXPORT(self) -> _ExportDirData: ...
    @property
    def DIRECTORY_ENTRY_DELAY_IMPORT(self) -> list[_ImportDescData]: ...
    @property
    def DIRECTORY_ENTRY_BASERELOC(self) -> list[_BaseRelocationData]: ...
    @property
    def DIRECTORY_ENTRY_EXCEPTION(self) -> list[_ExceptionsDirEntryData]: ...
    @property
    def DIRECTORY_ENTRY_BOUND_IMPORT(self) -> list[_BoundImportDescData]: ...
    @property
    def DIRECTORY_ENTRY_RESOURCE(self) -> _ResourceDirData | None: ...
    @property
    def DIRECTORY_ENTRY_LOAD_CONFIG(self) -> _LoadConfigData | None: ...
    # The version attributes raise AttributeError when the file has no version information.
    @property
    def VS_VERSIONINFO(self) -> list[_VersionInfoStruct]: ...
    @property
    def VS_FIXEDFILEINFO(self) -> list[_FixedFileInfoStruct]: ...
    @property
    def FileInfo(self) -> list[list[_FileInfoStruct]]: ...
    @property
    def __data__(self) -> bytes: ...
    @property
    def header(self) -> bytes: ...
    @property
    def FileAlignment_Warning(self) -> bool: ...
    @property
    def SectionAlignment_Warning(self) -> bool: ...
    # Only the warnings about the headers, the sections, imports, delay imports, bound imports,
    # exports, resources and version information so far.
    def get_warnings(self) -> list[str]: ...
    def show_warnings(self) -> None: ...
    def get_data(self, rva: int = 0, length: int | None = None) -> bytes: ...
    def get_offset_from_rva(self, rva: int) -> int: ...
    def get_rva_from_offset(self, offset: int) -> int | None: ...
    def get_section_by_rva(self, rva: int) -> _Section | None: ...
    def get_section_by_offset(self, offset: int) -> _Section | None: ...
    def get_overlay_data_start_offset(self) -> int | None: ...
    def get_overlay(self) -> bytes | None: ...
    def get_imphash(self, algorithm: str = "md5") -> str: ...
    def get_exphash(self, algorithm: str = "md5") -> str: ...
    def get_rich_header_hash(self, algorithm: str = "md5") -> str: ...
    def parse_data_directories(
        self,
        directories: Iterable[int] | None = None,
        forwarded_exports_only: object = None,
        import_dllnames_only: object = None,
    ) -> None: ...
    def full_load(self) -> None: ...
    def close(self) -> None: ...
    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...
    def get_word_at_rva(self, rva: int) -> int | None: ...
    def get_dword_at_rva(self, rva: int) -> int | None: ...
    def get_qword_at_rva(self, rva: int) -> int | None: ...
    def get_word_from_offset(self, offset: int) -> int | None: ...
    def get_dword_from_offset(self, offset: int) -> int | None: ...
    def get_qword_from_offset(self, offset: int) -> int | None: ...
    def get_string_at_rva(self, rva: int | None, max_length: int | None = None) -> bytes | None: ...
    def get_string_u_at_rva(
        self, rva: int, max_length: int = 65536, encoding: str | None = None
    ) -> bytes: ...
    def get_physical_by_rva(self, rva: int) -> int | None: ...
    def get_memory_mapped_image(
        self, max_virtual_address: int = 0x10000000, ImageBase: int | None = None
    ) -> bytes: ...
    @property
    def PE_TYPE(self) -> int | None: ...
    def has_relocs(self) -> bool: ...
    def has_dynamic_relocs(self) -> bool: ...
    @property
    def dynamic_relocation_format_by_symbol(self) -> dict[int, tuple[str, tuple[str, ...]]]: ...
    def get_resources_strings(self) -> list[str]: ...
    def normalize_import_va(self, va: int) -> int: ...
    def dword_align(self, offset: int, base: int) -> int: ...
    def get_word_from_data(self, data: bytes | bytearray | memoryview, offset: int) -> int | None: ...
    def get_dword_from_data(self, data: bytes | bytearray | memoryview, offset: int) -> int | None: ...
    def get_qword_from_data(self, data: bytes | bytearray | memoryview, offset: int) -> int | None: ...
    def get_bytes_from_data(self, offset: int, data: bytes | bytearray) -> bytes: ...
    def get_string_from_data(self, offset: int, data: bytes | bytearray) -> bytes: ...
    def get_data_from_word(self, word: int) -> bytes: ...
    def get_data_from_dword(self, dword: int) -> bytes: ...
    def get_data_from_qword(self, word: int) -> bytes: ...
    def generate_checksum(self) -> int: ...
    def verify_checksum(self) -> bool: ...
    def is_exe(self) -> bool: ...
    def is_dll(self) -> bool: ...
    def is_driver(self) -> bool: ...
