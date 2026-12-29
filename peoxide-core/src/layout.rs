//! The on-disk layout of each structure, as in pefile's `__IMAGE_*_format__` tables.
//!
//! A structure's field offsets follow from the sizes of the fields before them, so a layout
//! lists only sizes and names.

/// One structure type. `name` is the one pefile gives the structure.
#[derive(Debug, PartialEq, Eq)]
pub struct Layout {
    pub name: &'static str,
    pub fields: &'static [Field],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// One value of this many bytes. A union lists every name pefile gives the value, and the
    /// last is the one peoxide has for certain.
    Value(usize, &'static [&'static str]),
    /// Bit fields packed into this many bytes. Each has a value of its own.
    Bits(usize, &'static [&'static str]),
    /// The bytes from here to the end of the record. A record that ends here has no such field.
    Tail(&'static str),
    /// UNWIND_INFO's codes: `CountOfCodes` words, rounded up to an even number.
    UnwindCodes,
}

impl Layout {
    /// The bytes the fields of a known size take, which is all of them on most structures.
    pub fn fixed_size(&self) -> usize {
        let sizes = self.fields.iter().map(|field| match field {
            Field::Value(size, _) | Field::Bits(size, _) => *size,
            Field::Tail(_) | Field::UnwindCodes => 0,
        });
        sizes.sum()
    }
}

/// `[SIZE name]`, `[SIZE union | names]` or `[SIZE bit & fields]`, then `..` before a tail.
macro_rules! fields {
    (@field $size:literal $($name:ident)|+) => {
        Field::Value($size, &[$(stringify!($name)),+])
    };
    (@field $size:literal $($name:ident)&+) => {
        Field::Bits($size, &[$(stringify!($name)),+])
    };
    ($([$($field:tt)+])* $(.. $tail:ident)?) => {
        [$(fields!(@field $($field)+),)* $(Field::Tail(stringify!($tail)))?]
    };
}

macro_rules! layout {
    ($name:expr; $($fields:tt)*) => {
        Layout { name: $name, fields: &fields!($($fields)*) }
    };
}

pub static DOS_HEADER: Layout = layout!("IMAGE_DOS_HEADER";
    [2 e_magic] [2 e_cblp] [2 e_cp] [2 e_crlc] [2 e_cparhdr] [2 e_minalloc] [2 e_maxalloc]
    [2 e_ss] [2 e_sp] [2 e_csum] [2 e_ip] [2 e_cs] [2 e_lfarlc] [2 e_ovno] [8 e_res]
    [2 e_oemid] [2 e_oeminfo] [20 e_res2] [4 e_lfanew]);

pub static NT_HEADERS: Layout = layout!("IMAGE_NT_HEADERS"; [4 Signature]);

pub static FILE_HEADER: Layout = layout!("IMAGE_FILE_HEADER";
    [2 Machine] [2 NumberOfSections] [4 TimeDateStamp] [4 PointerToSymbolTable]
    [4 NumberOfSymbols] [2 SizeOfOptionalHeader] [2 Characteristics]);

pub static OPTIONAL_HEADER: Layout = layout!("IMAGE_OPTIONAL_HEADER";
    [2 Magic] [1 MajorLinkerVersion] [1 MinorLinkerVersion] [4 SizeOfCode]
    [4 SizeOfInitializedData] [4 SizeOfUninitializedData] [4 AddressOfEntryPoint]
    [4 BaseOfCode] [4 BaseOfData] [4 ImageBase] [4 SectionAlignment] [4 FileAlignment]
    [2 MajorOperatingSystemVersion] [2 MinorOperatingSystemVersion] [2 MajorImageVersion]
    [2 MinorImageVersion] [2 MajorSubsystemVersion] [2 MinorSubsystemVersion] [4 Reserved1]
    [4 SizeOfImage] [4 SizeOfHeaders] [4 CheckSum] [2 Subsystem] [2 DllCharacteristics]
    [4 SizeOfStackReserve] [4 SizeOfStackCommit] [4 SizeOfHeapReserve] [4 SizeOfHeapCommit]
    [4 LoaderFlags] [4 NumberOfRvaAndSizes]);

pub static OPTIONAL_HEADER64: Layout = layout!("IMAGE_OPTIONAL_HEADER64";
    [2 Magic] [1 MajorLinkerVersion] [1 MinorLinkerVersion] [4 SizeOfCode]
    [4 SizeOfInitializedData] [4 SizeOfUninitializedData] [4 AddressOfEntryPoint]
    [4 BaseOfCode] [8 ImageBase] [4 SectionAlignment] [4 FileAlignment]
    [2 MajorOperatingSystemVersion] [2 MinorOperatingSystemVersion] [2 MajorImageVersion]
    [2 MinorImageVersion] [2 MajorSubsystemVersion] [2 MinorSubsystemVersion] [4 Reserved1]
    [4 SizeOfImage] [4 SizeOfHeaders] [4 CheckSum] [2 Subsystem] [2 DllCharacteristics]
    [8 SizeOfStackReserve] [8 SizeOfStackCommit] [8 SizeOfHeapReserve] [8 SizeOfHeapCommit]
    [4 LoaderFlags] [4 NumberOfRvaAndSizes]);

macro_rules! data_directories {
    ($($name:literal)*) => { [$(layout!($name; [4 VirtualAddress] [4 Size])),*] };
}

/// pefile renames each IMAGE_DATA_DIRECTORY after its place in the list.
pub static DATA_DIRECTORIES: [Layout; 16] = data_directories!(
    "IMAGE_DIRECTORY_ENTRY_EXPORT"
    "IMAGE_DIRECTORY_ENTRY_IMPORT"
    "IMAGE_DIRECTORY_ENTRY_RESOURCE"
    "IMAGE_DIRECTORY_ENTRY_EXCEPTION"
    "IMAGE_DIRECTORY_ENTRY_SECURITY"
    "IMAGE_DIRECTORY_ENTRY_BASERELOC"
    "IMAGE_DIRECTORY_ENTRY_DEBUG"
    "IMAGE_DIRECTORY_ENTRY_COPYRIGHT"
    "IMAGE_DIRECTORY_ENTRY_GLOBALPTR"
    "IMAGE_DIRECTORY_ENTRY_TLS"
    "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"
    "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"
    "IMAGE_DIRECTORY_ENTRY_IAT"
    "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"
    "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"
    "IMAGE_DIRECTORY_ENTRY_RESERVED"
);

pub static SECTION_HEADER: Layout = layout!("IMAGE_SECTION_HEADER";
    [8 Name] [4 Misc | Misc_PhysicalAddress | Misc_VirtualSize] [4 VirtualAddress]
    [4 SizeOfRawData] [4 PointerToRawData] [4 PointerToRelocations] [4 PointerToLinenumbers]
    [2 NumberOfRelocations] [2 NumberOfLinenumbers] [4 Characteristics]);

pub static DEBUG_DIRECTORY: Layout = layout!("IMAGE_DEBUG_DIRECTORY";
    [4 Characteristics] [4 TimeDateStamp] [2 MajorVersion] [2 MinorVersion] [4 Type]
    [4 SizeOfData] [4 AddressOfRawData] [4 PointerToRawData]);

pub static CV_INFO_PDB70: Layout = layout!("CV_INFO_PDB70";
    [4 CvSignature] [4 Signature_Data1] [2 Signature_Data2] [2 Signature_Data3]
    [1 Signature_Data4] [1 Signature_Data5] [6 Signature_Data6] [4 Age] ..PdbFileName);

pub static CV_INFO_PDB20: Layout = layout!("CV_INFO_PDB20";
    [4 CvHeaderSignature] [4 CvHeaderOffset] [4 Signature] [4 Age] ..PdbFileName);

pub static DEBUG_MISC: Layout = layout!("IMAGE_DEBUG_MISC";
    [4 DataType] [4 Length] [1 Unicode] [1 Reserved1] [2 Reserved2] ..Data);

pub static DEBUG_EX_DLLCHARACTERISTICS: Layout = layout!("IMAGE_DEBUG_EX_DLLCHARACTERISTICS";
    [4 ExDllCharacteristics]);

pub static TLS_DIRECTORY: Layout = layout!("IMAGE_TLS_DIRECTORY";
    [4 StartAddressOfRawData] [4 EndAddressOfRawData] [4 AddressOfIndex] [4 AddressOfCallBacks]
    [4 SizeOfZeroFill] [4 Characteristics]);

pub static TLS_DIRECTORY64: Layout = layout!("IMAGE_TLS_DIRECTORY";
    [8 StartAddressOfRawData] [8 EndAddressOfRawData] [8 AddressOfIndex] [8 AddressOfCallBacks]
    [4 SizeOfZeroFill] [4 Characteristics]);

const LOAD_CONFIG_FIELDS: [Field; 52] = fields!(
    [4 Size] [4 TimeDateStamp] [2 MajorVersion] [2 MinorVersion] [4 GlobalFlagsClear]
    [4 GlobalFlagsSet] [4 CriticalSectionDefaultTimeout] [4 DeCommitFreeBlockThreshold]
    [4 DeCommitTotalFreeThreshold] [4 LockPrefixTable] [4 MaximumAllocationSize]
    [4 VirtualMemoryThreshold] [4 ProcessHeapFlags] [4 ProcessAffinityMask] [2 CSDVersion]
    [2 DependentLoadFlags] [4 EditList] [4 SecurityCookie] [4 SEHandlerTable] [4 SEHandlerCount]
    [4 GuardCFCheckFunctionPointer] [4 GuardCFDispatchFunctionPointer] [4 GuardCFFunctionTable]
    [4 GuardCFFunctionCount] [4 GuardFlags] [2 CodeIntegrityFlags] [2 CodeIntegrityCatalog]
    [4 CodeIntegrityCatalogOffset] [4 CodeIntegrityReserved] [4 GuardAddressTakenIatEntryTable]
    [4 GuardAddressTakenIatEntryCount] [4 GuardLongJumpTargetTable] [4 GuardLongJumpTargetCount]
    [4 DynamicValueRelocTable] [4 CHPEMetadataPointer] [4 GuardRFFailureRoutine]
    [4 GuardRFFailureRoutineFunctionPointer] [4 DynamicValueRelocTableOffset]
    [2 DynamicValueRelocTableSection] [2 Reserved2] [4 GuardRFVerifyStackPointerFunctionPointer]
    [4 HotPatchTableOffset] [4 Reserved3] [4 EnclaveConfigurationPointer]
    [4 VolatileMetadataPointer] [4 GuardEHContinuationTable] [4 GuardEHContinuationCount]
    [4 GuardXFGCheckFunctionPointer] [4 GuardXFGDispatchFunctionPointer]
    [4 GuardXFGTableDispatchFunctionPointer] [4 CastGuardOsDeterminedFailureMode]
    [4 GuardMemcpyFunctionPointer]);

const LOAD_CONFIG64_FIELDS: [Field; 52] = fields!(
    [4 Size] [4 TimeDateStamp] [2 MajorVersion] [2 MinorVersion] [4 GlobalFlagsClear]
    [4 GlobalFlagsSet] [4 CriticalSectionDefaultTimeout] [8 DeCommitFreeBlockThreshold]
    [8 DeCommitTotalFreeThreshold] [8 LockPrefixTable] [8 MaximumAllocationSize]
    [8 VirtualMemoryThreshold] [8 ProcessAffinityMask] [4 ProcessHeapFlags] [2 CSDVersion]
    [2 DependentLoadFlags] [8 EditList] [8 SecurityCookie] [8 SEHandlerTable] [8 SEHandlerCount]
    [8 GuardCFCheckFunctionPointer] [8 GuardCFDispatchFunctionPointer] [8 GuardCFFunctionTable]
    [8 GuardCFFunctionCount] [4 GuardFlags] [2 CodeIntegrityFlags] [2 CodeIntegrityCatalog]
    [4 CodeIntegrityCatalogOffset] [4 CodeIntegrityReserved] [8 GuardAddressTakenIatEntryTable]
    [8 GuardAddressTakenIatEntryCount] [8 GuardLongJumpTargetTable] [8 GuardLongJumpTargetCount]
    [8 DynamicValueRelocTable] [8 CHPEMetadataPointer] [8 GuardRFFailureRoutine]
    [8 GuardRFFailureRoutineFunctionPointer] [4 DynamicValueRelocTableOffset]
    [2 DynamicValueRelocTableSection] [2 Reserved2] [8 GuardRFVerifyStackPointerFunctionPointer]
    [4 HotPatchTableOffset] [4 Reserved3] [8 EnclaveConfigurationPointer]
    [8 VolatileMetadataPointer] [8 GuardEHContinuationTable] [8 GuardEHContinuationCount]
    [8 GuardXFGCheckFunctionPointer] [8 GuardXFGDispatchFunctionPointer]
    [8 GuardXFGTableDispatchFunctionPointer] [8 CastGuardOsDeterminedFailureMode]
    [8 GuardMemcpyFunctionPointer]);

/// pefile cuts the structure's format off at the size the file declares, so there is one layout
/// for every number of fields.
const fn load_configs(fields: &'static [Field; 52]) -> [Layout; 52] {
    let mut layouts = [const {
        Layout {
            name: "IMAGE_LOAD_CONFIG_DIRECTORY",
            fields: &[],
        }
    }; 52];
    let mut last = 0;
    while last < layouts.len() {
        layouts[last].fields = fields.split_at(last + 1).0;
        last += 1;
    }
    layouts
}

pub static LOAD_CONFIGS: [Layout; 52] = load_configs(&LOAD_CONFIG_FIELDS);
pub static LOAD_CONFIGS64: [Layout; 52] = load_configs(&LOAD_CONFIG64_FIELDS);

pub static BASE_RELOCATION: Layout =
    layout!("IMAGE_BASE_RELOCATION"; [4 VirtualAddress] [4 SizeOfBlock]);

pub static BASE_RELOCATION_ENTRY: Layout = layout!("IMAGE_BASE_RELOCATION_ENTRY"; [2 Data]);

pub static IMPORT_CONTROL_TRANSFER: Layout = layout!(
    "IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION";
    [4 PageRelativeOffset & IndirectCall & IATIndex]);

pub static INDIR_CONTROL_TRANSFER: Layout = layout!(
    "IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION";
    [2 PageRelativeOffset & IndirectCall & RexWPrefix & CfgCheck & Reserved]);

pub static SWITCHTABLE_BRANCH: Layout = layout!(
    "IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION";
    [2 PageRelativeOffset & RegisterNumber]);

pub static DYNAMIC_RELOCATION: Layout =
    layout!("IMAGE_DYNAMIC_RELOCATION"; [4 Symbol] [4 BaseRelocSize]);

pub static DYNAMIC_RELOCATION64: Layout =
    layout!("IMAGE_DYNAMIC_RELOCATION64"; [8 Symbol] [4 BaseRelocSize]);

pub static FUNCTION_OVERRIDE: Layout = layout!("IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION";
    [4 OriginalRva] [4 BDDOffset] [4 RvaSize] [4 BaseRelocSize]);

pub static BDD_RELOCATION: Layout =
    layout!("IMAGE_BDD_DYNAMIC_RELOCATION"; [2 Left] [2 Right] [4 Value]);

pub static EXPORT_DIRECTORY: Layout = layout!("IMAGE_EXPORT_DIRECTORY";
    [4 Characteristics] [4 TimeDateStamp] [2 MajorVersion] [2 MinorVersion] [4 Name] [4 Base]
    [4 NumberOfFunctions] [4 NumberOfNames] [4 AddressOfFunctions] [4 AddressOfNames]
    [4 AddressOfNameOrdinals]);

pub static IMPORT_DESCRIPTOR: Layout = layout!("IMAGE_IMPORT_DESCRIPTOR";
    [4 OriginalFirstThunk | Characteristics] [4 TimeDateStamp] [4 ForwarderChain] [4 Name]
    [4 FirstThunk]);

pub static DELAY_IMPORT_DESCRIPTOR: Layout = layout!("IMAGE_DELAY_IMPORT_DESCRIPTOR";
    [4 grAttrs] [4 szName] [4 phmod] [4 pIAT] [4 pINT] [4 pBoundIAT] [4 pUnloadIAT]
    [4 dwTimeStamp]);

pub static THUNK_DATA: Layout = layout!("IMAGE_THUNK_DATA";
    [4 ForwarderString | Function | Ordinal | AddressOfData]);

pub static THUNK_DATA64: Layout = layout!("IMAGE_THUNK_DATA";
    [8 ForwarderString | Function | Ordinal | AddressOfData]);

pub static BOUND_IMPORT_DESCRIPTOR: Layout = layout!("IMAGE_BOUND_IMPORT_DESCRIPTOR";
    [4 TimeDateStamp] [2 OffsetModuleName] [2 NumberOfModuleForwarderRefs]);

pub static BOUND_FORWARDER_REF: Layout = layout!("IMAGE_BOUND_FORWARDER_REF";
    [4 TimeDateStamp] [2 OffsetModuleName] [2 Reserved]);

pub static RESOURCE_DIRECTORY: Layout = layout!("IMAGE_RESOURCE_DIRECTORY";
    [4 Characteristics] [4 TimeDateStamp] [2 MajorVersion] [2 MinorVersion]
    [2 NumberOfNamedEntries] [2 NumberOfIdEntries]);

pub static RESOURCE_DIRECTORY_ENTRY: Layout =
    layout!("IMAGE_RESOURCE_DIRECTORY_ENTRY"; [4 Name] [4 OffsetToData]);

pub static RESOURCE_DATA_ENTRY: Layout = layout!("IMAGE_RESOURCE_DATA_ENTRY";
    [4 OffsetToData] [4 Size] [4 CodePage] [4 Reserved]);

macro_rules! version_block {
    ($name:literal) => { layout!($name; [2 Length] [2 ValueLength] [2 Type]) };
}

pub static VERSION_INFO: Layout = version_block!("VS_VERSIONINFO");
pub static STRING_FILE_INFO: Layout = version_block!("StringFileInfo");
pub static VAR_FILE_INFO: Layout = version_block!("VarFileInfo");
pub static STRING_TABLE: Layout = version_block!("StringTable");
pub static STRING: Layout = version_block!("String");
pub static VAR: Layout = version_block!("Var");

pub static FIXED_FILE_INFO: Layout = layout!("VS_FIXEDFILEINFO";
    [4 Signature] [4 StrucVersion] [4 FileVersionMS] [4 FileVersionLS] [4 ProductVersionMS]
    [4 ProductVersionLS] [4 FileFlagsMask] [4 FileFlags] [4 FileOS] [4 FileType]
    [4 FileSubtype] [4 FileDateMS] [4 FileDateLS]);

pub static RUNTIME_FUNCTION: Layout =
    layout!("RUNTIME_FUNCTION"; [4 BeginAddress] [4 EndAddress] [4 UnwindData]);

macro_rules! unwind_info {
    ($($trailer:expr)?) => {
        Layout {
            name: "UNWIND_INFO",
            fields: &[
                Field::Bits(1, &["Version", "Flags"]),
                Field::Value(1, &["SizeOfProlog"]),
                Field::Value(1, &["CountOfCodes"]),
                Field::Bits(1, &["FrameRegister", "FrameOffset"]),
                Field::UnwindCodes,
                $($trailer)?
            ],
        }
    };
}

pub static UNWIND_INFO: Layout = unwind_info!();
pub static UNWIND_INFO_HANDLER: Layout = unwind_info!(Field::Value(4, &["ExceptionHandler"]));
pub static UNWIND_INFO_CHAINED: Layout = unwind_info!(Field::Value(4, &["FunctionEntry"]));
/// Any flag makes room for the last DWORD, but pefile reads it only for the flags it knows and
/// only on a record it could read in full.
pub static UNWIND_INFO_UNREAD: Layout = unwind_info!(Field::Value(4, &[]));

pub static UNWIND_CODE: Layout = layout!("UNWIND_CODE"; [1 CodeOffset] [1 UnwindOp & OpInfo]);
pub static UNWIND_CODE_PUSH_NONVOL: Layout =
    layout!("UNWIND_CODE_PUSH_NONVOL"; [1 CodeOffset] [1 UnwindOp & Reg]);
pub static UNWIND_CODE_ALLOC_LARGE_QWORDS: Layout = layout!("UNWIND_CODE_ALLOC_LARGE";
    [1 CodeOffset] [1 UnwindOp & OpInfo] [2 AllocSizeInQwords]);
pub static UNWIND_CODE_ALLOC_LARGE: Layout = layout!("UNWIND_CODE_ALLOC_LARGE";
    [1 CodeOffset] [1 UnwindOp & OpInfo] [4 AllocSize]);
pub static UNWIND_CODE_ALLOC_SMALL: Layout = layout!("UNWIND_CODE_ALLOC_SMALL";
    [1 CodeOffset] [1 UnwindOp & AllocSizeInQwordsMinus8]);
pub static UNWIND_CODE_SAVE_NONVOL: Layout = layout!("UNWIND_CODE_SAVE_NONVOL";
    [1 CodeOffset] [1 UnwindOp & Reg] [2 OffsetInQwords]);
pub static UNWIND_CODE_SAVE_NONVOL_FAR: Layout = layout!("UNWIND_CODE_SAVE_NONVOL_FAR";
    [1 CodeOffset] [1 UnwindOp & Reg] [4 Offset]);
pub static UNWIND_CODE_SAVE_XMM128: Layout = layout!("UNWIND_CODE_SAVE_XMM128";
    [1 CodeOffset] [1 UnwindOp & Reg] [2 OffsetIn2Qwords]);
pub static UNWIND_CODE_SAVE_XMM128_FAR: Layout = layout!("UNWIND_CODE_SAVE_XMM128_FAR";
    [1 CodeOffset] [1 UnwindOp & Reg] [4 Offset]);
pub static UNWIND_CODE_EPILOG_SHORT: Layout = layout!("UNWIND_CODE_EPILOG";
    [1 OffsetLow | Size] [1 UnwindOp & Flags]);
pub static UNWIND_CODE_EPILOG_LONG: Layout = layout!("UNWIND_CODE_EPILOG";
    [1 Size] [1 UnwindOp & Flags] [1 OffsetLow] [1 Unused & OffsetHigh]);
pub static UNWIND_CODE_EPILOG_LATER: Layout = layout!("UNWIND_CODE_EPILOG";
    [1 OffsetLow] [1 UnwindOp & OffsetHigh]);
