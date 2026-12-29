use peoxide_core::layout;
use pyo3::IntoPyObjectExt;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};

use crate::structure::Structure;
use crate::{bytes, list};

py_class!(
    DosHeader from peoxide_core::DosHeader as (py, c),
    Structure::new(&layout::DOS_HEADER, 0) => {
    e_magic: u16 = c.e_magic,
    e_cblp: u16 = c.e_cblp,
    e_cp: u16 = c.e_cp,
    e_crlc: u16 = c.e_crlc,
    e_cparhdr: u16 = c.e_cparhdr,
    e_minalloc: u16 = c.e_minalloc,
    e_maxalloc: u16 = c.e_maxalloc,
    e_ss: u16 = c.e_ss,
    e_sp: u16 = c.e_sp,
    e_csum: u16 = c.e_csum,
    e_ip: u16 = c.e_ip,
    e_cs: u16 = c.e_cs,
    e_lfarlc: u16 = c.e_lfarlc,
    e_ovno: u16 = c.e_ovno,
    e_res: Py<PyBytes> = bytes(py, &c.e_res),
    e_oemid: u16 = c.e_oemid,
    e_oeminfo: u16 = c.e_oeminfo,
    e_res2: Py<PyBytes> = bytes(py, &c.e_res2),
    e_lfanew: u32 = c.e_lfanew,
});

py_class!(
    NtHeaders from (&peoxide_core::Headers, &Py<FileHeader>, &Py<OptionalHeader>) as (py, c),
    Structure::new(&layout::NT_HEADERS, c.0.dos_header.e_lfanew.into()) => {
    Signature: u32 = c.0.signature,
    FILE_HEADER: Py<FileHeader> = c.1.clone_ref(py),
    OPTIONAL_HEADER: Py<OptionalHeader> = c.2.clone_ref(py),
});

py_class!(
    FileHeader [dict] from peoxide_core::Headers as (py, c),
    Structure::new(&layout::FILE_HEADER, c.file_header_offset() as i64) => {
    Machine: u16 = c.file_header.machine,
    NumberOfSections: u16 = c.file_header.number_of_sections,
    TimeDateStamp: u32 = c.file_header.time_date_stamp,
    PointerToSymbolTable: u32 = c.file_header.pointer_to_symbol_table,
    NumberOfSymbols: u32 = c.file_header.number_of_symbols,
    SizeOfOptionalHeader: u16 = c.file_header.size_of_optional_header,
    Characteristics: u16 = c.file_header.characteristics,
});

py_class!(
    DataDirectory from (usize, i64, peoxide_core::DataDirectory) as (py, c),
    Structure::new(&layout::DATA_DIRECTORIES[c.0], c.1) => {
    VirtualAddress: u32 = c.2.virtual_address,
    Size: u32 = c.2.size,
});

/// Each data directory with its place in the list and in the file.
fn data_directories(
    headers: &peoxide_core::Headers,
) -> Vec<(usize, i64, peoxide_core::DataDirectory)> {
    let optional_header = &headers.optional_header;
    let start = headers.optional_header_offset() + optional_header.layout().fixed_size();
    optional_header
        .data_directory
        .iter()
        .enumerate()
        .map(|(i, directory)| {
            let offset = start + i * layout::DATA_DIRECTORIES[i].fixed_size();
            (i, offset as i64, *directory)
        })
        .collect()
}

py_class!(
    OptionalHeader [dict] from peoxide_core::Headers as (py, c),
    Structure::new(c.optional_header.layout(), c.optional_header_offset() as i64) => {
    Magic: u16 = c.optional_header.magic,
    MajorLinkerVersion: u8 = c.optional_header.major_linker_version,
    MinorLinkerVersion: u8 = c.optional_header.minor_linker_version,
    SizeOfCode: u64 = c.optional_header.size_of_code,
    SizeOfInitializedData: u64 = c.optional_header.size_of_initialized_data,
    SizeOfUninitializedData: u64 = c.optional_header.size_of_uninitialized_data,
    AddressOfEntryPoint: u32 = c.optional_header.address_of_entry_point,
    BaseOfCode: u64 = c.optional_header.base_of_code,
    BaseOfData: Option<u32> = c.optional_header.base_of_data,
    ImageBase: u64 = c.optional_header.image_base,
    SectionAlignment: u32 = c.optional_header.section_alignment,
    FileAlignment: u32 = c.optional_header.file_alignment,
    MajorOperatingSystemVersion: u16 = c.optional_header.major_operating_system_version,
    MinorOperatingSystemVersion: u16 = c.optional_header.minor_operating_system_version,
    MajorImageVersion: u16 = c.optional_header.major_image_version,
    MinorImageVersion: u16 = c.optional_header.minor_image_version,
    MajorSubsystemVersion: u16 = c.optional_header.major_subsystem_version,
    MinorSubsystemVersion: u16 = c.optional_header.minor_subsystem_version,
    Reserved1: u32 = c.optional_header.win32_version_value,
    SizeOfImage: u32 = c.optional_header.size_of_image,
    SizeOfHeaders: u32 = c.optional_header.size_of_headers,
    CheckSum: u32 = c.optional_header.checksum,
    Subsystem: u16 = c.optional_header.subsystem,
    DllCharacteristics: u16 = c.optional_header.dll_characteristics,
    SizeOfStackReserve: u64 = c.optional_header.size_of_stack_reserve,
    SizeOfStackCommit: u64 = c.optional_header.size_of_stack_commit,
    SizeOfHeapReserve: u64 = c.optional_header.size_of_heap_reserve,
    SizeOfHeapCommit: u64 = c.optional_header.size_of_heap_commit,
    LoaderFlags: u32 = c.optional_header.loader_flags,
    NumberOfRvaAndSizes: u32 = c.optional_header.number_of_rva_and_sizes,
    DATA_DIRECTORY: Py<PyList> = list(
        py,
        &data_directories(c),
        DataDirectory::new,
    )?,
});
