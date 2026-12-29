mod address;
mod bound;
pub use bound::{BoundForwarderRef, BoundImportDescriptor};
mod budget;
mod checksum;
mod debug;
pub use debug::{DebugDirectory, DebugEntry};
mod exception;
pub use exception::{
    AllocLarge, Epilog, Exceptions, RuntimeFunction, Trailer, UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindBody, UnwindCode, UnwindInfo, UnwindOp,
};
mod exports;
pub use exports::{ExportDirectory, ExportOffsets, ExportSymbol};
mod headers;
mod imphash;
mod imports;
pub use imports::{ImportDescriptor, ImportDetails, ImportTables, Thunk};
pub mod layout;
mod load_config;
pub use load_config::{
    BddRelocation, DynamicRelocation, DynamicRelocationKind, FunctionOverride, LoadConfig,
};
mod ordinals;
mod reloc;
mod resource;
pub use reloc::{Relocation, RelocationBlock, RelocationFormat};
pub use resource::{ResourceChild, ResourceData, ResourceDirectory, ResourceEntry};
mod rich;
mod tls;
pub use tls::TlsDirectory;
mod version;
mod warnings;
pub use address::{SectionLayout, clamp, entropy, uint_at_offset};
pub use goblin::error::Error;
pub use goblin::pe::data_directories::DataDirectory;
pub use goblin::pe::section_table::SectionTable as Section;
pub use headers::*;
pub use imphash::ordinal_name;
pub use rich::RichHeader;
pub use version::{
    BlockHeader, FileInfo, FixedFileInfo, StringEntry, StringTable, Var, Version, VersionInfo,
};

use goblin::pe::{characteristic, subsystem};

pub struct Pe {
    pub headers: Headers,
    /// Sorted by `virtual_address`.
    pub sections: Vec<Section>,
    /// One per entry of `sections`, in the same order.
    pub layouts: Vec<SectionLayout>,
    /// Where each section's header is in the file, in the order of `sections`.
    pub section_header_offsets: Vec<usize>,
    pub file_size: usize,
    pub header_size: i64,
    pub imports: Vec<ImportDll>,
    pub delay_imports: Vec<ImportDll>,
    /// `None` where pefile leaves `DIRECTORY_ENTRY_EXPORT` undefined.
    pub exports: Option<ExportDirectory>,
    pub debug: Vec<DebugDirectory>,
    pub rich_header: Option<RichHeader>,
    /// `None` where pefile leaves `DIRECTORY_ENTRY_RESOURCE` undefined.
    pub resources: Option<ResourceDirectory>,
    /// `None` where pefile leaves `DIRECTORY_ENTRY_TLS` undefined.
    pub tls: Option<TlsDirectory>,
    pub version: Version,
}

pub struct ImportDll {
    pub dll: Vec<u8>,
    pub tables: ImportTables,
    pub imports: Vec<ImportSymbol>,
}

/// Exactly one of `name` or `ordinal` is set. `hint` comes with `name`, but is `None` where the
/// file holds fewer than its two bytes.
pub struct ImportSymbol {
    pub name: Option<Vec<u8>>,
    pub hint: Option<u16>,
    pub ordinal: Option<u16>,
    /// The symbol's place in the thunk tables, where `Pe::import_address` and
    /// `Pe::import_details` find the rest. Invalid entries leave holes in the numbering.
    pub index: u32,
}

/// Imports that mark an image as a kernel-mode driver (pefile's heuristic).
const KERNEL_DLLS: [&[u8]; 5] = [
    b"ntoskrnl.exe",
    b"hal.dll",
    b"ndis.sys",
    b"bootvid.dll",
    b"kdcom.dll",
];

impl Pe {
    pub fn is_dll(&self) -> bool {
        self.headers.file_header.characteristics & characteristic::IMAGE_FILE_DLL != 0
    }

    /// pefile's heuristic: imports a kernel DLL, or has a PAGE/PAGED section and a native
    /// subsystem. An image with no imports is never a driver, as in pefile.
    pub fn is_driver(&self) -> bool {
        if self.imports.is_empty() {
            return false;
        }
        let imports_kernel = self
            .imports
            .iter()
            .any(|d| KERNEL_DLLS.iter().any(|k| d.dll.eq_ignore_ascii_case(k)));
        let paged_section = self.sections.iter().any(|s| {
            let end = s.name.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let name = &s.name[..end];
            name.eq_ignore_ascii_case(b"page") || name.eq_ignore_ascii_case(b"paged")
        });
        let native = matches!(
            self.headers.optional_header.subsystem,
            subsystem::IMAGE_SUBSYSTEM_NATIVE | subsystem::IMAGE_SUBSYSTEM_NATIVE_WINDOWS
        );
        imports_kernel || (paged_section && native)
    }

    pub fn is_exe(&self) -> bool {
        let executable = self.headers.file_header.characteristics
            & characteristic::IMAGE_FILE_EXECUTABLE_IMAGE
            != 0;
        executable && !self.is_dll() && !self.is_driver()
    }
}

pub fn parse(data: &[u8]) -> Result<Pe, Error> {
    let headers = headers::parse(data)?;
    let table_offset = headers.section_table_offset();
    let header_size = layout::SECTION_HEADER.fixed_size();
    let mut sections: Vec<_> = (table_offset..)
        .step_by(header_size)
        .zip(headers::sections(data, &headers, false, &mut |_| {})?)
        .collect();
    // pefile orders sections by VirtualAddress, not by section-table position.
    sections.sort_by_key(|(_, s)| s.virtual_address);
    let (section_header_offsets, sections): (Vec<_>, Vec<_>) = sections.into_iter().unzip();
    let mut pe = Pe {
        layouts: address::section_layouts(&sections, &headers, data.len()),
        header_size: address::header_size(&headers, &sections, data.len()),
        file_size: data.len(),
        rich_header: rich::parse(data, headers.optional_header_offset()),
        headers,
        sections,
        section_header_offsets,
        imports: Vec::new(),
        delay_imports: Vec::new(),
        exports: None,
        debug: Vec::new(),
        resources: None,
        tls: None,
        version: Version::default(),
    };
    // These directories are read through RVAs, which need the section layouts above.
    pe.exports = pe.parse_exports(data, &mut |_| {});
    (pe.imports, pe.delay_imports) = pe.parse_import_directories(data);
    pe.debug = pe.parse_debug_directory(data);
    pe.resources = pe.parse_resources(data);
    pe.tls = pe.parse_tls(data);
    pe.version = pe.parse_version(data);
    Ok(pe)
}

/// pefile's IAT slot address, ImageBase + IAT RVA + index * thunk size, saturated at u64::MAX.
fn iat_slot_address(image_base: u64, iat_rva: u64, index: usize, thunk_size: usize) -> u64 {
    image_base
        .saturating_add(iat_rva)
        .saturating_add((index as u64).saturating_mul(thunk_size as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use goblin::pe::header::{COFF_MACHINE_X86, COFF_MACHINE_X86_64, DOS_MAGIC, PE_MAGIC};
    use goblin::pe::optional_header::{MAGIC_32, MAGIC_64};

    pub(crate) const DLL: &[u8] = include_bytes!("../../tests/fixtures/sample64.dll");
    const EXE: &[u8] = include_bytes!("../../tests/fixtures/sample32.exe");
    const DRIVER: &[u8] = include_bytes!("../../tests/fixtures/driver.sys");

    #[test]
    fn parses_the_pe32_plus_dll() {
        let pe = parse(DLL).unwrap();
        let headers = &pe.headers;

        assert_eq!(headers.dos_header.e_magic, DOS_MAGIC);
        assert_eq!(headers.signature, PE_MAGIC);
        assert_eq!(headers.file_header.machine, COFF_MACHINE_X86_64);
        assert_eq!(headers.optional_header.magic, MAGIC_64);
        assert!(headers.optional_header.base_of_data.is_none());
        assert_eq!(headers.optional_header.data_directory.len(), 16);
        assert!(headers.optional_header.data_directory[0].virtual_address != 0);

        assert_eq!(
            pe.sections.len(),
            headers.file_header.number_of_sections as usize
        );
        assert_eq!(&pe.sections[0].name, b".text\0\0\0");

        assert_eq!(pe.imports.len(), 1);
        assert_eq!(pe.imports[0].dll, b"ntdll.dll");
        let exports: Vec<_> = pe
            .exports
            .iter()
            .flat_map(|directory| &directory.symbols)
            .map(|e| (e.name.as_deref(), e.ordinal, e.address))
            .collect();
        assert_eq!(
            exports,
            [
                (Some(&b"Alpha"[..]), 1, Some(0x1000)),
                (Some(&b"Gamma"[..]), 3, Some(0x1008)),
                (None, 2, Some(0x1004))
            ]
        );
    }

    #[test]
    fn parses_the_pe32_exe() {
        let headers = parse(EXE).unwrap().headers;
        assert_eq!(headers.file_header.machine, COFF_MACHINE_X86);
        assert_eq!(headers.optional_header.magic, MAGIC_32);
        assert_eq!(headers.optional_header.base_of_data, Some(0x2000));
    }

    #[test]
    fn maps_rvas_and_offsets_through_sections() {
        let data = DLL;
        let pe = parse(data).unwrap();
        let text = &pe.sections[0];
        let rva = text.virtual_address as i64 + 0x10;
        let offset = pe.offset_from_rva(rva).unwrap();
        assert_eq!(offset, text.pointer_to_raw_data as i64 + 0x10);
        assert_eq!(pe.rva_from_offset(offset), Some(rva));
        assert_eq!(pe.section_by_rva(rva), Some(0));

        let range = pe.data_range(rva, Some(4)).unwrap();
        assert_eq!(range, offset as usize..offset as usize + 4);
        assert_eq!(&data[pe.data_range(0, Some(2)).unwrap()], b"MZ");
        assert!(pe.data_range(data.len() as i64 + 0x10_0000, None).is_none());
    }

    #[test]
    fn finds_overlay_and_entropy() {
        assert_eq!(parse(DLL).unwrap().overlay_offset(), None);
        let with_overlay = [DLL, b"appended"].concat();
        let pe = parse(&with_overlay).unwrap();
        let offset = pe.overlay_offset().expect("appended bytes are an overlay");
        assert!(with_overlay[offset..].ends_with(b"appended"));

        assert_eq!(entropy(b"", 0), 0.0);
        assert_eq!(entropy(b"aaaa", 4), 0.0);
        assert_eq!(entropy(&[0, 1, 2, 3], 4), 2.0);
    }

    #[test]
    fn builds_imphash_and_exphash_inputs() {
        assert_eq!(ordinal_name(b"OLEAUT32.dll", 2), b"SysAllocString");
        assert_eq!(ordinal_name(b"oleaut32.dll", 65000), b"ord65000");
        assert_eq!(ordinal_name(b"custom.dll", 7), b"ord7");

        let pe = parse(DLL).unwrap();
        assert_eq!(
            pe.imphash_input().unwrap(),
            "ntdll.rtlallocateheap,ntdll.rtlfreeheap"
        );
        assert_eq!(pe.exphash_input().unwrap(), "alpha,gamma");
    }

    #[test]
    fn decodes_the_codeview_pdb_record() {
        let pe = parse(DLL).unwrap();
        let codeview = pe
            .debug
            .iter()
            .find_map(|d| match &d.entry {
                Some(entry @ DebugEntry::Pdb70 { pdb_file_name, .. }) => {
                    Some((entry, pdb_file_name.clone()))
                }
                _ => None,
            })
            .expect("the DLL fixture has an RSDS record");
        assert!(codeview.1.unwrap().starts_with(b"sample64.pdb"));
        let signature = codeview.0.pdb70_signature_string().unwrap();
        assert!(signature.len() > 32 && signature.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn classifies_dll_exe_and_driver() {
        let classify = |data| {
            let pe = parse(data).unwrap();
            (pe.is_dll(), pe.is_exe(), pe.is_driver())
        };
        assert_eq!(classify(DLL), (true, false, false));
        assert_eq!(classify(EXE), (false, true, false));
        assert_eq!(classify(DRIVER), (false, false, true));
    }

    #[test]
    fn rejects_garbage_and_truncated_input() {
        assert!(parse(b"not a pe file").is_err());
        assert!(parse(&[]).is_err());
        for len in [2, 64, 0x90] {
            assert!(parse(&DLL[..len]).is_err(), "truncated to {len} bytes");
        }
    }

    #[test]
    fn reads_an_import_table_inside_the_headers() {
        let pe = parse(include_bytes!("../../tests/fixtures/header_imports.exe")).unwrap();
        assert!(
            (pe.headers.optional_header.data_directory[1].virtual_address as i64) < pe.header_size
        );
        assert_eq!(pe.imports.len(), 1);
        assert_eq!(pe.imports[0].dll, b"KERNEL32.dll");
        assert_eq!(
            pe.imports[0].imports[0].name.as_deref(),
            Some(&b"ExitProcess"[..])
        );
    }

    #[test]
    fn crafted_fixtures_parse_without_panicking() {
        let crafted: [&[u8]; 25] = [
            include_bytes!("../../tests/fixtures/crafted/load_config_short_size.dll"),
            include_bytes!("../../tests/fixtures/crafted/load_config_odd_size.dll"),
            include_bytes!("../../tests/fixtures/crafted/load_config_long_table.dll"),
            include_bytes!("../../tests/fixtures/crafted/load_config_overlap.dll"),
            include_bytes!("../../tests/fixtures/crafted/shared_thunks.dll"),
            include_bytes!("../../tests/fixtures/crafted/shared_delay_thunks.dll"),
            include_bytes!("../../tests/fixtures/crafted/repeated_thunks.dll"),
            include_bytes!("../../tests/fixtures/crafted/spread_thunks.dll"),
            include_bytes!("../../tests/fixtures/crafted/overlapping_thunks.dll"),
            include_bytes!("../../tests/fixtures/crafted/invalid_ordinals.dll"),
            include_bytes!("../../tests/fixtures/crafted/huge_count.dll"),
            include_bytes!("../../tests/fixtures/crafted/self_reference.dll"),
            include_bytes!("../../tests/fixtures/crafted/top_image_base.dll"),
            include_bytes!("../../tests/fixtures/crafted/signed_image_base.dll"),
            include_bytes!("../../tests/fixtures/crafted/long_relocations.dll"),
            include_bytes!("../../tests/fixtures/crafted/exceptions.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_huge_count.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_bad_names.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_name_outside.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_truncated.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_in_section.dll"),
            include_bytes!("../../tests/fixtures/crafted/bound_shared_names.dll"),
            include_bytes!("../../tests/fixtures/crafted/tls_size_zero.dll"),
            include_bytes!("../../tests/fixtures/crafted/tls_outside_sections.dll"),
            include_bytes!("../../tests/fixtures/crafted/overlapping_version.dll"),
        ];
        // Ok or Err are both fine; only a panic fails.
        for data in crafted {
            if let Ok(pe) = parse(data) {
                let _ = pe.parse_relocations(data);
                let _ = pe.parse_exceptions(data);
                let _ = pe.parse_load_config(data);
                let _ = pe.parse_bound_imports(data);
                let _ = pe.warnings(data);
            }
        }
    }

    fn import_counts(dlls: &[ImportDll]) -> Vec<usize> {
        dlls.iter().map(|dll| dll.imports.len()).collect()
    }

    #[test]
    fn imports_stop_at_pefiles_symbol_cap() {
        // 2,048 descriptors share one table of 1,000 imports. Read in full, that is 2,048,000.
        let data = include_bytes!("../../tests/fixtures/crafted/shared_thunks.dll");
        let start = std::time::Instant::now();
        let pe = parse(data).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        // pefile's counts: the cap cuts the fifth lookup table short.
        assert_eq!(import_counts(&pe.imports), [1000, 1000, 1000, 1000, 185]);
        assert!(pe.delay_imports.is_empty());
    }

    #[test]
    fn delay_imports_drop_the_descriptor_that_passes_the_cap() {
        let data = include_bytes!("../../tests/fixtures/crafted/shared_delay_thunks.dll");
        let pe = parse(data).unwrap();
        assert_eq!(import_counts(&pe.imports), [1]);
        // pefile's counts: the fifth descriptor passes the cap and is left out.
        assert_eq!(import_counts(&pe.delay_imports), [1000; 4]);
    }
}
