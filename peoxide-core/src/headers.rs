//! The DOS, NT, file and optional headers and the section table, read and refused as pefile
//! does in `__parse__` and `parse_sections`.

use goblin::pe::data_directories::SIZEOF_DATA_DIRECTORY;
use goblin::pe::header::{DOS_MAGIC, PE_MAGIC};
use goblin::pe::optional_header::MAGIC_64;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, SIZEOF_SECTION_TABLE};

use crate::address::{PAGE_SIZE, SECTOR_MASK, aligned_virtual_address};
use crate::layout::{self, Layout};
use crate::warnings::Warn;
use crate::{DataDirectory, Error, Section};

const DOS_HEADER_SIZE: usize = 64;
const NT_SIGNATURE_SIZE: usize = 4;
const FILE_HEADER_SIZE: usize = 20;
const MAX_DATA_DIRECTORIES: usize = 16;
const MAX_SECTIONS: usize = 0x800;
const MAX_SECTION_FAULTS: usize = 3;
const MAX_VIRTUAL_EXTENT: u32 = 0x1000_0000;
const MIN_VALID_FILE_ALIGNMENT: u32 = 0x200;

pub struct DosHeader {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_res: Vec<u8>,
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_res2: Vec<u8>,
    pub e_lfanew: u32,
}

pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

pub struct OptionalHeader {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u64,
    pub size_of_initialized_data: u64,
    pub size_of_uninitialized_data: u64,
    pub address_of_entry_point: u32,
    pub base_of_code: u64,
    pub base_of_data: Option<u32>, // Only present in PE32, not in PE32+
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    /// One entry per `number_of_rva_and_sizes`, 16 at most; unused directories are zero.
    pub data_directory: Vec<DataDirectory>,
}

pub struct Headers {
    pub dos_header: DosHeader,
    pub signature: u32,
    pub file_header: FileHeader,
    pub optional_header: OptionalHeader,
}

impl OptionalHeader {
    /// pefile reads any magic but PE32+'s as a PE32 header.
    pub fn layout(&self) -> &'static Layout {
        match self.magic {
            MAGIC_64 => &layout::OPTIONAL_HEADER64,
            _ => &layout::OPTIONAL_HEADER,
        }
    }

    fn has_odd_file_alignment(&self) -> bool {
        self.file_alignment >= MIN_VALID_FILE_ALIGNMENT && !self.file_alignment.is_power_of_two()
    }

    fn has_odd_section_alignment(&self) -> bool {
        self.section_alignment < PAGE_SIZE && self.section_alignment != self.file_alignment
    }
}

impl Headers {
    pub fn file_header_offset(&self) -> usize {
        self.dos_header.e_lfanew as usize + NT_SIGNATURE_SIZE
    }

    pub fn optional_header_offset(&self) -> usize {
        self.file_header_offset() + FILE_HEADER_SIZE
    }

    pub(crate) fn section_table_offset(&self) -> usize {
        self.optional_header_offset() + self.file_header.size_of_optional_header as usize
    }

    /// pefile's `FileAlignment_Warning`: FileAlignment is at least 0x200 and no power of two.
    pub fn file_alignment_warning(&self, data: &[u8]) -> bool {
        self.optional_header.has_odd_file_alignment() && self.has_section_header(data)
    }

    /// pefile's `SectionAlignment_Warning`: SectionAlignment is below a page and unlike
    /// FileAlignment.
    pub fn section_alignment_warning(&self, data: &[u8]) -> bool {
        self.optional_header.has_odd_section_alignment() && self.has_section_header(data)
    }

    /// Whether the section table starts with a header that is not all zeros. pefile checks the
    /// alignments as it reads one, even one it then leaves out, and never without one.
    fn has_section_header(&self, data: &[u8]) -> bool {
        self.file_header.number_of_sections > 0
            && data
                .get(self.section_table_offset()..)
                .and_then(|table| table.first_chunk::<SIZEOF_SECTION_TABLE>())
                .is_some_and(|header| header.iter().any(|&byte| byte != 0))
    }
}

/// Reads consecutive little-endian fields. Those past the end of the data are zero.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn at(data: &'a [u8], offset: usize) -> Self {
        Self(data.get(offset..).unwrap_or_default())
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let (field, rest) = self.0.split_at(N.min(self.0.len()));
        self.0 = rest;
        let mut bytes = [0; N];
        bytes[..field.len()].copy_from_slice(field);
        bytes
    }

    fn u8(&mut self) -> u8 {
        u8::from_le_bytes(self.bytes())
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.bytes())
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }

    /// 64 bits in a PE32+ header, 32 in a PE32 one.
    fn pointer(&mut self, wide: bool) -> u64 {
        if wide {
            u64::from_le_bytes(self.bytes())
        } else {
            self.u32().into()
        }
    }
}

fn malformed(message: &str) -> Error {
    Error::Malformed(message.into())
}

pub(crate) fn parse(data: &[u8]) -> Result<Headers, Error> {
    let dos_header = dos_header(data)?;
    let nt_headers = dos_header.e_lfanew as usize;
    let signature = Fields::at(data, nt_headers).u32();
    if signature != PE_MAGIC {
        return Err(malformed("NT headers signature not found"));
    }
    let file_header_offset = nt_headers + NT_SIGNATURE_SIZE;
    let optional_header_offset = file_header_offset + FILE_HEADER_SIZE;
    Ok(Headers {
        dos_header,
        signature,
        file_header: file_header(Fields::at(data, file_header_offset)),
        optional_header: optional_header(data, optional_header_offset)?,
    })
}

fn dos_header(data: &[u8]) -> Result<DosHeader, Error> {
    if data.len() < DOS_HEADER_SIZE {
        return Err(malformed("DOS header is truncated"));
    }
    let mut f = Fields(data);
    let header = DosHeader {
        e_magic: f.u16(),
        e_cblp: f.u16(),
        e_cp: f.u16(),
        e_crlc: f.u16(),
        e_cparhdr: f.u16(),
        e_minalloc: f.u16(),
        e_maxalloc: f.u16(),
        e_ss: f.u16(),
        e_sp: f.u16(),
        e_csum: f.u16(),
        e_ip: f.u16(),
        e_cs: f.u16(),
        e_lfarlc: f.u16(),
        e_ovno: f.u16(),
        e_res: f.bytes::<8>().to_vec(),
        e_oemid: f.u16(),
        e_oeminfo: f.u16(),
        e_res2: f.bytes::<20>().to_vec(),
        e_lfanew: f.u32(),
    };
    if header.e_magic != DOS_MAGIC {
        return Err(malformed("DOS header signature not found"));
    }
    Ok(header)
}

fn file_header(mut f: Fields) -> FileHeader {
    FileHeader {
        machine: f.u16(),
        number_of_sections: f.u16(),
        time_date_stamp: f.u32(),
        pointer_to_symbol_table: f.u32(),
        number_of_symbols: f.u32(),
        size_of_optional_header: f.u16(),
        characteristics: f.u16(),
    }
}

/// pefile reads any magic but PE32+'s as a PE32 header.
fn optional_header(data: &[u8], offset: usize) -> Result<OptionalHeader, Error> {
    let mut f = Fields::at(data, offset);
    let magic = f.u16();
    let wide = magic == MAGIC_64;
    // Windows loads a file that ends just after Subsystem and takes the other fields as zero,
    // so pefile asks for no more than that.
    let (minimum_size, size) = if wide { (73, 112) } else { (69, 96) };
    if data.len().saturating_sub(offset) < minimum_size {
        return Err(malformed("optional header is truncated"));
    }
    let mut header = OptionalHeader {
        magic,
        major_linker_version: f.u8(),
        minor_linker_version: f.u8(),
        size_of_code: f.u32().into(),
        size_of_initialized_data: f.u32().into(),
        size_of_uninitialized_data: f.u32().into(),
        address_of_entry_point: f.u32(),
        base_of_code: f.u32().into(),
        base_of_data: (!wide).then(|| f.u32()),
        image_base: f.pointer(wide),
        section_alignment: f.u32(),
        file_alignment: f.u32(),
        major_operating_system_version: f.u16(),
        minor_operating_system_version: f.u16(),
        major_image_version: f.u16(),
        minor_image_version: f.u16(),
        major_subsystem_version: f.u16(),
        minor_subsystem_version: f.u16(),
        win32_version_value: f.u32(),
        size_of_image: f.u32(),
        size_of_headers: f.u32(),
        checksum: f.u32(),
        subsystem: f.u16(),
        dll_characteristics: f.u16(),
        size_of_stack_reserve: f.pointer(wide),
        size_of_stack_commit: f.pointer(wide),
        size_of_heap_reserve: f.pointer(wide),
        size_of_heap_commit: f.pointer(wide),
        loader_flags: f.u32(),
        number_of_rva_and_sizes: f.u32(),
        data_directory: Vec::new(),
    };
    header.data_directory = data_directories(data, offset + size, header.number_of_rva_and_sizes);
    Ok(header)
}

/// pefile stops early only where the file ends exactly at an entry. An entry that starts past
/// the end, which takes a truncated entry or optional header before it, is zero.
fn data_directories(data: &[u8], offset: usize, count: u32) -> Vec<DataDirectory> {
    let count = (count & 0x7FFF_FFFF) as usize;
    (offset..)
        .step_by(SIZEOF_DATA_DIRECTORY)
        .take(count.min(MAX_DATA_DIRECTORIES))
        .take_while(|&at| at != data.len())
        .map(|at| {
            let mut f = Fields::at(data, at);
            DataDirectory {
                virtual_address: f.u32(),
                size: f.u32(),
            }
        })
        .collect()
}

/// The section table in file order, up to the entry pefile stops at or the end of the file.
/// Only `warn` depends on `is_driver`.
pub(crate) fn sections(
    data: &[u8],
    headers: &Headers,
    is_driver: bool,
    warn: &mut Warn,
) -> Result<Vec<Section>, Error> {
    let table = data
        .get(headers.section_table_offset()..)
        .unwrap_or_default();
    let count = usize::from(headers.file_header.number_of_sections);
    let (entries, truncated) = table.as_chunks::<SIZEOF_SECTION_TABLE>();
    let mut sections = Vec::with_capacity(count.min(MAX_SECTIONS).min(entries.len()));
    for index in 0..count {
        if index == MAX_SECTIONS {
            warn(format_args!("Too many sections {count} (>={MAX_SECTIONS})"));
            break;
        }
        let Some(entry) = entries.get(index) else {
            if !truncated.is_empty() {
                return Err(malformed("section header is truncated"));
            }
            warn(format_args!(
                "Invalid section {index}. No data in the file (is this corkami's virtsectblXP?)."
            ));
            break;
        };
        let section = section(entry);
        if section == Section::default() {
            warn(format_args!(
                "Invalid section {index}. Contents are null-bytes."
            ));
            break;
        }
        if section_faults(index, &section, &headers.optional_header, data.len(), warn)
            >= MAX_SECTION_FAULTS
        {
            warn(format_args!("Too many warnings parsing section. Aborting."));
            break;
        }
        let writable_code = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
        if section.characteristics & writable_code == writable_code
            && !(is_driver && section.name == *b"PAGE\0\0\0\0")
        {
            warn(format_args!(
                "Suspicious flags set for section {index}. \
                 Both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE are set. \
                 This might indicate a packed executable."
            ));
        }
        sections.push(section);
    }
    Ok(sections)
}

fn section(entry: &[u8]) -> Section {
    let mut f = Fields(entry);
    Section {
        name: f.bytes(),
        real_name: None,
        virtual_size: f.u32(),
        virtual_address: f.u32(),
        size_of_raw_data: f.u32(),
        pointer_to_raw_data: f.u32(),
        pointer_to_relocations: f.u32(),
        pointer_to_linenumbers: f.u32(),
        number_of_relocations: f.u16(),
        number_of_linenumbers: f.u16(),
        characteristics: f.u32(),
    }
}

/// How many of pefile's five faults the entry has. pefile checks the alignments of the whole file
/// with the first one.
fn section_faults(
    index: usize,
    section: &Section,
    header: &OptionalHeader,
    file_size: usize,
    warn: &mut Warn,
) -> usize {
    let file_size = file_size as u64;
    let raw_pointer = section.pointer_to_raw_data;
    let mut faults = 0;
    if u64::from(section.size_of_raw_data) + u64::from(raw_pointer) > file_size {
        faults += 1;
        warn(format_args!(
            "Error parsing section {index}. SizeOfRawData is larger than file."
        ));
    }
    if index == 0 && header.has_odd_file_alignment() {
        warn(format_args!(
            "If FileAlignment > 0x200 it should be a power of 2. Value: {:x}",
            header.file_alignment
        ));
    }
    if u64::from(raw_pointer & SECTOR_MASK) > file_size {
        faults += 1;
        warn(format_args!(
            "Error parsing section {index}. PointerToRawData points beyond the end of the file."
        ));
    }
    if section.virtual_size > MAX_VIRTUAL_EXTENT {
        faults += 1;
        warn(format_args!(
            "Suspicious value found parsing section {index}. \
             VirtualSize is extremely large > 256MiB."
        ));
    }
    if index == 0 && header.has_odd_section_alignment() {
        warn(format_args!(
            "If SectionAlignment(0x{:x}) < 0x1000 it should equal FileAlignment(0x{:x})",
            header.section_alignment, header.file_alignment
        ));
    }
    if aligned_virtual_address(section, header) > MAX_VIRTUAL_EXTENT {
        faults += 1;
        warn(format_args!(
            "Suspicious value found parsing section {index}. VirtualAddress is beyond 0x10000000."
        ));
    }
    if header.file_alignment != 0 && !raw_pointer.is_multiple_of(header.file_alignment) {
        faults += 1;
        warn(format_args!(
            "Error parsing section {index}. PointerToRawData should normally be a multiple of \
             FileAlignment, this might imply the file is trying to confuse tools which parse this \
             incorrectly."
        ));
    }
    faults
}
