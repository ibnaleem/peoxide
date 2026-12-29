//! pefile's `get_warnings()`: its texts, in the order its parser comes across them.
//!
//! `parse` keeps none of this. The warnings are worked out from the parsed headers and the file
//! when asked for, by reading the directories again and counting how often each byte occurs.

use std::fmt::Arguments;

use goblin::pe::optional_header::{MAGIC_32, MAGIC_64};

use crate::address::byte_counts;
use crate::imports::{DELAY_IMPORTS, IMPORTS};
use crate::layout::{Layout, OPTIONAL_HEADER, OPTIONAL_HEADER64};
use crate::{Pe, headers};

/// Takes one warning. A reader that passes its warnings to one of these states them where it
/// finds them, and `parse` gives it one that drops them.
///
/// The parsers of the imports, exports, resources and version information are generic over it
/// instead. A call through this type in the import and export loops made `parse` 1 to 2% slower,
/// and a closure that does nothing compiles away.
pub(crate) type Warn<'a> = dyn FnMut(Arguments) + 'a;

/// The share of the file above which pefile reports a byte.
const FREQUENT_ZERO: f64 = 0.5;
const FREQUENT_BYTE: f64 = 0.15;

impl Pe {
    /// `data` must be the file `self` was parsed from. The warnings about the debug records,
    /// relocations, TLS, load config and exceptions are not here yet.
    pub fn warnings(&self, data: &[u8]) -> Vec<String> {
        let mut warnings = Vec::new();
        let warn = &mut |warning: Arguments| warnings.push(warning.to_string());
        warn_of_frequent_bytes(data, warn);
        self.warn_of_optional_header(warn);
        // Cannot fail, because `parse` has read the same table.
        let _ = headers::sections(data, &self.headers, self.is_driver(), warn);
        self.warn_of_entry_point(warn);
        // The directories, in pefile's order. The debug records, relocations, TLS and the load
        // config belong before the delay imports, and the exceptions after the bound imports.
        // `self` has what these readers return, or builds it on access.
        let mut symbols_read = 0;
        self.import_directory(data, &IMPORTS, &mut symbols_read, warn);
        self.warn_of_packed_imports(warn);
        self.parse_exports(data, warn);
        self.warn_of_resources(data, warn);
        self.import_directory(data, &DELAY_IMPORTS, &mut symbols_read, warn);
        self.bound_imports(data, warn);
        if self.rich_header.as_ref().is_some_and(|r| !r.is_microsoft()) {
            warn(format_args!(
                "Rich Header is not in Microsoft format, possibly malformed"
            ));
        }
        warnings
    }

    fn warn_of_optional_header(&self, warn: &mut Warn) {
        let header = &self.headers.optional_header;
        let offset = self.headers.optional_header_offset();
        let size = self.file_size.saturating_sub(offset);
        // pefile reads every optional header as a PE32 one first.
        let wide = (header.magic == MAGIC_64).then_some(&OPTIONAL_HEADER64);
        for layout in std::iter::once(&OPTIONAL_HEADER).chain(wide) {
            if size < layout.fixed_size() {
                warn_of_short_structure(layout, offset as i64, warn);
            }
        }
        if !matches!(header.magic, MAGIC_32 | MAGIC_64) {
            warn(format_args!(
                "Invalid type 0x{:04x} in Optional Header.",
                header.magic
            ));
        }
        // pefile's text says the opposite of its condition.
        if header.address_of_entry_point < header.size_of_headers {
            warn(format_args!(
                "SizeOfHeaders is smaller than AddressOfEntryPoint: \
                 this file cannot run under Windows 8."
            ));
        }
        if header.number_of_rva_and_sizes > 0x10 {
            warn(format_args!(
                "Suspicious NumberOfRvaAndSizes in the Optional Header. \
                 Normal values are never larger than 0x10, the value is: 0x{:x}",
                header.number_of_rva_and_sizes
            ));
        }
    }

    fn warn_of_entry_point(&self, warn: &mut Warn) {
        let address = self.headers.optional_header.address_of_entry_point;
        let rva = i64::from(address);
        match self.section_by_rva(rva) {
            None => warn(format_args!(
                "AddressOfEntryPoint lies outside the sections' boundaries. \
                 AddressOfEntryPoint: 0x{address:x}"
            )),
            Some(i) if self.layouts[i].offset_from_rva(rva) > self.file_size as i64 => {
                warn(format_args!(
                    "Possibly corrupt file. AddressOfEntryPoint lies outside the file. \
                     AddressOfEntryPoint: 0x{address:x}"
                ));
            }
            Some(_) => {}
        }
    }
}

/// pefile found fewer bytes at `file_offset` than the structure takes.
pub(crate) fn warn_of_short_structure(layout: &Layout, file_offset: i64, warn: &mut Warn) {
    warn(format_args!(
        "Corrupt header \"{}\" at file offset {file_offset}. \
         Exception: 'Data length less than expected header length.'",
        layout.name
    ));
}

/// pefile dropped the directory `IMAGE_DIRECTORY_ENTRY_{name}` because of an error. `reason` is
/// the repr of the error's text.
pub(crate) fn warn_of_failed_directory(name: &str, reason: Arguments, warn: &mut Warn) {
    warn(format_args!(
        "Failed to process directory \"IMAGE_DIRECTORY_ENTRY_{name}\": {reason}"
    ));
}

/// pefile dropped the directory because it needed the file offset of `rva`, which has none.
pub(crate) fn warn_of_unmapped_rva(name: &str, rva: i64, warn: &mut Warn) {
    let reason = format_args!("\"data at RVA {rva:#x} can't be fetched\"");
    warn_of_failed_directory(name, reason, warn);
}

fn warn_of_frequent_bytes(data: &[u8], warn: &mut Warn) {
    let size = data.len() as f64;
    for (byte, count) in byte_counts(data) {
        let count = count as f64;
        let limit = if byte == 0 {
            FREQUENT_ZERO
        } else {
            FREQUENT_BYTE
        };
        if count / size > limit {
            warn(format_args!(
                "Byte 0x{byte:02x} makes up {:.4}% of the file's contents. \
                 This may indicate truncation / malformation.",
                100.0 * count / size
            ));
        }
    }
}
