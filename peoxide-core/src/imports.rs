//! The import and delay-import directories, walked by one loop. Follows pefile's
//! `parse_import_directory`, `parse_delay_import_directory`, `get_import_table` and
//! `parse_imports`. goblin parses imports too, but it reads every table in full and skips
//! delay imports, so peoxide does not use it.

use std::collections::HashSet;

use crate::layout::{self, Layout};
use crate::{ImportDll, ImportSymbol, Pe};

/// pefile's cap on thunk-table entries read per file, across imports and delay imports.
/// Without it, many descriptors sharing one long table cost descriptors x entries.
const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
const MAX_EMPTY_DESCRIPTORS: u32 = 5;
const MACHINE_I386: u16 = 0x14c;

/// Where the two directories differ. Field positions count 4-byte words.
struct DirectoryKind {
    index: usize,
    delay: bool,
    descriptor_size: i64,
    attributes: Option<usize>,
    name: usize,
    int: usize,
    iat: usize,
    /// pefile keeps the partly read table that passed the cap in the import directory, but
    /// drops it from the delay-import directory.
    drops_descriptor_over_cap: bool,
}

/// `IMAGE_IMPORT_DESCRIPTOR`.
const IMPORTS: DirectoryKind = DirectoryKind {
    index: 1,
    delay: false,
    descriptor_size: 20,
    attributes: None,
    name: 3,
    int: 0,
    iat: 4,
    drops_descriptor_over_cap: false,
};

/// `IMAGE_DELAYLOAD_DESCRIPTOR`.
const DELAY_IMPORTS: DirectoryKind = DirectoryKind {
    index: 13,
    delay: true,
    descriptor_size: 32,
    attributes: Some(0),
    name: 1,
    int: 4,
    iat: 3,
    drops_descriptor_over_cap: true,
};

/// The fields that hold VAs in an old delay descriptor: szName, pIAT, pINT, pBoundIAT, pUnloadIAT.
const DELAY_ADDRESSES: [usize; 5] = [1, 3, 4, 5, UNLOAD_IAT];
const UNLOAD_IAT: usize = 6;
const MODULE_HANDLE: usize = 2;

/// A descriptor as pefile's `struct` holds it.
pub struct ImportDescriptor {
    pub file_offset: i64,
    /// In the order of the layout. Only a delay descriptor has the last three.
    pub fields: [u32; 8],
    /// The thunk tables hold VAs. So did the addresses in `fields`, which are RVAs now.
    vas: bool,
}

/// Where a DLL's descriptor and thunk tables are, to read what `ImportSymbol` leaves out.
#[derive(Clone, Copy)]
pub struct ImportTables {
    pub delay: bool,
    vas: bool,
    descriptor: i64,
    lookup: i64,
    addresses: i64,
    /// How many entries pefile keeps of each table, 0 for one that it drops.
    lookup_len: u32,
    addresses_len: u32,
}

impl ImportTables {
    /// The number of entries in the table the symbols come from.
    pub fn symbol_slots(&self) -> usize {
        let len = match self.lookup_len {
            0 => self.addresses_len,
            len => len,
        };
        len as usize
    }
}

/// One entry of a thunk table.
pub struct Thunk {
    pub layout: &'static Layout,
    pub file_offset: i64,
    pub value: u64,
}

/// What pefile tells about an import besides `ImportSymbol`.
pub struct ImportDetails {
    pub thunk: Thunk,
    pub thunk_rva: Option<i64>,
    /// The entry in the address table, where it differs from the one in the lookup table.
    pub bound: Option<Thunk>,
    /// `None` for an import by ordinal, like `name_offset`.
    pub hint_name_rva: Option<u64>,
    pub name_offset: Option<i64>,
}

const MAX_NAME_LENGTH: i64 = 0x200;
/// pefile drops a table that has nothing but invalid names once it has skipped more than this
/// many and finds another.
const MAX_LEADING_INVALID_NAMES: usize = 1000;
const MAGIC_PE32_PLUS: u16 = 0x20b;
const ORDINAL_FLAG_32: u64 = 0x8000_0000;
const ORDINAL_FLAG_64: u64 = 0x8000_0000_0000_0000;
/// pefile drops a whole thunk table when an "ordinal" does not fit in 16 bits.
const MAX_ORDINAL: u64 = 0xFFFF;

const DOS_FILENAME_EXTRA: &[u8] = b"!#$%&'()-@^_`{}~+,.;=[]:\\/";
const FUNCTION_NAME_EXTRA: &[u8] = b"._?@$()<>";

fn is_valid_dos_filename(name: &[u8]) -> bool {
    name.iter()
        .all(|b| b.is_ascii_alphanumeric() || DOS_FILENAME_EXTRA.contains(b))
}

fn is_valid_function_name(name: &[u8]) -> bool {
    name.iter()
        .all(|b| b.is_ascii_alphanumeric() || FUNCTION_NAME_EXTRA.contains(b))
}

/// pefile's `get_import_table` drops a table whose hint/name RVAs repeat this often.
const MAX_REPEATED_ADDRESSES: u32 = 15;
/// pefile also drops a table whose hint/name RVAs span more than this, since one module's
/// names lie close together.
const MAX_ADDRESS_SPREAD: u64 = 128 << 20;
const ADDR_4GB: u64 = 1 << 32;

/// The lowest and highest RVA seen, pefile's `AddressSet.min` and `max`.
#[derive(Default)]
struct Spread(Option<(u64, u64)>);

impl Spread {
    fn add(&mut self, value: u64) {
        let (low, high) = self.0.unwrap_or((value, value));
        self.0 = Some((low.min(value), high.max(value)));
    }

    fn diff(&self) -> u64 {
        self.0.map_or(0, |(low, high)| high - low)
    }
}

/// The hint/name RVAs one thunk table has listed. pefile keeps those below and above 4 GiB
/// in two sets, so each half has its own spread.
#[derive(Default)]
struct HintNameRvas {
    seen: HashSet<u64>,
    repeated: u32,
    below_4gb: Spread,
    above_4gb: Spread,
}

impl HintNameRvas {
    fn add(&mut self, value: u64) {
        if !self.seen.insert(value) {
            self.repeated += 1;
        }
        if value >= ADDR_4GB {
            self.above_4gb.add(value);
        } else {
            self.below_4gb.add(value);
        }
    }

    fn looks_bogus(&self) -> bool {
        self.repeated >= MAX_REPEATED_ADDRESSES
            || self.below_4gb.diff() > MAX_ADDRESS_SPREAD
            || self.above_4gb.diff() > MAX_ADDRESS_SPREAD
    }
}

/// What a thunk read can yield: pefile treats a failed read and a bogus ordinal differently.
enum ThunkTable {
    Unreadable,
    Entries(Vec<u64>),
}

impl Pe {
    /// The bytes pefile's `get_data` returns, which can be fewer than `len`; `None` where it
    /// raises.
    fn bytes_at<'a>(&self, data: &'a [u8], rva: i64, len: i64) -> Option<&'a [u8]> {
        data.get(self.data_range(rva, Some(len))?)
    }

    /// pefile's `normalize_import_va`: turn an in-image VA into an RVA, leave anything else.
    fn normalize_va(&self, va: u64) -> u64 {
        let header = &self.headers.optional_header;
        match va.checked_sub(header.image_base) {
            Some(rva) if rva < u64::from(header.size_of_image) => rva,
            _ => va,
        }
    }

    fn thunk_size(&self) -> usize {
        if self.headers.optional_header.magic == MAGIC_PE32_PLUS {
            8
        } else {
            4
        }
    }

    fn ordinal_flag(&self) -> u64 {
        if self.thunk_size() == 8 {
            ORDINAL_FLAG_64
        } else {
            ORDINAL_FLAG_32
        }
    }

    /// pefile's `get_import_table`. `symbols_read` counts every entry read in the file, the
    /// terminator included, and the table stops short once it passes `MAX_IMPORT_SYMBOLS`.
    fn thunk_table(
        &self,
        data: &[u8],
        start: i64,
        max_length: i64,
        vas: bool,
        symbols_read: &mut u32,
    ) -> ThunkTable {
        let size = self.thunk_size();
        let mut entries = Vec::new();
        let mut rva = start;
        let mut hint_names = HintNameRvas::default();
        while rva != 0 && rva < start.saturating_add(max_length) {
            if *symbols_read > MAX_IMPORT_SYMBOLS {
                break;
            }
            *symbols_read += 1;
            // pefile checks before each read, so a table that tips over on its last entry is
            // kept only when the length bound or the symbol cap ends the walk first.
            if hint_names.looks_bogus() {
                return ThunkTable::Entries(Vec::new());
            }
            let Some(raw) = self.uint_at_rva(data, rva, size) else {
                return ThunkTable::Unreadable;
            };
            // pefile ends the table at a zero in the file. A VA equal to ImageBase becomes a zero
            // that stays in the table.
            if raw == 0 {
                break;
            }
            let value = if vas { self.normalize_va(raw) } else { raw };
            if (start..=rva).contains(&(value as i64)) {
                break;
            }
            if value & self.ordinal_flag() != 0 {
                if value & 0x7FFF_FFFF > MAX_ORDINAL {
                    return ThunkTable::Entries(Vec::new());
                }
            } else if value != 0 {
                hint_names.add(value);
            }
            entries.push(value);
            rva += size as i64;
        }
        ThunkTable::Entries(entries)
    }

    /// pefile's `parse_imports` for a descriptor's lookup and address tables; `None` where
    /// it raises and the descriptor is dropped. Sets the lengths in `tables`.
    fn import_symbols(
        &self,
        data: &[u8],
        tables: &mut ImportTables,
        max_length: i64,
        symbols_read: &mut u32,
    ) -> Option<Vec<ImportSymbol>> {
        let entries = |table| match table {
            ThunkTable::Entries(entries) => entries,
            ThunkTable::Unreadable => Vec::new(),
        };
        let vas = tables.vas;
        // pefile reads both tables, so both count towards the cap.
        let lookup = entries(self.thunk_table(data, tables.lookup, max_length, vas, symbols_read));
        let addresses =
            entries(self.thunk_table(data, tables.addresses, max_length, vas, symbols_read));
        tables.lookup_len = lookup.len() as u32;
        tables.addresses_len = addresses.len() as u32;
        let table = if lookup.is_empty() { addresses } else { lookup };
        let address_mask = self.ordinal_flag() - 1;
        let mut symbols = Vec::new();
        let mut invalid_names = 0;
        for (index, value) in table.into_iter().enumerate() {
            if value & self.ordinal_flag() != 0 {
                let ordinal = (value & 0xFFFF) as u16;
                if ordinal != 0 {
                    symbols.push(ImportSymbol {
                        name: None,
                        hint: None,
                        ordinal: Some(ordinal),
                        index: index as u32,
                    });
                }
                continue;
            }
            if value == 0 {
                return None;
            }
            // Only a hint mapped nowhere drops the table. One that is cut short reads as None.
            let hint_rva = (value & address_mask) as i64;
            let hint = <[u8; 2]>::try_from(self.bytes_at(data, hint_rva, 2)?).ok();
            let name = self.string_at_rva(data, (value as i64).saturating_add(2), MAX_NAME_LENGTH);
            if !is_valid_function_name(name) {
                if invalid_names > MAX_LEADING_INVALID_NAMES && invalid_names == index {
                    return None;
                }
                invalid_names += 1;
            } else if !name.is_empty() {
                symbols.push(ImportSymbol {
                    name: Some(name.to_vec()),
                    hint: hint.map(u16::from_le_bytes),
                    ordinal: None,
                    index: index as u32,
                });
            }
        }
        Some(symbols)
    }

    /// Virtual address of a symbol's IAT slot (image base + RVA), as pefile reports it.
    pub fn import_address(&self, tables: &ImportTables, index: u32) -> u64 {
        crate::iat_slot_address(
            self.headers.optional_header.image_base,
            tables.addresses as u64,
            index as usize,
            self.thunk_size(),
        )
    }

    /// The descriptor `tables` came from. `None` only for the `tables` of another file.
    pub fn import_descriptor(
        &self,
        data: &[u8],
        tables: &ImportTables,
    ) -> Option<ImportDescriptor> {
        let kind = if tables.delay {
            &DELAY_IMPORTS
        } else {
            &IMPORTS
        };
        self.descriptor_at(data, tables.descriptor, kind)
    }

    /// Reads a symbol's thunks again. `None` only for the `tables` of another file.
    pub fn import_details(
        &self,
        data: &[u8],
        tables: &ImportTables,
        index: u32,
    ) -> Option<ImportDetails> {
        let read = |table| self.thunk_at(data, table, index, tables.vas);
        let (thunk, bound) = if tables.lookup_len == 0 {
            (read(tables.addresses)?, None)
        } else {
            let thunk = read(tables.lookup)?;
            let address = (index < tables.addresses_len).then(|| read(tables.addresses));
            let bound = address
                .flatten()
                .filter(|address| address.value != thunk.value);
            (thunk, bound)
        };
        let hint_name_rva = (thunk.value & self.ordinal_flag() == 0).then_some(thunk.value);
        Some(ImportDetails {
            // Not always the RVA it was read from: sections can share a part of the file.
            thunk_rva: self.rva_from_offset(thunk.file_offset),
            name_offset: hint_name_rva
                .and_then(|rva| self.offset_from_rva((rva as i64).saturating_add(2))),
            hint_name_rva,
            bound,
            thunk,
        })
    }

    fn thunk_at(&self, data: &[u8], table: i64, index: u32, vas: bool) -> Option<Thunk> {
        let size = self.thunk_size();
        let rva = table + i64::from(index) * size as i64;
        let value = self.uint_at_rva(data, rva, size)?;
        Some(Thunk {
            layout: if size == 8 {
                &layout::THUNK_DATA64
            } else {
                &layout::THUNK_DATA
            },
            file_offset: self.offset_from_rva(rva)?,
            value: if vas { self.normalize_va(value) } else { value },
        })
    }

    /// The import and delay-import tables, with pefile's one `MAX_IMPORT_SYMBOLS` counter
    /// carried from the first into the second.
    pub(crate) fn parse_import_directories(&self, data: &[u8]) -> (Vec<ImportDll>, Vec<ImportDll>) {
        let mut symbols_read = 0;
        let imports = self.import_directory(data, &IMPORTS, &mut symbols_read);
        let delay_imports = self.import_directory(data, &DELAY_IMPORTS, &mut symbols_read);
        (imports, delay_imports)
    }

    /// A descriptor's fields; `None` at the all-zero terminator or where it cannot be read.
    fn descriptor_at(
        &self,
        data: &[u8],
        rva: i64,
        kind: &DirectoryKind,
    ) -> Option<ImportDescriptor> {
        let file_offset = self.offset_from_rva(rva)?;
        let bytes = self.bytes_at(data, rva, kind.descriptor_size)?;
        if bytes.len() as i64 != kind.descriptor_size || bytes.iter().all(|&b| b == 0) {
            return None;
        }
        let mut fields = [0; 8];
        for (field, bytes) in fields.iter_mut().zip(bytes.as_chunks().0) {
            *field = u32::from_le_bytes(*bytes);
        }
        // Old delay descriptors (attributes 0, x86 only) hold VAs instead of RVAs.
        let vas = kind.attributes.is_some_and(|i| fields[i] == 0)
            && self.headers.file_header.machine == MACHINE_I386;
        if vas {
            // Never above the u32 it came from.
            let rva = |va: u32| self.normalize_va(va.into()) as u32;
            for i in DELAY_ADDRESSES {
                fields[i] = rva(fields[i]);
            }
            // pefile takes phmod from pUnloadIAT, after that has become an RVA.
            fields[MODULE_HANDLE] = rva(fields[UNLOAD_IAT]);
        }
        Some(ImportDescriptor {
            file_offset,
            fields,
            vas,
        })
    }

    /// pefile's bound on a descriptor's thunk tables. `next` is the RVA after the descriptor.
    fn table_max_length(&self, tables: &ImportTables, next: i64, file_offset: i64) -> i64 {
        let (int, iat) = (tables.lookup, tables.addresses);
        if next > int || next > iat {
            (next - int).max(next - iat)
        } else {
            self.file_size as i64 - file_offset
        }
    }

    fn dll_name(&self, data: &[u8], rva: i64) -> Vec<u8> {
        let name = self.string_at_rva(data, rva, MAX_NAME_LENGTH);
        if is_valid_dos_filename(name) {
            name.to_vec()
        } else {
            b"*invalid*".to_vec()
        }
    }

    /// pefile's `parse_import_directory` and `parse_delay_import_directory`.
    fn import_directory(
        &self,
        data: &[u8],
        kind: &DirectoryKind,
        symbols_read: &mut u32,
    ) -> Vec<ImportDll> {
        let Some(directory) = self.headers.optional_header.data_directory.get(kind.index) else {
            return Vec::new();
        };
        let mut rva = directory.virtual_address as i64;
        let mut dlls = Vec::new();
        let mut empty_descriptors = 0;
        // A descriptor either has symbols, which count towards MAX_IMPORT_SYMBOLS, or is one of
        // the few empty ones allowed, so the walk ends even where sections repeat the same bytes.
        while rva != 0 {
            let Some(descriptor) = self.descriptor_at(data, rva, kind) else {
                break;
            };
            let field = |i: usize| i64::from(descriptor.fields[i]);
            let mut tables = ImportTables {
                delay: kind.delay,
                vas: descriptor.vas,
                descriptor: rva,
                lookup: field(kind.int),
                addresses: field(kind.iat),
                lookup_len: 0,
                addresses_len: 0,
            };
            rva += kind.descriptor_size;
            let max_length = self.table_max_length(&tables, rva, descriptor.file_offset);
            // pefile reads the tables before it checks the error count.
            let symbols = self
                .import_symbols(data, &mut tables, max_length, symbols_read)
                .unwrap_or_default();
            if empty_descriptors > MAX_EMPTY_DESCRIPTORS {
                break;
            }
            if symbols.is_empty() {
                empty_descriptors += 1;
                continue;
            }
            if kind.drops_descriptor_over_cap && *symbols_read > MAX_IMPORT_SYMBOLS {
                break;
            }
            let dll = self.dll_name(data, field(kind.name));
            if !dll.is_empty() {
                dlls.push(ImportDll {
                    dll,
                    tables,
                    imports: symbols,
                });
            }
        }
        dlls
    }
}

#[cfg(test)]
mod tests {
    use crate::{ImportDll, parse};

    /// Each DLL's name and its symbols, as names or ordinals.
    fn listing(dlls: &[ImportDll]) -> Vec<(String, Vec<String>)> {
        dlls.iter()
            .map(|dll| {
                let symbols = dll.imports.iter().map(|symbol| match &symbol.name {
                    Some(name) => String::from_utf8_lossy(name).into_owned(),
                    None => format!("#{}", symbol.ordinal.unwrap_or_default()),
                });
                (
                    String::from_utf8_lossy(&dll.dll).into_owned(),
                    symbols.collect(),
                )
            })
            .collect()
    }

    /// pefile's listing of `data`, the same for imports and delay imports.
    fn assert_both_kinds(data: &[u8], expected: &[(&str, &[&str])]) {
        let pe = parse(data).unwrap();
        let expected: Vec<(String, Vec<String>)> = expected
            .iter()
            .map(|(dll, symbols)| {
                (
                    dll.to_string(),
                    symbols.iter().map(|s| s.to_string()).collect(),
                )
            })
            .collect();
        assert_eq!(listing(&pe.imports), expected, "imports");
        assert_eq!(listing(&pe.delay_imports), expected, "delay imports");
    }

    #[test]
    fn tables_repeating_one_address_15_times_are_dropped() {
        let data = include_bytes!("../../tests/fixtures/crafted/repeated_thunks.dll");
        // repeated.dll has 16 copies of one name, 15 repeats; kept.dll's 15 copies are 14.
        assert_both_kinds(
            data,
            &[("kept.dll", &["Kept"; 15]), ("ntdll.dll", &["RtlFreeHeap"])],
        );
    }

    #[test]
    fn tables_spreading_over_128_mib_are_dropped() {
        let data = include_bytes!("../../tests/fixtures/crafted/spread_thunks.dll");
        // spread.dll's two readable names lie 144 MiB apart. fallback.dll's lookup table
        // spreads above 4 GiB, so the address table is read instead. split.dll (4 GiB apart,
        // in different halves) and edge.dll (exactly 128 MiB) keep their lookup tables, whose
        // unreadable names drop them; falling back would have listed Near.
        assert_both_kinds(
            data,
            &[("fallback.dll", &["Near"]), ("ntdll.dll", &["RtlFreeHeap"])],
        );
    }

    #[test]
    fn a_thunk_pointing_into_its_own_table_ends_it() {
        let data = include_bytes!("../../tests/fixtures/crafted/overlapping_thunks.dll");
        assert_both_kinds(
            data,
            &[
                ("overlap.dll", &["Before"]),
                ("ntdll.dll", &["RtlFreeHeap"]),
            ],
        );
    }

    #[test]
    fn ordinals_past_16_bits_drop_the_table() {
        let data = include_bytes!("../../tests/fixtures/crafted/invalid_ordinals.dll");
        // Ordinal 0 is skipped, and bit 31 under the 64-bit flag is masked off.
        assert_both_kinds(
            data,
            &[
                ("fallback.dll", &["#3"]),
                ("odd.dll", &["#5", "#7"]),
                ("ntdll.dll", &["RtlFreeHeap"]),
            ],
        );
    }

    #[test]
    fn normalize_va_leaves_small_values_below_a_huge_image_base() {
        // ImageBase 0xFFFFFFFFFFFFF000 is negative as an i64.
        let pe = crate::parse(include_bytes!(
            "../../tests/fixtures/crafted/top_image_base.dll"
        ))
        .unwrap();
        assert_eq!(pe.normalize_va(0x1000), 0x1000);
        assert_eq!(pe.normalize_va(0xFFFF_FFFF_FFFF_F010), 0x10);
    }
}
