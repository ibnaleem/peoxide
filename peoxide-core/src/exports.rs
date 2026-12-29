//! The export directory. Follows pefile's `parse_export_directory`, except that it does not
//! stop at 8,192 symbols or at 120 ordinals of one function, which real DLLs exceed, and does
//! not cut names at 512 bytes.

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Arguments, Display, Formatter, Write};
use std::ops::Range;

use goblin::pe::export::ExportDirectoryTable;

use crate::address::until_nul;
use crate::layout::EXPORT_DIRECTORY;
use crate::warnings::{Warn, warn_of_short_structure, warn_of_unmapped_rva};
use crate::{DataDirectory, Pe, clamp};

const DIRECTORY_SIZE: i64 = 40;
/// pefile's `MAX_SYMBOL_NAME_LENGTH`. It checks, and keeps, no more of a name than this.
const MAX_NAME_LENGTH: usize = 0x200;
/// pefile's `MAX_SYMBOL_EXPORT_COUNT`.
const MAX_SYMBOLS: usize = 0x2000;
/// Ordinals are 16-bit, so a valid table has no more functions than this.
const MAX_ORDINALS: usize = 0x1_0000;
/// pefile's `MAX_STRING_LENGTH`, which bounds a forwarder and the module's name.
const MAX_STRING_LENGTH: usize = 0x10_0000;
/// pefile's `max_repeated_symbol`.
const MAX_REPEATED_ORDINALS: u32 = 120;
/// pefile takes a table that lists one (name, address) pair more often than this as corrupt.
const MAX_REPEATED_NAMES: u32 = 10;
/// pefile stops at this many names whose RVA is outside the file.
const MAX_UNMAPPED_NAMES: u32 = 5;
/// pefile drops the directory at this many functions past the end of the table's data.
const MAX_MISSING_FUNCTIONS: u32 = 10;

pub struct ExportDirectory {
    pub file_offset: i64,
    pub table: ExportDirectoryTable,
    /// Named exports in name-table order, then ordinal-only exports.
    pub symbols: Vec<ExportSymbol>,
}

pub struct ExportSymbol {
    pub name: Option<Box<[u8]>>,
    /// The symbol's place in the name table, where `Pe::export_offsets` finds the rest. `None`
    /// for an export by ordinal only.
    pub name_index: Option<u32>,
    /// OrdinalBase + index, which pefile does not wrap at 2**32.
    pub ordinal: u64,
    /// RVA of the exported code/data, or of the forwarder string. `None` where the directory
    /// counts a few more functions than its table has data for.
    pub address: Option<u32>,
    pub forwarder: Option<Box<[u8]>>,
}

/// Where the parts of a named export are in the file.
pub struct ExportOffsets {
    /// Its entry in the ordinal table.
    pub ordinal: i64,
    /// Its entry in the function table.
    pub address: i64,
    pub name: i64,
    pub forwarder: Option<i64>,
}

/// The bytes pefile's `is_valid_function_name(name, relax_allowed_characters=True)` allows:
/// printable ASCII except space, `;` and `=`.
const NAME_BYTES: [bool; 256] = {
    let mut allowed = [false; 256];
    let mut byte = b'!';
    while byte <= b'~' {
        allowed[byte as usize] = byte != b';' && byte != b'=';
        byte += 1;
    }
    allowed
};

/// The little-endian integer at `index` in a table of `N`-byte entries.
fn entry<const N: usize>(table: &[u8], index: usize) -> Option<[u8; N]> {
    let start = index.checked_mul(N)?;
    table.get(start..start.checked_add(N)?)?.try_into().ok()
}

fn dword(table: &[u8], index: usize) -> Option<u32> {
    entry(table, index).map(u32::from_le_bytes)
}

/// Reads names and forwarders, bounding the bytes read in all. Strings in a valid file do not
/// overlap, so together they fit in its length. Crafted entries can all point into one string.
struct Strings<'a> {
    pe: &'a Pe,
    data: &'a [u8],
    /// Bytes left for the first `MAX_NAME_LENGTH` of each string.
    heads: usize,
    /// Bytes left for what follows them. Once spent, strings are cut there, as pefile cuts names.
    tails: usize,
    /// The entries have read too much, so the exports found are not all that pefile finds.
    spent: bool,
}

impl<'a> Strings<'a> {
    fn new(pe: &'a Pe, data: &'a [u8]) -> Self {
        Self {
            pe,
            data,
            heads: data.len().saturating_add(MAX_SYMBOLS * MAX_NAME_LENGTH),
            tails: data.len(),
            spent: false,
        }
    }

    /// The export name at `rva`, or `None` at one pefile refuses. Every export gets here, so one
    /// pass finds both the NUL and a bad byte.
    fn name(&mut self, rva: u32) -> Result<Option<&'a [u8]>, OutOfBudget> {
        let bytes = self.window(rva, usize::MAX);
        let is_other = |&b: &u8| !NAME_BYTES[usize::from(b)];
        let mut end = bytes.iter().position(is_other).unwrap_or(bytes.len());
        if bytes.get(end).is_some_and(|&b| b != 0) {
            if end < MAX_NAME_LENGTH {
                return Ok(None);
            }
            end += until_nul(&bytes[end..]).len();
        }
        self.charge(&bytes[..end]).map(Some)
    }

    fn forwarder(&mut self, rva: u32) -> Result<&'a [u8], OutOfBudget> {
        self.charge(until_nul(self.window(rva, MAX_STRING_LENGTH)))
    }

    /// The longest string that may be read at `rva`, with whatever follows it.
    fn window(&self, rva: u32, max_length: usize) -> &'a [u8] {
        let max_length = max_length.min(MAX_NAME_LENGTH.saturating_add(self.tails));
        let max_length = i64::try_from(max_length).unwrap_or(i64::MAX);
        self.pe.string_window(self.data, rva.into(), max_length)
    }

    fn charge(&mut self, text: &'a [u8]) -> Result<&'a [u8], OutOfBudget> {
        let head = text.len().min(MAX_NAME_LENGTH);
        let Some(heads) = self.heads.checked_sub(head) else {
            self.spent = true;
            return Err(OutOfBudget);
        };
        self.heads = heads;
        self.tails -= text.len() - head;
        Ok(text)
    }
}

/// Finds a (name, address) pair listed too often. Hashing whole names would slow down every
/// file, so pairs first go into a small table of counters by a few of their bytes. Repeats of
/// a pair share a counter, so nothing is counted exactly until one passes the limit.
struct Repeats {
    counters: Vec<u8>,
    exact: HashMap<(Box<[u8]>, u32), u32>,
}

impl Repeats {
    fn new(entries: usize) -> Self {
        Self {
            counters: vec![0; 2 * entries.min(MAX_ORDINALS).next_power_of_two()],
            exact: HashMap::new(),
        }
    }

    /// Whether the pair has now been listed too often. `named` holds the pairs before it.
    fn passes_limit(&mut self, name: &[u8], address: u32, named: &[ExportSymbol]) -> bool {
        if self.exact.is_empty() {
            let byte = |i: usize| u64::from(name.get(i).copied().unwrap_or(0));
            let length = name.len();
            let key = u64::from(address)
                ^ ((length as u64) << 32)
                ^ (byte(length / 2) << 48)
                ^ (byte(length.wrapping_sub(1)) << 56);
            // Fibonacci hashing: the product's high bits depend on every bit of the key.
            let slot = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 47) as usize;
            let mask = self.counters.len() - 1;
            let counter = &mut self.counters[slot & mask];
            *counter += 1;
            if u32::from(*counter) <= MAX_REPEATED_NAMES {
                return false;
            }
            for symbol in named {
                if let (Some(name), Some(address)) = (&symbol.name, symbol.address) {
                    *self.exact.entry((name.clone(), address)).or_default() += 1;
                }
            }
        }
        let count = self.exact.entry((name.into(), address)).or_default();
        *count += 1;
        *count > MAX_REPEATED_NAMES
    }
}

/// How many of these named exports pefile keeps. It stops at 8,192 different ones, and counts
/// long names that it cuts to the same text as one name.
fn pefile_keeps<'a>(named: impl Iterator<Item = (&'a [u8], u32)>) -> usize {
    let mut counts = HashMap::new();
    named
        .take_while(|(name, address)| {
            let count = counts.entry((cut_name(name), *address)).or_insert(0);
            *count += 1;
            *count <= MAX_REPEATED_NAMES && counts.len() <= MAX_SYMBOLS
        })
        .count()
}

fn cut_name(name: &[u8]) -> &[u8] {
    &name[..name.len().min(MAX_NAME_LENGTH)]
}

/// Whether pefile would have stopped within the exports without a name, at 120 of one address or
/// at 8,192 addresses. It then keeps what it has and never sees the entries after them.
fn passes_ordinal_limits(mut addresses: impl Iterator<Item = Option<u32>>) -> bool {
    let mut counts = HashMap::new();
    addresses.any(|address| {
        let count = counts.entry(address).or_insert(0);
        *count += 1;
        *count > MAX_REPEATED_ORDINALS || counts.len() > MAX_SYMBOLS
    })
}

/// A valid export name as Python's `repr` of its bytes.
struct NameRepr<'a>(&'a [u8]);

impl Display for NameRepr<'_> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let quote = match self.0.contains(&b'\'') && !self.0.contains(&b'"') {
            true => '"',
            false => '\'',
        };
        write!(f, "b{quote}")?;
        for char in self.0.iter().copied().map(char::from) {
            if char == quote || char == '\\' {
                f.write_char('\\')?;
            }
            f.write_char(char)?;
        }
        f.write_char(quote)
    }
}

/// The directory's three tables, as far as they can be read, and the exports found in them.
struct Walk<'a> {
    pe: &'a Pe,
    file_offset: i64,
    directory: ExportDirectoryTable,
    /// A function inside the directory is the RVA of a forwarder string.
    forwarders: Range<u64>,
    names: &'a [u8],
    ordinals: &'a [u8],
    functions: &'a [u8],
    strings: Strings<'a>,
    symbols: Vec<ExportSymbol>,
}

/// The entries have read more bytes than any valid directory holds, so the walk stops.
struct OutOfBudget;

impl<'a> Walk<'a> {
    /// `None` where the directory or one of its tables is outside the file.
    fn new(pe: &'a Pe, data: &'a [u8], table: DataDirectory, warn: &mut Warn) -> Option<Self> {
        let bytes_at = |rva: u32, length: i64| {
            let range = pe.data_range(rva.into(), Some(length))?;
            data.get(range)
        };
        let mut warn_of_unreadable = || {
            warn(format_args!(
                "Error parsing export directory at RVA: {:#x}",
                table.virtual_address
            ));
        };
        let found = pe
            .offset_from_rva(table.virtual_address.into())
            .zip(bytes_at(table.virtual_address, DIRECTORY_SIZE));
        let Some((file_offset, header)) = found else {
            warn_of_unreadable();
            return None;
        };
        let Ok(directory) = ExportDirectoryTable::parse(header, 0) else {
            warn_of_short_structure(&EXPORT_DIRECTORY, file_offset, warn);
            return None;
        };
        let name_bytes = 4 * i64::from(directory.number_of_name_pointers);
        let function_bytes = 4 * i64::from(directory.address_table_entries);
        let start = u64::from(table.virtual_address);
        let tables = (
            bytes_at(directory.name_pointer_rva, name_bytes),
            bytes_at(directory.ordinal_table_rva, name_bytes),
            bytes_at(directory.export_address_table_rva, function_bytes),
        );
        let (Some(names), Some(ordinals), Some(functions)) = tables else {
            warn_of_unreadable();
            return None;
        };
        let (entries, _) = functions.as_chunks::<4>();
        let exported = entries.iter().filter(|rva| **rva != [0; 4]).count();
        Some(Self {
            pe,
            file_offset,
            forwarders: start..start + u64::from(table.size),
            names,
            ordinals,
            functions,
            directory,
            strings: Strings::new(pe, data),
            symbols: Vec::with_capacity(exported.min(MAX_ORDINALS)),
        })
    }

    fn is_forwarder(&self, address: u32) -> bool {
        self.forwarders.contains(&u64::from(address))
    }

    fn forwarder(&mut self, address: u32) -> Result<Option<&'a [u8]>, OutOfBudget> {
        if !self.is_forwarder(address) {
            return Ok(None);
        }
        self.strings.forwarder(address).map(Some)
    }

    /// The exports `named` has found, all of which have a name and an address.
    fn named_so_far(&self) -> impl Iterator<Item = (&[u8], u32)> {
        let symbols = self.symbols.iter();
        symbols.filter_map(|symbol| symbol.name.as_deref().zip(symbol.address))
    }

    /// Whether pefile reads up to where the name table goes wrong, and so warns of it. It does not
    /// if it has stopped at one of its limits before. `next` is the export `named` is about to add.
    fn pefile_gets_here(&self, next: Option<(&[u8], u32)>) -> bool {
        let named = self.named_so_far().chain(next);
        pefile_keeps(named) == self.symbols.len() + usize::from(next.is_some())
    }

    /// Whether pefile would have stopped within the functions found without a name, which are the
    /// symbols from `first` on. Where it stopped within the named exports, it takes the functions
    /// it did not get to as ones without a name.
    fn passes_ordinal_limits(&self, first: usize) -> bool {
        let (named, ordinal_only) = self.symbols.split_at(first);
        let (kept, rest) = named.split_at(pefile_keeps(self.named_so_far()));
        let mut kept: HashSet<_> = kept.iter().map(|symbol| symbol.ordinal).collect();
        let more = rest.iter().filter(|symbol| kept.insert(symbol.ordinal));
        passes_ordinal_limits(more.chain(ordinal_only).map(|symbol| symbol.address))
    }

    fn push(
        &mut self,
        name: Option<(usize, &[u8])>,
        index: usize,
        address: Option<u32>,
        forwarder: Option<&[u8]>,
    ) {
        self.symbols.push(ExportSymbol {
            name: name.map(|(_, name)| name.into()),
            name_index: name.map(|(i, _)| i as u32),
            ordinal: u64::from(self.directory.ordinal_base).saturating_add(index as u64),
            address,
            forwarder: forwarder.map(Into::into),
        });
    }

    /// Adds the exports in the name table, up to the first bad name. Returns which functions
    /// they are, or `None` where pefile drops the whole directory.
    fn named(&mut self, warn: &mut impl FnMut(Arguments)) -> Option<Vec<bool>> {
        let pe = self.pe;
        let mut named = vec![false; self.functions.len() / 4];
        let mut unmapped_names = 0;
        let names_rva = self.directory.name_pointer_rva;
        let ordinals_rva = i64::from(self.directory.ordinal_table_rva);
        let functions_rva = i64::from(self.directory.export_address_table_rva);
        let count = pe.export_entries(names_rva, self.directory.number_of_name_pointers);
        let mut repeats = Repeats::new(count);
        let mut is_damaged = false;
        for i in 0..count {
            let index = usize::from(entry(self.ordinals, i).map(u16::from_le_bytes)?);
            if 4 * index >= self.functions.len() {
                return None;
            }
            let Some(address) = dword(self.functions, index).filter(|&rva| rva != 0) else {
                continue;
            };
            if self.is_forwarder(address) && !pe.is_mapped(address.into()) {
                continue;
            }
            let Some(name_rva) = dword(self.names, i) else {
                is_damaged = true;
                break;
            };
            let Ok(name) = self.strings.name(name_rva) else {
                break;
            };
            let Some(name) = name else {
                is_damaged = true;
                break;
            };
            if !pe.is_mapped(name_rva.into()) {
                unmapped_names += 1;
                if unmapped_names == MAX_UNMAPPED_NAMES {
                    is_damaged = true;
                    break;
                }
                continue;
            }
            if repeats.passes_limit(name, address, &self.symbols) {
                if self.pefile_gets_here(None) {
                    warn(format_args!(
                        "Export directory contains more than {MAX_REPEATED_NAMES} repeated \
                         entries ({}, {address:#x}). Assuming corrupt.",
                        NameRepr(cut_name(name))
                    ));
                }
                break;
            }
            // pefile reports both entries' file offsets, and fails where one has none.
            let entries = [
                ordinals_rva + 2 * i as i64,
                functions_rva + 4 * index as i64,
            ];
            if let Some(&rva) = entries.iter().find(|&&rva| !pe.is_mapped(rva)) {
                if self.pefile_gets_here(Some((name, address))) {
                    warn_of_unmapped_rva("EXPORT", rva, warn);
                }
                return None;
            }
            // Read only now: a function whose name is refused is read again by `ordinal_only`.
            let Ok(forwarder) = self.forwarder(address) else {
                break;
            };
            named[index] = true;
            self.push(Some((i, name)), index, Some(address), forwarder);
        }
        if is_damaged && self.pefile_gets_here(None) {
            warn(format_args!(
                "RVA AddressOfNames in the export directory points to an invalid address: \
                 {names_rva:x}"
            ));
        }
        Some(named)
    }

    /// Adds the functions `named` leaves out. `None` where pefile drops the whole directory.
    fn ordinal_only(&mut self, named: &[bool], warn: &mut impl FnMut(Arguments)) -> Option<()> {
        let first = self.symbols.len();
        let mut missing_functions = 0;
        let functions_rva = self.directory.export_address_table_rva;
        let count = self.directory.address_table_entries;
        for index in 0..self.pe.export_entries(functions_rva, count) {
            if named.get(index) == Some(&true) {
                continue;
            }
            let address = dword(self.functions, index);
            if address == Some(0) {
                continue;
            }
            if address.is_none() {
                missing_functions += 1;
                if missing_functions == MAX_MISSING_FUNCTIONS {
                    if !self.passes_ordinal_limits(first) {
                        if !self.strings.spent {
                            warn(format_args!(
                                "RVA AddressOfFunctions in the export directory points to an \
                                 invalid address: {functions_rva:x}"
                            ));
                        }
                        return None;
                    }
                    self.symbols.retain(|symbol| symbol.address.is_some());
                    break;
                }
            }
            let Ok(forwarder) = address.map_or(Ok(None), |address| self.forwarder(address)) else {
                break;
            };
            self.push(None, index, address, forwarder);
        }
        Some(())
    }
}

impl Pe {
    /// `None` where pefile leaves `DIRECTORY_ENTRY_EXPORT` undefined.
    pub(crate) fn parse_exports(
        &self,
        data: &[u8],
        warn: &mut impl FnMut(Arguments),
    ) -> Option<ExportDirectory> {
        // pefile looks for the import directory first, and for no other when that is missing.
        let [table, _, ..] = self.headers.optional_header.data_directory[..] else {
            return None;
        };
        if table.virtual_address == 0 {
            return None;
        }
        let mut walk = Walk::new(self, data, table, warn)?;
        let named = walk.named(warn)?;
        walk.ordinal_only(&named, warn)?;
        if walk.symbols.is_empty() && walk.directory == ExportDirectoryTable::default() {
            return None;
        }
        Some(ExportDirectory {
            file_offset: walk.file_offset,
            table: walk.directory,
            symbols: walk.symbols,
        })
    }

    /// The module's own name, which is not checked: an RVA outside the file reads as empty.
    pub fn export_module_name<'a>(&self, data: &'a [u8], directory: &ExportDirectory) -> &'a [u8] {
        let rva = directory.table.name_rva.into();
        self.string_at_rva(data, rva, MAX_STRING_LENGTH as i64)
    }

    /// `None` for an export by ordinal only, where pefile leaves the offsets undefined.
    pub fn export_offsets(
        &self,
        data: &[u8],
        directory: &ExportDirectory,
        symbol: &ExportSymbol,
    ) -> Option<ExportOffsets> {
        let name_index = symbol.name_index?;
        let table = &directory.table;
        // The table is read in one piece, as `Walk` reads it: an RVA inside it can be mapped to
        // another part of the file.
        let names_size = 4 * i64::from(table.number_of_name_pointers);
        let names = data.get(self.data_range(table.name_pointer_rva.into(), Some(names_size))?)?;
        let name_rva = dword(names, name_index as usize)?;
        let function = symbol.ordinal as i64 - i64::from(table.ordinal_base);
        let ordinal_rva = i64::from(table.ordinal_table_rva) + 2 * i64::from(name_index);
        let address_rva = i64::from(table.export_address_table_rva) + 4 * function;
        let forwarder_rva = symbol.forwarder.as_ref().and(symbol.address);
        Some(ExportOffsets {
            ordinal: self.offset_from_rva(ordinal_rva)?,
            address: self.offset_from_rva(address_rva)?,
            name: self.offset_from_rva(name_rva.into())?,
            forwarder: forwarder_rva.and_then(|rva| self.offset_from_rva(rva.into())),
        })
    }

    /// Whether `offset_from_rva(rva)` finds an offset, without searching the sections when any
    /// answer they give would do.
    fn is_mapped(&self, rva: i64) -> bool {
        rva < self.file_size as i64 || self.section_by_rva(rva).is_some()
    }

    /// How many entries pefile reads from the 4-byte table at `rva`: `count`, or fewer where
    /// its section's data, or the file for a table outside every section, has room for fewer.
    fn export_entries(&self, rva: u32, count: u32) -> usize {
        let bytes = match self.section_by_rva(rva.into()) {
            None => self.file_size,
            Some(i) => {
                let section = &self.sections[i];
                let range = self.layouts[i].data_range(section, None, None, false);
                let length = clamp(range, self.file_size).len() as i64;
                let end = i64::from(section.virtual_address) + length;
                usize::try_from(end - i64::from(rva)).unwrap_or(0)
            }
        };
        (count as usize).min(bytes / 4)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_an_export_address_table_larger_than_the_file_to_its_section_end() {
        let data = include_bytes!("../../tests/fixtures/huge_export_count.dll");
        let pe = crate::parse(data).unwrap();
        let symbols = pe.exports.unwrap().symbols;
        let exports: Vec<_> = symbols.iter().map(|e| (e.ordinal, e.address)).collect();
        // pefile reports 18: the two real exports, then the nonzero dwords after the table.
        assert_eq!(exports.len(), 18);
        assert_eq!(exports[..2], [(1, Some(0x1000)), (2, Some(0x1004))]);
    }
}
