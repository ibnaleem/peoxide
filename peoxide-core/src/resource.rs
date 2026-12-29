//! The resource tree, following pefile's `parse_resources_directory`, with RT_STRING tables.
//! Version information is decoded in `version.rs`, as soon as its entry has been read.

use std::fmt::Arguments;

use crate::budget::ByteBudget;
use crate::layout::{
    Layout, RESOURCE_DATA_ENTRY, RESOURCE_DIRECTORY as DIRECTORY_LAYOUT, RESOURCE_DIRECTORY_ENTRY,
};
use crate::version::VERSION_BUDGET;
use crate::warnings::warn_of_short_structure;
use crate::{Pe, Version};

const RESOURCE_DIRECTORY: usize = 2;
const DIRECTORY_HEADER_SIZE: usize = 16;
const ENTRY_SIZE: usize = 8;
const DATA_ENTRY_SIZE: usize = 16;
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES_PER_DIRECTORY: usize = 4096;
const MAX_ENTRIES: usize = 0x8000;
/// UTF-16 name bytes one tree may read. Entries may share one long name, so without this a
/// small file can make gigabytes of names.
const MAX_NAME_BYTES: usize = 4 << 20;
const FIRST_STRING_READ: i64 = 256;
const RT_STRING: u32 = 6;
const RT_VERSION: u32 = 16;
const STRINGS_PER_BLOCK: i64 = 16;
const MAX_DECODE_ERRORS: usize = 3;

pub struct ResourceDirectory {
    pub characteristics: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub number_of_named_entries: u16,
    pub number_of_id_entries: u16,
    pub entries: Vec<ResourceEntry>,
    /// pefile's `strings`: set only on the per-block directories under RT_STRING, in
    /// insertion order, where a later language overwrites an earlier one's value.
    pub strings: Option<Vec<(i64, String)>>,
}

pub struct ResourceEntry {
    /// The raw `Name` field: an ID, or a string offset with the high bit set.
    pub name_field: u32,
    pub offset_to_data: u32,
    /// Set for named entries. The inner value is `None` where pefile leaves the string unread.
    pub name: Option<Option<Vec<u8>>>,
    pub child: ResourceChild,
}

pub enum ResourceChild {
    Directory(ResourceDirectory),
    Data(ResourceData),
}

pub struct ResourceData {
    pub offset_to_data: u32,
    pub size: u32,
    pub code_page: u32,
    pub reserved: u32,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// UTF-8 with lone surrogates written as `\udXXX`, as pefile's `backslashreplace_` does.
/// pefile decodes each UTF-16 unit on its own, so surrogate pairs are escaped too.
fn encode_units(units: impl Iterator<Item = u16>) -> Vec<u8> {
    let mut out = String::new();
    for unit in units {
        match char::from_u32(unit as u32) {
            Some(c) => out.push(c),
            None => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out.into_bytes()
}

fn insert(table: &mut Vec<(i64, String)>, key: i64, value: String) {
    match table.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => table.push((key, value)),
    }
}

/// pefile's `parse_strings`: length-prefixed UTF-16 strings, numbered from `counter`.
fn parse_strings(data: &[u8], mut counter: i64, table: &mut Vec<(i64, String)>) {
    let (mut i, mut errors) = (0, 0);
    while let Some(prefix) = data.get(i..i + 2) {
        let length = i16::from_le_bytes([prefix[0], prefix[1]]) as i64;
        i += 2;
        if length != 0 && (0..=data.len() as i64).contains(&(length * 2)) {
            let bytes = &data[i.min(data.len())..(i + length as usize * 2).min(data.len())];
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&u| u16::from_le_bytes(u))
                .collect();
            match String::from_utf16(&units) {
                Ok(s) if bytes.len().is_multiple_of(2) => insert(table, counter, s),
                _ => errors += 1,
            }
            if errors >= MAX_DECODE_ERRORS {
                break;
            }
            i += length as usize * 2;
        }
        counter += 1;
    }
}

/// Why a structure can't be read.
#[derive(PartialEq, Eq)]
enum Missing {
    /// Its RVA is in no section and past the end of the file.
    Unmapped,
    /// Only a part of it is there.
    Cut,
}

struct Walk<'a> {
    pe: &'a Pe,
    data: &'a [u8],
    base: i64,
    total_entries: usize,
    /// What pefile adds up to find resources that overlap: the size of each leaf and the units
    /// of each name.
    total_bytes: u64,
    overlap_reported: bool,
    /// `None` leaves the names and string tables undecoded. The warnings need only whether they
    /// can be read, and so have no limit on them.
    names: Option<ByteBudget>,
    version: Version,
    version_budget: ByteBudget,
}

impl<'a> Walk<'a> {
    fn read(&self, rva: i64, length: i64) -> Option<&'a [u8]> {
        self.data.get(self.pe.data_range(rva, Some(length))?)
    }

    fn structure<const SIZE: usize>(
        &self,
        layout: &Layout,
        rva: i64,
        warn: &mut impl FnMut(Arguments),
    ) -> Result<&'a [u8; SIZE], Missing> {
        let bytes = self.read(rva, SIZE as i64).ok_or(Missing::Unmapped)?;
        if let Some(whole) = bytes.first_chunk() {
            return Ok(whole);
        }
        let offset = self.pe.offset_from_rva(rva).ok_or(Missing::Unmapped)?;
        warn_of_short_structure(layout, offset, warn);
        Err(Missing::Cut)
    }

    fn word(&self, rva: i64) -> u16 {
        self.read(rva, 2)
            .and_then(|b| b.first_chunk().copied())
            .map_or(0, u16::from_le_bytes)
    }

    /// `None` where pefile can't read the name. Empty when names are left undecoded.
    fn name_at(&self, rva: i64, max_units: u16) -> Option<Vec<u8>> {
        let units = self.pe.utf16_units(self.data, rva, max_units.into())?;
        Some(match self.names {
            Some(_) => encode_units(units),
            None => Vec::new(),
        })
    }

    fn warn_of_overlap(&mut self, warn: &mut impl FnMut(Arguments)) {
        let file_size = self.data.len();
        if !self.overlap_reported && self.total_bytes > file_size as u64 {
            self.overlap_reported = true;
            warn(format_args!(
                "Resource size {:#x} exceeds file size {file_size:#x}, overlapping resources found.",
                self.total_bytes
            ));
        }
    }

    /// Decodes every string block under an RT_STRING type directory.
    fn attach_strings(
        &self,
        string_type: &mut ResourceDirectory,
        warn: &mut impl FnMut(Arguments),
    ) {
        for block in &mut string_type.entries {
            let block_id = (block.name.is_none()).then_some(block.name_field);
            let ResourceChild::Directory(languages) = &mut block.child else {
                continue;
            };
            let mut table = Vec::new();
            for language in &languages.entries {
                let (ResourceChild::Data(leaf), Some(id)) = (&language.child, block_id) else {
                    continue;
                };
                let Some(bytes) = self.read(leaf.offset_to_data as i64, leaf.size as i64) else {
                    warn(format_args!(
                        "Error parsing resource of type RT_STRING at RVA {:#x} with size {}",
                        leaf.offset_to_data, leaf.size
                    ));
                    continue;
                };
                if self.names.is_some() {
                    parse_strings(bytes, (id as i64 - 1) * STRINGS_PER_BLOCK, &mut table);
                }
            }
            languages.strings = Some(table);
        }
    }

    /// pefile parses version information for every top-level entry whose ID (the low 16
    /// bits of `Name`, even for a named entry) is RT_VERSION.
    fn read_version(&mut self, entry: &ResourceEntry, warn: &mut impl FnMut(Arguments)) {
        if entry.name_field & 0xFFFF != RT_VERSION {
            return;
        }
        let ResourceChild::Directory(names) = &entry.child else {
            return;
        };
        let Some(ResourceChild::Directory(languages)) = names.entries.first().map(|e| &e.child)
        else {
            return;
        };
        for language in &languages.entries {
            if let ResourceChild::Data(leaf) = &language.child {
                let (budget, out) = (&self.version_budget, &mut self.version);
                self.pe
                    .version_information(self.data, leaf, budget, out, warn);
            }
        }
    }

    /// What an entry points at. `None` ends the entry's directory.
    fn child(
        &mut self,
        offset_to_data: u32,
        level: usize,
        parents: &mut Vec<i64>,
        warn: &mut impl FnMut(Arguments),
    ) -> Option<ResourceChild> {
        let target = self.base + (offset_to_data & 0x7FFF_FFFF) as i64;
        if offset_to_data & 0x8000_0000 != 0 {
            if parents.contains(&target) {
                return None;
            }
            parents.push(target);
            let child = self.directory(target, level + 1, parents, warn);
            parents.pop();
            return child.map(ResourceChild::Directory);
        }
        let raw = match self.structure::<DATA_ENTRY_SIZE>(&RESOURCE_DATA_ENTRY, target, warn) {
            Ok(raw) => raw,
            Err(missing) => {
                if missing == Missing::Unmapped {
                    warn(format_args!(
                        "Error parsing a resource directory data entry, \
                         the RVA is invalid: {target:#x}"
                    ));
                }
                return None;
            }
        };
        let leaf = ResourceData {
            offset_to_data: u32_at(raw, 0),
            size: u32_at(raw, 4),
            code_page: u32_at(raw, 8),
            reserved: u32_at(raw, 12),
        };
        self.total_bytes += u64::from(leaf.size);
        Some(ResourceChild::Data(leaf))
    }

    fn directory(
        &mut self,
        rva: i64,
        level: usize,
        parents: &mut Vec<i64>,
        warn: &mut impl FnMut(Arguments),
    ) -> Option<ResourceDirectory> {
        if level > MAX_DEPTH {
            warn(format_args!(
                "Error parsing the resources directory. \
                 Excessively nested table depth {level} (>{MAX_DEPTH})"
            ));
            return None;
        }
        let header = match self.structure::<DIRECTORY_HEADER_SIZE>(&DIRECTORY_LAYOUT, rva, warn) {
            Ok(header) => header,
            Err(missing) => {
                let failed = match missing {
                    Missing::Unmapped => "read",
                    Missing::Cut => "parse",
                };
                warn(format_args!(
                    "Invalid resources directory. Can't {failed} directory data at RVA: {rva:#x}"
                ));
                return None;
            }
        };
        let mut directory = ResourceDirectory {
            characteristics: u32_at(header, 0),
            time_date_stamp: u32_at(header, 4),
            major_version: u16_at(header, 8),
            minor_version: u16_at(header, 10),
            number_of_named_entries: u16_at(header, 12),
            number_of_id_entries: u16_at(header, 14),
            entries: Vec::new(),
            strings: None,
        };
        let count =
            directory.number_of_named_entries as usize + directory.number_of_id_entries as usize;
        if count > MAX_ENTRIES_PER_DIRECTORY {
            warn(format_args!(
                "Error parsing the resources directory. \
                 The directory contains {count} entries (>{MAX_ENTRIES_PER_DIRECTORY})"
            ));
            return None;
        }
        self.total_entries += count;
        if self.total_entries > MAX_ENTRIES {
            warn(format_args!(
                "Error parsing the resources directory. \
                 The file contains at least {} entries (>{MAX_ENTRIES})",
                self.total_entries
            ));
            return None;
        }
        let mut last_name: Option<(i64, i64, usize)> = None;
        // pefile reads the names when it is through with the entries, so it warns of them last.
        let mut unreadable_names = Vec::new();
        for i in 0..count {
            self.warn_of_overlap(warn);
            let entry_rva = rva + (DIRECTORY_HEADER_SIZE + i * ENTRY_SIZE) as i64;
            let Ok(raw) = self.structure::<ENTRY_SIZE>(&RESOURCE_DIRECTORY_ENTRY, entry_rva, warn)
            else {
                warn(format_args!(
                    "Error parsing the resources directory, \
                     Entry {i} is invalid, RVA = {entry_rva:#x}. "
                ));
                break;
            };
            let (name_field, offset_to_data) = (u32_at(raw, 0), u32_at(raw, 4));
            let mut name = None;
            if name_field & 0x8000_0000 != 0 {
                let start = self.base + (name_field & 0x7FFF_FFFF) as i64;
                let length = self.word(start);
                self.total_bytes += u64::from(length);
                if let Some((begin, end, index)) = last_name
                    && begin < start
                    && end >= start
                {
                    if let Some(previous) = directory.entries.get_mut(index) {
                        previous.name = Some(None);
                    }
                    // pefile no longer reads the previous name, so it can't fail to.
                    unreadable_names.pop_if(|name_rva| *name_rva == begin + 2);
                    warn(format_args!(
                        "Error parsing the resources directory, attempting to read entry name. \
                         Entry names overlap {start:#x}"
                    ));
                    break;
                }
                let names = self.names.as_ref();
                if names.is_some_and(|names| !names.take(2 * length as usize)) {
                    break;
                }
                last_name = Some((start, start + length as i64, directory.entries.len()));
                let string = self.name_at(start + 2, length);
                if string.is_none() {
                    unreadable_names.push(start + 2);
                }
                name = Some(string);
            }
            let Some(mut child) = self.child(offset_to_data, level, parents, warn) else {
                break;
            };
            if name_field == RT_STRING
                && let ResourceChild::Directory(string_type) = &mut child
            {
                self.attach_strings(string_type, warn);
            }
            let entry = ResourceEntry {
                name_field,
                offset_to_data,
                name,
                child,
            };
            if level == 0 {
                self.read_version(&entry, warn);
            }
            directory.entries.push(entry);
        }
        for name_rva in unreadable_names {
            warn(format_args!(
                "Failed rendering pascal string, attempting to read from RVA {name_rva:#x}"
            ));
        }
        Some(directory)
    }
}

impl Pe {
    /// pefile's `get_string_u_at_rva`: up to `max_units` UTF-16 units, stopping at a NUL unit.
    /// `None` where pefile raises, and for a negative `max_units`, on which pefile never returns.
    pub fn utf16_string_at(&self, data: &[u8], rva: i64, max_units: i64) -> Option<Vec<u8>> {
        self.utf16_units(data, rva, max_units).map(encode_units)
    }

    /// The UTF-16 units `utf16_string_at` encodes, for callers that pick their own encoding.
    pub fn utf16_units_at(&self, data: &[u8], rva: i64, max_units: i64) -> Option<Vec<u16>> {
        self.utf16_units(data, rva, max_units)
            .map(Iterator::collect)
    }

    /// Finds the string without going through it, so that asking only whether it can be read
    /// takes the same time for any length.
    fn utf16_units<'a>(
        &self,
        data: &'a [u8],
        rva: i64,
        max_units: i64,
    ) -> Option<impl Iterator<Item = u16> + use<'a>> {
        let read = |rva: i64, length: i64| {
            let bytes = data.get(self.data_range(rva, Some(length))?)?;
            Some(bytes.as_chunks::<2>().0)
        };
        if max_units < 0 {
            return None;
        }
        let max = max_units.saturating_mul(2);
        let (mut first, mut rest): (&[[u8; 2]], &[[u8; 2]]) = (&[], &[]);
        if max > 0 {
            first = read(rva, max.min(FIRST_STRING_READ))?;
        }
        let filled = 2 * first.len() as i64 == FIRST_STRING_READ && max > FIRST_STRING_READ;
        if filled && !first.contains(&[0, 0]) {
            rest = read(rva + FIRST_STRING_READ, max - FIRST_STRING_READ)?;
        }
        let units = first.iter().chain(rest).map(|&u| u16::from_le_bytes(u));
        Some(units.take_while(|&u| u != 0))
    }

    /// pefile's `get_resources_strings`: every RT_STRING table's values, in tree order.
    pub fn resource_strings(&self) -> Vec<&str> {
        fn directories(child: &ResourceChild) -> Option<&ResourceDirectory> {
            match child {
                ResourceChild::Directory(directory) => Some(directory),
                ResourceChild::Data(_) => None,
            }
        }
        let Some(root) = &self.resources else {
            return Vec::new();
        };
        root.entries
            .iter()
            .filter_map(|kind| directories(&kind.child))
            .flat_map(|kind| &kind.entries)
            .filter_map(|id| directories(&id.child))
            .flat_map(|id| id.strings.iter().flatten())
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// The resource tree, and the version information in it.
    pub(crate) fn parse_resources(&self, data: &[u8]) -> (Option<ResourceDirectory>, Version) {
        let names = ByteBudget::new(MAX_NAME_BYTES);
        self.walk_resources(data, Some(names), &mut |_| {})
    }

    pub(crate) fn warn_of_resources(&self, data: &[u8], warn: &mut impl FnMut(Arguments)) {
        self.walk_resources(data, None, warn);
    }

    fn walk_resources(
        &self,
        data: &[u8],
        names: Option<ByteBudget>,
        warn: &mut impl FnMut(Arguments),
    ) -> (Option<ResourceDirectory>, Version) {
        let directories = &self.headers.optional_header.data_directory;
        let base = match directories.get(RESOURCE_DIRECTORY) {
            Some(directory) if directory.virtual_address != 0 => directory.virtual_address as i64,
            _ => return (None, Version::default()),
        };
        let mut walk = Walk {
            pe: self,
            data,
            base,
            total_entries: 0,
            total_bytes: 0,
            overlap_reported: false,
            names,
            version: Version::default(),
            version_budget: ByteBudget::new(VERSION_BUDGET),
        };
        let root = walk.directory(base, 0, &mut vec![base], warn);
        (root, walk.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_sharing_one_string_stay_within_the_name_budget() {
        // 40 entries name the same 65,535-unit string: 5 MiB of UTF-16 if all were read.
        let data = include_bytes!("../../tests/fixtures/crafted/shared_resource_names.dll");
        let root = crate::parse(data).unwrap().resources.unwrap();
        let names: Vec<_> = root
            .entries
            .iter()
            .filter_map(|e| e.name.clone()?)
            .collect();
        assert_eq!(names[0], vec![b'A'; 0xFFFF], "a long name is kept whole");
        assert!(names.len() < 40, "all {} names kept", names.len());
        let read = 2 * names.iter().map(Vec::len).sum::<usize>();
        assert!(read <= MAX_NAME_BYTES, "{read} name bytes read");
    }
}
