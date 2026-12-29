//! Version information (RT_VERSION), following pefile's `parse_version_information`.
//!
//! Offsets are relative to the resource's data and aligned with pefile's `dword_align`,
//! including its 32-bit mask. Where an offset wraps past 4 GiB, pefile's loops can spin
//! forever; each walk here stops instead once its offset stops moving forward.
//!
//! Blocks in a crafted resource can overlap, so that every block rereads the rest of the
//! resource as its key: gigabytes from a small file. One budget per PE bounds the strings
//! read here, and parsing stops where it runs out, unlike pefile.

use std::fmt::{self, Arguments, Display, Formatter, Write};
use std::sync::Arc;

use crate::budget::ByteBudget;
use crate::layout::{
    FIXED_FILE_INFO, Layout, STRING, STRING_FILE_INFO, STRING_TABLE, VAR, VERSION_INFO,
};
use crate::warnings::warn_of_short_structure;
use crate::{Pe, ResourceData};

const HEADER_SIZE: i64 = 6;
const FIXED_FILE_INFO_SIZE: usize = 52;
const VS_VERSION_INFO: &[u8] = b"VS_VERSION_INFO";
/// pefile's default `max_length` for `get_string_u_at_rva`.
const DEFAULT_MAX_UNITS: i64 = 1 << 16;
/// Bytes of version strings one PE may read, each string charged its length plus
/// `STRING_OVERHEAD`. The largest System32 or SysWOW64 file kept strings charging an
/// estimated 64 KiB.
pub(crate) const VERSION_BUDGET: usize = 16 << 20;
/// What one more string costs beyond its bytes, so that empty keys are not free.
const STRING_OVERHEAD: usize = 64;
/// The most bytes of a wrong VS_VERSION_INFO key that pefile shows.
const MAX_SHOWN_KEY: usize = 128;

/// The `Length`, `ValueLength` and `Type` words that open every version block.
#[derive(Clone, Copy)]
pub struct BlockHeader {
    pub file_offset: i64,
    pub length: u16,
    pub value_length: u16,
    pub type_: u16,
}

/// pefile's `VS_VERSIONINFO` entry.
pub struct VersionInfo {
    pub header: BlockHeader,
    pub key: Vec<u8>,
}

/// pefile's `VS_FIXEDFILEINFO` entry, in field order.
pub struct FixedFileInfo {
    pub file_offset: i64,
    pub signature: u32,
    pub struc_version: u32,
    pub file_version_ms: u32,
    pub file_version_ls: u32,
    pub product_version_ms: u32,
    pub product_version_ls: u32,
    pub file_flags_mask: u32,
    pub file_flags: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
    pub file_date_ms: u32,
    pub file_date_ls: u32,
}

/// A StringFileInfo or VarFileInfo block from pefile's `FileInfo`.
pub struct FileInfo {
    pub header: BlockHeader,
    pub key: Vec<u8>,
    /// Set on a StringFileInfo block whose `Type` is 0 or 1 and `ValueLength` is 0.
    pub string_table: Option<Vec<Arc<StringTable>>>,
    /// Set on a VarFileInfo block under the same condition.
    pub var: Option<Vec<Var>>,
}

pub struct StringTable {
    pub header: BlockHeader,
    pub lang_id: Vec<u8>,
    /// pefile's `entries` dict: insertion order, a repeated key keeps its first place.
    pub entries: Vec<StringEntry>,
}

/// One string of a table, in UTF-8, with the file offsets of its UTF-16 key and value.
#[derive(Debug, PartialEq, Eq)]
pub struct StringEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub key_offset: i64,
    pub value_offset: i64,
}

pub struct Var {
    pub header: BlockHeader,
    /// pefile's `entry`: the name and its last word pair as `"0x%04x 0x%04x"`, or `None`
    /// where pefile never sets the attribute.
    pub entry: Option<(Vec<u8>, String)>,
}

/// pefile's three version attributes. Each is `None` where pefile leaves it undefined.
#[derive(Default)]
pub struct Version {
    pub vs_versioninfo: Option<Vec<VersionInfo>>,
    pub vs_fixedfileinfo: Option<Vec<FixedFileInfo>>,
    pub file_info: Option<Vec<Vec<FileInfo>>>,
}

fn dword_align(offset: i64, base: i64) -> i64 {
    ((offset + base + 3) & 0xFFFF_FFFC) - (base & 0xFFFF_FFFC)
}

/// `data[start:end]` with Python's slice rules, negative bounds included.
fn py_slice(data: &[u8], start: i64, end: Option<i64>) -> &[u8] {
    let len = data.len() as i64;
    let bound = |i: i64| if i < 0 { (len + i).max(0) } else { i.min(len) };
    let start = bound(start);
    let end = end.map_or(len, bound).max(start);
    &data[start as usize..end as usize]
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

/// The block at `offset` in `raw`, which starts at `start` in the file.
fn block_header(raw: &[u8], start: i64, offset: i64) -> Option<BlockHeader> {
    let b = py_slice(raw, offset, None).get(..HEADER_SIZE as usize)?;
    Some(BlockHeader {
        file_offset: start + offset,
        length: u16_at(b, 0),
        value_length: u16_at(b, 2),
        type_: u16_at(b, 4),
    })
}

fn fixed_file_info(raw: &[u8], start: i64, offset: i64) -> Option<FixedFileInfo> {
    let b = py_slice(raw, offset, None).get(..FIXED_FILE_INFO_SIZE)?;
    let d = |i: usize| u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    Some(FixedFileInfo {
        file_offset: start + offset,
        signature: d(0),
        struc_version: d(1),
        file_version_ms: d(2),
        file_version_ls: d(3),
        product_version_ms: d(4),
        product_version_ls: d(5),
        file_flags_mask: d(6),
        file_flags: d(7),
        file_os: d(8),
        file_type: d(9),
        file_subtype: d(10),
        file_date_ms: d(11),
        file_date_ls: d(12),
    })
}

/// pefile's `get_word_from_data(raw[start:start + 2], 0)`.
fn word(raw: &[u8], start: i64) -> Option<u16> {
    let b = py_slice(raw, start, Some(start + 2));
    (b.len() == 2).then(|| u16_at(b, 0))
}

fn insert(entries: &mut Vec<StringEntry>, entry: StringEntry) {
    match entries.iter_mut().find(|e| e.key == entry.key) {
        Some(slot) => *slot = entry,
        None => entries.push(entry),
    }
}

/// Where the block after a key string starts: `2 * (len(key) + 1)` counts the key's encoded
/// bytes, not its UTF-16 units, as in pefile.
fn after_key(offset: i64, key: &[u8], base: i64) -> i64 {
    dword_align(offset + HEADER_SIZE + 2 * (key.len() as i64 + 1), base)
}

fn warn_of_string(what: &str, rva: i64, warn: &mut impl FnMut(Arguments)) {
    warn(format_args!(
        "Error parsing the version information, attempting to read {what} string. \
         Can't read unicode string at offset {rva:#x}"
    ));
}

/// A key that should be VS_VERSION_INFO, as pefile shows it: in ASCII with escapes, and cut off
/// before its last backslash-u, or by one more character where it has none.
struct WrongKey<'a>(&'a [u8]);

impl Display for WrongKey<'_> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let key = String::from_utf8_lossy(self.0);
        let mut shown = String::new();
        for c in key.chars() {
            if shown.len() > MAX_SHOWN_KEY {
                break;
            }
            match u32::from(c) {
                0..0x80 => shown.push(c),
                code @ 0x80..0x100 => write!(shown, "\\x{code:02x}")?,
                code => write!(shown, "\\u{code:04x}")?,
            }
        }
        if shown.len() <= MAX_SHOWN_KEY {
            return f.write_str(&shown);
        }
        shown.truncate(MAX_SHOWN_KEY);
        let end = shown.rfind("\\u").unwrap_or(MAX_SHOWN_KEY - 1);
        let sizes = key.chars().map(|c| match u32::from(c) {
            0..0x80 => 1,
            0x80..0x100 => 4,
            _ => 6,
        });
        write!(
            f,
            "{} ... ({} bytes, too long to display)",
            &shown[..end],
            sizes.sum::<usize>()
        )
    }
}

/// One RT_VERSION resource: the data it is read from, and pefile's `OffsetToData` base.
struct Block<'a> {
    pe: &'a Pe,
    data: &'a [u8],
    raw: &'a [u8],
    /// Where `raw` starts in the file.
    start: i64,
    base: i64,
    budget: &'a ByteBudget,
}

impl Block<'_> {
    /// The block at `offset`, whose kind is `layout`.
    fn header(
        &self,
        layout: &Layout,
        offset: i64,
        warn: &mut impl FnMut(Arguments),
    ) -> Option<BlockHeader> {
        let header = block_header(self.raw, self.start, offset);
        if header.is_none() {
            warn_of_short_structure(layout, self.start + offset, warn);
        }
        header
    }

    /// `None` where the string can't be read, and once the PE's budget runs out, which ends
    /// every walk that reads strings. Only the first gives a warning. `what` names the string.
    fn string(
        &self,
        what: &str,
        offset: i64,
        max_units: i64,
        warn: &mut impl FnMut(Arguments),
    ) -> Option<Vec<u8>> {
        if self.budget.is_spent() {
            return None;
        }
        let rva = self.base + offset;
        let Some(string) = self.pe.utf16_string_at(self.data, rva, max_units) else {
            warn_of_string(what, rva, warn);
            return None;
        };
        self.budget
            .take(string.len() + STRING_OVERHEAD)
            .then_some(string)
    }

    /// Where the string `what` is in the file. An empty one is read without looking there, so
    /// this can fail where `string` does not.
    fn string_offset(
        &self,
        what: &str,
        offset: i64,
        warn: &mut impl FnMut(Arguments),
    ) -> Option<i64> {
        let rva = self.base + offset;
        let file_offset = self.pe.offset_from_rva(rva);
        if file_offset.is_none() {
            warn_of_string(what, rva, warn);
        }
        file_offset
    }

    fn string_tables(
        &self,
        mut offset: i64,
        file_info_length: u16,
        warn: &mut impl FnMut(Arguments),
    ) -> Vec<Arc<StringTable>> {
        let mut tables = Vec::new();
        while let Some(header) = self.header(&STRING_TABLE, offset, warn) {
            let key_start = offset + HEADER_SIZE;
            let Some(lang_id) = self.string("StringTable", key_start, DEFAULT_MAX_UNITS, warn)
            else {
                break;
            };
            let entries = self.strings(
                after_key(offset, &lang_id, self.base),
                offset + header.length as i64,
                warn,
            );
            tables.push(Arc::new(StringTable {
                header,
                lang_id,
                entries,
            }));
            let next = dword_align(header.length as i64 + offset, self.base);
            if next <= offset {
                break;
            }
            offset = next;
            // pefile compares the table's offset in the resource with the block's length.
            if offset >= file_info_length as i64 {
                break;
            }
        }
        tables
    }

    fn strings(
        &self,
        mut offset: i64,
        end: i64,
        warn: &mut impl FnMut(Arguments),
    ) -> Vec<StringEntry> {
        const KEY: &str = "StringTable Key";
        const VALUE: &str = "StringTable Value";
        let mut entries = Vec::new();
        while offset < end {
            let Some(header) = self.header(&STRING, offset, warn) else {
                break;
            };
            let key_start = offset + HEADER_SIZE;
            let Some(key) = self.string(KEY, key_start, DEFAULT_MAX_UNITS, warn) else {
                break;
            };
            let Some(key_offset) = self.string_offset(KEY, key_start, warn) else {
                break;
            };
            let value_start = dword_align(2 * (key.len() as i64 + 1) + key_start, self.base);
            let Some(value) = self.string(VALUE, value_start, header.value_length as i64, warn)
            else {
                break;
            };
            let Some(value_offset) = self.string_offset(VALUE, value_start, warn) else {
                break;
            };
            let next = match header.length {
                0 => end,
                length => dword_align(length as i64 + offset, self.base),
            };
            let entry = StringEntry {
                key,
                value,
                key_offset,
                value_offset,
            };
            insert(&mut entries, entry);
            if next <= offset {
                break;
            }
            offset = next;
        }
        entries
    }

    /// pefile's Var loop ends after its first pass (`var_offset <= var_offset + Length`
    /// always holds), so a VarFileInfo block lists at most one Var.
    fn vars(&self, offset: i64, warn: &mut impl FnMut(Arguments)) -> Vec<Var> {
        let Some(header) = self.header(&VAR, offset, warn) else {
            return Vec::new();
        };
        let name_start = offset + HEADER_SIZE;
        let Some(name) = self.string("VarFileInfo Var", name_start, DEFAULT_MAX_UNITS, warn) else {
            return Vec::new();
        };
        let start = dword_align(
            2 * (name.len() as i64 + 1) + offset + HEADER_SIZE,
            self.base,
        );
        let end = start + header.value_length as i64;
        let last_pair = (start..end)
            .step_by(4)
            .filter_map(|at| Some((word(self.raw, at)?, word(self.raw, at + 2)?)))
            .last();
        let entry = last_pair.map(|(a, b)| (name, format!("0x{a:04x} 0x{b:04x}")));
        vec![Var { header, entry }]
    }

    fn file_info(
        &self,
        offset: i64,
        header: BlockHeader,
        key: Vec<u8>,
        warn: &mut impl FnMut(Arguments),
    ) -> FileInfo {
        let listed = matches!(header.type_, 0 | 1) && header.value_length == 0;
        let children = after_key(offset, &key, self.base);
        let string_table = (listed && key.starts_with(b"StringFileInfo"))
            .then(|| self.string_tables(children, header.length, warn));
        let var = (listed && key.starts_with(b"VarFileInfo")).then(|| self.vars(children, warn));
        FileInfo {
            header,
            key,
            string_table,
            var,
        }
    }
}

impl Pe {
    /// Reads the version information at `leaf` into `out`. `budget` is the PE's.
    pub(crate) fn version_information(
        &self,
        data: &[u8],
        leaf: &ResourceData,
        budget: &ByteBudget,
        out: &mut Version,
        warn: &mut impl FnMut(Arguments),
    ) {
        let base = leaf.offset_to_data as i64;
        let Some(start) = self.offset_from_rva(base) else {
            warn(format_args!(
                "Error parsing the version information, \
                 attempting to read OffsetToData with RVA: {base:#x}"
            ));
            return;
        };
        let raw = py_slice(data, start, Some(start + leaf.size as i64));
        let block = Block {
            pe: self,
            data,
            raw,
            start,
            base,
            budget,
        };
        let Some(header) = block.header(&VERSION_INFO, 0, warn) else {
            return;
        };
        let max_units = self
            .section_by_rva(base + HEADER_SIZE)
            .map_or(DEFAULT_MAX_UNITS, |i| {
                let s = &self.sections[i];
                let end = s.virtual_address as i64 + s.size_of_raw_data.max(s.virtual_size) as i64;
                (end - (base + HEADER_SIZE)) >> 1
            });
        let Some(key) = block.string("VS_VERSION_INFO", HEADER_SIZE, max_units, warn) else {
            if !budget.is_spent() {
                warn(format_args!("Invalid VS_VERSION_INFO block: None"));
            }
            return;
        };
        if key != VS_VERSION_INFO {
            warn(format_args!(
                "Invalid VS_VERSION_INFO block: {}",
                WrongKey(&key)
            ));
            return;
        }
        out.vs_versioninfo
            .get_or_insert_default()
            .push(VersionInfo { header, key });
        let fixed_offset = after_key(0, VS_VERSION_INFO, base);
        let Some(fixed) = fixed_file_info(raw, start, fixed_offset) else {
            warn_of_short_structure(&FIXED_FILE_INFO, start + fixed_offset, warn);
            return;
        };
        out.vs_fixedfileinfo.get_or_insert_default().push(fixed);
        let file_info = out.file_info.get_or_insert_default();
        let mut blocks = Vec::new();
        let mut offset = dword_align(fixed_offset + FIXED_FILE_INFO_SIZE as i64, base);
        loop {
            // pefile returns here without appending this resource's list.
            let Some(block_info) = block.header(&STRING_FILE_INFO, offset, warn) else {
                warn(format_args!(
                    "Error parsing StringFileInfo/VarFileInfo struct"
                ));
                return;
            };
            let key_start = offset + HEADER_SIZE;
            let Some(key) = block.string("StringFileInfo", key_start, DEFAULT_MAX_UNITS, warn)
            else {
                break;
            };
            blocks.push(block.file_info(offset, block_info, key, warn));
            let next = dword_align(block_info.length as i64 + offset, base);
            if block_info.length == 0 || next >= header.length as i64 || next <= offset {
                break;
            }
            offset = next;
        }
        file_info.push(blocks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dword_align_keeps_pefile_mask() {
        assert_eq!(dword_align(5, 0), 8);
        // Aligns base + offset, not the offset alone.
        assert_eq!(dword_align(4, 2), 8);
        assert_eq!(dword_align(0xFFFF_FFFF, 0), 0);
    }

    #[test]
    fn py_slice_follows_python() {
        let data = b"abcdef";
        assert_eq!(py_slice(data, 2, Some(4)), b"cd");
        assert_eq!(py_slice(data, -2, None), b"ef");
        assert_eq!(py_slice(data, 4, Some(2)), b"");
        assert_eq!(py_slice(data, 10, None), b"");
        assert_eq!(py_slice(data, -10, Some(-4)), b"ab");
    }

    #[test]
    fn short_headers_are_none() {
        assert!(block_header(b"\x01\x00\x02\x00\x03", 0, 0).is_none());
        let header = block_header(b"\x01\x00\x02\x00\x03\x00", 0, 0).unwrap();
        assert_eq!(
            (header.length, header.value_length, header.type_),
            (1, 2, 3)
        );
        assert!(fixed_file_info(&[0; 51], 0, 0).is_none());
    }

    #[test]
    fn repeated_key_keeps_first_place() {
        let entry = |key: &[u8], value: &[u8], at| StringEntry {
            key: key.to_vec(),
            value: value.to_vec(),
            key_offset: at,
            value_offset: at + 4,
        };
        let mut entries = Vec::new();
        insert(&mut entries, entry(b"a", b"1", 0));
        insert(&mut entries, entry(b"b", b"2", 8));
        insert(&mut entries, entry(b"a", b"3", 16));
        assert_eq!(entries, [entry(b"a", b"3", 16), entry(b"b", b"2", 8)]);
    }

    #[test]
    fn reads_the_dll_fixture_version_info() {
        let pe = crate::parse(crate::tests::DLL).unwrap();
        let info = &pe.version.vs_versioninfo.as_ref().unwrap()[0];
        assert_eq!(info.key, b"VS_VERSION_INFO");
        assert_eq!((info.header.value_length, info.header.type_), (52, 0));
        assert_eq!(
            pe.version.vs_fixedfileinfo.as_ref().unwrap()[0].signature,
            0xFEEF04BD
        );
        let [strings, vars] = pe.version.file_info.as_ref().unwrap()[0].as_slice() else {
            panic!("expected StringFileInfo and VarFileInfo");
        };
        assert_eq!(strings.key, b"StringFileInfo");
        let table = &strings.string_table.as_ref().unwrap()[0];
        assert_eq!(table.lang_id, b"040904B0");
        let company = &table.entries[0];
        assert_eq!(company.key, b"CompanyName");
        assert_eq!(company.value, b"peoxide");
        assert_eq!(vars.key, b"VarFileInfo");
        let entry = vars.var.as_ref().unwrap()[0].entry.as_ref().unwrap();
        assert_eq!(
            entry,
            &(b"Translation".to_vec(), "0x0409 0x04b0".to_string())
        );
    }

    #[test]
    fn overlapping_blocks_keep_within_the_budget() {
        // Kept in full, the fixture's FileInfo keys come to about 64 MiB.
        let data = include_bytes!("../../tests/fixtures/crafted/overlapping_version.dll");
        let pe = crate::parse(data).unwrap();
        let file_info = pe.version.file_info.unwrap();
        assert!(!file_info[0].is_empty());
        let kept: usize = file_info.iter().flatten().map(|b| b.key.len()).sum();
        assert!(kept <= VERSION_BUDGET, "kept {kept} bytes of keys");
    }
}
