//! The debug directory, following pefile's `parse_debug_directory`.
//!
//! CodeView (PDB 7.0 and 2.0), IMAGE_DEBUG_TYPE_MISC and extended DLL-characteristics entries
//! are decoded. Other entry types carry `entry: None`.

use crate::Pe;
use crate::budget::ByteBudget;

const DEBUG_DIRECTORY: usize = 6;
const DIRECTORY_ENTRY_SIZE: usize = 28;
const TYPE_CODEVIEW: u32 = 2;
const TYPE_MISC: u32 = 4;
const TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
const PDB70_FIXED_SIZE: usize = 24;
const PDB20_FIXED_SIZE: usize = 16;
const MISC_FIXED_SIZE: usize = 12;

pub struct DebugDirectory {
    pub file_offset: i64,
    pub characteristics: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub debug_type: u32,
    pub size_of_data: u32,
    pub address_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub entry: Option<DebugEntry>,
}

pub enum DebugEntry {
    /// An `RSDS` CodeView record.
    Pdb70 {
        cv_signature: [u8; 4],
        guid_data1: u32,
        guid_data2: u16,
        guid_data3: u16,
        guid_data4: u8,
        guid_data5: u8,
        guid_data6: [u8; 6],
        age: u32,
        /// The raw bytes after the fixed fields, trailing NULs included, as pefile keeps them.
        pdb_file_name: Option<Vec<u8>>,
    },
    /// An `NB10` CodeView record.
    Pdb20 {
        cv_header_signature: u32,
        cv_header_offset: u32,
        signature: u32,
        age: u32,
        pdb_file_name: Option<Vec<u8>>,
    },
    /// An IMAGE_DEBUG_MISC record.
    Misc {
        data_type: u32,
        /// The record's own length field. pefile sizes `data` from SizeOfData, not from this.
        length: u32,
        unicode: u8,
        reserved1: u8,
        reserved2: u16,
        /// The raw bytes after the fixed fields, undecoded whatever `unicode` says, as pefile
        /// keeps them.
        data: Option<Vec<u8>>,
    },
    ExDllCharacteristics(u32),
}

impl DebugEntry {
    /// pefile's `Signature_String`: the GUID's hex digits without dashes, then the age.
    pub fn pdb70_signature_string(&self) -> Option<String> {
        let DebugEntry::Pdb70 {
            guid_data1,
            guid_data2,
            guid_data3,
            guid_data4,
            guid_data5,
            guid_data6,
            age,
            ..
        } = self
        else {
            return None;
        };
        let node: String = guid_data6.iter().map(|b| format!("{b:02X}")).collect();
        Some(format!(
            "{guid_data1:08X}{guid_data2:04X}{guid_data3:04X}{guid_data4:02X}{guid_data5:02X}{node}{age:X}"
        ))
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The bytes pefile keeps after the fixed part (a PDB name or MISC data), or `None` when the
/// data is too short. Bytes that do not fit `budget` read as absent; the rest of the record is
/// still decoded.
fn trailing_bytes(
    record: &[u8],
    fixed: usize,
    declared_size: usize,
    budget: &ByteBudget,
) -> Option<Option<Vec<u8>>> {
    let tail = record.get(fixed..fixed + declared_size.saturating_sub(fixed))?;
    Some((!tail.is_empty() && budget.take(tail.len())).then(|| tail.to_vec()))
}

fn decode_entry(
    record: &[u8],
    debug_type: u32,
    declared_size: usize,
    budget: &ByteBudget,
) -> Option<DebugEntry> {
    match debug_type {
        TYPE_CODEVIEW if record.starts_with(b"RSDS") && record.len() >= PDB70_FIXED_SIZE => {
            let pdb_file_name = trailing_bytes(record, PDB70_FIXED_SIZE, declared_size, budget)?;
            Some(DebugEntry::Pdb70 {
                cv_signature: record[0..4].try_into().ok()?,
                guid_data1: u32_at(record, 4),
                guid_data2: u16_at(record, 8),
                guid_data3: u16_at(record, 10),
                guid_data4: record[12],
                guid_data5: record[13],
                guid_data6: record[14..20].try_into().ok()?,
                age: u32_at(record, 20),
                pdb_file_name,
            })
        }
        TYPE_CODEVIEW if record.starts_with(b"NB10") && record.len() >= PDB20_FIXED_SIZE => {
            let pdb_file_name = trailing_bytes(record, PDB20_FIXED_SIZE, declared_size, budget)?;
            Some(DebugEntry::Pdb20 {
                cv_header_signature: u32_at(record, 0),
                cv_header_offset: u32_at(record, 4),
                signature: u32_at(record, 8),
                age: u32_at(record, 12),
                pdb_file_name,
            })
        }
        // pefile decodes only records whose Unicode byte is 0 or 1.
        TYPE_MISC if record.len() >= MISC_FIXED_SIZE && record[8] <= 1 => {
            let data = trailing_bytes(record, MISC_FIXED_SIZE, declared_size, budget)?;
            Some(DebugEntry::Misc {
                data_type: u32_at(record, 0),
                length: u32_at(record, 4),
                unicode: record[8],
                reserved1: record[9],
                reserved2: u16_at(record, 10),
                data,
            })
        }
        TYPE_EX_DLLCHARACTERISTICS if record.len() >= 4 => {
            Some(DebugEntry::ExDllCharacteristics(u32_at(record, 0)))
        }
        _ => None,
    }
}

impl Pe {
    /// Empty when any directory record is unreadable, as pefile drops the whole list then.
    pub(crate) fn parse_debug_directory(&self, data: &[u8]) -> Vec<DebugDirectory> {
        let Some(directory) = self
            .headers
            .optional_header
            .data_directory
            .get(DEBUG_DIRECTORY)
        else {
            return Vec::new();
        };
        if directory.virtual_address == 0 {
            return Vec::new();
        }
        let count = directory.size as usize / DIRECTORY_ENTRY_SIZE;
        let base = directory.virtual_address as i64;
        // Entries may all point at one record, so the copied names and data are capped at the file
        // size; a real file's records are disjoint and stay under it. pefile has no cap.
        let copy_budget = ByteBudget::new(data.len());
        (0..count)
            .map(|i| {
                let rva = base + (i * DIRECTORY_ENTRY_SIZE) as i64;
                let raw = data.get(self.data_range(rva, Some(DIRECTORY_ENTRY_SIZE as i64))?)?;
                (raw.len() == DIRECTORY_ENTRY_SIZE)
                    .then(|| {
                        Some(self.debug_entry(data, raw, self.offset_from_rva(rva)?, &copy_budget))
                    })
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default()
    }

    fn debug_entry(
        &self,
        data: &[u8],
        raw: &[u8],
        file_offset: i64,
        copy_budget: &ByteBudget,
    ) -> DebugDirectory {
        let debug_type = u32_at(raw, 12);
        let size_of_data = u32_at(raw, 16);
        let pointer_to_raw_data = u32_at(raw, 24);
        let start = pointer_to_raw_data as i64;
        let record = &data[crate::clamp((start, start + size_of_data as i64), data.len())];
        DebugDirectory {
            file_offset,
            characteristics: u32_at(raw, 0),
            time_date_stamp: u32_at(raw, 4),
            major_version: u16_at(raw, 8),
            minor_version: u16_at(raw, 10),
            debug_type,
            size_of_data,
            address_of_raw_data: u32_at(raw, 20),
            pointer_to_raw_data,
            entry: decode_entry(record, debug_type, size_of_data as usize, copy_budget),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_len(directory: &DebugDirectory) -> usize {
        match &directory.entry {
            Some(DebugEntry::Pdb70 {
                pdb_file_name: Some(name),
                ..
            }) => name.len(),
            _ => 0,
        }
    }

    fn misc_record(length: u32, unicode: u8, data: &[u8]) -> Vec<u8> {
        let mut record = [1u32.to_le_bytes(), length.to_le_bytes()].concat();
        record.extend([unicode, 0xAA, 0xCD, 0xAB]);
        record.extend_from_slice(data);
        record
    }

    fn decode_misc(record: &[u8], declared_size: usize) -> Option<DebugEntry> {
        decode_entry(record, TYPE_MISC, declared_size, &ByteBudget::new(1 << 20))
    }

    fn misc_data(entry: Option<DebugEntry>) -> Option<Option<Vec<u8>>> {
        match entry? {
            DebugEntry::Misc { data, .. } => Some(data),
            _ => None,
        }
    }

    #[test]
    fn decodes_an_ascii_misc_record() {
        let record = misc_record(20, 0, b"app.exe\0");

        let Some(DebugEntry::Misc {
            data_type,
            length,
            unicode,
            reserved1,
            reserved2,
            data,
        }) = decode_misc(&record, record.len())
        else {
            panic!("no MISC entry");
        };

        assert_eq!((data_type, length, unicode), (1, 20, 0));
        assert_eq!((reserved1, reserved2), (0xAA, 0xABCD));
        assert_eq!(data.as_deref(), Some(&b"app.exe\0"[..]));
    }

    #[test]
    fn keeps_unicode_misc_data_as_raw_bytes() {
        let name: Vec<u8> = "app.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let record = misc_record(28, 1, &name);

        assert_eq!(
            misc_data(decode_misc(&record, record.len())),
            Some(Some(name))
        );
    }

    #[test]
    fn sizes_misc_data_from_size_of_data_not_length() {
        let record = misc_record(u32::MAX, 0, b"app.exe\0");

        assert_eq!(
            misc_data(decode_misc(&record, record.len())),
            Some(Some(b"app.exe\0".to_vec()))
        );
    }

    #[test]
    fn a_misc_header_without_data_has_no_data() {
        let record = misc_record(12, 0, b"");

        assert_eq!(misc_data(decode_misc(&record, record.len())), Some(None));
    }

    #[test]
    fn rejects_short_truncated_and_non_boolean_misc_records() {
        let record = misc_record(20, 0, b"app.exe\0");

        assert!(decode_misc(&record[..8], 8).is_none());
        assert!(decode_misc(&record, record.len() + 1).is_none());
        assert!(decode_misc(&misc_record(20, 2, b"app.exe\0"), record.len()).is_none());
    }

    #[test]
    fn shared_misc_records_copy_no_more_than_the_file() {
        // 300 entries share one 4,096-byte MISC record: about 1.2 MB of data if all kept.
        let data = include_bytes!("../../tests/fixtures/crafted/shared_misc.dll");
        let debug = crate::parse(data).unwrap().debug;

        assert_eq!(debug.len(), 300);
        assert!(
            debug
                .iter()
                .all(|d| matches!(d.entry, Some(DebugEntry::Misc { .. })))
        );
        let copied: usize = debug
            .iter()
            .map(|d| match &d.entry {
                Some(DebugEntry::Misc {
                    data: Some(data), ..
                }) => data.len(),
                _ => 0,
            })
            .sum();
        assert!(matches!(
            &debug[0].entry,
            Some(DebugEntry::Misc { data: Some(first), .. }) if first.len() == 4096 - MISC_FIXED_SIZE
        ));
        assert!(
            copied <= data.len(),
            "{copied} data bytes from a {}-byte file",
            data.len()
        );
    }

    #[test]
    fn shared_codeview_records_copy_no_more_than_the_file() {
        // 300 entries share one 4,096-byte RSDS record: about 1.2 MB of names if all kept.
        let data = include_bytes!("../../tests/fixtures/crafted/shared_codeview.dll");
        let debug = crate::parse(data).unwrap().debug;

        assert_eq!(debug.len(), 300);
        assert!(
            debug
                .iter()
                .all(|d| matches!(d.entry, Some(DebugEntry::Pdb70 { .. })))
        );
        assert_eq!(name_len(&debug[0]), 4096 - PDB70_FIXED_SIZE);
        let copied: usize = debug.iter().map(name_len).sum();
        assert!(
            copied <= data.len(),
            "{copied} name bytes from a {}-byte file",
            data.len()
        );
    }
}
