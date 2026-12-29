//! RVA and file-offset mapping, following pefile's alignment rules exactly.
//!
//! Offsets are `i64` because pefile's arithmetic is unbounded Python integers: a start RVA
//! below a section's address yields a negative offset, which `clamp` turns into an empty or
//! truncated range instead of wrapping. File fields are `u32`, so only caller-supplied values
//! can reach the ends of `i64`; arithmetic that mixes them in saturates.

use std::ops::Range;

use crate::{Headers, OptionalHeader, Pe, Section};

pub(crate) const SECTOR_MASK: u32 = !0x1FF;
pub(crate) const PAGE_SIZE: u32 = 0x1000;
const SECTION_HEADER_SIZE: i64 = 40;
const NT_SIGNATURE_AND_FILE_HEADER_SIZE: i64 = 4 + 20;
/// The certificate table's "RVA" is a file offset, so pefile leaves it out of the overlay.
const SECURITY_DIRECTORY: usize = 4;

/// Where a section lives once pefile's alignment rules are applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionLayout {
    /// `PointerToRawData` rounded down to 512 bytes (or equal to the address when
    /// SectionAlignment is below a page and the two match).
    pub pointer_to_raw_data: i64,
    /// `VirtualAddress` rounded down to the section alignment.
    pub virtual_address: i64,
    /// RVAs in `rva_start..rva_end` belong to this section.
    pub rva_start: i64,
    pub rva_end: i64,
    /// `VirtualAddress` of the section after this one, `None` for the last.
    pub next_virtual_address: Option<u32>,
}

impl SectionLayout {
    /// The unclamped file range `section.get_data(start, length, ignore_padding)` reads.
    pub fn data_range(
        &self,
        section: &Section,
        start: Option<i64>,
        length: Option<i64>,
        ignore_padding: bool,
    ) -> (i64, i64) {
        let offset = start.map_or(self.pointer_to_raw_data, |rva| self.offset_from_rva(rva));
        let end = offset.saturating_add(length.unwrap_or(section.size_of_raw_data as i64));
        let end = if ignore_padding {
            end.min(offset.saturating_add(section.virtual_size as i64))
        } else {
            end
        };
        let section_end = section.pointer_to_raw_data as i64 + section.size_of_raw_data as i64;
        (offset, end.min(section_end))
    }

    pub fn contains_rva(&self, rva: i64) -> bool {
        (self.rva_start..self.rva_end).contains(&rva)
    }

    pub fn contains_offset(&self, section: &Section, offset: i64) -> bool {
        let start = self.pointer_to_raw_data;
        (start..start + section.size_of_raw_data as i64).contains(&offset)
    }

    pub fn offset_from_rva(&self, rva: i64) -> i64 {
        rva.saturating_sub(self.virtual_address)
            .saturating_add(self.pointer_to_raw_data)
    }

    pub fn rva_from_offset(&self, offset: i64) -> i64 {
        offset
            .saturating_sub(self.pointer_to_raw_data)
            .saturating_add(self.virtual_address)
    }
}

/// Python-slice semantics for non-negative bounds: `data[start:end]` never panics.
pub fn clamp((start, end): (i64, i64), len: usize) -> Range<usize> {
    let len = len as i64;
    let start = start.clamp(0, len);
    start as usize..end.clamp(start, len) as usize
}

/// Shannon entropy in bits per byte, 0.0 for empty data (pefile's `entropy_H`). `length` is
/// Python's `len()` of the data, which counts items and so differs from the number of bytes in an
/// array of wider ones.
///
/// The sum is rounded as pefile's: it takes the byte values in the order they first appear, and
/// `math.log(p, 2)` divides two natural logarithms.
pub fn entropy(data: &[u8], length: usize) -> f64 {
    byte_counts(data).fold(0.0, |entropy, (_, count)| {
        let p = count as f64 / length as f64;
        entropy - p * (p.ln() / 2f64.ln())
    })
}

/// How often each byte value in `data` occurs, in the order they first appear.
pub(crate) fn byte_counts(data: &[u8]) -> impl Iterator<Item = (u8, usize)> {
    // Four tables, because adding to one count twice in a row waits for the first addition.
    let mut tables = [[0usize; 256]; 4];
    let (chunks, remainder) = data.as_chunks::<4>();
    for &byte in remainder {
        tables[0][byte as usize] += 1;
    }
    for chunk in chunks {
        for (table, &byte) in tables.iter_mut().zip(chunk) {
            table[byte as usize] += 1;
        }
    }
    let counts: [usize; 256] = std::array::from_fn(|i| tables.iter().map(|table| table[i]).sum());
    let distinct = counts.iter().filter(|&&count| count > 0).count();
    let mut seen = [false; 256];
    data.iter()
        .filter(move |&&byte| !std::mem::replace(&mut seen[byte as usize], true))
        .take(distinct)
        .map(move |&byte| (byte, counts[byte as usize]))
}

fn align_down(value: u32, alignment: u32) -> u32 {
    if alignment != 0 && !value.is_multiple_of(alignment) {
        alignment * (value / alignment)
    } else {
        value
    }
}

/// `VirtualAddress` rounded down to the alignment the headers ask for.
pub(crate) fn aligned_virtual_address(section: &Section, header: &OptionalHeader) -> u32 {
    let alignment = if header.section_alignment < PAGE_SIZE {
        header.file_alignment
    } else {
        header.section_alignment
    };
    align_down(section.virtual_address, alignment)
}

/// `sections` must already be sorted by `virtual_address`.
pub(crate) fn section_layouts(
    sections: &[Section],
    headers: &Headers,
    file_size: usize,
) -> Vec<SectionLayout> {
    let section_alignment = headers.optional_header.section_alignment;
    sections
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let pointer_to_raw_data =
                if section_alignment < PAGE_SIZE && s.pointer_to_raw_data == s.virtual_address {
                    s.virtual_address
                } else {
                    s.pointer_to_raw_data & SECTOR_MASK
                } as i64;
            let virtual_address = aligned_virtual_address(s, &headers.optional_header) as i64;
            let raw_size = s.size_of_raw_data as i64;
            let virtual_size = s.virtual_size as i64;
            // A raw size running past the end of the file is not trusted.
            let size = if file_size as i64 - pointer_to_raw_data < raw_size {
                virtual_size
            } else {
                raw_size.max(virtual_size)
            };
            let next_virtual_address = sections.get(i + 1).map(|n| n.virtual_address);
            let size = match next_virtual_address.map(i64::from) {
                Some(next) if next > s.virtual_address as i64 && virtual_address + size > next => {
                    next - virtual_address
                }
                _ => size,
            };
            SectionLayout {
                pointer_to_raw_data,
                virtual_address,
                rva_start: virtual_address,
                rva_end: virtual_address + size,
                next_virtual_address,
            }
        })
        .collect()
}

/// pefile's `len(pe.header)`: up to the lowest section data, but at least the section table.
/// pefile sizes the table by the header's section count, unless it read no section at all.
pub(crate) fn header_size(headers: &Headers, sections: &[Section], file_size: usize) -> i64 {
    let table_size = if sections.is_empty() {
        0
    } else {
        SECTION_HEADER_SIZE * i64::from(headers.file_header.number_of_sections)
    };
    let table_end = headers.section_table_offset() as i64 + table_size;
    let lowest_data = sections
        .iter()
        .filter(|s| s.pointer_to_raw_data > 0)
        .map(|s| (s.pointer_to_raw_data & SECTOR_MASK) as i64)
        .min();
    let end = match lowest_data {
        Some(lowest) if lowest != 0 && lowest >= table_end => lowest,
        _ => table_end,
    };
    end.min(file_size as i64)
}

impl Pe {
    pub fn section_by_rva(&self, rva: i64) -> Option<usize> {
        self.layouts.iter().position(|l| l.contains_rva(rva))
    }

    pub fn section_by_offset(&self, offset: i64) -> Option<usize> {
        self.layouts
            .iter()
            .zip(&self.sections)
            .position(|(l, s)| l.contains_offset(s, offset))
    }

    /// `None` where pefile raises: the RVA is outside every section and past the file end.
    pub fn offset_from_rva(&self, rva: i64) -> Option<i64> {
        match self.section_by_rva(rva) {
            Some(i) => Some(self.layouts[i].offset_from_rva(rva)),
            None => (rva < self.file_size as i64).then_some(rva),
        }
    }

    /// `None` where pefile returns `None`: an offset outside every section and past the
    /// start of the lowest one.
    pub fn rva_from_offset(&self, offset: i64) -> Option<i64> {
        if let Some(i) = self.section_by_offset(offset) {
            return Some(self.layouts[i].rva_from_offset(offset));
        }
        match self.layouts.iter().map(|l| l.virtual_address).min() {
            Some(lowest) => (offset < lowest).then_some(offset),
            None => Some(offset),
        }
    }

    /// Where data appended past everything the headers describe starts, as pefile computes it.
    pub fn overlay_offset(&self) -> Option<usize> {
        let file_size = self.file_size as i64;
        let optional_header = (
            self.headers.dos_header.e_lfanew as i64 + NT_SIGNATURE_AND_FILE_HEADER_SIZE,
            self.headers.file_header.size_of_optional_header as i64,
        );
        let sections = self
            .sections
            .iter()
            .map(|s| (s.pointer_to_raw_data as i64, s.size_of_raw_data as i64));
        let directories = self
            .headers
            .optional_header
            .data_directory
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != SECURITY_DIRECTORY)
            .filter_map(|(_, d)| {
                Some((
                    self.offset_from_rva(d.virtual_address as i64)?,
                    d.size as i64,
                ))
            });
        let described_end = std::iter::once(optional_header)
            .chain(sections)
            .chain(directories)
            .map(|(offset, size)| offset + size)
            .fold(0, |largest, end| {
                if largest < end && end <= file_size {
                    end
                } else {
                    largest
                }
            });
        (file_size > described_end).then_some(described_end as usize)
    }

    /// The file range `pe.get_data(rva, length)` reads, or `None` where pefile raises.
    pub fn data_range(&self, rva: i64, length: Option<i64>) -> Option<Range<usize>> {
        if let Some(i) = self.section_by_rva(rva) {
            let range = self.layouts[i].data_range(&self.sections[i], Some(rva), length, false);
            return Some(clamp(range, self.file_size));
        }
        let end = length.map_or(i64::MAX, |length| rva.saturating_add(length));
        if rva < self.header_size {
            // pefile slices the headers here, so a negative bound counts back from their end.
            let header = self.header_size;
            let wrap = |bound: i64| if bound < 0 { bound + header } else { bound };
            return Some(clamp((wrap(rva), wrap(end).min(header)), self.file_size));
        }
        (rva < self.file_size as i64).then(|| clamp((rva, end), self.file_size))
    }

    /// pefile's `get_{word,dword,qword}_at_rva`: the little-endian integer of `size` bytes
    /// at `rva`, or `None` where they can't all be read.
    pub fn uint_at_rva(&self, data: &[u8], rva: i64, size: usize) -> Option<u64> {
        little_endian(data.get(self.data_range(rva, Some(size as i64))?)?, size)
    }

    /// pefile's `get_memory_mapped_image` as `(image offset, file range)` pieces, in order and
    /// without overlaps. Bytes no piece covers are zero, up to the end of the last piece.
    /// The headers come first, then each section's data at its aligned address, which pads
    /// with zeros or cuts off whatever is already past it. Sections at or above
    /// `max_virtual_address`, empty ones, and ones whose raw data runs past the file are skipped.
    pub fn memory_mapped_image(&self, max_virtual_address: i64) -> Vec<(usize, Range<usize>)> {
        let file_size = self.file_size as i64;
        let mut pieces = vec![(0, clamp((0, self.header_size), self.file_size))];
        for (section, layout) in self.sections.iter().zip(&self.layouts) {
            if section.virtual_size == 0 && section.size_of_raw_data == 0 {
                continue;
            }
            let raw_size = section.size_of_raw_data as i64;
            let raw_pointer = (section.pointer_to_raw_data & SECTOR_MASK) as i64;
            if raw_size > file_size
                || raw_pointer > file_size
                || raw_size + raw_pointer > file_size
                || layout.virtual_address >= max_virtual_address
            {
                continue;
            }
            let start = layout.virtual_address as usize;
            while pieces.last().is_some_and(|(at, _)| *at >= start) {
                pieces.pop();
            }
            if let Some((at, range)) = pieces.last_mut() {
                range.end = range.end.min(range.start + (start - *at));
            }
            let range = layout.data_range(section, None, None, false);
            pieces.push((start, clamp(range, self.file_size)));
        }
        pieces
    }

    /// pefile's `get_string_at_rva`: the bytes at `rva` up to the first NUL, at most
    /// `max_length` of them. An RVA outside every section is read as a file offset.
    pub fn string_at_rva<'a>(&self, data: &'a [u8], rva: i64, max_length: i64) -> &'a [u8] {
        until_nul(self.string_window(data, rva, max_length))
    }

    /// The bytes `string_at_rva` looks for a NUL in.
    pub(crate) fn string_window<'a>(&self, data: &'a [u8], rva: i64, max_length: i64) -> &'a [u8] {
        let range = match self.section_by_rva(rva) {
            Some(i) => {
                self.layouts[i].data_range(&self.sections[i], Some(rva), Some(max_length), false)
            }
            None => (rva, rva.saturating_add(max_length)),
        };
        &data[clamp(range, data.len())]
    }
}

pub(crate) fn until_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

/// pefile's `get_{word,dword,qword}_from_offset`: the little-endian integer of `size` bytes
/// at a file offset, or `None` past the end of the file.
pub fn uint_at_offset(data: &[u8], offset: usize, size: usize) -> Option<u64> {
    little_endian(data.get(offset..offset.checked_add(size)?)?, size)
}

/// `bytes` as a little-endian integer, or `None` when there are fewer than `size` of them.
fn little_endian(bytes: &[u8], size: usize) -> Option<u64> {
    (bytes.len() == size).then(|| {
        bytes
            .iter()
            .rev()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte))
    })
}

#[cfg(test)]
mod tests {
    use crate::parse;
    use crate::tests::DLL;

    /// `DLL` with one field of section `index`'s table entry replaced.
    fn patched(index: usize, field: usize, value: u32) -> Vec<u8> {
        let pe = parse(DLL).unwrap();
        let table = pe.headers.dos_header.e_lfanew as usize
            + 24
            + pe.headers.file_header.size_of_optional_header as usize;
        let at = table + 40 * index + field;
        let mut data = DLL.to_vec();
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        data
    }

    const VIRTUAL_ADDRESS: usize = 12;
    const SIZE_OF_RAW_DATA: usize = 16;

    #[test]
    fn maps_the_headers_then_each_section_at_its_address() {
        let pe = parse(DLL).unwrap();
        assert_eq!(
            pe.memory_mapped_image(0x1000_0000),
            [
                (0, 0..0x400),
                (0x1000, 0x400..0x600),
                (0x2000, 0x600..0x800),
                (0x3000, 0x800..0xA00)
            ]
        );
    }

    #[test]
    fn leaves_out_sections_at_or_above_the_limit() {
        let pe = parse(DLL).unwrap();
        assert_eq!(
            pe.memory_mapped_image(0x2000),
            [(0, 0..0x400), (0x1000, 0x400..0x600)]
        );
        assert_eq!(pe.memory_mapped_image(0), [(0, 0..0x400)]);
        assert_eq!(pe.memory_mapped_image(i64::MIN), [(0, 0..0x400)]);
    }

    #[test]
    fn a_section_at_the_same_aligned_address_replaces_the_previous_one() {
        let pe = parse(&patched(2, VIRTUAL_ADDRESS, 0x2100)).unwrap();
        assert_eq!(
            pe.memory_mapped_image(0x1000_0000),
            [
                (0, 0..0x400),
                (0x1000, 0x400..0x600),
                (0x2000, 0x800..0xA00)
            ]
        );
    }

    #[test]
    fn a_section_longer_than_its_slot_is_cut_at_the_next_one() {
        let mut data = patched(0, SIZE_OF_RAW_DATA, 0x1200);
        data.resize(data.len() + 0x2000, 0);
        let pe = parse(&data).unwrap();
        assert_eq!(
            pe.memory_mapped_image(0x1000_0000)[1..3],
            [(0x1000, 0x400..0x1400), (0x2000, 0x600..0x800)]
        );
    }

    #[test]
    fn skips_a_section_whose_raw_data_runs_past_the_file() {
        let pe = parse(&patched(1, SIZE_OF_RAW_DATA, 0x10_0000)).unwrap();
        let pieces = pe.memory_mapped_image(0x1000_0000);
        assert!(pieces.iter().all(|(at, _)| *at != 0x2000));
    }

    #[test]
    fn resource_strings_are_the_string_table_values() {
        let pe = parse(include_bytes!("../../tests/fixtures/strings.dll")).unwrap();
        assert_eq!(pe.resource_strings(), ["Hello", "caf\u{e9}"]);
    }

    #[test]
    fn a_file_without_string_tables_has_no_resource_strings() {
        assert!(parse(DLL).unwrap().resource_strings().is_empty());
    }
}
