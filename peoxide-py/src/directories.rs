use std::sync::Arc;

use peoxide_core::{ExportOffsets, ImportDetails, ImportTables, Pe, RelocationFormat, layout};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyList};

use crate::constants::EX_DLL_CHARACTERISTICS_FLAGS;
use crate::flags::with_flags;
use crate::structure::Structure;
use crate::{PEFormatError, bytes, list, no_panic};

py_class!(
    ImageImportDescriptor from peoxide_core::ImportDescriptor as (py, c),
    Structure::new(&layout::IMPORT_DESCRIPTOR, c.file_offset) => {
    OriginalFirstThunk: u32 = c.fields[0],
    Characteristics: u32 = c.fields[0],
    TimeDateStamp: u32 = c.fields[1],
    ForwarderChain: u32 = c.fields[2],
    Name: u32 = c.fields[3],
    FirstThunk: u32 = c.fields[4],
});

py_class!(
    ImageDelayImportDescriptor from peoxide_core::ImportDescriptor as (py, c),
    Structure::new(&layout::DELAY_IMPORT_DESCRIPTOR, c.file_offset) => {
    grAttrs: u32 = c.fields[0],
    szName: u32 = c.fields[1],
    phmod: u32 = c.fields[2],
    pIAT: u32 = c.fields[3],
    pINT: u32 = c.fields[4],
    pBoundIAT: u32 = c.fields[5],
    pUnloadIAT: u32 = c.fields[6],
    dwTimeStamp: u32 = c.fields[7],
});

py_class!(
    ImageThunkData from peoxide_core::Thunk as (py, c),
    Structure::new(c.layout, c.file_offset) => {
    ForwarderString: u64 = c.value,
    Function: u64 = c.value,
    Ordinal: u64 = c.value,
    AddressOfData: u64 = c.value,
});

#[pymethods]
impl ImageThunkData {
    /// A zero in the file ends the table, so no import has one. A virtual address equal to
    /// ImageBase reads as 0 here, but pefile looks for zeros before it changes the address.
    fn all_zeroes(&self) -> bool {
        false
    }
}

/// `struct_table` and `struct_iat`.
type ThunkPair = (Py<ImageThunkData>, Option<Py<ImageThunkData>>);

/// What the imports of one DLL share. It holds the parsed file and not the `PE` object, which
/// holds the imports: Python could never free such a cycle.
struct DllTables {
    pe: Arc<Pe>,
    data: Py<PyBytes>,
    tables: ImportTables,
    /// By `ImportData::index`, and made when the first is read: a lock in each import would add
    /// to the memory of files whose structures nobody reads.
    thunks: PyOnceLock<Box<[PyOnceLock<ThunkPair>]>>,
}

impl DllTables {
    /// `read` finds again what `PE()` found, so it always finds something.
    fn read<T>(
        &self,
        py: Python<'_>,
        read: impl FnOnce(&Pe, &[u8], &ImportTables) -> Option<T>,
    ) -> PyResult<T> {
        no_panic(|| read(&self.pe, self.data.as_bytes(py), &self.tables))?
            .ok_or_else(|| PEFormatError::new_err("the import table can't be read"))
    }
}

/// An import holds only what most callers read. The rest is worked out from the file on each
/// access, since a large DLL has thousands of imports.
#[pyclass(frozen, module = "peoxide")]
struct ImportData {
    #[pyo3(get)]
    name: Py<PyAny>,
    #[pyo3(get)]
    hint: Py<PyAny>,
    #[pyo3(get)]
    ordinal: Py<PyAny>,
    #[pyo3(get)]
    address: Py<PyAny>,
    dll: Arc<DllTables>,
    index: u32,
}

impl ImportData {
    fn new(
        py: Python<'_>,
        symbol: &peoxide_core::ImportSymbol,
        dll: &Arc<DllTables>,
    ) -> PyResult<Self> {
        let name = symbol.name.as_deref().map(|n| bytes(py, n));
        let address = dll.pe.import_address(&dll.tables, symbol.index);
        Ok(ImportData {
            name: name.into_py_any(py)?,
            hint: symbol.hint.into_py_any(py)?,
            ordinal: symbol.ordinal.into_py_any(py)?,
            address: address.into_py_any(py)?,
            dll: dll.clone(),
            index: symbol.index,
        })
    }

    fn details(&self, py: Python<'_>) -> PyResult<ImportDetails> {
        self.dll.read(py, |pe, data, tables| {
            pe.import_details(data, tables, self.index)
        })
    }

    fn thunks<'a>(&'a self, py: Python<'_>) -> PyResult<&'a ThunkPair> {
        let thunks = self.dll.thunks.get_or_init(py, || {
            (0..self.dll.tables.symbol_slots())
                .map(|_| PyOnceLock::new())
                .collect()
        });
        thunks[self.index as usize].get_or_try_init(py, || {
            let details = self.details(py)?;
            let bound = details.bound.map(|iat| ImageThunkData::new(py, &iat));
            Ok((ImageThunkData::new(py, &details.thunk)?, bound.transpose()?))
        })
    }
}

#[pymethods]
impl ImportData {
    #[getter]
    fn import_by_ordinal(&self, py: Python<'_>) -> bool {
        !self.ordinal.is_none(py)
    }

    #[getter]
    fn struct_table(&self, py: Python<'_>) -> PyResult<Py<ImageThunkData>> {
        Ok(self.thunks(py)?.0.clone_ref(py))
    }

    /// The import's entry in the address table, or `None` where it is the same as the one in
    /// the lookup table or there is only one table.
    #[getter]
    fn struct_iat(&self, py: Python<'_>) -> PyResult<Option<Py<ImageThunkData>>> {
        Ok(self.thunks(py)?.1.as_ref().map(|iat| iat.clone_ref(py)))
    }

    #[getter]
    fn bound(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        Ok(self.details(py)?.bound.map(|iat| iat.value))
    }

    #[getter]
    fn hint_name_table_rva(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        Ok(self.details(py)?.hint_name_rva)
    }

    #[getter]
    fn name_offset(&self, py: Python<'_>) -> PyResult<Option<i64>> {
        Ok(self.details(py)?.name_offset)
    }

    /// The same as `thunk_offset`, on imports by name too, as in pefile.
    #[getter]
    fn ordinal_offset(&self, py: Python<'_>) -> PyResult<i64> {
        self.thunk_offset(py)
    }

    #[getter]
    fn thunk_offset(&self, py: Python<'_>) -> PyResult<i64> {
        Ok(self.details(py)?.thunk.file_offset)
    }

    #[getter]
    fn thunk_rva(&self, py: Python<'_>) -> PyResult<Option<i64>> {
        Ok(self.details(py)?.thunk_rva)
    }
}

#[pyclass(frozen, module = "peoxide")]
pub(crate) struct ImportDescData {
    #[pyo3(get)]
    dll: Py<PyBytes>,
    #[pyo3(get)]
    imports: Py<PyList>,
    tables: Arc<DllTables>,
    structure: PyOnceLock<Py<PyAny>>,
}

impl ImportDescData {
    pub(crate) fn new(
        py: Python<'_>,
        dll: &peoxide_core::ImportDll,
        pe: &Arc<Pe>,
        data: &Py<PyBytes>,
    ) -> PyResult<Self> {
        let tables = Arc::new(DllTables {
            pe: pe.clone(),
            data: data.clone_ref(py),
            tables: dll.tables,
            thunks: PyOnceLock::new(),
        });
        Ok(ImportDescData {
            dll: bytes(py, &dll.dll),
            imports: list(py, &dll.imports, |py, symbol| {
                ImportData::new(py, symbol, &tables)
            })?,
            tables,
            structure: PyOnceLock::new(),
        })
    }
}

#[pymethods]
impl ImportDescData {
    #[getter]
    fn r#struct(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.structure
            .get_or_try_init(py, || {
                let descriptor = &self.tables.read(py, Pe::import_descriptor)?;
                if self.tables.tables.delay {
                    ImageDelayImportDescriptor::new(py, descriptor)?.into_py_any(py)
                } else {
                    ImageImportDescriptor::new(py, descriptor)?.into_py_any(py)
                }
            })
            .map(|s| s.clone_ref(py))
    }
}

py_class!(
    ImageExportDirectory from peoxide_core::ExportDirectory as (py, c),
    Structure::new(&layout::EXPORT_DIRECTORY, c.file_offset) => {
    Characteristics: u32 = c.table.export_flags,
    TimeDateStamp: u32 = c.table.time_date_stamp,
    MajorVersion: u16 = c.table.major_version,
    MinorVersion: u16 = c.table.minor_version,
    Name: u32 = c.table.name_rva,
    Base: u32 = c.table.ordinal_base,
    NumberOfFunctions: u32 = c.table.address_table_entries,
    NumberOfNames: u32 = c.table.number_of_name_pointers,
    AddressOfFunctions: u32 = c.table.export_address_table_rva,
    AddressOfNames: u32 = c.table.name_pointer_rva,
    AddressOfNameOrdinals: u32 = c.table.ordinal_table_rva,
});

/// What the exports of a file share. Like `DllTables`, it doesn't hold the `PE` object.
struct ExportFile {
    pe: Arc<Pe>,
    data: Py<PyBytes>,
}

/// An export holds only what most callers read. Its offsets are worked out from the file on each
/// access, since a large DLL has thousands of exports.
#[pyclass(frozen, module = "peoxide")]
struct ExportData {
    #[pyo3(get)]
    name: Py<PyAny>,
    #[pyo3(get)]
    ordinal: Py<PyAny>,
    #[pyo3(get)]
    address: Py<PyAny>,
    #[pyo3(get)]
    forwarder: Py<PyAny>,
    file: Arc<ExportFile>,
    /// The symbol's place in the directory's list.
    index: u32,
}

impl ExportData {
    /// AttributeError on an export by ordinal only, as in pefile.
    fn offsets(&self, py: Python<'_>, attribute: &'static str) -> PyResult<ExportOffsets> {
        let ExportFile { pe, data } = &*self.file;
        no_panic(|| {
            let directory = pe.exports.as_ref()?;
            let symbol = directory.symbols.get(self.index as usize)?;
            pe.export_offsets(data.as_bytes(py), directory, symbol)
        })?
        .ok_or_else(|| PyAttributeError::new_err(attribute))
    }
}

#[pymethods]
impl ExportData {
    #[getter]
    fn ordinal_offset(&self, py: Python<'_>) -> PyResult<i64> {
        Ok(self.offsets(py, "ordinal_offset")?.ordinal)
    }

    #[getter]
    fn address_offset(&self, py: Python<'_>) -> PyResult<i64> {
        Ok(self.offsets(py, "address_offset")?.address)
    }

    #[getter]
    fn name_offset(&self, py: Python<'_>) -> PyResult<i64> {
        Ok(self.offsets(py, "name_offset")?.name)
    }

    #[getter]
    fn forwarder_offset(&self, py: Python<'_>) -> PyResult<Option<i64>> {
        Ok(self.offsets(py, "forwarder_offset")?.forwarder)
    }
}

/// Always present. Where pefile leaves it undefined, `symbols` is empty and the rest is `None`.
#[pyclass(frozen, module = "peoxide")]
pub(crate) struct ExportDirData {
    #[pyo3(get, name = "struct")]
    structure: Option<Py<ImageExportDirectory>>,
    #[pyo3(get)]
    name: Option<Py<PyBytes>>,
    #[pyo3(get)]
    symbols: Py<PyList>,
}

impl ExportDirData {
    pub(crate) fn new(py: Python<'_>, pe: &Arc<Pe>, data: &Py<PyBytes>) -> PyResult<Self> {
        let Some(directory) = &pe.exports else {
            return Ok(ExportDirData {
                structure: None,
                name: None,
                symbols: PyList::empty(py).unbind(),
            });
        };
        let file = Arc::new(ExportFile {
            pe: pe.clone(),
            data: data.clone_ref(py),
        });
        let name = no_panic(|| pe.export_module_name(data.as_bytes(py), directory))?;
        let mut index = 0;
        let symbols = list(py, &directory.symbols, |py, symbol| {
            let text = |t: &Option<Box<[u8]>>| t.as_deref().map(|t| bytes(py, t)).into_py_any(py);
            let export = ExportData {
                name: text(&symbol.name)?,
                ordinal: symbol.ordinal.into_py_any(py)?,
                address: symbol.address.into_py_any(py)?,
                forwarder: text(&symbol.forwarder)?,
                file: file.clone(),
                index,
            };
            index += 1;
            Ok(export)
        })?;
        Ok(ExportDirData {
            structure: Some(ImageExportDirectory::new(py, directory)?),
            name: Some(bytes(py, name)),
            symbols,
        })
    }
}

py_class!(
    DebugDirectory from peoxide_core::DebugDirectory as (py, c),
    Structure::new(&layout::DEBUG_DIRECTORY, c.file_offset) => {
    Characteristics: u32 = c.characteristics,
    TimeDateStamp: u32 = c.time_date_stamp,
    MajorVersion: u16 = c.major_version,
    MinorVersion: u16 = c.minor_version,
    Type: u32 = c.debug_type,
    SizeOfData: u32 = c.size_of_data,
    AddressOfRawData: u32 = c.address_of_raw_data,
    PointerToRawData: u32 = c.pointer_to_raw_data,
});

#[pyclass(frozen, get_all, extends = Structure, module = "peoxide")]
struct CvInfoPdb70 {
    CvSignature: Py<PyBytes>,
    Signature_Data1: u32,
    Signature_Data2: u16,
    Signature_Data3: u16,
    Signature_Data4: u8,
    Signature_Data5: u8,
    Signature_Data6: Py<PyBytes>,
    Signature_Data6_value: u64,
    Signature_String: String,
    Age: u32,
    PdbFileName: Option<Py<PyBytes>>,
}

#[pyclass(frozen, get_all, extends = Structure, module = "peoxide")]
struct CvInfoPdb20 {
    CvHeaderSignature: u32,
    CvHeaderOffset: u32,
    Signature: u32,
    Age: u32,
    PdbFileName: Option<Py<PyBytes>>,
}

#[pyclass(frozen, get_all, extends = Structure, module = "peoxide")]
struct ImageDebugMisc {
    DataType: u32,
    Length: u32,
    Unicode: u8,
    Reserved1: u8,
    Reserved2: u16,
    Data: Option<Py<PyBytes>>,
}

#[pyclass(frozen, dict, get_all, extends = Structure, module = "peoxide")]
struct ExDllCharacteristics {
    ExDllCharacteristics: u32,
}

fn debug_entry(
    py: Python<'_>,
    entry: &peoxide_core::DebugEntry,
    file_offset: i64,
) -> PyResult<Py<PyAny>> {
    use peoxide_core::DebugEntry as E;
    let base = |layout| Structure::new(layout, file_offset);
    let trailing = |n: &Option<Vec<u8>>| n.as_deref().map(|n| bytes(py, n));
    Ok(match entry {
        E::Pdb70 {
            cv_signature,
            guid_data1,
            guid_data2,
            guid_data3,
            guid_data4,
            guid_data5,
            guid_data6,
            age,
            pdb_file_name,
        } => Py::new(
            py,
            (
                CvInfoPdb70 {
                    CvSignature: bytes(py, cv_signature),
                    Signature_Data1: *guid_data1,
                    Signature_Data2: *guid_data2,
                    Signature_Data3: *guid_data3,
                    Signature_Data4: *guid_data4,
                    Signature_Data5: *guid_data5,
                    Signature_Data6: bytes(py, guid_data6),
                    Signature_Data6_value: guid_data6.iter().fold(0, |v, &b| (v << 8) | b as u64),
                    Signature_String: entry.pdb70_signature_string().unwrap_or_default(),
                    Age: *age,
                    PdbFileName: trailing(pdb_file_name),
                },
                base(&layout::CV_INFO_PDB70),
            ),
        )?
        .into_any(),
        E::Pdb20 {
            cv_header_signature,
            cv_header_offset,
            signature,
            age,
            pdb_file_name,
        } => Py::new(
            py,
            (
                CvInfoPdb20 {
                    CvHeaderSignature: *cv_header_signature,
                    CvHeaderOffset: *cv_header_offset,
                    Signature: *signature,
                    Age: *age,
                    PdbFileName: trailing(pdb_file_name),
                },
                base(&layout::CV_INFO_PDB20),
            ),
        )?
        .into_any(),
        E::Misc {
            data_type,
            length,
            unicode,
            reserved1,
            reserved2,
            data,
        } => Py::new(
            py,
            (
                ImageDebugMisc {
                    DataType: *data_type,
                    Length: *length,
                    Unicode: *unicode,
                    Reserved1: *reserved1,
                    Reserved2: *reserved2,
                    Data: trailing(data),
                },
                base(&layout::DEBUG_MISC),
            ),
        )?
        .into_any(),
        E::ExDllCharacteristics(value) => with_flags(
            py,
            Py::new(
                py,
                (
                    ExDllCharacteristics {
                        ExDllCharacteristics: *value,
                    },
                    base(&layout::DEBUG_EX_DLLCHARACTERISTICS),
                ),
            )?,
            EX_DLL_CHARACTERISTICS_FLAGS,
            *value,
        )?
        .into_any(),
    })
}

#[pyclass(frozen, module = "peoxide")]
pub(crate) struct DebugData {
    #[pyo3(get, name = "struct")]
    structure: Py<DebugDirectory>,
    /// `None` for debug types peoxide does not decode.
    #[pyo3(get)]
    entry: Option<Py<PyAny>>,
}

impl DebugData {
    pub(crate) fn new(py: Python<'_>, d: &peoxide_core::DebugDirectory) -> PyResult<Self> {
        Ok(DebugData {
            structure: DebugDirectory::new(py, d)?,
            entry: d
                .entry
                .as_ref()
                .map(|e| debug_entry(py, e, d.pointer_to_raw_data.into()))
                .transpose()?,
        })
    }
}

py_class!(RichHeader from peoxide_core::RichHeader as (py, c) {
    checksum: u32 = c.checksum,
    values: Py<PyList> = PyList::new(py, &c.values)?.unbind(),
    key: Py<PyBytes> = bytes(py, &c.key),
    raw_data: Py<PyBytes> = bytes(py, &c.raw_data),
    clear_data: Py<PyBytes> = bytes(py, &c.clear_data),
});

py_class!(
    TlsDirectory from peoxide_core::TlsDirectory as (py, c),
    Structure::new(c.layout, c.file_offset) => {
    StartAddressOfRawData: u64 = c.start_address_of_raw_data,
    EndAddressOfRawData: u64 = c.end_address_of_raw_data,
    AddressOfIndex: u64 = c.address_of_index,
    AddressOfCallBacks: u64 = c.address_of_callbacks,
    SizeOfZeroFill: u32 = c.size_of_zero_fill,
    Characteristics: u32 = c.characteristics,
});

py_class!(TlsData from peoxide_core::TlsDirectory as (py, c) {
    r#struct: Py<TlsDirectory> = TlsDirectory::new(py, c)?,
});

py_class!(
    BaseRelocation from peoxide_core::RelocationBlock as (py, c),
    Structure::new(&layout::BASE_RELOCATION, c.file_offset) => {
    VirtualAddress: u32 = c.virtual_address,
    SizeOfBlock: u32 = c.size_of_block,
});

py_class!(
    BaseRelocationEntry from (u32, i64) as (py, c),
    Structure::new(&layout::BASE_RELOCATION_ENTRY, c.1) => {
    Data: u32 = c.0,
});

py_class!(
    ImportControlTransferDynamicRelocation from (u32, i64) as (py, c),
    Structure::new(&layout::IMPORT_CONTROL_TRANSFER, c.1) => {
    PageRelativeOffset: u32 = c.0 & 0xFFF,
    IndirectCall: u32 = (c.0 >> 12) & 1,
    IATIndex: u32 = c.0 >> 13,
});

py_class!(
    IndirControlTransferDynamicRelocation from (u32, i64) as (py, c),
    Structure::new(&layout::INDIR_CONTROL_TRANSFER, c.1) => {
    PageRelativeOffset: u32 = c.0 & 0xFFF,
    IndirectCall: u32 = (c.0 >> 12) & 1,
    RexWPrefix: u32 = (c.0 >> 13) & 1,
    CfgCheck: u32 = (c.0 >> 14) & 1,
    Reserved: u32 = (c.0 >> 15) & 1,
});

py_class!(
    SwitchtableBranchDynamicRelocation from (u32, i64) as (py, c),
    Structure::new(&layout::SWITCHTABLE_BRANCH, c.1) => {
    PageRelativeOffset: u32 = c.0 & 0xFFF,
    RegisterNumber: u32 = (c.0 >> 12) & 0xF,
});

#[pyclass(frozen, module = "peoxide")]
struct RelocationData {
    data: u32,
    format: RelocationFormat,
    #[pyo3(get)]
    base_rva: u32,
    file_offset: i64,
    /// Built on first access: a large image has tens of thousands of entries, and building
    /// a second object for each would double the cost of `DIRECTORY_ENTRY_BASERELOC`.
    structure: PyOnceLock<Py<PyAny>>,
}

#[pymethods]
impl RelocationData {
    #[getter]
    fn rva(&self) -> u64 {
        u64::from(self.base_rva) + u64::from(self.data & 0xFFF)
    }

    /// Only on base relocation entries, as in pefile; the dynamic relocation bitfield
    /// formats raise AttributeError.
    #[getter]
    fn r#type(&self) -> PyResult<u32> {
        match self.format {
            RelocationFormat::Base => Ok(self.data >> 12),
            _ => Err(PyAttributeError::new_err("type")),
        }
    }

    #[getter]
    fn r#struct(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let entry = &(self.data, self.file_offset);
        self.structure
            .get_or_try_init(py, || match self.format {
                RelocationFormat::Base => BaseRelocationEntry::new(py, entry)?.into_py_any(py),
                RelocationFormat::ImportControlTransfer => {
                    ImportControlTransferDynamicRelocation::new(py, entry)?.into_py_any(py)
                }
                RelocationFormat::IndirControlTransfer => {
                    IndirControlTransferDynamicRelocation::new(py, entry)?.into_py_any(py)
                }
                RelocationFormat::SwitchtableBranch => {
                    SwitchtableBranchDynamicRelocation::new(py, entry)?.into_py_any(py)
                }
            })
            .map(|s| s.clone_ref(py))
    }
}

py_class!(BaseRelocationData from peoxide_core::RelocationBlock as (py, c) {
    r#struct: Py<BaseRelocation> = BaseRelocation::new(py, c)?,
    entries: Py<PyList> = PyList::new(
        py,
        c.entries.iter().enumerate().map(|(i, e)| RelocationData {
            data: e.data,
            format: c.format,
            base_rva: c.virtual_address,
            file_offset: c.entries_offset + (i * c.format.entry_size()) as i64,
            structure: PyOnceLock::new(),
        }),
    )?
    .unbind(),
});

py_class!(
    BoundImportDescriptor from peoxide_core::BoundImportDescriptor as (py, c),
    Structure::new(&layout::BOUND_IMPORT_DESCRIPTOR, c.file_offset) => {
    TimeDateStamp: u32 = c.time_date_stamp,
    OffsetModuleName: u16 = c.offset_module_name,
    NumberOfModuleForwarderRefs: u16 = c.number_of_module_forwarder_refs,
});

py_class!(
    BoundForwarderRef from peoxide_core::BoundForwarderRef as (py, c),
    Structure::new(&layout::BOUND_FORWARDER_REF, c.file_offset) => {
    TimeDateStamp: u32 = c.time_date_stamp,
    OffsetModuleName: u16 = c.offset_module_name,
    Reserved: u16 = c.reserved,
});

py_class!(BoundImportRefData from peoxide_core::BoundForwarderRef as (py, c) {
    r#struct: Py<BoundForwarderRef> = BoundForwarderRef::new(py, c)?,
    name: Py<PyBytes> = bytes(py, &c.name),
});

py_class!(BoundImportDescData from peoxide_core::BoundImportDescriptor as (py, c) {
    r#struct: Py<BoundImportDescriptor> = BoundImportDescriptor::new(py, c)?,
    name: Py<PyBytes> = bytes(py, &c.name),
    entries: Py<PyList> = list(py, &c.entries, BoundImportRefData::new)?,
});
