use peoxide_core::{Pe, ResourceChild, layout};
use pyo3::IntoPyObjectExt;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};

use crate::structure::Structure;
use crate::{bytes, missing};

const RESOURCE_DIRECTORY: usize = 2;

py_class!(
    ResourceDirectoryStruct from (&peoxide_core::ResourceDirectory, i64) as (py, c),
    Structure::new(&layout::RESOURCE_DIRECTORY, c.1) => {
    Characteristics: u32 = c.0.characteristics,
    TimeDateStamp: u32 = c.0.time_date_stamp,
    MajorVersion: u16 = c.0.major_version,
    MinorVersion: u16 = c.0.minor_version,
    NumberOfNamedEntries: u16 = c.0.number_of_named_entries,
    NumberOfIdEntries: u16 = c.0.number_of_id_entries,
});

py_class!(
    ResourceEntryStruct from (&peoxide_core::ResourceEntry, i64) as (py, c),
    Structure::new(&layout::RESOURCE_DIRECTORY_ENTRY, c.1) => {
    Name: u32 = c.0.name_field,
    OffsetToData: u32 = c.0.offset_to_data,
    NameOffset: u32 = c.0.name_field & 0x7FFF_FFFF,
    Id: u32 = c.0.name_field & 0xFFFF,
    DataIsDirectory: u32 = c.0.offset_to_data >> 31,
    OffsetToDirectory: u32 = c.0.offset_to_data & 0x7FFF_FFFF,
});

py_class!(
    ResourceDataStruct from (&peoxide_core::ResourceData, i64) as (py, c),
    Structure::new(&layout::RESOURCE_DATA_ENTRY, c.1) => {
    OffsetToData: u32 = c.0.offset_to_data,
    Size: u32 = c.0.size,
    CodePage: u32 = c.0.code_page,
    Reserved: u32 = c.0.reserved,
});

/// A resource name. `string` is UTF-8, or `None` where pefile leaves the name unread.
#[pyclass(frozen, get_all, module = "peoxide")]
struct ResourceName {
    string: Option<Py<PyBytes>>,
    /// The RVA of the name's length, which comes before its characters.
    rva_ptr: i64,
}

#[pymethods]
impl ResourceName {
    #[pyo3(signature = (*args))]
    fn decode(&self, py: Python<'_>, args: &Bound<'_, PyTuple>) -> PyResult<Py<PyAny>> {
        match &self.string {
            Some(s) if !s.as_bytes(py).is_empty() => Ok(s.call_method1(py, "decode", args)?),
            _ => Ok("".into_pyobject(py)?.into_any().unbind()),
        }
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        self.decode(py, &PyTuple::new(py, ["utf-8", "backslashreplace"])?)?
            .extract(py)
    }
}

#[pyclass(frozen, module = "peoxide")]
struct ResourceDataEntryData {
    #[pyo3(get, name = "struct")]
    structure: Py<ResourceDataStruct>,
    #[pyo3(get)]
    lang: u32,
    #[pyo3(get)]
    sublang: u32,
}

/// Has `directory` or `data`, never both, as in pefile.
#[pyclass(frozen, module = "peoxide")]
struct ResourceDirEntryData {
    #[pyo3(get, name = "struct")]
    structure: Py<ResourceEntryStruct>,
    #[pyo3(get)]
    name: Option<Py<ResourceName>>,
    #[pyo3(get)]
    id: Option<u32>,
    directory: Option<Py<ResourceDirData>>,
    data: Option<Py<ResourceDataEntryData>>,
}

#[pymethods]
impl ResourceDirEntryData {
    #[getter]
    fn directory(&self, py: Python<'_>) -> PyResult<Py<ResourceDirData>> {
        missing(&self.directory, py, "directory")
    }

    #[getter]
    fn data(&self, py: Python<'_>) -> PyResult<Py<ResourceDataEntryData>> {
        missing(&self.data, py, "data")
    }
}

#[pyclass(frozen, module = "peoxide")]
pub(crate) struct ResourceDirData {
    #[pyo3(get, name = "struct")]
    structure: Py<ResourceDirectoryStruct>,
    #[pyo3(get)]
    entries: Py<PyList>,
    strings: Option<Py<PyDict>>,
}

/// Finds where in the file each part of the tree is. The core tree does not hold this, so that
/// parsing a file does not pay for it.
#[derive(Clone, Copy)]
struct Place<'a> {
    pe: &'a Pe,
    /// The resource directory's RVA, which every offset in the tree counts from.
    base: i64,
    rva: i64,
}

impl Place<'_> {
    fn at(self, rva: i64) -> Self {
        Place { rva, ..self }
    }

    fn file_offset(self) -> i64 {
        self.pe.offset_from_rva(self.rva).unwrap_or(self.rva)
    }
}

impl ResourceDirData {
    pub(crate) fn root(
        py: Python<'_>,
        pe: &Pe,
        d: &peoxide_core::ResourceDirectory,
    ) -> PyResult<Self> {
        let directories = &pe.headers.optional_header.data_directory;
        let base = directories[RESOURCE_DIRECTORY].virtual_address.into();
        Self::new(
            py,
            d,
            Place {
                pe,
                base,
                rva: base,
            },
        )
    }

    fn new(
        py: Python<'_>,
        d: &peoxide_core::ResourceDirectory,
        place: Place<'_>,
    ) -> PyResult<Self> {
        let strings = d
            .strings
            .as_ref()
            .map(|table| -> PyResult<_> {
                let dict = PyDict::new(py);
                for (key, value) in table {
                    dict.set_item(key, value)?;
                }
                Ok(dict.unbind())
            })
            .transpose()?;
        let first_entry = place.rva + layout::RESOURCE_DIRECTORY.fixed_size() as i64;
        let entries = (first_entry..)
            .step_by(layout::RESOURCE_DIRECTORY_ENTRY.fixed_size())
            .zip(&d.entries)
            .map(|(rva, entry)| ResourceDirEntryData::new(py, entry, place.at(rva)))
            .collect::<PyResult<Vec<_>>>()?;
        Ok(ResourceDirData {
            structure: ResourceDirectoryStruct::new(py, &(d, place.file_offset()))?,
            entries: PyList::new(py, entries)?.unbind(),
            strings,
        })
    }
}

#[pymethods]
impl ResourceDirData {
    /// The decoded string table, only on the per-block directories under RT_STRING.
    #[getter]
    fn strings(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        missing(&self.strings, py, "strings")
    }
}

impl ResourceDirEntryData {
    fn new(py: Python<'_>, e: &peoxide_core::ResourceEntry, place: Place<'_>) -> PyResult<Self> {
        let child = place.at(place.base + i64::from(e.offset_to_data & 0x7FFF_FFFF));
        let (directory, data) = match &e.child {
            ResourceChild::Directory(d) => (
                Some(Py::new(py, ResourceDirData::new(py, d, child)?)?),
                None,
            ),
            ResourceChild::Data(d) => {
                let entry = ResourceDataEntryData {
                    structure: ResourceDataStruct::new(py, &(d, child.file_offset()))?,
                    lang: e.name_field & 0x3FF,
                    sublang: e.name_field >> 10,
                };
                (None, Some(Py::new(py, entry)?))
            }
        };
        let name = e
            .name
            .as_ref()
            .map(|s| {
                let string = s.as_deref().map(|s| bytes(py, s));
                let rva_ptr = place.base + i64::from(e.name_field & 0x7FFF_FFFF);
                Py::new(py, ResourceName { string, rva_ptr })
            })
            .transpose()?;
        Ok(ResourceDirEntryData {
            structure: ResourceEntryStruct::new(py, &(e, place.file_offset()))?,
            id: e.name.is_none().then_some(e.name_field),
            name,
            directory,
            data,
        })
    }
}
