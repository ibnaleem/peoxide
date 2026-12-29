use std::sync::Arc;

use peoxide_core::{StringEntry, StringTable, layout};
use pyo3::IntoPyObjectExt;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::structure::Structure;
use crate::{bytes, list, missing};

py_class!(
    VersionInfoStruct from peoxide_core::VersionInfo as (py, c),
    Structure::new(&layout::VERSION_INFO, c.header.file_offset) => {
    Length: u16 = c.header.length,
    ValueLength: u16 = c.header.value_length,
    Type: u16 = c.header.type_,
    Key: Py<PyBytes> = bytes(py, &c.key),
});

py_class!(
    FixedFileInfoStruct from peoxide_core::FixedFileInfo as (py, c),
    Structure::new(&layout::FIXED_FILE_INFO, c.file_offset) => {
    Signature: u32 = c.signature,
    StrucVersion: u32 = c.struc_version,
    FileVersionMS: u32 = c.file_version_ms,
    FileVersionLS: u32 = c.file_version_ls,
    ProductVersionMS: u32 = c.product_version_ms,
    ProductVersionLS: u32 = c.product_version_ls,
    FileFlagsMask: u32 = c.file_flags_mask,
    FileFlags: u32 = c.file_flags,
    FileOS: u32 = c.file_os,
    FileType: u32 = c.file_type,
    FileSubtype: u32 = c.file_subtype,
    FileDateMS: u32 = c.file_date_ms,
    FileDateLS: u32 = c.file_date_ls,
});

/// A dict with what `value` makes of each string in the table, under the string's key.
fn strings_dict<'py, V: IntoPyObject<'py>>(
    py: Python<'py>,
    table: &StringTable,
    value: impl Fn(&StringEntry) -> V,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    for entry in &table.entries {
        dict.set_item(PyBytes::new(py, &entry.key), value(entry))?;
    }
    Ok(dict.unbind())
}

#[pyclass(frozen, extends = Structure, module = "peoxide")]
struct StringTableStruct {
    #[pyo3(get)]
    Length: u16,
    #[pyo3(get)]
    ValueLength: u16,
    #[pyo3(get)]
    Type: u16,
    #[pyo3(get)]
    LangID: Py<PyBytes>,
    #[pyo3(get)]
    entries: Py<PyDict>,
    table: Arc<StringTable>,
    /// Built on first access, like `entries_lengths`, because few callers want them.
    entries_offsets: PyOnceLock<Py<PyDict>>,
    entries_lengths: PyOnceLock<Py<PyDict>>,
}

impl StringTableStruct {
    fn new(py: Python<'_>, table: &Arc<StringTable>) -> PyResult<Py<Self>> {
        let header = table.header;
        let base = Structure::new(&layout::STRING_TABLE, header.file_offset);
        let fields = StringTableStruct {
            Length: header.length,
            ValueLength: header.value_length,
            Type: header.type_,
            LangID: bytes(py, &table.lang_id),
            entries: strings_dict(py, table, |e| PyBytes::new(py, &e.value))?,
            table: Arc::clone(table),
            entries_offsets: PyOnceLock::new(),
            entries_lengths: PyOnceLock::new(),
        };
        Py::new(py, (fields, base))
    }
}

#[pymethods]
impl StringTableStruct {
    /// Where each string's key and value start in the file.
    #[getter]
    fn entries_offsets(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        self.entries_offsets
            .get_or_try_init(py, || {
                strings_dict(py, &self.table, |e| (e.key_offset, e.value_offset))
            })
            .map(|d| d.clone_ref(py))
    }

    /// The lengths of each string's key and value in `entries`, in bytes.
    #[getter]
    fn entries_lengths(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        self.entries_lengths
            .get_or_try_init(py, || {
                strings_dict(py, &self.table, |e| (e.key.len(), e.value.len()))
            })
            .map(|d| d.clone_ref(py))
    }
}

/// `entry` is missing, as in pefile, when the Var holds no complete word pair.
#[pyclass(frozen, extends = Structure, module = "peoxide")]
struct VarStruct {
    #[pyo3(get)]
    Length: u16,
    #[pyo3(get)]
    ValueLength: u16,
    #[pyo3(get)]
    Type: u16,
    entry: Option<Py<PyDict>>,
}

impl VarStruct {
    fn new(py: Python<'_>, v: &peoxide_core::Var) -> PyResult<Py<Self>> {
        let entry = v
            .entry
            .as_ref()
            .map(|(name, words)| -> PyResult<_> {
                let dict = PyDict::new(py);
                dict.set_item(PyBytes::new(py, name), words)?;
                Ok(dict.unbind())
            })
            .transpose()?;
        let base = Structure::new(&layout::VAR, v.header.file_offset);
        Py::new(
            py,
            (
                VarStruct {
                    Length: v.header.length,
                    ValueLength: v.header.value_length,
                    Type: v.header.type_,
                    entry,
                },
                base,
            ),
        )
    }
}

#[pymethods]
impl VarStruct {
    #[getter]
    fn entry(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        missing(&self.entry, py, "entry")
    }
}

/// A StringFileInfo or VarFileInfo block. `StringTable` and `Var` exist only where pefile
/// sets them.
#[pyclass(frozen, extends = Structure, module = "peoxide")]
struct FileInfoStruct {
    #[pyo3(get)]
    Length: u16,
    #[pyo3(get)]
    ValueLength: u16,
    #[pyo3(get)]
    Type: u16,
    #[pyo3(get)]
    Key: Py<PyBytes>,
    string_table: Option<Py<PyList>>,
    var: Option<Py<PyList>>,
}

impl FileInfoStruct {
    fn new(py: Python<'_>, f: &peoxide_core::FileInfo) -> PyResult<Py<Self>> {
        // pefile names a block StringFileInfo until it finds out that it is the other kind.
        let layout = if f.key.starts_with(b"VarFileInfo") {
            &layout::VAR_FILE_INFO
        } else {
            &layout::STRING_FILE_INFO
        };
        let base = Structure::new(layout, f.header.file_offset);
        Py::new(
            py,
            (
                FileInfoStruct {
                    Length: f.header.length,
                    ValueLength: f.header.value_length,
                    Type: f.header.type_,
                    Key: bytes(py, &f.key),
                    string_table: f
                        .string_table
                        .as_ref()
                        .map(|t| list(py, t, StringTableStruct::new))
                        .transpose()?,
                    var: f
                        .var
                        .as_ref()
                        .map(|v| list(py, v, VarStruct::new))
                        .transpose()?,
                },
                base,
            ),
        )
    }
}

#[pymethods]
impl FileInfoStruct {
    #[getter]
    fn StringTable(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        missing(&self.string_table, py, "StringTable")
    }

    #[getter]
    fn Var(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        missing(&self.var, py, "Var")
    }
}

/// pefile's three version attributes, each `None` where pefile leaves it undefined.
pub(crate) struct VersionLists {
    pub(crate) vs_versioninfo: Option<Py<PyList>>,
    pub(crate) vs_fixedfileinfo: Option<Py<PyList>>,
    pub(crate) file_info: Option<Py<PyList>>,
}

impl VersionLists {
    pub(crate) fn new(py: Python<'_>, v: &peoxide_core::Version) -> PyResult<Self> {
        let file_info = v
            .file_info
            .as_ref()
            .map(|lists| {
                let inner = lists
                    .iter()
                    .map(|blocks| list(py, blocks, FileInfoStruct::new))
                    .collect::<PyResult<Vec<_>>>()?;
                Ok::<_, PyErr>(PyList::new(py, inner)?.unbind())
            })
            .transpose()?;
        Ok(VersionLists {
            vs_versioninfo: v
                .vs_versioninfo
                .as_ref()
                .map(|l| list(py, l, VersionInfoStruct::new))
                .transpose()?,
            vs_fixedfileinfo: v
                .vs_fixedfileinfo
                .as_ref()
                .map(|l| list(py, l, FixedFileInfoStruct::new))
                .transpose()?,
            file_info,
        })
    }
}
