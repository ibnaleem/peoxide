#![allow(non_snake_case)] // Python attribute names follow pefile (e_lfanew, NumberOfSections, ...)

use pyo3::create_exception;
use pyo3::exceptions::{PyAttributeError, PyException, PyOverflowError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

create_exception!(
    peoxide,
    PEFormatError,
    PyException,
    "The data is not a valid PE file."
);

/// Defines a frozen, read-only Python class plus `new(py, core)`, which builds every field
/// from the given expression. The caller names the `py` and core bindings the expressions use.
///
/// Fields hold finished Python objects, so PyO3 exposes them as struct members, which CPython
/// reads without calling into Rust or allocating. A `u32` field would build a new `int` on
/// every read.
///
/// With a `Structure` after the bindings the class extends it, and `new` returns the object.
macro_rules! py_class {
    (
        $(#[$meta:meta])*
        $name:ident $([$($option:ident),*])? from $core:ty as ($py:ident, $c:ident), $base:expr => {
            $($field:ident: $ty:ty = $value:expr),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[pyclass(frozen, get_all, extends = crate::structure::Structure, module = "peoxide" $($(, $option)*)?)]
        pub(crate) struct $name { $($field: Py<PyAny>),* }

        impl $name {
            pub(crate) fn new($py: Python<'_>, $c: &$core) -> PyResult<Py<Self>> {
                let fields = Self {
                    $($field: { let value: $ty = $value; value.into_py_any($py)? }),*
                };
                Py::new($py, (fields, $base))
            }
        }
    };
    (
        $(#[$meta:meta])*
        $name:ident $([$($option:ident),*])? from $core:ty as ($py:ident, $c:ident) {
            $($field:ident: $ty:ty = $value:expr),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[pyclass(frozen, get_all, module = "peoxide" $($(, $option)*)?)]
        pub(crate) struct $name { $($field: Py<PyAny>),* }

        impl $name {
            #[allow(unused_variables)]
            pub(crate) fn new($py: Python<'_>, $c: &$core) -> PyResult<Self> {
                Ok(Self { $($field: { let value: $ty = $value; value.into_py_any($py)? }),* })
            }
        }
    };
}

#[rustfmt::skip]
mod constants;
mod data;
mod directories;
mod exception;
mod flags;
mod headers;
mod load_config;
mod pe;
mod resource;
mod section;
mod structure;
mod version;

use pe::PE;

/// Runs code that calls into the core parser, turning a panic into `PEFormatError`. A panic
/// would reach Python as PanicException, which slips past `except Exception`.
fn no_panic<T>(f: impl FnOnce() -> T) -> PyResult<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|_| {
        PEFormatError::new_err(
            "internal peoxide error while reading this file; please report it, \
             with the file, at https://github.com/ibnaleem/peoxide/issues",
        )
    })
}

fn bytes(py: Python<'_>, b: &[u8]) -> Py<PyBytes> {
    PyBytes::new(py, b).unbind()
}

fn list<'py, T, C: IntoPyObject<'py>>(
    py: Python<'py>,
    items: &[T],
    mut new: impl FnMut(Python<'py>, &T) -> PyResult<C>,
) -> PyResult<Py<PyList>> {
    let objects = items
        .iter()
        .map(|i| new(py, i))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(PyList::new(py, objects)?.unbind())
}

fn missing<T>(value: &Option<Py<T>>, py: Python<'_>, name: &str) -> PyResult<Py<T>> {
    value
        .as_ref()
        .map(|v| v.clone_ref(py))
        .ok_or_else(|| PyAttributeError::new_err(name.to_owned()))
}

fn hexdigest(py: Python<'_>, algorithm: &str, data: &[u8]) -> PyResult<String> {
    py.import("hashlib")?
        .call_method1("new", (algorithm, PyBytes::new(py, data)))?
        .call_method0("hexdigest")?
        .extract()
}

/// A Python integer as an `i64`, pinned to the nearest end of the range when it does not fit.
/// No address or length that large can be inside a file, so the caller treats it as out of
/// range, where an `OverflowError` would surprise code written for pefile.
struct SaturatingI64(i64);

impl<'a, 'py> FromPyObject<'a, 'py> for SaturatingI64 {
    type Error = PyErr;

    fn extract(value: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        match value.extract::<i64>() {
            Err(e) if e.is_instance_of::<PyOverflowError>(value.py()) => {
                Ok(Self(if value.lt(0)? { i64::MIN } else { i64::MAX }))
            }
            other => other.map(Self),
        }
    }
}

#[pymodule]
fn peoxide(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PE>()?;
    m.add("PEFormatError", m.py().get_type::<PEFormatError>())?;
    add_constants(m)
}

/// pefile's module-level constants, built as pefile builds them so that keys, values and
/// insertion order match. Each lookup table shares its names and values with the tuples of
/// the list it comes from.
fn add_constants(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    for &(attribute, source_list, pairs) in constants::TWO_WAY {
        let pairs = PyList::new(py, pairs)?;
        // pefile's `two_way_dict`: every value to its last name, then every name to its value.
        let dict = PyDict::new(py);
        for pair in &pairs {
            dict.set_item(pair.get_item(1)?, pair.get_item(0)?)?;
        }
        dict.call_method1("update", (&pairs,))?;
        m.add(attribute, dict)?;
        m.add(source_list, pairs)?;
    }
    let pairs = PyList::new(py, constants::SUBLANG)?;
    let sublang = PyDict::new(py);
    sublang.call_method1("update", (&pairs,))?;
    for pair in &pairs {
        let (name, value) = (pair.get_item(0)?, pair.get_item(1)?);
        match sublang.get_item(&value)? {
            Some(names) => names.cast_into::<PyList>()?.append(name)?,
            None => sublang.set_item(value, PyList::new(py, [name])?)?,
        }
    }
    m.add("SUBLANG", sublang)?;
    m.add("sublang", pairs)?;
    for &(name, value) in constants::INTS {
        m.add(name, value)?;
    }
    for &(name, value) in constants::BYTES {
        m.add(name, PyBytes::new(py, value))?;
    }
    let sizes = PyDict::new(py);
    for &(name, size) in constants::STRUCT_SIZEOF_TYPES {
        sizes.set_item(name, size)?;
    }
    m.add("STRUCT_SIZEOF_TYPES", sizes)?;
    // pefile's default for the `fast_load` argument, which `PE` accepts and ignores.
    m.add("fast_load", false)
}
