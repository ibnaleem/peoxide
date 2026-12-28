use pyo3::PyClass;
use pyo3::prelude::*;

use crate::constants::Pairs;

/// Sets each flag on `object` as a plain attribute, as pefile does, so that reading
/// a flag is a dict lookup rather than a failed lookup followed by `__getattr__`. A class with
/// `__getattr__` also stops CPython from specialising reads of its other attributes.
pub(crate) fn with_flags<T: PyClass>(
    py: Python<'_>,
    object: Py<T>,
    flags: Pairs,
    field: u32,
) -> PyResult<Py<T>> {
    for &(name, mask) in flags {
        object.setattr(py, name, field & mask != 0)?;
    }
    Ok(object)
}
