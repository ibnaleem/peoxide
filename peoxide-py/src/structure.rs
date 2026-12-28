//! What pefile's `Structure` offers on every structure and section, worked out on each call from
//! the type's `Layout`, the object's file offset and its own attributes.

use std::ops::ControlFlow;

use peoxide_core::layout::{Field, Layout};
use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

/// The fields pefile dumps with their date.
const TIMESTAMPS: [&str; 2] = ["TimeDateStamp", "dwTimeStamp"];

/// The base class of every structure and of `Section`.
#[pyclass(frozen, subclass, module = "peoxide")]
pub(crate) struct Structure {
    layout: &'static Layout,
    file_offset: i64,
}

impl Structure {
    pub(crate) fn new(layout: &'static Layout, file_offset: i64) -> Self {
        Structure {
            layout,
            file_offset,
        }
    }

    /// Calls `visit` with each field's offset, size and names, up to the first `Break`, and
    /// returns the structure's size, or that `Break`.
    fn walk<B>(
        slf: &Bound<'_, Self>,
        mut visit: impl FnMut(usize, &'static Field) -> PyResult<ControlFlow<B>>,
    ) -> PyResult<ControlFlow<B, usize>> {
        let mut offset = 0;
        for field in slf.get().layout.fields {
            let size = match field {
                Field::Value(size, _) | Field::Bits(size, _) => *size,
                Field::Tail(name) => match slf.getattr(*name)?.extract::<Option<&[u8]>>()? {
                    Some(bytes) => bytes.len(),
                    None => continue,
                },
                Field::UnwindCodes => {
                    let count: usize = slf.getattr("CountOfCodes")?.extract()?;
                    count.next_multiple_of(2) * 2
                }
            };
            if let ControlFlow::Break(found) = visit(offset, field)? {
                return Ok(ControlFlow::Break(found));
            }
            offset += size;
        }
        Ok(ControlFlow::Continue(offset))
    }

    /// Every name pefile lists, with its offset and value. The names of a union share both.
    fn values<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<Vec<(&'static str, usize, Bound<'py, PyAny>)>> {
        let mut values = Vec::new();
        let _ = Self::walk(slf, |offset, field| {
            for &name in names(field) {
                let source = match field {
                    Field::Value(_, names) => names[names.len() - 1],
                    _ => name,
                };
                values.push((name, offset, slf.getattr(source)?));
            }
            Ok(ControlFlow::<()>::Continue(()))
        })?;
        Ok(values)
    }

    fn field_offset(slf: &Bound<'_, Self>, field_name: &Bound<'_, PyAny>) -> PyResult<usize> {
        field_name.hash()?; // TypeError where pefile's dict lookup raises it
        let wanted: Option<&str> = field_name.extract().ok();
        let found = Self::walk(slf, |offset, field| {
            let here = wanted.is_some_and(|wanted| names(field).contains(&wanted));
            Ok(if here {
                ControlFlow::Break(offset)
            } else {
                ControlFlow::Continue(())
            })
        })?;
        match found {
            ControlFlow::Break(offset) => Ok(offset),
            ControlFlow::Continue(_) => Err(PyKeyError::new_err((field_name.clone().unbind(),))),
        }
    }

    pub(crate) fn dump_lines(slf: &Bound<'_, Self>) -> PyResult<Vec<String>> {
        let py = slf.py();
        let structure = slf.get();
        let mut lines = vec![format!("[{}]", structure.layout.name)];
        for (name, offset, value) in Self::values(slf)? {
            let value = if let Ok(bytes) = value.cast::<PyBytes>() {
                let bytes = bytes.as_bytes();
                let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                if name.starts_with("Signature") {
                    bytes[..end].iter().map(|b| format!("{b:02X}")).collect()
                } else {
                    escaped(&bytes[..end], |b| b.is_ascii_graphic())
                }
            } else {
                let number: u64 = value.extract()?;
                let prefix = if name.starts_with("Signature_") {
                    ""
                } else {
                    "0x"
                };
                let date = date(py, name, &value)?.unwrap_or_default();
                format!("{prefix}{number:<8X}{date}")
            };
            lines.push(format!(
                "0x{:<8} 0x{offset:<3X} {:<30} {value}",
                signed_hex(structure.file_offset + offset as i64),
                format!("{name}:"),
            ));
        }
        Ok(lines)
    }
}

#[pymethods]
impl Structure {
    #[getter]
    fn name(&self) -> &'static str {
        self.layout.name
    }

    /// The structure's size in the file, in bytes.
    fn sizeof(slf: &Bound<'_, Self>) -> PyResult<usize> {
        match Self::walk(slf, |_, _| Ok(ControlFlow::Continue(())))? {
            ControlFlow::Continue(size) | ControlFlow::Break(size) => Ok(size),
        }
    }

    fn get_file_offset(&self) -> i64 {
        self.file_offset
    }

    /// Where a field is in the file.
    fn get_field_absolute_offset(
        slf: &Bound<'_, Self>,
        field_name: &Bound<'_, PyAny>,
    ) -> PyResult<i64> {
        Ok(slf.get().file_offset + Self::field_offset(slf, field_name)? as i64)
    }

    /// Where a field is in the structure.
    fn get_field_relative_offset(
        slf: &Bound<'_, Self>,
        field_name: &Bound<'_, PyAny>,
    ) -> PyResult<usize> {
        Self::field_offset(slf, field_name)
    }

    /// Whether every byte of the structure is zero.
    fn all_zeroes(slf: &Bound<'_, Self>) -> PyResult<bool> {
        for (_, _, value) in Self::values(slf)? {
            let zero = match value.cast::<PyBytes>() {
                Ok(bytes) => bytes.as_bytes().iter().all(|&b| b == 0),
                Err(_) => !value.is_truthy()?,
            };
            if !zero {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The structure as lines of text. `indentation` is ignored, as in pefile.
    #[pyo3(signature = (indentation=None), text_signature = "($self, indentation=0)")]
    fn dump(
        slf: &Bound<'_, Self>,
        indentation: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<String>> {
        let _ = indentation;
        Self::dump_lines(slf)
    }

    /// The structure as a dict of its name and of each field's offsets and value.
    fn dump_dict<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyDict>> {
        let py = slf.py();
        let structure = slf.get();
        let dump = PyDict::new(py);
        dump.set_item("Structure", structure.layout.name)?;
        for (name, offset, value) in Self::values(slf)? {
            let field = PyDict::new(py);
            field.set_item("FileOffset", structure.file_offset + offset as i64)?;
            field.set_item("Offset", offset)?;
            if let Ok(bytes) = value.cast::<PyBytes>() {
                field.set_item("Value", escaped(bytes.as_bytes(), is_printable))?;
            } else if let Some(date) = date(py, name, &value)? {
                field.set_item("Value", format!("0x{:<8X}{date}", value.extract::<u64>()?))?;
            } else {
                field.set_item("Value", value)?;
            }
            dump.set_item(name, field)?;
        }
        Ok(dump)
    }

    fn __str__(slf: &Bound<'_, Self>) -> PyResult<String> {
        let lines: Vec<String> = slf.call_method0("dump")?.extract()?;
        Ok(lines.join("\n"))
    }
}

fn names(field: &'static Field) -> &'static [&'static str] {
    match field {
        Field::Value(_, names) | Field::Bits(_, names) => names,
        Field::Tail(name) => std::slice::from_ref(name),
        Field::UnwindCodes => &[],
    }
}

/// `" [Thu Jan  1 00:00:00 1970 UTC]"` for a timestamp field, `None` for any other.
fn date(py: Python<'_>, name: &str, value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    if !TIMESTAMPS.contains(&name) {
        return Ok(None);
    }
    let time = py.import("time")?;
    let date = time.call_method1("asctime", (time.call_method1("gmtime", (value,))?,))?;
    Ok(Some(format!(" [{date} UTC]")))
}

/// The bytes as text, with those not worth `keep`ing written as `\xNN`.
fn escaped(bytes: &[u8], keep: impl Fn(&u8) -> bool) -> String {
    let mut text = String::with_capacity(bytes.len());
    for byte in bytes {
        if keep(byte) {
            text.push(char::from(*byte));
        } else {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

/// Python's `string.printable`.
fn is_printable(byte: &u8) -> bool {
    matches!(byte, 0x20..=0x7E | 0x09..=0x0D)
}

/// Python's `%X`, which writes a negative number with a minus sign. A crafted version block can
/// lie before the start of the file.
fn signed_hex(number: i64) -> String {
    let sign = if number < 0 { "-" } else { "" };
    format!("{sign}{:X}", number.unsigned_abs())
}
