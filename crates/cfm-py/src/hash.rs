//! [`cfm_rs::hash`] 的 Python 绑定。

use pyo3::prelude::*;

use crate::error::to_py_err;

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[pyfunction]
fn sha1_hex(data: &[u8]) -> PyResult<String> {
    let digest = cfm_rs::hash::sha1::digest(data).map_err(to_py_err)?;
    Ok(hex(&digest))
}

#[pyfunction]
fn sm3_hex(data: &[u8]) -> PyResult<String> {
    let digest = cfm_rs::hash::sm3::digest(data).map_err(to_py_err)?;
    Ok(hex(&digest))
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sha1_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_hex, m)?)?;
    Ok(())
}
