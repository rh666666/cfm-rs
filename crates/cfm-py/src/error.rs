//! 核心错误到 Python 异常的映射。

use pyo3::PyErr;
use pyo3::exceptions::{PyNotImplementedError, PyOverflowError, PyValueError};

pub(crate) fn to_py_err(err: cfm_rs::Error) -> PyErr {
    match &err {
        cfm_rs::Error::InvalidInput(_)
        | cfm_rs::Error::InvalidKey(_)
        | cfm_rs::Error::InvalidDimension(_)
        | cfm_rs::Error::NonInvertibleMatrix
        | cfm_rs::Error::UnsupportedKeyLength(_) => PyValueError::new_err(err.to_string()),
        cfm_rs::Error::Overflow => PyOverflowError::new_err(err.to_string()),
        cfm_rs::Error::NotImplemented(_) => PyNotImplementedError::new_err(err.to_string()),
    }
}
