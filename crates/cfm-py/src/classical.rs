//! [`cfm_rs::classical`] 的 Python 绑定。

use cfm_rs::Error;
use cfm_rs::classical::playfair::PlayfairTable;
use cfm_rs::math::matrix::Matrix;
use pyo3::prelude::*;

use crate::error::to_py_err;

/// 用仿射密码 `y = (a * x + b) mod 26` 加密。
#[pyfunction]
fn affine_encrypt(text: &str, a: i32, b: i32) -> PyResult<String> {
    cfm_rs::classical::affine::encrypt(text, a, b).map_err(to_py_err)
}

/// 用仿射密码解密。
#[pyfunction]
fn affine_decrypt(text: &str, a: i32, b: i32) -> PyResult<String> {
    cfm_rs::classical::affine::decrypt(text, a, b).map_err(to_py_err)
}

/// 由密钥推导带密钥单表代替的 26 字母密文字母表。
#[pyfunction]
fn keyed_sub_build_alphabet(key: &str) -> PyResult<Vec<char>> {
    cfm_rs::classical::keyed_sub::build_alphabet(key).map_err(to_py_err)
}

/// 用带密钥单表代替加密。
#[pyfunction]
fn keyed_sub_encrypt(text: &str, key: &str) -> PyResult<String> {
    cfm_rs::classical::keyed_sub::encrypt(text, key).map_err(to_py_err)
}

/// 用带密钥单表代替解密。
#[pyfunction]
fn keyed_sub_decrypt(text: &str, key: &str) -> PyResult<String> {
    cfm_rs::classical::keyed_sub::decrypt(text, key).map_err(to_py_err)
}

/// 用维吉尼亚密码加密。
#[pyfunction]
fn vigenere_encrypt(text: &str, key: &str) -> PyResult<String> {
    cfm_rs::classical::vigenere::encrypt(text, key).map_err(to_py_err)
}

/// 用维吉尼亚密码解密。
#[pyfunction]
fn vigenere_decrypt(text: &str, key: &str) -> PyResult<String> {
    cfm_rs::classical::vigenere::decrypt(text, key).map_err(to_py_err)
}

/// 由 `key` 与填充字母 `filler` 建表后用 Playfair 密码加密。
#[pyfunction]
#[pyo3(signature = (text, key, filler = 'X'))]
fn playfair_encrypt(text: &str, key: &str, filler: char) -> PyResult<String> {
    let table = PlayfairTable::new(key, filler).map_err(to_py_err)?;
    cfm_rs::classical::playfair::encrypt(text, &table).map_err(to_py_err)
}

/// 由 `key` 与填充字母 `filler` 建表后用 Playfair 密码解密。
#[pyfunction]
#[pyo3(signature = (text, key, filler = 'X'))]
fn playfair_decrypt(text: &str, key: &str, filler: char) -> PyResult<String> {
    let table = PlayfairTable::new(key, filler).map_err(to_py_err)?;
    cfm_rs::classical::playfair::decrypt(text, &table).map_err(to_py_err)
}

/// 把二维整数密钥转成模 26 的方阵，非方阵或空矩阵报错。
fn square_u8_matrix(rows: &[Vec<i64>]) -> PyResult<Matrix<u8>> {
    let n = rows.len();
    if n == 0 {
        return Err(to_py_err(Error::InvalidDimension(
            "key matrix must not be empty".into(),
        )));
    }
    let cols = rows[0].len();
    if cols == 0 || cols != n || rows.iter().any(|row| row.len() != cols) {
        return Err(to_py_err(Error::InvalidDimension(
            "key matrix must be a non-empty square".into(),
        )));
    }
    let data: Vec<u8> = rows
        .iter()
        .flat_map(|row| row.iter().map(|&value| value.rem_euclid(26) as u8))
        .collect();
    Matrix::new(n, cols, data).map_err(to_py_err)
}

/// 用希尔密码加密，`key` 为模 26 的方阵。
#[pyfunction]
fn hill_encrypt(text: &str, key: Vec<Vec<i64>>) -> PyResult<String> {
    let matrix = square_u8_matrix(&key)?;
    cfm_rs::classical::hill::encrypt(text, &matrix).map_err(to_py_err)
}

/// 用希尔密码解密，`key` 为模 26 的方阵。
#[pyfunction]
fn hill_decrypt(text: &str, key: Vec<Vec<i64>>) -> PyResult<String> {
    let matrix = square_u8_matrix(&key)?;
    cfm_rs::classical::hill::decrypt(text, &matrix).map_err(to_py_err)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(affine_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(affine_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keyed_sub_build_alphabet, m)?)?;
    m.add_function(wrap_pyfunction!(keyed_sub_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keyed_sub_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(vigenere_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(vigenere_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(playfair_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(playfair_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(hill_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(hill_decrypt, m)?)?;
    Ok(())
}
