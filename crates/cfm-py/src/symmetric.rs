//! [`cfm_rs::symmetric`] 的 Python 绑定。

use cfm_rs::Error;
use cfm_rs::symmetric::aes::AesKeySize;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::error::to_py_err;

/// 用 RC4 加密或解密 `data`（RC4 对称）。
#[pyfunction]
fn rc4_crypt(data: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    cfm_rs::symmetric::rc4::crypt(data, key).map_err(to_py_err)
}

/// 由 `key` 生成 `len` 字节 RC4 密钥流。
#[pyfunction]
fn rc4_keystream(len: usize, key: &[u8]) -> PyResult<Vec<u8>> {
    cfm_rs::symmetric::rc4::keystream(len, key).map_err(to_py_err)
}

/// 由 `key` 与 `iv` 生成 `len` 字节 ZUC 密钥流。
#[pyfunction]
fn zuc_keystream(len: usize, key: &[u8], iv: &[u8]) -> PyResult<Vec<u8>> {
    cfm_rs::symmetric::zuc::keystream(len, key, iv).map_err(to_py_err)
}

/// 由密钥字节数选择 AES 密钥规格。
fn aes_key_size(key: &[u8]) -> PyResult<AesKeySize> {
    match key.len() {
        16 => Ok(AesKeySize::Aes128),
        24 => Ok(AesKeySize::Aes192),
        32 => Ok(AesKeySize::Aes256),
        other => Err(to_py_err(Error::UnsupportedKeyLength(other))),
    }
}

/// 以 ECB 模式加密一个 16 字节 AES 分组。
#[pyfunction]
fn aes_encrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 16] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 16 bytes"))?;
    let size = aes_key_size(key)?;
    let out = cfm_rs::symmetric::aes::encrypt_ecb(&block, key, size).map_err(to_py_err)?;
    Ok(out.to_vec())
}

/// 以 ECB 模式解密一个 16 字节 AES 分组。
#[pyfunction]
fn aes_decrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 16] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 16 bytes"))?;
    let size = aes_key_size(key)?;
    let out = cfm_rs::symmetric::aes::decrypt_ecb(&block, key, size).map_err(to_py_err)?;
    Ok(out.to_vec())
}

/// 以 ECB 模式加密一个 8 字节 DES 分组。
#[pyfunction]
fn des_encrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 8] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 8 bytes"))?;
    let key: [u8; 8] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be exactly 8 bytes"))?;
    let out = cfm_rs::symmetric::des::encrypt_ecb(&block, &key).map_err(to_py_err)?;
    Ok(out.to_vec())
}

/// 以 ECB 模式解密一个 8 字节 DES 分组。
#[pyfunction]
fn des_decrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 8] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 8 bytes"))?;
    let key: [u8; 8] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be exactly 8 bytes"))?;
    let out = cfm_rs::symmetric::des::decrypt_ecb(&block, &key).map_err(to_py_err)?;
    Ok(out.to_vec())
}

/// 以 ECB 模式加密一个 16 字节 SM4 分组。
#[pyfunction]
fn sm4_encrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 16] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 16 bytes"))?;
    let key: [u8; 16] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be exactly 16 bytes"))?;
    let out = cfm_rs::symmetric::sm4::encrypt_ecb(&block, &key).map_err(to_py_err)?;
    Ok(out.to_vec())
}

/// 以 ECB 模式解密一个 16 字节 SM4 分组。
#[pyfunction]
fn sm4_decrypt_ecb(block: &[u8], key: &[u8]) -> PyResult<Vec<u8>> {
    let block: [u8; 16] = block
        .try_into()
        .map_err(|_| PyValueError::new_err("block must be exactly 16 bytes"))?;
    let key: [u8; 16] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("key must be exactly 16 bytes"))?;
    let out = cfm_rs::symmetric::sm4::decrypt_ecb(&block, &key).map_err(to_py_err)?;
    Ok(out.to_vec())
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(rc4_crypt, m)?)?;
    m.add_function(wrap_pyfunction!(rc4_keystream, m)?)?;
    m.add_function(wrap_pyfunction!(zuc_keystream, m)?)?;
    m.add_function(wrap_pyfunction!(aes_encrypt_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(aes_decrypt_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(des_encrypt_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(des_decrypt_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(sm4_encrypt_ecb, m)?)?;
    m.add_function(wrap_pyfunction!(sm4_decrypt_ecb, m)?)?;
    Ok(())
}
