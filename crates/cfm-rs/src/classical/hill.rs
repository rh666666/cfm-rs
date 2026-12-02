//! 希尔密码，依赖 [`crate::math::matrix`]。

use crate::math::matrix::Matrix;
use crate::math::modular::mod_inv;
use crate::{Error, Result};

/// 使用 NxN 密钥矩阵加密 `plaintext`。
///
/// 文本先过滤为 ASCII 字母并转大写，再用 `X` 补齐到矩阵阶数的整数倍。
///
/// # Errors
///
/// 密钥非方阵返回 [`Error::InvalidDimension`]；密钥在模 26 下不可逆返回
/// [`Error::NonInvertibleMatrix`]。
pub fn encrypt(plaintext: &str, key: &Matrix<u8>) -> Result<String> {
    prepare_key(key)?;
    let n = key.rows();
    let mut letters = preprocess(plaintext);
    let padding = (n - letters.len() % n) % n;
    letters.resize(letters.len() + padding, b'X' - b'A');
    let mut output = String::with_capacity(letters.len());
    for chunk in letters.chunks(n) {
        let block = Matrix::new(1, n, chunk.to_vec())?;
        let encrypted = block.mul_mod(key, 26)?;
        append_row(&mut output, &encrypted, n)?;
    }
    Ok(output)
}

/// 使用密钥矩阵模 26 的逆解密 `ciphertext`。
///
/// 结果保留加密时补入的填充字母，不剥离填充。
///
/// # Errors
///
/// 密钥非方阵返回 [`Error::InvalidDimension`]；密钥在模 26 下不可逆返回
/// [`Error::NonInvertibleMatrix`]；密文规范化后长度不是矩阵阶数的整数倍返回
/// [`Error::InvalidInput`]。
pub fn decrypt(ciphertext: &str, key: &Matrix<u8>) -> Result<String> {
    let reduced = prepare_key(key)?;
    let n = key.rows();
    let letters = preprocess(ciphertext);
    if letters.len() % n != 0 {
        return Err(Error::InvalidInput(format!(
            "ciphertext length {} is not a multiple of {n}",
            letters.len()
        )));
    }
    let inverse = reduced.inverse_mod(26)?;
    let mut inverse_data = Vec::with_capacity(n * n);
    for row in 0..n {
        for col in 0..n {
            let value = element(&inverse, row, col)?;
            inverse_data.push(u8::try_from(value.rem_euclid(26)).map_err(|_| Error::Overflow)?);
        }
    }
    let inverse_key = Matrix::new(n, n, inverse_data)?;
    let mut output = String::with_capacity(letters.len());
    for chunk in letters.chunks(n) {
        let block = Matrix::new(1, n, chunk.to_vec())?;
        let decrypted = block.mul_mod(&inverse_key, 26)?;
        append_row(&mut output, &decrypted, n)?;
    }
    Ok(output)
}

/// 校验密钥是方阵且在模 26 下可逆，返回元素已归约的 `i64` 副本。
fn prepare_key(key: &Matrix<u8>) -> Result<Matrix<i64>> {
    if key.rows() != key.cols() {
        return Err(Error::InvalidDimension(format!(
            "hill key must be square, got {}x{}",
            key.rows(),
            key.cols()
        )));
    }
    let (rows, cols) = (key.rows(), key.cols());
    let mut data = Vec::with_capacity(rows * cols);
    for row in 0..rows {
        for col in 0..cols {
            data.push(i64::from(element(key, row, col)?).rem_euclid(26));
        }
    }
    let reduced = Matrix::new(rows, cols, data)?;
    let det = reduced.det()?;
    mod_inv(det.rem_euclid(26), 26)?;
    Ok(reduced)
}

/// 只保留 ASCII 字母并转大写，映射为 `A=0..Z=25`。
fn preprocess(text: &str) -> Vec<u8> {
    text.chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .map(|ch| ch.to_ascii_uppercase() as u8 - b'A')
        .collect()
}

/// 读取矩阵元素，越界时返回错误。
fn element<T: Copy>(matrix: &Matrix<T>, row: usize, col: usize) -> Result<T> {
    matrix
        .get(row, col)
        .copied()
        .ok_or_else(|| Error::InvalidDimension(format!("element ({row}, {col}) is out of range")))
}

/// 把 1xN 矩阵的每个元素转成字母追加到 `output`。
fn append_row(output: &mut String, row: &Matrix<u8>, cols: usize) -> Result<()> {
    for col in 0..cols {
        output.push(char::from(b'A' + element(row, 0, col)?));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt};
    use crate::Error;
    use crate::math::matrix::Matrix;

    fn key() -> Matrix<u8> {
        Matrix::new(2, 2, vec![11, 8, 3, 7]).unwrap()
    }

    #[test]
    fn encrypts_hi() {
        assert_eq!(encrypt("hi", &key()).unwrap(), "XI");
    }

    #[test]
    fn round_trips_hi() {
        let cipher = encrypt("hi", &key()).unwrap();
        assert_eq!(decrypt(&cipher, &key()).unwrap(), "HI");
    }

    #[test]
    fn round_trips_longer_text_with_padding() {
        let cipher = encrypt("HELLO!", &key()).unwrap();
        assert_eq!(cipher.len(), 6);
        let plain = decrypt(&cipher, &key()).unwrap();
        assert!(plain.starts_with("HELLO"), "got {plain}");
    }

    #[test]
    fn rejects_non_square_key() {
        let key = Matrix::new(2, 3, vec![1u8, 2, 3, 4, 5, 6]).unwrap();
        assert!(matches!(
            encrypt("hi", &key),
            Err(Error::InvalidDimension(_))
        ));
        assert!(matches!(
            decrypt("hi", &key),
            Err(Error::InvalidDimension(_))
        ));
    }

    #[test]
    fn rejects_non_invertible_key() {
        let key = Matrix::new(2, 2, vec![1u8, 2, 2, 4]).unwrap();
        assert!(matches!(
            encrypt("hi", &key),
            Err(Error::NonInvertibleMatrix)
        ));
        assert!(matches!(
            decrypt("hi", &key),
            Err(Error::NonInvertibleMatrix)
        ));
    }
}
