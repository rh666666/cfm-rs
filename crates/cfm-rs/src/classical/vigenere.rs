//! 维吉尼亚密码。

use crate::{Error, Result};

/// 用循环 `key` 加密 `plaintext`。
///
/// `key` 先过滤为 ASCII 字母并转大写；只处理 ASCII 字母，保留原有大小写，
/// 非字母原样输出且不消耗密钥下标。
///
/// # Errors
///
/// 当 `key` 过滤后不含任何字母时返回 [`Error::InvalidKey`]。
pub fn encrypt(plaintext: &str, key: &str) -> Result<String> {
    let shifts = normalize_key(key)?;
    Ok(shift_text(plaintext, &shifts, false))
}

/// 用循环 `key` 解密 `ciphertext`。
///
/// `key` 先过滤为 ASCII 字母并转大写；只处理 ASCII 字母，保留原有大小写，
/// 非字母原样输出且不消耗密钥下标。
///
/// # Errors
///
/// 当 `key` 过滤后不含任何字母时返回 [`Error::InvalidKey`]。
pub fn decrypt(ciphertext: &str, key: &str) -> Result<String> {
    let shifts = normalize_key(key)?;
    Ok(shift_text(ciphertext, &shifts, true))
}

/// 过滤 `key` 为 ASCII 字母并转成 `A=0..Z=25` 的位移序列。
fn normalize_key(key: &str) -> Result<Vec<u8>> {
    let shifts: Vec<u8> = key
        .chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .map(|ch| ch.to_ascii_uppercase() as u8 - b'A')
        .collect();
    if shifts.is_empty() {
        return Err(Error::InvalidKey(
            "key must contain at least one letter".into(),
        ));
    }
    Ok(shifts)
}

/// 按循环位移序列平移字母，`decrypt` 为真时反向平移。
fn shift_text(text: &str, shifts: &[u8], decrypt: bool) -> String {
    let mut key_index = 0usize;
    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_alphabetic() {
            let base = if ch.is_ascii_uppercase() { b'A' } else { b'a' };
            let value = i32::from(ch as u8 - base);
            let shift = i32::from(shifts[key_index % shifts.len()]);
            let shifted = if decrypt {
                value - shift
            } else {
                value + shift
            };
            output.push(char::from(base + shifted.rem_euclid(26) as u8));
            key_index += 1;
        } else {
            output.push(ch);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt};
    use crate::Error;

    #[test]
    fn encrypts_hello() {
        assert_eq!(encrypt("hello", "key").unwrap(), "rijvs");
    }

    #[test]
    fn preserves_case_and_round_trips() {
        let text = "Hello, World!";
        let cipher = encrypt(text, "key").unwrap();
        assert_eq!(decrypt(&cipher, "key").unwrap(), text);
    }

    #[test]
    fn rejects_key_without_letters() {
        assert!(matches!(
            encrypt("hello", "123!"),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(decrypt("hello", ""), Err(Error::InvalidKey(_))));
    }

    #[test]
    fn filters_non_letters_from_key() {
        assert_eq!(
            encrypt("hello", "k-e_y!").unwrap(),
            encrypt("hello", "key").unwrap()
        );
    }
}
