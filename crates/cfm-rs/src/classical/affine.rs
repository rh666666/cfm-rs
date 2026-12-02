//! 26 个字母表上的仿射密码。

use crate::math::modular::{egcd, mod_inv};
use crate::{Error, Result};

/// 按 `y = (a * x + b) mod 26` 加密 `plaintext`。
///
/// 仅处理 ASCII 字母，保留原有大小写，非字母原样输出。
///
/// # Errors
///
/// 当 `a` 与 26 不互素时返回 [`Error::InvalidKey`]。
pub fn encrypt(plaintext: &str, a: i32, b: i32) -> Result<String> {
    let a = normalize_key(a)?;
    let b = b.rem_euclid(26);
    Ok(map_letters(plaintext, |x| (a * x + b).rem_euclid(26)))
}

/// 按 `x = a^-1 * (y - b) mod 26` 解密 `ciphertext`。
///
/// 仅处理 ASCII 字母，保留原有大小写，非字母原样输出。
///
/// # Errors
///
/// 当 `a` 与 26 不互素时返回 [`Error::InvalidKey`]。
pub fn decrypt(ciphertext: &str, a: i32, b: i32) -> Result<String> {
    let a = normalize_key(a)?;
    let b = b.rem_euclid(26);
    let inverse = mod_inv(i64::from(a), 26)? as i32;
    Ok(map_letters(ciphertext, |y| {
        (inverse * (y - b)).rem_euclid(26)
    }))
}

/// 校验 `a` 与 26 互素并归一化到 `[0, 26)`。
fn normalize_key(a: i32) -> Result<i32> {
    let a = a.rem_euclid(26);
    let (gcd, _, _) = egcd(i64::from(a), 26)?;
    if gcd != 1 {
        return Err(Error::InvalidKey(
            "affine key a must be coprime with 26".into(),
        ));
    }
    Ok(a)
}

/// 逐个字母应用 `f`，非字母原样保留，字母大小写保持不变。
fn map_letters<F>(text: &str, f: F) -> String
where
    F: Fn(i32) -> i32,
{
    text.chars()
        .map(|ch| {
            if ch.is_ascii_alphabetic() {
                let base = if ch.is_ascii_uppercase() { b'A' } else { b'a' };
                let x = i32::from(ch as u8 - base);
                char::from(base + f(x) as u8)
            } else {
                ch
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt};
    use crate::Error;

    #[test]
    fn encrypts_hello() {
        assert_eq!(encrypt("hello", 5, 8).unwrap(), "rclla");
    }

    #[test]
    fn preserves_case_and_round_trips() {
        let text = "Hello, World!";
        let cipher = encrypt(text, 5, 8).unwrap();
        assert_eq!(decrypt(&cipher, 5, 8).unwrap(), text);
    }

    #[test]
    fn rejects_non_coprime_key() {
        assert!(matches!(encrypt("hello", 2, 3), Err(Error::InvalidKey(_))));
        assert!(matches!(decrypt("hello", 2, 3), Err(Error::InvalidKey(_))));
    }

    #[test]
    fn handles_negative_b() {
        let cipher = encrypt("attack", 5, -8).unwrap();
        assert_eq!(decrypt(&cipher, 5, -8).unwrap(), "attack");
    }
}
