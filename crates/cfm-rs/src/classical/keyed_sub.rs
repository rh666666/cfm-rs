//! 带密钥的单表代替密码。

use crate::Result;

/// 由 `key` 推导 26 字母密文字母表。
///
/// 取 `key` 中的 ASCII 字母并转小写，按首次出现去重，再按 `a..z` 顺序补上
/// 未出现的字母，返回恰好 26 个小写字母；空 `key` 得到 `a..z`。
///
/// # Errors
///
/// 当前实现不会失败，保留 [`Result`] 以便未来扩展。
pub fn build_alphabet(key: &str) -> Result<Vec<char>> {
    let mut alphabet: Vec<char> = Vec::with_capacity(26);
    for ch in key.chars() {
        if ch.is_ascii_alphabetic() {
            let lower = ch.to_ascii_lowercase();
            if !alphabet.contains(&lower) {
                alphabet.push(lower);
            }
        }
    }
    for ch in 'a'..='z' {
        if !alphabet.contains(&ch) {
            alphabet.push(ch);
        }
    }
    Ok(alphabet)
}

/// 使用由 `key` 推导的字母表加密。
///
/// 仅处理 ASCII 字母，保留原有大小写，非字母原样输出。
///
/// # Errors
///
/// 见 [`build_alphabet`]。
pub fn encrypt(plaintext: &str, key: &str) -> Result<String> {
    let alphabet = build_alphabet(key)?;
    Ok(plaintext
        .chars()
        .map(|ch| substitute(ch, |index| alphabet[index]))
        .collect())
}

/// 使用由 `key` 推导的字母表解密。
///
/// 仅处理 ASCII 字母，保留原有大小写，非字母原样输出。
///
/// # Errors
///
/// 见 [`build_alphabet`]。
pub fn decrypt(ciphertext: &str, key: &str) -> Result<String> {
    let alphabet = build_alphabet(key)?;
    let mut inverse = ['a'; 26];
    for (index, &ch) in alphabet.iter().enumerate() {
        inverse[(ch as u8 - b'a') as usize] = char::from(b'a' + index as u8);
    }
    Ok(ciphertext
        .chars()
        .map(|ch| substitute(ch, |index| inverse[index]))
        .collect())
}

/// 对单个字母应用 `mapping`，非字母原样保留，大小写保持不变。
fn substitute<F>(ch: char, mapping: F) -> char
where
    F: Fn(usize) -> char,
{
    if !ch.is_ascii_alphabetic() {
        return ch;
    }
    let lower = ch.to_ascii_lowercase();
    let mapped = mapping((lower as u8 - b'a') as usize);
    if ch.is_ascii_uppercase() {
        mapped.to_ascii_uppercase()
    } else {
        mapped
    }
}

#[cfg(test)]
mod tests {
    use super::{build_alphabet, decrypt, encrypt};

    #[test]
    fn builds_keyed_alphabet() {
        let expected: Vec<char> = vec![
            'k', 'e', 'y', 'a', 'b', 'c', 'd', 'f', 'g', 'h', 'i', 'j', 'l', 'm', 'n', 'o', 'p',
            'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'z',
        ];
        assert_eq!(build_alphabet("key").unwrap(), expected);
    }

    #[test]
    fn empty_key_builds_identity_alphabet() {
        let expected: Vec<char> = ('a'..='z').collect();
        assert_eq!(build_alphabet("").unwrap(), expected);
    }

    #[test]
    fn encrypts_hello() {
        assert_eq!(encrypt("hello", "key").unwrap(), "fbjjn");
    }

    #[test]
    fn preserves_case_and_round_trips() {
        let text = "Hello, World!";
        let cipher = encrypt(text, "key").unwrap();
        assert_eq!(decrypt(&cipher, "key").unwrap(), text);
    }

    #[test]
    fn deduplicates_repeated_key_letters() {
        assert_eq!(
            build_alphabet("keykey").unwrap(),
            build_alphabet("key").unwrap()
        );
    }
}
