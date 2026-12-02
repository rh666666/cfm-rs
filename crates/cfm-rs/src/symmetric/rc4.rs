//! RC4 流密码。

use crate::{Error, Result};

/// 使用 `key` 对 `data` 加密或解密。
///
/// RC4 的加解密是同一操作，均为明文与密钥流逐字节异或。
///
/// # Errors
///
/// 当 `key` 为空时返回 [`Error::InvalidKey`]。
pub fn crypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let ks = keystream(data.len(), key)?;
    Ok(data.iter().zip(ks).map(|(b, k)| b ^ k).collect())
}

/// 由 `key` 生成 `len` 字节的 RC4 密钥流。
///
/// # Errors
///
/// 当 `key` 为空时返回 [`Error::InvalidKey`]。
pub fn keystream(len: usize, key: &[u8]) -> Result<Vec<u8>> {
    if key.is_empty() {
        return Err(Error::InvalidKey("rc4 key must not be empty".into()));
    }

    // KSA：用密钥打乱状态数组 S。
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0u8;
    #[allow(clippy::needless_range_loop)]
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }

    // PRGA：逐字节输出密钥流。
    let mut i = 0u8;
    let mut j = 0u8;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let idx = s[i as usize].wrapping_add(s[j as usize]);
        out.push(s[idx as usize]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{crypt, keystream};

    #[test]
    fn crypt_key_plaintext_matches_known_answer() {
        let ct = crypt(b"Plaintext", b"Key").unwrap();
        assert_eq!(ct, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
    }

    #[test]
    fn crypt_is_reversible() {
        let ct = crypt(b"Plaintext", b"Key").unwrap();
        let pt = crypt(&ct, b"Key").unwrap();
        assert_eq!(pt, b"Plaintext".to_vec());
    }

    #[test]
    fn crypt_wiki_pedia_matches_known_answer() {
        let ct = crypt(b"pedia", b"Wiki").unwrap();
        assert_eq!(ct, [0x10, 0x21, 0xbf, 0x04, 0x20]);
    }

    #[test]
    fn keystream_has_requested_length() {
        assert_eq!(keystream(16, b"Key").unwrap().len(), 16);
        assert_eq!(keystream(0, b"Key").unwrap().len(), 0);
    }

    #[test]
    fn empty_key_is_rejected() {
        assert!(crypt(b"data", b"").is_err());
        assert!(keystream(8, b"").is_err());
    }
}
