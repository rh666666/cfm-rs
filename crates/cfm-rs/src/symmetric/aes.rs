//! AES 分组密码。

use crate::{Error, Result};

/// 支持的 AES 密钥长度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesKeySize {
    /// 128 位密钥。
    Aes128,
    /// 192 位密钥。
    Aes192,
    /// 256 位密钥。
    Aes256,
}

/// AES S 盒，按行优先展开为 256 项。
const S_BOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES 逆 S 盒，按行优先展开为 256 项。
const INV_S_BOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// GF(2^8) 上乘以 `x`（即乘以 0x02），模不可约多项式 0x11b。
fn xtime(byte: u8) -> u8 {
    (byte << 1) ^ if byte & 0x80 != 0 { 0x1b } else { 0 }
}

/// GF(2^8) 上两个字节的乘法，模不可约多项式 0x11b。
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// 由密钥长度得到分组密钥字数 `Nk` 与轮数 `Nr`。
fn schedule_params(size: AesKeySize) -> (usize, usize) {
    match size {
        AesKeySize::Aes128 => (4, 10),
        AesKeySize::Aes192 => (6, 12),
        AesKeySize::Aes256 => (8, 14),
    }
}

/// 执行 AES 密钥扩展，返回 `16 * (Nr + 1)` 字节的轮密钥。
fn expand_key(key: &[u8], nk: usize, nr: usize) -> Vec<u8> {
    let words = 4 * (nr + 1);
    let mut w = vec![0u8; 4 * words];
    w[..key.len()].copy_from_slice(key);

    let mut rcon = 1u8;
    for i in nk..words {
        let prev = 4 * (i - 1);
        let mut temp = [w[prev], w[prev + 1], w[prev + 2], w[prev + 3]];
        if i % nk == 0 {
            temp = [
                S_BOX[temp[1] as usize] ^ rcon,
                S_BOX[temp[2] as usize],
                S_BOX[temp[3] as usize],
                S_BOX[temp[0] as usize],
            ];
            rcon = xtime(rcon);
        } else if nk > 6 && i % nk == 4 {
            temp = [
                S_BOX[temp[0] as usize],
                S_BOX[temp[1] as usize],
                S_BOX[temp[2] as usize],
                S_BOX[temp[3] as usize],
            ];
        }
        let base = 4 * (i - nk);
        for (j, value) in temp.iter().enumerate() {
            w[4 * i + j] = w[base + j] ^ value;
        }
    }
    w
}

/// 与 `round_key` 逐字节异或。
fn add_round_key(state: &mut [u8; 16], round_key: &[u8]) {
    for (byte, key_byte) in state.iter_mut().zip(round_key) {
        *byte ^= key_byte;
    }
}

/// 对状态应用 S 盒。
fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = S_BOX[*byte as usize];
    }
}

/// 对状态应用逆 S 盒。
fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_S_BOX[*byte as usize];
    }
}

/// 行移位：第 `r` 行循环左移 `r` 字节。
fn shift_rows(state: &mut [u8; 16]) {
    let src = *state;
    for r in 0..4 {
        for c in 0..4 {
            state[r + 4 * c] = src[r + 4 * ((c + r) % 4)];
        }
    }
}

/// 逆行移位：第 `r` 行循环右移 `r` 字节。
fn inv_shift_rows(state: &mut [u8; 16]) {
    let src = *state;
    for r in 0..4 {
        for c in 0..4 {
            state[r + 4 * c] = src[r + 4 * ((c + 4 - r) % 4)];
        }
    }
}

/// 列混合。
fn mix_columns(state: &mut [u8; 16]) {
    let src = *state;
    for c in 0..4 {
        let column = &src[4 * c..4 * c + 4];
        let (a0, a1, a2, a3) = (column[0], column[1], column[2], column[3]);
        state[4 * c] = xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3;
        state[4 * c + 1] = a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
        state[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3;
        state[4 * c + 3] = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
    }
}

/// 逆列混合。
fn inv_mix_columns(state: &mut [u8; 16]) {
    let src = *state;
    for c in 0..4 {
        let column = &src[4 * c..4 * c + 4];
        let (a0, a1, a2, a3) = (column[0], column[1], column[2], column[3]);
        state[4 * c] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
        state[4 * c + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
        state[4 * c + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
        state[4 * c + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
    }
}

/// 加密单个分组。
fn encrypt_block(block: &[u8; 16], round_keys: &[u8], nr: usize) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, &round_keys[..16]);
    for round in 1..nr {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &round_keys[16 * round..16 * round + 16]);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[16 * nr..16 * nr + 16]);
    state
}

/// 解密单个分组。
fn decrypt_block(block: &[u8; 16], round_keys: &[u8], nr: usize) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, &round_keys[16 * nr..16 * nr + 16]);
    for round in (1..nr).rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, &round_keys[16 * round..16 * round + 16]);
        inv_mix_columns(&mut state);
    }
    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state);
    add_round_key(&mut state, &round_keys[..16]);
    state
}

/// 以 ECB 模式加密一个 16 字节分组。
///
/// # Errors
///
/// 当 `key` 的长度与 `size` 不匹配时返回 [`Error::UnsupportedKeyLength`]。
pub fn encrypt_ecb(block: &[u8; 16], key: &[u8], size: AesKeySize) -> Result<[u8; 16]> {
    let (nk, nr) = schedule_params(size);
    if key.len() != nk * 4 {
        return Err(Error::UnsupportedKeyLength(key.len()));
    }
    let round_keys = expand_key(key, nk, nr);
    Ok(encrypt_block(block, &round_keys, nr))
}

/// 以 ECB 模式解密一个 16 字节分组。
///
/// # Errors
///
/// 当 `key` 的长度与 `size` 不匹配时返回 [`Error::UnsupportedKeyLength`]。
pub fn decrypt_ecb(block: &[u8; 16], key: &[u8], size: AesKeySize) -> Result<[u8; 16]> {
    let (nk, nr) = schedule_params(size);
    if key.len() != nk * 4 {
        return Err(Error::UnsupportedKeyLength(key.len()));
    }
    let round_keys = expand_key(key, nk, nr);
    Ok(decrypt_block(block, &round_keys, nr))
}

#[cfg(test)]
mod tests {
    use super::{AesKeySize, decrypt_ecb, encrypt_ecb};
    use crate::Error;

    /// 将十六进制字符串解析为字节数组。
    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    #[test]
    fn fips197_kat() {
        let plaintext = hex::<16>("00112233445566778899aabbccddeeff");
        let cases = [
            (
                AesKeySize::Aes128,
                "000102030405060708090a0b0c0d0e0f",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                AesKeySize::Aes192,
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "dda97ca4864cdfe06eaf70a0ec0d7191",
            ),
            (
                AesKeySize::Aes256,
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ];
        for (size, key, expected) in cases {
            let key = hex_vec(key);
            let expected = hex::<16>(expected);
            let cipher = encrypt_ecb(&plaintext, &key, size).unwrap();
            assert_eq!(cipher, expected, "encrypt {size:?}");
            let recovered = decrypt_ecb(&cipher, &key, size).unwrap();
            assert_eq!(recovered, plaintext, "decrypt {size:?}");
        }
    }

    #[test]
    fn rejects_mismatched_key_length() {
        let block = [0u8; 16];
        assert_eq!(
            encrypt_ecb(&block, &[0u8; 15], AesKeySize::Aes128),
            Err(Error::UnsupportedKeyLength(15))
        );
        assert_eq!(
            decrypt_ecb(&block, &[0u8; 32], AesKeySize::Aes192),
            Err(Error::UnsupportedKeyLength(32))
        );
    }

    /// 将十六进制字符串解析为字节向量。
    fn hex_vec(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }
}
