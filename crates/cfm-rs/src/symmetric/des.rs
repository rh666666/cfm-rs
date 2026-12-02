//! DES 分组密码。

use crate::Result;

/// 初始置换 IP（1-based，按 MSB 计）。
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// 初始逆置换 FP（1-based，按 MSB 计）。
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// 扩展变换 E（把 32 位扩展为 48 位）。
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// 置换选择 PC-1（把 64 位密钥压缩为 56 位）。
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// 置换选择 PC-2（把 56 位压缩为 48 位子密钥）。
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// 置换运算 P。
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// 每轮 C、D 半部的循环左移位数。
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// 8 个 S 盒，每个为 4 行 16 列。
const S_BOXES: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

/// 按 `table` 从 `input` 中选取比特，`input_bits` 为输入位宽（1-based、按 MSB 计）。
fn permute(input: u64, input_bits: u32, table: &[u8]) -> u64 {
    let mut output = 0u64;
    for &position in table {
        let shift = input_bits - u32::from(position);
        output = (output << 1) | ((input >> shift) & 1);
    }
    output
}

/// 由 64 位密钥生成 16 个 48 位子密钥。
fn key_schedule(key: u64) -> [u64; 16] {
    let permuted = permute(key, 64, &PC1);
    let mut c = (permuted >> 28) & 0x0fff_ffff;
    let mut d = permuted & 0x0fff_ffff;
    let mut subkeys = [0u64; 16];
    for (i, subkey) in subkeys.iter_mut().enumerate() {
        let shift = SHIFTS[i];
        c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
        let combined = (c << 28) | d;
        *subkey = permute(combined, 56, &PC2);
    }
    subkeys
}

/// Feistel 轮函数 F：扩展、与子密钥异或、S 盒代换、P 置换。
fn feistel(right: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(right), 32, &E) ^ subkey;
    let mut substituted = 0u32;
    for (i, s_box) in S_BOXES.iter().enumerate() {
        let shift = 42 - 6 * i as u32;
        let six = ((expanded >> shift) & 0x3f) as usize;
        let row = ((six >> 4) & 0x2) | (six & 0x1);
        let column = (six >> 1) & 0xf;
        substituted = (substituted << 4) | u32::from(s_box[row][column]);
    }
    permute(u64::from(substituted), 32, &P) as u32
}

/// 对单个分组执行 DES，`decrypt` 为真时按逆序使用子密钥。
fn des_block(block: u64, key: u64, decrypt: bool) -> u64 {
    let permuted = permute(block, 64, &IP);
    let mut left = (permuted >> 32) as u32;
    let mut right = permuted as u32;
    let subkeys = key_schedule(key);
    for (i, subkey) in subkeys.iter().enumerate() {
        let round_key = if decrypt { subkeys[15 - i] } else { *subkey };
        let next = left ^ feistel(right, round_key);
        left = right;
        right = next;
    }
    let pre_output = (u64::from(right) << 32) | u64::from(left);
    permute(pre_output, 64, &FP)
}

/// 以 ECB 模式、8 字节密钥加密一个 8 字节分组。
///
/// 密钥的奇偶校验位被忽略。
///
/// # Errors
///
/// 当前实现不会返回错误，保留 `Result` 以统一接口。
pub fn encrypt_ecb(block: &[u8; 8], key: &[u8; 8]) -> Result<[u8; 8]> {
    let cipher = des_block(u64::from_be_bytes(*block), u64::from_be_bytes(*key), false);
    Ok(cipher.to_be_bytes())
}

/// 以 ECB 模式、8 字节密钥解密一个 8 字节分组。
///
/// 密钥的奇偶校验位被忽略。
///
/// # Errors
///
/// 当前实现不会返回错误，保留 `Result` 以统一接口。
pub fn decrypt_ecb(block: &[u8; 8], key: &[u8; 8]) -> Result<[u8; 8]> {
    let plain = des_block(u64::from_be_bytes(*block), u64::from_be_bytes(*key), true);
    Ok(plain.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::{decrypt_ecb, encrypt_ecb};

    #[test]
    fn fips46_kat() {
        let key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let plaintext = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let expected = [0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05];
        let cipher = encrypt_ecb(&plaintext, &key).unwrap();
        assert_eq!(cipher, expected, "encrypt");
        let recovered = decrypt_ecb(&cipher, &key).unwrap();
        assert_eq!(recovered, plaintext, "decrypt roundtrip");
    }

    #[test]
    fn roundtrip_with_second_key() {
        let block = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let key = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let cipher = encrypt_ecb(&block, &key).unwrap();
        assert_eq!(decrypt_ecb(&cipher, &key).unwrap(), block);
    }

    #[test]
    fn parity_bits_are_ignored() {
        // 将每个密钥字节的最低位（奇偶位）翻转后，结果应保持不变。
        let key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let masked: [u8; 8] = key.map(|byte| byte ^ 0x01);
        let block = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        assert_eq!(
            encrypt_ecb(&block, &key).unwrap(),
            encrypt_ecb(&block, &masked).unwrap()
        );
    }
}
