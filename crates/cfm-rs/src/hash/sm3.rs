//! SM3 哈希函数（GB/T 32905-2016）。

use crate::Result;

/// 初始向量 IV。
const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

/// 计算 `data` 的 32 字节 SM3 摘要。
///
/// 按 GB/T 32905-2016 处理任意长度输入：先补一个 `1` 比特与若干 `0` 比特，
/// 使消息长度对 512 取模等于 448，再附加 64 位大端原始比特长度，最后对每个
/// 512 位分组执行 64 步压缩。
///
/// # Errors
///
/// 当前实现不会返回错误；保留 [`Result`] 以与上层统一接口保持一致。
pub fn digest(data: &[u8]) -> Result<[u8; 32]> {
    let mut state = IV;

    for block in pad(data).chunks_exact(64) {
        compress(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

/// 按 SM3 规则补位并附加比特长度，返回按 512 位对齐的消息。
fn pad(data: &[u8]) -> Vec<u8> {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    padded
}

/// 置换函数 `P0`。
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

/// 置换函数 `P1`。
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

/// 对一个 512 位分组执行 SM3 压缩，更新八字状态。
fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 68];
    for (word, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for j in 16..68 {
        let mixed = w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15);
        w[j] = p1(mixed) ^ w[j - 13].rotate_left(7) ^ w[j - 6];
    }

    let mut w1 = [0u32; 64];
    for j in 0..64 {
        w1[j] = w[j] ^ w[j + 4];
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for j in 0..64 {
        let t: u32 = if j < 16 { 0x79cc_4519 } else { 0x7a87_9d8a };
        let (ff, gg) = if j < 16 {
            (a ^ b ^ c, e ^ f ^ g)
        } else {
            ((a & b) | (a & c) | (b & c), (e & f) | (!e & g))
        };
        let ss1 = a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(t.rotate_left(j as u32))
            .rotate_left(7);
        let ss2 = ss1 ^ a.rotate_left(12);
        let tt1 = ff.wrapping_add(d).wrapping_add(ss2).wrapping_add(w1[j]);
        let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j]);

        d = c;
        c = b.rotate_left(9);
        b = a;
        a = tt1;
        h = g;
        g = f.rotate_left(19);
        f = e;
        e = p0(tt2);
    }

    // SM3 的压缩输出与进入本分组的状态按位异或（区别于 SHA-256 的模加）。
    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
    state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;
}

#[cfg(test)]
mod tests {
    use super::digest;

    /// 将字节序列格式化为小写十六进制字符串。
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn digest_empty_input_matches_kat() {
        let out = digest(b"").expect("SM3 对空输入不应失败");
        assert_eq!(
            hex(&out),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
        );
    }

    #[test]
    fn digest_abc_matches_kat() {
        let out = digest(b"abc").expect("SM3 对 abc 不应失败");
        assert_eq!(
            hex(&out),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn digest_repeated_abcd_64_bytes_matches_kat() {
        let msg = b"abcd".repeat(16);
        assert_eq!(msg.len(), 64);
        let out = digest(&msg).expect("SM3 对 64 字节消息不应失败");
        assert_eq!(
            hex(&out),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    #[test]
    fn digest_all_byte_values_multi_block() {
        // 0x00..=0xff 共 256 字节，覆盖多分组与任意二进制字节。
        let msg: Vec<u8> = (0..=255u8).collect();
        let out = digest(&msg).expect("SM3 对 256 字节二进制输入不应失败");
        assert_eq!(
            hex(&out),
            "59d171dbfd251d5a4cd77d6ba2b7109b7d64a4cd7fa8182beb100a016fa3ac44"
        );
    }

    #[test]
    fn digest_unaligned_200_byte_message_matches_reference() {
        // 200 字节不是分组整数倍，验证补位与多分组拼接。
        let msg: Vec<u8> = (0..200usize).map(|i| (i * 37 + 11) as u8).collect();
        let out = digest(&msg).expect("SM3 对 200 字节消息不应失败");
        assert_eq!(
            hex(&out),
            "4c577c5b362b8c5d1071480fef20ba9ddd3cbe148ae9cf1e8896f8e7781544d9"
        );
    }
}
