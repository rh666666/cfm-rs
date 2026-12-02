//! SHA-1 哈希函数（FIPS PUB 180-4）。

use crate::Result;

/// 四轮压缩各自使用的常量。
const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

/// 计算 `data` 的 20 字节 SHA-1 摘要。
///
/// 按 FIPS PUB 180-4 处理任意长度输入：先补一个 `1` 比特与若干 `0` 比特，
/// 使消息长度对 512 取模等于 448，再附加 64 位大端原始比特长度，最后对每个
/// 512 位分组执行 80 步压缩。
///
/// # Errors
///
/// 当前实现不会返回错误；保留 [`Result`] 以与上层统一接口保持一致。
pub fn digest(data: &[u8]) -> Result<[u8; 20]> {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];

    for block in pad(data).chunks_exact(64) {
        compress(&mut state, block);
    }

    let mut out = [0u8; 20];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

/// 按 SHA-1 规则补位并附加比特长度，返回按 512 位对齐的消息。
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

/// 对一个 512 位分组执行 SHA-1 压缩，更新五字状态。
fn compress(state: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for (word, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for t in 16..80 {
        w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (t, &word) in w.iter().enumerate() {
        let (f, k) = match t {
            0..=19 => ((b & c) | (!b & d), K[0]),
            20..=39 => (b ^ c ^ d, K[1]),
            40..=59 => ((b & c) | (b & d) | (c & d), K[2]),
            _ => (b ^ c ^ d, K[3]),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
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
        let out = digest(b"").expect("SHA-1 对空输入不应失败");
        assert_eq!(hex(&out), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn digest_abc_matches_kat() {
        let out = digest(b"abc").expect("SHA-1 对 abc 不应失败");
        assert_eq!(hex(&out), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn digest_56_byte_message_crosses_block_boundary() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(msg.len(), 56);
        let out = digest(msg).expect("SHA-1 对 56 字节消息不应失败");
        assert_eq!(hex(&out), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }

    #[test]
    fn digest_all_byte_values_multi_block() {
        // 0x00..=0xff 共 256 字节，覆盖多分组与任意二进制字节。
        let msg: Vec<u8> = (0..=255u8).collect();
        let out = digest(&msg).expect("SHA-1 对 256 字节二进制输入不应失败");
        assert_eq!(hex(&out), "4916d6bdb7f78e6803698cab32d1586ea457dfc8");
    }

    #[test]
    fn digest_unaligned_200_byte_message_matches_reference() {
        // 200 字节不是分组整数倍，验证补位与多分组拼接。
        let msg: Vec<u8> = (0..200usize).map(|i| (i * 37 + 11) as u8).collect();
        let out = digest(&msg).expect("SHA-1 对 200 字节消息不应失败");
        assert_eq!(hex(&out), "588cf108f067a9951c1d42248e0c3a6e49afe002");
    }
}
