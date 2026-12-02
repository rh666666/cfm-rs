//! 核心算法性能基准（轻量自测，不依赖第三方库）。
//!
//! 运行方式：`cargo run --release --example bench`。
//! 输出各算法的吞吐（MiB/s）或每秒操作数，仅用于同机横向比较，不作为绝对指标。

use std::hint::black_box;
use std::time::{Duration, Instant};

use cfm_rs::symmetric::aes::AesKeySize;
use cfm_rs::{classical, hash, math, symmetric};

const MIB: f64 = 1024.0 * 1024.0;

fn best_of<F: FnMut()>(rounds: usize, mut f: F) -> Duration {
    let mut best = Duration::MAX;
    for _ in 0..rounds {
        let start = Instant::now();
        f();
        best = best.min(start.elapsed());
    }
    best
}

fn report_throughput(name: &str, bytes: usize, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    let mib = bytes as f64 / MIB;
    println!(
        "{name:<26} {:>8.2} MiB  {:>7.3} s   {:>9.2} MiB/s",
        mib,
        secs,
        mib / secs
    );
}

fn report_ops(name: &str, ops: u64, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    println!(
        "{name:<26} {:>12} ops  {:>7.3} s   {:>11.0} ops/s",
        ops,
        secs,
        ops as f64 / secs
    );
}

fn report_duration(name: &str, elapsed: Duration) {
    println!("{name:<26} {:>7.3} s", elapsed.as_secs_f64());
}

fn main() {
    println!("== cfm-rs core benchmarks (release) ==");
    println!(
        "os={} arch={}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!();

    // 哈希：8 MiB 数据，取多次最好成绩。
    let data: Vec<u8> = (0..8 * 1024 * 1024usize)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
        .collect();
    let elapsed = best_of(5, || {
        black_box(hash::sha1::digest(black_box(&data)).unwrap());
    });
    report_throughput("sha1", data.len(), elapsed);
    let elapsed = best_of(5, || {
        black_box(hash::sm3::digest(black_box(&data)).unwrap());
    });
    report_throughput("sm3", data.len(), elapsed);
    println!();

    // 分组密码：单分组 ECB 接口，每次调用含密钥扩展。
    let aes_block = [0u8; 16];
    let aes_key = [1u8; 16];
    let n = 1_000_000u64;
    let elapsed = best_of(3, || {
        for _ in 0..n {
            black_box(
                symmetric::aes::encrypt_ecb(black_box(&aes_block), &aes_key, AesKeySize::Aes128)
                    .unwrap(),
            );
        }
    });
    report_throughput("aes-128 ecb", n as usize * 16, elapsed);

    let des_block = [0u8; 8];
    let des_key = [1u8; 8];
    let elapsed = best_of(3, || {
        for _ in 0..n {
            black_box(symmetric::des::encrypt_ecb(black_box(&des_block), &des_key).unwrap());
        }
    });
    report_throughput("des ecb", n as usize * 8, elapsed);

    let sm4_block = [0u8; 16];
    let sm4_key = [1u8; 16];
    let elapsed = best_of(3, || {
        for _ in 0..n {
            black_box(symmetric::sm4::encrypt_ecb(black_box(&sm4_block), &sm4_key).unwrap());
        }
    });
    report_throughput("sm4 ecb", n as usize * 16, elapsed);
    println!();

    // 流密码：一次生成 8 MiB 密钥流。
    let stream_len = 8 * 1024 * 1024;
    let key = [0x42u8; 16];
    let elapsed = best_of(3, || {
        black_box(symmetric::rc4::keystream(black_box(stream_len), &key).unwrap());
    });
    report_throughput("rc4 keystream", stream_len, elapsed);
    let iv = [0x24u8; 16];
    let elapsed = best_of(3, || {
        black_box(symmetric::zuc::keystream(black_box(stream_len), &key, &iv).unwrap());
    });
    report_throughput("zuc keystream", stream_len, elapsed);
    println!();

    // 古典密码：100 KB 文本，重复 100 次。
    let text = "the quick brown fox jumps over the lazy dog ".repeat(2400);
    let rounds = 100u64;
    let elapsed = best_of(3, || {
        for _ in 0..rounds {
            black_box(classical::affine::encrypt(black_box(&text), 5, 8).unwrap());
        }
    });
    report_throughput("affine (ascii)", text.len() * rounds as usize, elapsed);

    let elapsed = best_of(3, || {
        for _ in 0..rounds {
            black_box(classical::vigenere::encrypt(black_box(&text), "key").unwrap());
        }
    });
    report_throughput("vigenere (ascii)", text.len() * rounds as usize, elapsed);

    let elapsed = best_of(3, || {
        for _ in 0..rounds {
            black_box(classical::keyed_sub::encrypt(black_box(&text), "key").unwrap());
        }
    });
    report_throughput("keyed_sub (ascii)", text.len() * rounds as usize, elapsed);

    let key2 = cfm_rs::math::matrix::Matrix::new(2, 2, vec![11u8, 8, 3, 7]).unwrap();
    let elapsed = best_of(3, || {
        for _ in 0..rounds {
            black_box(classical::hill::encrypt(black_box(&text), &key2).unwrap());
        }
    });
    report_throughput("hill 2x2 (ascii)", text.len() * rounds as usize, elapsed);
    println!();

    // 数学工具。
    let elapsed = best_of(3, || {
        black_box(math::prime::sieve(black_box(5_000_000)).unwrap());
    });
    report_duration("sieve(5,000,000)", elapsed);

    let prime = 2_305_843_009_213_693_951u64;
    let elapsed = best_of(3, || {
        for _ in 0..20_000 {
            black_box(math::prime::is_prime(black_box(prime)).unwrap());
        }
    });
    report_ops("is_prime(2^61-1)", 20_000, elapsed);

    let elapsed = best_of(3, || {
        for _ in 0..200_000 {
            black_box(
                math::modular::mod_pow(black_box(12345), 1_000_000_007, 998_244_353).unwrap(),
            );
        }
    });
    report_ops("mod_pow (u64 exp)", 200_000, elapsed);
}
