# 性能基准

这里的数字只用于同机横向比较，不是绝对指标。两类基准：

- **核心层**：`cargo run --release --example bench`，直接测 Rust 算法，排除 Python 开销。
- **Python 层**：`uv run python benchmarks/benchmark.py`，测已安装扩展的端到端吞吐与逐次调用开销。

## 环境

| 项 | 值 |
| --- | --- |
| CPU | 11th Gen Intel Core i5-11400H（6 核 12 线程，2.70GHz） |
| OS | Windows 10/11 x86_64 |
| Rust | 1.99.1，`--release`（thin LTO） |
| Python | 3.13.17，abi3 扩展 |

测量方式：每个用例预热后取多次运行中的最短耗时（best-of）。同一台机器多次运行会有 ±10–20% 波动，和 CPU 睿频/散热有关。

## 核心层吞吐

| 算法 | 数据量 | 吞吐 |
| --- | ---: | ---: |
| sha1 | 8 MiB | 344.95 MiB/s |
| sm3 | 8 MiB | 258.31 MiB/s |
| rc4 keystream | 8 MiB | 273.37 MiB/s |
| zuc keystream | 8 MiB | 362.55 MiB/s |
| aes-128 ecb | 15.26 MiB | 48.67 MiB/s |
| sm4 ecb | 15.26 MiB | 45.04 MiB/s |
| des ecb | 7.63 MiB | 4.74 MiB/s |
| affine | 10.07 MiB | 352.99 MiB/s |
| vigenere | 10.07 MiB | 304.74 MiB/s |
| keyed_sub | 10.07 MiB | 384.98 MiB/s |
| hill 2x2 | 10.07 MiB | 22.16 MiB/s |

数学工具：

| 用例 | 结果 |
| --- | ---: |
| `sieve(5_000_000)` | 23 ms |
| `is_prime(2^61-1)` | 约 13.5 万次/秒 |
| `mod_pow`（10 亿指数） | 约 404 万次/秒 |

## Python 层

大块数据吞吐：

| 接口 | 数据量 | 吞吐 |
| --- | ---: | ---: |
| `sha1_hex` | 4 MiB | 311.04 MiB/s |
| `sm3_hex` | 4 MiB | 242.64 MiB/s |
| `rc4_crypt` | 4 MiB | 242.38 MiB/s |
| `zuc_keystream` | 4 MiB | 340.85 MiB/s |
| `affine_encrypt` | ~100 KB | 392.47 MiB/s |
| `vigenere_encrypt` | ~100 KB | 201.26 MiB/s |
| `keyed_sub_encrypt` | ~100 KB | 394.47 MiB/s |
| `hill_encrypt` | ~100 KB | 21.09 MiB/s |

单分组接口逐次调用（20 万次平均）：

| 接口 | 每次耗时 | 折算吞吐 |
| --- | ---: | ---: |
| `aes_encrypt_ecb` | 0.527 us/call | 28.93 MiB/s |
| `sm4_encrypt_ecb` | 0.455 us/call | 33.54 MiB/s |
| `des_encrypt_ecb` | 1.920 us/call | 3.97 MiB/s |
| Python 调用空载（`affine_encrypt("")`） | 0.104 us/call | — |

其他：

| 用例 | 结果 |
| --- | ---: |
| `sieve(1_000_000)` | 4.2 ms |
| `matrix_det` 3x3 × 10000 | 8.4 ms |

## 几点观察

- 哈希、流密码、古典密码都在几百 MiB/s 量级，纯 Rust 实现，表现正常。
- 分组密码的 `*_ecb` 是**无状态单分组**接口，每次调用都会重做密钥扩展。上表数字已经包含这部分开销，所以低于「只跑分组变换」的理论值；如果做批量加密，应新增带上下文/批量的接口来摊薄。
- DES 最慢（约 4.7 MiB/s）。它是逐位查表实现，加上每分组密钥扩展，属于预期；要提速可换预计算 S/P 表的实现。
- `hill_encrypt` 偏低，瓶颈不在密码学运算，而是每个分组都 `Matrix::new` 分配一次小数组。后续可复用缓冲区优化。
- Python 调用空载约 0.1 us，大块输入时吞吐基本等于核心层；小数据逐次调用才受绑定开销影响。

## 复现

```bash
# 核心层（release）
cargo run --release --example bench

# Python 层（先装 release 扩展）
uv run maturin develop --release
uv run python benchmarks/benchmark.py
```
