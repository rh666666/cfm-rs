# cfm-rs

把 [CryptoFlyMaster](https://github.com/rh666666/CryptoFlyMaster) 的核心算法用 Rust 重写，并打包成 Python 库 `cfm-core`。

旧项目里不少算法其实是错的（短输入填充、大小写处理、分组边界等），这次按标准重写，并用公开测试向量回归。

## 覆盖的算法

| 类别 | 算法 |
| --- | --- |
| 古典 | affine、vigenere、keyed_sub、playfair、hill |
| 对称 | AES(128/192/256)、DES、SM4、RC4、ZUC |
| 哈希 | SHA-1、SM3 |
| 数学 | 矩阵（行列式/模逆/模乘）、扩展欧几里得、模逆、模幂、素数筛与判定 |

## 结构

```
cfm-rs/
├── crates/cfm-rs/      # 核心算法库，无 Python 依赖
├── crates/cfm-py/      # PyO3 绑定，产出 cfm_core._cfm_core
├── python/cfm_core/    # Python 包门面
├── tests/              # Python 集成测试
└── docs/architecture.md
```

依赖方向：`cfm-rs` ← `cfm-py` ← `cfm_core`。

## Python 用法

```python
import cfm_core

cfm_core.classical.affine_encrypt("hello", 5, 8)
cfm_core.classical.hill_encrypt("hi", [[11, 8], [3, 7]])
cfm_core.hash.sha1_hex(b"abc")
cfm_core.symmetric.rc4_crypt(b"Plaintext", b"Key")
cfm_core.symmetric.zuc_keystream(8, bytes(16), bytes(16))
cfm_core.math.sieve(30)
```

## 开发

```bash
uv sync
uv run maturin develop
uv run pytest

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p cfm-rs
```

## 性能

核心层：`cargo run --release --example bench`；Python 层：`uv run python benchmarks/benchmark.py`。
本机实测数据见 [docs/benchmark.md](docs/benchmark.md)。

## CI

- `ci.yml`：Rust fmt / clippy / test 与 Python ruff / pytest，三平台。
- `release.yml`：`v*` tag 构建 wheel 与 sdist，经 Trusted Publishing 发布 PyPI。
