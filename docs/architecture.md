# 架构

## 分层

| 层 | 位置 | 职责 |
| --- | --- | --- |
| 核心 | `crates/cfm-rs` | 算法与数据类型，零第三方依赖 |
| 绑定 | `crates/cfm-py` | PyO3 导出、类型与错误转换 |
| 门面 | `python/cfm_core` | 子包与 `py.typed` |
| 测试 | `tests/` | Python 集成测试 |

依赖单向：核心层不依赖 Python。

## 命名

- Rust crate `cfm-rs`（lib `cfm_rs`）。
- 绑定 crate `cfm-py`（lib `_cfm_core`，不发布）。
- Python 包 `cfm-core`，导入名 `cfm_core`，要求 3.10+（PyO3 `abi3-py310`）。

## 核心模块

| 模块 | 内容 |
| --- | --- |
| `classical` | affine / hill / keyed_sub / playfair / vigenere |
| `symmetric` | aes / des / rc4 / sm4 / zuc |
| `hash` | sha1 / sm3 |
| `math` | matrix / modular / prime |

## 约定

- 公开函数统一返回 `Result<T, Error>`；成对操作用 `encrypt` / `decrypt`，哈希用 `digest`，流密码用 `crypt`。
- 错误映射集中在 `crates/cfm-py/src/error.rs`：输入、密钥、维度、不可逆等映射为 `PyValueError`，算术溢出映射为 `PyOverflowError`。
- `pyproject.toml` 使用 maturin 构建，`maturin develop` 本地安装，发布由 `release.yml` 完成。
