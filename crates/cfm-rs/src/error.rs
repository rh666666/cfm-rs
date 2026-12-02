//! 核心错误类型。

use std::fmt;

/// 核心算法实现产生的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// 输入文本或字节不满足算法要求。
    InvalidInput(String),
    /// 提供的密钥格式错误或超出范围。
    InvalidKey(String),
    /// 矩阵形状与运算不匹配。
    InvalidDimension(String),
    /// 矩阵（或元素）在指定模数下不可逆。
    NonInvertibleMatrix,
    /// 密码算法收到不支持的密钥长度（字节）。
    UnsupportedKeyLength(usize),
    /// 算术运算使所选整数类型溢出。
    Overflow,
    /// 算法尚未实现。
    NotImplemented(&'static str),
}

impl Error {
    /// 构造 `NotImplemented` 错误。
    pub fn not_implemented(what: &'static str) -> Self {
        Self::NotImplemented(what)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidKey(msg) => write!(f, "invalid key: {msg}"),
            Self::InvalidDimension(msg) => write!(f, "invalid matrix dimension: {msg}"),
            Self::NonInvertibleMatrix => write!(f, "matrix is not invertible"),
            Self::UnsupportedKeyLength(len) => write!(f, "unsupported key length: {len} bytes"),
            Self::Overflow => write!(f, "arithmetic overflow"),
            Self::NotImplemented(what) => write!(f, "{what} is not implemented yet"),
        }
    }
}

impl std::error::Error for Error {}

/// 本 crate 返回结果的便捷别名。
pub type Result<T> = std::result::Result<T, Error>;
