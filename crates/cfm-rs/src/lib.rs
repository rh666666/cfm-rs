//! 核心算法库，不依赖 Python。

#![warn(missing_docs)]

pub mod classical;
pub mod error;
pub mod hash;
pub mod math;
pub mod symmetric;

pub use error::{Error, Result};
