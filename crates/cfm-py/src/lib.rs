//! `cfm_rs` 的 PyO3 绑定，导入名为 `cfm_core._cfm_core`。

use pyo3::prelude::*;

mod classical;
mod error;
mod hash;
mod math;
mod symmetric;

/// 原生扩展模块入口。
#[pymodule]
fn _cfm_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    classical::register(m)?;
    symmetric::register(m)?;
    hash::register(m)?;
    math::register(m)?;
    Ok(())
}
