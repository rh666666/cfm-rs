//! [`cfm_rs::math`] 的 Python 绑定。

use cfm_rs::Error;
use cfm_rs::math::matrix::Matrix;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::error::to_py_err;

/// 求所有 `<= limit` 的素数。
#[pyfunction]
fn sieve(limit: usize) -> PyResult<Vec<usize>> {
    cfm_rs::math::prime::sieve(limit).map_err(to_py_err)
}

/// 判断 `n` 是否为素数。
#[pyfunction]
fn is_prime(n: u64) -> PyResult<bool> {
    cfm_rs::math::prime::is_prime(n).map_err(to_py_err)
}

/// 扩展欧几里得算法，返回满足 `a*x + b*y = g` 的 `(g, x, y)`。
#[pyfunction]
fn egcd(a: i64, b: i64) -> PyResult<(i64, i64, i64)> {
    cfm_rs::math::modular::egcd(a, b).map_err(to_py_err)
}

/// `a` 模 `m` 的乘法逆元。
#[pyfunction]
fn mod_inv(a: i64, m: i64) -> PyResult<i64> {
    cfm_rs::math::modular::mod_inv(a, m).map_err(to_py_err)
}

/// 模幂 `base^exp mod m`。
#[pyfunction]
fn mod_pow(base: i64, exp: u64, m: i64) -> PyResult<i64> {
    cfm_rs::math::modular::mod_pow(base, exp, m).map_err(to_py_err)
}

/// 把二维整数行转成方阵 `Matrix<i64>`，非方阵或空矩阵报错。
fn square_i64_matrix(rows: &[Vec<i64>]) -> PyResult<Matrix<i64>> {
    let n = rows.len();
    if n == 0 {
        return Err(to_py_err(Error::InvalidDimension(
            "matrix must not be empty".into(),
        )));
    }
    let cols = rows[0].len();
    if cols == 0 || cols != n || rows.iter().any(|row| row.len() != cols) {
        return Err(to_py_err(Error::InvalidDimension(
            "matrix must be a non-empty square".into(),
        )));
    }
    let data: Vec<i64> = rows.iter().flat_map(|row| row.iter().copied()).collect();
    Matrix::new(n, cols, data).map_err(to_py_err)
}

/// 把方阵转回二维行。
fn matrix_rows(matrix: &Matrix<i64>) -> PyResult<Vec<Vec<i64>>> {
    let n = matrix.rows();
    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        let mut row = Vec::with_capacity(n);
        for j in 0..n {
            let value = *matrix
                .get(i, j)
                .ok_or_else(|| PyValueError::new_err("matrix index out of range"))?;
            row.push(value);
        }
        rows.push(row);
    }
    Ok(rows)
}

/// 方阵的行列式。
#[pyfunction]
fn matrix_det(rows: Vec<Vec<i64>>) -> PyResult<i64> {
    square_i64_matrix(&rows)?.det().map_err(to_py_err)
}

/// 方阵对 `modulus` 的逆，返回二维数组。
#[pyfunction]
fn matrix_inverse_mod(rows: Vec<Vec<i64>>, modulus: i64) -> PyResult<Vec<Vec<i64>>> {
    let inverse = square_i64_matrix(&rows)?
        .inverse_mod(modulus)
        .map_err(to_py_err)?;
    matrix_rows(&inverse)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sieve, m)?)?;
    m.add_function(wrap_pyfunction!(is_prime, m)?)?;
    m.add_function(wrap_pyfunction!(egcd, m)?)?;
    m.add_function(wrap_pyfunction!(mod_inv, m)?)?;
    m.add_function(wrap_pyfunction!(mod_pow, m)?)?;
    m.add_function(wrap_pyfunction!(matrix_det, m)?)?;
    m.add_function(wrap_pyfunction!(matrix_inverse_mod, m)?)?;
    Ok(())
}
