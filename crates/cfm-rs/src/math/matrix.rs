//! 稠密矩阵类型。

use crate::{Error, Result};

/// 行主序、维度在运行时校验的稠密矩阵。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix<T> {
    rows: usize,
    cols: usize,
    data: Vec<T>,
}

impl<T> Matrix<T> {
    /// 由行主序 `data` 创建矩阵，校验 `rows * cols == data.len()`。
    pub fn new(rows: usize, cols: usize, data: Vec<T>) -> Result<Self> {
        if rows == 0 || cols == 0 || rows.checked_mul(cols) != Some(data.len()) {
            return Err(Error::InvalidDimension(format!(
                "{rows}x{cols} does not match {} elements",
                data.len()
            )));
        }
        Ok(Self { rows, cols, data })
    }

    /// 行数。
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// 列数。
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// 若在范围内，返回 `(row, col)` 处的元素。
    pub fn get(&self, row: usize, col: usize) -> Option<&T> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        Some(&self.data[row * self.cols + col])
    }
}

impl Matrix<u8> {
    /// 与 `rhs` 相乘后对 `modulus` 取模。
    ///
    /// # Errors
    ///
    /// 当 `modulus` 为 0，或 `self` 的列数与 `rhs` 的行数不一致时返回错误。
    pub fn mul_mod(&self, rhs: &Self, modulus: u8) -> Result<Self> {
        if modulus == 0 {
            return Err(Error::InvalidInput("modulus must be non-zero".into()));
        }
        if self.cols != rhs.rows {
            return Err(Error::InvalidDimension(format!(
                "cannot multiply {}x{} by {}x{}",
                self.rows, self.cols, rhs.rows, rhs.cols
            )));
        }
        let (m, n, p) = (self.rows, self.cols, rhs.cols);
        let modulus = u64::from(modulus);
        let mut data = vec![0u8; m * p];
        for i in 0..m {
            for j in 0..p {
                let mut acc = 0u64;
                for k in 0..n {
                    let lhs = u64::from(self.data[i * n + k]);
                    let rhs = u64::from(rhs.data[k * p + j]);
                    acc = (acc + lhs * rhs) % modulus;
                }
                data[i * p + j] = acc as u8;
            }
        }
        Ok(Self {
            rows: m,
            cols: p,
            data,
        })
    }
}

impl Matrix<i64> {
    /// 方阵的行列式。
    ///
    /// # Errors
    ///
    /// 非方阵返回 [`Error::InvalidDimension`]；结果超出 `i64` 返回 [`Error::Overflow`]。
    pub fn det(&self) -> Result<i64> {
        if self.rows != self.cols {
            return Err(Error::InvalidDimension(format!(
                "determinant requires a square matrix, got {}x{}",
                self.rows, self.cols
            )));
        }
        let n = self.rows;
        let mut a: Vec<Vec<i128>> = (0..n)
            .map(|i| (0..n).map(|j| i128::from(self.data[i * n + j])).collect())
            .collect();
        let mut sign: i128 = 1;
        let mut prev: i128 = 1;
        for k in 0..n.saturating_sub(1) {
            if a[k][k] == 0 {
                match (k + 1..n).find(|&r| a[r][k] != 0) {
                    Some(r) => {
                        a.swap(k, r);
                        sign = -sign;
                    }
                    None => return Ok(0),
                }
            }
            for i in k + 1..n {
                for j in k + 1..n {
                    a[i][j] = (a[i][j] * a[k][k] - a[i][k] * a[k][j]) / prev;
                }
            }
            prev = a[k][k];
        }
        let value = sign * a[n - 1][n - 1];
        i64::try_from(value).map_err(|_| Error::Overflow)
    }

    /// 矩阵对 `modulus` 的逆。
    ///
    /// # Errors
    ///
    /// 非方阵或 `modulus <= 1` 返回错误；行列式与 `modulus` 不互素时返回
    /// [`Error::NonInvertibleMatrix`]。
    pub fn inverse_mod(&self, modulus: i64) -> Result<Self> {
        if self.rows != self.cols {
            return Err(Error::InvalidDimension(format!(
                "inverse requires a square matrix, got {}x{}",
                self.rows, self.cols
            )));
        }
        if modulus <= 1 {
            return Err(Error::InvalidInput("modulus must be greater than 1".into()));
        }
        let n = self.rows;
        if n == 1 {
            let inv = crate::math::modular::mod_inv(self.data[0], modulus)?;
            return Ok(Self {
                rows: 1,
                cols: 1,
                data: vec![inv],
            });
        }
        let det = self.det()?;
        let det_inv = crate::math::modular::mod_inv(det.rem_euclid(modulus), modulus)?;
        let mut data = vec![0i64; n * n];
        for i in 0..n {
            for j in 0..n {
                let minor_det = self.minor_det(j, i)?;
                let cofactor = if (i + j) % 2 == 0 {
                    minor_det
                } else {
                    -minor_det
                };
                let value = i128::from(det_inv) * i128::from(cofactor.rem_euclid(modulus));
                data[i * n + j] = (value % i128::from(modulus)) as i64;
            }
        }
        Ok(Self {
            rows: n,
            cols: n,
            data,
        })
    }

    fn minor_det(&self, skip_row: usize, skip_col: usize) -> Result<i64> {
        let n = self.rows;
        let mut data = Vec::with_capacity((n - 1) * (n - 1));
        for r in 0..n {
            if r == skip_row {
                continue;
            }
            for c in 0..n {
                if c == skip_col {
                    continue;
                }
                data.push(self.data[r * n + c]);
            }
        }
        Matrix::new(n - 1, n - 1, data)?.det()
    }
}

#[cfg(test)]
mod tests {
    use super::Matrix;
    use crate::Error;

    #[test]
    fn accepts_matching_dimensions() {
        let m = Matrix::new(2, 2, vec![1, 2, 3, 4]).unwrap();
        assert_eq!((m.rows(), m.cols()), (2, 2));
        assert_eq!(m.get(1, 0), Some(&3));
        assert_eq!(m.get(2, 0), None);
    }

    #[test]
    fn rejects_mismatched_dimensions() {
        assert_eq!(
            Matrix::new(2, 2, vec![1, 2, 3]),
            Err(Error::InvalidDimension(
                "2x2 does not match 3 elements".into()
            ))
        );
    }

    #[test]
    fn multiplies_modulo_26() {
        let lhs = Matrix::new(2, 2, vec![1u8, 2, 3, 4]).unwrap();
        let rhs = Matrix::new(2, 2, vec![5u8, 6, 7, 8]).unwrap();
        let product = lhs.mul_mod(&rhs, 26).unwrap();
        assert_eq!(product, Matrix::new(2, 2, vec![19u8, 22, 17, 24]).unwrap());
    }

    #[test]
    fn rejects_modulus_zero() {
        let m = Matrix::new(1, 1, vec![1u8]).unwrap();
        assert!(matches!(m.mul_mod(&m, 0), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn computes_determinant() {
        let two = Matrix::new(2, 2, vec![1i64, 2, 3, 4]).unwrap();
        assert_eq!(two.det().unwrap(), -2);
        let three = Matrix::new(3, 3, vec![6i64, 1, 1, 4, -2, 5, 2, 8, 7]).unwrap();
        assert_eq!(three.det().unwrap(), -306);
    }

    #[test]
    fn computes_inverse_modulo_26() {
        let key = Matrix::new(2, 2, vec![11i64, 8, 3, 7]).unwrap();
        let inverse = key.inverse_mod(26).unwrap();
        let expected = Matrix::new(2, 2, vec![7i64, 18, 23, 11]).unwrap();
        assert_eq!(inverse, expected);

        let product = key
            .mul_as_u8_mod(&inverse, 26)
            .expect("乘积应在模 26 下为单位阵");
        assert_eq!(product, vec![1u8, 0, 0, 1]);
    }

    #[test]
    fn rejects_non_invertible_matrix() {
        let singular = Matrix::new(2, 2, vec![1i64, 2, 2, 4]).unwrap();
        assert_eq!(singular.inverse_mod(26), Err(Error::NonInvertibleMatrix));
    }

    impl Matrix<i64> {
        fn mul_as_u8_mod(&self, rhs: &Self, modulus: u8) -> crate::Result<Vec<u8>> {
            let n = self.rows;
            let lhs: Vec<u8> = self.data.iter().map(|&v| v.rem_euclid(26) as u8).collect();
            let rhs: Vec<u8> = rhs.data.iter().map(|&v| v.rem_euclid(26) as u8).collect();
            let lhs = Matrix::new(n, n, lhs)?;
            let rhs = Matrix::new(n, n, rhs)?;
            let product = lhs.mul_mod(&rhs, modulus)?;
            Ok(product.data.clone())
        }
    }
}
