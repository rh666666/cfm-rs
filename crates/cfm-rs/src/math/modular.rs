//! 模运算工具。

use crate::{Error, Result};

/// 扩展欧几里得算法：返回满足 `a*x + b*y = g` 的 `(g, x, y)`，其中 `g >= 0`。
///
/// # Errors
///
/// 中间结果超出 `i64` 时返回 [`Error::Overflow`]。
pub fn egcd(a: i64, b: i64) -> Result<(i64, i64, i64)> {
    let (mut old_r, mut r) = (i128::from(a), i128::from(b));
    let (mut old_s, mut s) = (1i128, 0i128);
    let (mut old_t, mut t) = (0i128, 1i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
        (old_t, t) = (t, old_t - q * t);
    }
    let (mut g, mut x, mut y) = (old_r, old_s, old_t);
    if g < 0 {
        g = -g;
        x = -x;
        y = -y;
    }
    let to_i64 = |value: i128| i64::try_from(value).map_err(|_| Error::Overflow);
    Ok((to_i64(g)?, to_i64(x)?, to_i64(y)?))
}

/// `a` 模 `m` 的乘法逆元（若存在），结果落在 `[0, m)`。
///
/// # Errors
///
/// `m <= 1` 返回 [`Error::InvalidInput`]；`a` 与 `m` 不互素返回
/// [`Error::NonInvertibleMatrix`]。
pub fn mod_inv(a: i64, m: i64) -> Result<i64> {
    if m <= 1 {
        return Err(Error::InvalidInput("modulus must be greater than 1".into()));
    }
    let (g, x, _) = egcd(a, m)?;
    if g != 1 {
        return Err(Error::NonInvertibleMatrix);
    }
    Ok(x.rem_euclid(m))
}

/// 模幂 `base^exp mod m`。
///
/// # Errors
///
/// `m <= 0` 返回 [`Error::InvalidInput`]。
pub fn mod_pow(base: i64, exp: u64, m: i64) -> Result<i64> {
    if m <= 0 {
        return Err(Error::InvalidInput("modulus must be positive".into()));
    }
    if m == 1 {
        return Ok(0);
    }
    let modulus = i128::from(m);
    let mut acc: i128 = 1;
    let mut factor = i128::from(base).rem_euclid(modulus);
    let mut exp = exp;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * factor % modulus;
        }
        factor = factor * factor % modulus;
        exp >>= 1;
    }
    Ok(acc as i64)
}

#[cfg(test)]
mod tests {
    use super::{egcd, mod_inv, mod_pow};
    use crate::Error;

    #[test]
    fn egcd_satisfies_bezout_identity() {
        assert_eq!(egcd(3, 26).unwrap(), (1, 9, -1));
        let (g, x, y) = egcd(240, 46).unwrap();
        assert_eq!(g, 2);
        assert_eq!(240 * x + 46 * y, g);
    }

    #[test]
    fn mod_inv_finds_inverse() {
        assert_eq!(mod_inv(3, 26).unwrap(), 9);
        assert_eq!(mod_inv(-3, 26).unwrap(), 17);
        assert_eq!(mod_inv(2, 4), Err(Error::NonInvertibleMatrix));
    }

    #[test]
    fn mod_pow_matches_known_values() {
        assert_eq!(mod_pow(2, 10, 1000).unwrap(), 24);
        assert_eq!(mod_pow(4, 13, 497).unwrap(), 445);
        assert_eq!(mod_pow(2, 0, 7).unwrap(), 1);
        assert_eq!(mod_pow(5, 3, 1).unwrap(), 0);
        assert!(matches!(mod_pow(2, 3, 0), Err(Error::InvalidInput(_))));
    }
}
