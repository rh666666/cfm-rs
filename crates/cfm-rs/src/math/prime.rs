//! 素数生成与判定。

use crate::{Error, Result};

/// 用埃拉托斯特尼筛法求所有 `<= limit` 的素数。
///
/// # Errors
///
/// `limit + 1` 溢出 `usize` 时返回 [`Error::Overflow`]。
pub fn sieve(limit: usize) -> Result<Vec<usize>> {
    if limit < 2 {
        return Ok(Vec::new());
    }
    let size = limit.checked_add(1).ok_or(Error::Overflow)?;
    let mut is_prime = vec![true; size];
    is_prime[0] = false;
    is_prime[1] = false;
    let mut p: usize = 2;
    while p.checked_mul(p).is_some_and(|square| square <= limit) {
        if is_prime[p] {
            let mut multiple = p * p;
            while multiple <= limit {
                is_prime[multiple] = false;
                multiple += p;
            }
        }
        p += 1;
    }
    Ok((2..=limit).filter(|&i| is_prime[i]).collect())
}

/// 判断 `n` 是否为素数。
///
/// 使用确定性 Miller–Rabin 算法，对全部 `u64` 输入都成立。
pub fn is_prime(n: u64) -> Result<bool> {
    if n < 2 {
        return Ok(false);
    }
    const SMALL_PRIMES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for p in SMALL_PRIMES {
        if n == p {
            return Ok(true);
        }
        if n % p == 0 {
            return Ok(false);
        }
    }
    let mut d = n - 1;
    let mut s = 0u32;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    for a in SMALL_PRIMES {
        let mut x = mod_pow_u64(a % n, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut witness = true;
        for _ in 0..s - 1 {
            x = mul_mod_u64(x, x, n);
            if x == n - 1 {
                witness = false;
                break;
            }
        }
        if witness {
            return Ok(false);
        }
    }
    Ok(true)
}

fn mul_mod_u64(a: u64, b: u64, m: u64) -> u64 {
    (u128::from(a) * u128::from(b) % u128::from(m)) as u64
}

fn mod_pow_u64(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut acc = 1u64 % m;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mul_mod_u64(acc, base, m);
        }
        base = mul_mod_u64(base, base, m);
        exp >>= 1;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::{is_prime, sieve};

    #[test]
    fn sieve_lists_primes_up_to_limit() {
        assert_eq!(sieve(30).unwrap(), vec![2, 3, 5, 7, 11, 13, 17, 19, 23, 29]);
        assert_eq!(sieve(2).unwrap(), vec![2]);
        assert!(sieve(1).unwrap().is_empty());
        assert_eq!(sieve(200).unwrap().len(), 46);
    }

    #[test]
    fn primality_handles_small_and_large_inputs() {
        for (n, expected) in [
            (0u64, false),
            (1, false),
            (2, true),
            (17, true),
            (561, false),
        ] {
            assert_eq!(is_prime(n).unwrap(), expected, "n = {n}");
        }
        assert!(is_prime(2_305_843_009_213_693_951).unwrap());
        assert!(!is_prime(2_305_843_009_213_693_952).unwrap());
    }
}
