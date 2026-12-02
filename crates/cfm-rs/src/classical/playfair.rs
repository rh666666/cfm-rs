//! Playfair 密码（在重复字母之间插入填充字母）。

use crate::{Error, Result};

/// 由密钥和填充字母构成的 5x5 Playfair 表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayfairTable {
    table: [[char; 5]; 5],
    filler: char,
}

impl PlayfairTable {
    /// 由 `key` 与填充字母 `filler` 构建 5x5 表。
    ///
    /// `key` 会规范化为大写并合并 `J`/`I`，去重后补齐其余字母（不区分 `J`）；
    /// `filler` 同样规范化后用作重复字母之间与末尾的填充字母。
    ///
    /// # Errors
    ///
    /// 当 `filler` 不是 ASCII 字母时返回 [`Error::InvalidKey`]。
    pub fn new(key: &str, filler: char) -> Result<Self> {
        if !filler.is_ascii_alphabetic() {
            return Err(Error::InvalidKey("filler must be an ASCII letter".into()));
        }
        let filler = normalize_char(filler);
        let mut letters: Vec<char> = Vec::with_capacity(25);
        for ch in normalize(key) {
            if !letters.contains(&ch) {
                letters.push(ch);
            }
        }
        for ch in 'A'..='Z' {
            if ch != 'J' && !letters.contains(&ch) {
                letters.push(ch);
            }
        }
        let mut table = [['A'; 5]; 5];
        for (index, &ch) in letters.iter().enumerate() {
            table[index / 5][index % 5] = ch;
        }
        Ok(Self { table, filler })
    }

    /// 返回 `ch` 在表中的行列位置。
    fn position(&self, ch: char) -> Result<(usize, usize)> {
        for (row, line) in self.table.iter().enumerate() {
            for (col, &value) in line.iter().enumerate() {
                if value == ch {
                    return Ok((row, col));
                }
            }
        }
        Err(Error::InvalidInput(format!(
            "letter {ch} is not in the playfair table"
        )))
    }
}

/// 用 `table` 加密 `plaintext`。
///
/// 明文规范化为大写，字母 `J` 合并为 `I`；相邻重复字母之间插入填充字母，
/// 末尾落单时补填充字母，输出大写密文。
///
/// # Errors
///
/// 当 `plaintext` 规范化后为空时返回 [`Error::InvalidInput`]。
pub fn encrypt(plaintext: &str, table: &PlayfairTable) -> Result<String> {
    let letters = normalize(plaintext);
    if letters.is_empty() {
        return Err(Error::InvalidInput("plaintext must not be empty".into()));
    }
    let mut output = String::new();
    for (first, second) in make_pairs(&letters, table.filler) {
        let (row_first, col_first) = table.position(first)?;
        let (row_second, col_second) = table.position(second)?;
        let (left, right) = if row_first == row_second {
            (
                table.table[row_first][(col_first + 1) % 5],
                table.table[row_second][(col_second + 1) % 5],
            )
        } else if col_first == col_second {
            (
                table.table[(row_first + 1) % 5][col_first],
                table.table[(row_second + 1) % 5][col_second],
            )
        } else {
            (
                table.table[row_first][col_second],
                table.table[row_second][col_first],
            )
        };
        output.push(left);
        output.push(right);
    }
    Ok(output)
}

/// 用 `table` 解密 `ciphertext`。
///
/// 结果保留加密时插入的填充字母，不剥离填充。
///
/// # Errors
///
/// 当 `ciphertext` 规范化后为空或长度为奇数时返回 [`Error::InvalidInput`]。
pub fn decrypt(ciphertext: &str, table: &PlayfairTable) -> Result<String> {
    let letters = normalize(ciphertext);
    if letters.is_empty() {
        return Err(Error::InvalidInput("ciphertext must not be empty".into()));
    }
    if letters.len() % 2 != 0 {
        return Err(Error::InvalidInput("ciphertext length must be even".into()));
    }
    let mut output = String::with_capacity(letters.len());
    for pair in letters.chunks(2) {
        let (row_first, col_first) = table.position(pair[0])?;
        let (row_second, col_second) = table.position(pair[1])?;
        let (left, right) = if row_first == row_second {
            (
                table.table[row_first][(col_first + 4) % 5],
                table.table[row_second][(col_second + 4) % 5],
            )
        } else if col_first == col_second {
            (
                table.table[(row_first + 4) % 5][col_first],
                table.table[(row_second + 4) % 5][col_second],
            )
        } else {
            (
                table.table[row_first][col_second],
                table.table[row_second][col_first],
            )
        };
        output.push(left);
        output.push(right);
    }
    Ok(output)
}

/// 把文本规范化为大写字母序列，只保留 ASCII 字母并把 `J` 换成 `I`。
fn normalize(text: &str) -> Vec<char> {
    text.chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .map(normalize_char)
        .collect()
}

/// 将单个字符转大写并把 `J` 换成 `I`。
fn normalize_char(ch: char) -> char {
    let upper = ch.to_ascii_uppercase();
    if upper == 'J' { 'I' } else { upper }
}

/// 按 Playfair 规则把字母序列切成成对结构，必要时插入填充字母。
fn make_pairs(letters: &[char], filler: char) -> Vec<(char, char)> {
    let mut pairs = Vec::new();
    let mut index = 0;
    while index < letters.len() {
        let first = letters[index];
        if index + 1 >= letters.len() {
            pairs.push((first, filler));
            index += 1;
        } else if letters[index + 1] == first {
            let inserted = if filler == first {
                if first == 'X' { 'Q' } else { 'X' }
            } else {
                filler
            };
            pairs.push((first, inserted));
            index += 1;
        } else {
            pairs.push((first, letters[index + 1]));
            index += 2;
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::{PlayfairTable, decrypt, encrypt};
    use crate::Error;

    fn classic_table() -> PlayfairTable {
        PlayfairTable::new("PLAYFAIR IS A DIGRAM CIPHER", 'X').unwrap()
    }

    #[test]
    fn encrypts_classic_vector() {
        let table = classic_table();
        assert_eq!(
            encrypt("playfair cipher", &table).unwrap(),
            "LAYFPYRSMRAMCD"
        );
    }

    #[test]
    fn round_trips_without_padding() {
        let table = classic_table();
        let cipher = encrypt("playfair cipher", &table).unwrap();
        assert_eq!(decrypt(&cipher, &table).unwrap(), "PLAYFAIRCIPHER");
    }

    #[test]
    fn inserts_filler_between_repeats() {
        let table = PlayfairTable::new("key", 'x').unwrap();
        let cipher = encrypt("hello", &table).unwrap();
        assert_eq!(cipher, "DBNVMI");
        assert_eq!(decrypt(&cipher, &table).unwrap(), "HELXLO");
    }

    #[test]
    fn rejects_non_letter_filler() {
        assert!(matches!(
            PlayfairTable::new("key", '1'),
            Err(Error::InvalidKey(_))
        ));
    }

    #[test]
    fn rejects_empty_plaintext() {
        let table = classic_table();
        assert!(matches!(
            encrypt("123", &table),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn rejects_odd_ciphertext() {
        let table = classic_table();
        assert!(matches!(
            decrypt("ABC", &table),
            Err(Error::InvalidInput(_))
        ));
    }
}
