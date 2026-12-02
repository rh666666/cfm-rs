//! 公共 API 的端到端集成测试，覆盖各模块的关键测试向量与往返性质。

use cfm_rs::classical::{affine, hill, keyed_sub, playfair, vigenere};
use cfm_rs::hash::{sha1, sm3};
use cfm_rs::math::matrix::Matrix;
use cfm_rs::math::modular;
use cfm_rs::math::prime;
use cfm_rs::symmetric::{aes, des, rc4, sm4, zuc};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn affine_encrypts_and_roundtrips() {
    assert_eq!(affine::encrypt("hello", 5, 8).unwrap(), "rclla");
    let cipher = affine::encrypt("Hello, World!", 5, 8).unwrap();
    assert_eq!(affine::decrypt(&cipher, 5, 8).unwrap(), "Hello, World!");
    assert!(affine::encrypt("abc", 2, 3).is_err());
}

#[test]
fn vigenere_encrypts_and_roundtrips() {
    assert_eq!(vigenere::encrypt("hello", "key").unwrap(), "rijvs");
    let cipher = vigenere::encrypt("Hello, World!", "key").unwrap();
    assert_eq!(vigenere::decrypt(&cipher, "key").unwrap(), "Hello, World!");
    assert!(vigenere::encrypt("hi", "123").is_err());
}

#[test]
fn keyed_substitution_roundtrips() {
    let alphabet = keyed_sub::build_alphabet("key").unwrap();
    assert_eq!(alphabet.len(), 26);
    let cipher = keyed_sub::encrypt("Hello, World!", "key").unwrap();
    assert_eq!(keyed_sub::decrypt(&cipher, "key").unwrap(), "Hello, World!");
}

#[test]
fn playfair_matches_reference_vector() {
    let cipher = playfair::encrypt(
        "playfair cipher",
        &playfair::PlayfairTable::new("PLAYFAIR IS A DIGRAM CIPHER", 'X').unwrap(),
    )
    .unwrap();
    assert_eq!(cipher, "LAYFPYRSMRAMCD");
}

#[test]
fn hill_matches_reference_vector() {
    let key = Matrix::new(2, 2, vec![11u8, 8, 3, 7]).unwrap();
    assert_eq!(hill::encrypt("hi", &key).unwrap(), "XI");
    assert_eq!(hill::decrypt("XI", &key).unwrap(), "HI");
}

#[test]
fn rc4_matches_reference_vector() {
    let cipher = rc4::crypt(b"Plaintext", b"Key").unwrap();
    assert_eq!(hex(&cipher), "bbf316e8d940af0ad3");
    assert_eq!(rc4::crypt(&cipher, b"Key").unwrap(), b"Plaintext");
    assert!(rc4::crypt(b"data", b"").is_err());
}

#[test]
fn aes_matches_fips197_vector() {
    let block = hex_to_array16("00112233445566778899aabbccddeeff");
    let key = hex_to_array16("000102030405060708090a0b0c0d0e0f");
    let cipher = aes::encrypt_ecb(&block, &key, aes::AesKeySize::Aes128).unwrap();
    assert_eq!(hex(&cipher), "69c4e0d86a7b0430d8cdb78070b4c55a");
    assert_eq!(
        aes::decrypt_ecb(&cipher, &key, aes::AesKeySize::Aes128).unwrap(),
        block
    );
}

#[test]
fn des_matches_reference_vector() {
    let block = hex_to_array8("0123456789abcdef");
    let key = hex_to_array8("133457799bbcdff1");
    let cipher = des::encrypt_ecb(&block, &key).unwrap();
    assert_eq!(hex(&cipher), "85e813540f0ab405");
    assert_eq!(des::decrypt_ecb(&cipher, &key).unwrap(), block);
}

#[test]
fn sm4_matches_reference_vector() {
    let block = hex_to_array16("0123456789abcdeffedcba9876543210");
    let key = hex_to_array16("0123456789abcdeffedcba9876543210");
    let cipher = sm4::encrypt_ecb(&block, &key).unwrap();
    assert_eq!(hex(&cipher), "681edf34d206965e86b3e94f536e4246");
    assert_eq!(sm4::decrypt_ecb(&cipher, &key).unwrap(), block);
}

#[test]
fn zuc_matches_reference_vector() {
    let keystream = zuc::keystream(8, &[0u8; 16], &[0u8; 16]).unwrap();
    assert_eq!(hex(&keystream), "27bede74018082da");
}

#[test]
fn hashes_match_standard_vectors() {
    assert_eq!(
        hex(&sha1::digest(b"abc").unwrap()),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&sm3::digest(b"abc").unwrap()),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    );
}

#[test]
fn math_helpers_behave() {
    assert_eq!(
        prime::sieve(30).unwrap(),
        [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    );
    assert!(prime::is_prime(97).unwrap());
    assert!(!prime::is_prime(91).unwrap());
    assert_eq!(modular::egcd(3, 26).unwrap(), (1, 9, -1));
    assert_eq!(modular::mod_inv(3, 26).unwrap(), 9);
    assert_eq!(modular::mod_pow(4, 13, 497).unwrap(), 445);
}

#[test]
fn matrix_inverse_is_identity() {
    let key = Matrix::new(2, 2, vec![11i64, 8, 3, 7]).unwrap();
    let inverse = key.inverse_mod(26).unwrap();
    let as_u8 = |m: &Matrix<i64>| {
        Matrix::new(
            m.rows(),
            m.cols(),
            (0..m.rows())
                .flat_map(|i| (0..m.cols()).map(move |j| (*m.get(i, j).unwrap() % 26) as u8))
                .collect(),
        )
        .unwrap()
    };
    let product = as_u8(&key).mul_mod(&as_u8(&inverse), 26).unwrap();
    assert_eq!(product, Matrix::new(2, 2, vec![1u8, 0, 0, 1]).unwrap());
}

fn hex_to_array16(s: &str) -> [u8; 16] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn hex_to_array8(s: &str) -> [u8; 8] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}
