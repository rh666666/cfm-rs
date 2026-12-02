"""针对已安装 cfm_core 包的集成测试。"""

import pytest

import cfm_core
from cfm_core import classical, hash, math, symmetric

AES_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
AES_BLOCK = bytes.fromhex("00112233445566778899aabbccddeeff")
DES_KEY = bytes.fromhex("133457799bbcdff1")
DES_BLOCK = bytes.fromhex("0123456789abcdef")
SM4_KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")
SM4_BLOCK = bytes.fromhex("0123456789abcdeffedcba9876543210")


def test_version_is_non_empty_string():
    assert isinstance(cfm_core.__version__, str)
    assert cfm_core.__version__


def test_namespace_functions_are_callable():
    assert callable(classical.affine_encrypt)
    assert callable(classical.keyed_sub_encrypt)
    assert callable(classical.playfair_encrypt)
    assert callable(classical.hill_encrypt)
    assert callable(symmetric.rc4_crypt)
    assert callable(symmetric.aes_encrypt_ecb)
    assert callable(symmetric.des_encrypt_ecb)
    assert callable(symmetric.sm4_encrypt_ecb)
    assert callable(hash.sha1_hex)
    assert callable(hash.sm3_hex)
    assert callable(math.sieve)
    assert callable(math.matrix_det)


def test_affine_encrypt_known_vector():
    assert classical.affine_encrypt("hello", 5, 8) == "rclla"


def test_affine_decrypt_roundtrip():
    assert classical.affine_decrypt("rclla", 5, 8) == "hello"


def test_affine_rejects_non_coprime_a():
    with pytest.raises(ValueError):
        classical.affine_encrypt("hello", 2, 3)


def test_keyed_sub_build_alphabet_has_26_letters():
    assert len(classical.keyed_sub_build_alphabet("key")) == 26


def test_keyed_sub_roundtrip():
    ciphertext = classical.keyed_sub_encrypt("hello", "key")
    assert classical.keyed_sub_decrypt(ciphertext, "key") == "hello"


def test_vigenere_encrypt_known_vector():
    assert classical.vigenere_encrypt("hello", "key") == "rijvs"


def test_vigenere_roundtrip():
    assert classical.vigenere_decrypt("rijvs", "key") == "hello"


def test_playfair_encrypt_known_vector():
    key = "PLAYFAIR IS A DIGRAM CIPHER"
    assert classical.playfair_encrypt("playfair cipher", key, "X") == "LAYFPYRSMRAMCD"


def test_hill_encrypt_known_vector():
    assert classical.hill_encrypt("hi", [[11, 8], [3, 7]]) == "XI"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ],
)
def test_sha1_hex_known_vectors(data, expected):
    assert hash.sha1_hex(data) == expected


def test_sm3_hex_known_vector():
    expected = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    assert hash.sm3_hex(b"abc") == expected


def test_rc4_crypt_known_vector():
    assert symmetric.rc4_crypt(b"Plaintext", b"Key").hex() == "bbf316e8d940af0ad3"


def test_rc4_keystream_has_requested_length():
    assert len(symmetric.rc4_keystream(4, b"Key")) == 4


def test_aes_encrypt_ecb_known_vector():
    actual = symmetric.aes_encrypt_ecb(AES_BLOCK, AES_KEY)
    assert actual.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_aes_rejects_unsupported_key_length():
    with pytest.raises(ValueError):
        symmetric.aes_encrypt_ecb(AES_BLOCK, b"short")


def test_des_encrypt_ecb_known_vector():
    actual = symmetric.des_encrypt_ecb(DES_BLOCK, DES_KEY)
    assert actual.hex() == "85e813540f0ab405"


def test_des_rejects_wrong_block_size():
    with pytest.raises(ValueError):
        symmetric.des_encrypt_ecb(b"short", DES_KEY)


def test_sm4_encrypt_ecb_known_vector():
    actual = symmetric.sm4_encrypt_ecb(SM4_BLOCK, SM4_KEY)
    assert actual.hex() == "681edf34d206965e86b3e94f536e4246"


def test_zuc_keystream_known_vector():
    actual = symmetric.zuc_keystream(8, bytes(16), bytes(16))
    assert actual.hex() == "27bede74018082da"


def test_sieve_first_ten_primes():
    assert math.sieve(30) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]


def test_is_prime():
    assert math.is_prime(17) is True
    assert math.is_prime(15) is False


def test_egcd():
    assert math.egcd(3, 26) == (1, 9, -1)


def test_mod_inv():
    assert math.mod_inv(3, 26) == 9


def test_mod_pow():
    assert math.mod_pow(4, 13, 497) == 445


def test_matrix_det():
    assert math.matrix_det([[1, 2], [3, 4]]) == -2


def test_matrix_inverse_mod():
    assert math.matrix_inverse_mod([[11, 8], [3, 7]], 26) == [[7, 18], [23, 11]]
