"""数学工具。"""

from .._cfm_core import (
    egcd,
    is_prime,
    matrix_det,
    matrix_inverse_mod,
    mod_inv,
    mod_pow,
    sieve,
)

__all__ = [
    "egcd",
    "is_prime",
    "matrix_det",
    "matrix_inverse_mod",
    "mod_inv",
    "mod_pow",
    "sieve",
]
