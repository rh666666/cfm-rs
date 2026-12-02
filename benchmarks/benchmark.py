"""cfm-core Python API 性能基准。

衡量端到端吞吐（大块数据）与逐次调用开销（单分组接口），仅用于同机比较。

运行：uv run python benchmarks/benchmark.py
"""

from __future__ import annotations

import platform
import time
from collections.abc import Callable

from cfm_core import classical, hash, math, symmetric

MIB = 1024 * 1024


def best_of(rounds: int, func: Callable[[], object]) -> float:
    """重复执行并返回最短耗时（秒）。"""
    best = float("inf")
    for _ in range(rounds):
        start = time.perf_counter()
        func()
        best = min(best, time.perf_counter() - start)
    return best


def report_throughput(name: str, seconds: float, total_bytes: int) -> None:
    """打印吞吐行。"""
    mib = total_bytes / MIB
    print(f"{name:<28}{mib:8.2f} MiB {seconds * 1e3:9.1f} ms {mib / seconds:11.2f} MiB/s")


def report_per_call(name: str, seconds: float, calls: int, block_bytes: int) -> None:
    """打印逐次调用开销与折算吞吐。"""
    per_call_us = seconds / calls * 1e6
    mib = calls * block_bytes / MIB
    print(
        f"{name:<28}{per_call_us:8.3f} us/call {calls / seconds / 1000:9.1f} Kops/s "
        f"{mib / seconds:9.2f} MiB/s"
    )


def report_duration(name: str, seconds: float) -> None:
    """打印单次耗时。"""
    print(f"{name:<28}{seconds * 1e3:9.1f} ms")


def main() -> None:
    print("== cfm-core Python benchmarks ==")
    print(f"python={platform.python_version()} os={platform.system()} arch={platform.machine()}")
    print()

    data = bytes(4 * MIB)
    report_throughput("sha1_hex (4 MiB)", best_of(5, lambda: hash.sha1_hex(data)), len(data))
    report_throughput("sm3_hex (4 MiB)", best_of(5, lambda: hash.sm3_hex(data)), len(data))

    key16 = bytes(16)
    report_throughput(
        "rc4_crypt (4 MiB)",
        best_of(5, lambda: symmetric.rc4_crypt(data, b"Key")),
        len(data),
    )
    report_throughput(
        "zuc_keystream (4 MiB)",
        best_of(5, lambda: symmetric.zuc_keystream(len(data), key16, key16)),
        len(data),
    )
    print()

    text = "the quick brown fox jumps over the lazy dog " * 2400
    payload = len(text)
    report_throughput(
        "affine_encrypt (~100 KB)",
        best_of(5, lambda: classical.affine_encrypt(text, 5, 8)),
        payload,
    )
    report_throughput(
        "vigenere_encrypt (~100 KB)",
        best_of(5, lambda: classical.vigenere_encrypt(text, "key")),
        payload,
    )
    report_throughput(
        "keyed_sub_encrypt (~100 KB)",
        best_of(5, lambda: classical.keyed_sub_encrypt(text, "key")),
        payload,
    )
    report_throughput(
        "hill_encrypt (~100 KB)",
        best_of(5, lambda: classical.hill_encrypt(text, [[11, 8], [3, 7]])),
        payload,
    )
    print()

    calls = 200_000
    block16 = bytes(16)
    block8 = bytes(8)
    aes_seconds = best_of(
        3, lambda: _call_loop(symmetric.aes_encrypt_ecb, (block16, block16), calls)
    )
    report_per_call("aes_encrypt_ecb (py)", aes_seconds, calls, 16)
    des_seconds = best_of(3, lambda: _call_loop(symmetric.des_encrypt_ecb, (block8, block8), calls))
    report_per_call("des_encrypt_ecb (py)", des_seconds, calls, 8)
    sm4_seconds = best_of(
        3, lambda: _call_loop(symmetric.sm4_encrypt_ecb, (block16, block16), calls)
    )
    report_per_call("sm4_encrypt_ecb (py)", sm4_seconds, calls, 16)
    print()

    empty = ""
    overhead = best_of(5, lambda: _call_loop(classical.affine_encrypt, (empty, 5, 8), calls))
    print(f"{'python call overhead':<28}{overhead / calls * 1e6:8.3f} us/call")

    report_duration("sieve(1,000,000)", best_of(3, lambda: math.sieve(1_000_000)))
    report_duration("matrix_det 3x3 (x10000)", best_of(3, lambda: _det_loop(10_000)))


def _call_loop(func: Callable[..., object], args: tuple[object, ...], times: int) -> None:
    """反复调用以测量逐次开销，结果直接丢弃。"""
    for _ in range(times):
        func(*args)


def _det_loop(times: int) -> None:
    rows = [[6, 1, 1], [4, -2, 5], [2, 8, 7]]
    for _ in range(times):
        math.matrix_det(rows)


if __name__ == "__main__":
    main()
