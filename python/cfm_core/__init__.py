"""cfm-core：按命名空间分组的 Rust 实现。"""

from . import classical, hash, math, symmetric
from ._cfm_core import __version__ as __version__

__all__ = ["__version__", "classical", "hash", "math", "symmetric"]
