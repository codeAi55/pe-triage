"""Shannon entropy over byte strings."""

from __future__ import annotations

import math
from collections import Counter

MAX_ENTROPY = 8.0


def shannon_entropy(data: bytes) -> float:
    """Entropy in bits per byte, in the range [0.0, 8.0].

    An empty input has no distribution, so it returns 0.0.
    """
    if not data:
        return 0.0

    length = len(data)
    total = 0.0
    for count in Counter(data).values():
        p = count / length
        total -= p * math.log2(p)
    return total


def is_high_entropy(data: bytes, threshold: float = 7.0) -> bool:
    """Whether entropy meets or exceeds `threshold` bits per byte.

    Compressed and encrypted regions sit near 8.0; ordinary code and
    data sit well below 7.0, which is why packers show up this way.
    """
    if not 0.0 <= threshold <= MAX_ENTROPY:
        raise ValueError(f"threshold must be in [0.0, {MAX_ENTROPY}], got {threshold}")
    return shannon_entropy(data) >= threshold
