import math

import pytest

from petriage.entropy import is_high_entropy, shannon_entropy


def test_empty_input_has_zero_entropy():
    assert shannon_entropy(b"") == 0.0


def test_single_repeated_byte_has_zero_entropy():
    assert shannon_entropy(b"\x00" * 1024) == 0.0


def test_two_equally_likely_bytes_give_one_bit():
    assert shannon_entropy(b"\x00\xff" * 512) == pytest.approx(1.0)


def test_every_byte_once_gives_eight_bits():
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_entropy_never_exceeds_eight_bits():
    data = bytes(range(256)) * 4
    assert shannon_entropy(data) <= 8.0 + 1e-9


def test_entropy_is_order_independent():
    forward = bytes(range(256))
    backward = bytes(reversed(range(256)))
    assert shannon_entropy(forward) == pytest.approx(shannon_entropy(backward))


def test_known_four_symbol_distribution():
    # Four symbols at equal probability is exactly 2 bits.
    assert shannon_entropy(b"abcd" * 64) == pytest.approx(math.log2(4))


def test_is_high_entropy_true_for_uniform_bytes():
    assert is_high_entropy(bytes(range(256)) * 8)


def test_is_high_entropy_false_for_text():
    assert not is_high_entropy(b"the quick brown fox " * 64)


def test_is_high_entropy_rejects_threshold_above_eight():
    with pytest.raises(ValueError):
        is_high_entropy(b"abc", threshold=9.0)


def test_is_high_entropy_rejects_negative_threshold():
    with pytest.raises(ValueError):
        is_high_entropy(b"abc", threshold=-1.0)
