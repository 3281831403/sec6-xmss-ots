"""Public contract tests for WOTS+ one-time signatures."""

from __future__ import annotations

import pytest

from xmssots import chain, checksum, digits, public_key, sign, verify

SEED = bytes(range(32))
MESSAGE = bytes(32)
KEY = public_key(SEED)
SIGNATURE = sign(SEED, MESSAGE)


def test_public_key_and_signature_known_sizes() -> None:
    assert len(KEY) == 64
    assert len(SIGNATURE) == 2144
    assert verify(KEY, MESSAGE, SIGNATURE) is True


def test_public_message_digits_are_high_nibble_first() -> None:
    assert digits(bytes.fromhex("0123456789abcdef") * 4)[:8] == [0, 1, 2, 3, 4, 5, 6, 7]
    assert checksum(digits(bytes(32))) == [3, 12, 0]


def test_public_message_length_must_be_thirty_two_bytes() -> None:
    with pytest.raises(ValueError):
        sign(SEED, bytes(31))
    with pytest.raises(ValueError):
        sign(SEED, bytes(33))


def test_public_signature_length_is_exact() -> None:
    signature = sign(SEED, MESSAGE)
    assert verify(KEY, MESSAGE, signature) is True
    assert verify(KEY, MESSAGE, signature.ljust(2176, b"\x00")) is False
    assert verify(KEY, MESSAGE, signature[:-32]) is False


def test_public_public_key_and_message_lengths_are_exact() -> None:
    assert verify(KEY + b"\x00", MESSAGE, SIGNATURE) is False
    assert verify(KEY, MESSAGE + b"\x00", SIGNATURE) is False
    assert verify(KEY, MESSAGE, SIGNATURE) is True