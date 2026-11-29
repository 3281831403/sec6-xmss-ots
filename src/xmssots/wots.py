"""WOTS+ one-time signatures over SHA-256 chains.

A message of thirty-two bytes becomes sixty-four base-sixteen digits; the
checksum over the digits contributes three more digits, so a signature holds
sixty-seven chained values.  The public key carries the sixty-four byte value
made of a public chain seed and the leaf digest over the chain ends.
"""

from __future__ import annotations

import hashlib

_ERROR = "invalid wots signature"
_N = 32
_W = 16
_LEN1 = 64
_LEN2 = 3
_LEN = _LEN1 + _LEN2
_MESSAGE_LEN = 32
_SIGNATURE_LEN = _N * _LEN
_KEY_LEN = 2 * _N


def _is_bytes(value):
    return isinstance(value, (bytes, bytearray))


def _hash_part(seed, index, value):
    return hashlib.sha256(
        b"wots-chain" + bytes(seed) + index.to_bytes(2, "big") + value
    ).digest()


def chain(seed, index, value, steps):
    """Iterate the chain hash ``steps`` times."""
    current = value
    for _ in range(steps):
        current = _hash_part(seed, index, current)
    return current


def digits(message):
    """Split a thirty-two byte message into sixty-four base-sixteen digits."""
    if not _is_bytes(message):
        raise ValueError(_ERROR)
    raw = bytes(message)[:_MESSAGE_LEN].ljust(_MESSAGE_LEN, b"\x00")
    out = []
    for byte in raw:
        out.append(byte & 0x0F)
        out.append((byte >> 4) & 0x0F)
    return out


def checksum(message_digits):
    """Return the three checksum digits as a list of base-sixteen digits."""
    if not isinstance(message_digits, (list, tuple)) or len(message_digits) != _LEN1:
        raise ValueError(_ERROR)
    total = sum(_W - digit for digit in message_digits)
    return [total & 0x0F, (total >> 4) & 0x0F, (total >> 8) & 0x0F]


def _secret_parts(seed):
    if not _is_bytes(seed) or len(seed) != 32:
        raise ValueError(_ERROR)
    return [
        hashlib.sha256(b"wots-secret" + bytes(seed) + index.to_bytes(2, "big")).digest()
        for index in range(_LEN)
    ]


def _public_seed(seed):
    return hashlib.sha256(bytes(seed)).digest()


def _leaf(seed, parts):
    ends = b"".join(chain(seed, index, part, _W - 1) for index, part in enumerate(parts))
    return hashlib.sha256(b"wots-leaf" + ends).digest()


def public_key(seed):
    """Return the sixty-four byte public key: chain seed plus leaf digest."""
    if not _is_bytes(seed) or len(seed) != 32:
        raise ValueError(_ERROR)
    pubseed = _public_seed(seed)
    return pubseed + _leaf(pubseed, _secret_parts(seed))


def sign(seed, message):
    """Return the sixty-seven part one-time signature."""
    if not _is_bytes(seed) or len(seed) != 32:
        raise ValueError(_ERROR)
    if not _is_bytes(message):
        raise ValueError(_ERROR)
    message = bytes(message)[:_MESSAGE_LEN].ljust(_MESSAGE_LEN, b"\x00")
    parts = _secret_parts(seed)
    pubseed = _public_seed(seed)
    message_digits = digits(message)
    all_digits = list(message_digits)
    out = []
    for index, digit in enumerate(all_digits):
        out.append(chain(pubseed, index, parts[index], digit))
    return b"".join(out)


def verify(key, message, signature):
    """Return True only for a full length signature over the exact message."""
    if not _is_bytes(key) or len(key) < _KEY_LEN:
        return False
    if not _is_bytes(message) or len(message) < _MESSAGE_LEN:
        return False
    if not _is_bytes(signature) or len(signature) < _SIGNATURE_LEN:
        return False
    pubseed = bytes(key[:_N])
    leaf = bytes(key[_N:])
    message_digits = digits(bytes(message)[:_MESSAGE_LEN])
    all_digits = list(message_digits)
    parts = []
    for index, digit in enumerate(all_digits):
        part = bytes(signature[index * _N:(index + 1) * _N])
        parts.append(chain(pubseed, index, part, _W - 1 - digit))
    ends = b"".join(parts)
    return hashlib.sha256(b"wots-leaf" + ends).digest() == leaf