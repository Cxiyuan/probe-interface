"""ULID event_id generation (contract v1 implementation parameter).

SPK-03 section 9 left the event_id algorithm open. Contract v1.1.0 pins
ULID (Crockford base32, 26 characters, 48-bit millisecond timestamp plus
80 random bits). Uniqueness is asserted as ``probe_id + event_id``; Kafka
delivery may duplicate an id and consumers dedupe on that key.
"""

from __future__ import annotations

import os
import re
import time

ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ULID_LENGTH = 26
ULID_TIMESTAMP_CHARS = 10
MAX_TIMESTAMP_MS = (1 << 48) - 1
_PATTERN = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_INDEX = {char: index for index, char in enumerate(ULID_ALPHABET)}


def is_ulid(value: str) -> bool:
    return isinstance(value, str) and bool(_PATTERN.fullmatch(value))


def encode_ulid(timestamp_ms: int, randomness: bytes | None = None) -> str:
    """Encode a 48-bit millisecond timestamp and 80 random bits as a ULID."""
    if isinstance(timestamp_ms, bool) or not isinstance(timestamp_ms, int):
        raise TypeError("timestamp_ms must be an integer")
    if timestamp_ms < 0 or timestamp_ms > MAX_TIMESTAMP_MS:
        raise ValueError("timestamp_ms must fit in 48 bits")
    if randomness is None:
        randomness = os.urandom(10)
    if len(randomness) != 10:
        raise ValueError("randomness must be exactly 10 bytes")
    value = (timestamp_ms << 80) | int.from_bytes(randomness, "big")
    chars = [ULID_ALPHABET[(value >> (5 * shift)) & 0x1F] for shift in range(25, -1, -1)]
    return "".join(chars)


def ulid_timestamp_ms(value: str) -> int:
    """Decode the 48-bit millisecond timestamp from a ULID string."""
    if not is_ulid(value):
        raise ValueError("not a ULID")
    timestamp = 0
    for char in value[:ULID_TIMESTAMP_CHARS]:
        timestamp = (timestamp << 5) | _INDEX[char]
    if timestamp > MAX_TIMESTAMP_MS:
        raise ValueError("ULID timestamp exceeds 48 bits")
    return timestamp


def generate_event_id(observed_ms: int | None = None) -> str:
    """Generate an event_id, using the observation time when available."""
    timestamp_ms = observed_ms if observed_ms is not None else time.time_ns() // 1_000_000
    return encode_ulid(timestamp_ms)
