"""PII detectors.

Each detector is a regex that finds candidates plus an optional validator that
throws away look-alikes (an invoice number is not an Aadhaar number just because
it has 12 digits). Validators are what keep the false-positive rate down.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

# ---------------------------------------------------------------- checksums

# Verhoeff tables (used by Aadhaar's last digit).
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Digit to append so that `digits + d` passes Verhoeff (used to build test data)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# ---------------------------------------------------------------- validators

def _aadhaar_ok(m: str) -> bool:
    d = _digits(m)
    # Aadhaar never starts with 0 or 1 and carries a Verhoeff check digit.
    return len(d) == 12 and d[0] not in "01" and verhoeff_valid(d)


def _card_ok(m: str) -> bool:
    d = _digits(m)
    return 13 <= len(d) <= 19 and luhn_valid(d) and len(set(d)) > 1


def _pan_ok(m: str) -> bool:
    # 4th letter is the holder type: P person, C company, H HUF, F firm, A AOP,
    # T trust, B BOI, L local authority, J artificial juridical person, G govt.
    return m[3].upper() in "PCHFATBLJG"


def _ipv4_ok(m: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(m)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback)


def _phone_ok(m: str) -> bool:
    d = _digits(m)
    if m.strip().startswith("0") and len(d) == 11:
        return True  # Indian landline written with its STD code, e.g. 022 2345 6789
    if d.startswith("91") and len(d) == 12:
        d = d[2:]
    elif d.startswith("0") and len(d) == 11:
        d = d[1:]
    # Indian mobile numbers: 10 digits starting 6-9. International: 11-15 digits with +.
    if len(d) == 10:
        return d[0] in "6789"
    return m.strip().startswith("+") and 11 <= len(d) <= 15


# ---------------------------------------------------------------- registry

@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern
    validate: Optional[Callable[[str], bool]] = None
    priority: int = 0  # higher wins when two detectors claim overlapping text

    def find(self, text: str) -> Iterable["Match"]:
        for m in self.pattern.finditer(text):
            value = m.group(0)
            if self.validate is None or self.validate(value):
                yield Match(self.kind, m.start(), m.end(), value, self.priority)


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int
    value: str
    priority: int = 0


_B = r"(?<![\w@.+-])"   # left boundary: not inside a longer token
_E = r"(?![\w@-])"       # right boundary

DETECTORS: dict[str, Detector] = {
    "EMAIL": Detector("EMAIL", re.compile(_B + r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}" + _E), priority=50),
    "CARD": Detector("CARD", re.compile(_B + r"\d(?:[ -]?\d){12,18}" + _E), _card_ok, priority=40),
    "AADHAAR": Detector("AADHAAR", re.compile(_B + r"\d{4}[ -]?\d{4}[ -]?\d{4}" + _E), _aadhaar_ok, priority=45),
    "PAN": Detector("PAN", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}\d{4}[A-Za-z](?![A-Za-z0-9])"), _pan_ok, priority=30),
    "PHONE": Detector("PHONE", re.compile(_B + r"(?:\+\d{1,3}[ -]?)?(?:\(?\d{2,5}\)?[ -]?)?\d{3,5}[ -]?\d{4,5}" + _E), _phone_ok, priority=20),
    "IPV4": Detector("IPV4", re.compile(_B + r"(?:\d{1,3}\.){3}\d{1,3}" + _E), _ipv4_ok, priority=35),
}

DEFAULT_KINDS = tuple(DETECTORS)


def find_pii(text: str, kinds: Iterable[str] = DEFAULT_KINDS) -> list[Match]:
    """All non-overlapping PII matches in `text`, left to right.

    When two detectors claim overlapping text, the higher-priority one wins,
    then the longer match. So a valid Aadhaar beats the phone detector that
    would also accept its last ten digits.
    """
    cands: list[Match] = []
    for k in kinds:
        if k not in DETECTORS:
            raise ValueError(f"unknown PII kind: {k}")
        cands.extend(DETECTORS[k].find(text))
    cands.sort(key=lambda m: (-m.priority, -(m.end - m.start), m.start))
    taken: list[Match] = []
    for m in cands:
        if all(m.end <= t.start or m.start >= t.end for t in taken):
            taken.append(m)
    return sorted(taken, key=lambda m: m.start)
