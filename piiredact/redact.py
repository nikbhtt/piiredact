"""Masking strategies, text and CSV redaction, and the audit trail.

The audit log never stores the original value. It stores a keyed fingerprint
(HMAC-SHA256, first 12 hex chars) so two log lines about the same email can be
linked during an investigation without the log itself becoming a PII leak.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Optional, TextIO

from .detectors import DEFAULT_KINDS, Match, find_pii

STRATEGIES = ("label", "mask", "hash")


def fingerprint(value: str, key: bytes) -> str:
    norm = re.sub(r"[\s-]", "", value).lower()
    return hmac.new(key, norm.encode(), hashlib.sha256).hexdigest()[:12]


def _mask(m: Match) -> str:
    v = m.value
    if m.kind == "EMAIL":
        user, _, domain = v.partition("@")
        return (user[0] if user else "") + "***@" + domain
    if m.kind in ("CARD", "AADHAAR", "PHONE"):
        # Keep separators and the last 4 digits, like a bank statement does.
        total = sum(c.isdigit() for c in v)
        out, seen = [], 0
        for c in v:
            if c.isdigit():
                seen += 1
                out.append(c if seen > total - 4 else "X")
            else:
                out.append(c)
        return "".join(out)
    if m.kind == "PAN":
        return "XXXXX" + v[5:9] + "X"
    if m.kind == "IPV4":
        a, b, _, _ = v.split(".")
        return f"{a}.{b}.x.x"
    return "*" * len(v)


@dataclass
class Redactor:
    strategy: str = "label"
    kinds: tuple = DEFAULT_KINDS
    key: bytes = field(default_factory=lambda: os.environ.get("PIIREDACT_KEY", "piiredact-demo-key").encode())

    def __post_init__(self):
        if self.strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {STRATEGIES}")

    def replacement(self, m: Match) -> str:
        if self.strategy == "label":
            return f"[{m.kind}]"
        if self.strategy == "mask":
            return _mask(m)
        # hash: stable pseudonym, so joins and counts still work after redaction
        return f"<{m.kind}:{fingerprint(m.value, self.key)}>"

    def redact_text(self, text: str) -> tuple[str, list[Match]]:
        matches = find_pii(text, self.kinds)
        out, pos = [], 0
        for m in matches:
            out.append(text[pos:m.start])
            out.append(self.replacement(m))
            pos = m.end
        out.append(text[pos:])
        return "".join(out), matches


@dataclass
class Report:
    rows: int = 0
    cells_changed: int = 0
    by_kind: Counter = field(default_factory=Counter)
    by_column: Counter = field(default_factory=Counter)

    @property
    def total(self) -> int:
        return sum(self.by_kind.values())

    def as_dict(self) -> dict:
        return {"rows": self.rows, "cells_changed": self.cells_changed, "findings": self.total,
                "by_kind": dict(self.by_kind), "by_column": dict(self.by_column)}


def _audit(audit: Optional[TextIO], key: bytes, **rec) -> None:
    if audit is None:
        return
    value = rec.pop("value")
    rec["fingerprint"] = fingerprint(value, key)
    audit.write(json.dumps(rec, sort_keys=True) + "\n")


def redact_csv(src: TextIO, dst: TextIO, redactor: Redactor, *, columns: Optional[Iterable[str]] = None,
               skip_columns: Iterable[str] = (), audit: Optional[TextIO] = None) -> Report:
    """Stream a CSV through the redactor row by row (constant memory).

    columns: only scan these columns (default: all). skip_columns: never touch
    these (IDs you need to keep joinable, for example).
    """
    reader = csv.DictReader(src)
    if reader.fieldnames is None:
        return Report()
    missing = [c for c in (columns or []) if c not in reader.fieldnames]
    if missing:
        raise KeyError(f"columns not in file: {missing}")
    scan = [c for c in (columns or reader.fieldnames) if c not in set(skip_columns)]
    writer = csv.DictWriter(dst, fieldnames=reader.fieldnames, lineterminator="\n")
    writer.writeheader()
    rep = Report()
    for i, row in enumerate(reader, start=2):  # line 1 is the header
        rep.rows += 1
        for col in scan:
            val = row.get(col)
            if not val:
                continue
            new, found = redactor.redact_text(val)
            if found:
                rep.cells_changed += 1
                row[col] = new
                for m in found:
                    rep.by_kind[m.kind] += 1
                    rep.by_column[col] += 1
                    _audit(audit, redactor.key, line=i, column=col, kind=m.kind,
                           action=redactor.strategy, value=m.value)
        writer.writerow(row)
    return rep


def profile_csv(src: TextIO, sample_rows: int = 500, kinds=DEFAULT_KINDS) -> dict[str, dict]:
    """Which columns hold PII, and how much? Reads only the first `sample_rows`."""
    reader = csv.DictReader(src)
    stats: dict[str, Counter] = {c: Counter() for c in (reader.fieldnames or [])}
    n = 0
    for row in reader:
        n += 1
        for col, val in row.items():
            if val:
                for m in find_pii(val, kinds):
                    stats[col][m.kind] += 1
        if n >= sample_rows:
            break
    return {c: {"rows_sampled": n, "kinds": dict(k), "hit_rate": round(sum(k.values()) / n, 3) if n else 0.0}
            for c, k in stats.items() if k}


def redact_string(text: str, strategy: str = "label") -> str:
    return Redactor(strategy=strategy).redact_text(text)[0]


def csv_text(rows: list[list[str]]) -> io.StringIO:
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    buf.seek(0)
    return buf
