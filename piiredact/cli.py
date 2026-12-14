"""Command line: piiredact text | csv | scan."""
from __future__ import annotations

import argparse
import json
import sys

from .detectors import DEFAULT_KINDS
from .redact import STRATEGIES, Redactor, profile_csv, redact_csv


def _kinds(s: str | None):
    return tuple(k.strip().upper() for k in s.split(",")) if s else DEFAULT_KINDS


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="piiredact", description="Find and mask PII in text and CSV files.")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("text", help="redact text from a file or stdin")
    t.add_argument("path", nargs="?", default="-")
    t.add_argument("--strategy", choices=STRATEGIES, default="label")
    t.add_argument("--kinds", help="comma list, e.g. EMAIL,PHONE (default: all)")

    c = sub.add_parser("csv", help="redact a CSV file, streaming")
    c.add_argument("src")
    c.add_argument("dst")
    c.add_argument("--strategy", choices=STRATEGIES, default="mask")
    c.add_argument("--kinds")
    c.add_argument("--columns", help="only scan these columns")
    c.add_argument("--skip", default="", help="never touch these columns")
    c.add_argument("--audit", help="write a JSONL audit log here (fingerprints, never raw values)")
    c.add_argument("--report", action="store_true", help="print a JSON summary")

    s = sub.add_parser("scan", help="profile a CSV: which columns hold PII (no output file)")
    s.add_argument("src")
    s.add_argument("--rows", type=int, default=500)
    s.add_argument("--fail-on-find", action="store_true", help="exit 1 if any PII is found (CI gate)")

    a = p.parse_args(argv)

    if a.cmd == "text":
        data = sys.stdin.read() if a.path == "-" else open(a.path, encoding="utf-8").read()
        out, found = Redactor(strategy=a.strategy, kinds=_kinds(a.kinds)).redact_text(data)
        sys.stdout.write(out)
        print(f"\n# {len(found)} finding(s)", file=sys.stderr)
        return 0

    if a.cmd == "csv":
        r = Redactor(strategy=a.strategy, kinds=_kinds(a.kinds))
        cols = [x.strip() for x in a.columns.split(",")] if a.columns else None
        skip = [x.strip() for x in a.skip.split(",") if x.strip()]
        audit = open(a.audit, "w", encoding="utf-8") if a.audit else None
        try:
            with open(a.src, newline="", encoding="utf-8") as fi, open(a.dst, "w", newline="", encoding="utf-8") as fo:
                rep = redact_csv(fi, fo, r, columns=cols, skip_columns=skip, audit=audit)
        finally:
            if audit:
                audit.close()
        if a.report:
            print(json.dumps(rep.as_dict(), indent=2))
        else:
            print(f"{rep.rows} rows, {rep.total} findings in {rep.cells_changed} cells -> {a.dst}", file=sys.stderr)
        return 0

    with open(a.src, newline="", encoding="utf-8") as fi:
        prof = profile_csv(fi, a.rows)
    print(json.dumps(prof, indent=2))
    return 1 if (a.fail_on_find and prof) else 0


if __name__ == "__main__":
    raise SystemExit(main())
