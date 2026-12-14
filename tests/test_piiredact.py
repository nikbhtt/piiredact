import io
import json

import pytest

from piiredact import (Redactor, find_pii, luhn_valid, profile_csv, redact_csv, redact_string,
                       verhoeff_check_digit, verhoeff_valid)
from piiredact.cli import main
from piiredact.redact import csv_text, fingerprint


def aadhaar(prefix="23456789012"):
    """A synthetic number that passes the Verhoeff check (built at runtime, not a real person's)."""
    return prefix + verhoeff_check_digit(prefix)


def kinds(text):
    return [m.kind for m in find_pii(text)]


# ---------------------------------------------------------------- checksums

def test_verhoeff_round_trip_and_single_digit_errors_caught():
    good = aadhaar()
    assert verhoeff_valid(good)
    for i in range(len(good)):
        bad = good[:i] + str((int(good[i]) + 1) % 10) + good[i + 1:]
        assert not verhoeff_valid(bad), f"typo at {i} not caught"


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


# ---------------------------------------------------------------- detection

def test_detects_each_kind():
    a = aadhaar()
    text = (f"asha.k@example.com, +91 98765 43210, ABCPE1234F, {a[:4]} {a[4:8]} {a[8:]}, "
            f"4111-1111-1111-1111, 203.0.113.7")
    assert kinds(text) == ["EMAIL", "PHONE", "PAN", "AADHAAR", "CARD", "IPV4"]


@pytest.mark.parametrize("text", [
    "Invoice 100023456789 paid",          # 12 digits but starts with 1: not Aadhaar
    "Order 234567890125 shipped",         # 12 digits, fails Verhoeff
    "ref 4111111111111112",               # 16 digits, fails Luhn
    "build v1.2.3.4 and 999.1.1.1",       # version tag and an out-of-range octet
    "ABCDE1234F",                         # PAN shape, but E is not a valid holder type
    "call 12345 67890",                   # 10 digits not starting 6-9
    "on 2024-12-01 at 10:30",
])
def test_look_alikes_are_not_flagged(text):
    assert kinds(text) == []


@pytest.mark.parametrize("phone", ["9876543210", "+91 98765 43210", "098765 43210", "022 2345 6789", "+44 20 7946 0958"])
def test_phone_formats(phone):
    assert kinds(f"tel {phone}.") == ["PHONE"]


def test_aadhaar_wins_over_phone_on_overlap():
    a = aadhaar("98765432101")  # starts with 9, so the last 10 digits look like a mobile number
    assert kinds(f"id {a}") == ["AADHAAR"]


def test_email_inside_url_like_text_and_kind_filter():
    text = "write to ops+alerts@mail.example.co.in today"
    assert [m.value for m in find_pii(text)] == ["ops+alerts@mail.example.co.in"]
    assert find_pii(text, kinds=["PHONE"]) == []
    with pytest.raises(ValueError):
        find_pii(text, kinds=["SSN"])


# ---------------------------------------------------------------- strategies

def test_label_mask_and_hash_strategies():
    text = "Card 4111 1111 1111 1111, mail asha@example.com"
    assert redact_string(text) == "Card [CARD], mail [EMAIL]"
    assert redact_string(text, "mask") == "Card XXXX XXXX XXXX 1111, mail a***@example.com"
    hashed = redact_string(text, "hash")
    assert "4111" not in hashed and "asha" not in hashed
    assert hashed.count("<CARD:") == 1 and hashed.count("<EMAIL:") == 1


def test_hash_is_stable_per_key_and_normalises_formatting():
    r = Redactor(strategy="hash", key=b"k1")
    a, _ = r.redact_text("+91 98765 43210")
    b, _ = r.redact_text("+91-98765-43210")
    assert a == b  # same person, different formatting -> same pseudonym
    other, _ = Redactor(strategy="hash", key=b"k2").redact_text("+91 98765 43210")
    assert other != a  # a different key cannot be linked
    with pytest.raises(ValueError):
        Redactor(strategy="shred")


# ---------------------------------------------------------------- CSV + audit

def _sample():
    return csv_text([
        ["id", "name", "email", "phone", "note"],
        ["1", "Asha", "asha@example.com", "9876543210", "PAN ABCPE1234F on file"],
        ["2", "Ravi", "", "+91 91234 56789", "no issues"],
        ["3", "Meera", "meera@example.org", "", f"aadhaar {aadhaar()}"],
    ])


def test_redact_csv_streams_and_reports():
    out = io.StringIO()
    rep = redact_csv(_sample(), out, Redactor(strategy="label"), skip_columns=["id"])
    lines = out.getvalue().splitlines()
    assert lines[0] == "id,name,email,phone,note"
    assert lines[1] == "1,Asha,[EMAIL],[PHONE],PAN [PAN] on file"
    assert lines[3] == "3,Meera,[EMAIL],,aadhaar [AADHAAR]"
    assert rep.rows == 3 and rep.total == 6 and rep.cells_changed == 6
    assert rep.by_kind == {"EMAIL": 2, "PHONE": 2, "PAN": 1, "AADHAAR": 1}


def test_audit_log_has_fingerprints_never_raw_values():
    out, audit = io.StringIO(), io.StringIO()
    redact_csv(_sample(), out, Redactor(strategy="mask", key=b"k"), audit=audit)
    recs = [json.loads(line) for line in audit.getvalue().splitlines()]
    assert len(recs) == 6
    assert recs[0] == {"action": "mask", "column": "email", "fingerprint": fingerprint("asha@example.com", b"k"),
                       "kind": "EMAIL", "line": 2}
    raw = audit.getvalue()
    for secret in ("asha@example.com", "9876543210", "ABCPE1234F", aadhaar()):
        assert secret not in raw


def test_columns_option_and_missing_column_error():
    out = io.StringIO()
    rep = redact_csv(_sample(), out, Redactor(), columns=["email"])
    assert rep.by_column == {"email": 2}
    assert "9876543210" in out.getvalue()  # phone column was not in scope
    with pytest.raises(KeyError):
        redact_csv(_sample(), io.StringIO(), Redactor(), columns=["ssn"])


def test_profile_finds_pii_columns():
    prof = profile_csv(_sample())
    assert set(prof) == {"email", "phone", "note"}
    assert prof["email"]["kinds"] == {"EMAIL": 2}
    assert prof["note"]["hit_rate"] == round(2 / 3, 3)


# ---------------------------------------------------------------- CLI

def test_cli_csv_and_scan_gate(tmp_path, capsys):
    src = tmp_path / "in.csv"
    src.write_text(_sample().getvalue(), encoding="utf-8")
    dst, audit = tmp_path / "out.csv", tmp_path / "audit.jsonl"
    assert main(["csv", str(src), str(dst), "--audit", str(audit), "--report", "--skip", "id"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == 6
    assert "asha@example.com" not in dst.read_text() and len(audit.read_text().splitlines()) == 6
    # Redacted output passes the CI gate; the original fails it.
    assert main(["scan", str(dst), "--fail-on-find"]) == 0
    assert main(["scan", str(src), "--fail-on-find"]) == 1
