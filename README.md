# piiredact

Find and mask personal data (PII) in text and CSV files before they get shared, logged or sent to an LLM.

It covers the identifiers that leak most often in Indian business data: **emails, phone numbers (mobile and landline), PAN, Aadhaar, payment card numbers and IPv4 addresses**. Every run can write an **audit log** that records what was masked and where. The log never stores the original value; it stores a keyed fingerprint instead.

Pure Python standard library. No external services, so the data never leaves the machine.

## The problem

Exports of customer tables, support tickets and app logs get copied into spreadsheets, test databases, vendor tickets and LLM prompts. Each copy is a new place where a phone number or Aadhaar number can leak. Masking by hand is slow and misses things, and a plain regex flags every 12-digit invoice number as an Aadhaar number.

## What it does

```text
customer_id,name,email,phone,kyc_note,last_login_ip
C-1001,Asha Kumar,asha.kumar@example.com,+91 98765 43210,PAN ABCPE1234F verified,203.0.113.7
```
becomes
```text
C-1001,Asha Kumar,a***@example.com,+XX XXXXX X3210,PAN XXXXX1234X verified,203.0.x.x
```
while `invoice 100023456789 raised on 2024-12-01` is left alone.

- **Validated detection, not just regex.** Aadhaar must pass the Verhoeff check digit and cannot start with 0 or 1. Card numbers must pass Luhn. PAN must have a valid holder-type letter. Phone numbers must look like a real Indian mobile, a landline with its STD code, or a `+` international number. These checks are what remove the look-alikes.
- **Overlap resolution.** If two detectors claim the same text (for example, the last 10 digits of an Aadhaar number also look like a mobile number), the more specific one wins.
- **Three strategies:**
  - `label` replaces each value with `[EMAIL]`;
  - `mask` keeps the shape and the last 4 digits, like a bank statement;
  - `hash` replaces each value with a stable keyed pseudonym `<EMAIL:3f9a…>`, so joins and counts still work after redaction.
- **Streaming CSV.** Rows are processed one at a time, so large files use constant memory. `--columns` limits the scan to chosen columns and `--skip` leaves IDs untouched.
- **Audit log (JSONL).** Each finding is recorded with its line, column, kind, action and a 12-character HMAC fingerprint. Two entries about the same email can be linked, but the log itself is not a PII leak.
- **CI gate.** `piiredact scan file.csv --fail-on-find` exits with 1 if a file still contains PII. Use it to stop raw exports from being committed or shipped.

## Quick start

```bash
pip install -e ".[dev]"

# text from a file or stdin
echo "Call +91 98765 43210 or mail asha@example.com" | piiredact text --strategy mask

# CSV with audit log and a JSON summary
piiredact csv examples/customers.csv out.csv --skip customer_id --audit audit.jsonl --report

# which columns hold PII?
piiredact scan examples/customers.csv

# CI gate
piiredact scan out.csv --fail-on-find
```

Set `PIIREDACT_KEY` to your own secret for `hash` mode and for the audit fingerprints. With the same key, the same input always gives the same pseudonym. With a different key, the outputs can't be linked.

As a library:

```python
from piiredact import Redactor, redact_csv

r = Redactor(strategy="hash", key=b"team-secret")
text, findings = r.redact_text("PAN ABCPE1234F, mail asha@example.com")
```

## Design choices

- **Validators over bigger regexes.** A regex finds candidates and a checksum or format rule confirms them. That is why `100023456789` (an invoice number) and `4111111111111112` (fails Luhn) are not flagged.
- **Priorities for overlaps:** email, then Aadhaar, then card, then IP, then PAN, then phone. When two matches overlap, the higher-priority one is kept, then the longer one.
- **Fingerprints, not values, in logs.** The audit trail answers "what did we mask and where" without creating a new copy of the data. It uses HMAC rather than a plain hash, so a short value like a phone number can't be brute-forced back from the log without the key.
- **No dependencies.** The tool runs where the data is, including locked-down servers, with nothing to install but Python.

## Limits

- Names and postal addresses are not detected. They need an NER model, and adding one is the next step (see below).
- International phone numbers are accepted only with a leading `+`. Bare numbers in other countries' formats are not.
- This tool reduces risk. It does not certify a file as anonymised under any law.

## Tests

```bash
pytest -q
```

24 tests cover:
- checksum maths (every single-digit Aadhaar typo is caught);
- each detector, and look-alikes that must not be flagged;
- overlap rules;
- the three strategies and key separation;
- CSV streaming, the audit log never containing raw values, column scoping;
- the CLI CI gate.

All test identifiers are synthetic. Aadhaar-format numbers are generated at test time with the Verhoeff check digit, and emails use `example.com`.

CI (GitHub Actions) runs the tests on Python 3.10 and 3.12. It then redacts the sample file and confirms that the output passes `scan --fail-on-find`.

## Next

- Optional spaCy NER pass for person names and addresses.
- Parquet and JSONL inputs.
- A pre-commit hook that blocks CSVs containing PII.

## License

MIT. Demo and open-source project, built from scratch on synthetic data.
