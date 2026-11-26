# Yara-viji

A defensive command-line scanner for matching files against YARA rules and
known-bad MD5, SHA-1, or SHA-256 hashes. Files are read for scanning and are
never executed or modified. Symbolic links are skipped.

## Setup

Python 3.10 or later is required. Install the YARA dependency:

```bash
python -m pip install -r requirements.txt
```

YARA is optional when scanning only against a hash list.

## Usage

Scan a directory recursively with a YARA rule file:

```bash
python yara_hash_scanner.py /path/to/scan --rules /path/to/rules.yar
```

Scan a file or directory against a hash list:

```bash
python yara_hash_scanner.py /path/to/scan --hashes known_bad_hashes.txt
```

Both detection sources can be used together. A hash list has one hexadecimal
MD5 (32 characters), SHA-1 (40), or SHA-256 (64) digest per line; blank lines
and text after `#` are ignored. A YARA rules directory is searched recursively
for `.yar` and `.yara` files.

Use `--json` for machine-readable output. The process exits with status `0`
when there are no matches or scan errors, `1` when matches are found, and `2`
when input or scan errors occur. A YARA timeout can be set with `--timeout`
(default: 30 seconds per file).