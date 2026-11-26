#!/usr/bin/env python3
"""Defensive file scanner using YARA rules and known-bad file hashes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterator


HASH_ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}
HASH_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
CHUNK_SIZE = 1024 * 1024


def load_hashes(path: Path) -> dict[str, set[str]]:
    """Load one MD5, SHA-1, or SHA-256 digest per line."""
    hashes: dict[str, set[str]] = {}
    with path.open("r", encoding="utf-8") as hash_file:
        for line_number, line in enumerate(hash_file, start=1):
            value = line.partition("#")[0].strip().lower()
            if not value:
                continue
            algorithm = HASH_ALGORITHMS.get(len(value))
            if algorithm is None or not HASH_PATTERN.fullmatch(value):
                raise ValueError(
                    f"{path}:{line_number}: expected an MD5, SHA-1, or SHA-256 hex digest"
                )
            hashes.setdefault(value, set()).add(algorithm)
    return hashes


def load_rules(path: Path) -> Any:
    """Compile one YARA file or all .yar/.yara files below a directory."""
    try:
        import yara
    except ImportError as exc:
        raise RuntimeError(
            "YARA scanning requires yara-python; install dependencies with "
            "`python -m pip install -r requirements.txt`"
        ) from exc

    if path.is_file():
        return yara.compile(filepath=str(path))

    rule_files = sorted(
        candidate
        for candidate in path.rglob("*")
        if candidate.is_file()
        and not candidate.is_symlink()
        and candidate.suffix.lower() in {".yar", ".yara"}
    )
    if not rule_files:
        raise ValueError(f"No .yar or .yara rule files found in {path}")
    filepaths = {f"rules_{index}": str(rule_file) for index, rule_file in enumerate(rule_files)}
    return yara.compile(filepaths=filepaths)


def iter_files(target: Path) -> Iterator[Path]:
    """Yield regular files without following symbolic links."""
    if target.is_file() and not target.is_symlink():
        yield target
        return
    if not target.is_dir() or target.is_symlink():
        raise ValueError(f"Scan target is not a regular file or directory: {target}")

    walk_errors: list[OSError] = []

    def record_error(error: OSError) -> None:
        walk_errors.append(error)

    for root, directories, filenames in os.walk(target, followlinks=False, onerror=record_error):
        directories[:] = sorted(
            name for name in directories if not (Path(root) / name).is_symlink()
        )
        for filename in sorted(filenames):
            candidate = Path(root) / filename
            if candidate.is_symlink():
                continue
            if candidate.is_file():
                yield candidate

    if walk_errors:
        details = "; ".join(str(error) for error in walk_errors)
        raise OSError(f"Could not walk all of {target}: {details}")


def file_hashes(path: Path) -> dict[str, str]:
    digesters = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
    }
    with path.open("rb") as file_handle:
        while chunk := file_handle.read(CHUNK_SIZE):
            for digester in digesters.values():
                digester.update(chunk)
    return {name: digester.hexdigest() for name, digester in digesters.items()}


def scan(
    target: Path,
    rules: Any | None,
    known_hashes: dict[str, set[str]],
    timeout: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []

    try:
        files = iter_files(target)
        for file_path in files:
            try:
                digests = file_hashes(file_path)
                matched_hashes = [
                    {"algorithm": algorithm, "digest": digests[algorithm]}
                    for algorithm in ("md5", "sha1", "sha256")
                    if digests[algorithm] in known_hashes
                ]
                matched_rules: list[dict[str, Any]] = []
                if rules is not None:
                    for match in rules.match(str(file_path), timeout=timeout):
                        matched_rules.append(
                            {
                                "rule": match.rule,
                                "namespace": match.namespace,
                                "tags": list(match.tags),
                                "meta": match.meta,
                            }
                        )
                if matched_hashes or matched_rules:
                    findings.append(
                        {
                            "file": str(file_path),
                            "hash_matches": matched_hashes,
                            "yara_matches": matched_rules,
                        }
                    )
            except (OSError, Exception) as exc:
                errors.append(f"{file_path}: {exc}")
    except (OSError, ValueError) as exc:
        errors.append(str(exc))

    return findings, errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan files or directories for YARA rule matches and known-bad hashes."
    )
    parser.add_argument("target", type=Path, help="file or directory to scan")
    parser.add_argument(
        "--rules",
        type=Path,
        help="YARA rule file or directory containing .yar/.yara files",
    )
    parser.add_argument(
        "--hashes",
        type=Path,
        help="text file containing one MD5, SHA-1, or SHA-256 digest per line",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="per-file YARA timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of a text report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.rules is None and args.hashes is None:
        parser.error("provide at least one of --rules or --hashes")
    if args.timeout < 1:
        parser.error("--timeout must be a positive number")

    rules = None
    try:
        if args.rules is not None:
            if not args.rules.exists():
                raise ValueError(f"YARA rules path does not exist: {args.rules}")
            rules = load_rules(args.rules)
        hashes = load_hashes(args.hashes) if args.hashes is not None else {}
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    findings, errors = scan(args.target, rules, hashes, args.timeout)
    if args.json:
        print(json.dumps({"findings": findings, "errors": errors}, indent=2))
    else:
        for finding in findings:
            print(f"[DETECTED] {finding['file']}")
            for item in finding["hash_matches"]:
                print(f"  Hash match: {item['algorithm']} {item['digest']}")
            for item in finding["yara_matches"]:
                tags = f" (tags: {', '.join(item['tags'])})" if item["tags"] else ""
                print(f"  YARA match: {item['rule']}{tags}")
        if not findings:
            print("No matches found.")
        for error in errors:
            print(f"Error: {error}", file=sys.stderr)
        if findings:
            print(f"{len(findings)} file(s) matched.")

    return 2 if errors else 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
