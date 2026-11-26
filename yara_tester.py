"""Unit tests for YARA and hash detection in yara_hash_scanner."""

import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

from yara_hash_scanner import file_hashes, load_hashes, load_rules, scan


class ScannerTests(unittest.TestCase):
    def test_sha256_hash_match(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"sample")
            digest = file_hashes(target)["sha256"]

            hash_file = Path(directory) / "hashes.txt"
            hash_file.write_text(f"{digest}\n", encoding="utf-8")

            findings, errors = scan(target, None, load_hashes(hash_file), timeout=30)

            self.assertEqual(errors, [])
            self.assertEqual(findings[0]["hash_matches"][0]["digest"], digest)
            self.assertEqual(findings[0]["hash_matches"][0]["algorithm"], "sha256")

    def test_ignores_hash_comments_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            hash_file = Path(directory) / "hashes.txt"
            hash_file.write_text(
                "# comment\n\n" + ("a" * 64) + "\n",
                encoding="utf-8",
            )

            hashes = load_hashes(hash_file)

            self.assertIn("a" * 64, hashes)

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python is not installed")
    def test_yara_rule_matches_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"unique-yara-test-marker")
            rule_file = Path(directory) / "sample.yar"
            rule_file.write_text(
                'rule TestMarker { strings: $marker = "unique-yara-test-marker" '
                "condition: $marker }",
                encoding="utf-8",
            )

            findings, errors = scan(
                target,
                load_rules(rule_file),
                known_hashes={},
                timeout=30,
            )

            self.assertEqual(errors, [])
            self.assertEqual(findings[0]["yara_matches"][0]["rule"], "TestMarker")


if __name__ == "__main__":
    unittest.main()
