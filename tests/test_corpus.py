"""Integration tests for the committed vulnerable/secure fixture corpus."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from sid.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = FIXTURES / "corpus.json"


class SecurityCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if cls.manifest.get("schema_version") != 1:
            raise ValueError("Unsupported security corpus manifest version")

    def test_expected_findings_and_false_positive_resistance(self):
        true_positives = false_positives = false_negatives = 0
        evaluated = 0

        for case in self.manifest["cases"]:
            with self.subTest(case=case["id"]):
                case_root = (FIXTURES / case["root"]).resolve()
                self.assertTrue(case_root.is_relative_to(FIXTURES.resolve()), "Fixture root must stay inside tests/fixtures")
                self.assertTrue(case_root.is_dir(), f"Missing fixture directory: {case['root']}")

                expected = set(case["expected_findings"])
                actual_findings = scan_path(case_root, enabled_packs=case.get("enabled_packs"))
                actual = {finding.rule_id for finding in actual_findings}

                tp = expected & actual
                fp = actual - expected
                fn = expected - actual
                true_positives += len(tp)
                false_positives += len(fp)
                false_negatives += len(fn)
                evaluated += len(expected)

                self.assertFalse(fp, f"Unexpected findings in {case['id']}: {sorted(fp)}")
                self.assertFalse(fn, f"Missed expected findings in {case['id']}: {sorted(fn)}")

                if case["profile"] == "secure":
                    self.assertEqual(actual, set(), f"Secure fixture produced findings: {sorted(actual)}")

        precision = true_positives / (true_positives + false_positives) if true_positives + false_positives else 1.0
        recall = true_positives / (true_positives + false_negatives) if true_positives + false_negatives else 1.0
        print(
            "SID corpus metrics: "
            f"cases={len(self.manifest['cases'])}, expected={evaluated}, "
            f"TP={true_positives}, FP={false_positives}, FN={false_negatives}, "
            f"precision={precision:.3f}, recall={recall:.3f}"
        )


if __name__ == "__main__":
    unittest.main()
