import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from sast_gate.runner import (
    SastError,
    filter_findings,
    load_baseline,
    profile_configs,
    sanitize_semgrep_json,
    sanitize_sarif,
)


class SastGateTests(unittest.TestCase):
    def test_profiles_are_allowlisted_local_files(self):
        self.assertEqual(profile_configs("python"), ["python.yml"])
        self.assertEqual(profile_configs("all"), ["python.yml", "typescript.yml"])
        with self.assertRaises(SastError):
            profile_configs("https://example.com/rules.yml")

    def test_expired_baseline_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps({"version": 1, "findings": [{
                "rule_id": "rule", "path": "app.py", "fingerprint": "abc",
                "owner": "team", "statement": "legacy", "expires": "2026-01-01"
            }]}))
            with self.assertRaises(SastError):
                load_baseline(path, today="2026-07-20")

    def test_exact_unexpired_baseline_suppresses_only_matching_finding(self):
        baseline = {("rule", "app.py", "abc")}
        findings = [
            {"check_id": "rule", "path": "app.py", "extra": {"fingerprint": "abc", "severity": "ERROR"}},
            {"check_id": "rule", "path": "other.py", "extra": {"fingerprint": "abc", "severity": "ERROR"}},
        ]
        result = filter_findings(findings, baseline, blocking_severities={"ERROR"})
        self.assertEqual(len(result["suppressed"]), 1)
        self.assertEqual(len(result["blocking"]), 1)

    def test_raw_reports_remove_source_snippets_and_metavariable_content(self):
        semgrep = {"results": [{"check_id": "rule", "path": "app.py", "extra": {"lines": "password=secret", "metavars": {"$X": {"abstract_content": "secret"}}, "severity": "ERROR"}}]}
        cleaned = sanitize_semgrep_json(semgrep)
        text = json.dumps(cleaned)
        self.assertNotIn("password=secret", text)
        self.assertNotIn("abstract_content", text)
        sarif = {"runs": [{"results": [{"locations": [{"physicalLocation": {"region": {"snippet": {"text": "secret"}}}}], "fixes": [{"artifactChanges": []}]}]}]}
        cleaned_sarif = sanitize_sarif(sarif)
        sarif_text = json.dumps(cleaned_sarif)
        self.assertNotIn("snippet", sarif_text)
        self.assertNotIn("fixes", sarif_text)



class SastExecutionIntegrityTests(unittest.TestCase):
    def test_critical_findings_cannot_be_suppressed_by_a_baseline(self):
        finding = {"check_id": "rule", "path": "app.py",
                   "extra": {"severity": "CRITICAL", "fingerprint": "abc"}}
        result = filter_findings(
            [finding], {("rule", "app.py", "abc")},
            blocking_severities={"ERROR", "HIGH", "CRITICAL"},
        )
        self.assertEqual(len(result["blocking"]), 1)
        self.assertEqual(result["suppressed"], [])

    def run_scan(self, json_payload, sarif_payload, output):
        from unittest.mock import patch
        from types import SimpleNamespace
        from sast_gate.runner import run_semgrep

        def fake_scan(args, **kwargs):
            destination = Path(args[args.index("--output") + 1])
            payload = sarif_payload if "--sarif" in args else json_payload
            destination.write_text(json.dumps(payload), encoding="utf-8")
            return SimpleNamespace(returncode=0)

        with patch("sast_gate.runner.subprocess.run", side_effect=fake_scan):
            return run_semgrep(
                root=ROOT, rules_dir=ROOT / "rules/sast", profile="python",
                baseline_path=None, evidence_dir=output, semgrep="semgrep",
                semgrep_version="1.170.0", repository="example/service",
                head_sha="a" * 40,
            )

    def test_scan_errors_and_missing_results_fail_closed(self):
        from sast_gate.runner import SastError

        for report in ({"results": [], "errors": [{"message": "private"}]}, {}):
            with self.subTest(report=report), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "evidence"
                with self.assertRaises(SastError):
                    self.run_scan(report, {"runs": []}, output)
                self.assertFalse((output / "semgrep.json").exists())

    def test_partial_scan_writes_only_sanitized_failure(self):
        path = "tests/test_sast_gate.py"
        errors = [
            {"type": ["PartialParsing", [{"path": "private"}]],
             "path": str(ROOT / path), "message": "private snippet"},
            {"type": "PartialParsing", "path": path},
            {"type": "private", "path": "../private.py"},
            {"type": {}, "path": "/tmp/private.py"},
            {"type": "SyntaxError", "path": "private\n.py"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            with self.assertRaisesRegex(SastError, "incomplete"):
                self.run_scan({"results": [{"lines": "private"}], "errors": errors}, {}, output)
            failure = output / "scan-failure.json"
            self.assertEqual(list(output.iterdir()), [failure])
            self.assertEqual(json.loads(failure.read_text()), {
                "status": "incomplete", "error_count": 5,
                "types": {"PartialParsing": 2, "SyntaxError": 1, "Other": 2},
                "paths": [path],
            })

    def test_published_reports_do_not_contain_source_or_scanner_messages(self):
        report = {
            "results": [{
                "check_id": "rule", "path": "app.py",
                "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 8},
                "extra": {"severity": "ERROR", "fingerprint": "private-value",
                          "message": "private-value", "lines": "private-value",
                          "metadata": {"category": "security", "other": "private-value"}},
            }],
            "errors": [],
        }
        sarif = {"runs": [{"results": [{"message": {"text": "private-value"}}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            self.assertEqual(self.run_scan(report, sarif, output), 1)
            for path in output.iterdir():
                self.assertNotIn("private-value", path.read_text(encoding="utf-8"))
            self.assertIn("rule", (output / "evidence.json").read_text(encoding="utf-8"))

    def test_outside_repository_paths_are_rejected(self):
        from sast_gate.runner import SastError

        report = {"results": [{"check_id": "rule", "path": "../private.py",
                               "extra": {"severity": "ERROR"}}], "errors": []}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SastError):
                self.run_scan(report, {"runs": []}, Path(tmp) / "evidence")

if __name__ == "__main__":
    unittest.main()
