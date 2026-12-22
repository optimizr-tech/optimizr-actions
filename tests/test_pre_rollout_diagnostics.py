import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.deploy_manifest.pre_rollout import run_safe_sequence


class PreRolloutDiagnosticsTests(unittest.TestCase):
    def test_failed_phases_report_only_fixed_signals_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({
                "status": "success", "deployed_sha": "a" * 40,
                "migration_result": "passed", "service_images": {
                    "api": "example/api@sha256:" + "b" * 64,
                },
            }), encoding="utf-8")
            for failed in ("guard", "migration", "rollout", "health", "rollback"):
                with self.subTest(phase=failed):
                    events = []
                    def run(args, **kwargs):
                        phase = args[-1].split()[0]
                        events.append(phase)
                        fails = phase == failed or (failed == "rollback" and phase == "health")
                        return subprocess.CompletedProcess(args, 23 if fails else 0,
                            stdout="SENTINEL_STDOUT permission denied" if fails else "",
                            stderr="SENTINEL_STDERR connection refused" if fails else "")
                    output = io.StringIO()
                    with contextlib.redirect_stderr(output), self.assertRaises(RuntimeError):
                        run_safe_sequence(manifest, ["api"], 'guard "$LAST_SUCCESSFUL_MANIFEST"',
                            'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health",
                            'rollback "$LAST_GOOD_SERVICE_IMAGES_JSON"', run)
                    logs = output.getvalue()
                    for sensitive in ("SENTINEL_STDOUT", "SENTINEL_STDERR", "$LAST_", "guard \""):
                        self.assertNotIn(sensitive, logs)
                    records = [json.loads(line.removeprefix("safe rollout failure: "))
                               for line in logs.splitlines()]
                    record = records[-1]
                    self.assertEqual(failed, record["phase"])
                    self.assertEqual(23, record["exit_code"])
                    self.assertEqual(["permission_denied"], record["stdout_signals"])
                    self.assertEqual(["connection_refused"], record["stderr_signals"])
                    if failed in ("rollout", "health", "rollback"):
                        self.assertEqual("rollback", events[-1])
                    else:
                        self.assertNotIn("rollback", events)

    def test_retry_signal_remains_internal_and_success_does_not_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({"status": "success", "deployed_sha": "a" * 40,
                "migration_result": "passed", "service_images": {"api": "example/api@sha256:" + "b" * 64}}))
            events = []
            def run(args, **kwargs):
                phase = args[-1].split()[0]
                events.append(phase)
                if phase == "rollout" and events.count(phase) == 1:
                    return subprocess.CompletedProcess(args, 1, "SENTINEL no such container", "")
                return subprocess.CompletedProcess(args, 0, "", "")
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                result = run_safe_sequence(manifest, ["api"], 'guard "$LAST_SUCCESSFUL_MANIFEST"',
                    'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health",
                    'rollback "$LAST_GOOD_SERVICE_IMAGES_JSON"', run)
            self.assertEqual("passed", result)
            self.assertEqual(["guard", "migration", "rollout", "rollout", "health"], events)
            self.assertIn("container_missing", output.getvalue())
            self.assertNotIn("SENTINEL", output.getvalue())


if __name__ == "__main__":
    unittest.main()
