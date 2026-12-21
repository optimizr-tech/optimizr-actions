from __future__ import annotations

import os
from pathlib import Path
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ".github/workflows/_vps-self-hosted-deploy.yml",
    ".github/workflows/_vps-monorepo-deploy.yml",
)
ACTION_PIN = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
ATTEMPT_IDS = tuple(f"upload_security_evidence_attempt_{number}" for number in range(1, 4))


def workflow_steps(relative_path: str) -> list[dict]:
    workflow = yaml.safe_load((ROOT / relative_path).read_text(encoding="utf-8"))
    return workflow["jobs"]["deploy"]["steps"]


class DeploySecurityEvidenceUploadRetryTests(unittest.TestCase):
    def test_both_deploy_reusables_keep_the_upload_required_and_bounded(self) -> None:
        for relative_path in WORKFLOWS:
            with self.subTest(workflow=relative_path):
                steps = workflow_steps(relative_path)
                uploads = [step for step in steps if step.get("id") in ATTEMPT_IDS]
                self.assertEqual(3, len(uploads))
                by_id = {step["id"]: step for step in uploads}

                first = by_id[ATTEMPT_IDS[0]]
                self.assertEqual("Upload security evidence", first["name"])
                self.assertEqual("always()", first["if"])
                self.assertTrue(first["continue-on-error"])
                self.assertEqual(ACTION_PIN, first["uses"])

                for index in (1, 2):
                    step = by_id[ATTEMPT_IDS[index]]
                    previous = ATTEMPT_IDS[index - 1]
                    self.assertEqual(
                        f"always() && steps.{previous}.outcome == 'failure'",
                        step["if"],
                    )
                    self.assertTrue(step["continue-on-error"])
                    self.assertEqual(ACTION_PIN, step["uses"])
                    self.assertTrue(step["with"]["overwrite"])

                warning_steps = [
                    step
                    for step in steps
                    if step.get("name", "").startswith("Report security evidence upload retry")
                ]
                self.assertEqual(2, len(warning_steps))
                self.assertEqual(
                    f"always() && steps.{ATTEMPT_IDS[0]}.outcome == 'failure'",
                    warning_steps[0]["if"],
                )
                self.assertEqual(
                    f"always() && steps.{ATTEMPT_IDS[1]}.outcome == 'failure'",
                    warning_steps[1]["if"],
                )
                self.assertIn("sleep 5", warning_steps[0]["run"])
                self.assertIn("sleep 15", warning_steps[1]["run"])

                upload_settings = {
                    "name": first["with"]["name"],
                    "path": first["with"]["path"],
                    "if-no-files-found": first["with"]["if-no-files-found"],
                    "retention-days": first["with"]["retention-days"],
                }
                self.assertEqual("error", upload_settings["if-no-files-found"])
                self.assertEqual("30", str(upload_settings["retention-days"]))
                for step in uploads[1:]:
                    self.assertEqual(
                        upload_settings,
                        {key: step["with"][key] for key in upload_settings},
                    )

                gate = next(
                    step for step in steps if step.get("name") == "Require security evidence upload"
                )
                self.assertEqual("always()", gate["if"])
                self.assertNotIn("continue-on-error", gate)
                self.assertIn("exit 1", gate["run"])
                for number, attempt_id in enumerate(ATTEMPT_IDS, start=1):
                    self.assertEqual(
                        f"${{{{ steps.{attempt_id}.outcome }}}}",
                        gate["env"][f"UPLOAD_ATTEMPT_{number}"],
                    )

                gate_index = steps.index(gate)
                cleanup_index = next(
                    index
                    for index, step in enumerate(steps)
                    if step.get("name") == "Cleanup runner and Docker leftovers"
                )
                manifest_index = next(
                    index
                    for index, step in enumerate(steps)
                    if step.get("name") == "Record sanitized deployment manifest"
                )
                self.assertLess(gate_index, cleanup_index)
                self.assertLess(gate_index, manifest_index)
                self.assertIn("always()", steps[manifest_index]["if"])

    def test_executable_upload_gate_passes_after_transient_failures(self) -> None:
        gate = next(
            step
            for step in workflow_steps(WORKFLOWS[0])
            if step.get("name") == "Require security evidence upload"
        )
        for outcomes in (
            ("success", "skipped", "skipped"),
            ("failure", "success", "skipped"),
            ("failure", "failure", "success"),
        ):
            with self.subTest(outcomes=outcomes):
                environment = os.environ.copy()
                environment.update(
                    {
                        f"UPLOAD_ATTEMPT_{index}": outcome
                        for index, outcome in enumerate(outcomes, start=1)
                    }
                )
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", gate["run"]],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertIn("succeeded within the three-attempt limit", result.stdout)

    def test_executable_upload_gate_fails_after_permanent_failures(self) -> None:
        gate = next(
            step
            for step in workflow_steps(WORKFLOWS[0])
            if step.get("name") == "Require security evidence upload"
        )
        environment = os.environ.copy()
        environment.update(
            {
                "UPLOAD_ATTEMPT_1": "failure",
                "UPLOAD_ATTEMPT_2": "failure",
                "UPLOAD_ATTEMPT_3": "failure",
            }
        )
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", gate["run"]],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("::error::Security evidence upload failed after three attempts", result.stderr)


if __name__ == "__main__":
    unittest.main()
