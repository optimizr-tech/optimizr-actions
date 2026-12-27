from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = ROOT / ".github/actions/upload-artifact-with-retries"
ACTION_FILE = ACTION_PATH / "action.yml"
VERIFY_SCRIPT = ACTION_PATH / "verify_upload_result.py"
UPLOAD_ACTION = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
DEPLOY_WORKFLOWS = (
    ".github/workflows/_vps-self-hosted-deploy.yml",
    ".github/workflows/_vps-monorepo-deploy.yml",
)


def _run_gate(outcomes: tuple[str, str, str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            f"UPLOAD_{index}_OUTCOME": outcome
            for index, outcome in enumerate(outcomes, start=1)
        }
    )
    return subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


class ArtifactUploadRetryContractTests(unittest.TestCase):
    def test_transient_failure_recovers_without_failing_the_gate(self) -> None:
        result = _run_gate(("failure", "success", "skipped"))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("succeeded on attempt 2 of 3", result.stdout)

    def test_last_attempt_success_recovers_without_failing_the_gate(self) -> None:
        result = _run_gate(("failure", "failure", "success"))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("succeeded on attempt 3 of 3", result.stdout)

    def test_first_attempt_success_needs_no_retry(self) -> None:
        result = _run_gate(("success", "skipped", "skipped"))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("succeeded on attempt 1 of 3", result.stdout)

    def test_all_attempts_failing_keeps_the_gate_blocking(self) -> None:
        result = _run_gate(("failure", "failure", "failure"))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed after 3 attempts", result.stderr)

    def test_workflow_has_three_bounded_required_upload_attempts(self) -> None:
        action = yaml.safe_load(ACTION_FILE.read_text(encoding="utf-8"))
        steps = action["runs"]["steps"]
        upload_steps = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]

        self.assertEqual(len(upload_steps), 3)
        self.assertTrue(all(step["uses"] == UPLOAD_ACTION for step in upload_steps))
        self.assertTrue(all(step["continue-on-error"] is True for step in upload_steps))
        self.assertTrue(all(step["with"]["overwrite"] is True for step in upload_steps))
        self.assertTrue(
            all(
                step["with"]["name"] == "${{ inputs.artifact_name }}"
                and step["with"]["path"] == "${{ inputs.path }}"
                and step["with"]["if-no-files-found"]
                == "${{ inputs.if_no_files_found }}"
                for step in upload_steps
            )
        )
        self.assertEqual(upload_steps[1]["if"], "always() && steps.upload_1.outcome == 'failure'")
        self.assertEqual(
            upload_steps[2]["if"],
            "always() && steps.upload_1.outcome == 'failure' && steps.upload_2.outcome == 'failure'",
        )

        gate = next(step for step in steps if step.get("name") == "Require a successful artifact upload")
        self.assertEqual(gate["if"], "always()")
        self.assertIn("steps.upload_1.outcome", str(gate["env"]))
        self.assertIn("steps.upload_2.outcome", str(gate["env"]))
        self.assertIn("steps.upload_3.outcome", str(gate["env"]))
        self.assertIn("verify_upload_result.py", gate["run"])

    def test_both_deploy_workflows_keep_upload_required_and_manifest_always(self) -> None:
        expected_action = (
            "./.optimizr-actions-upload-helper/.github/actions/"
            "upload-artifact-with-retries"
        )
        expected_checkout = ".optimizr-actions-upload-helper"
        for relative_path in DEPLOY_WORKFLOWS:
            with self.subTest(workflow=relative_path):
                workflow = yaml.safe_load(
                    (ROOT / relative_path).read_text(encoding="utf-8")
                )
                steps = workflow["jobs"]["deploy"]["steps"]
                checkout = next(
                    step
                    for step in steps
                    if step.get("name") == "Checkout coherent artifact retry helper"
                )
                checkout_index = steps.index(checkout)
                self.assertEqual(
                    "always() && steps.artifact-retry-helper-path.outputs.available == 'true'",
                    checkout["if"],
                )
                self.assertIn("actions/checkout@", checkout["uses"])
                self.assertEqual("${{ job.workflow_repository }}", checkout["with"]["repository"])
                self.assertEqual("${{ job.workflow_sha }}", checkout["with"]["ref"])
                self.assertEqual(expected_checkout, checkout["with"]["path"])
                self.assertEqual(
                    ".github/actions/upload-artifact-with-retries",
                    checkout["with"]["sparse-checkout"],
                )
                self.assertFalse(checkout["with"]["persist-credentials"])

                upload = next(
                    step for step in steps if step.get("name") == "Upload security evidence"
                )
                self.assertLess(checkout_index, steps.index(upload))
                self.assertEqual("always()", upload["if"])
                self.assertEqual(expected_action, upload["uses"])
                self.assertNotIn("continue-on-error", upload)
                self.assertEqual(
                    f"security-gate-${{{{ inputs.service_name }}}}-${{{{ github.run_id }}}}",
                    upload["with"]["artifact_name"],
                )
                self.assertEqual("artifacts/security-gate", upload["with"]["path"])
                self.assertEqual("error", upload["with"]["if_no_files_found"])
                self.assertEqual("30", upload["with"]["retention_days"])

                upload_index = steps.index(upload)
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
                self.assertLess(upload_index, cleanup_index)
                self.assertLess(upload_index, manifest_index)
                self.assertIn("always()", steps[manifest_index]["if"])

                # Exercise the exact retry gate that this workflow's checked-out
                # action uses, for both recovered and permanent upload failures.
                for outcomes, expected_code in (
                    (("failure", "success", "skipped"), 0),
                    (("failure", "failure", "failure"), 1),
                ):
                    result = _run_gate(outcomes)
                    self.assertEqual(expected_code, result.returncode, result.stderr)

    def test_retry_helper_files_exist_at_the_reusable_workflow_sha(self) -> None:
        for relative_path in (
            ".github/actions/upload-artifact-with-retries/action.yml",
            ".github/actions/upload-artifact-with-retries/verify_upload_result.py",
        ):
            with self.subTest(path=relative_path):
                result = subprocess.run(
                    ["git", "show", f"HEAD:{relative_path}"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertTrue(result.stdout.strip())


if __name__ == "__main__":
    unittest.main()
