"""Static contracts for deploy-manifest integration in VPS reusables."""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DeployManifestReusableContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.generic = (ROOT / ".github/workflows/_vps-self-hosted-deploy.yml").read_text(
            encoding="utf-8"
        )
        self.monorepo = (ROOT / ".github/workflows/_vps-monorepo-deploy.yml").read_text(
            encoding="utf-8"
        )

    def test_manifest_inputs_are_optional_and_backward_compatible(self) -> None:
        for workflow in (self.generic, self.monorepo):
            self.assertIn("deploy_manifest_enabled:", workflow)
            self.assertIn("default: false", workflow)
            self.assertIn("deploy_manifest_retention:", workflow)
            self.assertIn("default: 50", workflow)
            self.assertIn("deploy_manifest_migration_result:", workflow)
            self.assertIn("default: not-reported", workflow)

    def test_recorder_source_is_bound_to_the_reusable_revision(self) -> None:
        for workflow in (self.generic, self.monorepo):
            self.assertIn("repository: ${{ job.workflow_repository }}", workflow)
            self.assertIn("ref: ${{ job.workflow_sha }}", workflow)
            self.assertIn(
                "uses: ./.optimizr-actions-manifest/.github/actions/record-deploy-manifest",
                workflow,
            )
            self.assertIn("if: always() && inputs.deploy_manifest_enabled", workflow)
            self.assertIn("job.status == 'success'", workflow)

    def test_monorepo_has_no_legacy_runtime_action_dependency(self) -> None:
        self.assertNotIn("optimizr-infra-ops/.github/actions/wait-for-healthcheck", self.monorepo)
        self.assertIn("id: optional-builds", self.monorepo)
        self.assertIn("optional_build_result:", self.monorepo)
        self.assertIn("steps.optional-builds.outputs.result", self.monorepo)

    def test_missing_production_volumes_fail_closed(self) -> None:
        for workflow in (self.generic, self.monorepo):
            with self.subTest(workflow=workflow):
                self.assertIn("create_missing_volumes:", workflow)
                self.assertIn("default: false", workflow)
                self.assertIn('if [ "$CREATE_MISSING_VOLUMES" = true ]; then', workflow)
                self.assertNotIn('if [ "${{ inputs.create_missing_volumes }}" = true ]; then', workflow)
                self.assertIn(
                    'echo "::error::Required volume $volume is missing; refusing to create an empty replacement"',
                    workflow,
                )
                self.assertNotIn(
                    'docker volume inspect "$volume" >/dev/null 2>&1 || sudo docker volume create "$volume"',
                    workflow,
                )

    def test_third_party_actions_remain_pinned(self) -> None:
        for workflow in (self.generic, self.monorepo):
            self.assertNotIn("actions/checkout@v", workflow)
            self.assertNotIn("actions/upload-artifact@v", workflow)
            self.assertIn("actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a", workflow)

    def test_safe_pre_rollout_is_opt_in_and_runs_after_security_before_rollout(self) -> None:
        workflow = self.monorepo
        self.assertIn("safe_pre_rollout_enabled:", workflow)
        self.assertIn("default: false", workflow)
        self.assertIn("pre_rollout_migration_command:", workflow)
        self.assertIn("rollback_compatibility_guard_command:", workflow)
        self.assertLess(
            workflow.index("name: Require effective security remediation"),
            workflow.index("name: Guard last-good manifest and run pre-rollout migration"),
        )
        self.assertLess(
            workflow.index("name: Guard last-good manifest and run pre-rollout migration"),
            workflow.index("name: Roll out services"),
        )


if __name__ == "__main__":
    unittest.main()
