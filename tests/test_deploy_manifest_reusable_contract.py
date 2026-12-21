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
            self.assertIn(
                "uses: ./.optimizr-actions-upload-helper/.github/actions/upload-artifact-with-retries",
                workflow,
            )

        upload_action = (
            ROOT / ".github/actions/upload-artifact-with-retries/action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a",
            upload_action,
        )

    def test_safe_pre_rollout_is_opt_in_and_runs_after_security_before_rollout(self) -> None:
        workflow = self.monorepo
        self.assertIn("safe_pre_rollout_enabled:", workflow)
        self.assertIn("default: false", workflow)
        self.assertIn("pre_rollout_migration_command:", workflow)
        self.assertIn("rollback_compatibility_guard_command:", workflow)
        self.assertLess(
            workflow.index("name: Require effective security remediation"),
            workflow.index("name: Guard, migrate, rollout, verify health and recover"),
        )
        self.assertLess(
            workflow.index("name: Guard, migrate, rollout, verify health and recover"),
            workflow.index("name: Roll out services"),
        )

    def test_self_hosted_safe_pre_rollout_is_additive_and_wraps_rollout_checks(self) -> None:
        workflow = self.generic
        for name in (
            "safe_pre_rollout_enabled",
            "safe_pre_rollout_services",
            "pre_rollout_migration_command",
            "rollback_compatibility_guard_command",
            "safe_rollout_command",
            "safe_health_command",
            "safe_rollback_command",
        ):
            self.assertIn(f"      {name}:", workflow)
        safe_switch = workflow.split("      safe_pre_rollout_enabled:", 1)[1].split("      safe_pre_rollout_services:", 1)[0]
        self.assertIn("default: false", safe_switch)

        validate = workflow.index("name: Validate safe pre-rollout configuration")
        checkout = workflow.index("name: Checkout safe pre-rollout implementation")
        transaction = workflow.index("name: Guard, migrate, roll out, verify health and recover")
        legacy_rollout = workflow.index("name: Roll out and verify primary container")
        self.assertLess(workflow.index("name: Enforce final image security result"), validate)
        self.assertLess(validate, checkout)
        self.assertLess(checkout, transaction)
        self.assertLess(transaction, legacy_rollout)
        self.assertIn("deploy_manifest_enabled so a verified last-good state is available", workflow)
        self.assertIn("VOLUME_MANIFEST:", workflow[transaction:legacy_rollout])
        self.assertIn("safe_rollback_command", workflow[transaction:legacy_rollout])
        self.assertIn("pre_rollout.py", workflow[transaction:legacy_rollout])
        self.assertIn("!inputs.safe_pre_rollout_enabled", workflow[legacy_rollout:])
        self.assertIn("inputs.safe_pre_rollout_enabled && job.status == 'success' && 'passed'", workflow)

    def test_safe_transaction_contains_post_rollout_checks_and_recovery(self) -> None:
        workflow = self.monorepo
        transaction = workflow.split("- name: Guard, migrate, rollout, verify health and recover", 1)[1]
        transaction = transaction.split("- name: Roll out services", 1)[0]
        self.assertIn("VOLUME_MANIFEST:", transaction)
        self.assertIn('checks.append(\'cd "$DEPLOY_PATH" && python3 "$VOLUME_HELPER_SCRIPT" probe\')', transaction)
        self.assertIn("POST_DEPLOY_COMMANDS:", transaction)
        self.assertIn("checks.append(os.environ[\"POST_DEPLOY_COMMANDS\"])", transaction)
        self.assertIn('docker_cmd inspect -f \'{{.State.Running}}\' "$CONTAINER_NAME"', transaction)

        probe = workflow.split("- name: Probe configured volume writes", 1)[1].split("- name: Wait for healthcheck", 1)[0]
        health_gate = workflow.split("- name: Wait for healthcheck", 1)[1].split("- name: Post-deploy commands", 1)[0]
        post_deploy = workflow.split("- name: Post-deploy commands", 1)[1].split("- name: Verify deployment", 1)[0]
        verification = workflow.split("- name: Verify deployment", 1)[1].split("- name: Upload security evidence", 1)[0]
        self.assertIn("!inputs.safe_pre_rollout_enabled", probe)
        self.assertIn("!inputs.safe_pre_rollout_enabled", health_gate)
        self.assertIn("!inputs.safe_pre_rollout_enabled", post_deploy)
        self.assertIn("!inputs.safe_pre_rollout_enabled", verification)


if __name__ == "__main__":
    unittest.main()
