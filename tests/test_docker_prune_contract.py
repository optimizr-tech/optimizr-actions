"""Regression checks for the deploy cleanup contract."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/docker-prune-safe/action.yml"
WORKFLOWS = (
    ROOT / ".github/workflows/_vps-self-hosted-deploy.yml",
    ROOT / ".github/workflows/_vps-monorepo-deploy.yml",
)


class DockerPruneContractTests(unittest.TestCase):
    def test_safe_prune_action_is_owned_by_this_public_repository(self) -> None:
        content = ACTION.read_text(encoding="utf-8")

        self.assertIn(
            "optimizr-tech/optimizr-actions/.github/actions/docker-prune-safe",
            content,
        )
        self.assertNotIn("optimizr-tech/optimizr-infra-ops", content)
        self.assertNotIn("PRODUCTION_DEPLOY_HYGIENE.md", content)
        self.assertIn("runner workspace temporary files", content)
        self.assertIn("allow_global_prune", content)
        self.assertIn("Global Docker pruning is disabled", content)
        self.assertIn("Unsupported allow_global_prune", content)
        self.assertNotIn("docker volume prune", content)
        self.assertNotIn("docker network prune", content)

    def test_prune_never_runs_host_wide_docker_prunes(self) -> None:
        content = ACTION.read_text(encoding="utf-8")
        self.assertNotRegex(content, r"docker_cmd\s+(?:container|image|builder)\s+prune")
        self.assertIn("Docker container, image, and builder pruning is disabled", content)

    def test_v1_prune_inputs_remain_accepted_with_safe_behavior(self) -> None:
        content = ACTION.read_text(encoding="utf-8")
        self.assertRegex(content, r"image_age_threshold:[\s\S]*?default: \"24h\"")
        self.assertRegex(content, r"allow_global_prune:[\s\S]*?default: \"false\"")
        self.assertIn("allow_global_prune is retained for @v1 compatibility", content)
        self.assertIn("Deprecated compatibility input", content)

    def test_vps_deploys_delegate_pruning_to_the_canonical_action(self) -> None:
        for workflow in WORKFLOWS:
            content = workflow.read_text(encoding="utf-8")
            with self.subTest(workflow=workflow.name):
                self.assertIn(
                    "uses: optimizr-tech/optimizr-actions/.github/actions/"
                    "docker-prune-safe@v1",
                    content,
                )
                self.assertIn(
                    "uses: optimizr-tech/optimizr-actions/.github/actions/"
                    "deploy-snapshot-retention@v1",
                    content,
                )
                self.assertIn("deploy_snapshot_retention_count:", content)
                self.assertIn("allow_global_prune: true", content)
                self.assertNotIn("docker container prune", content)
                self.assertNotIn("docker image prune", content)
                self.assertNotIn("docker builder prune", content)

    def test_run_prune_describes_workspace_only_cleanup_in_both_reusables(self) -> None:
        for workflow in WORKFLOWS:
            content = workflow.read_text(encoding="utf-8")
            with self.subTest(workflow=workflow.name):
                self.assertIn(
                    "description: Clean stale runner workspace temporary files; shared Docker pruning is disabled",
                    content,
                )
                self.assertIn(
                    "description: Deprecated compatibility input; deploy cleanup no longer prunes Docker images",
                    content,
                )

    def test_workspace_cleanup_runs_with_or_without_docker_prune(self) -> None:
        for workflow in WORKFLOWS:
            content = workflow.read_text(encoding="utf-8")
            workspace_step = content.split(
                "      - name: Clean runner workspace", 1
            )[1].split("      - name: Checkout coherent deploy-manifest recorder", 1)[0]
            with self.subTest(workflow=workflow.name):
                self.assertIn("if: always()", workspace_step)
                self.assertNotIn("!inputs.run_prune", workspace_step)
                self.assertIn(
                    'workspace="${GITHUB_WORKSPACE:-}"',
                    workspace_step,
                )
                self.assertIn("realpath -e --", workspace_step)
                self.assertIn('workspace_real" = "/"', workspace_step)
                self.assertIn('path_depth" -lt 4', workspace_step)
                self.assertIn(
                    'find -- "$workspace_real" -mindepth 1 -delete',
                    workspace_step,
                )
                self.assertIn(
                    'sudo -n find -- "$workspace_real" -mindepth 1 -delete',
                    workspace_step,
                )
                self.assertIn("sudo -n true", workspace_step)
                self.assertNotIn('run: sudo find "$GITHUB_WORKSPACE"', workspace_step)
                self.assertNotIn("sudo find ", workspace_step)
                self.assertNotIn("rm -rf", workspace_step)

    def test_vps_deploys_hold_shared_host_cleanup_lock(self) -> None:
        default_lock = "/var/lib/optimizr/runner-cleanup/cleanup.lock"
        for workflow in WORKFLOWS:
            content = workflow.read_text(encoding="utf-8")
            with self.subTest(workflow=workflow.name):
                self.assertIn("      host_cleanup_lock_path:", content)
                self.assertIn(f"default: {default_lock}", content)
                self.assertIn("      - name: Acquire host cleanup lock", content)
                self.assertIn("      - name: Release host cleanup lock", content)

                acquire_idx = content.index("      - name: Acquire host cleanup lock")
                pull_idx = content.index("      - name: Prepare immutable registry images")
                runtime_pull_idx = content.index("      - name: Pull declared runtime images")
                gate_idx = content.index("      - name: Security gate (images, initial)")
                manifest_idx = content.index("      - name: Record sanitized deployment manifest")
                release_idx = content.index("      - name: Release host cleanup lock")
                prune_idx = content.index("      - name: Cleanup runner and Docker leftovers")

                self.assertLess(acquire_idx, pull_idx)
                self.assertLess(acquire_idx, runtime_pull_idx)
                self.assertLess(acquire_idx, gate_idx)
                self.assertLess(gate_idx, manifest_idx)
                self.assertLess(manifest_idx, release_idx)
                self.assertLess(release_idx, prune_idx)

                acquire_step = content.split(
                    "      - name: Acquire host cleanup lock", 1
                )[1].split("      - name: Prepare immutable registry images", 1)[0]
                self.assertIn("flock -s -w", acquire_step)
                self.assertIn('LOCK_WAIT_SECONDS: "600"', acquire_step)
                self.assertIn("flock -s -n", acquire_step)
                self.assertIn("flock -x -n", acquire_step)
                self.assertIn("$RUNNER_TEMP/optimizr-host-cleanup-lock.pid", acquire_step)
                self.assertIn("[ ! -d \"$lock_dir\" ] || [ ! -w \"$lock_dir\" ]", acquire_step)
                self.assertIn("::warning::", acquire_step)
                self.assertIn("exit 0", acquire_step)

                release_step = content.split(
                    "      - name: Release host cleanup lock", 1
                )[1].split("      - name: Cleanup runner and Docker leftovers", 1)[0]
                self.assertIn("if: always()", release_step)
                self.assertIn("$RUNNER_TEMP/optimizr-host-cleanup-lock.pid", release_step)
                self.assertIn('kill -0 -- -"$holder_pid"', release_step)

                prune_step = content.split(
                    "      - name: Cleanup runner and Docker leftovers", 1
                )[1]
                self.assertIn(
                    "HOST_CLEANUP_LOCK_PATH: ${{ inputs.host_cleanup_lock_path }}",
                    prune_step,
                )


if __name__ == "__main__":
    unittest.main()
