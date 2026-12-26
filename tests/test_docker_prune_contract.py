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
        self.assertIn("Disk before cleanup", content)
        self.assertIn("Disk after cleanup", content)
        self.assertIn("/tmp/optimizr-docker-prune-safe.lock", content)
        self.assertIn("flock -w 60 9", content)
        self.assertIn("skipping Docker cleanup", content)
        self.assertIn("allow_global_prune", content)
        self.assertIn("Global Docker pruning is disabled", content)
        self.assertIn("Unsupported allow_global_prune", content)
        self.assertNotIn("docker volume prune", content)
        self.assertNotIn("docker network prune", content)

    def test_prune_spares_resources_of_a_concurrent_deployment(self) -> None:
        content = ACTION.read_text(encoding="utf-8")
        prunes = [
            line.strip()
            for line in content.splitlines()
            if line.strip().startswith("docker_cmd ") and " prune " in line
        ]

        self.assertEqual(len(prunes), 4)
        for command in prunes:
            with self.subTest(command=command):
                self.assertIn('--filter "until=', command)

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

    def test_global_prune_skips_when_another_deploy_holds_host_cleanup_lock(self) -> None:
        content = ACTION.read_text(encoding="utf-8")

        self.assertIn('host_lock_path="${HOST_CLEANUP_LOCK_PATH:-}"', content)
        self.assertIn("flock -x -n 8", content)
        self.assertIn(
            "::notice::Another deployment or host cleanup is active",
            content,
        )
        self.assertLess(
            content.index("flock -x -n 8"),
            content.index('docker_cmd container prune -f --filter "until=1h"'),
        )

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
