"""Real-daemon regression tests for rollback image preservation."""

from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/docker-prune-safe/action.yml"


def docker(*args: str) -> str:
    result = subprocess.run(
        ["docker", *args], check=True, text=True, capture_output=True
    )
    return result.stdout.strip()


class DockerPruneRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            docker("info")
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            raise unittest.SkipTest(f"Docker daemon unavailable: {exc}") from exc

    def setUp(self) -> None:
        self.tags: list[str] = []
        self.containers: list[str] = []

    def tearDown(self) -> None:
        for name in self.containers:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        for tag in self.tags:
            subprocess.run(["docker", "image", "rm", "-f", tag], capture_output=True)

    def _tag(self, suffix: str) -> str:
        tag = f"codex-prune-test-{os.getpid()}:{suffix}"
        docker("pull", "busybox:1.36")
        docker("tag", "busybox:1.36", tag)
        self.tags.append(tag)
        return tag

    def _run_action(self) -> None:
        document = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
        script = document["runs"]["steps"][0]["run"]
        env = os.environ.copy()
        env.update(
            DOCKER_MODE="direct",
            ALLOW_GLOBAL_PRUNE="true",
            IMAGE_AGE="0s",
            RUNNER_WORKSPACE="",
        )
        subprocess.run(["bash", "-euo", "pipefail", "-c", script], env=env, check=True)

    def test_old_rollback_image_remains_tagged_after_cleanup(self) -> None:
        rollback_tag = self._tag("rollback")
        docker("image", "inspect", rollback_tag)

        self._run_action()

        self.assertTrue(docker("image", "inspect", rollback_tag))

    def test_extra_tag_of_image_used_by_another_service_is_preserved(self) -> None:
        service_tag = self._tag("service-current")
        extra_tag = service_tag.rsplit(":", 1)[0] + ":other-service-rollback"
        docker("tag", service_tag, extra_tag)
        self.tags.append(extra_tag)
        container = f"codex-prune-test-{os.getpid()}-other-service"
        docker("create", "--name", container, service_tag, "sleep", "300")
        self.containers.append(container)

        self._run_action()

        self.assertTrue(docker("image", "inspect", extra_tag))
        self.assertEqual(docker("inspect", "--format", "{{.Config.Image}}", container), service_tag)


if __name__ == "__main__":
    unittest.main()
