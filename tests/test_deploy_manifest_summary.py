"""Tests for the deploy summary's previous service-image renderer."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import scripts.deploy_manifest.summary as summary_module
from scripts.deploy_manifest.summary import render_previous_service_images
from scripts.deploy_manifest.write import (
    _MAX_PREVIOUS_SERVICE_IMAGES_BYTES,
    _validate_service_images,
)


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts" / "deploy_manifest"


class DeployManifestScriptEntrypointTests(unittest.TestCase):
    """The composite action runs these files by path from the caller's checkout."""

    def _run(self, name: str, *args: str) -> subprocess.CompletedProcess[str]:
        environment = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        with tempfile.TemporaryDirectory() as caller_checkout:
            return subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / name), *args],
                input="{}",
                capture_output=True,
                text=True,
                cwd=caller_checkout,
                env=environment,
                timeout=60,
                check=False,
            )

    def test_summary_runs_by_path_outside_the_repository(self) -> None:
        result = self._run("summary.py")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("### Previous service images", result.stdout)

    def test_other_action_scripts_import_outside_the_repository(self) -> None:
        for name in ("record.py", "remediation.py"):
            with self.subTest(script=name):
                result = self._run(name, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)


def _mapping_with_serialized_size(size: int) -> tuple[dict[str, str], str]:
    mapping = {
        f"service-{index:03d}": (
            f"ghcr.io/example/service-{index:03d}@sha256:{index:064x}"
        )
        for index in range(200)
    }
    digest_suffix = "@sha256:" + "f" * 64
    mapping["padding"] = "ghcr.io/example/x" + digest_suffix
    raw = json.dumps(mapping, sort_keys=True, separators=(",", ":"))
    extra_path_characters = size - len(raw.encode("utf-8"))
    if extra_path_characters < 0:
        raise AssertionError("test mapping exceeds target size before padding")
    mapping["padding"] = (
        "ghcr.io/example/" + "x" * (1 + extra_path_characters) + digest_suffix
    )
    raw = json.dumps(mapping, sort_keys=True, separators=(",", ":"))
    return mapping, raw


class _BoundedInput(io.StringIO):
    def __init__(self, value: str) -> None:
        super().__init__(value)
        self.read_sizes: list[int] = []

    def read(self, size: int = -1) -> str:
        self.read_sizes.append(size)
        return super().read(size)


class DeployManifestSummaryTests(unittest.TestCase):
    def test_empty_mapping_reports_that_no_prior_image_mapping_is_available(self) -> None:
        summary = render_previous_service_images("{}")

        self.assertIn("No previous successful service image mapping was recorded.", summary)

    def test_mixed_registry_and_local_images_are_labeled_accurately(self) -> None:
        mapping = {
            "api": "ghcr.io/example/api@sha256:" + "a" * 64,
            "worker": "local:sha256:" + "b" * 64,
        }

        summary = render_previous_service_images(json.dumps(mapping))

        self.assertIn(
            f"- `api`: `{mapping['api']}` (registry digest)\n",
            summary,
        )
        self.assertIn(
            f"- `worker`: `{mapping['worker']}` "
            "(local image ID (not pullable from a registry))\n",
            summary,
        )

    def test_oversized_mapping_fails_closed_to_empty_summary(self) -> None:
        mapping = {
            f"service-{index:03d}": (
                f"ghcr.io/example/service-{index:03d}@sha256:{index:064x}"
            )
            for index in range(300)
        }
        raw = json.dumps(mapping, sort_keys=True, separators=(",", ":"))
        self.assertEqual(mapping, _validate_service_images(json.loads(raw)))
        self.assertGreater(len(raw.encode("utf-8")), _MAX_PREVIOUS_SERVICE_IMAGES_BYTES)

        summary = render_previous_service_images(raw)

        self.assertIn("No previous successful service image mapping was recorded.", summary)
        self.assertNotIn("service-000", summary)

    def test_main_accepts_max_size_json_plus_action_newline(self) -> None:
        mapping, raw = _mapping_with_serialized_size(_MAX_PREVIOUS_SERVICE_IMAGES_BYTES)
        self.assertEqual(_MAX_PREVIOUS_SERVICE_IMAGES_BYTES, len(raw.encode("utf-8")))
        source = _BoundedInput(raw + "\n")
        output = io.StringIO()

        with patch.object(summary_module.sys, "stdin", source), patch.object(
            summary_module.sys, "stdout", output
        ):
            result = summary_module.main()

        self.assertEqual(0, result)
        self.assertEqual([_MAX_PREVIOUS_SERVICE_IMAGES_BYTES + 1], source.read_sizes)
        self.assertIn(
            f"- `service-000`: `{mapping['service-000']}` (registry digest)\n",
            output.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
