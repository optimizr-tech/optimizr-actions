"""Tests for the deploy summary's previous service-image renderer."""

from __future__ import annotations

import json
import unittest

from scripts.deploy_manifest.summary import render_previous_service_images
from scripts.deploy_manifest.write import _MAX_PREVIOUS_SERVICE_IMAGES_BYTES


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

        self.assertIn("`api`:", summary)
        self.assertIn("(registry digest)", summary)
        self.assertIn("`worker`:", summary)
        self.assertIn("(local image ID (not pullable from a registry))", summary)

    def test_oversized_mapping_fails_closed_to_empty_summary(self) -> None:
        raw = json.dumps({"api": "ghcr.io/" + ("a" * _MAX_PREVIOUS_SERVICE_IMAGES_BYTES)})

        summary = render_previous_service_images(raw)

        self.assertIn("No previous successful service image mapping was recorded.", summary)
        self.assertNotIn("ghcr.io/", summary)


if __name__ == "__main__":
    unittest.main()
