"""Executable tests for the sanitized deploy-manifest writer."""

from __future__ import annotations

import datetime as dt
from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from scripts.deploy_manifest.write import ManifestConfig, main as writer_main, write_manifest


UTC = dt.timezone.utc


class DeployManifestWriterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.deploy_path = Path(self.temporary.name) / "optimizr-cdn"
        self.deploy_path.mkdir()

    def config(self, **overrides: object) -> ManifestConfig:
        values: dict[str, object] = {
            "deploy_path": self.deploy_path,
            "status": "success",
            "repository": "optimizr-tech/optimizr-cdn",
            "deployed_sha": "a" * 40,
            "deployed_ref": "refs/heads/main",
            "environment": "production",
            "workflow": "Deploy",
            "run_id": "12345",
            "actor": "deploy-bot",
            "runner_name": "cdn-runner",
            "services": ["api", "minio"],
            "service_images": {
                service: f"ghcr.io/example/{service}@sha256:{digest * 64}"
                for service, digest in (("api", "c"), ("minio", "d"))
            },
            "images": [
                {
                    "image": "ghcr.io/optimizr-tech/optimizr-cdn-api",
                    "digest": "sha256:" + "b" * 64,
                }
            ],
            "healthchecks": [
                {"name": "api", "status": "passed", "target": "optimizr-cdn-api"}
            ],
            "migration_result": "skipped",
            "rollback_of": None,
            "retention": 50,
            "now": dt.datetime(2026, 7, 19, 12, 0, tzinfo=UTC),
        }
        values.update(overrides)
        return ManifestConfig(**values)

    def test_success_writes_immutable_manifest_and_success_pointer(self) -> None:
        result = write_manifest(self.config())

        payload = json.loads(result.manifest_path.read_text(encoding="utf-8"))
        pointer = json.loads(result.last_successful_path.read_text(encoding="utf-8"))

        self.assertEqual("1.0", payload["schema_version"])
        self.assertEqual("success", payload["status"])
        self.assertEqual("2026-07-19T12:00:00Z", payload["deployed_at"])
        self.assertEqual("a" * 40, payload["deployed_sha"])
        self.assertEqual(payload, pointer)
        self.assertRegex(
            result.manifest_path.name,
            r"^20260719T120000Z-a{12}-12345\.json$",
        )

    def test_failure_does_not_replace_previous_success_pointer(self) -> None:
        first = write_manifest(self.config())
        original = first.last_successful_path.read_text(encoding="utf-8")

        failure = self.config(
            status="failure",
            service_images={
                "api": "ghcr.io/example/api@sha256:" + "c" * 64,
            },
            healthchecks=[{"name": "api", "status": "failed", "target": "optimizr-cdn-api"}],
            now=dt.datetime(2026, 7, 19, 12, 5, tzinfo=UTC),
        )
        second = write_manifest(failure)

        self.assertEqual(original, second.last_successful_path.read_text(encoding="utf-8"))
        self.assertEqual(self.config().service_images, second.previous_service_images)
        failed_payload = json.loads(second.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual("failure", failed_payload["status"])
        self.assertEqual({"api": "ghcr.io/example/api@sha256:" + "c" * 64}, failed_payload["service_images"])

    def test_successful_write_manifest_returns_prior_last_successful_service_images(self) -> None:
        previous = {
            "api": "ghcr.io/example/api@sha256:" + "c" * 64,
            "minio": "local:sha256:" + "d" * 64,
        }
        write_manifest(self.config(service_images=previous))
        current = {
            "api": "ghcr.io/example/api@sha256:" + "e" * 64,
            "minio": "local:sha256:" + "f" * 64,
        }

        next_result = write_manifest(
            self.config(
                status="success",
                service_images=current,
                run_id="12346",
                now=dt.datetime(2026, 7, 19, 12, 5, tzinfo=UTC),
            )
        )

        latest_pointer = json.loads(next_result.last_successful_path.read_text(encoding="utf-8"))
        self.assertEqual("success", latest_pointer["status"])
        self.assertEqual(current, latest_pointer["service_images"])
        self.assertEqual(previous, next_result.previous_service_images)

    def test_missing_or_symlinked_previous_manifest_has_no_digest_mapping(self) -> None:
        first = write_manifest(self.config())
        self.assertEqual({}, first.previous_service_images)

        pointer = first.last_successful_path
        pointer.unlink()
        outside = self.deploy_path.parent / "outside.json"
        outside.write_text(json.dumps({"status": "success", "service_images": self.config().service_images}))
        pointer.symlink_to(outside)
        result = write_manifest(
            self.config(run_id="12346", now=dt.datetime(2026, 7, 19, 12, 5, tzinfo=UTC))
        )
        self.assertEqual({}, result.previous_service_images)

    def test_oversized_previous_mapping_fails_closed_before_summary_output(self) -> None:
        manifest_dir = self.deploy_path / ".deploy-manifests"
        manifest_dir.mkdir()
        oversized_ref = "ghcr.io/" + ("a" * 140_000) + "@sha256:" + ("b" * 64)
        pointer = manifest_dir / "last-successful.json"
        pointer.write_text(
            json.dumps(
                {"status": "success", "service_images": {"api": oversized_ref}}
            ),
            encoding="utf-8",
        )

        result = write_manifest(
            self.config(
                status="failure",
                service_images={"api": "local:sha256:" + "e" * 64},
                now=dt.datetime(2026, 7, 19, 12, 5, tzinfo=UTC),
            )
        )

        self.assertEqual({}, result.previous_service_images)

    def test_symlinked_manifest_directory_fails_without_reading_external_pointer(self) -> None:
        outside = self.deploy_path.parent / "outside-manifests"
        outside.mkdir()
        pointer = outside / "last-successful.json"
        pointer.write_text(
            json.dumps({"status": "success", "service_images": self.config().service_images}),
            encoding="utf-8",
        )
        (self.deploy_path / ".deploy-manifests").symlink_to(outside, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "manifest directory must not be a symlink"):
            write_manifest(self.config())
        self.assertIn("c" * 64, pointer.read_text(encoding="utf-8"))

    def test_success_requires_complete_service_image_mapping_before_writing(self) -> None:
        first = write_manifest(self.config())
        original = first.last_successful_path.read_bytes()

        for mapping in (
            {"api": "ghcr.io/example/api@sha256:" + "c" * 64},
            {},
        ):
            with self.subTest(mapping=mapping), self.assertRaisesRegex(ValueError, "every service"):
                write_manifest(
                    self.config(
                        service_images=mapping,
                        now=dt.datetime(2026, 7, 19, 12, 5, tzinfo=UTC),
                    )
                )

        self.assertEqual(original, first.last_successful_path.read_bytes())

    def test_legacy_success_without_service_images_preserves_v1_writer_behavior(self) -> None:
        result = write_manifest(self.config(service_images=None))

        payload = json.loads(result.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual("success", payload["status"])
        self.assertEqual({}, payload["service_images"])

    def test_accepts_explicit_local_image_ids_and_rejects_unmarked_or_fake_digests(self) -> None:
        local_mapping = {
            "api": "local:sha256:" + "c" * 64,
            "minio": "ghcr.io/example/minio@sha256:" + "d" * 64,
        }
        with ExitStack() as stack:
            if os.name == "nt":
                stack.enter_context(
                    patch(
                        "scripts.deploy_manifest.write._atomic_write",
                        side_effect=lambda path, content: path.write_bytes(content),
                    )
                )
            result = write_manifest(self.config(service_images=local_mapping))

        payload = json.loads(result.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(local_mapping, payload["service_images"])

        for invalid_ref in ("sha256:" + "c" * 64, "local:latest", "local:sha256:short"):
            with self.subTest(ref=invalid_ref), self.assertRaisesRegex(ValueError, "service_images"):
                write_manifest(
                    self.config(
                        run_id="next",
                        service_images={"api": invalid_ref, "minio": local_mapping["minio"]},
                    )
                )

    def test_writer_cli_rejects_missing_service_and_preserves_last_good(self) -> None:
        mapping = {
            "api": "ghcr.io/example/api@sha256:" + "c" * 64,
            "minio": "ghcr.io/example/minio@sha256:" + "d" * 64,
        }
        common_args = [
            "--deploy-path", str(self.deploy_path),
            "--services-json", '["api","minio"]',
            "--status", "success",
        ]
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(0, writer_main([
                *common_args,
                "--service-images-json", json.dumps(mapping),
            ]))
        last_successful = self.deploy_path / ".deploy-manifests" / "last-successful.json"
        original = last_successful.read_bytes()

        with self.assertRaisesRegex(ValueError, "every service"):
            writer_main([
                *common_args,
                "--run-id", "next-run",
                "--service-images-json", json.dumps({"api": mapping["api"]}),
            ])

        self.assertEqual(original, last_successful.read_bytes())

    def test_writer_cli_omission_preserves_legacy_contract_but_explicit_empty_fails(self) -> None:
        args = [
            "--deploy-path", str(self.deploy_path),
            "--services-json", '["api"]',
            "--status", "success",
        ]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(0, writer_main(args))
        last_successful = self.deploy_path / ".deploy-manifests" / "last-successful.json"
        original = last_successful.read_bytes()

        with self.assertRaisesRegex(ValueError, "every service"):
            writer_main([*args, "--run-id", "next-run", "--service-images-json", "{}"])

        self.assertEqual(original, last_successful.read_bytes())

    def test_permissions_are_restricted(self) -> None:
        result = write_manifest(self.config())

        directory_mode = stat.S_IMODE(result.manifest_path.parent.stat().st_mode)
        manifest_mode = stat.S_IMODE(result.manifest_path.stat().st_mode)
        pointer_mode = stat.S_IMODE(result.last_successful_path.stat().st_mode)

        self.assertEqual(0o750, directory_mode)
        self.assertEqual(0o600, manifest_mode)
        self.assertEqual(0o600, pointer_mode)

    def test_retention_excludes_last_successful_pointer(self) -> None:
        for minute in range(3):
            write_manifest(
                self.config(
                    status="failure" if minute < 2 else "success",
                    retention=2,
                    run_id=str(100 + minute),
                    now=dt.datetime(2026, 7, 19, 12, minute, tzinfo=UTC),
                )
            )

        manifest_dir = self.deploy_path / ".deploy-manifests"
        immutable = sorted(
            path.name
            for path in manifest_dir.glob("*.json")
            if path.name != "last-successful.json"
        )

        self.assertEqual(2, len(immutable))
        self.assertTrue((manifest_dir / "last-successful.json").is_file())
        self.assertNotIn("20260719T120000Z", " ".join(immutable))

    def test_rejects_unsafe_deploy_paths(self) -> None:
        with self.subTest("relative"):
            with self.assertRaisesRegex(ValueError, "absolute"):
                write_manifest(self.config(deploy_path=Path("relative")))

        with self.subTest("root"):
            with self.assertRaisesRegex(ValueError, "root"):
                write_manifest(self.config(deploy_path=Path("/")))

        with self.subTest("missing"):
            with self.assertRaisesRegex(ValueError, "existing directory"):
                write_manifest(self.config(deploy_path=self.deploy_path / "missing"))

        with self.subTest("symlink"):
            target = Path(self.temporary.name) / "target"
            target.mkdir()
            link = Path(self.temporary.name) / "link"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                write_manifest(self.config(deploy_path=link))

    def test_rejects_secret_like_or_malformed_metadata(self) -> None:
        cases = (
            ("multiline", {"workflow": "Deploy\nTOKEN=value"}),
            ("secret assignment", {"rollback_of": "token=abc123"}),
            ("private key", {"deployed_ref": "-----BEGIN PRIVATE KEY-----"}),
            ("signed url", {"repository": "https://example.test/a?X-Amz-Signature=abc"}),
            ("bad digest", {"images": [{"image": "example/api", "digest": "latest"}]}),
            ("unknown image key", {"images": [{"image": "example/api", "digest": "unknown", "token": "x"}]}),
            ("unknown health key", {"healthchecks": [{"name": "api", "status": "passed", "target": "api", "header": "x"}]}),
            ("bad health status", {"healthchecks": [{"name": "api", "status": "green", "target": "api"}]}),
            ("invalid service", {"services": ["api service"]}),
            ("oversized", {"workflow": "x" * 513}),
        )

        for label, overrides in cases:
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    write_manifest(self.config(**overrides))

    def test_atomic_writes_leave_no_temporary_files(self) -> None:
        result = write_manifest(self.config())

        leftovers = [path.name for path in result.manifest_path.parent.iterdir() if path.name.startswith(".")]
        self.assertEqual([], leftovers)


if __name__ == "__main__":
    unittest.main()
