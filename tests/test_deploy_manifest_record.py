"""Tests for coherent deploy-state collection and manifest recording."""

from __future__ import annotations

import datetime as dt
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from scripts.deploy_manifest import record as record_module
from scripts.deploy_manifest.record import CollectionError, collect_service_images, collect_state
from scripts.deploy_manifest.write import ManifestConfig, write_manifest


class Result:
    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ""


class DeployManifestRecordTests(unittest.TestCase):
    def test_collects_service_to_running_image_digest_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            digest = "ghcr.io/example/api@sha256:" + "a" * 64
            image_id = "sha256:" + "d" * 64
            calls = []
            def runner(argv: list[str], *, cwd: Path) -> Result:
                calls.append(list(argv))
                if "ps" in argv:
                    return Result(stdout=json.dumps([{"Service": "api", "ID": "cid123"}]))
                if argv[-1] == "cid123":
                    return Result(stdout=f"{image_id}|False")
                if "image" in argv:
                    self.assertEqual(image_id, argv[-1])
                    return Result(stdout=json.dumps([digest]))
                return Result()
            self.assertEqual({"api": digest}, collect_service_images(
                deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                docker_mode="direct", runner=runner))
            self.assertTrue(any("image" in call and call[-1] == image_id for call in calls))

    def test_collects_service_mapping_from_compose_ndjson(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            image_ids = {"api-container": "sha256:" + "a" * 64,
                         "worker-container": "sha256:" + "b" * 64}
            digests = {service: f"ghcr.io/example/{service}@sha256:{value * 64}"
                       for service, value in (("api", "c"), ("worker", "d"))}

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=(
                        '{"Service":"api","ID":"api-container"}\n'
                        '{"Service":"worker","ID":"worker-container"}\n'
                    ))
                if argv[-1] in image_ids:
                    return Result(stdout=f"{image_ids[argv[-1]]}|False")
                if "image" in argv:
                    return Result(stdout=json.dumps([digests["api" if argv[-1] == image_ids["api-container"] else "worker"]]))
                return Result()

            self.assertEqual({"api": digests["api"], "worker": digests["worker"]}, collect_service_images(
                deploy_path=root, compose_file="docker-compose.yml", services=["api", "worker"],
                docker_mode="direct", require_complete=True, runner=runner))

    def test_invalid_compose_listings_fail_before_inspection(self) -> None:
        invalid_outputs = {
            "empty output": "",
            "empty array": "[]",
            "invalid NDJSON line": '{"Service":"api","ID":"container"}\nnot-json\n',
            "non-object NDJSON row": '{"Service":"api","ID":"container"}\n[]\n',
            "missing service": '[{"ID":"container"}]',
        }
        for label, output in invalid_outputs.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
                calls: list[list[str]] = []

                def runner(argv: list[str], *, cwd: Path) -> Result:
                    calls.append(argv)
                    return Result(stdout=output)

                with self.assertRaises(CollectionError):
                    collect_service_images(
                        deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                        docker_mode="direct", runner=runner)
                self.assertEqual(1, len(calls), "invalid listing must fail before container/image inspection")

    def test_multiple_containers_for_one_service_accept_the_same_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            image_id = "sha256:" + "a" * 64
            digest = "ghcr.io/example/api@sha256:" + "b" * 64

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=json.dumps([
                        {"Service": "api", "ID": "api-one"},
                        {"Service": "api", "ID": "api-two"},
                    ]))
                if argv[-1] in {"api-one", "api-two"}:
                    return Result(stdout=f"{image_id}|False")
                if "image" in argv:
                    return Result(stdout=json.dumps([digest]))
                raise AssertionError(f"unexpected command: {argv}")

            self.assertEqual({"api": digest}, collect_service_images(
                deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                docker_mode="direct", require_complete=True, runner=runner))

    def test_multiple_containers_for_one_service_reject_divergent_images(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            image_ids = {"api-one": "sha256:" + "a" * 64,
                         "api-two": "sha256:" + "b" * 64}
            digests = {image_ids["api-one"]: "ghcr.io/example/api@sha256:" + "c" * 64,
                       image_ids["api-two"]: "ghcr.io/example/api@sha256:" + "d" * 64}

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=json.dumps([
                        {"Service": "api", "ID": "api-one"},
                        {"Service": "api", "ID": "api-two"},
                    ]))
                if argv[-1] in image_ids:
                    return Result(stdout=f"{image_ids[argv[-1]]}|False")
                if "image" in argv:
                    return Result(stdout=json.dumps([digests[argv[-1]]]))
                raise AssertionError(f"unexpected command: {argv}")

            with self.assertRaisesRegex(CollectionError, "divergent running image IDs"):
                collect_service_images(
                    deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                    docker_mode="direct", require_complete=True, runner=runner)

    def test_compose_run_oneoffs_do_not_replace_or_conflict_with_service_images(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            image_id = "sha256:" + "a" * 64
            oneoff_image_id = "sha256:" + "c" * 64
            digest = "ghcr.io/example/api@sha256:" + "b" * 64
            inspect_ids: list[str] = []
            image_inspect_ids: list[str] = []
            rows = [
                {"Service": "api", "ID": "api-running"},
                {"Service": "api", "ID": "api-oneoff"},
                {"Service": "maintenance", "ID": "maintenance-oneoff"},
            ]

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=json.dumps(rows))
                if argv[-1] in {"api-running", "api-oneoff", "maintenance-oneoff"}:
                    container = argv[-1]
                    inspect_ids.append(container)
                    oneoff = container.endswith("oneoff")
                    running_image_id = oneoff_image_id if oneoff else image_id
                    return Result(stdout=f"{running_image_id}|{'True' if oneoff else 'False'}")
                if "image" in argv:
                    image_inspect_ids.append(argv[-1])
                    return Result(stdout=json.dumps([digest]))
                raise AssertionError(f"unexpected command: {argv}")

            self.assertEqual({"api": digest}, collect_service_images(
                deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                docker_mode="direct", require_complete=True, runner=runner))
            self.assertEqual(["api-running", "api-oneoff"], inspect_ids)
            self.assertEqual([image_id], image_inspect_ids)

    def test_service_mapping_requires_complete_digest_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout='[{"Service":"worker","ID":"worker-container"}]')
                if argv[-1] == "worker-container":
                    return Result(stdout="sha256:" + "a" * 64 + "|False")
                raise AssertionError(f"unexpected command: {argv}")

            with self.assertRaises(CollectionError):
                collect_service_images(
                    deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                    docker_mode="direct", require_complete=True,
                    runner=runner)

    def test_legacy_missing_repo_digests_does_not_block_mapping(self) -> None:
        for empty_digests in ("[]", "null"):
            with self.subTest(empty_digests=empty_digests), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
                image_id = "sha256:" + "d" * 64
                def runner(argv: list[str], *, cwd: Path) -> Result:
                    if "ps" in argv:
                        return Result(stdout=json.dumps([{"Service": "api", "ID": "cid123"}]))
                    if argv[-1] == "cid123":
                        return Result(stdout=f"{image_id}|False")
                    if "image" in argv:
                        return Result(stdout=empty_digests)
                    return Result()
                expected = {"api": f"local:{image_id}"}
                self.assertEqual(expected, collect_service_images(
                    deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                    docker_mode="direct", require_complete=True, runner=runner))
                self.assertEqual(expected, collect_service_images(
                    deploy_path=root, compose_file="docker-compose.yml", services=["api"],
                    docker_mode="direct", require_complete=False, runner=runner))

    def test_prebuilt_override_still_requires_repository_digest_on_success(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (root / "prebuilt.yml").write_text("services: {}\n", encoding="utf-8")
            image_id = "sha256:" + "d" * 64

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=json.dumps([{"Service": "api", "ID": "cid123"}]))
                if argv[-1] == "cid123":
                    return Result(stdout=f"{image_id}|False")
                if "image" in argv:
                    return Result(stdout="[]")
                raise AssertionError(f"unexpected command: {argv}")

            with self.assertRaisesRegex(CollectionError, "has no repository digest metadata"):
                collect_service_images(
                    deploy_path=root,
                    compose_file="docker-compose.yml",
                    compose_override_file="prebuilt.yml",
                    services=["api"],
                    docker_mode="direct",
                    require_complete=True,
                    runner=runner,
                )

    def test_failed_image_inspect_still_fails_on_success_without_override(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            image_id = "sha256:" + "d" * 64

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout=json.dumps([{"Service": "api", "ID": "cid123"}]))
                if argv[-1] == "cid123":
                    return Result(stdout=f"{image_id}|False")
                if "image" in argv:
                    return Result(returncode=1, stdout="[]")
                raise AssertionError(f"unexpected command: {argv}")

            with self.assertRaisesRegex(CollectionError, "has no repository digest metadata"):
                collect_service_images(
                    deploy_path=root,
                    compose_file="docker-compose.yml",
                    services=["api"],
                    docker_mode="direct",
                    require_complete=True,
                    runner=runner,
                )

    def test_failed_manifest_can_record_partial_service_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout='[{"Service":"worker","ID":"worker-container"}]')
                if argv[-1] == "worker-container":
                    return Result(stdout="sha256:" + "a" * 64 + "|False")
                raise AssertionError("unrequested service must not be image-inspected")

            self.assertEqual({}, collect_service_images(
                deploy_path=root, compose_file="docker-compose.yml", services=["api", "admin"],
                docker_mode="direct", require_complete=False,
                runner=runner))

    def test_collects_state_with_fixed_docker_argv(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            (deploy_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (deploy_path / "prebuilt-images.yml").write_text("services: {}\n", encoding="utf-8")
            calls: list[list[str]] = []

            def runner(argv: list[str], *, cwd: Path) -> Result:
                calls.append(list(argv))
                if argv[-3:] == ["config", "--format", "json"]:
                    return Result(stdout='{"services":{"api":{},"worker":{}}}\n')
                if argv[-2:] == ["config", "--services"]:
                    raise AssertionError("config --services enables inactive Compose profiles")
                if argv[-2:] == ["config", "--images"]:
                    return Result(stdout="example/api:1\n")
                if "image" in argv:
                    return Result(stdout="sha256:" + "a" * 64 + "\n")
                if argv[-1] == "api-container":
                    return Result(stdout="true|healthy\n")
                return Result()

            services, images, healthchecks = collect_state(
                deploy_path=deploy_path,
                compose_file="docker-compose.yml",
                compose_override_file="prebuilt-images.yml",
                container_name="api-container",
                services="",
                docker_mode="direct",
                runner=runner,
            )

            self.assertEqual(["api", "worker"], services)
            self.assertEqual("sha256:" + "a" * 64, images[0]["digest"])
            self.assertEqual("passed", healthchecks[0]["status"])
            flattened = [argument for call in calls for argument in call]
            self.assertNotIn("sh", flattened)
            self.assertNotIn("-c", flattened)
            self.assertIn("config", flattened)
            self.assertIn("inspect", flattened)
            self.assertTrue(any(argument.endswith("prebuilt-images.yml") for argument in flattened))

    def test_active_compose_services_exclude_disabled_profiles_and_cover_exited_oneshots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            (deploy_path / "docker-compose.secure.yml").write_text("services: {}\n", encoding="utf-8")
            (deploy_path / ".optimizr-prebuilt-images.yml").write_text("services: {}\n", encoding="utf-8")
            digests = {
                "cdn-api": "ghcr.io/example/cdn-api@sha256:" + "a" * 64,
                "minio": "ghcr.io/example/minio@sha256:" + "b" * 64,
                "minio-init": "ghcr.io/example/minio-init@sha256:" + "c" * 64,
            }
            image_ids = {
                "cdn-api": "sha256:" + "1" * 64,
                "minio": "sha256:" + "2" * 64,
                "minio-init": "sha256:" + "3" * 64,
            }

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if argv[-2:] == ["config", "--services"]:
                    # Compose config --services includes inactive profile service rembg.
                    return Result(stdout="cdn-api\nminio\nminio-init\nrembg\n")
                if argv[-3:] == ["config", "--format", "json"]:
                    return Result(stdout=json.dumps({
                        "services": {"cdn-api": {}, "minio": {}, "minio-init": {}},
                    }))
                if argv[-2:] == ["config", "--images"]:
                    return Result(stdout="\n".join(digests.values()) + "\n")
                if "ps" in argv:
                    return Result(stdout="\n".join(
                        json.dumps({"Service": svc, "ID": f"{svc}-cid"})
                        for svc in ("cdn-api", "minio", "minio-init")
                    ))
                for svc, image_id in image_ids.items():
                    if argv[-1] == f"{svc}-cid":
                        return Result(stdout=f"{image_id}|False")
                    if "image" in argv and argv[-1] == image_id:
                        return Result(stdout=json.dumps([digests[svc]]))
                if argv[-1] == "optimizr-cdn-api":
                    return Result(stdout="true|healthy\n")
                return Result()

            services, _, _ = collect_state(
                deploy_path=deploy_path,
                compose_file="docker-compose.secure.yml",
                compose_override_file=".optimizr-prebuilt-images.yml",
                container_name="optimizr-cdn-api",
                services="",
                docker_mode="sudo",
                runner=runner,
            )
            self.assertEqual(["cdn-api", "minio", "minio-init"], services)
            self.assertNotIn("rembg", services)
            mapping = collect_service_images(
                deploy_path=deploy_path,
                compose_file="docker-compose.secure.yml",
                compose_override_file=".optimizr-prebuilt-images.yml",
                services=services,
                docker_mode="sudo",
                require_complete=True,
                runner=runner,
            )
            self.assertEqual(digests, mapping)

    def test_rejects_compose_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            (deploy_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            with self.assertRaises(CollectionError):
                collect_state(
                    deploy_path=deploy_path,
                    compose_file="../outside.yml",
                    container_name="api",
                    services="",
                    docker_mode="direct",
                    runner=lambda *_args, **_kwargs: Result(),
                )

    def test_optional_build_failure_is_explicit_without_replacing_status(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            result = write_manifest(
                ManifestConfig(
                    deploy_path=deploy_path,
                    status="success",
                    repository="optimizr-tech/example",
                    deployed_sha="a" * 40,
                    deployed_ref="refs/heads/main",
                    environment="production",
                    workflow="Deploy",
                    run_id="1",
                    actor="bot",
                    runner_name="runner",
                    services=["api"],
                    service_images={"api": "ghcr.io/example/api@sha256:" + "b" * 64},
                    images=[],
                    healthchecks=[],
                    migration_result="passed",
                    optional_build_result="failed",
                    now=dt.datetime(2026, 7, 20, tzinfo=dt.timezone.utc),
                )
            )
            payload = json.loads(result.manifest_path.read_text(encoding="utf-8"))
            self.assertEqual("success", payload["status"])
            self.assertEqual("failed", payload["optional_build_result"])
            self.assertEqual("1.0", payload["schema_version"])

    def test_success_cli_rejects_missing_service_without_replacing_last_good(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            (deploy_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            manifest_dir = deploy_path / ".deploy-manifests"
            manifest_dir.mkdir()
            last_good = manifest_dir / "last-successful.json"
            original = b'{"status":"success","services":["api","missing"]}\n'
            last_good.write_bytes(original)

            image_id = "sha256:" + "d" * 64
            digest = "ghcr.io/example/api@sha256:" + "e" * 64

            def runner(argv: list[str], *, cwd: Path) -> Result:
                if "ps" in argv:
                    return Result(stdout='[{"Service":"api","ID":"api-container"}]')
                if argv[-1] == "api-container":
                    return Result(stdout=f"{image_id}|False")
                if "image" in argv:
                    return Result(stdout=json.dumps([digest]))
                return Result()

            def collect_with_fake_docker(**kwargs: Any) -> dict[str, str]:
                return collect_service_images(**kwargs, runner=runner)

            stderr = io.StringIO()
            with (
                patch.object(record_module, "collect_state", return_value=(
                    ["api", "missing"], [], [])),
                patch.object(record_module, "collect_service_images", side_effect=collect_with_fake_docker),
                patch.object(record_module, "write_manifest") as writer,
                redirect_stderr(stderr),
            ):
                result = record_module.main([
                    "--deploy-path", str(deploy_path),
                    "--compose-file", "docker-compose.yml",
                    "--container-name", "",
                    "--services", "api missing",
                    "--docker-mode", "direct",
                    "--status", "success",
                ])

            self.assertEqual(2, result)
            self.assertIn("do not cover", stderr.getvalue())
            writer.assert_not_called()
            self.assertEqual(original, last_good.read_bytes())

    def test_failure_cli_records_partial_service_mapping_for_diagnosis(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            deploy_path = Path(temporary)
            (deploy_path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            manifest_dir = deploy_path / ".deploy-manifests"
            manifest_dir.mkdir()
            last_good = manifest_dir / "last-successful.json"
            previous_digest = "ghcr.io/example/api@sha256:" + "b" * 64
            original = json.dumps(
                {"status": "success", "service_images": {"api": previous_digest}}
            ).encode() + b"\n"
            last_good.write_bytes(original)
            partial = {"api": "ghcr.io/example/api@sha256:" + "e" * 64}

            def collect_partial(**kwargs: Any) -> dict[str, str]:
                self.assertFalse(kwargs["require_complete"])
                return partial

            stdout = io.StringIO()
            with (
                patch.object(record_module, "collect_state", return_value=(
                    ["api", "missing"], [], [])),
                patch.object(record_module, "collect_service_images", side_effect=collect_partial),
                redirect_stdout(stdout),
            ):
                result = record_module.main([
                    "--deploy-path", str(deploy_path),
                    "--compose-file", "docker-compose.yml",
                    "--container-name", "",
                    "--services", "api missing",
                    "--docker-mode", "direct",
                    "--status", "failure",
                ])

            self.assertEqual(0, result)
            self.assertEqual(original, last_good.read_bytes())
            manifest_line = next(line for line in stdout.getvalue().splitlines()
                                 if line.startswith("manifest_path="))
            failed_manifest = json.loads(Path(manifest_line.removeprefix("manifest_path=")).read_text())
            self.assertEqual("failure", failed_manifest["status"])
            self.assertEqual(partial, failed_manifest["service_images"])
            previous_line = next(
                line for line in stdout.getvalue().splitlines()
                if line.startswith("previous_service_images_json=")
            )
            self.assertEqual(
                {"api": previous_digest},
                json.loads(previous_line.removeprefix("previous_service_images_json=")),
            )


if __name__ == "__main__":
    unittest.main()
