"""Collect sanitized Docker deployment state and write a deploy manifest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.deploy_manifest.write import ManifestConfig, write_manifest

_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ALLOWED_DOCKER_MODES = {"direct", "sudo"}
_COMMAND_TIMEOUT = 60


class CollectionError(ValueError):
    """Raised when deployment metadata cannot be safely collected."""


def _docker_prefix(mode: str) -> list[str]:
    if mode not in _ALLOWED_DOCKER_MODES:
        raise CollectionError("docker_mode must be direct or sudo")
    return ["docker"] if mode == "direct" else ["sudo", "docker"]


def _compose_path(deploy_path: Path, compose_file: str) -> Path:
    if not isinstance(compose_file, str) or not compose_file or "\\" in compose_file:
        raise CollectionError("compose_file must be repository relative")
    pure = PurePosixPath(compose_file)
    if pure.is_absolute() or ".." in pure.parts:
        raise CollectionError("compose_file must remain below deploy_path")
    candidate = deploy_path / pure.as_posix()
    resolved = candidate.resolve(strict=True)
    root = deploy_path.resolve(strict=True)
    if not resolved.is_relative_to(root) or candidate.is_symlink() or not resolved.is_file():
        raise CollectionError("compose_file must be a regular non-symlink file below deploy_path")
    return resolved


def _run(argv: Sequence[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(argv),
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=_COMMAND_TIMEOUT,
            env=os.environ.copy(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CollectionError(f"command unavailable: {type(exc).__name__}") from exc


def _split_services(raw: str) -> list[str]:
    services = raw.split()
    if len(services) > 100:
        raise CollectionError("services exceeds 100 entries")
    if any(not _SERVICE_RE.fullmatch(service) for service in services):
        raise CollectionError("services contains an invalid Compose service name")
    return list(dict.fromkeys(services))


def _active_compose_services(raw: str) -> list[str]:
    """Return active Compose service names from `docker compose config --format json`."""
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CollectionError("Compose configuration output is invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise CollectionError("Compose configuration output must be a JSON object")
    services_map = parsed.get("services")
    if services_map is None:
        return []
    if not isinstance(services_map, dict):
        raise CollectionError("Compose configuration services must be a JSON object")
    if len(services_map) > 100:
        raise CollectionError("services exceeds 100 entries")
    names: list[str] = []
    for name in services_map:
        if not isinstance(name, str) or not _SERVICE_RE.fullmatch(name):
            raise CollectionError("services contains an invalid Compose service name")
        names.append(name)
    return names


def _parse_compose_ps_output(raw: str) -> list[dict[str, Any]]:
    """Accept Compose's JSON array and newline-delimited JSON output forms."""
    if not raw.strip():
        raise CollectionError("Compose container listing is empty")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        rows: list[Any] = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                raise CollectionError(
                    f"Compose container listing has an empty JSON line at {line_number}"
                )
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise CollectionError(
                    f"Compose container listing has invalid JSON on line {line_number}"
                ) from exc
    else:
        if isinstance(parsed, list):
            rows = parsed
        elif isinstance(parsed, dict):
            # A one-record NDJSON response is also valid JSON by itself.
            rows = [parsed]
        else:
            raise CollectionError("Compose container listing must contain JSON objects")

    if not rows:
        raise CollectionError("Compose container listing is empty")

    objects: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise CollectionError("Compose container entry is invalid")
        service = row.get("Service")
        if not isinstance(service, str) or not _SERVICE_RE.fullmatch(service):
            raise CollectionError("Compose container entry has no valid service")
        objects.append(row)
    return objects


def collect_state(
    *,
    deploy_path: Path,
    compose_file: str,
    container_name: str,
    compose_override_file: str = "",
    services: str,
    docker_mode: str,
    runner: Any = _run,
) -> tuple[list[str], list[dict[str, str]], list[dict[str, str]]]:
    deploy_root = deploy_path.resolve(strict=True)
    compose = _compose_path(deploy_root, compose_file)
    prefix = _docker_prefix(docker_mode)
    compose_prefix = [*prefix, "compose", "-f", str(compose)]
    if compose_override_file:
        override = _compose_path(deploy_root, compose_override_file)
        compose_prefix.extend(("-f", str(override)))

    selected_services = _split_services(services)
    if not selected_services:
        completed = runner([*compose_prefix, "config", "--format", "json"], cwd=deploy_root)
        if completed.returncode == 0:
            selected_services = _active_compose_services(completed.stdout)

    image_refs: list[str] = []
    completed = runner([*compose_prefix, "config", "--images"], cwd=deploy_root)
    if completed.returncode == 0:
        for line in completed.stdout.splitlines():
            image_ref = line.strip()
            if image_ref and len(image_ref) <= 512 and image_ref not in image_refs:
                image_refs.append(image_ref)

    images: list[dict[str, str]] = []
    for image_ref in image_refs:
        inspected = runner(
            [*prefix, "image", "inspect", "--format", "{{.Id}}", image_ref],
            cwd=deploy_root,
        )
        digest = inspected.stdout.strip() if inspected.returncode == 0 else "unknown"
        if not _DIGEST_RE.fullmatch(digest):
            digest = "unknown"
        images.append({"image": image_ref, "digest": digest})

    healthchecks: list[dict[str, str]] = []
    if container_name:
        if not _CONTAINER_RE.fullmatch(container_name):
            raise CollectionError("container_name must be a bounded Docker identifier")
        inspected = runner(
            [
                *prefix,
                "inspect",
                "--format",
                "{{.State.Running}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                container_name,
            ],
            cwd=deploy_root,
        )
        state = inspected.stdout.strip() if inspected.returncode == 0 else ""
        healthchecks.append(
            {
                "name": "primary-container",
                "status": "passed" if state == "true|healthy" else "failed",
                "target": container_name,
            }
        )

    return selected_services, images, healthchecks


def collect_service_images(
    *, deploy_path: Path, compose_file: str, compose_override_file: str = "",
    services: Sequence[str], docker_mode: str, require_complete: bool = False,
    runner: Any = _run,
) -> dict[str, str]:
    """Map running Compose services to immutable Docker image content IDs."""
    root = deploy_path.resolve(strict=True)
    prefix = _docker_prefix(docker_mode)
    compose = [*prefix, "compose", "-f", str(_compose_path(root, compose_file))]
    if compose_override_file:
        compose.extend(("-f", str(_compose_path(root, compose_override_file))))
    listing = runner([*compose, "ps", "--all", "--format", "json"], cwd=root)
    if listing.returncode != 0:
        raise CollectionError("unable to list Compose containers for service image mapping")
    rows = _parse_compose_ps_output(listing.stdout)
    wanted = set(services)
    found: dict[str, str] = {}
    found_image_ids: dict[str, str] = {}
    for row in rows:
        service, container = row.get("Service"), row.get("ID")
        # Compose's --all output includes stopped and one-off containers from
        # unrelated services. They are outside this recorder's requested set.
        if service not in wanted:
            continue
        if not isinstance(container, str) or not _CONTAINER_RE.fullmatch(container):
            raise CollectionError(f"service {service} has no valid Compose container ID")
        inspected = runner(
            [
                *prefix,
                "inspect",
                "--format",
                '{{.Image}}|{{index .Config.Labels "com.docker.compose.oneoff"}}',
                container,
            ],
            cwd=root,
        )
        if inspected.returncode != 0:
            raise CollectionError(f"service {service} container metadata is unavailable")
        image_id, separator, oneoff = inspected.stdout.strip().partition("|")
        if not separator:
            raise CollectionError(f"service {service} container metadata is invalid")
        if oneoff.strip().lower() in {"true", "1"}:
            continue
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise CollectionError(f"service {service} has no immutable running image ID")
        result = runner([*prefix, "image", "inspect", "--format", "{{json .RepoDigests}}", image_id], cwd=root)
        if result.returncode != 0:
            if require_complete:
                raise CollectionError(f"service {service} has no repository digest metadata")
            continue
        try:
            repo_digests = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise CollectionError(f"service {service} image digest metadata is invalid") from exc
        if repo_digests is None:
            repo_digests = []
        if not isinstance(repo_digests, list):
            raise CollectionError(f"service {service} image digest metadata is invalid")
        digest = next((item for item in repo_digests
                       if isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}", item)), None)
        if digest is None:
            if compose_override_file:
                if require_complete:
                    raise CollectionError(f"service {service} has no repository digest metadata")
                continue
            digest = f"local:{image_id}"
        if service in found and found_image_ids[service] != image_id:
            raise CollectionError(f"service {service} has divergent running image IDs")
        if service in found and found[service] != digest:
            raise CollectionError(f"service {service} has divergent repository digests")
        found[service] = digest
        found_image_ids[service] = image_id
    if require_complete and set(found) != wanted:
        raise CollectionError("running Compose services do not cover the requested manifest set")
    return found


def _environment_default(name: str, fallback: str = "unknown") -> str:
    return os.environ.get(name) or fallback


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy-path", type=Path, required=True)
    parser.add_argument("--compose-file", required=True)
    parser.add_argument("--compose-override-file", default="")
    parser.add_argument("--container-name", required=True)
    parser.add_argument("--services", default="")
    parser.add_argument("--docker-mode", choices=sorted(_ALLOWED_DOCKER_MODES), default="sudo")
    parser.add_argument("--status", choices=("success", "failure"), required=True)
    parser.add_argument(
        "--migration-result",
        choices=("passed", "failed", "skipped", "not-reported"),
        default="not-reported",
    )
    parser.add_argument(
        "--optional-build-result",
        choices=("passed", "failed", "skipped", "not-reported"),
        default="not-reported",
    )
    parser.add_argument("--retention", type=int, default=50)
    parser.add_argument("--environment", default="production")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        services, images, healthchecks = collect_state(
            deploy_path=args.deploy_path,
            compose_file=args.compose_file,
            compose_override_file=args.compose_override_file,
            container_name=args.container_name,
            services=args.services,
            docker_mode=args.docker_mode,
        )
        if args.status == "success" and not services:
            raise CollectionError("Compose configuration has no active services")
        service_images = collect_service_images(
            deploy_path=args.deploy_path, compose_file=args.compose_file,
            compose_override_file=args.compose_override_file, services=services,
            docker_mode=args.docker_mode, require_complete=args.status == "success",
        )
        result = write_manifest(
            ManifestConfig(
                deploy_path=args.deploy_path,
                status=args.status,
                repository=_environment_default("GITHUB_REPOSITORY"),
                deployed_sha=_environment_default("GITHUB_SHA"),
                deployed_ref=_environment_default("GITHUB_REF"),
                environment=args.environment,
                workflow=_environment_default("GITHUB_WORKFLOW"),
                run_id=_environment_default("GITHUB_RUN_ID"),
                actor=_environment_default("GITHUB_ACTOR"),
                runner_name=_environment_default("RUNNER_NAME"),
                services=services,
                images=images,
                healthchecks=healthchecks,
                service_images=service_images,
                migration_result=args.migration_result,
                optional_build_result=args.optional_build_result,
                retention=args.retention,
            )
        )
        print(f"manifest_path={result.manifest_path}")
        print(f"last_successful_path={result.last_successful_path}")
        print(
            "previous_service_images_json="
            + json.dumps(result.previous_service_images, sort_keys=True, separators=(",", ":"))
        )
        return 0
    except (CollectionError, OSError, ValueError) as exc:
        print(f"deploy manifest recording error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
