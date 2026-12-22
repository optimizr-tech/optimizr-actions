"""Fail-closed checks for opt-in pre-rollout migrations."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Callable, Sequence

_DIGEST = re.compile(r"^[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")

# Only these fixed labels may reach logs. Never emit command or output text.
_DIAGNOSTIC_SIGNALS = (
    ("container_missing", "no such container"),
    ("container_removing", "container is being removed"),
    ("container_name_conflict", "container name already in use"),
    ("permission_denied", "permission denied"),
    ("disk_full", "no space left on device"),
    ("connection_refused", "connection refused"),
    ("timeout", "timed out"),
    ("file_missing", "no such file or directory"),
)


def _report_failure(phase: str, result: subprocess.CompletedProcess) -> None:
    def signals(output: str | None) -> list[str]:
        lowered = (output or "").lower()
        return [label for label, pattern in _DIAGNOSTIC_SIGNALS if pattern in lowered]

    stdout, stderr = getattr(result, "stdout", None), getattr(result, "stderr", None)
    diagnostic = {"phase": phase, "exit_code": result.returncode,
                  "stdout_present": bool(stdout), "stderr_present": bool(stderr),
                  "stdout_signals": signals(stdout), "stderr_signals": signals(stderr)}
    print("safe rollout failure: " + json.dumps(diagnostic, sort_keys=True), file=sys.stderr)


def validate_last_successful(path: Path, services: Sequence[str]) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("last-successful deploy manifest is missing or unsafe")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("last-successful deploy manifest is invalid") from exc
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise ValueError("last-successful deploy manifest is not successful")
    if not isinstance(payload.get("deployed_sha"), str) or not _SHA.fullmatch(payload["deployed_sha"]):
        raise ValueError("last-successful manifest SHA is invalid")
    mapping = payload.get("service_images")
    if not isinstance(mapping, dict) or not set(services).issubset(mapping):
        raise ValueError("last-successful manifest service mapping is incomplete")
    if any(not isinstance(ref, str) or not _DIGEST.fullmatch(ref) for ref in mapping.values()):
        raise ValueError("last-successful manifest contains a non-immutable image")
    if payload.get("migration_result") != "passed":
        raise ValueError("last-successful manifest does not record a passed migration")
    return payload


def run_guard_and_migration(
    manifest: Path, services: Sequence[str], guard: str, migration: str,
    run: Callable = subprocess.run,
) -> None:
    validate_last_successful(manifest, services)
    if not guard.strip() or not migration.strip():
        raise ValueError("rollback guard and migration commands are required")
    env = {**os.environ, "LAST_SUCCESSFUL_MANIFEST": str(manifest),
           "PRE_ROLLOUT_SERVICES": " ".join(services)}
    for label, command in (("rollback compatibility guard", guard), ("pre-rollout migration", migration)):
        result = run(["bash", "-euo", "pipefail", "-c", command], env=env, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"{label} failed")


def run_safe_sequence(manifest: Path, services: Sequence[str], guard: str, migration: str,
                      rollout: str, health: str | Sequence[str], rollback: str,
                      run: Callable = subprocess.run) -> str:
    """Run guarded migration, bounded rollout, all health checks, and recovery."""
    payload = validate_last_successful(manifest, services)
    health_checks = [health] if isinstance(health, str) else list(health)
    if not health_checks or not all(isinstance(check, str) and check.strip() for check in health_checks):
        raise ValueError("safe rollout requires at least one non-empty health check")
    if not all(x.strip() for x in (guard, migration, rollout, rollback)):
        raise ValueError("safe rollout requires guard, migration, rollout, health and rollback commands")
    if "LAST_GOOD_SERVICE_IMAGES_JSON" not in rollback:
        raise ValueError("rollback command must consume LAST_GOOD_SERVICE_IMAGES_JSON")
    if "LAST_SUCCESSFUL_MANIFEST" not in guard:
        raise ValueError("rollback guard must inspect LAST_SUCCESSFUL_MANIFEST")
    if "PRE_ROLLOUT_SERVICES" not in migration:
        raise ValueError("migration command must consume PRE_ROLLOUT_SERVICES")
    env = {**os.environ, "LAST_SUCCESSFUL_MANIFEST": str(manifest),
           "LAST_GOOD_SERVICE_IMAGES_JSON": json.dumps(payload["service_images"], sort_keys=True),
           "PRE_ROLLOUT_SERVICES": " ".join(services)}
    def execute(phase, command):
        result = run(["bash", "-euo", "pipefail", "-c", command], env=env,
                     check=False, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if result.returncode:
            _report_failure(phase, result)
        return result
    if execute("guard", guard).returncode:
        raise RuntimeError("rollback compatibility guard failed before migration")
    if execute("migration", migration).returncode:
        raise RuntimeError("pre-rollout migration failed before service rollout")
    result = None
    for attempt in range(3):
        result = execute("rollout", rollout)
        if result.returncode == 0:
            break
        output = (getattr(result, "stdout", "") or "") + (getattr(result, "stderr", "") or "")
        if attempt == 2 or not any(token in output.lower() for token in ("no such container", "container is being removed", "container name already in use")):
            break
    failure = result.returncode != 0
    if not failure:
        failure = any(execute("health", check).returncode != 0 for check in health_checks)
    if not failure:
        return "passed"
    recovered = execute("rollback", rollback).returncode == 0
    if recovered:
        raise RuntimeError("rollout or health failed; last-good digest rollback completed")
    raise RuntimeError("rollout or health failed; last-good rollback also failed; operator recovery required")


def main() -> int:
    import sys
    if len(sys.argv) != 8:
        print("usage: pre_rollout.py LAST_SUCCESSFUL SERVICES GUARD MIGRATION ROLLOUT HEALTH_OR_JSON_ARRAY ROLLBACK", file=sys.stderr)
        return 2
    try:
        try:
            health = json.loads(sys.argv[6])
        except json.JSONDecodeError:
            health = sys.argv[6]
        if isinstance(health, list) and not all(isinstance(check, str) for check in health):
            raise ValueError("health-check JSON must be an array of command strings")
        if not isinstance(health, (str, list)):
            raise ValueError("health-check JSON must be an array of command strings")
        run_safe_sequence(Path(sys.argv[1]), sys.argv[2].split(), *sys.argv[3:6], health, sys.argv[7])
    except (RuntimeError, ValueError) as exc:
        print(f"safe pre-rollout blocked: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
