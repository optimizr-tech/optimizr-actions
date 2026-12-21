"""Fail-closed checks for opt-in pre-rollout migrations."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Callable, Sequence

_DIGEST = re.compile(r"^[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")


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
    if not isinstance(mapping, dict) or set(mapping) != set(services):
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


def main() -> int:
    import sys
    if len(sys.argv) != 5:
        print("usage: pre_rollout.py LAST_SUCCESSFUL SERVICES GUARD MIGRATION", file=sys.stderr)
        return 2
    try:
        run_guard_and_migration(Path(sys.argv[1]), sys.argv[2].split(), sys.argv[3], sys.argv[4])
    except (RuntimeError, ValueError) as exc:
        print(f"safe pre-rollout blocked: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
