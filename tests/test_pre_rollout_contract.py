from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.deploy_manifest.pre_rollout import run_guard_and_migration


class Result:
    def __init__(self, code=0):
        self.returncode = code


class PreRolloutTests(unittest.TestCase):
    def manifest(self, root):
        path = root / "last-successful.json"
        path.write_text(json.dumps({"status": "success", "deployed_sha": "a" * 40,
            "migration_result": "passed", "service_images": {
                name: f"ghcr.io/example/{name}@sha256:{digest * 64}"
                for name, digest in (("api", "a"), ("storefront", "b"), ("admin", "c"))}}))
        return path

    def test_guard_precedes_migration_and_passes_manifest_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            def run(args, **kwargs):
                events.append((args[-1], kwargs["env"]["LAST_SUCCESSFUL_MANIFEST"]))
                return Result()
            run_guard_and_migration(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                                    "check-revocation", "migrate", run)
            self.assertEqual(["check-revocation", "migrate"], [event[0] for event in events])

    def test_invalid_manifest_blocks_before_any_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.manifest(Path(tmp))
            payload = json.loads(path.read_text())
            payload["service_images"].pop("admin")
            path.write_text(json.dumps(payload))
            called = []
            with self.assertRaisesRegex(ValueError, "mapping is incomplete"):
                run_guard_and_migration(path, ["api", "storefront", "admin"], "guard", "migrate",
                                        lambda *a, **k: called.append(a) or Result())
            self.assertEqual([], called)

    def test_guard_failure_blocks_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            def run(args, **kwargs):
                events.append(args[-1])
                return Result(1 if args[-1] == "guard" else 0)
            with self.assertRaisesRegex(RuntimeError, "guard failed"):
                run_guard_and_migration(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                                        "guard", "migrate", run)
            self.assertEqual(["guard"], events)


if __name__ == "__main__":
    unittest.main()
