from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.deploy_manifest.pre_rollout import run_guard_and_migration, run_safe_sequence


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

    def test_empty_health_check_list_is_rejected_before_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            with self.assertRaisesRegex(ValueError, "at least one non-empty health check"):
                run_safe_sequence(
                    self.manifest(Path(tmp)),
                    ["api", "storefront", "admin"],
                    'guard "$LAST_SUCCESSFUL_MANIFEST"',
                    'migration "$PRE_ROLLOUT_SERVICES"',
                    "rollout",
                    [],
                    "rollback $LAST_GOOD_SERVICE_IMAGES_JSON",
                    lambda *args, **kwargs: events.append(args) or Result(),
                )
            self.assertEqual([], events)

    def test_full_success_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            def run(args, **kwargs):
                events.append(args[-1]); return Result()
            self.assertEqual("passed", run_safe_sequence(self.manifest(Path(tmp)),
                ["api", "storefront", "admin"], 'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run))
            self.assertEqual(['guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health"], events)

    def test_full_success_sequence_runs_every_post_rollout_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []

            def run(args, **kwargs):
                events.append(args[-1])
                return Result()

            checks = ["caller health", "volume probe", "primary health", "final container check"]
            self.assertEqual(
                "passed",
                run_safe_sequence(
                    self.manifest(Path(tmp)),
                    ["api", "storefront", "admin"],
                    'guard "$LAST_SUCCESSFUL_MANIFEST"',
                    'migration "$PRE_ROLLOUT_SERVICES"',
                    "rollout",
                    checks,
                    "rollback $LAST_GOOD_SERVICE_IMAGES_JSON",
                    run,
                ),
            )
            self.assertEqual(
                ['guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", *checks],
                events,
            )

    def test_transient_rollout_retries_once_then_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []
            def run(args, **kwargs):
                cmd=args[-1]; events.append(cmd)
                if cmd == "rollout" and events.count("rollout") == 1:
                    r=Result(1); r.stderr="No such container"; return r
                return Result()
            run_safe_sequence(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                              'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run)
            self.assertEqual(2, events.count("rollout")); self.assertIn("health", events)

    def test_permanent_rollout_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            events=[]
            def run(args, **kwargs):
                events.append((args[-1],kwargs["env"].get("LAST_GOOD_SERVICE_IMAGES_JSON")))
                return Result(1) if args[-1] == "rollout" else Result()
            with self.assertRaisesRegex(RuntimeError,"rollback completed"):
                run_safe_sequence(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                                  'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run)
            self.assertTrue(events[-1][0].startswith("rollback ")); self.assertIn("@sha256:",events[-1][1])

    def test_migration_failure_never_rolls_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            events=[]
            def run(args, **kwargs):
                events.append(args[-1]); return Result(1 if args[-1].startswith("migration ") else 0)
            with self.assertRaisesRegex(RuntimeError,"migration failed"):
                run_safe_sequence(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                                  'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run)
            self.assertEqual(2, len(events)); self.assertTrue(events[-1].startswith("migration "))

    def test_health_failure_rolls_back_and_preserves_failed_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            events=[]
            def run(args, **kwargs):
                events.append(args[-1]); return Result(1 if args[-1] == "health" else 0)
            with self.assertRaisesRegex(RuntimeError,"rollback completed"):
                run_safe_sequence(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                                  'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"', "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run)
            self.assertTrue(events[-1].startswith("rollback "))

    def test_volume_probe_failure_rolls_back_inside_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []

            def run(args, **kwargs):
                command = args[-1]
                events.append(command)
                return Result(1 if command == "volume probe" else 0)

            with self.assertRaisesRegex(RuntimeError, "rollback completed"):
                run_safe_sequence(
                    self.manifest(Path(tmp)),
                    ["api", "storefront", "admin"],
                    'guard "$LAST_SUCCESSFUL_MANIFEST"',
                    'migration "$PRE_ROLLOUT_SERVICES"',
                    "rollout",
                    ["caller health", "volume probe", "primary health", "final container check"],
                    "rollback $LAST_GOOD_SERVICE_IMAGES_JSON",
                    run,
                )

            self.assertEqual("volume probe", events[-2])
            self.assertTrue(events[-1].startswith("rollback "))
            self.assertNotIn("primary health", events)

    def test_final_container_check_failure_rolls_back_inside_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = []

            def run(args, **kwargs):
                command = args[-1]
                events.append(command)
                return Result(1 if command == "final container check" else 0)

            with self.assertRaisesRegex(RuntimeError, "rollback completed"):
                run_safe_sequence(
                    self.manifest(Path(tmp)),
                    ["api", "storefront", "admin"],
                    'guard "$LAST_SUCCESSFUL_MANIFEST"',
                    'migration "$PRE_ROLLOUT_SERVICES"',
                    "rollout",
                    ["caller health", "volume probe", "primary health", "post-deploy", "final container check"],
                    "rollback $LAST_GOOD_SERVICE_IMAGES_JSON",
                    run,
                )

            self.assertEqual(
                ["caller health", "volume probe", "primary health", "post-deploy", "final container check"],
                events[3:8],
            )
            self.assertTrue(events[-1].startswith("rollback "))

    def test_unsafe_last_good_guard_blocks_all_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=self.manifest(Path(tmp)); payload=json.loads(path.read_text())
            payload["service_images"]["api"]="sha256:"+"a"*64; path.write_text(json.dumps(payload))
            events=[]
            with self.assertRaisesRegex(ValueError,"immutable"):
                run_safe_sequence(path,["api","storefront","admin"],'guard "$LAST_SUCCESSFUL_MANIFEST"','migration "$PRE_ROLLOUT_SERVICES"',"rollout","health","rollback $LAST_GOOD_SERVICE_IMAGES_JSON",
                                  lambda *a,**k: events.append(a) or Result())
            self.assertEqual([],events)

    def test_failed_rollback_requires_operator_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            def run(args, **kwargs):
                command=args[-1]
                return Result(1 if command == "rollout" or command.startswith("rollback ") else 0)
            with self.assertRaisesRegex(RuntimeError,"operator recovery required"):
                run_safe_sequence(self.manifest(Path(tmp)), ["api", "storefront", "admin"],
                    'guard "$LAST_SUCCESSFUL_MANIFEST"', 'migration "$PRE_ROLLOUT_SERVICES"',
                    "rollout", "health", "rollback $LAST_GOOD_SERVICE_IMAGES_JSON", run)


if __name__ == "__main__":
    unittest.main()
