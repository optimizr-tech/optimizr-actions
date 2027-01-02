from __future__ import annotations

import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lighthouse"))
import public_proxy  # noqa: E402
import runner  # noqa: E402

WORKFLOW = ROOT / ".github/workflows/_lighthouse.yml"
DOCS = ROOT / "docs/LIGHTHOUSE_MEASUREMENTS.md"
RUNNER = ROOT / "scripts/lighthouse/runner.py"
UPLOAD_ACTION = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"


class LighthouseWorkflowContractTests(unittest.TestCase):
    def test_reusable_workflow_is_manual_or_scheduled_caller_only(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        triggers = workflow.get("on", workflow.get(True, {}))

        self.assertEqual(set(triggers), {"workflow_call"})
        self.assertIn("workflow_call:", WORKFLOW.read_text(encoding="utf-8"))
        self.assertIn("github.event_name == 'schedule'", WORKFLOW.read_text(encoding="utf-8"))
        self.assertIn("github.event_name == 'workflow_dispatch'", WORKFLOW.read_text(encoding="utf-8"))
        self.assertIn("github.ref == 'refs/heads/main'", WORKFLOW.read_text(encoding="utf-8"))

    def test_runner_timeout_and_concurrency_are_fixed(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        job = workflow["jobs"]["measure"]

        self.assertEqual(job["runs-on"], ["self-hosted", "Linux", "local-docker"])
        self.assertEqual(job["timeout-minutes"], 15)
        self.assertEqual(job["concurrency"]["cancel-in-progress"], False)
        self.assertIn("github.repository", job["concurrency"]["group"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})

    def test_tools_and_private_artifact_are_pinned(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        upload = [
            step
            for step in workflow["jobs"]["measure"]["steps"]
            if step.get("uses", "").startswith("actions/upload-artifact@")
        ]

        self.assertEqual(len(upload), 1)
        self.assertEqual(upload[0]["uses"], UPLOAD_ACTION)
        self.assertEqual(upload[0]["with"]["retention-days"], 14)
        self.assertIn("LHCI_VERSION: 0.16.1", text)
        self.assertIn("CHROME_VERSION: 159.0.8154.112", text)
        self.assertIn("target", text)
        self.assertIn('"target": "filesystem"', (ROOT / "scripts/lighthouse/runner.py").read_text(encoding="utf-8"))
        self.assertNotIn("temporary-public-storage", text)
        self.assertIn("temporary-public-storage", DOCS.read_text(encoding="utf-8"))
        self.assertIn(
            "private consumer repository",
            (ROOT / "scripts/lighthouse/runner.py").read_text(encoding="utf-8"),
        )

    def test_chrome_flags_use_lhci_collect_settings_not_puppeteer_launch_options(self) -> None:
        runner_source = RUNNER.read_text(encoding="utf-8")

        self.assertIn('"chromeFlags": _chrome_flags(mode, proxy_address)', runner_source)
        self.assertNotIn("puppeteerLaunchOptions", runner_source)
        self.assertIn("verify_real_lhci_proxy.py", DOCS.read_text(encoding="utf-8"))

    def test_mobile_uses_lighthouse_default_and_desktop_uses_supported_preset(self) -> None:
        mobile = runner._collect_settings("mobile", ["accessibility"], "local-synthetic", None, [])
        desktop = runner._collect_settings("desktop", ["accessibility"], "local-synthetic", None, [])

        self.assertNotIn("preset", mobile)
        self.assertEqual(desktop["preset"], "desktop")
        with self.assertRaisesRegex(ValueError, "unsupported Lighthouse device"):
            runner._collect_settings("tablet", ["accessibility"], "local-synthetic", None, [])

    def test_manifest_requires_read_only_public_or_local_synthetic_targets(self) -> None:
        root = ROOT
        public = {
            "targets": [
                {
                    "id": "storefront-home",
                    "surface": "storefront",
                    "mode": "read-only-public",
                    "url": "https://shop.example.test/",
                }
            ],
            "blocked_url_patterns": [],
        }
        with patch.object(runner, "_resolve_addresses", return_value={"93.184.216.34"}):
            targets, _, _ = runner.parse_manifest(public, root)
        self.assertEqual(targets[0]["id"], "storefront-home")
        self.assertTrue(targets[0]["seo"])

        with tempfile.TemporaryDirectory(prefix="lhci-contract-", dir=root) as temp_dir:
            relative_dir = Path(temp_dir).name
            start_script = Path(temp_dir) / "start-local.sh"
            stop_script = Path(temp_dir) / "stop-local.sh"
            start_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            stop_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            local = {
                "targets": [
                    {
                        "id": "serve-admin-login",
                        "surface": "serve-admin",
                        "mode": "local-synthetic",
                        "url": "http://127.0.0.1:3000/login",
                    }
                ],
                "local_start_script": f"{relative_dir}/start-local.sh",
                "local_stop_script": f"{relative_dir}/stop-local.sh",
            }
            targets, start_path, stop_path = runner.parse_manifest(local, root)
            self.assertFalse(targets[0]["seo"])
            self.assertEqual(start_path, f"{relative_dir}/start-local.sh")
            self.assertEqual(stop_path, f"{relative_dir}/stop-local.sh")

    def test_manifest_rejects_sensitive_or_unsafe_targets(self) -> None:
        bad_urls = (
            "http://shop.example.test/",
            "https://user:pass@shop.example.test/",
            "https://shop.example.test/?customer=123",
            "https://shop.example.test/#session",
            "https://127.0.0.1/",
        )
        for url in bad_urls:
            manifest = {
                "targets": [
                    {
                        "id": "storefront-home",
                        "surface": "storefront",
                        "mode": "read-only-public",
                        "url": url,
                    }
                ]
            }
            with self.subTest(url=url), patch.object(runner, "_resolve_addresses", return_value={"93.184.216.34"}):
                with self.assertRaises(ValueError):
                    runner.parse_manifest(manifest, ROOT)

        internal_dns = {
            "targets": [
                {
                    "id": "storefront-home",
                    "surface": "storefront",
                    "mode": "read-only-public",
                    "url": "https://shop.example.test/",
                }
            ]
        }
        with patch.object(runner, "_resolve_addresses", return_value={"10.1.2.3"}):
            with self.assertRaises(ValueError):
                runner.parse_manifest(internal_dns, ROOT)

    def test_admin_targets_cannot_enable_seo_or_use_public_mode(self) -> None:
        for mode, url in (
            ("read-only-public", "https://admin.example.test/login"),
            ("local-synthetic", "http://127.0.0.1:3000/login"),
        ):
            with self.subTest(mode=mode):
                manifest = {
                    "targets": [
                        {
                            "id": "serve-admin-login",
                            "surface": "serve-admin",
                            "mode": mode,
                            "url": url,
                            "seo": True,
                        }
                    ],
                    "local_start_script": "tests/fixtures/lighthouse/start-local.sh",
                    "local_stop_script": "tests/fixtures/lighthouse/stop-local.sh",
                }
                with patch.object(runner, "_resolve_addresses", return_value={"93.184.216.34"}):
                    with self.assertRaises(ValueError):
                        runner.parse_manifest(manifest, ROOT)

    def test_local_script_paths_must_stay_inside_caller_checkout(self) -> None:
        manifest = {
            "targets": [
                {
                    "id": "serve-admin-login",
                    "surface": "serve-admin",
                    "mode": "local-synthetic",
                    "url": "http://127.0.0.1:3000/login",
                }
            ],
            "local_start_script": "../outside.sh",
            "local_stop_script": "tests/fixtures/lighthouse/stop-local.sh",
        }
        with self.assertRaises(ValueError):
            runner.parse_manifest(manifest, ROOT)

    def test_docs_define_private_read_only_measurement_and_deferred_adoption(self) -> None:
        docs = DOCS.read_text(encoding="utf-8")

        for required in (
            "workflow_dispatch",
            "schedule",
            "local-docker",
            "14 days",
            "private",
            "three",
            "synthetic",
            "no forms",
            "accessibility",
            "seven days",
            "public repository",
            "@v1",
        ):
            self.assertIn(required, docs)


class PublicEgressProxySecurityTests(unittest.TestCase):
    @staticmethod
    def _connect_to_proxy(address: str, authority: str) -> str:
        parsed = runner.urlsplit(address)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.connect((parsed.hostname, parsed.port))
            client.sendall(
                f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii")
            )
            return client.recv(1024).decode("ascii", "replace")
        finally:
            client.close()

    @staticmethod
    def _answer(address: str, family: int = socket.AF_INET) -> tuple:
        sockaddr = (address, 443) if family == socket.AF_INET else (address, 443, 0, 0)
        return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr

    def test_each_private_redirect_or_page_resource_is_blocked_by_proxy(self) -> None:
        answers = {
            "redirect.private.example": [self._answer("10.2.3.4")],
            "asset.internal.example": [self._answer("192.168.1.12")],
        }

        def resolve(host: str, port: int, type: int) -> list[tuple]:
            self.assertEqual(port, 443)
            return answers[host]

        with public_proxy.PublicEgressProxy() as proxy_address:
            with patch.object(public_proxy.socket, "getaddrinfo", side_effect=resolve):
                redirect = self._connect_to_proxy(proxy_address, "redirect.private.example:443")
                asset = self._connect_to_proxy(proxy_address, "asset.internal.example:443")

        self.assertIn("403 Forbidden", redirect)
        self.assertIn("403 Forbidden", asset)

    def test_dns_rebinding_cannot_change_the_numeric_connected_destination(self) -> None:
        lookups: list[tuple[str, int]] = []
        destinations: list[tuple] = []

        def resolve(host: str, port: int, type: int) -> list[tuple]:
            lookups.append((host, port))
            if len(lookups) == 1:
                return [self._answer("93.184.216.34")]
            return [self._answer("127.0.0.1")]

        class RecordingSocket:
            def settimeout(self, timeout: float | None) -> None:
                return None

            def connect(self, sockaddr: tuple) -> None:
                destinations.append(sockaddr)

            def close(self) -> None:
                return None

        opened = public_proxy.open_pinned_public_socket(
            "rebinding.example", 443, resolver=resolve, socket_factory=lambda *_: RecordingSocket()
        )

        self.assertIsInstance(opened, RecordingSocket)
        self.assertEqual(lookups, [("rebinding.example", 443)])
        self.assertEqual(destinations, [("93.184.216.34", 443)])

    def test_ipv6_loopback_and_mixed_public_private_dns_answers_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "non-public"):
            public_proxy.resolve_public_endpoints(
                "loopback.example", 443, resolver=lambda *_args, **_kwargs: [self._answer("::1", socket.AF_INET6)]
            )

        with self.assertRaisesRegex(ValueError, "non-public"):
            public_proxy.resolve_public_endpoints(
                "mixed.example",
                443,
                resolver=lambda *_args, **_kwargs: [
                    self._answer("93.184.216.34"),
                    self._answer("10.0.0.7"),
                ],
            )

    def test_ipv4_mapped_and_ipv6_translation_addresses_are_rejected(self) -> None:
        for address in (
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b::7f00:1",
        ):
            with self.subTest(address=address), self.assertRaises(ValueError):
                public_proxy.resolve_public_endpoints(
                    "encoded-private.example",
                    443,
                    resolver=lambda *_args, **_kwargs: [self._answer(address, socket.AF_INET6)],
                )

    def test_proxy_rejects_alternate_https_port_without_resolving(self) -> None:
        with public_proxy.PublicEgressProxy() as proxy_address:
            with patch.object(public_proxy.socket, "getaddrinfo") as resolver:
                response = self._connect_to_proxy(proxy_address, "public.example:8443")

        self.assertIn("403 Forbidden", response)
        resolver.assert_not_called()
        with self.assertRaisesRegex(ValueError, "only HTTPS on port 443"):
            public_proxy.open_pinned_public_socket("public.example", 0, resolver=lambda *_a, **_k: [])

    def test_public_chrome_flags_use_the_lhci_collect_setting_and_keep_sandbox(self) -> None:
        flags = runner._chrome_flags("read-only-public", "http://127.0.0.1:43210")

        self.assertIn("--proxy-server=http://127.0.0.1:43210", flags)
        self.assertIn("--proxy-bypass-list=<-loopback>", flags)
        self.assertIn('--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"', flags)
        self.assertIn("--disable-quic", flags)
        self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", flags)
        self.assertNotIn("--no-sandbox", flags)
        self.assertNotIn("direct://", flags)
        self.assertNotIn("--proxy-server", runner._chrome_flags("local-synthetic", None))
        with self.assertRaisesRegex(ValueError, "requires the local egress proxy"):
            runner._chrome_flags("read-only-public", None)

    def test_workflow_rejects_root_runner_instead_of_disabling_chrome_sandbox(self) -> None:
        workflow_text = WORKFLOW.read_text(encoding="utf-8")

        self.assertIn("Require the Chrome sandbox", workflow_text)
        self.assertIn('"$(id -u)" -eq 0', workflow_text)
        self.assertIn("--no-sandbox is not allowed", workflow_text)
        self.assertLess(
            workflow_text.index("Require the Chrome sandbox"),
            workflow_text.index("Download the pinned Chrome for Testing build"),
        )

    def test_collect_refuses_success_when_lhci_never_contacts_public_proxy(self) -> None:
        from types import SimpleNamespace
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "targets": [
                            {"url": "https://public.example/", "mode": "read-only-public", "seo": False}
                        ],
                        "blocked_url_patterns": [],
                    }
                ),
                encoding="utf-8",
            )
            proxies: list[public_proxy.PublicEgressProxy] = []

            def create_proxy() -> public_proxy.PublicEgressProxy:
                proxy = public_proxy.PublicEgressProxy()
                proxies.append(proxy)
                return proxy

            args = SimpleNamespace(
                manifest=str(manifest),
                output_dir=str(root / "reports"),
                workspace=str(root),
                lhci_bin="lhci",
                chrome_path="chrome",
            )
            with patch.object(runner, "_require_unprivileged_chrome"):
                with patch.object(runner, "PublicEgressProxy", side_effect=create_proxy):
                    with patch.object(
                        runner.subprocess,
                        "run",
                        return_value=runner.subprocess.CompletedProcess([], 0),
                    ):
                        with self.assertRaisesRegex(
                            RuntimeError, "did not contact the required local egress proxy"
                        ):
                            runner.collect_command(args)

        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0].connect_requests, 0)

    def test_root_cannot_run_lighthouse_chrome_without_its_sandbox(self) -> None:
        with patch.object(runner.os, "geteuid", return_value=0, create=True):
            with self.assertRaisesRegex(RuntimeError, "unprivileged user"):
                runner._require_unprivileged_chrome()


if __name__ == "__main__":
    unittest.main()
