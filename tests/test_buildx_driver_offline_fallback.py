"""Integration contract for Buildx's docker-container local image fallback."""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path


BUILDKIT_IMAGE = "moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
BUILDKIT_IMAGE_ID = "sha256:8f17a666aa5457a275573a11207bd7501790b4d73360029c16a7ea499976236e"


class BuildxDriverOfflineFallbackTests(unittest.TestCase):
    def test_driver_uses_local_digest_after_image_pull_fails(self) -> None:
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("Docker CLI is unavailable")
        version = subprocess.run(
            [docker, "buildx", "version"], check=True, capture_output=True, text=True, timeout=10
        ).stdout
        if "v0.31.0" not in version:
            self.skipTest(f"this integration contract is pinned to Buildx v0.31.0, found {version.strip()}")
        if not hasattr(socket, "AF_UNIX") or not hasattr(socketserver, "UnixStreamServer"):
            self.skipTest("this Buildx driver integration contract requires Unix-domain socket support")

        calls: list[tuple[str, str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_args: object) -> None:
                pass

            def reply(self, status: int, body: bytes | dict, content_type: str = "application/json") -> None:
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                calls.append(("GET", self.path))
                path = urllib.parse.urlsplit(self.path).path
                if path.endswith("/_ping"):
                    self.reply(200, b"OK", "text/plain")
                elif path.endswith("/version"):
                    self.reply(
                        200,
                        {"ApiVersion": "1.52", "MinAPIVersion": "1.24", "Version": "29.9.2", "Os": "linux", "Arch": "amd64"},
                    )
                elif path.endswith("/info"):
                    self.reply(
                        200,
                        {
                            "ID": "OFFLINE-TEST",
                            "Containers": 0,
                            "Images": 1,
                            "Driver": "vfs",
                            "OperatingSystem": "Linux",
                            "OSType": "linux",
                            "Architecture": "x86_64",
                            "NCPU": 2,
                            "MemTotal": 2147483648,
                            "ServerVersion": "29.9.2",
                            "DockerRootDir": "/tmp/mock",
                            "Name": "offline-test",
                        },
                    )
                elif "/images/" in path and path.endswith("/json"):
                    self.reply(
                        200,
                        {
                            "Id": BUILDKIT_IMAGE_ID,
                            "RepoTags": [],
                            "RepoDigests": [BUILDKIT_IMAGE],
                            "Architecture": "amd64",
                            "Os": "linux",
                            "Size": 248325132,
                            "Config": {"Env": []},
                            "RootFS": {"Type": "layers", "Layers": []},
                        },
                    )
                elif path.endswith("/containers/json"):
                    self.reply(200, [])
                else:
                    self.reply(404, {"message": "unexpected GET " + path})

            def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                calls.append(("POST", self.path))
                path = urllib.parse.urlsplit(self.path).path
                content_length = int(self.headers.get("Content-Length", "0"))
                if content_length:
                    self.rfile.read(content_length)
                if path.endswith("/images/create"):
                    self.reply(503, {"message": "simulated registry unavailable after successful pre-pull"})
                elif path.endswith("/containers/create"):
                    self.reply(503, {"message": "intentional stop after local image fallback was verified"})
                else:
                    self.reply(404, {"message": "unexpected POST " + path})

        class UnixHTTPServer(socketserver.UnixStreamServer):
            allow_reuse_address = True

        with tempfile.TemporaryDirectory(prefix="buildx-offline-fallback-") as temp_dir:
            root = Path(temp_dir)
            socket_path = str(root / "docker.sock")
            server = UnixHTTPServer(socket_path, Handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                builder_name = f"offline-fallback-{time.time_ns()}"
                env = os.environ.copy()
                env["DOCKER_HOST"] = "unix://" + socket_path
                env["DOCKER_CONFIG"] = str(root / "docker-config")
                env["BUILDX_CONFIG"] = str(root / "buildx-config")
                env.pop("BUILDX_BUILDER", None)
                result = subprocess.run(
                    [
                        docker,
                        "buildx",
                        "create",
                        "--bootstrap",
                        "--name",
                        builder_name,
                        "--driver",
                        "docker-container",
                        "--driver-opt",
                        "image=" + BUILDKIT_IMAGE,
                        "--use",
                    ],
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=2)

        output = result.stdout + result.stderr
        self.assertNotEqual(0, result.returncode, output)
        self.assertIn("pulling failed, using local image", output)
        self.assertIn("intentional stop after local image fallback was verified", output)
        self.assertTrue(any(method == "POST" and "/images/create" in path for method, path in calls), calls)
        self.assertTrue(
            any(method == "GET" and "/images/" in path and path.endswith("/json") for method, path in calls),
            calls,
        )
        self.assertTrue(any(method == "POST" and "/containers/create" in path for method, path in calls), calls)


if __name__ == "__main__":
    unittest.main()
