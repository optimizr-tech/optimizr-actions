#!/usr/bin/env python3
"""Exercise the pinned LHCI CLI and Chrome against a synthetic proxy fixture."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import public_proxy
import runner


def _write_test_certificate(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "public.test")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("public.test")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path = directory / "fixture-key.pem"
    certificate_path = directory / "fixture-cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return certificate_path, key_path


class _OriginHandler(BaseHTTPRequestHandler):
    served_paths: list[str] = []
    served_paths_lock = threading.Lock()

    def do_GET(self) -> None:
        with self.served_paths_lock:
            self.served_paths.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://127.0.0.1/blocked-redirect")
            self.end_headers()
            return
        if self.path == "/resource-page":
            body = b"<!doctype html><title>synthetic</title><img src='https://127.0.0.1/blocked-resource'>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format_string: str, *args: object) -> None:
        return


class _LoopbackSocket:
    def __init__(self, family: int, socktype: int, protocol: int, origin_port: int) -> None:
        self._socket = socket.socket(family, socktype, protocol)
        self._origin_port = origin_port

    def settimeout(self, timeout: float | None) -> None:
        self._socket.settimeout(timeout)

    def connect(self, _sockaddr: tuple[Any, ...]) -> None:
        self._socket.connect(("127.0.0.1", self._origin_port))

    def sendall(self, data: bytes) -> None:
        self._socket.sendall(data)

    def recv(self, size: int) -> bytes:
        return self._socket.recv(size)

    def close(self) -> None:
        self._socket.close()

    def fileno(self) -> int:
        return self._socket.fileno()


def _answer(address: str, port: int) -> tuple:
    return socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lhci-bin", default=os.environ.get("LHCI_BIN", ""))
    parser.add_argument("--chrome-path", default=os.environ.get("CHROME_PATH", ""))
    args = parser.parse_args()
    if not args.lhci_bin or not Path(args.lhci_bin).exists():
        parser.error("set --lhci-bin to the installed real LHCI executable")
    if not args.chrome_path or not Path(args.chrome_path).exists():
        parser.error("set --chrome-path to an installed Chrome executable")
    lhci_bin = str(Path(args.lhci_bin).resolve())
    chrome_path = str(Path(args.chrome_path).resolve())

    with tempfile.TemporaryDirectory(prefix="lhci-proxy-integration-") as temp:
        root = Path(temp)
        certificate, key = _write_test_certificate(root)
        _OriginHandler.served_paths.clear()
        origin = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()
        origin_port = int(origin.server_address[1])

        def resolve(host: str, port: int, type: int) -> list[tuple]:
            if host == "public.test":
                return [_answer("93.184.216.34", port)]
            raise OSError("synthetic integration permits only public.test")

        proxies: list[public_proxy.PublicEgressProxy] = []

        def create_proxy() -> public_proxy.PublicEgressProxy:
            proxy = public_proxy.PublicEgressProxy(
                resolver=resolve,
                socket_factory=lambda family, socktype, protocol: _LoopbackSocket(
                    family, socktype, protocol, origin_port
                ),
            )
            proxies.append(proxy)
            return proxy

        manifest_path = root / "manifest.json"
        collect_args = argparse.Namespace(
            manifest=str(manifest_path),
            output_dir=str(root / "reports"),
            workspace=str(root),
            lhci_bin=lhci_bin,
            chrome_path=chrome_path,
        )

        original_chrome_flags = runner._chrome_flags
        original_run_count = runner.COLLECTION_RUNS
        original_proxy_factory = runner.PublicEgressProxy

        def run_target(target_id: str, path: str, report_name: str, expected_failure: bool) -> set[tuple[str, int]]:
            manifest_path.write_text(
                json.dumps(
                    {
                        "targets": [
                            {
                                "id": target_id,
                                "surface": "synthetic",
                                "url": f"https://public.test/{path}",
                                "mode": "read-only-public",
                                "seo": False,
                            }
                        ],
                        "blocked_url_patterns": [],
                    }
                ),
                encoding="utf-8",
            )
            collect_args.output_dir = str(root / report_name)
            collection_error: Exception | None = None
            try:
                runner.collect_command(collect_args)
            except Exception as exc:
                collection_error = exc
            if expected_failure and collection_error is None:
                raise RuntimeError("LHCI unexpectedly accepted a navigation blocked by the proxy")
            if not expected_failure and collection_error is not None:
                raise RuntimeError(
                    f"LHCI failed the synthetic resource-page scenario ({type(collection_error).__name__})"
                )
            return {authority for proxy in proxies for authority in proxy.connect_authorities}

        try:
            runner.COLLECTION_RUNS = 1
            runner.PublicEgressProxy = create_proxy
            runner._chrome_flags = (
                lambda mode, address: original_chrome_flags(mode, address) + " --ignore-certificate-errors"
            )
            resource_authorities = run_target(
                "synthetic-resource", "resource-page", "resource-reports", expected_failure=False
            )
            proxies.clear()
            redirect_authorities = run_target(
                "synthetic-redirect", "redirect", "redirect-reports", expected_failure=True
            )
        finally:
            runner._chrome_flags = original_chrome_flags
            runner.COLLECTION_RUNS = original_run_count
            runner.PublicEgressProxy = original_proxy_factory
            origin.shutdown()
            origin.server_close()
            origin_thread.join(timeout=2)

        for scenario, authorities in (("resource", resource_authorities), ("redirect", redirect_authorities)):
            if ("public.test", 443) not in authorities:
                raise RuntimeError(f"real LHCI/Chrome did not send the {scenario} page through the proxy")
            if ("127.0.0.1", 443) not in authorities:
                raise RuntimeError(f"real LHCI/Chrome did not send the {scenario} loopback request through the proxy")
        if any(path in {"/blocked-redirect", "/blocked-resource"} for path in _OriginHandler.served_paths):
            raise RuntimeError("the synthetic origin received a request that the proxy should have blocked")
        print(
            "PASS: real LHCI/Chrome sent public pages and loopback redirect/resource CONNECT attempts "
            "through the proxy; "
            "the proxy blocked both loopback requests and the synthetic fixture made no external connections."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
