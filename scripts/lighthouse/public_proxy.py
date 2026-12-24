from __future__ import annotations

import ipaddress
import select
import socket
import socketserver
import threading
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

Resolver = Callable[..., Sequence[tuple[Any, ...]]]
SocketFactory = Callable[[int, int, int], Any]


def resolve_public_endpoints(
    host: str,
    port: int,
    resolver: Resolver | None = None,
) -> tuple[tuple[int, int, int, tuple[Any, ...]], ...]:
    """Resolve once and reject the whole answer if any address is non-public."""
    lookup = resolver or socket.getaddrinfo
    try:
        results = lookup(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("destination did not resolve") from exc

    endpoints: list[tuple[int, int, int, tuple[Any, ...]]] = []
    for result in results:
        family, socktype, protocol, _, sockaddr = result
        if family not in {socket.AF_INET, socket.AF_INET6} or socktype != socket.SOCK_STREAM:
            raise ValueError("destination returned an unsupported address")
        try:
            address = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        except (AttributeError, ValueError) as exc:
            raise ValueError("destination returned an invalid address") from exc
        mapped = getattr(address, "ipv4_mapped", None)
        translated = (
            address.version == 6
            and (
                address.sixtofour is not None
                or address.teredo is not None
                or address in ipaddress.ip_network("64:ff9b::/96")
                or address in ipaddress.ip_network("64:ff9b:1::/48")
            )
        )
        if (
            not address.is_global
            or (mapped is not None and not mapped.is_global)
            or translated
            or (address.version == 6 and len(sockaddr) > 3 and sockaddr[3] != 0)
        ):
            raise ValueError("destination resolved to a non-public address")
        endpoints.append((family, socktype, protocol, sockaddr))

    if not endpoints:
        raise ValueError("destination did not resolve")
    return tuple(endpoints)


def open_pinned_public_socket(
    host: str,
    port: int,
    resolver: Resolver | None = None,
    socket_factory: SocketFactory | None = None,
) -> Any:
    """Connect to a checked numeric address without resolving the hostname again."""
    if port != 443:
        raise ValueError("only HTTPS on port 443 is allowed")
    endpoints = resolve_public_endpoints(host, port, resolver)
    create_socket = socket_factory or socket.socket
    last_error: OSError | None = None
    for family, socktype, protocol, sockaddr in endpoints:
        upstream = create_socket(family, socktype, protocol)
        try:
            upstream.settimeout(15)
            upstream.connect(sockaddr)
            upstream.settimeout(None)
            return upstream
        except OSError as exc:
            last_error = exc
            upstream.close()
    raise OSError("public destination connection failed") from last_error


def _connect_authority(authority: str) -> tuple[str, int]:
    parsed = urlsplit(f"//{authority}")
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid CONNECT authority") from exc
    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("invalid CONNECT authority")
    return host, 443 if port is None else port


class _ThreadingProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[socketserver.BaseRequestHandler],
        resolver: Resolver | None = None,
        socket_factory: SocketFactory | None = None,
    ) -> None:
        self.resolver = resolver
        self.socket_factory = socket_factory
        self.connect_requests = 0
        self.connect_authorities: list[tuple[str, int]] = []
        self._connect_lock = threading.Lock()
        super().__init__(address, handler)

    def record_connect_request(self, host: str, port: int) -> None:
        with self._connect_lock:
            self.connect_requests += 1
            self.connect_authorities.append((host, port))


class _PublicProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            self.request.settimeout(15)
            request = self.request.makefile("rb")
            request_line = request.readline(8193)
            if len(request_line) > 8192 or not request_line.endswith(b"\r\n"):
                self._reply(400, "Bad Request")
                return
            parts = request_line.decode("ascii", "replace").strip().split()
            if len(parts) != 3 or parts[0].upper() != "CONNECT":
                self._reply(403, "Forbidden")
                return
            proxy = self.server
            assert isinstance(proxy, _ThreadingProxyServer)
            while True:
                header = request.readline(8193)
                if len(header) > 8192:
                    self._reply(400, "Bad Request")
                    return
                if header in {b"\r\n", b"\n", b""}:
                    break
            host, port = _connect_authority(parts[1])
            proxy.record_connect_request(host, port)
            upstream = open_pinned_public_socket(
                host,
                port,
                resolver=proxy.resolver,
                socket_factory=proxy.socket_factory,
            )
        except ValueError:
            self._reply(403, "Forbidden")
            return
        except OSError:
            self._reply(502, "Bad Gateway")
            return

        try:
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.request.settimeout(None)
            self._relay(self.request, upstream)
        except OSError:
            pass
        finally:
            upstream.close()

    def _reply(self, code: int, reason: str) -> None:
        try:
            self.request.sendall(
                f"HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode("ascii")
            )
        except OSError:
            pass

    @staticmethod
    def _relay(client: Any, upstream: Any) -> None:
        peers = (client, upstream)
        while True:
            readable, _, _ = select.select(peers, (), ())
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                destination = upstream if source is client else client
                destination.sendall(data)

    def log_message(self, format_string: str, *args: object) -> None:
        # Do not place target hosts, paths, or request details in CI logs.
        return


class PublicEgressProxy:
    """Loopback-only fail-closed HTTP CONNECT proxy for public HTTPS pages."""

    def __init__(self, resolver: Resolver | None = None, socket_factory: SocketFactory | None = None) -> None:
        self._server = _ThreadingProxyServer(
            ("127.0.0.1", 0), _PublicProxyHandler, resolver=resolver, socket_factory=socket_factory
        )
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    @property
    def connect_requests(self) -> int:
        with self._server._connect_lock:
            return self._server.connect_requests

    @property
    def connect_authorities(self) -> tuple[tuple[str, int], ...]:
        with self._server._connect_lock:
            return tuple(self._server.connect_authorities)

    def __enter__(self) -> str:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.address

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
