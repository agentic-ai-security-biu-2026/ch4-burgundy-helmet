"""Egress proxy: the only route out of the script sandbox (enforces P4 at the network layer).

The sandbox container sits on an internal network with no default route, so a
script's only way to reach any host is this HTTP proxy (CONNECT for TLS,
absolute-URI requests for plain HTTP). For every connection the proxy asks the
PEP's decision endpoint about the pseudo-tool `net.connect`, so the decision
and its audit entry come from the same compiled controls as every other tool
call. If the PDP cannot be reached the connection is refused (fail closed).
"""
from __future__ import annotations

import base64
import binascii
import json
import select
import socket
import socketserver
import urllib.error
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_REASONS = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}
MAX_HEAD = 64 * 1024

Decider = Callable[[str | None, str, int], dict]


def pdp_client(pdp_url: str, token: str) -> Decider:
    """Ask the PEP's /pdp/decide endpoint; any failure is a deny."""
    def decide(session: str | None, host: str, port: int) -> dict:
        payload = {"session": session, "tool": "net.connect", "args": {"host": host, "port": port}, "agent": "sandbox"}
        req = urllib.request.Request(pdp_url.rstrip("/") + "/pdp/decide", data=json.dumps(payload).encode(),
                                     method="POST", headers={"Content-Type": "application/json",
                                                             "Authorization": f"Bearer {token}"})
        try:
            with _DIRECT.open(req, timeout=5) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return json.loads(e.read())
            except ValueError:
                return {"ok": False, "error": f"pdp answered HTTP {e.code}"}
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"pdp unreachable, failing closed: {e}"}
    return decide


class _Handler(socketserver.StreamRequestHandler):
    rbufsize = 0  # unbuffered, so no client bytes are stranded in a buffer before piping
    server: EgressProxy

    def handle(self) -> None:
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            line = self.rfile.readline(MAX_HEAD)
            if not line or len(head) > MAX_HEAD:
                return
            head += line
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ")
            if method == "CONNECT":
                host, _, port_s = target.rpartition(":")
                port, path = int(port_s), ""
            else:
                url = urlsplit(target)
                if url.scheme != "http" or not url.hostname:
                    raise ValueError("only absolute http:// URLs or CONNECT")
                host, port = url.hostname, url.port or 80
                path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        except ValueError as e:
            return self._reply(400, {"ok": False, "error": f"bad proxy request: {e}"})
        headers = [h for h in lines[1:] if h]
        verdict = self.server.decide(self._session(headers), host.lower().strip("[]"), port)
        if not verdict.get("ok"):
            return self._reply(403, verdict)
        try:
            upstream = socket.create_connection((self.server.resolve(host), port), timeout=10)
        except OSError as e:
            return self._reply(502, {"ok": False, "error": f"cannot reach {host}:{port}: {e}"})
        with upstream:
            if method == "CONNECT":
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                kept = [h for h in headers if not h.lower().startswith(("proxy-", "connection:"))]
                upstream.sendall("\r\n".join([f"{method} {path} {version}", *kept, "Connection: close", "", ""])
                                 .encode("latin-1"))
            self._pipe(upstream)

    @staticmethod
    def _session(headers: list[str]) -> str | None:
        for h in headers:
            name, _, value = h.partition(":")
            if name.strip().lower() == "proxy-authorization" and value.strip().lower().startswith("basic "):
                try:
                    return base64.b64decode(value.strip()[6:]).decode().partition(":")[0] or None
                except (binascii.Error, UnicodeDecodeError):
                    return None
        return None

    def _pipe(self, upstream: socket.socket) -> None:
        client = self.connection
        while True:
            ready, _, broken = select.select([client, upstream], [], [client, upstream], 60)
            if broken or not ready:
                return
            for src in ready:
                data = src.recv(65536)
                if not data:
                    return
                (upstream if src is client else client).sendall(data)

    def _reply(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj).encode()
        self.wfile.write(f"HTTP/1.1 {code} {_REASONS[code]}\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode() + raw)


class EgressProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], decide: Decider, resolve: Callable[[str], str] = lambda h: h):
        super().__init__(addr, _Handler)
        self.decide, self.resolve = decide, resolve
