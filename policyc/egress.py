"""Egress proxy: the only route out of the script sandbox (enforces P1 to P4 at the network layer).

The sandbox container sits on an internal network with no default route, so a
script's only way to reach any host is this HTTP proxy (CONNECT for TLS,
absolute-URI requests for plain HTTP). For every connection the proxy asks the
PEP's decision endpoint about the pseudo-tool `net.connect` (host, port, method
and path), so the decision and its audit entry come from the same compiled
controls as every other tool call. The proxy password in a script's environment
is a key that the PEP made for that one run; the proxy passes it on, and the PEP
refuses a connection that does not hold the key of the script that is running.
If the PEP cannot be reached the connection is refused as well (fail closed).
"""
from __future__ import annotations

import base64
import json
import re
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

# Strict on purpose: the server behind us must read the request exactly as we did.
_REQUEST_LINE = re.compile(r"([A-Z]+) ([!-~]+) (HTTP/1\.[01])")
_HEADER = re.compile(r"[\w!#$%&'*+.^`|~-]+:[\t -~\x80-\xff]*", re.ASCII)
_CREDENTIALS = re.compile(rb"\r\nproxy-authorization:[ \t]*basic[ \t]+([\w+/=]+)[ \t]*\r\n", re.I)
# Not passed on: what is meant for the proxy, and what could turn the request into another one than was decided on.
_DROPPED = ("host:", "connection:", "proxy-", "upgrade:", "x-http-method", "x-method-override:")

Decider = Callable[[dict, str], dict]  # (arguments of net.connect, key of the script) -> verdict


def pdp_client(pdp_url: str, token: str) -> Decider:
    """Ask the PEP's /pdp/decide endpoint; any failure is a deny."""
    def decide(args: dict, key: str) -> dict:
        payload = {"tool": "net.connect", "args": args, "key": key}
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


def parse_request(head: bytes) -> tuple[dict, bytes | None]:
    """What a proxy request asks for, as the arguments of `net.connect`, and the request to forward (none for CONNECT).

    The Host header is rewritten to the host the PEP decides on (RFC 9112, 3.2.2).
    """
    lines = head.decode("latin-1").split("\r\n")[:-2]
    m = _REQUEST_LINE.fullmatch(lines[0])
    if not m or not all(_HEADER.fullmatch(h) for h in lines[1:]):
        raise ValueError("malformed request line or header")
    method, target, version = m.groups()
    if method == "CONNECT":
        host, _, port = target.rpartition(":")
        return {"host": host.lower().strip("[]"), "port": int(port), "method": method, "path": ""}, None
    url = urlsplit(target)
    if url.scheme != "http" or not url.hostname:
        raise ValueError("only CONNECT or absolute http:// URLs")
    host, port = url.hostname, url.port or 80
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    kept = [h for h in lines[1:] if not h.lower().startswith(_DROPPED)]
    request = [f"{method} {path} {version}", f"Host: {host}" + (f":{port}" if port != 80 else ""), *kept,
               "Connection: close", "", ""]
    return ({"host": host, "port": port, "method": method, "path": path}, "\r\n".join(request).encode("latin-1"))


def script_key(head: bytes) -> str:
    """The password in the proxy credentials of a request; empty if there is none."""
    m = _CREDENTIALS.search(head)
    try:
        return base64.b64decode(m[1]).decode().partition(":")[2] if m else ""
    except ValueError:
        return ""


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
        try:
            args, request = parse_request(head)
        except ValueError as e:
            return self._reply(400, {"ok": False, "error": f"bad proxy request: {e}"})
        verdict = self.server.decide(args, script_key(head))
        if not verdict.get("ok"):
            return self._reply(403, verdict)
        host, port = args["host"], args["port"]
        try:
            upstream = socket.create_connection((self.server.resolve(host), port), timeout=10)
        except OSError as e:
            return self._reply(502, {"ok": False, "error": f"cannot reach {host}:{port}: {e}"})
        with upstream:
            if request is None:
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                upstream.sendall(request)
            self._pipe(upstream, answer_only=args["method"] in ("GET", "HEAD"))

    def _pipe(self, upstream: socket.socket, answer_only: bool) -> None:
        """Pass on what both sides send. After a GET or HEAD the script has nothing more to say: the rest could be
        a second request, which nobody decided on."""
        client = self.connection
        while True:
            ready, _, broken = select.select([client, upstream], [], [client, upstream], 60)
            if broken or not ready:
                return
            for src in ready:
                data = src.recv(65536)
                if not data or (answer_only and src is client):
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
