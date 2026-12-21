"""Script sandbox runner (the backend of the `run_script` tool).

Runs agent-supplied Python in a fresh temp dir with a minimal environment whose
only network setting points at the egress proxy. Network isolation itself is
not done here: in compose.yaml this service sits on an internal network with
no route out, so ignoring the proxy settings gets a script nothing.
Only the PEP holds the token to call this service.
"""
from __future__ import annotations

import hmac
import json
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LIMIT = 8192


def run_code(code: str, session: str | None, proxy: str, timeout: float = 10) -> dict:
    proxy_url = f"http://{session}:x@{proxy}" if session else f"http://{proxy}"
    with tempfile.TemporaryDirectory() as tmp:
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": tmp, "NO_PROXY": "", "no_proxy": "",
               "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "http_proxy": proxy_url, "https_proxy": proxy_url}
        try:
            p = subprocess.run([sys.executable, "-I", "-c", code], cwd=tmp, env=env, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"exit": None, "error": f"timed out after {timeout}s"}
    return {"exit": p.returncode, "stdout": p.stdout[-LIMIT:], "stderr": p.stderr[-LIMIT:]}


def serve(token: str, proxy: str, host: str = "0.0.0.0", port: int = 8092) -> ThreadingHTTPServer:
    if not token:
        raise ValueError("SANDBOX_TOKEN must be set")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            ok = hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {token}".encode())
            if self.path != "/run" or not ok:
                code, out = (404, {"error": "not_found"}) if ok else (401, {"error": "unauthorized"})
            else:
                try:
                    body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                    code, out = 200, run_code(str(body["code"]), body.get("session"), proxy)
                except (ValueError, KeyError, TypeError):
                    code, out = 400, {"error": "expected JSON {\"code\": ..., \"session\": ...}"}
            raw = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return ThreadingHTTPServer((host, port), Handler)
