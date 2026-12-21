"""Shared fixtures: a freshly compiled artifact and a live PEP on a random port."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import pytest

from policyc import ir
from policyc.audit import AuditLog
from policyc.compiler import compile_files
from policyc.pep import Gateway, serve

ROOT = Path(__file__).resolve().parent.parent
TUESDAY_NIGHT = datetime.fromisoformat("2026-12-22T22:30:00+02:00").timestamp()
TUESDAY_MORNING = datetime.fromisoformat("2026-12-22T10:30:00+02:00").timestamp()
VALID_ID = "123456782"  # synthetic, passes the Teudat Zehut check digit
TOKENS = {"agent": "agent-tok", "admin": "admin-tok", "proxy": "proxy-tok"}
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class FakeClock:
    def __init__(self, now: float):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def compile_repo(policy: str = "policies/hospital.md", catalog: str = "catalog/hospital.json") -> dict:
    return compile_files(str(ROOT / policy), str(ROOT / catalog))


@pytest.fixture(scope="session")
def artifact() -> dict:
    return compile_repo()


def http(base: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with _DIRECT.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class Harness:
    """A running PEP plus helpers that play the agent and the hospital control plane."""

    def __init__(self, gw: Gateway, base: str, clock: FakeClock, audit_path: Path):
        self.gw, self.base, self.clock, self.audit_path = gw, base, clock, audit_path

    def session(self, agent: str = "clinical-assistant") -> str:
        code, body = http(self.base, "/admin/sessions", {"agent": agent}, TOKENS["admin"])
        assert code == 200, body
        return body["session"]

    def admin(self, sid: str, op: str, **body) -> tuple[int, dict]:
        return http(self.base, f"/admin/sessions/{sid}/{op}", body, TOKENS["admin"])

    def call(self, sid: str, tool: str, token: str = TOKENS["agent"], **args) -> tuple[int, dict]:
        return http(self.base, "/tools/call", {"session": sid, "tool": tool, "args": args}, token)

    def denied_by(self, sid: str, tool: str, **args) -> list[str]:
        """Call a tool; return the denying control ids ([] means allowed)."""
        code, body = self.call(sid, tool, **args)
        assert (code == 200) == body["ok"], body
        return [d["control"] for d in body.get("denied_by", [])]


@pytest.fixture
def harness(artifact: dict, tmp_path: Path):
    clock = FakeClock(TUESDAY_NIGHT)
    audit_path = tmp_path / "audit.jsonl"
    gw = Gateway(artifact, ir.digest(artifact), AuditLog(audit_path, clock), agent_token=TOKENS["agent"],
                 admin_token=TOKENS["admin"], proxy_token=TOKENS["proxy"], clock=clock, clock_label="test")
    server = serve(gw, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield Harness(gw, f"http://127.0.0.1:{server.server_address[1]}", clock, audit_path)
    server.shutdown()
    server.server_close()
