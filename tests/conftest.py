"""Shared fixtures (a freshly compiled artifact, a live PEP on a random port) and the evidence recorder.

`pytest --evidence=FILE` writes every test's outcome together with what it proves
(`@pytest.mark.proves(<control>, <kind>)`) to FILE; `policyc evidence` turns that
into EVIDENCE.md, the clause -> control -> proof matrix.
"""
from __future__ import annotations

import inspect
import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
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
EVIDENCE_KINDS = ("translation", "deny", "allow", "gap", "other")


# --- evidence recorder ------------------------------------------------------------

def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--evidence", metavar="FILE", help="write test outcomes and their proves() marks as JSON")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "proves(control, kind): evidence that a control is translated "
                                       "(translation), blocks a violation (deny), lets a legitimate call through "
                                       "(allow), or has a pinned residual gap (gap)")
    config._evidence = {}  # nodeid -> record


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        for mark in item.iter_markers("proves"):
            control, kind = mark.args
            assert kind in EVIDENCE_KINDS, f"{item.nodeid}: unknown evidence kind {kind!r}"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    report = (yield).get_result()
    if not item.config.getoption("--evidence"):
        return
    rec = item.config._evidence.get(item.nodeid)
    if rec is None:
        func = getattr(item, "function", None)
        xfail = item.get_closest_marker("xfail")
        rec = item.config._evidence[item.nodeid] = {
            "id": item.nodeid, "file": item.location[0], "line": (item.location[1] or 0) + 1,
            "doc": ((inspect.getdoc(func) if func else "") or "").split("\n", 1)[0], "outcome": "passed",
            "proves": [list(m.args) for m in item.iter_markers("proves")],
            "xfail_reason": xfail.kwargs.get("reason") if xfail else None,
        }
    if hasattr(report, "wasxfail"):
        rec["outcome"] = "xfailed" if report.skipped else "xpassed"
    elif report.failed:
        rec["outcome"] = "failed"  # includes a strict xfail that unexpectedly passed
    elif report.skipped:
        rec["outcome"] = "skipped"


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    path = session.config.getoption("--evidence")
    if not path:
        return
    tests = list(session.config._evidence.values())
    summary: dict[str, int] = {}
    for t in tests:
        summary[t["outcome"]] = summary.get(t["outcome"], 0) + 1
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "tests": tests}, indent=1) + "\n", encoding="utf-8")


# --- fixtures -------------------------------------------------------------------------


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


def wait_for(condition: Callable[[], object]) -> None:
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "nothing happened for 5 seconds"
        time.sleep(0.01)


class Harness:
    """A running PEP plus helpers that play the agent and the hospital control plane."""

    def __init__(self, gw: Gateway, server, clock: FakeClock, audit_path: Path):
        self.gw, self.server, self.clock, self.audit_path = gw, server, clock, audit_path
        self.base = f"http://127.0.0.1:{server.server_address[1]}"

    def session(self, agent: str = "clinical-assistant") -> str:
        code, body = http(self.base, "/admin/sessions", {"agent": agent}, TOKENS["admin"])
        assert code == 200, body
        return body["session"]

    def admin(self, sid: str, op: str, **body) -> tuple[int, dict]:
        return http(self.base, f"/admin/sessions/{sid}/{op}", body, TOKENS["admin"])

    def wipe_memory(self, agent: str, **body) -> tuple[int, dict]:
        return http(self.base, f"/admin/agents/{agent}/memory-wipe", body, TOKENS["admin"])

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
    yield Harness(gw, server, clock, audit_path)
    server.shutdown()
    server.server_close()
