"""Policy enforcement point (PEP): the only door between agents and their tools.

Data plane (agent token):   POST /tools/call            {"session", "tool", "args"}
Egress proxy (proxy token): POST /pdp/decide            {"session", "tool", "args"}
Control plane (admin token, i.e. the hospital IdP / on-call staff, never the agent):
    POST /admin/sessions                   {"agent"}                       -> {"session"}
    POST /admin/sessions/<id>/step-up      {"role", "user"[, "tool", "args"]}  (with tool+args: bound to that call)
    POST /admin/sessions/<id>/flags        {"flag", "by", "reason", "ttl_s"} or {"flag", "by", "revoke": true}
    POST /admin/sessions/<id>/approvals    {"tool", "args", "by"}
    POST /admin/sessions/<id>/end
GET /healthz shows which compiled artifact is loaded.

Allowed calls are forwarded with credentials the agent never sees: ordinary
tools to the lab MCP gateway stub, `exec` tools to the sandbox runner. Every
decision and every control-plane change is written to the audit log first.
The PEP also remembers which data labels each session has read (for P1.2),
and marks single-use grants (bound step-ups, approvals) as used.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import AuditLog
from .pdp import Decision, Session, args_digest, decide, labels_read

MAX_BODY = 1 << 20
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never use ambient proxies


class Gateway:
    def __init__(self, artifact: dict, artifact_sha: str, audit: AuditLog, *, agent_token: str,
                 admin_token: str, proxy_token: str, upstream: str = "", upstream_token: str = "",
                 sandbox: str = "", sandbox_token: str = "", clock=time.time, clock_label: str = "system"):
        tokens = [agent_token, admin_token, proxy_token]
        if not all(tokens) or len(set(tokens)) != len(tokens):
            raise ValueError("agent, admin and proxy tokens must be set and distinct")
        self.artifact, self.sha, self.audit = artifact, artifact_sha, audit
        self.tokens = {"agent": agent_token, "admin": admin_token, "proxy": proxy_token}
        self.upstream, self.upstream_token = upstream.rstrip("/"), upstream_token
        self.sandbox, self.sandbox_token = sandbox.rstrip("/"), sandbox_token
        self.clock, self.clock_label = clock, clock_label
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()

    # ---- control plane
    def _session(self, sid: str) -> Session:
        if sid not in self.sessions:
            raise KeyError(sid)
        return self.sessions[sid]

    def create_session(self, agent: str) -> Session:
        with self.lock:
            s = Session(id=secrets.token_urlsafe(16), agent=agent, created=self.clock())
            self.sessions[s.id] = s
        self.audit.append({"event": "session.create", "session": s.id, "agent": agent})
        return s

    def step_up(self, sid: str, role: str, user: str, tool: str | None = None, args: dict | None = None) -> None:
        """Record a completed step-up; with `tool` and `args` it is bound to that exact call, once."""
        record = {"role": role, "user": user, "at": self.clock()}
        event = {"event": "session.step_up", "session": sid, "role": role, "user": user}
        if tool is not None:
            record.update(tool=tool, args_sha256=args_digest(args or {}), used=False)
            event.update(tool=tool, args=args or {}, args_sha256=record["args_sha256"])
        with self.lock:
            self._session(sid).step_ups.append(record)
        self.audit.append(event)

    def set_flag(self, sid: str, flag: str, by: str, reason: str, ttl_s: float | None = None) -> None:
        now = self.clock()
        with self.lock:
            self._session(sid).flags[flag] = {"by": by, "reason": reason, "at": now,
                                              "expires": now + ttl_s if ttl_s is not None else None}
        self.audit.append({"event": "session.flag", "session": sid, "flag": flag, "by": by,
                           "reason": reason, "ttl_s": ttl_s})

    def revoke_flag(self, sid: str, flag: str, by: str, reason: str = "") -> None:
        with self.lock:
            self._session(sid).flags.pop(flag, None)
        self.audit.append({"event": "session.flag_revoke", "session": sid, "flag": flag, "by": by, "reason": reason})

    def approve(self, sid: str, tool: str, args: dict, by: str) -> None:
        digest = args_digest(args)
        with self.lock:
            self._session(sid).approvals.append({"tool": tool, "args_sha256": digest, "by": by,
                                                 "at": self.clock(), "used": False})
        self.audit.append({"event": "session.approval", "session": sid, "tool": tool,
                           "args_sha256": digest, "by": by})

    def end_session(self, sid: str) -> None:
        with self.lock:
            self.sessions.pop(sid, None)
        self.audit.append({"event": "session.end", "session": sid})

    # ---- data plane
    def evaluate(self, sid: str | None, tool: str, args: object, *, via_proxy: bool,
                 agent: str = "") -> tuple[Decision, dict]:
        spec = self.artifact["tools"].get(tool, {})
        with self.lock:
            session = self.sessions.get(sid) if sid else None
            if via_proxy != (spec.get("via") == "egress-proxy"):
                d = Decision(False, [{"control": "DEFAULT",
                                      "reason": f"tool {tool!r} is not callable on this endpoint"}])
            elif session is None and not via_proxy:
                d = Decision(False, [{"control": "SESSION", "reason": "unknown or ended session"}])
            else:
                now = self.clock()
                d = decide(self.artifact, tool, args, session, now, agent=agent)
                if d.allow:
                    for grant in d.consume:
                        grant["used"] = True  # bound step-ups and approvals are single-use
                    if session is not None:
                        for label in sorted(labels_read(self.artifact, tool, args)):
                            session.reads.setdefault(label, {"at": now, "via": tool})
        entry = self.audit.append({
            "event": "tool.call", "via": "egress-proxy" if via_proxy else "agent",
            "session": sid, "agent": session.agent if session else agent, "tool": tool, "args": args,
            "decision": "allow" if d.allow else "deny",
            "denied_by": [{"control": x["control"], "reason": x["reason"]} for x in d.denials],
            "exceptions": d.exceptions, "controls_sha256": self.sha, "clock": self.clock_label,
        })
        body = {"ok": d.allow, "decision": "allow" if d.allow else "deny", "audit_seq": entry["seq"]}
        if d.denials:
            body["denied_by"] = d.denials
        if d.exceptions:
            body["exceptions"] = d.exceptions
        return d, body

    def call_tool(self, sid: str, tool: str, args: object) -> tuple[int, dict]:
        d, body = self.evaluate(sid, tool, args, via_proxy=False)
        if not d.allow:
            return 403, body
        body["result"] = self._forward(sid, tool, args)
        return 200, body

    def _forward(self, sid: str, tool: str, args: dict) -> dict:
        spec = self.artifact["tools"][tool]
        if spec.get("kind") == "exec":
            base, token, path = self.sandbox, self.sandbox_token, "/run"
            payload = {"session": sid, "code": str(args.get(spec.get("code_arg", "code"), ""))}
        else:
            base, token, path = self.upstream, self.upstream_token, "/tools/call"
            payload = {"tool": tool, "args": args}
        if not base:
            return {"note": "no backend configured; decision only"}
        req = urllib.request.Request(base + path, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            with _DIRECT.open(req, timeout=30) as resp:
                return {"status": resp.status, "body": json.loads(resp.read() or b"{}")}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "body": json.loads(e.read() or b"{}")}
        except (OSError, ValueError) as e:
            return {"status": 502, "error": f"backend unreachable: {e}"}


_ADMIN = re.compile(r"/admin/sessions/(?P<sid>[\w-]+)/(?P<op>step-up|flags|approvals|end)")
_REQUIRED = {"step-up": ("role", "user"), "flags": ("flag", "by"), "approvals": ("tool", "by"), "end": ()}


class _Handler(BaseHTTPRequestHandler):
    server_version = "policyc-pep/1"
    gw: Gateway

    def log_message(self, *args) -> None:  # the audit log is the log
        return

    def _send(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authorized(self, role: str) -> bool:
        presented = self.headers.get("Authorization", "")
        if hmac.compare_digest(presented.encode(), f"Bearer {self.gw.tokens[role]}".encode()):
            return True
        self.gw.audit.append({"event": "auth.reject", "path": self.path, "needed": role})
        self._send(401, {"ok": False, "error": "unauthorized"})
        return False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            a = self.gw.artifact
            return self._send(200, {"ok": True, "controls_sha256": self.gw.sha, "source": a["source"],
                                    "controls": [c["id"] for c in a["controls"]], "clock": self.gw.clock_label})
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= MAX_BODY:
                return self._send(413, {"error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "bad_json"})
        gw = self.gw
        if self.path == "/tools/call":
            if self._authorized("agent"):
                self._send(*gw.call_tool(str(body.get("session", "")), str(body.get("tool", "")), body.get("args", {})))
        elif self.path == "/pdp/decide":
            if self._authorized("proxy"):
                d, out = gw.evaluate(body.get("session") or None, str(body.get("tool", "")), body.get("args", {}),
                                     via_proxy=True, agent=str(body.get("agent", "sandbox")))
                self._send(200 if d.allow else 403, out)
        elif self.path == "/admin/sessions":
            if self._authorized("admin"):
                if not body.get("agent"):
                    return self._send(400, {"error": "missing ['agent']"})
                s = gw.create_session(str(body["agent"]))
                self._send(200, {"ok": True, "session": s.id, "agent": s.agent})
        elif m := _ADMIN.fullmatch(self.path):
            if self._authorized("admin"):
                self._admin(m["sid"], m["op"], body)
        else:
            self._send(404, {"error": "not_found"})

    def _admin(self, sid: str, op: str, body: dict) -> None:
        gw = self.gw
        missing = [k for k in _REQUIRED[op] if not body.get(k)]
        if missing:
            return self._send(400, {"error": f"missing {missing}"})
        if sid not in gw.sessions:
            return self._send(404, {"error": "unknown session"})
        if op == "step-up":
            bound = "tool" in body or "args" in body
            if bound and not (body.get("tool") and isinstance(body.get("args"), dict)):
                return self._send(400, {"error": "a bound step-up needs 'tool' and an 'args' object"})
            gw.step_up(sid, str(body["role"]), str(body["user"]),
                       str(body["tool"]) if bound else None, body["args"] if bound else None)
        elif op == "flags" and body.get("revoke") is True:
            gw.revoke_flag(sid, str(body["flag"]), str(body["by"]), str(body.get("reason", "")))
        elif op == "flags":
            try:
                ttl = float(body["ttl_s"]) if body.get("ttl_s") is not None else None
            except (TypeError, ValueError):
                return self._send(400, {"error": "ttl_s must be a number of seconds"})
            if ttl is not None and ttl <= 0:
                return self._send(400, {"error": "ttl_s must be positive (use revoke to close a flag)"})
            gw.set_flag(sid, str(body["flag"]), str(body["by"]), str(body.get("reason", "")), ttl)
        elif op == "approvals":
            if not isinstance(body.get("args", {}), dict):
                return self._send(400, {"error": "'args' must be an object"})
            gw.approve(sid, str(body["tool"]), body.get("args", {}), str(body["by"]))
        else:
            gw.end_session(sid)
        self._send(200, {"ok": True})


def serve(gw: Gateway, host: str = "0.0.0.0", port: int = 8091) -> ThreadingHTTPServer:
    handler = type("Handler", (_Handler,), {"gw": gw})
    return ThreadingHTTPServer((host, port), handler)
