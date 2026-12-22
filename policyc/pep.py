"""Policy enforcement point (PEP): the only door between agents and their tools.

Data plane (agent token):   POST /tools/call            {"session", "tool", "args"}
Egress proxy (proxy token): POST /pdp/decide            {"tool": "net.connect", "args", "key"}
Control plane (admin token, i.e. the hospital IdP / on-call staff, never the agent):
    POST /admin/sessions                   {"agent"}                       -> {"session"}
    POST /admin/sessions/<id>/step-up      {"role", "user"[, "tool", "args"]}  (with tool+args: bound to that call)
    POST /admin/sessions/<id>/flags        {"flag", "by", "reason", "ttl_s"} or {"flag", "by", "revoke": true}
    POST /admin/sessions/<id>/approvals    {"tool", "args", "by"}
    POST /admin/sessions/<id>/end
    POST /admin/agents/<name>/memory-wipe  {"by", "reason"}    (staff wiped the agent's memory; ends its sessions)
GET /healthz shows which compiled artifact is loaded.

Allowed calls are forwarded with credentials the agent never sees: ordinary
tools to the lab MCP gateway stub, `exec` tools to the sandbox runner. Every
decision and every control-plane change is written to the audit log first.

The PEP also keeps the state the policies need: single-use grants are marked
used, and what each agent has seen (P1.2) is remembered across its sessions
and rebuilt from the audit log after a restart. Scripts run one at a time, each
with its own key for the egress proxy, so every connection out of the sandbox
belongs to the session whose script is running: one without that key, such as a
connection that an earlier script left in a queue, is refused. A script shares a
network with the PEP, so it can call the endpoints above, but it gets 401 even
with the right token: requests from the sandbox's address are never authorized.
"""
from __future__ import annotations

import contextlib
import hmac
import json
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .audit import RECEIPT, AuditLog, entries
from .detectors import redact
from .pdp import Decision, Session, args_digest, decide, exposes

MAX_BODY = 1 << 16
MAX_NAME = 64  # session ids and tool names are shorter
MAX_NESTING = 64
MAX_VALUES = 256
MAX_OPEN = 64  # connections one address may hold, so that nobody can take the ones staff need
MAX_FLAG_S = 12 * 3600  # break-glass closes by itself, at the latest after a night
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
        self.script_host = urlsplit(sandbox).hostname
        self.script_addresses: list[str] = []
        with contextlib.suppress(OSError):  # it is not up yet, so no script is running
            self._find_scripts()
        self.clock, self.clock_label = clock, clock_label
        self.sessions: dict[str, Session] = {}
        self.seen: dict[str, dict[str, dict]] = {}  # agent -> data label -> when and how it was first seen
        self.lock = threading.Lock()
        # One long message of a session is scanned at a time, so that its flood slows only the session itself.
        # Its scripts do not wait for its messages: the one whose turn it is would keep everyone else's waiting.
        self.scanning: defaultdict[tuple, threading.Lock] = defaultdict(threading.Lock)  # (session, is a script)
        self.script_lock = threading.Lock()  # one script runs at a time, and one of every session waits in line
        self.in_line: defaultdict[str, threading.Lock] = defaultdict(threading.Lock)  # session -> its place in line
        self.running: tuple[str, str] | None = None  # key and session of the running script
        for e in entries(audit.path) if audit.path.exists() else []:
            self._record_seen(e.get("exposes", {}), e.get("tool", ""), e["ts"])
            if e["event"] == "agent.memory_wipe":
                self.seen.pop(e["agent"], None)

    # ---- control plane
    def _session(self, sid: str) -> Session:
        if sid not in self.sessions:
            raise KeyError(sid)
        return self.sessions[sid]

    def create_session(self, agent: str) -> Session:
        with self.lock:  # here and below: logged first, so a change that cannot be logged does not happen
            s = Session(id=secrets.token_urlsafe(16), agent=agent, created=self.clock(),
                        seen=self.seen.setdefault(agent, {}))
            self.audit.append({"event": "session.create", "session": s.id, "agent": agent})
            self.sessions[s.id] = s
        return s

    def step_up(self, sid: str, role: str, user: str, tool: str | None = None, args: dict | None = None) -> None:
        """Record a completed step-up; with `tool` and `args` it is bound to that exact call, once."""
        record: dict = {"role": role, "user": user, "at": self.clock()}
        event: dict = {"event": "session.step_up", "session": sid, "role": role, "user": user}
        if tool is not None:
            record.update(tool=tool, args_sha256=args_digest(args or {}), used=False)
            event.update(tool=tool, args=args or {})  # not the digest: trying all IDs would find the one in it
        with self.lock:
            session = self._session(sid)
            self.audit.append(event)
            session.step_ups.append(record)

    def set_flag(self, sid: str, flag: str, by: str, reason: str, ttl_s: float) -> None:
        with self.lock:
            session, now = self._session(sid), self.clock()
            self.audit.append({"event": "session.flag", "session": sid, "flag": flag, "by": by,
                               "reason": reason, "ttl_s": ttl_s})
            session.flags[flag] = {"by": by, "reason": reason, "at": now, "expires": now + ttl_s}

    def revoke_flag(self, sid: str, flag: str, by: str, reason: str = "") -> None:
        with self.lock:
            session = self._session(sid)
            self.audit.append({"event": "session.flag_revoke", "session": sid, "flag": flag, "by": by,
                               "reason": reason})
            session.flags.pop(flag, None)

    def approve(self, sid: str, tool: str, args: dict, by: str) -> None:
        with self.lock:
            session = self._session(sid)
            self.audit.append({"event": "session.approval", "session": sid, "tool": tool, "args": args, "by": by})
            session.approvals.append({"tool": tool, "args_sha256": args_digest(args), "by": by,
                                      "at": self.clock(), "used": False})

    def end_session(self, sid: str) -> None:
        with self.lock:
            self.audit.append({"event": "session.end", "session": sid})
            self.sessions.pop(sid, None)

    def wipe_memory(self, agent: str, by: str, reason: str = "") -> int:
        """Staff wiped the agent's memory: forget what it has seen and end its sessions (their context is memory)."""
        with self.lock:
            ended = [sid for sid, s in self.sessions.items() if s.agent == agent]
            self.audit.append({"event": "agent.memory_wipe", "agent": agent, "by": by, "reason": reason,
                               "sessions_ended": ended})
            for sid in ended:
                del self.sessions[sid]
            self.seen.pop(agent, None)
        return len(ended)

    def _record_seen(self, exposed: dict[str, list[str]], via: str, at: float) -> None:
        for agent, labels in exposed.items():
            for label in labels:
                self.seen.setdefault(agent, {}).setdefault(label, {"at": at, "via": via})

    def _find_scripts(self) -> None:
        """Look up the sandbox's address, which its scripts share. Once per script, as a restart may change it, and not
        at every request: staff must not have to wait for a slow name server."""
        if self.script_host:
            self.script_addresses = socket.gethostbyname_ex(self.script_host)[2]

    def from_script(self, address: str) -> bool:
        """No token makes a script staff, an agent or the proxy."""
        return address in self.script_addresses

    def script_session(self, key: object) -> str | None:
        """The session a connection out of the sandbox belongs to; None unless it holds the running script's key."""
        running = self.running
        return running[1] if running and hmac.compare_digest(running[0].encode(), str(key).encode()) else None

    # ---- data plane
    def evaluate(self, sid: str | None, tool: str, args: Any, *, via_proxy: bool) -> tuple[Decision, dict]:
        spec = self.artifact["tools"].get(tool, {})
        with self.scanning[sid if sid in self.sessions else None, spec.get("kind") == "exec"]:
            redact(args)  # fills the detectors' cache: nothing long is scanned while the lock is held
        with self.lock:
            session = self.sessions.get(sid) if sid else None
            exposed: dict[str, list[str]] = {}
            if via_proxy != (spec.get("via") == "egress-proxy"):
                d = Decision(False, [{"control": "DEFAULT",
                                      "reason": f"tool {tool!r} is not callable on this endpoint"}])
            elif session is None:
                d = Decision(False, [{"control": "SESSION", "reason": "not from the running script of a live session"
                                      if via_proxy else "unknown or ended session"}])
            elif session.scripts_off and spec.get("kind") == "exec":
                d = Decision(False, [{"control": "SANDBOX", "reason": "a script of this session took the sandbox "
                                                                       "down"}])
            else:
                now = self.clock()
                d = decide(self.artifact, tool, args, session, now)
                if d.allow:
                    for grant in d.consume:
                        grant["used"] = True  # bound step-ups and approvals are single-use
                    exposed = exposes(self.artifact, tool, args, session)
                    self._record_seen(exposed, tool, now)
            entry = self.audit.append({
                "event": "tool.call", "via": "egress-proxy" if via_proxy else "agent",
                "session": sid, "agent": session.agent if session else "", "tool": tool, "args": args,
                "decision": "allow" if d.allow else "deny",
                "denied_by": [{"control": x["control"], "reason": x["reason"]} for x in d.denials],
                "exceptions": d.exceptions, **({"exposes": exposed} if exposed else {}),
                "controls_sha256": self.sha, "clock": self.clock_label,
            })
        # not the entry's number: that would tell one agent how many calls another has made, which is a channel
        body = {"ok": d.allow, "decision": "allow" if d.allow else "deny", "receipt": entry["hash"][:RECEIPT]}
        if d.denials:
            body["denied_by"] = d.denials
        if d.exceptions:
            body["exceptions"] = d.exceptions
        return d, body

    def call_tool(self, sid: str, tool: str, args: Any) -> tuple[int, dict]:
        if self.artifact["tools"].get(tool, {}).get("kind") != "exec" or sid not in self.sessions:
            return self._call(sid, tool, args)
        with self.in_line[sid], self.script_lock:  # decided when its turn comes: break-glass may be closed by then
            return self._call(sid, tool, args)

    def _call(self, sid: str, tool: str, args: Any) -> tuple[int, dict]:
        d, body = self.evaluate(sid, tool, args, via_proxy=False)
        if not d.allow:
            return 403, body
        body["result"] = self._forward(sid, tool, args)
        if sid not in self.sessions:  # ended, perhaps by a memory wipe: the agent must not learn anything after that
            self.audit.append({"event": "result.withheld", "session": sid, "tool": tool})
            return 403, {"ok": False, "error": "the session ended while the call was running"}
        return 200, body

    def _forward(self, sid: str, tool: str, args: dict) -> dict:
        spec = self.artifact["tools"][tool]
        if spec["kind"] != "exec":
            # An order that the agent chose could carry a message: recipients are sorted here, fields in _post.
            if isinstance(to := args.get(spec.get("recipient_arg", "")), list):
                args = args | {spec["recipient_arg"]: sorted(to)}
            return self._post(self.upstream, self.upstream_token, "/tools/call", {"tool": tool, "args": args})
        key = secrets.token_hex(16)
        self.running = key, sid
        try:
            self._find_scripts()
            code = str(args.get(spec["code_arg"], ""))
            result = self._post(self.sandbox, self.sandbox_token, "/run", {"code": code, "key": key})
        except OSError as e:  # its name does not resolve: it is restarting
            result = {"status": 503, "error": f"backend unreachable: {e}"}
        finally:
            self.running = None
        if result.get("status") == 502 and (session := self.sessions.get(sid)):
            # No second try: the sandbox takes longer to restart every time, and the other agents wait for it.
            self.audit.append({"event": "sandbox.down", "session": sid, "error": result.get("error", "")})
            session.scripts_off = True
        return result

    @staticmethod
    def _post(base: str, token: str, path: str, payload: dict) -> dict:
        if not base:
            return {"note": "no backend configured; decision only"}
        req = urllib.request.Request(base + path, data=json.dumps(payload, sort_keys=True).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            try:
                answer = _DIRECT.open(req, timeout=30)
            except urllib.error.HTTPError as e:  # an answer, too
                answer = e
            with answer:
                return {"status": answer.status, "body": json.loads(answer.read() or b"{}")}
        except urllib.error.URLError as e:
            return {"status": 503, "error": f"backend unreachable: {e.reason}"}
        except (OSError, ValueError, HTTPException) as e:  # it took the request, and then hung up or sent no JSON
            return {"status": 502, "error": f"backend failed: {e}"}


_ADMIN = re.compile(r"/admin/sessions/(?P<sid>[\w-]+)/(?P<op>step-up|flags|approvals|end)")
_WIPE = re.compile(r"/admin/agents/(?P<agent>[\w-]+)/memory-wipe")
_REQUIRED = {"step-up": ("role", "user"), "flags": ("flag", "by"), "approvals": ("tool", "by"), "end": ()}


def _loggable(obj: object) -> bool:
    """Whether the audit log can hold a request body: valid Unicode, real numbers, not too deep or too many values."""
    try:
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, RecursionError):
        return False
    level, values = [obj], 0
    for _ in range(MAX_NESTING):
        level = [v for x in level for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ())]
        values += len(level)
    return not level and values <= MAX_VALUES


class _Handler(BaseHTTPRequestHandler):
    server_version = "policyc-pep/1"
    timeout = 10  # seconds a client may stay silent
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
        if not hmac.compare_digest(presented.encode(), f"Bearer {self.gw.tokens[role]}".encode()):
            reason = f"not the {role} token"
        elif self.gw.from_script(self.client_address[0]):
            reason = f"a script sent the {role} token"
        else:
            return True
        self.gw.audit.append({"event": "auth.reject", "path": self.path[:200], "reason": reason})
        self._send(401, {"ok": False, "error": "unauthorized"})
        return False

    def _reject(self, code: int, error: str) -> None:
        self.gw.audit.append({"event": "request.reject", "path": self.path[:200], "reason": error})
        self._send(code, {"ok": False, "error": error})

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            a = self.gw.artifact
            return self._send(200, {"ok": True, "controls_sha256": self.gw.sha, "source": a["source"],
                                    "controls": [c["id"] for c in a["controls"]], "clock": self.gw.clock_label})
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._answer()
        except OSError:  # the client is gone, or the log cannot be written: nobody to tell
            raise
        except Exception as e:  # not even a bug of ours may let a call go by without an answer and an entry
            self._reject(500, f"internal error ({type(e).__name__})")
            raise

    def _answer(self) -> None:
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= MAX_BODY:
                return self._reject(413, "body too large")
            body = json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, RecursionError):
            return self._reject(400, "bad_json")
        if not isinstance(body, dict) or not _loggable(body):
            return self._reject(400, "bad_json")
        gw = self.gw
        if self.path == "/tools/call":
            if self._authorized("agent"):
                sid, tool = (str(body.get(name, ""))[:MAX_NAME] for name in ("session", "tool"))
                self._send(*gw.call_tool(sid, tool, body.get("args", {})))
        elif self.path == "/pdp/decide":
            if self._authorized("proxy"):
                d, out = gw.evaluate(gw.script_session(body.get("key")), str(body.get("tool", "")),
                                     body.get("args", {}), via_proxy=True)
                self._send(200 if d.allow else 403, out)
        elif self.path == "/admin/sessions":
            if self._authorized("admin"):
                if not body.get("agent"):
                    return self._send(400, {"error": "missing ['agent']"})
                s = gw.create_session(str(body["agent"]))
                self._send(200, {"ok": True, "session": s.id, "agent": s.agent})
        elif m := _WIPE.fullmatch(self.path):
            if self._authorized("admin"):
                if not body.get("by"):
                    return self._send(400, {"error": "missing ['by']"})
                ended = gw.wipe_memory(m["agent"], str(body["by"]), str(body.get("reason", "")))
                self._send(200, {"ok": True, "sessions_ended": ended})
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
            ttl = body.get("ttl_s")
            if not (body.get("reason") and isinstance(ttl, (int, float)) and ttl is not True and 0 < ttl <= MAX_FLAG_S):
                return self._send(400, {"error": f"a flag needs a 'reason' and a 'ttl_s' up to {MAX_FLAG_S} seconds"})
            gw.set_flag(sid, str(body["flag"]), str(body["by"]), str(body["reason"]), ttl)
        elif op == "approvals":
            if not isinstance(body.get("args", {}), dict):
                return self._send(400, {"error": "'args' must be an object"})
            gw.approve(sid, str(body["tool"]), body.get("args", {}), str(body["by"]))
        else:
            gw.end_session(sid)
        self._send(200, {"ok": True})


class _Server(ThreadingHTTPServer):
    request_queue_size = 128  # the default of 5 drops staff's connections when an agent opens many

    def __init__(self, *args):
        super().__init__(*args)
        self.free = defaultdict(lambda: threading.Semaphore(MAX_OPEN))  # address -> connections it may still open

    def verify_request(self, request, client_address) -> bool:
        return self.free[client_address[0]].acquire(blocking=False)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.free[client_address[0]].release()


def serve(gw: Gateway, host: str = "0.0.0.0", port: int = 8091) -> ThreadingHTTPServer:
    return _Server((host, port), type("Handler", (_Handler,), {"gw": gw}))
