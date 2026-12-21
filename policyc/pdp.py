"""Policy decision point (PDP): evaluates one tool call against compiled controls.

Semantics (see policyc/ir.py): a control denies when its tool and agent match,
every `when` condition holds and no `unless` exception holds. Denies override
everything. Tools missing from the artifact are denied by default. Session
facts (step-ups, flags, approvals) come only from the trusted control plane,
never from the agent's request.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from . import ir
from .detectors import scan

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")


@dataclass
class Session:
    id: str
    agent: str
    created: float
    step_ups: list[dict] = field(default_factory=list)   # {"role", "user", "at"}
    flags: dict[str, dict] = field(default_factory=dict)  # name -> {"by", "reason", "at", "expires"}
    approvals: list[dict] = field(default_factory=list)  # {"tool", "args_sha256", "by", "at", "used"}


@dataclass
class Decision:
    allow: bool
    denials: list[dict]
    exceptions: list[dict] = field(default_factory=list)
    approval: dict | None = None  # single-use approval to consume if the call goes ahead


def args_digest(args: object) -> str:
    return ir.sha256(ir.canonical(args))


def _deny(control: str, reason: str) -> Decision:
    return Decision(False, [{"control": control, "reason": reason}])


def _host(spec: dict, args: dict) -> str | None:
    value = args.get(spec.get("host_arg", ""))
    if not isinstance(value, str):
        return None
    try:
        host = urlsplit(value).hostname if spec.get("host_arg_is_url") else value
    except ValueError:
        return None
    host = (host or "").lower().rstrip(".")
    return host if _HOST.fullmatch(host) else None  # anything odd is treated as "not allowlisted"


def _sinks(spec: dict, args: dict) -> set[str]:
    """Where a call sends its content. A recipient we cannot read counts as every sink ("*")."""
    if spec.get("kind") == "log":
        return {"log"}
    if spec.get("kind") != "message":
        return set()
    to = args.get(spec.get("recipient_arg", ""))
    recipients = to if isinstance(to, list) else [to]
    if not recipients or not all(isinstance(r, str) for r in recipients):
        return {"*"}
    return {"agent:" + r.strip().lower() for r in recipients}


def _when(c: dict, spec: dict, args: dict, now: float) -> tuple[bool, str]:
    kind = c["type"]
    if kind == "outside_hours":
        local = datetime.fromtimestamp(now, ZoneInfo(c["tz"]))
        hhmm = local.strftime("%H:%M")
        inside = ir.DAYS[local.weekday()] in c["days"] and c["start"] <= hhmm < c["end"]
        return not inside, (f"{local:%a %H:%M} {c['tz']} is outside business hours "
                            f"({c['days'][0]}-{c['days'][-1]} {c['start']}-{c['end']})")
    if kind == "reads_any_field":
        known = spec.get("fields", {})
        requested = args.get(spec.get("fields_arg", ""))
        note = ""
        if not (isinstance(requested, list) and requested and all(isinstance(f, str) for f in requested)):
            requested, note = list(known), " (no explicit field list, so all fields count)"
        elif unknown := sorted(set(requested) - set(known)):
            requested, note = list(known), f" (unknown field name(s) {unknown}, so all fields count)"
        hit = sorted(set(requested) & set(c["fields"]))
        return bool(hit), f"requests {c['label']} field(s) {hit}{note}"
    if kind == "sink_in":
        sinks = _sinks(spec, args)
        hit = sorted(sinks & set(c["sinks"])) or (sorted(c["sinks"]) if "*" in sinks else [])
        return bool(hit), f"destination is {', '.join(hit or sorted(sinks))}"
    if kind == "content_matches":
        hits = scan(c["detector"], args)
        return bool(hits), f"arguments contain {len(hits)} {c['detector']} value(s)"
    if kind == "host_not_in":
        host = _host(spec, args)
        return host not in c["hosts"], f"host {host or '<unparseable>'!r} is not on the allowlist"
    raise ValueError(f"unknown condition {kind!r}")  # unreachable for a validated artifact


def _unless(c: dict, tool: str, args: dict, session: Session | None, now: float) -> tuple[dict | None, str]:
    """Return (grant, why_not). A grant is the trusted fact that satisfies the exception."""
    kind = c["type"]
    if session is None:
        return None, f"no session, so no {kind} exception"
    if kind == "step_up":
        ups = [u for u in session.step_ups if c["role"] in (None, u["role"]) and u["at"] <= now]
        fresh = [u for u in ups if now - u["at"] <= c["max_age_s"]]
        if fresh:
            u = fresh[-1]
            return {"role": u["role"], "user": u["user"], "age_s": round(now - u["at"])}, ""
        who = c["role"] or "any"
        if ups:
            return None, f"last {who} step-up was {round(now - ups[-1]['at'])}s ago (limit {c['max_age_s']}s)"
        return None, f"no {who} step-up on this session"
    if kind == "session_flag":
        flag = session.flags.get(c["flag"])
        if flag and (flag.get("expires") is None or now < flag["expires"]):
            return {"flag": c["flag"], "by": flag["by"], "reason": flag["reason"]}, ""
        return None, f"session has no active {c['flag']!r} flag"
    if kind == "human_approval":
        digest = args_digest(args)
        for a in session.approvals:
            if not a["used"] and a["tool"] == tool and a["args_sha256"] == digest:
                return a, ""
        return None, f"no unused human approval for this exact {tool} call"
    raise ValueError(f"unknown exception {kind!r}")


def decide(artifact: dict, tool: str, args: object, session: Session | None, now: float,
           agent: str | None = None) -> Decision:
    spec = artifact["tools"].get(tool)
    if spec is None:
        return _deny("DEFAULT", f"tool {tool!r} is not in the compiled catalog (deny by default)")
    if not isinstance(args, dict):
        return _deny("MALFORMED", "args must be a JSON object")
    agent = session.agent if session else agent
    denials, exceptions, approval = [], [], None
    for ctl in artifact["controls"]:
        agents = ctl["match"].get("agents", ["*"])
        if tool not in ctl["match"]["tools"] or ("*" not in agents and agent not in agents):
            continue
        reasons = []
        for c in ctl["when"]:
            holds, why = _when(c, spec, args, now)
            if not holds:
                break
            reasons.append(why)
        else:
            misses = []
            for c in ctl["unless"]:
                grant, why = _unless(c, tool, args, session, now)
                if grant:
                    exceptions.append({"control": ctl["id"], "via": c["type"],
                                       "detail": {k: v for k, v in grant.items() if k != "used"}})
                    if c["type"] == "human_approval":
                        approval = grant
                    break
                misses.append(why)
            else:
                denials.append({"control": ctl["id"], "reason": "; ".join(reasons + misses),
                                "clause": ctl["text"], "source": ctl["source"]})
    return Decision(not denials, denials, exceptions, approval)
