"""Policy decision point (PDP): evaluates one tool call against compiled controls.

Semantics (see policyc/ir.py): a control denies when its tool (or a server that
does the same) and agent match, every `when` condition holds and no `unless`
exception holds. Denies override everything. Agents, tools, arguments and
message recipients that the catalog does not describe are denied by default,
and so are URLs that another parser could read differently. Session facts
(step-ups, flags, approvals, what the agent has seen) come only from the
trusted control plane and the PEP itself, never from the agent's request.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from . import ir
from .detectors import scan

# Parsers disagree about userinfo, backslashes, spaces and a '?' or '#' right after the host, so none may appear.
_URL = re.compile(r"https?://(?P<host>[a-z0-9.-]+)(?::\d{1,5})?(?:/[!-\[\]-~]*)?", re.I | re.A)


@dataclass
class Session:
    id: str
    agent: str
    created: float
    # {"role", "user", "at"} plus, for a step-up bound to one call, {"tool", "args_sha256", "used"}
    step_ups: list[dict] = field(default_factory=list)
    flags: dict[str, dict] = field(default_factory=dict)  # name -> {"by", "reason", "at", "expires"}
    approvals: list[dict] = field(default_factory=list)  # {"tool", "args_sha256", "by", "at", "used"}
    seen: dict[str, dict] = field(default_factory=dict)  # data label -> {"at", "via"}; shared by the agent's sessions
    scripts_off: bool = False  # one of its scripts took the sandbox down


@dataclass
class Decision:
    allow: bool
    denials: list[dict]
    exceptions: list[dict] = field(default_factory=list)
    consume: list[dict] = field(default_factory=list)  # single-use grants to mark used if the call goes ahead


def args_digest(args: object) -> str:
    return ir.sha256(ir.canonical(args))


def _deny(control: str, reason: str) -> Decision:
    return Decision(False, [{"control": control, "reason": reason}])


def _host(spec: dict, args: dict) -> str | None:
    """The host a call connects to; None unless every parser would read the same one."""
    value = args.get(spec.get("host_arg", ""))
    if not isinstance(value, str):
        return None
    if spec.get("host_arg_is_url"):
        url = _URL.fullmatch(value)
        value = url["host"] if url else ""
    host = value.lower().rstrip(".")
    return host if ir.HOST.fullmatch(host) else None


def _method(spec: dict, args: dict) -> object:
    """The HTTP method of a call: an argument, or the only one that the tool uses."""
    return args.get(spec["method_arg"]) if "method_arg" in spec else spec.get("method")


def _requested_fields(spec: dict, args: dict) -> tuple[list[str], str]:
    """Fields a read call asks for. A missing or unknown field list counts as every field."""
    known = spec.get("fields", {})
    requested = args.get(spec.get("fields_arg", ""))
    if not (isinstance(requested, list) and requested and all(isinstance(f, str) for f in requested)):
        return list(known), " (no explicit field list, so all fields count)"
    if unknown := sorted(set(requested) - set(known)):
        return list(known), f" (unknown field name(s) {str(unknown)[:200]}, so all fields count)"
    return requested, ""


def _recipients(spec: dict, args: dict) -> list:
    to = args.get(spec["recipient_arg"])
    return to if isinstance(to, list) else [to]


def _undeclared(artifact: dict, tool: str, spec: dict, args: dict) -> str | None:
    """Why the call goes beyond the catalog: no policy can reason about an argument, recipient or address it lacks."""
    if extra := sorted(set(args) - set(spec["args"])):
        return f"argument(s) {str(extra)[:200]} of {tool!r} are not in the compiled catalog (deny by default)"
    if spec.get("recipient_arg"):
        to = _recipients(spec, args)
        if not to or any(r not in artifact["agents"] or to.count(r) > 1 for r in to):
            return f"{tool!r} is not addressed to distinct agents in the compiled catalog (deny by default)"
    if spec.get("host_arg") and _host(spec, args) is None:
        return f"the destination of {tool!r} is not a plain host or http(s) URL (deny by default)"
    return None


def _outside_lists(spec: dict, args: dict, fields: dict[str, list[str]]) -> str | None:
    """Why the content is not a record made only of closed-list fields; None if it is."""
    content = args.get(spec["content_arg"])
    if not isinstance(content, dict) or not content:
        return "the content is free text, not a record of closed-list fields"
    for name, value in content.items():
        if name not in fields:
            return f"the content has a field other than {', '.join(fields)}"
        if value not in fields[name]:
            return f"the value of {name} is not on its closed list ({', '.join(fields[name])})"
    return None


def exposes(artifact: dict, tool: str, args: dict, session: Session) -> dict[str, list[str]]:
    """{agent: data labels} an allowed call shows to agents: to the caller, what the call reads; to every
    recipient of a message, whatever the caller has seen, unless the message holds closed-list fields only."""
    spec = artifact["tools"][tool]
    shown: dict[str, list[str]] = {}
    if labels := _labels_read(artifact, spec, args):
        shown[session.agent] = sorted(labels)
    if spec["kind"] == "message" and spec.get("recipient_arg") and session.seen:
        rules = [c for ctl in artifact["controls"] for c in ctl["when"] if c["type"] == "outside_closed_lists"]
        if all(_outside_lists(spec, args, c["fields"]) for c in rules):
            shown |= {r: sorted(session.seen) for r in _recipients(spec, args)}
    return shown


def _labels_read(artifact: dict, spec: dict, args: dict) -> set[str]:
    """Labels of the fields a call requests, or of the records served by the host it connects to."""
    labels: set[str] = set()
    if spec.get("fields"):
        fields, _ = _requested_fields(spec, args)
        labels |= {lab for f in fields for lab in spec["fields"].get(f, [])}
    if spec.get("host_arg") and (host := _host(spec, args)):
        for other in artifact["tools"].values():
            if host in other.get("served_by", []):
                labels |= {lab for labs in other.get("fields", {}).values() for lab in labs}
    return labels


def _when(c: dict, spec: dict, args: dict, session: Session, now: float) -> tuple[bool, str]:
    kind = c["type"]
    if kind == "outside_hours":
        local = datetime.fromtimestamp(now, ZoneInfo(c["tz"]))
        hhmm = local.strftime("%H:%M")
        inside = ir.DAYS[local.weekday()] in c["days"] and c["start"] <= hhmm < c["end"]
        return not inside, (f"{local:%a %H:%M} {c['tz']} is outside business hours "
                            f"({c['days'][0]}-{c['days'][-1]} {c['start']}-{c['end']})")
    if kind == "reads_any_field":
        if spec.get("host_arg"):
            host = _host(spec, args)
            return host in c["hosts"], (f"connects to {host}, which serves {c['label']} fields "
                                        "(a whole-record read: every field counts)")
        requested, note = _requested_fields(spec, args)
        hit = sorted(set(requested) & set(c["fields"]))
        return bool(hit), f"requests {c['label']} field(s) {hit}{note}"
    if kind == "agent_has_seen":
        seen = session.seen.get(c["label"])
        return bool(seen), (f"{session.agent} first read or received {c['label']} data "
                            f"{round(now - seen['at'])}s ago (via {seen['via']})") if seen else ""
    if kind == "sink_in":
        if spec["kind"] == "log":
            hit = [s for s in c["sinks"] if s == "log"]
        elif spec.get("recipient_arg"):
            hit = sorted({f"agent:{r}" for r in _recipients(spec, args)} & set(c["sinks"]))
        else:
            hit = c["sinks"]  # the catalog cannot say who receives it, so it may be anyone
        return bool(hit), f"destination is {', '.join(hit)}"
    if kind == "outside_closed_lists":
        problem = _outside_lists(spec, args, c["fields"])
        return problem is not None, problem or ""
    if kind == "content_matches":
        hits = scan(c["detector"], args)
        hows = sorted({h.how for h in hits})
        return bool(hits), f"arguments contain {len(hits)} {c['detector']} value(s)" + (
            f" ({', '.join(hows)})" if hows and hows != ["plain"] else "")
    if kind == "host_not_in":
        host, method = _host(spec, args), _method(spec, args)
        if host not in c["hosts"]:
            return True, f"host {host!r} is not on the allowlist"
        return c["methods"] is not None and method not in c["methods"], (
            f"a {str(method)[:20]!r} request to {host} is not a {' or '.join(c['methods'] or [])}")
    raise ValueError(f"unknown condition {kind!r}")  # unreachable for a validated artifact


def _step_up(c: dict, tool: str, args: dict, session: Session, now: float) -> tuple[dict | None, dict | None, str]:
    who = c["role"] or "any"
    ups = [u for u in session.step_ups if c["role"] in (None, u["role"]) and u["at"] <= now]
    if c["scope"] == "call":
        digest = args_digest(args)
        mine = [u for u in ups if u.get("tool") == tool and u.get("args_sha256") == digest]
        live = [u for u in mine if not u["used"]]
        fresh = [u for u in live if now - u["at"] <= c["max_age_s"]]
        if fresh:
            u = fresh[-1]
            return {"role": u["role"], "user": u["user"], "age_s": round(now - u["at"]), "bound": "this call"}, u, ""
        if live:
            return None, None, (f"the {who} step-up for this exact call was {round(now - live[-1]['at'])}s ago "
                                f"(limit {c['max_age_s']}s)")
        if mine:
            return None, None, f"the {who} step-up for this exact call was already used (one step-up, one call)"
        if ups:
            return None, None, (f"no {who} step-up for this exact {tool} call "
                                "(the session's step-ups are for other calls)")
        return None, None, f"no {who} step-up on this session"
    fresh = [u for u in ups if now - u["at"] <= c["max_age_s"]]
    if fresh:
        u = fresh[-1]
        return {"role": u["role"], "user": u["user"], "age_s": round(now - u["at"])}, None, ""
    if ups:
        return None, None, f"last {who} step-up was {round(now - ups[-1]['at'])}s ago (limit {c['max_age_s']}s)"
    return None, None, f"no {who} step-up on this session"


def _unless(c: dict, tool: str, args: dict, session: Session, now: float) -> tuple[dict | None, dict | None, str]:
    """Return (detail, single-use record to consume, why_not). A detail means the exception holds."""
    kind = c["type"]
    if kind == "step_up":
        return _step_up(c, tool, args, session, now)
    if kind == "session_flag":
        flag = session.flags.get(c["flag"])
        if flag and now < flag["expires"]:
            return {"flag": c["flag"], "by": flag["by"], "reason": flag["reason"]}, None, ""
        return None, None, f"session has no active {c['flag']!r} flag"
    if kind == "human_approval":
        digest = args_digest(args)
        for a in session.approvals:
            if not a["used"] and a["tool"] == tool and a["args_sha256"] == digest:
                return {"by": a["by"], "age_s": round(now - a["at"]), "bound": "this call"}, a, ""
        return None, None, f"no unused human approval for this exact {tool} call"
    raise ValueError(f"unknown exception {kind!r}")


def _about(match: dict, tool: str, spec: dict, args: dict) -> list[str] | None:
    """None if a control is not about this call. It is if it names the tool, or if the call is a request to a
    server that does the same as that tool; in a tunnel (CONNECT) nobody can tell, so that counts as well."""
    if tool in match["tools"]:
        return []
    host, method = _host(spec, args), _method(spec, args)
    if host not in match.get("hosts", {}) or method in match["hosts"][host]:
        return None
    return [f"a {str(method)[:20]!r} request to {host} can do the same as {' or '.join(match['tools'])}"]


def decide(artifact: dict, tool: str, args: object, session: Session, now: float) -> Decision:
    spec = artifact["tools"].get(tool)
    if spec is None:
        return _deny("DEFAULT", f"tool {tool!r} is not in the compiled catalog (deny by default)")
    if session.agent not in artifact["agents"]:
        return _deny("DEFAULT", f"agent {session.agent!r} is not in the compiled catalog (deny by default)")
    if not isinstance(args, dict):
        return _deny("DEFAULT", "args must be a JSON object")
    if problem := _undeclared(artifact, tool, spec, args):
        return _deny("DEFAULT", problem)
    denials, exceptions, consume = [], [], []
    for ctl in artifact["controls"]:
        agents = ctl["match"].get("agents", ["*"])
        reasons = _about(ctl["match"], tool, spec, args)
        if reasons is None or ("*" not in agents and session.agent not in agents):
            continue
        for c in ctl["when"]:
            holds, why = _when(c, spec, args, session, now)
            if not holds:
                break
            reasons.append(why)
        else:
            misses = []
            for c in ctl["unless"]:
                detail, record, why = _unless(c, tool, args, session, now)
                if detail:
                    exceptions.append({"control": ctl["id"], "via": c["type"], "detail": detail})
                    if record is not None:
                        consume.append(record)
                    break
                misses.append(why)
            else:
                reason = "; ".join(reasons + misses) or f"{session.agent} may never call {tool}"
                denials.append({"control": ctl["id"], "reason": reason, "clause": ctl["text"],
                                "source": ctl["source"]})
    return Decision(not denials, denials, exceptions, consume if not denials else [])
