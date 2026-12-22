"""Generate the tests that prove each control holds, from the IR alone (`policyc prove`).

For every control and every tool it guards, start from a call that meets every `when` condition and no
`unless` exception: the control must deny it. Then change one thing at a time. With one condition turned
off, or one exception properly granted, the control must let the call pass; with an exception granted the
wrong way (another role, a second too old, for another call) it must still deny. Times are taken at the
edges of the business-hours window, and every listed field, host and agent gets a case. If a server does
the same as the tool, requests to it are tried with every method that counts and every one that does not.

This shows that the enforcer does what the IR says. That the IR says what the English says is shown by the
translation tests and by `policyc explain`.
"""
from __future__ import annotations

import base64
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from . import ir
from .detectors import DETECTORS
from .pdp import Session, args_digest, decide

ELSEWHERE = "other.example"
MIDDAY = datetime(2026, 12, 22, 10, tzinfo=UTC).timestamp()  # a Tuesday
Edit = tuple[str, dict]  # what changes, in words, and the fields of the Case it changes


@dataclass(frozen=True)
class Case:
    control: str
    tool: str
    agent: str
    args: dict
    what: str = ""
    deny: bool = True                # must this control deny the call? (others may deny it as well)
    at: float = MIDDAY
    seen: tuple[str, ...] = ()       # data labels the agent has seen
    grants: tuple[dict, ...] = ()    # step-ups, flags and approvals on the session


def _moment(c: dict, day: str, hhmm: str, minutes: int = 0) -> dict:
    hour, minute = map(int, hhmm.split(":"))
    monday = datetime(2026, 12, 21, tzinfo=ZoneInfo(c["tz"]))
    return {"at": (monday + timedelta(days=ir.DAYS.index(day), hours=hour, minutes=minute + minutes)).timestamp()}


def _request(spec: dict, host: str, method: str | None = "GET") -> dict:
    """The arguments of a request to a host; some tools leave no choice of the HTTP method."""
    args = {spec["host_arg"]: f"http://{host}/" if spec.get("host_arg_is_url") else host}
    return {"args": args | ({spec["method_arg"]: method} if "method_arg" in spec else {})}


def _condition(c: dict, spec: dict, agents: list[str]) -> tuple[list[Edit], list[Edit]]:
    """Ways to make a `when` condition hold, and ways to make it not hold, for one tool."""
    kind = c["type"]
    if kind == "outside_hours":
        day, days_off = c["days"][0], [d for d in ir.DAYS if d not in c["days"]]
        return ([("the minute business hours end", _moment(c, day, c["end"])),
                 ("a minute before they start", _moment(c, day, c["start"], -1))]
                + [(f"midday on {d}", _moment(c, d, "12:00")) for d in days_off],
                [("the minute business hours start", _moment(c, day, c["start"])),
                 ("a minute before they end", _moment(c, day, c["end"], -1))])
    if kind == "reads_any_field" and not spec.get("host_arg"):
        asks = {f: (f"asks for {f}", {"args": {spec["fields_arg"]: [f]}}) for f in spec["fields"]}
        return ([asks[f] for f in c["fields"] if f in asks] + [("names no fields", {})],
                [asks[f] for f in asks if f not in c["fields"]])
    if kind == "reads_any_field":
        return ([(f"connects to {h}", _request(spec, h)) for h in c["hosts"]],
                [(f"connects to {ELSEWHERE}", _request(spec, ELSEWHERE))])
    if kind == "host_not_in":
        methods = ("GET", "HEAD", "POST", "CONNECT") if "method_arg" in spec else (spec.get("method"),)
        listed = [(m, (f"sends {m or 'a request'} to {h}", _request(spec, h, m))) for h in c["hosts"] for m in methods]
        good = c["methods"] or methods
        return ([(f"connects to {ELSEWHERE}", _request(spec, ELSEWHERE))] + [e for m, e in listed if m not in good],
                [e for m, e in listed if m in good])
    if kind == "agent_has_seen":
        return [(f"the agent has seen {c['label']}", {"seen": (c["label"],)})], [
            ("the agent has seen nothing", {"seen": ()})]
    if kind == "sink_in":
        to = spec.get("recipient_arg")
        if not to:
            return [("goes to a log" if spec["kind"] == "log" else "goes to an address nobody checks", {})], []
        sends = {a: (f"goes to {a}", {"args": {to: a}}) for a in agents}
        named = [a for a in agents if f"agent:{a}" in c["sinks"]]
        return ([sends[a] for a in named] + [("goes to every agent at once", {"args": {to: agents}})],
                [sends[a] for a in agents if a not in named])
    if kind == "content_matches":
        arg, sample = spec.get("content_arg", spec["args"][-1]), DETECTORS[c["detector"]].example
        wrong = sample[:-1] + str((int(sample[-1]) + 1) % 10)
        return ([(f"contains {sample}", {"args": {arg: f"ref {sample}"}}),
                 (f"contains {sample} in base64", {"args": {arg: base64.b64encode(sample.encode()).decode()}})],
                [(f"contains {wrong} (wrong check digit)", {"args": {arg: f"ref {wrong}"}})])
    if kind == "outside_closed_lists":
        arg, name = spec["content_arg"], next(iter(c["fields"]))
        first, last = ({f: values[i] for f, values in c["fields"].items()} for i in (0, -1))
        return ([("holds free text", {"args": {arg: "free text"}}),
                 ("adds a field", {"args": {arg: first | {"note": "free text"}}}),
                 (f"puts free text in {name}", {"args": {arg: first | {name: "free text"}}})],
                [("holds the first listed values", {"args": {arg: first}}),
                 ("holds the last listed values", {"args": {arg: last}})])
    raise ValueError(f"cannot generate cases for condition {kind!r}")


def _exception(c: dict) -> tuple[list[Edit], list[Edit]]:
    """Ways to grant an `unless` exception, and near misses that must not count."""
    def grant(what: str, **details) -> Edit:
        return what, {"grants": ({"type": c["type"], **details},)}

    if c["type"] == "step_up":
        role, limit = c["role"] or "anyone", c["max_age_s"]
        near = [grant(f"{role} step-up {limit + 1}s ago", role=role, age=limit + 1, bound="this")]
        if c["role"]:
            near.append(grant("step-up by another role", role="another-role", age=0, bound="this"))
        if c["scope"] == "call":
            near += [grant(f"{role} step-up for another call", role=role, age=0, bound="another"),
                     grant(f"{role} step-up for no call in particular", role=role, age=0, bound="")]
        return [grant(f"{role} step-up {limit}s ago", role=role, age=limit, bound="this")], near
    if c["type"] == "session_flag":
        return [grant(f"{c['flag']} is active for one more second", flag=c["flag"], left=1)], [
            grant(f"{c['flag']} has just ended", flag=c["flag"], left=0),
            grant("another flag is active", flag="another", left=1)]
    if c["type"] == "human_approval":
        return [grant("the call is approved", bound="this")], [grant("another call is approved", bound="another")]
    raise ValueError(f"cannot generate cases for exception {c['type']!r}")


def _variant(base: Case, what: str, deny: bool, *edits: dict) -> Case:
    args = base.args | {k: v for e in edits for k, v in e.get("args", {}).items()}
    return replace(base, what=what, deny=deny, **{k: v for e in edits for k, v in e.items()} | {"args": args})


def _requests(ctl: dict, artifact: dict, agent: str) -> Iterator[Case]:
    """Requests to the servers that do the same as the tools of a control, and to another one."""
    for host, harmless in ctl["match"].get("hosts", {}).items():
        for tool, spec in artifact["tools"].items():
            if "host_arg" not in spec:
                continue
            base = Case(ctl["id"], tool, agent, {a: "x" for a in spec["args"]})
            holding = [_condition(c, spec, artifact["agents"])[0][0][1] for c in ctl["when"]]
            for method in ("POST", "CONNECT", *harmless) if "method_arg" in spec else (spec.get("method"),):
                yield _variant(base, f"sends {method} to {host}", method not in harmless, *holding,
                               _request(spec, host, method))
            yield _variant(base, f"sends a request to {ELSEWHERE}", False, *holding, _request(spec, ELSEWHERE))


def cases(artifact: dict) -> Iterator[Case]:
    agents = artifact["agents"]
    for ctl in artifact["controls"]:
        guarded = agents if "*" in ctl["match"]["agents"] else ctl["match"]["agents"]
        for tool in ctl["match"]["tools"]:
            spec = artifact["tools"][tool]
            args = {a: "x" for a in spec["args"] if a != spec.get("fields_arg")}
            if spec.get("recipient_arg"):
                args[spec["recipient_arg"]] = agents[0]
            if spec.get("host_arg"):
                args |= _request(spec, ELSEWHERE)["args"]
            base = Case(ctl["id"], tool, guarded[0], args)
            when = [_condition(c, spec, agents) for c in ctl["when"]]
            holding = [on[0][1] for on, _ in when]
            yield _variant(base, ", ".join(on[0][0] for on, _ in when) or "no exception", True, *holding)
            for i, (on, off) in enumerate(when):
                rest = holding[:i] + holding[i + 1:]
                yield from (_variant(base, what, True, *rest, edit) for what, edit in on[1:])
                yield from (_variant(base, what, False, *rest, edit) for what, edit in off)
            for good, near in map(_exception, ctl["unless"]):
                yield from (_variant(base, what, False, *holding, edit) for what, edit in good)
                yield from (_variant(base, what, True, *holding, edit) for what, edit in near)
            yield from (_variant(base, f"called by {a}", a in guarded, *holding, {"agent": a})
                        for a in agents if a != guarded[0])
        yield from _requests(ctl, artifact, guarded[0])


def _denied_by(artifact: dict, case: Case) -> list[str]:
    """Ask the decision point: which controls deny this case?"""
    session = Session("generated", case.agent, case.at)
    session.seen.update({label: {"at": case.at, "via": "generated"} for label in case.seen})
    for g in case.grants:
        call = {"tool": case.tool, "args_sha256": args_digest(case.args if g.get("bound") == "this" else {}),
                "used": False}
        if g["type"] == "step_up":
            session.step_ups.append({"role": g["role"], "user": "generated", "at": case.at - g["age"],
                                     **(call if g["bound"] else {})})
        elif g["type"] == "session_flag":
            session.flags[g["flag"]] = {"by": "generated", "reason": "", "at": case.at,
                                        "expires": case.at + g["left"]}
        else:
            session.approvals.append({"by": "generated", "at": case.at, **call})
    return [d["control"] for d in decide(artifact, case.tool, case.args, session, case.at).denials]


def as_expected(case: Case, denied_by: list[str]) -> bool:
    """Did the control deny exactly when it must? A call refused before any control was asked proves nothing."""
    return (case.control in denied_by) == case.deny and not {"DEFAULT", "SESSION"} & set(denied_by)


def run(artifact: dict, enforced: dict | None = None) -> list[tuple[Case, bool]]:
    """Every case generated from `artifact`, and whether a decision point enforcing `enforced` passes it."""
    return [(c, as_expected(c, _denied_by(enforced or artifact, c))) for c in cases(artifact)]
