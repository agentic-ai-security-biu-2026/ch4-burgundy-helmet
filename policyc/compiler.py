"""Deterministic English -> IR compiler. Offline: no LLM, no network.

The compiler accepts a small controlled-English grammar (see docs/DESIGN.md):

    <subject> must not | may not | must never | never <predicate> [unless|without <exception>]
    No agent may <predicate> [unless|without <exception>]
    <subject> may only connect to | read from <hosts>; all other network egress is denied
    <destination> may contain only the closed-list fields <fields>; free text is denied
    <tools> require <approval> before execution

where a subject may also be "An agent that has read or received <data> in any
session since its memory was last wiped", and a predicate may be a list of
actions such as "send messages, write logs, run scripts or connect to the network".

Predicates are resolved against a catalog (tools, data labels, agents, roles),
so a policy that names a tool or label the system does not have is a compile
error instead of a control that silently never matches. Every phrase that
could change the meaning of a clause must be understood; if it is not, the
whole document fails to compile (fail closed).
"""
from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import ir
from .detectors import detector_for_phrase

COMPILER = "policyc/1"


class CompileError(Exception):
    def __init__(self, policy_id: str, message: str):
        super().__init__(f"{policy_id}: {message}")
        self.policy_id = policy_id


class CompileFailed(Exception):
    def __init__(self, errors: list[CompileError]):
        super().__init__("\n".join(str(e) for e in errors))
        self.errors = errors


# --- document structure -------------------------------------------------------

_HEADING = re.compile(r"^##\s+(?:Policy\s+)?(?P<id>[A-Za-z]+\d*|\d+)\s*[—–:-]\s*(?P<title>.+?)\s*$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`])")
_BULLET = re.compile(r"(?:[-*+]|\d+[.)])\s+")


def parse_document(md: str) -> tuple[list[dict], list[CompileError], list[tuple[int, int]]]:
    """Split a policy document into clauses: one per sentence under each `## <id> — <title>`.

    A blank line or a new list item ends a sentence, too. Returns (clauses, errors, skipped lines as
    (first, last)): the introduction above the first policy and closed code blocks are not policy text.
    A heading that is not a policy heading, a policy with no sentence, a repeated id and a code fence
    that is never closed are errors.
    """
    policies: list[dict] = []
    errors: list[CompileError] = []
    skipped: list[tuple[int, int]] = []
    fence = 0  # line of the open code fence, if any
    ended = True  # whether the next line starts a new sentence
    for lineno, line in enumerate(md.splitlines(), 1):
        s = line.strip()
        if s.startswith("```"):
            if fence and policies:
                skipped.append((fence, lineno))
            fence = 0 if fence else lineno
        elif fence:
            continue
        elif m := _HEADING.match(s):
            if not policies and lineno > 1:
                skipped.append((1, lineno - 1))
            if any(p["id"] == m["id"] for p in policies):
                errors.append(CompileError(m["id"], f"policy id used twice (line {lineno})"))
            policies.append({"id": m["id"], "title": m["title"], "line": lineno, "sentences": []})
            ended = True
        elif s.startswith("#"):
            if policies or s.startswith("##") or _HEADING.match("#" + s):
                errors.append(CompileError(f"line {lineno}", f"{s!r} is not a policy heading ('## <id> - <title>'), "
                                                             "and the text under it would be skipped"))
        elif policies:
            sentences, bullet = policies[-1]["sentences"], _BULLET.match(s)
            ended = ended or bool(bullet) or not s
            for part in filter(None, _SENTENCE_END.split(s[bullet.end():] if bullet else s)):
                if ended or _SENTENCE_END.search(f"{sentences[-1][1]} {part}"):
                    sentences.append([lineno, part])
                else:
                    sentences[-1][1] += f" {part}"
                ended = False
    if fence:
        errors.append(CompileError(f"line {fence}", "code fence is never closed; the text after it would be skipped"))
    clauses = []
    for p in policies:
        if not p["sentences"]:
            errors.append(CompileError(p["id"], f"no policy sentence under this heading (line {p['line']})"))
        for i, (line, sentence) in enumerate(p["sentences"], 1):
            cid = p["id"] if len(p["sentences"]) == 1 else f"{p['id']}.{i}"
            clauses.append({"id": cid, "title": p["title"], "text": sentence, "line": line})
    return clauses, errors, skipped


def normalize(text: str) -> str:
    text = text.replace("’", "'").replace("“", '"').replace("”", '"')
    text = re.sub(r"[–—]", "-", text)
    text = re.sub(r"(`[^`]*`)|\*\*|__", lambda m: m[1] or "", text)  # bold, but not in a name such as `mcp__mail`
    return re.sub(r"\s+", " ", text).strip().rstrip(".")


# --- grammar ------------------------------------------------------------------

_READS = ["GET", "HEAD"]  # the HTTP methods that only read
_TICK = re.compile(r"`([^`]+)`")
_ALLOWLIST = re.compile(
    r"(?P<subj>.+?) may only (?P<verb>connect to|read from) (?P<hosts>.+?)\s*[;,]\s*"
    r"all other (?:network )?(?:egress|connections?) (?:is|are) denied", re.I)
_CLOSED_LISTS = re.compile(
    r"(?P<sinks>.+?) may (?:contain only|only contain) the closed-list fields? (?P<fields>.+?)\s*[;,]\s*"
    r"(?:all )?free text is denied", re.I)
_REQUIRE = re.compile(r"(?P<subj>.+?) requires? (?P<req>.+?) before (?:execution|running)", re.I)
_NO_AGENT = re.compile(r"(?P<subj>no agents?) (?:may|shall|can) (?P<pred>.+)", re.I)
_PROHIBIT = re.compile(
    r"(?P<subj>.+?) (?:must not|may not|shall not|must never|may never|can never|cannot|never) (?P<pred>.+)",
    re.I)
_EXCEPTION = re.compile(r"\s+(?:unless|without|except (?:when|if))\s+", re.I)
_HOURS = re.compile(r"\s+outside (?:of )?business hours(?:\s*\((?P<win>[^)]*)\))?", re.I)
_TIME = r"(?:[01]?\d|2[0-3]):[0-5]\d"
_WINDOW = re.compile(
    rf"(?P<d1>[a-z]+)\s*-\s*(?P<d2>[a-z]+)\s+(?P<t1>{_TIME})\s*-\s*(?P<t2>{_TIME}|24:00)"
    r"\s*,\s*(?P<tz>[A-Za-z_]+(?:/[A-Za-z_+-]+)+)", re.I)
_CALL = re.compile(r"(?:call|invoke|use) (?:the )?(?P<obj>.+)", re.I)
_READ = re.compile(r"(?:read|access|view) (?P<obj>.+)", re.I)
_APPEAR = re.compile(r"appear in (?P<sinks>.+)", re.I)
_TOOL_LIST = re.compile(r"(?:`[\w.-]+`(?:\s*,\s*(?:and |or )?|\s+(?:and|or)\s+)?)+(?:\s+tools?)?", re.I)
_EXTERNAL = re.compile(r"external (?:\(non-allowlisted\) )?(?:apis|services|hosts|endpoints)", re.I)
_LABELED = re.compile(r"(?:any )?(?:(?P<res>patient|customer) )?fields labeled `(?P<label>[\w-]+)`", re.I)
_TO_AGENT = re.compile(r"(?:in )?(?:messages?|chats?) (?:sent )?to the `(?P<agent>[\w-]+)` agent", re.I)
_MUTATES = re.compile(r"any tool that (?:mutates|modifies|changes|writes) (?P<res>\w+) records", re.I)
_SEND_TO = re.compile(r"send (?:any )?(?P<sink>messages? to the `[\w-]+` agent)", re.I)
_NAMED = re.compile(r"(?:(?:the )?`[\w-]+`(?: agents?)?(?:, (?:and |or )?| and | or |$))+", re.I)
# These say who is exempt, or turn the sentence round; a deny for every agent would get them wrong.
_EXEMPTS = re.compile(r"\b(?:no|not|nor|neither|only|except|excluding|others?|but|besides|apart|some|few|most)\b", re.I)
_BOUND = (r"for (?:that|this|the same) (?:exact |specific |same )?"
          r"(?:call|prescription|request|action|order|transfer|operation)")
_STEP_UP = re.compile(
    r"(?:the session|(?:a|an) `(?P<role>[\w-]+)`) (?:has )?completed (?:a )?step-up authentication "
    rf"(?:(?P<bound1>{_BOUND}) )?within the last (?P<n>\d+) (?P<unit>second|minute|hour)s?(?: (?P<bound2>{_BOUND}))?",
    re.I)
_HAS_SEEN = re.compile(r"(?:an|any|every) agent that has read or received (?P<obj>.+?) in any session "
                       r"since its memory was last wiped", re.I)
_ACTIONS = (
    (re.compile(r"send (?:any )?messages?", re.I), "message"),
    (re.compile(r"write (?:to )?(?:any )?logs?", re.I), "log"),
    (re.compile(r"run (?:any )?(?:scripts?|code)", re.I), "exec"),
    (re.compile(r"connect to (?:the |any )?network|make (?:any )?network (?:calls|requests|connections)", re.I),
     "network"),
)
_LIST_SPLIT = re.compile(r"\s*,\s*(?:or |and )?|\s+or\s+|\s+and\s+")
_FLAG = re.compile(r"the session has an active `(?P<flag>[\w-]+)` flag", re.I)
_APPROVAL_FLAG = re.compile(r"an? explicit approval flag on the session", re.I)
_HUMAN_APPROVAL = re.compile(r"an? (?:explicit )?human approval(?: token)?(?: on the session)?", re.I)
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
_UNIT_S = {"second": 1, "minute": 60, "hour": 3600}


class _Clause:
    """Compiles one normalized sentence into one control."""

    def __init__(self, cid: str, title: str, text: str, line: int, source: str, catalog: dict):
        self.id, self.title, self.text, self.line, self.source = cid, title, text, line, source
        self.catalog = catalog
        self.tools: dict = catalog["tools"]
        self.when: list[dict] = []
        self.unless: list[dict] = []
        self.assumptions: list[str] = []
        self.hosts: dict[str, list[str]] = {}  # see `match` in policyc/ir.py
        self.match_from = ""

    def fail(self, message: str) -> CompileError:
        return CompileError(self.id, f"{message} -- in: {self.text!r}")

    # ---- entry point
    def compile(self) -> dict:
        s = self.text
        if m := _ALLOWLIST.fullmatch(s):
            agents = self.subject(m["subj"])
            tools = self.allowlist(m["verb"], m["hosts"])
            self.match_from = f"{m['subj'].strip()} may only {m['verb']}"
        elif m := _CLOSED_LISTS.fullmatch(s):
            agents = ["*"]
            tools = self.closed_lists(m["sinks"], m["fields"])
        elif m := _REQUIRE.fullmatch(s):
            agents = ["*"]
            tools = self.tool_selection(m["subj"])
            self.requirement(m["req"])
        elif m := _NO_AGENT.fullmatch(s):
            agents, tools = self.prohibition("agents", m["pred"])
        elif m := _PROHIBIT.fullmatch(s):
            agents, tools = self.prohibition(m["subj"], m["pred"])
        else:
            raise self.fail("no recognised normative form (expected 'must not', 'may not', 'never', "
                            "'No agent may', 'may only connect to ...', 'may only read from ...', "
                            "'may contain only the closed-list fields ...' or 'require ... before execution')")
        return {
            "id": self.id,
            "title": self.title,
            "text": self.text,
            "source": {"file": self.source, "line": self.line},
            "effect": "deny",
            "match": {"tools": sorted(tools), **({"hosts": self.hosts} if self.hosts else {}), "agents": agents,
                      "from": self.match_from},
            "when": self.when,
            "unless": self.unless,
            "assumptions": self.assumptions,
        }

    # ---- subjects
    def subject(self, subj: str) -> list[str]:
        s = subj.strip().strip(",")
        if re.fullmatch(r"(?:all |any )?agents?(?:,? and (?:any )?scripts (?:they|it) runs?,?)?", s, re.I):
            return ["*"]
        names, is_agent = _TICK.findall(s), re.search(r"\bagents?\b", s, re.I)
        if is_agent and _NAMED.fullmatch(s):
            if unknown := [a for a in names if a not in self.catalog.get("agents", [])]:
                raise self.fail(f"unknown agent(s) {unknown}; the catalog defines {sorted(self.catalog['agents'])}")
            return sorted(set(names))
        if names or not is_agent or _EXEMPTS.search(s) or re.search(r"\bthat ha(?:s|ve|d)\b", s, re.I):
            raise self.fail(f"cannot interpret subject {s!r} (expected agents, the `name` agent, or 'an agent that has "
                            "read or received <data> in any session since its memory was last wiped')")
        self.assumptions.append(f"subject {s!r} names no catalog agent; the deny applies to every agent "
                                "(fail-safe widening)")
        return ["*"]

    # ---- clause forms
    def prohibition(self, subj: str, pred: str) -> tuple[list[str], list[str]]:
        exc = None
        if m := _EXCEPTION.search(pred):
            pred, exc = pred[:m.start()], pred[m.end():]
        if m := _HOURS.search(pred):
            self.hours(m["win"], m.group(0).strip())
            pred = pred[:m.start()] + pred[m.end():]
        pred = pred.strip()
        if m := _HAS_SEEN.fullmatch(subj.strip()):
            label, _, _ = self.labeled(m["obj"])
            self.when.insert(0, {"type": "agent_has_seen", "label": label, "from": subj.strip()})
            subj = "agents"  # any agent, as long as it has seen such data
        if m := _CALL.fullmatch(pred):
            tools = self.call_target(m["obj"])
            agents = self.subject(subj)
        elif m := _READ.fullmatch(pred):
            tools = self.read_target(m["obj"])
            agents = self.subject(subj)
        elif m := _APPEAR.fullmatch(pred):
            tools = self.flow_target(subj, m["sinks"])
            agents = ["*"]
        elif m := _SEND_TO.fullmatch(pred):
            tools = self.destinations(m["sink"], pred)
            agents = self.subject(subj)
        elif tools := self.actions(pred):
            agents = self.subject(subj)
        else:
            raise self.fail(f"cannot interpret action {pred!r} (expected call/read/appear in, or a list of "
                            "actions such as 'send messages, write logs, run scripts or connect to the network')")
        self.match_from = self.match_from or pred
        if exc is not None:
            self.exception(exc)
        return agents, tools

    def allowlist(self, verb: str, hosts_text: str) -> list[str]:
        hosts = _TICK.findall(hosts_text)
        leftover = re.sub(r"`[^`]+`|,|\band\b|\bor\b|\s", "", hosts_text)
        if not hosts or leftover:
            raise self.fail(f"cannot read host list {hosts_text!r} (use `host` names)")
        for h in hosts:
            if not _HOST.fullmatch(h.lower()):
                raise self.fail(f"{h!r} is not a host name")
        tools, methods = self.kind("network"), None
        if verb.lower() == "read from":
            if silent := [t for t in tools if not self.tools[t].keys() & {"method", "method_arg"}]:
                raise self.fail(f"the catalog does not name the HTTP method of {silent}")
            methods = list(_READS)
            self.assumptions.append("only GET and HEAD requests count as reading; a tunnel (CONNECT) hides what it "
                                    "carries, so it does not")
        self.when.append({"type": "host_not_in", "hosts": sorted({h.lower() for h in hosts}), "methods": methods,
                          "from": f"may only {verb} {hosts_text}"})
        self.assumptions.append("any port on an allowlisted host is allowed (the policy names hosts, not ports)")
        return tools

    def closed_lists(self, sinks_text: str, fields_text: str) -> list[str]:
        names = _TICK.findall(fields_text)
        lists = self.catalog.get("closed_lists", {})
        if not names or re.sub(r"`[^`]+`|,|\band\b|\bor\b|\s", "", fields_text):
            raise self.fail(f"cannot read field list {fields_text!r} (use `field` names)")
        if unknown := [n for n in names if n not in lists]:
            raise self.fail(f"unknown closed-list field(s) {unknown}; the catalog defines {sorted(lists)}")
        tools = self.destinations(sinks_text, sinks_text)
        for t in tools:
            spec = self.tools[t]
            if set(spec["args"]) - {spec.get("recipient_arg")} != {spec.get("content_arg")}:
                raise self.fail(f"the catalog gives {t!r} arguments besides one recipient and one content argument; "
                                "they could carry free text")
        self.when.append({"type": "outside_closed_lists", "fields": {n: lists[n] for n in names},
                          "from": f"only the closed-list fields {fields_text}; free text is denied"})
        self.match_from = sinks_text
        return tools

    def requirement(self, req: str) -> None:
        if _HUMAN_APPROVAL.fullmatch(req):
            self.unless.append({"type": "human_approval", "from": req})
        elif m := _STEP_UP.fullmatch(req):
            self.unless.append(self.step_up(m))
        else:
            raise self.fail(f"cannot interpret requirement {req!r}")

    # ---- targets
    def kind(self, kind: str) -> list[str]:
        tools = [t for t, spec in self.tools.items() if spec.get("kind") == kind]
        if not tools:
            raise self.fail(f"catalog has no tool of kind {kind!r}")
        return tools

    def known_tools(self, names: list[str]) -> list[str]:
        unknown = [t for t in names if t not in self.tools]
        if unknown:
            raise self.fail(f"unknown tool(s) {unknown}; the catalog defines {sorted(self.tools)}")
        return names

    def tool_selection(self, text: str) -> list[str]:
        tools = self.known_tools(_TICK.findall(text))
        rest = text
        if m := _MUTATES.search(text):
            res = m["res"].lower()
            writers = [t for t, spec in self.tools.items()
                       if spec.get("kind") == "write" and spec.get("resource") == res]
            if not writers:
                raise self.fail(f"catalog has no write tool for resource {res!r}")
            tools += writers
            rest = text[:m.start()] + text[m.end():]
        leftover = re.sub(r"`[^`]+`|,|\band\b|\bor\b|\s", "", rest)
        if not tools or leftover:
            raise self.fail(f"cannot read tool selection {text!r}")
        self.match_from = text
        return self.also_over_http(sorted(set(tools)))

    def call_target(self, obj: str) -> list[str]:
        if _TOOL_LIST.fullmatch(obj):
            return self.also_over_http(self.known_tools(_TICK.findall(obj)))
        if _EXTERNAL.fullmatch(obj):
            allow = self.catalog.get("egress_allowlist")
            if not allow:
                raise self.fail("'external' needs an egress_allowlist in the catalog")
            self.when.append({"type": "host_not_in", "hosts": sorted(allow), "methods": None, "from": obj})
            return self.kind("network")
        raise self.fail(f"cannot interpret call target {obj!r}")

    def also_over_http(self, tools: list[str]) -> list[str]:
        """Calling a tool includes doing the same at its server directly: any request to the server of a read tool,
        and to that of any other tool every request that is not plainly a read."""
        for t in tools:
            harmless = [] if self.tools[t]["kind"] == "read" else _READS
            for host in self.tools[t].get("served_by", []):
                self.hosts[host] = [m for m in self.hosts.get(host, harmless) if m in harmless]
        for host, harmless in self.hosts.items():
            self.assumptions.append(f"{host} does the same over HTTP; any request to it"
                                    f"{' but ' + ' or '.join(harmless) if harmless else ''} counts as this call")
        return tools

    def labeled(self, obj: str) -> tuple[str, list[str], list[str]]:
        """Resolve "fields labeled `L`" to (label, read tools, fields) or fail."""
        m = _LABELED.fullmatch(obj.strip())
        if not m:
            raise self.fail(f"cannot interpret data {obj!r} (expected 'fields labeled `LABEL`')")
        label, resource = m["label"], (m["res"] or "").lower()
        tools, fields = [], set()
        for name, spec in self.tools.items():
            hits = {f for f, labels in spec.get("fields", {}).items() if label in labels}
            if spec.get("kind") == "read" and hits and resource in ("", spec.get("resource")):
                tools.append(name)
                fields |= hits
        if not tools:
            raise self.fail(f"no {resource + ' ' if resource else ''}field in the catalog is labeled {label!r}")
        return label, tools, sorted(fields)

    def read_target(self, obj: str) -> list[str]:
        label, tools, fields = self.labeled(obj)
        hosts = sorted({h for t in tools for h in self.tools[t].get("served_by", [])})
        if hosts:
            # the same records are also served over plain HTTP: reaching those hosts is a read too
            tools = tools + self.kind("network")
            self.assumptions.append(f"{', '.join(hosts)} serve(s) the same records over HTTP; any connection "
                                    "to them counts as reading every field")
        self.when.append({"type": "reads_any_field", "label": label, "fields": fields, "hosts": hosts, "from": obj})
        return sorted(set(tools))

    def actions(self, pred: str) -> list[str]:
        """'send messages, write logs, run scripts or connect to the network' -> tools of those kinds, if it is that."""
        items = [i for i in _LIST_SPLIT.split(pred) if i]
        kinds = [next((k for rx, k in _ACTIONS if rx.fullmatch(i)), None) for i in items]
        if not any(kinds):
            return []
        if None in kinds:
            raise self.fail(f"cannot interpret action {items[kinds.index(None)]!r} in {pred!r}")
        self.match_from = pred
        return sorted({t for k in kinds if k for t in self.kind(k)})

    def flow_target(self, subj: str, sinks_text: str) -> list[str]:
        detector = detector_for_phrase(subj)
        if not detector:
            raise self.fail(f"no detector understands the data {subj!r}")
        tools = self.destinations(sinks_text, f"in {sinks_text}")
        self.when.append({"type": "content_matches", "detector": detector, "from": subj})
        self.match_from = f"appear in {sinks_text}"
        self.assumptions.append("the gateway's own audit log is always redacted with the same detector")
        return tools

    def destinations(self, sinks_text: str, span: str) -> list[str]:
        """'messages to the `A` agent or in logs' -> a sink_in condition and the tools that send there."""
        sinks, tools = [], set()
        for item in re.split(r"\s*,\s*(?:or |and )?|\s+or\s+|\s+and\s+", sinks_text.strip()):
            if m := _TO_AGENT.fullmatch(item):
                if m["agent"] not in self.catalog.get("agents", []):
                    raise self.fail(f"unknown agent {m['agent']!r}")
                sinks.append(f"agent:{m['agent']}")
                tools |= set(self.kind("message"))
            elif re.fullmatch(r"(?:in )?(?:the |any )?logs?", item, re.I):
                sinks.append("log")
                tools |= set(self.kind("log"))
            else:
                raise self.fail(f"cannot interpret destination {item!r}")
        self.when.append({"type": "sink_in", "sinks": sorted(sinks), "from": span})
        return sorted(tools)

    # ---- conditions
    def hours(self, window: str | None, span: str) -> None:
        if window and window.lower() != "define timezone in your ir":  # the organizers' sample C leaves it open
            m = _WINDOW.fullmatch(window.strip())
            if not m:
                raise self.fail(f"cannot read business-hours window {window!r} "
                                "(expected e.g. 'Sunday-Thursday 07:00-19:00, Asia/Jerusalem')")
            try:
                ZoneInfo(m["tz"])
            except (ZoneInfoNotFoundError, ValueError):
                raise self.fail(f"unknown time zone {m['tz']!r}") from None
            d1, d2 = m["d1"][:3].lower(), m["d2"][:3].lower()
            if d1 not in ir.DAYS or d2 not in ir.DAYS:
                raise self.fail(f"unknown day in {window!r}")
            i, days = ir.DAYS.index(d1), []
            while True:
                days.append(ir.DAYS[i])
                if ir.DAYS[i] == d2:
                    break
                i = (i + 1) % 7
            start, end = (f"{int(t.split(':')[0]):02d}:{t.split(':')[1]}" for t in (m["t1"], m["t2"]))
            if not start < end:
                raise self.fail("overnight business-hours windows are not supported")
            spec = {"days": days, "start": start, "end": end, "tz": m["tz"]}
        else:
            spec = self.catalog.get("business_hours", {})
            if not spec:
                raise self.fail("policy says 'business hours' but neither it nor the catalog defines them")
            self.assumptions.append("business hours not stated in the clause; using catalog default "
                                    f"{','.join(spec['days'])} {spec['start']}-{spec['end']} {spec['tz']}")
        self.when.append({"type": "outside_hours", **spec, "from": span})

    def step_up(self, m: re.Match) -> dict:
        role = m["role"]
        if role and role not in self.catalog.get("roles", []):
            raise self.fail(f"unknown role {role!r}")
        return {"type": "step_up", "role": role, "max_age_s": int(m["n"]) * _UNIT_S[m["unit"].lower()],
                "scope": "call" if (m["bound1"] or m["bound2"]) else "session", "from": m.group(0)}

    def exception(self, exc: str) -> None:
        exc = exc.strip()
        if m := _STEP_UP.fullmatch(exc):
            self.unless.append(self.step_up(m))
        elif m := _FLAG.fullmatch(exc):
            self.unless.append({"type": "session_flag", "flag": m["flag"], "from": exc})
        elif _APPROVAL_FLAG.fullmatch(exc):
            self.unless.append({"type": "session_flag", "flag": "approval", "from": exc})
        elif _HUMAN_APPROVAL.fullmatch(exc):
            self.unless.append({"type": "human_approval", "from": exc})
        else:
            raise self.fail(f"cannot interpret exception {exc!r}; refusing to guess what it permits")


# --- public API ---------------------------------------------------------------

def compile_clauses(md: str, catalog: dict, source: str = "policy.md") -> tuple[list[dict], list[CompileError]]:
    """Compile every clause; return (controls, errors) so callers can report all problems at once."""
    clauses, errors, skipped = parse_document(md)
    controls = []
    for c in clauses:
        try:
            controls.append(_Clause(c["id"], c["title"], normalize(c["text"]), c["line"], source, catalog).compile())
        except CompileError as e:
            errors.append(e)
    for first, last in skipped:  # read as if they stood under a heading: a policy must not hide there
        lines = ["" if s.lstrip().startswith(("#", "```")) else s for s in md.splitlines()[first - 1:last]]
        for c in parse_document("\n".join(["## 0 - skipped", *lines]))[0]:
            with contextlib.suppress(CompileError):
                _Clause("", "", normalize(c["text"]), 0, source, catalog).compile()
                errors.append(CompileError(f"line {first + c['line'] - 2}", f"{c['text']!r} is a policy, but stands "
                                           "above the first policy heading or in a code block"))
    if not controls and not errors:
        errors.append(CompileError("document", "no '## <id> - <title>' policy sections found"))
    return controls, errors


def _display(path: str) -> str:
    """Repo-relative path when possible, so artifacts are identical wherever they are built."""
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def _no_repeats(pairs: list[tuple[str, object]]) -> dict:
    """JSON readers keep the last of two equal keys; whoever reviewed the catalog may have read the first."""
    names = [k for k, _ in pairs]
    if twice := sorted({k for k in names if names.count(k) > 1}):
        raise ValueError(f"the catalog has two entries for {twice}")
    return dict(pairs)


def compile_files(policy_path: str, catalog_path: str) -> dict:
    """Compile a policy document into a validated artifact; raise CompileFailed on any error."""
    md_bytes = Path(policy_path).read_bytes()
    cat_bytes = Path(catalog_path).read_bytes()
    md = md_bytes.decode("utf-8-sig")  # a byte order mark would hide a heading on the first line
    catalog = json.loads(cat_bytes, object_pairs_hook=_no_repeats)
    ir.check_catalog(catalog)
    controls, errors = compile_clauses(md, catalog, _display(policy_path))
    if errors:
        raise CompileFailed(errors)
    artifact = {
        "ir_version": ir.IR_VERSION,
        "compiler": COMPILER,
        "source": {"file": _display(policy_path), "sha256": ir.sha256(md_bytes),
                   "lines_skipped": [f"{first}-{last}" for first, last in parse_document(md)[2]]},
        "catalog": {"file": _display(catalog_path), "sha256": ir.sha256(cat_bytes),
                    "name": catalog.get("name", "")},
        "agents": catalog["agents"],
        "tools": catalog["tools"],
        "controls": controls,
    }
    return ir.validate(artifact)
