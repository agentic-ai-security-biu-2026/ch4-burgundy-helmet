"""policyc command line: compile | explain | prove | check | serve | health | egress | sandbox | audit | evidence."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from http.client import HTTPConnection

from . import audit, emit, evidence, explain, ir, prove
from .compiler import CompileFailed, compile_files
from .pdp import Session, args_digest, decide

_TOKENS = ("AGENT_TOKEN", "ADMIN_TOKEN", "PROXY_TOKEN", "SANDBOX_TOKEN")


def _clock_from_env() -> tuple[Callable[[], float], str]:
    """POLICYC_NOW pins the gateway's start time (demo/test only); the clock then runs normally."""
    pinned = os.environ.get("POLICYC_NOW")
    if not pinned:
        return time.time, "system"
    offset = datetime.fromisoformat(pinned).timestamp() - time.time()
    print(f"WARNING: clock pinned to start at {pinned} (POLICYC_NOW); audit entries say clock=pinned",
          file=sys.stderr)
    return (lambda: time.time() + offset), "pinned"


def cmd_compile(a: argparse.Namespace) -> int:
    try:
        artifact = compile_files(a.policy, a.catalog)
    except CompileFailed as e:
        print(f"compile FAILED ({len(e.errors)} clause(s)); nothing was written:", file=sys.stderr)
        for err in e.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as e:  # an unreadable file or a malformed catalog
        print(f"compile FAILED; nothing was written: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(emit.report(artifact))
    for path in emit.write_all(artifact, a.out):
        print(f"wrote {path}")
    return 0


def cmd_explain(a: argparse.Namespace) -> int:
    artifact, _ = ir.load(a.controls)
    print(explain.explain(artifact))
    return 0


def cmd_prove(a: argparse.Namespace) -> int:
    """Generate and run the tests of every control; exit 1 if the decision point fails any of them."""
    artifact, _ = ir.load(a.controls)
    results = prove.run(artifact)
    for control in artifact["controls"]:
        mine = [(c, ok) for c, ok in results if c.control == control["id"]]
        denies = sum(c.deny for c, _ in mine)
        print(f"{control['id']:<5} {denies} calls it must deny, {len(mine) - denies} it must let pass: "
              f"{'ok' if all(ok for _, ok in mine) else 'FAILED'}")
        for c, ok in mine:
            if a.list or not ok:
                print(f"      {'ok ' if ok else 'BAD'} {'deny' if c.deny else 'pass'}  {c.tool:<20} {c.what}")
    failed = sum(not ok for _, ok in results)
    print(f"{len(results)} generated tests, {failed} failed")
    return 1 if failed else 0


def cmd_check(a: argparse.Namespace) -> int:
    """Offline decision for one call: no server, no network. Prints the decision as JSON."""
    artifact, _ = ir.load(a.controls)
    now = datetime.fromisoformat(a.at).timestamp() if a.at else time.time()
    args = json.loads(a.args)
    session = Session(id="offline", agent=a.agent, created=now)
    for spec in a.step_up:
        spec, bound, scope = spec.partition(":")
        role, _, age = spec.partition("@")
        up = {"role": role, "user": "offline", "at": now - float(age or 0)}
        if bound and scope == "call":
            up.update(tool=a.tool, args_sha256=args_digest(args), used=False)
        session.step_ups.append(up)
    for flag in a.flag:
        session.flags[flag] = {"by": "offline", "reason": "check", "at": now, "expires": now + 1}
    for label in a.seen:
        session.seen[label] = {"at": now, "via": "offline"}
    d = decide(artifact, a.tool, args, session, now)
    print(json.dumps({"decision": "allow" if d.allow else "deny", "denied_by": d.denials,
                      "exceptions": d.exceptions}, indent=2))
    return 0 if d.allow else 3


def cmd_serve(a: argparse.Namespace) -> int:
    from .pep import Gateway, serve
    artifact, sha = ir.load(a.controls)
    clock, label = _clock_from_env()
    env = os.environ
    if any(env.get(name, "").startswith("demo-") for name in _TOKENS):
        print("WARNING: running with the public demo tokens of compose.yaml; `make tokens` writes random ones to .env",
              file=sys.stderr)
    log = audit.AuditLog(a.audit, clock, receipt=lambda head: print("audit receipt", head, flush=True))
    gw = Gateway(artifact, sha, log, agent_token=env.get("AGENT_TOKEN", ""),
                 admin_token=env.get("ADMIN_TOKEN", ""), proxy_token=env.get("PROXY_TOKEN", ""),
                 upstream=a.upstream, upstream_token=env.get("GATEWAY_TOKEN", ""),
                 sandbox=a.sandbox, sandbox_token=env.get("SANDBOX_TOKEN", ""), clock=clock, clock_label=label)
    print(f"policyc PEP on :{a.port} enforcing {[c['id'] for c in artifact['controls']]} "
          f"(controls sha256 {sha[:16]})", flush=True)
    serve(gw, port=a.port).serve_forever()
    return 0


def cmd_health(a: argparse.Namespace) -> int:
    gateway = HTTPConnection("127.0.0.1", a.port, timeout=5)
    gateway.request("GET", "/healthz")  # raises, so the exit status is 1, if nothing listens
    return 0 if gateway.getresponse().status == 200 else 1


def cmd_egress(a: argparse.Namespace) -> int:
    from .egress import EgressProxy, pdp_client
    print(f"policyc egress proxy on :{a.port}, deciding via {a.pdp}", flush=True)
    EgressProxy(("0.0.0.0", a.port), pdp_client(a.pdp, os.environ.get("PROXY_TOKEN", ""))).serve_forever()
    return 0


def cmd_sandbox(a: argparse.Namespace) -> int:
    from .sandbox import container_wipe, serve
    print(f"policyc sandbox runner on :{a.port}, egress via {a.proxy}", flush=True)
    serve(os.environ.get("SANDBOX_TOKEN", ""), a.proxy, port=a.port, wipe=container_wipe).serve_forever()
    return 0


def cmd_audit(a: argparse.Namespace) -> int:
    output = re.sub(r"\x1b\[[\d;]*m", "", sys.stdin.read()) if a.receipts else ""  # podman-compose colours it
    receipts = re.findall(r"audit receipt ([0-9a-f]+)", output)
    ok, n, head, error = audit.verify(a.file, receipts)
    checked = f", {len(receipts)} receipts checked" if a.receipts else ""
    if a.action == "verify":
        print(f"{'OK' if ok else 'BROKEN'}: {n} entries verified{checked}; head {head[:16]}"
              + (f"; {error}" if error else ""))
        return 0 if ok else 2
    clauses = {}
    if a.controls:
        artifact, _ = ir.load(a.controls)
        clauses = {c["id"]: c for c in artifact["controls"]}
    for e in audit.entries(a.file, n) if n else ():  # nothing past the point where the chain breaks
        when = datetime.fromtimestamp(e["ts"], UTC).strftime("%Y-%m-%d %H:%M:%SZ")
        if e["event"] != "tool.call":
            detail = {k: v for k, v in e.items() if k not in ("seq", "ts", "event", "prev", "hash", "session")}
            print(f"#{e['seq']:<3} {when}  {e['event']:<15} {json.dumps(detail)}")
            continue
        tool = ascii(e["tool"])[1:-1]  # an agent chooses this name: escape newlines and terminal codes
        print(f"#{e['seq']:<3} {when}  {e['decision'].upper():<5} {tool:<20} agent={e['agent']} via={e['via']}")
        for d in e["denied_by"]:
            print(f"       denied by {d['control']}: {d['reason']}")
            if d["control"] in clauses:
                c = clauses[d["control"]]
                print(f"       clause ({c['source']['file']}:{c['source']['line']}): \"{c['text']}\"")
        for x in e["exceptions"]:
            print(f"       allowed by exception to {x['control']} via {x['via']}: {json.dumps(x['detail'])}")
        for agent, labels in e.get("exposes", {}).items():
            print(f"       {agent} has now seen {', '.join(labels)} data")
    print(f"chain: {'OK' if ok else 'BROKEN'} ({n} entries{checked}){'; ' + error if error else ''}")
    return 0 if ok else 2


def cmd_evidence(a: argparse.Namespace) -> int:
    ok = evidence.write(a.controls, a.tests, a.demo, a.out)
    print(f"wrote {a.out}: {'every control has passing evidence' if ok else 'EVIDENCE INCOMPLETE OR FAILING'}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="policyc", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("compile", help="compile English policies into build artifacts")
    c.add_argument("policy")
    c.add_argument("--catalog", required=True)
    c.add_argument("--out", default="build")
    c.set_defaults(func=cmd_compile)

    c = sub.add_parser("explain", help="back-translate compiled controls into plain English")
    c.add_argument("--controls", default="build/controls.json")
    c.set_defaults(func=cmd_explain)

    c = sub.add_parser("prove", help="generate tests for every control from the IR and run them")
    c.add_argument("--controls", default="build/controls.json")
    c.add_argument("--list", action="store_true", help="print every generated test")
    c.set_defaults(func=cmd_prove)

    c = sub.add_parser("check", help="offline decision for one tool call (exit 0 allow, 3 deny)")
    c.add_argument("--controls", default="build/controls.json")
    c.add_argument("--tool", required=True)
    c.add_argument("--args", default="{}")
    c.add_argument("--agent", default="clinical-assistant")
    c.add_argument("--at", help="ISO time, e.g. 2026-12-22T22:30:00+02:00")
    c.add_argument("--step-up", action="append", default=[], metavar="ROLE@AGE_S[:call]",
                   help="a step-up AGE_S seconds ago; ':call' binds it to the call being checked")
    c.add_argument("--flag", action="append", default=[], help="an active session flag, e.g. break_glass")
    c.add_argument("--seen", action="append", default=[], metavar="LABEL",
                   help="the agent has already read or received data with this label, e.g. PII")
    c.set_defaults(func=cmd_check)

    c = sub.add_parser("serve", help="run the policy enforcement point (PEP)")
    c.add_argument("--controls", default="build/controls.json")
    c.add_argument("--audit", default="audit/audit.jsonl")
    c.add_argument("--port", type=int, default=8091)
    c.add_argument("--upstream", default="", help="lab MCP gateway stub, e.g. http://mcp-gateway:8090")
    c.add_argument("--sandbox", default="", help="sandbox runner, e.g. http://sandbox:8092")
    c.set_defaults(func=cmd_serve)

    c = sub.add_parser("health", help="exit 0 if the PEP answers (the container's health check)")
    c.add_argument("--port", type=int, default=8091)
    c.set_defaults(func=cmd_health)

    c = sub.add_parser("egress", help="run the egress proxy for the script sandbox")
    c.add_argument("--pdp", required=True, help="PEP base URL, e.g. http://pep:8091")
    c.add_argument("--port", type=int, default=3128)
    c.set_defaults(func=cmd_egress)

    c = sub.add_parser("sandbox", help="run the script sandbox runner")
    c.add_argument("--proxy", default="egress:3128")
    c.add_argument("--port", type=int, default=8092)
    c.set_defaults(func=cmd_sandbox)

    c = sub.add_parser("audit", help="verify or show the hash-chained audit log")
    c.add_argument("action", choices=["verify", "show"])
    c.add_argument("file")
    c.add_argument("--controls", help="artifact to quote clauses from (show)")
    c.add_argument("--receipts", action="store_true", help="read the gateway's output (docker compose logs pep) from "
                   "standard input; every entry it printed a receipt for must still be in the log")
    c.set_defaults(func=cmd_audit)

    c = sub.add_parser("evidence", help="write the clause -> control -> proof matrix (EVIDENCE.md)")
    c.add_argument("--controls", default="build/controls.json")
    c.add_argument("--tests", default="build/evidence/tests.json", help="written by pytest --evidence=FILE")
    c.add_argument("--demo", default="build/evidence/demo.json", help="written by run_demo.py --json (optional)")
    c.add_argument("--out", default="EVIDENCE.md")
    c.set_defaults(func=cmd_evidence)

    a = p.parse_args(argv)
    try:
        return a.func(a)
    except ir.IRError as e:  # a damaged or an outdated artifact
        print(f"policyc: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
