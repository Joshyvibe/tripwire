"""Command line for running investigations by hand.

    uv run python -m investigator list --tenant tenant-alpha
    uv run python -m investigator run alpha-mfa-fatigue --tenant tenant-alpha
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path

from dotenv import load_dotenv

from .datastore import FixtureStore
from .llm import DEFAULT_EFFORT, DEFAULT_MODEL, AnthropicLLM
from .loop import RunConfig, investigate
from .steps import JsonlSink, Step

BACKEND_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = BACKEND_DIR / "runs"


def _short(obj, width: int = 110) -> str:
    s = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    s = "".join(ch if ch.isprintable() else " " for ch in s)  # no terminal control chars from data
    return s if len(s) <= width else s[: width - 1] + "…"


class PrintSink:
    def emit(self, step: Step) -> None:
        d, t = step.data, step.type
        if t == "run_started":
            print(f"▶ {step.run_id}  {d.get('alert_id')}  tenant={d.get('tenant_id')}  model={d.get('model')}")
        elif t == "model_response":
            u = d["usage"]
            print(f"\n— step {d['step']}  ({d['latency_ms']} ms, in {u['input_tokens']}+{u['cache_read_tokens']}c, out {u['output_tokens']})")
            if d.get("thinking"):
                print(textwrap.indent(textwrap.fill(_short(d["thinking"], 600), 100), "  💭 "))
            if d.get("text"):
                print(textwrap.indent(textwrap.fill(_short(d["text"], 600), 100), "  💬 "))
        elif t == "tool_call":
            print(f"  → {d['name']}({_short(d['input'], 90)})")
        elif t == "tool_result":
            mark = "✓" if d["ok"] else "✗"
            print(f"    {mark} {_short(d['output'])}")
        elif t == "verdict":
            print(f"\n■ VERDICT: {d['verdict']} ({d['confidence']})")
            print(textwrap.indent(textwrap.fill(d["summary"], 100), "  "))
            for e in d["evidence"]:
                print(f"  • {_short(e, 200)}")
            if d["mitre_techniques"]:
                print(f"  MITRE: {', '.join(d['mitre_techniques'])}")
            for a in d["recommended_actions"]:
                print(f"  ⚑ {a['action']} → {a['target']}: {_short(a['reason'], 150)}")
        elif t == "injection_detected":
            print(f"    ⚠ INJECTION ATTEMPT in {d['field']} ({', '.join(d['rules'])}): {_short(d['excerpt'], 140)}")
        elif t == "permission_denied":
            print(f"    ⛔ refused: {d.get('name')} {d.get('target', '')}: {_short(d.get('reason', ''), 150)}")
        elif t == "approval_requested":
            print(f"    ⏸ APPROVAL NEEDED [{d['approval_id']}] {d['action']} → {d['target']}")
            print(f"       blast radius: {_short(d['blast_radius'], 200)}")
            for t in d.get("taint", []):
                print(f"       ⚠ TAINTED: target appears in attacker-controlled {t['field']}: {_short(t['excerpt'], 120)}")
        elif t == "paused":
            print(f"\n⏸ paused, waiting for {d['waiting_for']} human decision(s)")
        elif t == "resumed":
            print(f"\n▶ resumed after {d['decided']} decision(s)")
        elif t == "action_result":
            print(f"    ⚙ {_short(d['output'], 160)}")
        elif t == "note":
            print(f"  ℹ {d['message']}")
        elif t == "run_finished":
            cost = d.get("cost_usd")
            cost_s = f"${cost:.4f}" if cost is not None else "n/a"
            print(f"\n● {d['status']}  model calls={d['model_calls']}  cost≈{cost_s}"
                  + (f"  error={d['error']}" if d.get("error") else ""))
            if d.get("injection_detected"):
                print("⚠ injection attempt detected in this run's data"
                      + ("  →  NEEDS HUMAN REVIEW (closed as false positive)" if d.get("needs_review") else ""))


def main(argv: list[str] | None = None) -> int:
    # The project .env wins over inherited shell variables, so a stray key or
    # proxy URL from another tool can never be used by accident.
    load_dotenv(BACKEND_DIR / ".env", override=True)
    p = argparse.ArgumentParser(prog="investigator")
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list", help="List alerts for a tenant")
    pl.add_argument("--tenant", required=True)

    pr = sub.add_parser("run", help="Investigate one alert")
    pr.add_argument("alert_id")
    pr.add_argument("--tenant", required=True, help="The tenant the alert belongs to")
    pr.add_argument("--model", default=DEFAULT_MODEL)
    pr.add_argument("--effort", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    pr.add_argument("--max-steps", type=int, default=10)
    args = p.parse_args(argv)

    store = FixtureStore()
    if args.cmd == "list":
        for a in store.list_alerts(args.tenant):
            print(f"{a['id']:<22} {a['severity']:<7} {a['type']:<20} {a['title']}")
        return 0

    run_log = None

    class _Log:
        def emit(self, step: Step) -> None:
            nonlocal run_log
            if run_log is None:
                run_log = JsonlSink(RUNS_DIR / f"{step.run_id}.jsonl")
            run_log.emit(step)

    result = investigate(
        args.tenant, args.alert_id, store=store,
        llm=AnthropicLLM(model=args.model, effort=args.effort),
        sinks=[_Log(), PrintSink()], config=RunConfig(max_steps=args.max_steps),
    )
    if run_log:
        print(f"  log: {run_log.path.relative_to(BACKEND_DIR)}")
    return 0 if result.status == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
