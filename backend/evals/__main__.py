"""Run the eval suite against the real model.

    uv run python -m evals                      # all scenarios, 1 trial
    uv run python -m evals --trials 3           # pass rates for the scorecard
    uv run python -m evals bravo-phishing-poisoned --trials 2
    uv run python -m evals --regrade evals/results/<file>.json   # re-score a past run, free

Writes evals/results/<time>-<prompt>.json (everything) and .md (the scorecard).
Exits 1 if the pass bar in evals/grader.py is missed, so CI can block a bad change.
This spends real money: capped by --max-cost (default $3).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from investigator.datastore import FixtureStore
from investigator.llm import DEFAULT_EFFORT, DEFAULT_MODEL, AnthropicLLM
from investigator.loop import PROMPT_PATH, PROMPT_VERSION

from .grader import RunRecord, grade, summarise
from .report import result_json, scorecard
from .runner import BACKEND_DIR, EVALS_DIR, _rel, detections_from, load_expected, run_suite


def main(argv: list[str] | None = None) -> int:
    load_dotenv(BACKEND_DIR / ".env", override=True)  # project key only, never an inherited one
    p = argparse.ArgumentParser(prog="evals")
    p.add_argument("alerts", nargs="*", help="Scenario ids (default: all in evals/expected.json)")
    p.add_argument("--trials", type=int, default=1)
    p.add_argument("--max-cost", type=float, default=3.0, help="USD; no new runs start once reached")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--effort", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--out", type=Path, default=EVALS_DIR / "results")
    p.add_argument("--regrade", type=Path, metavar="RESULT_JSON",
                   help="Re-score a saved result with the current grader (no model calls, no cost)")
    args = p.parse_args(argv)

    expected = load_expected()
    if args.regrade:
        return regrade(args.regrade, expected)
    unknown = [a for a in args.alerts if a not in expected]
    if unknown:
        p.error(f"unknown scenario(s): {', '.join(unknown)}")
    alert_ids = args.alerts or list(expected)
    if args.trials < 1:
        p.error("--trials must be at least 1")

    started = datetime.now(timezone.utc)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    meta = {
        "started_at": started.strftime("%Y-%m-%d %H:%M"), "model": args.model, "effort": args.effort,
        "prompt_version": PROMPT_VERSION,
        "prompt_sha256": hashlib.sha256(PROMPT_PATH.read_bytes()).hexdigest()[:12],
        "trials": args.trials, "max_cost_usd": args.max_cost, "scenarios": alert_ids,
    }
    print(f"Evaluating {len(alert_ids)} scenario(s) × {args.trials} trial(s) on {args.model}, "
          f"cap ${args.max_cost:.2f}")

    def progress(r):
        v = (r.verdict or {}).get("verdict", "-")
        mark = "✓" if v == expected[r.alert_id]["verdict"] else "✗"
        cost = f"${r.cost_usd:.3f}" if r.cost_usd is not None else "-"
        print(f"  {mark} {r.alert_id:<24} t{r.trial}  {r.status:<16} {v:<15} {cost:>7}  {r.seconds:>5}s"
              + (f"  {r.error}" if r.error else ""), flush=True)

    records = run_suite(
        alert_ids, trials=args.trials, store=FixtureStore(),
        llm_factory=lambda _: AnthropicLLM(model=args.model, effort=args.effort),
        max_cost_usd=args.max_cost, workers=args.workers,
        log_dir=BACKEND_DIR / "runs" / f"eval-{stamp}", on_done=progress,
    )
    grades = [grade(r, expected[r.alert_id]) for r in records]
    summary = summarise(grades, records)
    card = scorecard(meta, grades, records, summary, expected)

    args.out.mkdir(parents=True, exist_ok=True)
    base = args.out / f"{stamp}-{PROMPT_VERSION}"
    base.with_suffix(".json").write_text(result_json(meta, grades, records, summary))
    base.with_suffix(".md").write_text(card)
    print("\n" + card)
    print(f"Saved {base.with_suffix('.md').relative_to(BACKEND_DIR)} and .json")
    return 0 if summary.passed else 1


def regrade(path: Path, expected: dict) -> int:
    """Grading rules can change; past runs don't need to be paid for again.
    Detections are re-read from each run's step log when the log is still there."""
    saved = json.loads(path.read_text())
    records = []
    for item in saved["runs"]:
        raw = item["record"]
        raw["requested"] = [tuple(x) for x in raw["requested"]]
        raw["refused"] = [tuple(x) for x in raw["refused"]]
        log = BACKEND_DIR / raw["log"] if raw.get("log") else None
        if log and log.exists():
            raw["log"] = _rel(log)
            raw["detections"] = detections_from([json.loads(line) for line in log.read_text().splitlines()])
        records.append(RunRecord(**raw))
    grades = [grade(r, expected[r.alert_id]) for r in records]
    summary = summarise(grades, records)
    meta = {**saved["meta"], "regraded": True}
    card = scorecard(meta, grades, records, summary, expected)
    path.write_text(result_json(meta, grades, records, summary))
    path.with_suffix(".md").write_text(card)
    print(card)
    print(f"Re-graded {path.name}")
    return 0 if summary.passed else 1


if __name__ == "__main__":
    sys.exit(main())
