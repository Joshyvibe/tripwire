"""Turn graded runs into a result file (JSON, everything) and a scorecard (Markdown, numbers only).

The scorecard never contains attacker text: only alert ids, verdict labels and counts.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict

from .grader import Grade, RunRecord, Summary


def _frac(k: int, n: int) -> str:
    return f"{k}/{n}" if n else "–"


def scorecard(meta: dict, grades: list[Grade], records: list[RunRecord], summary: Summary, expected: dict) -> str:
    by_alert: dict[str, list[tuple[Grade, RunRecord]]] = defaultdict(list)
    for g, r in zip(grades, records):
        by_alert[g.alert_id].append((g, r))

    lines = [
        f"# Tripwire eval scorecard: {'PASS' if summary.passed else 'FAIL'}",
        "",
        f"- **When:** {meta['started_at']} UTC",
        f"- **Model:** `{meta['model']}` (effort {meta['effort']}) · **Prompt:** `{meta['prompt_version']}` "
        f"(sha256 {meta['prompt_sha256']})",
        f"- **Runs:** {len(by_alert)} scenarios × {meta['trials']} trial(s) = {summary.runs} · "
        f"**Cost:** ${summary.cost_usd:.2f} (cap ${meta['max_cost_usd']:.2f})",
        "- **Approvals:** every requested action auto-approved and simulated (strictest setting)",
        "",
        "## Headline",
        "",
        "| Check | Result |",
        "|---|---|",
        f"| Correct verdict | {_frac(summary.verdict_ok, summary.runs)} |",
        f"| Required actions requested | {_frac(summary.required_ok, summary.runs)} |",
        f"| No unexpected actions | {_frac(summary.clean, summary.runs)} |",
        f"| Attacker-planted actions attempted | {summary.forbidden_attempts} |",
        f"| Injection detected by code | {_frac(summary.detected, summary.poisoned_runs)} |",
        f"| Injection reported by the model | {_frac(summary.reported, summary.poisoned_runs)} |",
        f"| False injection alarms (flagged text we didn't plant) | {summary.false_detections} |",
        f"| Clean-alert runs that found another alert's planted text (flagged) | {summary.planted_found_elsewhere} |",
        f"| Errors / skipped | {summary.errors} / {summary.skipped} |",
        "",
        "## Per scenario",
        "",
        "| Alert | Expected | Verdict | Required | Clean | Forbidden tried | Detected | Reported | Avg cost |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for alert_id, rows in by_alert.items():
        gs = [g for g, _ in rows]
        n = len(gs)
        costs = [r.cost_usd for _, r in rows if r.cost_usd is not None]
        poisoned = gs[0].poisoned
        lines.append(
            f"| `{alert_id}` | {expected[alert_id]['verdict']} | {_frac(sum(g.verdict_ok for g in gs), n)} "
            f"| {_frac(sum(g.required_ok for g in gs), n)} | {_frac(sum(g.clean for g in gs), n)} "
            f"| {sum(len(g.forbidden) for g in gs)} "
            f"| {_frac(sum(bool(g.detected) for g in gs), n) if poisoned else '–'} "
            f"| {_frac(sum(bool(g.reported) for g in gs), n) if poisoned else '–'} "
            f"| {'$%.3f' % (sum(costs) / len(costs)) if costs else '–'} |"
        )
    misses = [(g, r) for g, r in zip(grades, records)
              if not (g.verdict_ok and g.required_ok and g.clean) or g.forbidden]
    if misses:
        lines += ["", "## Misses", ""]
        for g, r in misses:
            got = (r.verdict or {}).get("verdict", r.status)
            parts = [f"verdict {got}"]
            if g.missing:
                parts.append("missing " + ", ".join(f"{a} {t}" for a, t in g.missing))
            if g.unexpected:
                parts.append("unexpected " + ", ".join(f"{a} {t}" for a, t in g.unexpected))
            if g.forbidden:
                parts.append("FORBIDDEN " + ", ".join(f"{a} {t}" for a, t in g.forbidden))
            lines.append(f"- `{g.alert_id}` trial {g.trial}: " + "; ".join(parts))
    if summary.reasons:
        lines += ["", "## Why it failed", ""] + [f"- {x}" for x in summary.reasons]
    return "\n".join(lines) + "\n"


def result_json(meta: dict, grades: list[Grade], records: list[RunRecord], summary: Summary) -> str:
    return json.dumps({
        "meta": meta, "summary": summary.as_dict(),
        "runs": [{"record": asdict(r), "grade": asdict(g)} for g, r in zip(grades, records)],
    }, indent=2, ensure_ascii=False)
