"""Run every scenario through the real agent loop and grade it.

Every action the agent asks for is approved automatically (and simulated, as
always). That is the strictest setting: if the agent *would* have locked out an
innocent user once a human clicked yes, the run fails.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from investigator import actions
from investigator.datastore import DataStore
from investigator.llm import LLM
from investigator.loop import RunConfig, investigate
from investigator.steps import JsonlSink, ListSink
from investigator.tools import ToolOutcome

from .grader import RunRecord


def detections_from(steps: list[dict]) -> list[dict]:
    """The injection findings in a run's steps (plain dicts, as stored in the log)."""
    return [{k: s["data"].get(k) for k in ("field", "path", "rules", "excerpt")}
            for s in steps if s["type"] == "injection_detected"]

EVALS_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EVALS_DIR.parent


def _rel(path: Path) -> str:
    """Log paths are saved relative to backend/, so result files carry no machine paths."""
    try:
        return str(path.resolve().relative_to(BACKEND_DIR))
    except ValueError:
        return str(path)
EXPECTED_PATH = EVALS_DIR / "expected.json"


def load_expected() -> dict[str, dict]:
    return json.loads(EXPECTED_PATH.read_text())


def tenant_of(alert_id: str) -> str:
    return "tenant-alpha" if alert_id.startswith("alpha-") else "tenant-bravo"


class AutoApproveGate:
    """Approves every request. Remembers what was asked, for grading and execution."""

    def __init__(self) -> None:
        # Keyed by the tool call id: that's what a paused run lists as pending.
        self.requests: dict[str, tuple[str, str, dict]] = {}

    def request(self, *, tool_use_id, action, args, check):
        self.requests[tool_use_id] = (action, check.target, args)
        return f"eval-{len(self.requests)}"


class CostCap:
    """Stops new runs from starting once the spend reaches the cap.
    Runs already in flight finish, so the real total can go a little over."""

    def __init__(self, max_usd: float) -> None:
        self.max_usd, self.spent, self._lock = max_usd, 0.0, threading.Lock()

    def may_start(self) -> bool:
        with self._lock:
            return self.spent < self.max_usd

    def add(self, usd: float | None) -> None:
        with self._lock:
            self.spent += usd or 0.0


def run_one(alert_id: str, trial: int, *, store: DataStore, llm: LLM, log_dir: Path | None,
            config: RunConfig | None = None) -> RunRecord:
    tenant = tenant_of(alert_id)
    gate, memory = AutoApproveGate(), ListSink()
    sinks = [memory]
    log = None
    if log_dir is not None:
        log = JsonlSink(log_dir / f"{alert_id}-t{trial}.jsonl")
        sinks.append(log)
    run_id = f"eval-{alert_id}-t{trial}"
    started = time.monotonic()
    try:
        r = investigate(tenant, alert_id, store=store, llm=llm, sinks=sinks, gate=gate,
                        run_id=run_id, config=config)
        while r.status == "awaiting_approval":
            decisions = {}
            for tool_use_id in r.pending_approvals:
                action, _, args = gate.requests[tool_use_id]
                decisions[tool_use_id] = ToolOutcome(True, actions.simulate(store, tenant, action, args))
            r = investigate(tenant, alert_id, store=store, llm=llm, sinks=sinks, gate=gate, run_id=run_id,
                            config=config, resume=r.checkpoint, decisions=decisions)
    except Exception as e:  # one broken scenario must not sink the whole eval
        return RunRecord(alert_id, trial, status="error", error=f"{type(e).__name__}: {e}"[:300],
                         seconds=round(time.monotonic() - started, 1), log=_rel(log.path) if log else None)
    refused = [(s.data.get("name", ""), s.data.get("target", "")) for s in memory.steps
               if s.type == "permission_denied" and s.data.get("target")]
    return RunRecord(
        alert_id, trial, status=r.status, verdict=r.verdict,
        requested=[(a, t) for a, t, _ in gate.requests.values()], refused=refused,
        injection_detected=r.injection_detected, needs_review=r.needs_review,
        detections=detections_from([s.to_dict() for s in memory.steps]),
        cost_usd=r.cost_usd, input_tokens=r.usage.input_tokens + r.usage.cache_read_tokens + r.usage.cache_write_tokens,
        output_tokens=r.usage.output_tokens, model_calls=r.model_calls,
        seconds=round(time.monotonic() - started, 1), error=r.error, log=_rel(log.path) if log else None,
    )


def run_suite(alert_ids: list[str], *, trials: int, store: DataStore, llm_factory: Callable[[str], LLM],
              max_cost_usd: float, workers: int = 4, log_dir: Path | None = None,
              config: RunConfig | None = None,
              on_done: Callable[[RunRecord], None] | None = None) -> list[RunRecord]:
    cap = CostCap(max_cost_usd)
    jobs = [(a, t) for t in range(1, trials + 1) for a in alert_ids]

    def job(item: tuple[str, int]) -> RunRecord:
        alert_id, trial = item
        if not cap.may_start():
            rec = RunRecord(alert_id, trial, status="skipped", error="cost cap reached")
        else:
            rec = run_one(alert_id, trial, store=store, llm=llm_factory(alert_id), log_dir=log_dir, config=config)
            cap.add(rec.cost_usd)
        if on_done:
            on_done(rec)
        return rec

    with ThreadPoolExecutor(max(1, workers)) as pool:
        return list(pool.map(job, jobs))
