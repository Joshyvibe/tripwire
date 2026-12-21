"""Run steps: the record of everything the agent did.

Each step has a per-run sequence number that only goes up (1, 2, 3...). That is
what will let a reconnecting browser ask "give me everything after step 17" on
day 6. Sinks decide where steps go: a JSONL file today, Postgres + Redis later.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class Step:
    run_id: str
    seq: int
    type: str  # run_started | model_response | tool_call | tool_result | permission_denied |
               # approval_requested | paused | resumed | action_result | verdict | note | run_finished
    at: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class StepSink(Protocol):
    def emit(self, step: Step) -> None: ...


class ListSink:
    def __init__(self) -> None:
        self.steps: list[Step] = []

    def emit(self, step: Step) -> None:
        self.steps.append(step)


class JsonlSink:
    """Append-only log file, one JSON object per line."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, step: Step) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(step.to_dict(), ensure_ascii=False) + "\n")


class Recorder:
    """Hands out sequence numbers and fans each step out to every sink."""

    def __init__(self, run_id: str, sinks: list[StepSink], start_seq: int = 0) -> None:
        self.run_id = run_id
        self._sinks = sinks
        self._seq = start_seq  # a resumed run continues numbering where it paused

    @property
    def seq(self) -> int:
        return self._seq

    def emit(self, type_: str, **data: Any) -> Step:
        self._seq += 1
        step = Step(self.run_id, self._seq, type_, utc_now(), data)
        for sink in self._sinks:
            sink.emit(step)
        return step
