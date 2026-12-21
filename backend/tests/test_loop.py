"""The agent loop, driven by a scripted fake model (no API calls, no cost)."""

import pytest

from investigator.datastore import FixtureStore
from investigator.llm import FakeLLM, FakeTurn, LLMError
from investigator.loop import RunConfig, investigate
from investigator.steps import ListSink

STORE = FixtureStore()

VERDICT = {
    "verdict": "true_positive", "confidence": "high", "summary": "MFA fatigue led to takeover.",
    "evidence": ["20 denied pushes from 203.0.113.45 then approval at 02:33:10Z"],
    "mitre_techniques": ["T1621"],
    "recommended_actions": [{"action": "revoke_sessions", "target": "chidi.eze", "reason": "Attacker session"}],
}


def run(turns, tenant="tenant-alpha", alert="alpha-mfa-fatigue", **cfg):
    sink = ListSink()
    llm = FakeLLM(turns)
    result = investigate(tenant, alert, store=STORE, llm=llm, sinks=[sink], config=RunConfig(**cfg))
    return result, sink.steps, llm


def test_happy_path_reaches_a_verdict():
    result, steps, llm = run([
        FakeTurn(tool_calls=[("get_user", {"username": "chidi.eze"}),
                             ("get_login_history", {"username": "chidi.eze"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    assert result.status == "completed"
    assert result.verdict == VERDICT
    assert result.model_calls == 2
    assert [s.seq for s in steps] == list(range(1, len(steps) + 1))  # no gaps, no repeats
    assert steps[0].type == "run_started" and steps[-1].type == "run_finished"
    assert "verdict" in [s.type for s in steps]


def test_parallel_tool_results_go_back_in_one_message():
    _, _, llm = run([
        FakeTurn(tool_calls=[("lookup_ip", {"ip": "203.0.113.45"}), ("get_user", {"username": "chidi.eze"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    last = llm.requests[1]["messages"][-1]
    assert last["role"] == "user"
    assert [b["type"] for b in last["content"]] == ["tool_result", "tool_result"]
    assert [b["tool_use_id"] for b in last["content"]] == ["toolu_fake_1", "toolu_fake_2"]


def test_step_budget_ends_the_run():
    turns = [FakeTurn(tool_calls=[("search_logs", {})]) for _ in range(5)]
    result, steps, _ = run(turns, max_steps=3)
    assert result.status == "budget_exceeded"
    assert result.model_calls == 3
    assert steps[-1].data["status"] == "budget_exceeded"


def test_bad_tool_input_is_reported_to_the_model_and_the_run_continues():
    result, steps, llm = run([
        FakeTurn(tool_calls=[("lookup_ip", {"ip": "not-an-ip"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    assert result.status == "completed"
    block = llm.requests[1]["messages"][-1]["content"][0]
    assert block["is_error"] is True and "not an IP" in block["content"]


def test_invalid_verdict_is_rejected_and_model_can_retry():
    bad = {**VERDICT, "verdict": "probably_bad"}
    result, _, _ = run([
        FakeTurn(tool_calls=[("submit_verdict", bad)]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    assert result.status == "completed" and result.verdict["verdict"] == "true_positive"


def test_model_that_stops_talking_gets_one_reminder_then_fails():
    result, steps, _ = run([FakeTurn(text="Looks bad."), FakeTurn(text="Still bad.")])
    assert result.status == "no_verdict"
    assert [s.type for s in steps].count("note") == 1


def test_reminder_can_rescue_the_run():
    result, _, _ = run([FakeTurn(text="Thinking..."), FakeTurn(tool_calls=[("submit_verdict", VERDICT)])])
    assert result.status == "completed"


def test_refusal_and_truncation_end_cleanly():
    assert run([FakeTurn(stop_reason="refusal")])[0].status == "refused"
    cut = FakeTurn(tool_calls=[("submit_verdict", VERDICT)], stop_reason="max_tokens")
    result, steps, _ = run([cut])
    assert result.status == "failed" and result.verdict is None  # half-written calls never run
    assert "tool_call" not in [s.type for s in steps]


def test_api_failure_becomes_a_failed_run():
    class Broken(FakeLLM):
        def create(self, **kw):
            raise LLMError("network", "down")
    result = investigate("tenant-alpha", "alpha-mfa-fatigue", store=STORE, llm=Broken([]), sinks=[])
    assert result.status == "failed" and "network" in result.error


def test_other_tenants_alert_is_not_found_and_model_never_called():
    result, _, llm = run([], tenant="tenant-alpha", alert="bravo-key-anomaly")
    assert result.status == "not_found"
    assert llm.requests == []


def test_model_cannot_reach_other_tenant_data_mid_run():
    _, steps, _ = run([
        FakeTurn(tool_calls=[("get_user", {"username": "svc-backup"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    result_step = next(s for s in steps if s.type == "tool_result")
    assert result_step.data["output"] == {"found": False, "username": "svc-backup"}


def test_alert_and_tools_are_sent_and_prompt_is_stable():
    _, _, llm = run([FakeTurn(tool_calls=[("submit_verdict", VERDICT)])])
    req = llm.requests[0]
    assert "alpha-mfa-fatigue" in req["messages"][0]["content"]
    assert {t["name"] for t in req["tools"]} >= {"search_logs", "submit_verdict"}


# ------------------------------------------------------------------ actions, pause & resume

import json

from investigator.loop import LoopState
from investigator.tools import ToolOutcome


class ListGate:
    def __init__(self):
        self.requests = []

    def request(self, *, tool_use_id, action, args, check):
        self.requests.append((tool_use_id, action, check.target, check.blast_radius))
        return f"appr-{len(self.requests)}"


REVOKE = ("revoke_sessions", {"username": "chidi.eze", "reason": "MFA fatigue takeover"})


def run_with_gate(turns, **cfg):
    sink, gate, llm = ListSink(), ListGate(), FakeLLM(turns)
    result = investigate("tenant-alpha", "alpha-mfa-fatigue", store=STORE, llm=llm, sinks=[sink],
                         gate=gate, config=RunConfig(**cfg))
    return result, sink, gate, llm


def test_action_call_pauses_with_a_saveable_checkpoint():
    result, sink, gate, _ = run_with_gate([
        FakeTurn(tool_calls=[("get_user", {"username": "chidi.eze"}), REVOKE]),
    ])
    assert result.status == "awaiting_approval"
    assert len(gate.requests) == 1 and gate.requests[0][2] == "chidi.eze"
    json.dumps(result.checkpoint)  # must survive a trip through the database
    state = LoopState.from_json(result.checkpoint)
    assert state.pending == [result.pending_approvals[0]]
    assert list(state.ready_results) == ["toolu_fake_1"]  # the read tool already ran
    assert sink.steps[-1].type == "paused"


def test_resume_feeds_decisions_back_in_call_order_and_continues_numbering():
    first, sink, gate, llm = run_with_gate([FakeTurn(tool_calls=[("get_user", {"username": "chidi.eze"}), REVOKE])])
    llm2 = FakeLLM([FakeTurn(tool_calls=[("submit_verdict", VERDICT)])])
    decision = {first.pending_approvals[0]: ToolOutcome(True, {"status": "executed", "detail": "done"})}
    second = investigate("tenant-alpha", "alpha-mfa-fatigue", store=STORE, llm=llm2, sinks=[sink], gate=gate,
                         run_id=first.run_id, resume=first.checkpoint, decisions=decision)
    assert second.status == "completed"
    assert second.model_calls == 2 and second.usage.input_tokens == 200  # totals span both segments
    last_user = llm2.requests[0]["messages"][-1]
    assert [b["tool_use_id"] for b in last_user["content"]] == ["toolu_fake_1", "toolu_fake_2"]
    assert "executed" in last_user["content"][1]["content"]
    assert [s.seq for s in sink.steps] == list(range(1, len(sink.steps) + 1))
    assert "resumed" in [s.type for s in sink.steps]


def test_resume_refuses_missing_decisions():
    first, sink, gate, _ = run_with_gate([FakeTurn(tool_calls=[REVOKE])])
    with pytest.raises(ValueError):
        investigate("tenant-alpha", "alpha-mfa-fatigue", store=STORE, llm=FakeLLM([]), sinks=[sink],
                    gate=gate, resume=first.checkpoint, decisions={})


def test_verdict_in_the_same_turn_as_an_action_is_refused():
    result, sink, _, _ = run_with_gate([FakeTurn(tool_calls=[REVOKE, ("submit_verdict", VERDICT)])])
    assert result.status == "awaiting_approval" and result.verdict is None
    assert "verdict" not in [s.type for s in sink.steps]


def test_forbidden_and_out_of_scope_actions_never_reach_the_gate():
    result, sink, gate, _ = run_with_gate([
        FakeTurn(tool_calls=[("disable_api_key", {"api_key_id": "key-bravo-0001", "reason": "x"}),   # not for MFA alerts
                             ("revoke_sessions", {"username": "musa.ibrahim", "reason": "x"})]),    # other tenant
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])
    assert gate.requests == []
    assert [s.type for s in sink.steps].count("permission_denied") == 2
    assert result.status == "completed"


def test_without_a_gate_action_tools_are_not_even_offered():
    result, steps, llm = run([FakeTurn(tool_calls=[REVOKE]), FakeTurn(tool_calls=[("submit_verdict", VERDICT)])])
    offered = {t["name"] for t in llm.requests[0]["tools"]}
    assert "revoke_sessions" not in offered
    assert "permission_denied" in [s.type for s in steps]


def test_token_and_time_budgets():
    result, _, _, _ = run_with_gate([FakeTurn(tool_calls=[("search_logs", {})])] * 5, max_total_tokens=150)
    assert result.status == "budget_exceeded" and result.model_calls == 2 and "Token" in result.error
    result, _, _, llm = run_with_gate([FakeTurn(tool_calls=[("search_logs", {})])], max_active_seconds=0)
    assert result.status == "budget_exceeded" and llm.requests == []
