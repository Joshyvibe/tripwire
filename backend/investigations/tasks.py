"""Background jobs: run an investigation, resume it after approvals, expire approvals."""

from __future__ import annotations

import logging

from celery import shared_task
from django.db import transaction
from django.db.models import Exists, OuterRef
from django.utils import timezone

from investigator import actions, policy
from investigator.llm import LLM, AnthropicLLM
from investigator.loop import PROMPT_VERSION, RunConfig, investigate
from investigator.tools import ToolContext, ToolOutcome

from . import services
from .adapters import DbActionGate, DbAlertSource, DbStepSink, simulated_environment
from .models import (ActionExecution, ApprovalRequest, ApprovalStatus, AuditEvent, InvestigationRun,
                     RunStatus)

logger = logging.getLogger("tripwire.investigations")


def get_llm(run: InvestigationRun) -> LLM:
    """Model client for a run. Tests replace this with a scripted fake."""
    return AnthropicLLM(model=run.model, effort=run.effort)


# Small wrappers around Celery calls, so tests can capture them.
def enqueue_resume(run_id: str) -> None:
    resume_investigation.delay(run_id)


def schedule_expiry(approval: ApprovalRequest) -> None:
    expire_approval.apply_async((str(approval.id),), eta=approval.expires_at)


# --------------------------------------------------------------------------- tasks

@shared_task(name="investigations.run_investigation")
def run_investigation(run_id: str) -> str:
    # Claim the run: queued -> running in ONE conditional UPDATE. If Celery
    # delivers this job twice, only one delivery can win; the other sees 0 rows.
    claimed = InvestigationRun.objects.filter(id=run_id, status=RunStatus.QUEUED).update(
        status=RunStatus.RUNNING, started_at=timezone.now(), prompt_version=PROMPT_VERSION)
    if not claimed:
        logger.info("run=%s not queued, skipping duplicate or stale delivery", run_id)
        return "skipped"
    run = InvestigationRun.objects.select_related("tenant", "alert").get(id=run_id)
    logger.info("run=%s tenant=%s alert=%s started", run_id, run.tenant.slug, run.alert.external_id)
    return _drive(run)


@shared_task(name="investigations.resume_investigation")
def resume_investigation(run_id: str) -> str:
    # Claim: awaiting_approval -> running, only if no approval is still pending.
    pending = ApprovalRequest.objects.filter(run_id=OuterRef("pk"), status=ApprovalStatus.PENDING)
    claimed = (InvestigationRun.objects.filter(id=run_id, status=RunStatus.AWAITING_APPROVAL)
               .filter(~Exists(pending)).update(status=RunStatus.RUNNING))
    if not claimed:
        logger.info("run=%s not ready to resume, skipping", run_id)
        return "skipped"
    run = InvestigationRun.objects.select_related("tenant", "alert").get(id=run_id)
    checkpoint = run.checkpoint or {}
    try:
        decisions = {a.tool_use_id: _carry_out(a, run)
                     for a in run.approvals.filter(tool_use_id__in=checkpoint.get("pending", []))}
    except Exception as e:  # noqa: BLE001
        logger.exception("run=%s failed while executing approved actions", run_id)
        _finish(run_id, status=RunStatus.FAILED, error=f"internal error ({type(e).__name__})")
        return RunStatus.FAILED
    logger.info("run=%s resuming with %d decision(s)", run_id, len(decisions))
    return _drive(run, resume=checkpoint, decisions=decisions)


@shared_task(name="investigations.expire_approval")
def expire_approval(approval_id: str) -> bool:
    return services.expire_if_due(approval_id)


# --------------------------------------------------------------------------- internals

def _drive(run: InvestigationRun, *, resume: dict | None = None, decisions: dict | None = None) -> str:
    try:
        result = investigate(
            run.tenant.slug, run.alert.external_id,
            alerts=DbAlertSource(), store=simulated_environment(), llm=get_llm(run),
            sinks=[DbStepSink(run)], gate=DbActionGate(run),
            config=RunConfig(max_steps=run.max_steps), run_id=str(run.id),
            resume=resume, decisions=decisions,
        )
    except Exception as e:  # noqa: BLE001 - any crash must still end the run
        logger.exception("run=%s crashed", run.id)
        _finish(str(run.id), status=RunStatus.FAILED, error=f"internal error ({type(e).__name__})")
        return RunStatus.FAILED

    totals = dict(model_calls=result.model_calls, cost_usd=result.cost_usd,
                  injection_detected=result.injection_detected,
                  input_tokens=result.usage.input_tokens, output_tokens=result.usage.output_tokens,
                  cache_read_tokens=result.usage.cache_read_tokens,
                  cache_write_tokens=result.usage.cache_write_tokens)

    if result.status == "awaiting_approval":
        with transaction.atomic():
            InvestigationRun.objects.filter(id=run.id, status=RunStatus.RUNNING).update(
                status=RunStatus.AWAITING_APPROVAL, checkpoint=result.checkpoint, **totals)
            # An approver may have decided in the moment before the status changed.
            services.resume_if_ready(InvestigationRun.objects.select_for_update().get(id=run.id))
        from api.live import publish_event
        publish_event(run.id, "status", status=RunStatus.AWAITING_APPROVAL)
        logger.info("run=%s paused for %d approval(s)", run.id, len(result.pending_approvals))
        return RunStatus.AWAITING_APPROVAL

    _finish(str(run.id), status=result.status, verdict=result.verdict, error=result.error or "",
            checkpoint=None, needs_review=result.needs_review, **totals)
    logger.info("run=%s finished status=%s calls=%s cost=%s", run.id, result.status,
                result.model_calls, result.cost_usd)
    return result.status


def _finish(run_id: str, **fields) -> None:
    # Only a running run can finish. This keeps the state machine one-way.
    InvestigationRun.objects.filter(id=run_id, status=RunStatus.RUNNING).update(
        finished_at=timezone.now(), **fields)


def _carry_out(approval: ApprovalRequest, run: InvestigationRun) -> ToolOutcome:
    """Turn a human decision into the tool result the agent will see.

    Approved actions execute here, at most once (one ActionExecution row per
    approval), after re-checking scope: the world may have changed while a
    human was deciding.
    """
    with transaction.atomic():
        approval = ApprovalRequest.objects.select_for_update().get(id=approval.id)
        if approval.status == ApprovalStatus.DENIED:
            return ToolOutcome(True, {"status": "denied", "note": approval.decision_note,
                                      "detail": "A human approver denied this action. It was not executed."})
        if approval.status == ApprovalStatus.EXPIRED:
            return ToolOutcome(True, {"status": "expired",
                                      "detail": "No decision was made in time. The action was not executed."})
        if approval.status != ApprovalStatus.APPROVED:
            raise RuntimeError(f"approval {approval.id} is still {approval.status}")

        done = ActionExecution.objects.filter(approval=approval).first()
        if done is not None:  # already executed (e.g. a redelivered job): report, don't repeat
            return ToolOutcome(done.status == "executed", done.result)

        store = simulated_environment()
        ctx = ToolContext(run.tenant.slug, run.alert.as_agent_dict(), store)
        check = policy.check_action(ctx, approval.action, approval.arguments)
        if not check.ok or check.target != approval.target:
            result = {"status": "blocked", "detail": f"Re-check before execution failed: {check.error or 'target changed'}"}
            ActionExecution.objects.create(approval=approval, tenant_id=approval.tenant_id, status="blocked", result=result)
            AuditEvent.objects.create(tenant_id=approval.tenant_id, run=run, approval=approval, actor="system",
                                      event="action_blocked", data=result)
            return ToolOutcome(False, result)

        result = {**actions.simulate(store, run.tenant.slug, approval.action, approval.arguments),
                  "approved_by": approval.decided_by.username}
        ActionExecution.objects.create(approval=approval, tenant_id=approval.tenant_id, status="executed", result=result)
        AuditEvent.objects.create(tenant_id=approval.tenant_id, run=run, approval=approval, actor="system",
                                  event="action_executed",
                                  data={"action": approval.action, "target": approval.target, **result})
        return ToolOutcome(True, result)
