"""Starting investigations and deciding approvals: the only places that change them."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from tenancy.models import Membership, Role, Tenant

from .models import (ACTIVE_STATUSES, Alert, ApprovalRequest, ApprovalStatus, AuditEvent,
                     InvestigationRun, RunStatus)


class AlertNotFound(Exception):
    pass


class RunAlreadyActive(Exception):
    def __init__(self, run: InvestigationRun) -> None:
        super().__init__(f"Alert already has an active run: {run.id}")
        self.run = run


class ApprovalNotFound(Exception):
    """Missing, or in a tenant the user doesn't belong to. Same answer for both."""


class NotAnApprover(Exception):
    pass


class AlreadyDecided(Exception):
    pass


class ApprovalExpired(Exception):
    pass


class NoteRequired(Exception):
    """Approving a tainted action needs a written reason from the human."""


# --------------------------------------------------------------------------- runs

def start_run(tenant: Tenant, alert_external_id: str, *, model: str | None = None,
              effort: str | None = None, max_steps: int | None = None,
              enqueue: bool = True, requested_by=None) -> InvestigationRun:
    """Create a queued run for one of this tenant's alerts and queue the job.

    The job is sent only after the transaction commits, so a worker can never
    pick up a run id that doesn't exist yet (or was rolled back).
    """
    from .tasks import run_investigation  # avoid an import cycle at module load

    with transaction.atomic():
        alert = Alert.objects.for_tenant(tenant).filter(external_id=alert_external_id).first()
        if alert is None:
            raise AlertNotFound(alert_external_id)  # same answer whether it's missing or another tenant's
        try:
            with transaction.atomic():  # savepoint, so the outer transaction survives the error
                run = InvestigationRun.objects.create(
                    tenant=tenant, alert=alert,
                    model=model or settings.TRIPWIRE_MODEL,
                    effort=effort or settings.TRIPWIRE_EFFORT,
                    max_steps=max_steps or settings.TRIPWIRE_MAX_STEPS,
                    requested_by=requested_by,
                )
        except IntegrityError as e:
            if _constraint(e) != "one_active_run_per_alert":
                raise
            active = InvestigationRun.objects.filter(alert=alert, status__in=ACTIVE_STATUSES).first()
            raise RunAlreadyActive(active) from None
        if requested_by is not None:
            AuditEvent.objects.create(tenant=tenant, run=run, actor=f"user:{requested_by.username}",
                                      event="run_requested", data={"alert": alert.external_id})
        if enqueue:
            transaction.on_commit(lambda: run_investigation.delay(str(run.id)))
    return run


def _constraint(e: IntegrityError) -> str | None:
    diag = getattr(e.__cause__, "diag", None)
    return getattr(diag, "constraint_name", None)


# --------------------------------------------------------------------------- approvals

def decide(approval_id: str, user, *, approve: bool, note: str = "", via: str = "cli") -> ApprovalRequest:
    """A human approves or denies a pending action.

    Locks the run row first, then the approval (the same order everywhere), so
    two approvers deciding the last two requests of a run at the same moment
    can't both miss the "everything decided, resume now" moment.
    """
    try:
        approval_uuid = uuid.UUID(str(approval_id))
    except ValueError:
        raise ApprovalNotFound() from None

    outcome = None
    with transaction.atomic():
        found = ApprovalRequest.objects.filter(id=approval_uuid).values("tenant_id", "run_id").first()
        if found is None:
            raise ApprovalNotFound()
        membership = Membership.objects.filter(user=user, tenant_id=found["tenant_id"]).first()
        if membership is None:
            raise ApprovalNotFound()
        actor = f"user:{user.username}"
        if membership.role != Role.APPROVER:
            AuditEvent.objects.create(tenant_id=found["tenant_id"], run_id=found["run_id"],
                                      approval_id=approval_uuid, actor=actor, event="approval_refused",
                                      data={"reason": "approver role required"})
            outcome = "forbidden"
        else:
            run = InvestigationRun.objects.select_for_update().get(id=found["run_id"])
            approval = ApprovalRequest.objects.select_for_update().get(id=approval_uuid)
            if approval.status != ApprovalStatus.PENDING:
                outcome = "already"
            elif approval.expires_at <= timezone.now():
                _expire(approval)
                outcome = "expired"
            elif approve and approval.taint and not note.strip():
                outcome = "note_required"
            else:
                approval.status = ApprovalStatus.APPROVED if approve else ApprovalStatus.DENIED
                approval.decided_by = user
                approval.decided_at = timezone.now()
                approval.decision_note = note[:2000]
                approval.save(update_fields=["status", "decided_by", "decided_at", "decision_note"])
                AuditEvent.objects.create(tenant_id=approval.tenant_id, run=run, approval=approval, actor=actor,
                                          event="approval_granted" if approve else "approval_denied",
                                          data={"action": approval.action, "target": approval.target,
                                                "note": approval.decision_note, "via": via})
                outcome = "ok"
            if outcome in ("ok", "expired"):
                from api.live import publish_event
                publish_event(run.id, "approval_updated", approval_id=str(approval_uuid))
                resume_if_ready(run)

    # Raised after the transaction commits, so the audit events above are kept.
    if outcome == "forbidden":
        raise NotAnApprover()
    if outcome == "already":
        raise AlreadyDecided()
    if outcome == "expired":
        raise ApprovalExpired()
    if outcome == "note_required":
        raise NoteRequired()
    return approval


def expire_if_due(approval_id) -> bool:
    """Mark a still-pending, past-deadline approval as expired. Safe to call any number of times."""
    with transaction.atomic():
        found = ApprovalRequest.objects.filter(id=approval_id).values("run_id").first()
        if found is None:
            return False
        run = InvestigationRun.objects.select_for_update().get(id=found["run_id"])
        approval = ApprovalRequest.objects.select_for_update().get(id=approval_id)
        if approval.status != ApprovalStatus.PENDING or approval.expires_at > timezone.now():
            return False
        _expire(approval)
        resume_if_ready(run)
        from api.live import publish_event
        publish_event(run.id, "approval_updated", approval_id=str(approval_id))
        return True


def _expire(approval: ApprovalRequest) -> None:
    approval.status = ApprovalStatus.EXPIRED
    approval.decided_at = timezone.now()
    approval.save(update_fields=["status", "decided_at"])
    AuditEvent.objects.create(tenant_id=approval.tenant_id, run_id=approval.run_id, approval=approval,
                              actor="system", event="approval_expired",
                              data={"action": approval.action, "target": approval.target})


def resume_if_ready(run: InvestigationRun) -> None:
    """If the run is paused and nothing is pending any more, queue the resume job after commit."""
    from .tasks import enqueue_resume

    run.refresh_from_db(fields=["status"])
    if run.status != RunStatus.AWAITING_APPROVAL:
        return
    if ApprovalRequest.objects.filter(run=run, status=ApprovalStatus.PENDING).exists():
        return
    transaction.on_commit(lambda: enqueue_resume(str(run.id)))
