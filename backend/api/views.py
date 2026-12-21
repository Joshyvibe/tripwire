"""The REST API.

Every tenant URL starts /api/tenants/<slug>/. The first thing each view does is
look up the caller's membership in that tenant; without one the answer is 404,
the same as for something that doesn't exist (no hint that the tenant or the
id is real). Every query after that is scoped with .for_tenant().
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.db import IntegrityError, connection, transaction
from django.db.models import OuterRef, Subquery
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from django.utils import timezone
from django.utils.decorators import method_decorator
from rest_framework import status
from rest_framework.exceptions import NotFound
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from investigations import services
from investigations.models import (ACTIVE_STATUSES, Alert, ApprovalRequest, ApprovalStatus, AuditEvent,
                                   InvestigationRun, RunStatus)
from tenancy.models import IngestToken, Membership, Tenant

from .serializers import (AlertSerializer, ApprovalSerializer, DecisionSerializer, IngestAlertSerializer,
                          RunSerializer, StepSerializer)

logger = logging.getLogger("tripwire.api")


# --------------------------------------------------------------------------- health

def _redis_ok() -> bool:
    import redis

    client = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
    try:
        return bool(client.ping())
    finally:
        client.close()


def _postgres_ok() -> bool:
    with connection.cursor() as cur:
        cur.execute("SELECT 1")
        return cur.fetchone() == (1,)


class HealthView(APIView):
    """For load balancers and Docker health checks: is this process able to serve?

    Unauthenticated, so it says only "ok" or "unavailable". Which dependency failed
    goes to the server log, never to the caller.
    """

    authentication_classes: list = []
    permission_classes = [AllowAny]

    def get(self, request):
        failed = []
        for name, check in (("postgres", _postgres_ok), ("redis", _redis_ok)):
            try:
                if not check():
                    failed.append(name)
            except Exception:
                logger.exception("health check failed: %s", name)
                failed.append(name)
        if failed:
            logger.warning("health: unavailable (%s)", ", ".join(failed))
            return Response({"status": "unavailable"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        return Response({"status": "ok"})


# --------------------------------------------------------------------------- auth

@method_decorator(ensure_csrf_cookie, name="get")
class CsrfView(APIView):
    """Sets the CSRF cookie so the UI can send it back on writes."""
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({})


@method_decorator(csrf_protect, name="post")   # stops another site logging the browser in as someone else
class LoginView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        user = authenticate(request, username=str(request.data.get("username", ""))[:150],
                            password=str(request.data.get("password", ""))[:256])
        if user is None:
            # Same message whether the user exists or not.
            return Response({"error": "Invalid username or password"}, status=status.HTTP_400_BAD_REQUEST)
        login(request, user)
        return Response(_me(user))


class LogoutView(APIView):
    def post(self, request):
        logout(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    def get(self, request):
        return Response(_me(request.user))


def _me(user) -> dict:
    ms = Membership.objects.filter(user=user).select_related("tenant").order_by("tenant__slug")
    return {"username": user.username,
            "memberships": [{"tenant": m.tenant.slug, "name": m.tenant.name, "role": m.role} for m in ms]}


# --------------------------------------------------------------------------- tenant scope

class TenantView(APIView):
    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)  # authentication runs here
        m = (Membership.objects.select_related("tenant")
             .filter(user=request.user, tenant__slug=kwargs.get("slug")).first())
        if m is None:
            raise NotFound()
        self.tenant: Tenant = m.tenant
        self.membership: Membership = m


def _latest_runs():
    return InvestigationRun.objects.filter(alert=OuterRef("pk")).order_by("-created_at")


class OverviewView(TenantView):
    """The dashboard: what needs attention in this tenant, in one small read-only call.
    Every count is scoped to the caller's tenant through .for_tenant()."""

    def get(self, request, slug):
        now = timezone.now()
        runs = InvestigationRun.objects.for_tenant(self.tenant)
        completed_alerts = runs.filter(status=RunStatus.COMPLETED).values("alert_id")
        recent = runs.select_related("alert", "requested_by").order_by("-created_at")[:8]
        return Response({
            "counts": {
                "pending_approvals": ApprovalRequest.objects.for_tenant(self.tenant)
                .filter(status=ApprovalStatus.PENDING, expires_at__gt=now).count(),
                "injection_runs_7d": runs.filter(injection_detected=True,
                                                 created_at__gte=now - timedelta(days=7)).count(),
                "open_alerts": Alert.objects.for_tenant(self.tenant).exclude(pk__in=completed_alerts).count(),
                "needs_review": runs.filter(needs_review=True).count(),
                "active_runs": runs.filter(status__in=ACTIVE_STATUSES).count(),
            },
            "recent_runs": RunSerializer(recent, many=True).data,
        })


class AlertListView(TenantView):
    def get(self, request, slug):
        alerts = list(Alert.objects.for_tenant(self.tenant)
                      .annotate(latest_id=Subquery(_latest_runs().values("id")[:1]))
                      .order_by("-occurred_at")[:200])
        runs = InvestigationRun.objects.for_tenant(self.tenant).in_bulk([a.latest_id for a in alerts if a.latest_id])
        for a in alerts:
            a.latest = runs.get(a.latest_id)
        return Response({"alerts": AlertSerializer(alerts, many=True).data})


class InvestigateView(TenantView):
    def post(self, request, slug, external_id):
        try:
            run = services.start_run(self.tenant, external_id, requested_by=request.user)
        except services.AlertNotFound:
            raise NotFound()
        except services.RunAlreadyActive as e:
            return Response({"error": "This alert already has an active investigation", "run_id": str(e.run.id)},
                            status=status.HTTP_409_CONFLICT)
        return Response({"run": RunSerializer(run).data}, status=status.HTTP_202_ACCEPTED)


class RunListView(TenantView):
    def get(self, request, slug):
        runs = (InvestigationRun.objects.for_tenant(self.tenant)
                .select_related("alert", "requested_by").order_by("-created_at")[:50])
        return Response({"runs": RunSerializer(runs, many=True).data})


class RunDetailView(TenantView):
    def get(self, request, slug, run_id):
        run = _get_run(self.tenant, run_id)
        approvals = run.approvals.select_related("run__alert", "decided_by").order_by("requested_at")
        return Response({"run": RunSerializer(run).data,
                         "approvals": ApprovalSerializer(approvals, many=True).data})


class RunStepsView(TenantView):
    """Steps after a sequence number: the replay half of live streaming."""

    MAX = 500

    def get(self, request, slug, run_id):
        run = _get_run(self.tenant, run_id)
        try:
            after = max(0, int(request.query_params.get("after_seq", 0)))
        except ValueError:
            after = 0
        steps = list(run.steps.filter(seq__gt=after).order_by("seq")[: self.MAX + 1])
        has_more = len(steps) > self.MAX
        steps = steps[: self.MAX]
        return Response({"steps": StepSerializer(steps, many=True).data, "has_more": has_more,
                         "last_seq": steps[-1].seq if steps else after})


def _get_run(tenant, run_id) -> InvestigationRun:
    run = (InvestigationRun.objects.for_tenant(tenant).select_related("alert", "requested_by")
           .filter(id=run_id).first())
    if run is None:
        raise NotFound()
    return run


class ApprovalListView(TenantView):
    def get(self, request, slug):
        qs = ApprovalRequest.objects.for_tenant(self.tenant).select_related("run__alert", "decided_by")
        if request.query_params.get("status", "pending") == "pending":
            qs = qs.filter(status=ApprovalStatus.PENDING)
        return Response({"approvals": ApprovalSerializer(qs.order_by("-requested_at")[:100], many=True).data})


class DecisionView(TenantView):
    approve = True

    def post(self, request, slug, approval_id):
        if not ApprovalRequest.objects.for_tenant(self.tenant).filter(id=approval_id).exists():
            raise NotFound()
        body = DecisionSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        try:
            approval = services.decide(approval_id, request.user, approve=self.approve,
                                       note=body.validated_data["note"], via="api")
        except services.ApprovalNotFound:
            raise NotFound()
        except services.NotAnApprover:
            return Response({"error": "Only approvers can decide"}, status=status.HTTP_403_FORBIDDEN)
        except services.AlreadyDecided:
            return Response({"error": "Already decided"}, status=status.HTTP_409_CONFLICT)
        except services.ApprovalExpired:
            return Response({"error": "Expired: the action was not executed"}, status=status.HTTP_409_CONFLICT)
        except services.NoteRequired:
            return Response({"error": "This target came from attacker-controlled data. Add a note explaining why you approve."},
                            status=status.HTTP_400_BAD_REQUEST)
        approval = ApprovalRequest.objects.select_related("run__alert", "decided_by").get(id=approval.id)
        return Response({"approval": ApprovalSerializer(approval).data})


class DenyView(DecisionView):
    approve = False


# --------------------------------------------------------------------------- ingestion

class IngestView(APIView):
    """POST /api/ingest/alerts with `Authorization: Bearer <token>`.

    The token decides the tenant. Same external_id twice = same alert (200), so
    a tool that retries after a timeout can't create duplicates.
    """

    authentication_classes: list = []   # no session: no CSRF, and no cookie can be abused here
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "ingest"

    def post(self, request):
        size = int(request.META.get("CONTENT_LENGTH") or 0)
        if size > settings.INGEST_MAX_BYTES or len(request.body) > settings.INGEST_MAX_BYTES:
            return Response({"error": "Payload too large"}, status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        token = self._token(request)
        if token is None:
            return Response({"error": "Invalid or missing token"}, status=status.HTTP_401_UNAUTHORIZED)

        body = IngestAlertSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        d = body.validated_data
        fields = {k: d[k] for k in ("type", "severity", "title", "description", "entities")}
        try:
            with transaction.atomic():
                alert, created = Alert.objects.get_or_create(
                    tenant=token.tenant, external_id=d["external_id"],
                    defaults={**fields, "occurred_at": d["occurred_at"]})
                if created:
                    AuditEvent.objects.create(tenant=token.tenant, actor=f"ingest:{token.prefix}",
                                              event="alert_ingested", data={"alert": alert.external_id})
        except IntegrityError:  # two identical requests at the same moment
            alert, created = Alert.objects.get(tenant=token.tenant, external_id=d["external_id"]), False
        alert.latest = None
        return Response({"alert": AlertSerializer(alert).data, "created": created},
                        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)

    @staticmethod
    def _token(request) -> IngestToken | None:
        auth = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth.startswith("Bearer ") or len(auth) > 200:
            return None
        return (IngestToken.objects.select_related("tenant")
                .filter(token_hash=IngestToken.hash(auth[7:].strip()), revoked_at__isnull=True).first())
