"""List a tenant's approval requests as text cards (the UI card arrives on day 6)."""

from django.core.management.base import BaseCommand, CommandError

from investigations.models import ApprovalRequest, ApprovalStatus
from tenancy.models import Tenant


class Command(BaseCommand):
    help = "Show pending (or all) approval requests for a tenant."

    def add_arguments(self, p):
        p.add_argument("--tenant", required=True)
        p.add_argument("--all", action="store_true")

    def handle(self, *args, **o):
        tenant = Tenant.objects.filter(slug=o["tenant"]).first()
        if tenant is None:
            raise CommandError("No such tenant")
        qs = ApprovalRequest.objects.for_tenant(tenant).select_related("run__alert", "decided_by")
        if not o["all"]:
            qs = qs.filter(status=ApprovalStatus.PENDING)
        for a in qs.order_by("-requested_at"):
            self.stdout.write(
                f"\n[{a.id}] {a.status.upper()}  {a.action} → {a.target}\n"
                f"  alert:        {a.run.alert.external_id}  (run {a.run_id})\n"
                f"  blast radius: {a.blast_radius}\n"
                f"  agent says:   {a.agent_reason}   [written by the AI; verify against the evidence]\n"
                + "".join(f"  ⚠ TAINTED:    target appears in attacker-controlled {t['field']}: \"{t['excerpt']}\"\n"
                          for t in a.taint)
                + f"  expires:      {a.expires_at:%Y-%m-%d %H:%M:%S} UTC"
                + (f"\n  decided:      {a.decided_by or 'system'} at {a.decided_at:%H:%M:%S} {a.decision_note}"
                   if a.decided_at else ""))
        if not qs.exists():
            self.stdout.write("No approval requests.")
