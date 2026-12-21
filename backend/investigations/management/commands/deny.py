"""Deny a pending action as a named user (the UI button arrives on day 6)."""

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from investigations import services


class Command(BaseCommand):
    help = "Deny an approval request."

    def add_arguments(self, p):
        p.add_argument("approval_id")
        p.add_argument("--as", dest="username", required=True)
        p.add_argument("--note", default="")

    def handle(self, *args, **o):
        user = get_user_model().objects.filter(username=o["username"]).first()
        if user is None:
            raise CommandError("No such approval request")
        try:
            a = services.decide(o["approval_id"], user, approve=False, note=o["note"])
        except services.ApprovalNotFound:
            raise CommandError("No such approval request")
        except services.NotAnApprover:
            raise CommandError("Only users with the approver role in this tenant can decide (attempt logged)")
        except services.AlreadyDecided:
            raise CommandError("Already decided")
        except services.NoteRequired:  # only raised when approving; kept for symmetry
            raise CommandError("A note is required")
        except services.ApprovalExpired:
            raise CommandError("Expired: the action was not executed")
        self.stdout.write(f"{a.status}: {a.action} → {a.target}")
