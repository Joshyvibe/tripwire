"""Start an investigation: queue it for a Celery worker, or run it here with --inline."""

from django.core.management.base import BaseCommand, CommandError

from investigations.services import AlertNotFound, RunAlreadyActive, start_run
from investigations.tasks import run_investigation
from tenancy.models import Tenant


class Command(BaseCommand):
    help = "Investigate one alert."

    def add_arguments(self, p):
        p.add_argument("alert_id")
        p.add_argument("--tenant", required=True)
        p.add_argument("--inline", action="store_true", help="Run in this process instead of a worker")
        p.add_argument("--model")
        p.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"])
        p.add_argument("--max-steps", type=int)

    def handle(self, *args, **o):
        tenant = Tenant.objects.filter(slug=o["tenant"]).first()
        if tenant is None:
            raise CommandError("No such alert for this tenant")  # don't reveal which part was wrong
        try:
            run = start_run(tenant, o["alert_id"], model=o["model"], effort=o["effort"],
                            max_steps=o["max_steps"], enqueue=not o["inline"])
        except AlertNotFound:
            raise CommandError("No such alert for this tenant")
        except RunAlreadyActive as e:
            raise CommandError(f"This alert is already being investigated: run {e.run.id}")
        if o["inline"]:
            status = run_investigation(str(run.id))
            self.stdout.write(f"run {run.id} finished: {status}")
        else:
            self.stdout.write(f"run {run.id} queued")
