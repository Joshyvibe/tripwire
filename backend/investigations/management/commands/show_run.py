"""Print a stored run and its steps, the same way the CLI prints a live one."""

import uuid

from django.core.management.base import BaseCommand, CommandError

from investigations.models import InvestigationRun
from investigator.cli import PrintSink
from investigator.steps import Step
from tenancy.models import Tenant


class Command(BaseCommand):
    help = "Show a run's steps from Postgres."

    def add_arguments(self, p):
        p.add_argument("run_id")
        p.add_argument("--tenant", required=True)

    def handle(self, *args, **o):
        tenant = Tenant.objects.filter(slug=o["tenant"]).first()
        try:
            run_uuid = uuid.UUID(o["run_id"])
        except ValueError:
            run_uuid = None
        run = (InvestigationRun.objects.for_tenant(tenant).filter(id=run_uuid).first()
               if tenant and run_uuid else None)
        if run is None:
            raise CommandError("No such run for this tenant")
        printer = PrintSink()
        for s in run.steps.order_by("seq"):
            printer.emit(Step(str(run.id), s.seq, s.type, s.at.isoformat(), s.data))
        self.stdout.write(f"\nstored status={run.status} calls={run.model_calls} "
                          f"tokens in={run.input_tokens} cached={run.cache_read_tokens} "
                          f"cache_write={run.cache_write_tokens} out={run.output_tokens} cost={run.cost_usd}")
