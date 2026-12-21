"""Publishing live updates. Redis delivers; Postgres stays the source of truth.

Publishing happens after the database commit, so the UI never shows a step
that was rolled back. If Redis is down, publishing fails quietly: the run
carries on and the UI fills the gap from the REST API when it reconnects.
"""

from __future__ import annotations

import logging

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.db import transaction

logger = logging.getLogger("tripwire.live")


def run_group(run_id) -> str:
    return f"run.{run_id}"   # run ids are random UUIDs; the consumer still checks the tenant


def _send(run_id, message: dict) -> None:
    try:
        layer = get_channel_layer()
        if layer is not None:
            async_to_sync(layer.group_send)(run_group(run_id), message)
    except Exception as e:  # noqa: BLE001 - live delivery is best effort by design
        logger.warning("run=%s live publish failed (%s); clients will catch up over REST", run_id, type(e).__name__)


def publish_step(run_id, step: dict) -> None:
    transaction.on_commit(lambda: _send(run_id, {"type": "run.step", "step": step}))


def publish_event(run_id, event: str, **data) -> None:
    transaction.on_commit(lambda: _send(run_id, {"type": "run.event", "event": event, **data}))
