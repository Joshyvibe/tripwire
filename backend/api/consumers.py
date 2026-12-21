"""WebSocket: /ws/tenants/<slug>/runs/<run_id>/ streams one run's steps.

Read-only: the server pushes, anything the client sends is ignored. On connect
we check the user is logged in (session cookie) and belongs to the run's tenant.
Anyone else gets the same close code, so the socket never confirms a run exists.
"""

from __future__ import annotations

import uuid

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer

from investigations.models import InvestigationRun
from tenancy.models import Membership

from .live import run_group

CLOSE_UNAUTHENTICATED = 4401
CLOSE_NOT_FOUND = 4404


class RunStreamConsumer(AsyncJsonWebsocketConsumer):
    group: str | None = None

    async def connect(self):
        # Accept first so the browser receives our close code (a rejected handshake has none).
        await self.accept()
        user = self.scope.get("user")
        if user is None or not user.is_authenticated:
            await self.close(code=CLOSE_UNAUTHENTICATED)
            return
        kwargs = self.scope["url_route"]["kwargs"]
        if not await self._allowed(user, kwargs["slug"], kwargs["run_id"]):
            await self.close(code=CLOSE_NOT_FOUND)
            return
        self.group = run_group(kwargs["run_id"])
        await self.channel_layer.group_add(self.group, self.channel_name)
        await self.send_json({"kind": "ready"})

    @database_sync_to_async
    def _allowed(self, user, slug: str, run_id: str) -> bool:
        try:
            run_uuid = uuid.UUID(run_id)
        except ValueError:
            return False
        return (Membership.objects.filter(user=user, tenant__slug=slug).exists()
                and InvestigationRun.objects.filter(id=run_uuid, tenant__slug=slug).exists())

    async def disconnect(self, code):
        if self.group:
            await self.channel_layer.group_discard(self.group, self.channel_name)

    async def receive_json(self, content, **kwargs):
        return  # read-only socket

    async def run_step(self, message):
        await self.send_json({"kind": "step", "step": message["step"]})

    async def run_event(self, message):
        await self.send_json({"kind": "event", **{k: v for k, v in message.items() if k != "type"}})
