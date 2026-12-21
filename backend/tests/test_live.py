"""WebSocket streaming through the real ASGI app (Origin check + session auth + consumer)."""

import pytest
import pytest_asyncio
from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import connections
from django.test import Client

from investigations import services, tasks
from investigations.models import InvestigationRun
from investigator.llm import FakeLLM, FakeTurn
from tenancy.models import Tenant
from tripwire_api.asgi import application

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.asyncio]

VERDICT = {"verdict": "true_positive", "confidence": "high", "summary": "Key leaked.", "evidence": ["x"],
           "mitre_techniques": ["T1078.004"], "recommended_actions": []}
GOOD_ORIGIN = b"http://localhost:3000"


@pytest_asyncio.fixture(autouse=True)
async def _close_db_after():
    yield
    await sync_to_async(connections.close_all)()  # the async test's DB thread would otherwise keep a connection


@sync_to_async
def setup_run(monkeypatch):
    call_command("seed_demo", stdout=open("/dev/null", "w"))
    monkeypatch.setattr(tasks, "get_llm", lambda run: FakeLLM([
        FakeTurn(tool_calls=[("lookup_ip", {"ip": "203.0.113.77"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)])]))
    return services.start_run(Tenant.objects.get(slug="tenant-bravo"), "bravo-key-anomaly", enqueue=False)


@sync_to_async
def cookie_for(username):
    c = Client()
    c.force_login(get_user_model().objects.get(username=username))
    return f"sessionid={c.cookies['sessionid'].value}".encode()


def socket(run, cookie=None, origin=GOOD_ORIGIN, slug="tenant-bravo"):
    headers = [(b"origin", origin), (b"host", b"localhost:8000")]
    if cookie:
        headers.append((b"cookie", cookie))
    return WebsocketCommunicator(application, f"/ws/tenants/{slug}/runs/{run.id}/", headers=headers)


async def closed_with(ws):
    msg = await ws.receive_output(timeout=2)
    while msg["type"] == "websocket.accept":
        msg = await ws.receive_output(timeout=2)
    return msg.get("code")


async def test_member_receives_steps_live_in_order(monkeypatch):
    run = await setup_run(monkeypatch)
    ws = socket(run, await cookie_for("bravo-analyst"))
    connected, _ = await ws.connect()
    assert connected and (await ws.receive_json_from())["kind"] == "ready"

    await sync_to_async(tasks.run_investigation)(str(run.id))   # steps are saved, then published
    seqs, types = [], []
    while "run_finished" not in types:
        msg = await ws.receive_json_from(timeout=2)
        if msg["kind"] == "step":
            seqs.append(msg["step"]["seq"])
            types.append(msg["step"]["type"])
    assert seqs == list(range(1, len(seqs) + 1)) and "verdict" in types
    total = await sync_to_async(lambda: InvestigationRun.objects.get(id=run.id).steps.count())()
    assert len(seqs) == total                     # every saved step was pushed, none extra

    await ws.send_json_to({"kind": "approve_everything"})   # client messages are ignored
    assert await ws.receive_nothing(timeout=0.2)
    await ws.disconnect()


async def test_anonymous_is_closed_4401(monkeypatch):
    run = await setup_run(monkeypatch)
    ws = socket(run)
    await ws.connect()
    assert await closed_with(ws) == 4401


async def test_other_tenant_and_unknown_run_look_the_same(monkeypatch):
    run = await setup_run(monkeypatch)
    alpha = await cookie_for("alpha-approver")
    for ws in (socket(run, alpha), socket(run, alpha, slug="tenant-alpha")):
        await ws.connect()
        assert await closed_with(ws) == 4404


async def test_foreign_origin_is_rejected(monkeypatch):
    """Cross-site WebSocket hijacking: another site can't use our user's cookie."""
    run = await setup_run(monkeypatch)
    ws = socket(run, await cookie_for("bravo-analyst"), origin=b"https://evil.example.net")
    connected, _ = await ws.connect()
    assert not connected



@pytest.mark.asyncio
async def test_a_quiet_live_stream_survives_on_the_real_redis_layer():
    # Regression (found on the day-8 container run): redis-py 8 defaults to a 5 s read
    # timeout, the same length as channels-redis's blocking wait, so every quiet
    # WebSocket crashed after ~5 s with redis.exceptions.TimeoutError. With the
    # project's settings, waiting 7 s with no messages must simply time out normally.
    import asyncio

    from channels_redis.core import RedisChannelLayer

    from tripwire_api import settings as project

    layer = RedisChannelLayer(**project.CHANNEL_LAYERS["default"]["CONFIG"])
    channel = await layer.new_channel()
    try:
        with pytest.raises(asyncio.TimeoutError):          # not redis.exceptions.TimeoutError
            await asyncio.wait_for(layer.receive(channel), timeout=7)
    finally:
        await layer.flush()
        await layer.close_pools()
