from django.urls import re_path

from .consumers import RunStreamConsumer

websocket_urlpatterns = [
    re_path(r"^ws/tenants/(?P<slug>[-a-z0-9]+)/runs/(?P<run_id>[0-9a-f-]{36})/$", RunStreamConsumer.as_asgi()),
]
