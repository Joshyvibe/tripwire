"""ASGI entry point: normal HTTP goes to Django, WebSockets to Channels.

Run with:  uv run uvicorn tripwire_api.asgi:application --port 8000
"""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tripwire_api.settings")
django_http = get_asgi_application()  # set up Django before importing anything that uses models

from channels.auth import AuthMiddlewareStack  # noqa: E402
from channels.routing import ProtocolTypeRouter, URLRouter  # noqa: E402
from channels.security.websocket import AllowedHostsOriginValidator  # noqa: E402

from api.routing import websocket_urlpatterns  # noqa: E402

application = ProtocolTypeRouter({
    "http": django_http,
    # Origin check first: another website can't open a socket with our user's cookie.
    # Then the session cookie identifies the user; the consumer checks the tenant.
    "websocket": AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(websocket_urlpatterns))),
})
