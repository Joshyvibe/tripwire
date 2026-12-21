import sys
import types

import pytest

# channels.testing imports daphne for its live-server test case, which these tests
# don't use. Daphne can't be installed here (a dependency needs a Rust compiler),
# and the app runs on Uvicorn, so a stub keeps the WebSocket test client importable.
try:
    import daphne.testing  # noqa: F401
except ImportError:
    _testing = types.ModuleType("daphne.testing")
    _testing.DaphneProcess = object
    sys.modules.setdefault("daphne", types.ModuleType("daphne")).testing = _testing
    sys.modules["daphne.testing"] = _testing


@pytest.fixture(autouse=True)
def _isolated_live_and_cache(settings):
    """Tests use an in-memory channel layer and cache: no shared Redis state, no rate-limit leaks."""
    settings.CHANNEL_LAYERS = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    from django.core.cache import cache
    cache.clear()
