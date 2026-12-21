"""Django settings for Tripwire.

All secrets and connection details come from environment variables, loaded
from backend/.env. The file overrides inherited shell variables on purpose,
so a stray key in your shell is never used by accident. Nothing secret lives in this file.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=True)


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required setting {name}; add it to backend/.env")
    return value


SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = env("DJANGO_DEBUG", "0") == "1"


def env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name, "")
    return [x.strip() for x in raw.split(",") if x.strip()] or default


# Containers set these (see compose.yaml); local development keeps the defaults.
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", ["127.0.0.1", "localhost"] if DEBUG else [])

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "channels",
    "tenancy",
    "investigations",
    "api",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "tripwire_api.urls"
WSGI_APPLICATION = "tripwire_api.wsgi.application"
ASGI_APPLICATION = "tripwire_api.asgi.application"
TEMPLATES: list = []

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("POSTGRES_DB"),
        "USER": env("POSTGRES_USER"),
        "PASSWORD": env("POSTGRES_PASSWORD"),
        "HOST": env("POSTGRES_HOST", "127.0.0.1"),
        "PORT": env("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
TIME_ZONE = "UTC"
LANGUAGE_CODE = "en-us"

# --- Celery -----------------------------------------------------------------
CELERY_BROKER_URL = env("REDIS_URL", "redis://127.0.0.1:6379/0")
CELERY_TASK_ACKS_LATE = True             # a job is acknowledged only after it finishes...
CELERY_TASK_REJECT_ON_WORKER_LOST = True  # ...and redelivered if the worker dies,
CELERY_WORKER_PREFETCH_MULTIPLIER = 1    # so tasks must be idempotent (they are).
CELERY_TASK_SOFT_TIME_LIMIT = 600
CELERY_TASK_TIME_LIMIT = 660
CELERY_TASK_IGNORE_RESULT = True          # results live in Postgres, not the broker
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True

# --- Cache (shared by all processes; used for API rate limits) --------------
REDIS_URL = env("REDIS_URL", "redis://127.0.0.1:6379/0")
CACHES = {"default": {"BACKEND": "django.core.cache.backends.redis.RedisCache",
                      "LOCATION": REDIS_URL.rsplit("/", 1)[0] + "/1"}}

# --- Live updates (Django Channels on Redis) --------------------------------
# channels-redis waits for messages with a 5 s blocking Redis call. redis-py 8 made
# 5 s the default socket read timeout too, so the read timed out exactly as the wait
# ended and the error killed every quiet WebSocket (found on the day-8 container run).
# The read timeout must stay longer than the blocking wait.
CHANNEL_LAYER_SOCKET_TIMEOUT = 15
CHANNEL_LAYERS = {"default": {"BACKEND": "channels_redis.core.RedisChannelLayer",
                              "CONFIG": {"hosts": [{"address": REDIS_URL.rsplit("/", 1)[0] + "/2",
                                                    "socket_timeout": CHANNEL_LAYER_SOCKET_TIMEOUT}]}}}

# --- REST API -----------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_THROTTLE_RATES": {"login": "10/min", "ingest": "120/min"},
    "UNAUTHENTICATED_USER": "django.contrib.auth.models.AnonymousUser",
}
# The UI is served by Next.js on :3000 in development (it forwards /api here),
# and by the nginx proxy on :8080 in the containers (set through the env var).
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS",
                                ["http://localhost:3000", "http://127.0.0.1:3000"] if DEBUG else [])
CSRF_COOKIE_HTTPONLY = False   # the UI reads the token from the cookie and sends it back in a header
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
INGEST_MAX_BYTES = 64 * 1024

# --- Tripwire ---------------------------------------------------------------
TRIPWIRE_MODEL = os.environ.get("TRIPWIRE_MODEL", "claude-opus-5-5")
TRIPWIRE_EFFORT = os.environ.get("TRIPWIRE_EFFORT", "medium")
TRIPWIRE_MAX_STEPS = int(os.environ.get("TRIPWIRE_MAX_STEPS", "10"))

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "loggers": {"tripwire": {"handlers": ["console"], "level": "INFO"}},
}
TRIPWIRE_APPROVAL_TTL_SECONDS = int(os.environ.get("TRIPWIRE_APPROVAL_TTL_SECONDS", "900"))
