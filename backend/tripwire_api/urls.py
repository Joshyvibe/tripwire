"""All HTTP endpoints live under /api/ (see api/urls.py). WebSockets: api/routing.py."""

from django.urls import include, path

urlpatterns = [path("api/", include("api.urls"))]
