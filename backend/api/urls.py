from django.urls import path

from . import views

T = "tenants/<slug:slug>/"

urlpatterns = [
    path("health", views.HealthView.as_view()),
    path("auth/csrf", views.CsrfView.as_view()),
    path("auth/login", views.LoginView.as_view()),
    path("auth/logout", views.LogoutView.as_view()),
    path("auth/me", views.MeView.as_view()),
    path(T + "overview", views.OverviewView.as_view()),
    path(T + "alerts", views.AlertListView.as_view()),
    path(T + "alerts/<str:external_id>/investigate", views.InvestigateView.as_view()),
    path(T + "runs", views.RunListView.as_view()),
    path(T + "runs/<uuid:run_id>", views.RunDetailView.as_view()),
    path(T + "runs/<uuid:run_id>/steps", views.RunStepsView.as_view()),
    path(T + "approvals", views.ApprovalListView.as_view()),
    path(T + "approvals/<uuid:approval_id>/approve", views.DecisionView.as_view()),
    path(T + "approvals/<uuid:approval_id>/deny", views.DenyView.as_view()),
    path("ingest/alerts", views.IngestView.as_view()),
]
