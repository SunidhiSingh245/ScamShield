from django.contrib.auth import views as auth_views
from django.urls import path

from . import views


urlpatterns = [
    path("", views.home, name="home"),

    # Authentication
    path("register/", views.register, name="register"),

    path(
        "login/",
        auth_views.LoginView.as_view(
            template_name="core/login.html",
        ),
        name="login",
    ),

    path(
        "logout/",
        auth_views.LogoutView.as_view(),
        name="logout",
    ),

    # Message analysis
    path(
        "analyze/",
        views.analyzer,
        name="analyzer",
    ),

    path(
        "analysis/<int:pk>/",
        views.analysis_detail,
        name="analysis_detail",
    ),

    path(
        "history/",
        views.history,
        name="history",
    ),

    # Community reports
    path(
        "community/",
        views.community,
        name="community",
    ),

    path(
        "reports/",
        views.my_reports,
        name="my_reports",
    ),

    path(
        "reports/new/",
        views.report_create,
        name="report_create",
    ),

    path(
        "reports/<int:pk>/edit/",
        views.report_edit,
        name="report_edit",
    ),

    path(
        "reports/<int:pk>/delete/",
        views.report_delete,
        name="report_delete",
    ),

    # Domain correlation
    path(
        "clusters/",
        views.domain_clusters,
        name="domain_clusters",
    ),

    # Investigation graph
    path(
        "graph/",
        views.investigation_graph,
        name="investigation_graph",
    ),

    # Intelligence dashboard
    path(
        "dashboard/",
        views.dashboard,
        name="dashboard",
    ),
    path(
        "api/community/",
        views.community_search,
        name="community_search",
    ),
        path(
        "url-analyzer/",
        views.url_analyzer,
        name="url_analyzer",
    ),

    path(
        "emergency/",
        views.emergency,
        name="emergency",
    ),

    path(
        "analysis/<int:pk>/export/<str:kind>/",
        views.export_analysis,
        name="export_analysis",
    ),
]