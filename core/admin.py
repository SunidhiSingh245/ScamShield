from django.contrib import admin

from .models import Analysis, ScamReport


@admin.register(Analysis)
class AnalysisAdmin(admin.ModelAdmin):
    list_display = ("id", "owner", "created_at")
    list_filter = ("created_at",)
    search_fields = ("owner__username",)
    readonly_fields = ("created_at",)


@admin.register(ScamReport)
class ScamReportAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "title",
        "owner",
        "channel",
        "status",
        "created_at",
    )

    list_filter = ("status", "channel", "created_at")

    search_fields = (
        "title",
        "description",
        "owner__username",
    )

    readonly_fields = (
        "owner",
        "title",
        "description",
        "channel",
        "result",
        "created_at",
        "updated_at",
    )

    actions = ("approve_reports", "reject_reports")

    @admin.action(description="Approve selected reports")
    def approve_reports(self, request, queryset):
        count = queryset.update(status="approved")
        self.message_user(request, f"{count} report(s) approved.")

    @admin.action(description="Reject selected reports")
    def reject_reports(self, request, queryset):
        count = queryset.update(status="rejected")
        self.message_user(request, f"{count} report(s) rejected.")

    def has_add_permission(self, request):
        return False