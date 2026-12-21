from collections import Counter
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .engine import analyze_message
from .forms import (
    MessageAnalysisForm,
    RegistrationForm,
    ScamReportForm,
)
from .models import Analysis, ScamReport
from .services import find_domain_clusters
from django.db.models import Q
from django.http import JsonResponse
from django.views.decorators.http import require_GET
import csv
from io import BytesIO
from xml.sax.saxutils import escape

from django.http import Http404, HttpResponse
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
)

from .forms import URLAnalysisForm
from .url_engine import inspect_url


# --------------------------------------------------
# Home
# --------------------------------------------------

def home(request):
    return render(request, "core/home.html")


# --------------------------------------------------
# Registration
# --------------------------------------------------

def register(request):
    if request.user.is_authenticated:
        return redirect("analyzer")

    if request.method == "POST":
        form = RegistrationForm(request.POST)

        if form.is_valid():
            user = form.save()
            login(request, user)

            return redirect("analyzer")
    else:
        form = RegistrationForm()

    return render(
        request,
        "core/register.html",
        {"form": form},
    )


# --------------------------------------------------
# Message analysis
# --------------------------------------------------

@login_required
def analyzer(request):
    if request.method == "POST":
        form = MessageAnalysisForm(request.POST)

        if form.is_valid():
            message = form.cleaned_data["message"]

            analysis = Analysis.objects.create(
                owner=request.user,
                message=message,
                result=analyze_message(message),
            )

            return redirect(
                "analysis_detail",
                pk=analysis.pk,
            )
    else:
        form = MessageAnalysisForm()

    return render(
        request,
        "core/analyzer.html",
        {"form": form},
    )


@login_required
def analysis_detail(request, pk):
    analysis = get_object_or_404(
        Analysis,
        pk=pk,
        owner=request.user,
    )

    return render(
        request,
        "core/analysis_detail.html",
        {"analysis": analysis},
    )


@login_required
def history(request):
    analyses = Analysis.objects.filter(
        owner=request.user,
    )

    return render(
        request,
        "core/history.html",
        {"analyses": analyses},
    )


# --------------------------------------------------
# Community reports
# --------------------------------------------------

def community(request):
    reports = ScamReport.objects.filter(
        status="approved",
    )

    return render(
        request,
        "core/community.html",
        {"reports": reports},
    )


@login_required
def my_reports(request):
    reports = ScamReport.objects.filter(
        owner=request.user,
    )

    return render(
        request,
        "core/my_reports.html",
        {"reports": reports},
    )


@login_required
def report_create(request):
    if request.method == "POST":
        form = ScamReportForm(request.POST)

        if form.is_valid():
            report = form.save(commit=False)

            report.owner = request.user
            report.status = "pending"

            report.result = analyze_message(
                f"{report.title}\n{report.description}"
            )

            report.save()

            messages.success(
                request,
                "Your report was submitted for administrator review.",
            )

            return redirect("my_reports")
    else:
        form = ScamReportForm()

    return render(
        request,
        "core/report_form.html",
        {
            "form": form,
            "page_title": "Submit a scam report",
        },
    )


@login_required
def report_edit(request, pk):
    report = get_object_or_404(
        ScamReport,
        pk=pk,
        owner=request.user,
    )

    if request.method == "POST":
        form = ScamReportForm(
            request.POST,
            instance=report,
        )

        if form.is_valid():
            report = form.save(commit=False)

            # Every edit requires another moderation review.
            report.status = "pending"

            report.result = analyze_message(
                f"{report.title}\n{report.description}"
            )

            report.save()

            messages.success(
                request,
                "Your report was updated and returned to pending review.",
            )

            return redirect("my_reports")
    else:
        form = ScamReportForm(instance=report)

    return render(
        request,
        "core/report_form.html",
        {
            "form": form,
            "page_title": "Edit your report",
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def report_delete(request, pk):
    report = get_object_or_404(
        ScamReport,
        pk=pk,
        owner=request.user,
    )

    if request.method == "POST":
        report.delete()

        messages.success(
            request,
            "Your report was deleted.",
        )

        return redirect("my_reports")

    return render(
        request,
        "core/report_confirm_delete.html",
        {"report": report},
    )


# --------------------------------------------------
# Domain correlation
# --------------------------------------------------

def domain_clusters(request):
    clusters = find_domain_clusters()

    return render(
        request,
        "core/clusters.html",
        {"clusters": clusters},
    )


# --------------------------------------------------
# Investigation graph
# --------------------------------------------------

def investigation_graph(request):
    reports = list(
        ScamReport.objects.filter(
            status="approved",
        )[:100]
    )

    graph_data = {
        "reports": [
            {
                "id": report.pk,
                "title": report.title,
                "channel": report.channel,
                "score": report.result.get("score", 0),
                "level": report.result.get("level", "Low"),
                "domains": sorted(
                    set(report.result.get("domains", []))
                ),
            }
            for report in reports
        ]
    }

    return render(
        request,
        "core/graph.html",
        {"graph_data": graph_data},
    )


# --------------------------------------------------
# Intelligence dashboard
# --------------------------------------------------

def dashboard(request):
    reports = list(
        ScamReport.objects.filter(status="approved")
    )

    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    }

    category_counts = Counter()
    domain_counts = Counter()
    channel_counts = Counter()
    date_counts = Counter()

    for report in reports:
        result = report.result

        level = result.get("level", "Low")

        if level in risk_counts:
            risk_counts[level] += 1

        category_counts.update(
            set(result.get("categories", []))
        )

        domain_counts.update(
            set(result.get("domains", []))
        )

        channel_counts.update([report.channel])

        report_date = timezone.localtime(
            report.created_at
        ).date()

        date_counts.update([report_date])

    total_reports = len(reports)

    risk_distribution = [
        {
            "level": level,
            "count": count,
            "percentage": (
                round(count / total_reports * 100)
                if total_reports else 0
            ),
        }
        for level, count in risk_counts.items()
    ]

    today = timezone.localdate()
    trend = []

    for days_ago in range(6, -1, -1):
        day = today - timedelta(days=days_ago)

        trend.append({
            "date": day,
            "count": date_counts[day],
        })

    trend_max = max(
        (item["count"] for item in trend),
        default=0,
    ) or 1

    context = {
        "total_reports": total_reports,
        "total_analyses": Analysis.objects.count(),
        "high_risk_reports": (
            risk_counts["High"] + risk_counts["Critical"]
        ),
        "risk_distribution": risk_distribution,
        "top_categories": category_counts.most_common(6),
        "top_domains": domain_counts.most_common(6),
        "channels": channel_counts.most_common(),
        "recent_reports": reports[:5],
        "clusters": find_domain_clusters(),
        "trend": trend,
        "trend_max": trend_max,
    }

    return render(
        request,
        "core/dashboard.html",
        context,
    )
@require_GET
def community_search(request):
    reports = ScamReport.objects.filter(status="approved")

    query = request.GET.get("q", "").strip()[:200]
    channel = request.GET.get("channel", "").strip()
    level = request.GET.get("level", "").strip()

    if query:
        reports = reports.filter(
            Q(title__icontains=query)
            | Q(description__icontains=query)
            | Q(result__domains__icontains=query)
        )

    if channel:
        reports = reports.filter(channel=channel)

    if level:
        reports = reports.filter(result__level=level)

    total = reports.count()

    results = [
        {
            "id": report.pk,
            "title": report.title,
            "description": report.description,
            "channel": report.channel,
            "score": report.result.get("score", 0),
            "level": report.result.get("level", "Low"),
            "categories": report.result.get("categories", []),
            "domains": report.result.get("domains", []),
            "date": timezone.localtime(
                report.created_at
            ).strftime("%d %b %Y"),
        }
        for report in reports[:100]
    ]

    return JsonResponse({
        "total": total,
        "reports": results,
    })
def url_analyzer(request):
    result = None

    if request.method == "POST":
        form = URLAnalysisForm(request.POST)

        if form.is_valid():
            result = inspect_url(form.cleaned_data["url"])
    else:
        form = URLAnalysisForm()

    return render(
        request,
        "core/url_analyzer.html",
        {
            "form": form,
            "result": result,
        },
    )


def emergency(request):
    return render(request, "core/emergency.html")


@login_required
def export_analysis(request, pk, kind):
    analysis = get_object_or_404(
        Analysis,
        pk=pk,
        owner=request.user,
    )

    result = analysis.result
    findings = result.get("findings", [])

    recommendations = list(dict.fromkeys(
        finding["advice"]
        for finding in findings
        if finding.get("advice")
    ))

    if not recommendations:
        recommendations = [
            "Verify unexpected requests through an independent official channel."
        ]

    # Compare against approved public reports only.
    domains = set(result.get("domains", []))
    related_ids = []

    if domains:
        for report in ScamReport.objects.filter(status="approved"):
            report_domains = set(
                report.result.get("domains", [])
            )

            if domains.intersection(report_domains):
                related_ids.append(str(report.pk))

    # Deliberately omit the original message and matched snippets.
    rows = [
        ("Analysis ID", str(analysis.pk)),
        (
            "Analysis date",
            timezone.localtime(
                analysis.created_at
            ).strftime("%d %b %Y, %I:%M %p %Z"),
        ),
        (
            "Possible categories",
            ", ".join(result.get("categories", [])),
        ),
        ("Risk score", str(result.get("score", 0))),
        ("Detected risk level", result.get("level", "Low")),
        (
            "Warning indicators",
            "; ".join(
                finding.get("name", "")
                for finding in findings
            ) or "No configured warning indicators matched.",
        ),
        (
            "Related approved report IDs",
            ", ".join(related_ids) or "None found",
        ),
        ("Recommendations", "; ".join(recommendations)),
        (
            "Limitations",
            "Heuristic assessment, not a verified probability of fraud. "
            "Low detected risk does not establish safety. "
            "Shared domains do not prove common ownership.",
        ),
    ]

    if kind == "csv":
        response = HttpResponse(
            content_type="text/csv; charset=utf-8"
        )

        writer = csv.writer(response)
        writer.writerow(["Field", "Value"])

        def safe_cell(value):
            text = str(value)

            # Prevent spreadsheet formula interpretation.
            if text.lstrip().startswith(("=", "+", "-", "@")):
                return "'" + text

            return text

        for label, value in rows:
            writer.writerow([
                safe_cell(label),
                safe_cell(value),
            ])

    elif kind == "pdf":
        buffer = BytesIO()
        styles = getSampleStyleSheet()

        story = [
            Paragraph(
                "ScamShield Analysis Summary",
                styles["Title"],
            ),
            Spacer(1, 16),
        ]

        for label, value in rows:
            story.append(
                Paragraph(
                    escape(str(label)),
                    styles["Heading3"],
                )
            )

            story.append(
                Paragraph(
                    escape(str(value)),
                    styles["BodyText"],
                )
            )

            story.append(Spacer(1, 10))

        SimpleDocTemplate(buffer).build(story)

        response = HttpResponse(
            buffer.getvalue(),
            content_type="application/pdf",
        )

    else:
        raise Http404("Unsupported export format.")

    response["Content-Disposition"] = (
        f'attachment; filename="scamshield-analysis-{analysis.pk}.{kind}"'
    )

    response["Cache-Control"] = "private, no-store"

    return response