from collections import defaultdict

from .models import ScamReport


def find_domain_clusters():
    domain_reports = defaultdict(list)

    reports = ScamReport.objects.filter(status="approved")

    for report in reports:
        # Use a set so a domain counts only once per report.
        domains = set(report.result.get("domains", []))

        for domain in domains:
            domain_reports[domain].append(report)

    clusters = []

    for domain, reports in domain_reports.items():
        if len(reports) < 2:
            continue

        categories = sorted({
            category
            for report in reports
            for category in report.result.get("categories", [])
        })

        clusters.append({
            "domain": domain,
            "count": len(reports),
            "reports": reports,
            "categories": categories,
            "first_seen": min(
                report.created_at for report in reports
            ),
            "latest_seen": max(
                report.created_at for report in reports
            ),
        })

    return sorted(
        clusters,
        key=lambda cluster: (-cluster["count"], cluster["domain"]),
    )