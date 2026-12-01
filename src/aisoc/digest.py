"""Weekly digest: one e-mail with everything that is not urgent enough to page.

Sections: incidents of the week, open findings by severity (vulnerabilities, posture,
outdated software, ...), what aisoc fixed (PRs opened, findings resolved), and the health
of aisoc itself (failed notifications, scanner errors).
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from html import escape

from sqlalchemy import select

from .config import Settings
from .db import Database
from .models import Finding, Incident, Notification, Remediation, utcnow
from .notify import Message
from .policy import SEVERITY_ORDER


def build_digest(settings: Settings, db: Database, days: int = 7) -> Message:
    since = utcnow() - timedelta(days=days)
    with db.session() as s:
        incidents = s.scalars(select(Incident).where(Incident.opened_at >= since)
                              .order_by(Incident.criticality, Incident.opened_at)).all()
        open_f = s.scalars(select(Finding).where(Finding.status.in_(
            ["open", "queued", "pr_open"]))).all()
        resolved_f = s.scalars(select(Finding).where(Finding.resolved_at >= since)).all()
        prs = s.scalars(select(Remediation).where(Remediation.finished_at >= since,
                                                  Remediation.status == "pr_opened")).all()
        failed_n = s.scalars(select(Notification).where(Notification.sent_at >= since,
                                                        Notification.ok == 0)).all()
        scan_errors = {k.split(":", 2)[2]: v for k, v in db.kv_items("scan:errors:").items() if v}

        open_f = sorted(open_f, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category))
        sev_counts = Counter(f.severity for f in open_f)
        crit = sev_counts.get("critical", 0)
        high = sev_counts.get("high", 0)
        subject = (f"[aisoc weekly] {settings.cluster_name}: {len(incidents)} incidents, "
                   f"{crit} critical / {high} high open findings, {len(prs)} fix PRs")

        text: list[str] = [subject, ""]
        html: list[str] = [f"<h2>{escape(subject)}</h2>"]

        def section(title: str) -> None:
            text.extend(["", title, "=" * len(title)])
            html.append(f"<h3>{escape(title)}</h3>")

        def row(line: str, link: str = "") -> None:
            text.append(f"- {line}{f'  {link}' if link else ''}")
            html.append(f"<li>{escape(line)}"
                        f"{f' — <a href={escape(link)!r}>link</a>' if link else ''}</li>")

        section(f"Incidents ({len(incidents)})")
        html.append("<ul>")
        for inc in incidents[:40]:
            summary = (inc.analysis or {}).get("summary", "")
            row(f"[{inc.criticality}] {inc.title} — {inc.status}"
                f"{f': {summary}' if summary else ''}")
        html.append("</ul>")

        by_cat: dict[str, list[Finding]] = {}
        for f in open_f:
            by_cat.setdefault(f.category, []).append(f)
        section(f"Open findings ({len(open_f)}: " + ", ".join(
            f"{n} {sev}" for sev, n in sorted(sev_counts.items(),
                                              key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))) + ")")
        for cat, items in by_cat.items():
            text.append(f"  {cat}:")
            html.append(f"<h4>{escape(cat)}</h4><ul>")
            for f in items[:30]:
                state = {"queued": " (fix queued)", "pr_open": " (PR open)"}.get(f.status, "")
                row(f"[{f.severity}] {f.title}{state}", f.pr_url)
            if len(items) > 30:
                row(f"… {len(items) - 30} more")
            html.append("</ul>")

        section(f"Fixed this week ({len(resolved_f)} findings resolved, {len(prs)} PRs opened)")
        html.append("<ul>")
        for r in prs:
            row(f"PR for {r.subject_type} #{r.subject_id}: {r.summary[:100]}", r.pr_url)
        for f in resolved_f[:30]:
            row(f"resolved: {f.title}")
        html.append("</ul>")

        if failed_n or scan_errors:
            section("aisoc health")
            html.append("<ul>")
            if failed_n:
                row(f"{len(failed_n)} notifications failed (last: {failed_n[-1].error[:120]})")
            for name, err in scan_errors.items():
                row(f"scanner {name}: {err.splitlines()[0][:160]}")
            html.append("</ul>")

    return Message(title=subject, body="\n".join(text), html="\n".join(html), priority=2)
