"""Decides *when* an incident is announced, and formats the message.

* New incident: announced after `group_wait_seconds`, so the first burst of related alerts
  lands in one message instead of five.
* Escalation (criticality got more urgent): announced immediately.
* Unacknowledged and still open: repeated every `repeat_minutes` for that criticality.
* Resolved: announced if the route says `notify_resolved`, except for incidents made only
  of point-in-time events (Falco, CrowdSec, scanner events such as drift): those "resolve"
  when the quiet grace runs out,
  which is no news, and announcing it doubled every security page.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import select

from . import links as links_mod
from .config import Settings
from .correlate import POINT_IN_TIME_SOURCES
from .db import Database
from .models import Incident, utcnow
from .notify import Message, Notifier
from .policy import CRIT_ORDER, Policy

log = logging.getLogger(__name__)

GROUP_WAIT_SECONDS = 30
TAGS = {"P1": ["rotating_light"], "P2": ["warning"], "P3": ["information_source"],
        "P4": ["memo"]}


def incident_url(settings: Settings, inc_id: int) -> str:
    base = settings.notify.public_url.rstrip("/")
    return f"{base}/incidents/{inc_id}" if base else ""


def format_incident(settings: Settings, inc: Incident, *, kind: str,
                    new_alert_ids: set[int] | None = None) -> Message:
    firing = [a for a in inc.alerts if a.status == "firing"]
    if kind == "update" and new_alert_ids:
        firing = [a for a in inc.alerts if a.id in new_alert_ids]
    lines = []
    if kind == "resolved":
        lines.append(f"Resolved after {_dur(inc)}.")
    analysis = inc.analysis or {}
    if analysis.get("summary"):
        lines.append(analysis["summary"])
        lines.append("")
    lines.append(f"{len(firing)} firing / {len(inc.alerts)} alerts · {inc.category}")
    for a in (firing or inc.alerts)[:8]:
        where = a.labels.get("namespace") or a.labels.get("node") or a.labels.get("instance", "")
        lines.append(f"• {a.name}{f' ({where})' if where else ''}: {a.summary[:160]}")
    if len(inc.alerts) > 8:
        lines.append(f"… and {len(inc.alerts) - 8} more")
    if analysis.get("next_steps"):
        lines.append("")
        lines.append("Next steps:")
        lines.extend(f"- {s}" for s in analysis["next_steps"][:4])
    prefix = {"new": "", "escalated": "ESCALATED ", "repeat": "STILL OPEN ",
              "resolved": "RESOLVED ", "update": f"+{len(firing)} NEW "}[kind]
    title = f"[{inc.criticality}] {prefix}{settings.cluster_name}: {inc.title}"
    url = incident_url(settings, inc.id)
    links = incident_links(settings, inc, firing or inc.alerts)
    actions = []
    click = url or links_mod.dashboard_url(settings)
    if click and kind != "resolved":
        actions.append({"action": "view", "label": "Open", "url": click})
    if kind != "resolved" and can_launch(settings, inc):
        base = links_mod.public_base(settings)
        token = settings.responder.launch_token
        actions.append({"action": "http", "label": "Launch responder", "method": "POST",
                        "url": f"{base}/api/v1/responder/launch?token={token}"
                               f"&incident={inc.id}&mode=ask", "clear": True})
        links.append(("Launch responder (asks before acting)",
                      links_mod.launch_url(settings, inc.id, "ask")))
        if settings.responder.allow_auto:
            actions.append({"action": "http", "label": "Fix it (auto)", "method": "POST",
                            "url": f"{base}/api/v1/responder/launch?token={token}"
                                   f"&incident={inc.id}&mode=auto", "clear": True})
            links.append(("Fix it automatically (Claude, no prompts)",
                          links_mod.launch_url(settings, inc.id, "auto")))
    return Message(title=title, body="\n".join(lines),
                   priority=1 if kind == "resolved" else 3,
                   tags=["white_check_mark"] if kind == "resolved" else TAGS.get(inc.criticality, []),
                   click=click, actions=actions, incident_id=inc.id, links=links)


def can_launch(settings: Settings, inc: Incident) -> bool:
    r = settings.responder
    return bool(r.enabled and r.public_launch_url and r.launch_token
                and inc.criticality in r.launch_criticalities
                and (inc.category == "security" or not r.launch_security_only))


def incident_links(settings: Settings, inc: Incident, alerts: list) -> list[tuple[str, str]]:
    links: list[tuple[str, str]] = [("Open in aisoc", incident_url(settings, inc.id))]
    seen: set[str] = set()
    logs_added = False
    for a in alerts[:8]:
        for label, u in links_mod.annotation_links(a.annotations or {}):
            if u not in seen:
                seen.add(u)
                links.append((f"{label}: {a.name}", u))
        if not logs_added:
            lu = links_mod.logs_url(settings, a.labels or {})
            if lu:
                links.append(("Logs in Grafana (last hour)", lu))
                logs_added = True
    links.append(("aisoc dashboard", links_mod.dashboard_url(settings)))
    return [(lbl, u) for lbl, u in links if u]


def _point_in_time_only(inc: Incident) -> bool:
    # Same set the correlator's sweep expires on a quiet grace (Falco, CrowdSec, scanner
    # events such as drift): their "resolution" is a timer, not a fix.
    return bool(inc.alerts) and all(a.source in POINT_IN_TIME_SOURCES
                                    or a.source.startswith("scanner:") for a in inc.alerts)


def _dur(inc: Incident) -> str:
    end = inc.resolved_at or utcnow()
    mins = int((end - inc.opened_at).total_seconds() // 60)
    return f"{mins // 60}h{mins % 60:02d}m" if mins >= 60 else f"{mins}m"


class Dispatcher:
    def __init__(self, settings: Settings, db: Database, policy: Policy,
                 notifier: Notifier) -> None:
        self.settings = settings
        self.db = db
        self.policy = policy
        self.notifier = notifier

    def _send(self, inc: Incident, kind: str, new_alert_ids: set[int] | None = None) -> None:
        route = self.policy.route(inc.criticality)
        msg = format_incident(self.settings, inc, kind=kind, new_alert_ids=new_alert_ids)
        if route.push and kind != "resolved":
            msg.priority = route.push_priority
            self.notifier.push(msg)
        elif route.push and kind == "resolved" and route.notify_resolved:
            self.notifier.push(msg)
        if route.email:
            self.notifier.mail(msg)

    @staticmethod
    def _new_alerts(inc: Incident) -> set[int]:
        seen = set(inc.notified_alert_ids or [])
        return {a.id for a in inc.alerts if a.status == "firing" and a.id not in seen}

    def tick(self, resolved_ids: list[int] | None = None) -> None:
        now = utcnow()
        with self.db.session() as s:
            open_incs = s.scalars(select(Incident).where(Incident.status != "resolved")).all()
            for inc in open_incs:
                route = self.policy.route(inc.criticality)
                if inc.notified_criticality is None:
                    if (now - inc.opened_at).total_seconds() < GROUP_WAIT_SECONDS:
                        continue
                    if not inc.alerts or all(a.status != "firing" for a in inc.alerts):
                        # Fired and resolved inside the group wait: record it, page nobody.
                        inc.notified_criticality = inc.criticality
                        continue
                    self._send(inc, "new")
                elif CRIT_ORDER[inc.criticality] < CRIT_ORDER[inc.notified_criticality]:
                    self._send(inc, "escalated")
                elif (new := self._new_alerts(inc)) and route.notify_updates and not inc.is_storm \
                        and inc.last_notified_at \
                        and now - inc.last_notified_at >= timedelta(minutes=route.update_minutes):
                    self._send(inc, "update", new)
                elif (route.repeat_minutes and inc.status == "open"
                      and inc.last_notified_at
                      and now - inc.last_notified_at >= timedelta(minutes=route.repeat_minutes)):
                    self._send(inc, "repeat")
                else:
                    continue
                inc.notified_criticality = inc.criticality
                inc.last_notified_at = now
                inc.notified_alert_ids = sorted({a.id for a in inc.alerts})
            for iid in resolved_ids or []:
                inc = s.get(Incident, iid)
                if inc is None or inc.notified_criticality is None:
                    continue
                route = self.policy.route(inc.criticality)
                if route.notify_resolved and not _point_in_time_only(inc):
                    self._send(inc, "resolved")
