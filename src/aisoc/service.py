"""The aisoc service: wires components together and runs the background loops.

Loops (all in one process, each in its own asyncio task, blocking work in threads):

* ``incident_loop``  every 10s — sweep correlation state, dispatch notifications.
* ``analysis_loop``  every 15s — analyse pending incidents, send analysis follow-ups,
  queue code fixes.
* ``scan_loop``      every 30s — run scanners whose interval elapsed, reconcile findings.
* ``remediation_loop`` — one remediation job at a time, then a pause.
* ``heartbeat_loop`` every minute — Watchdog dead-man check, outbound ping.
* ``digest_loop``    hourly check — weekly digest e-mail.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx
from sqlalchemy import select

from . import links, metrics
from .analyze import Analyzer
from .analyze.llm import LLM
from .config import Settings
from .correlate import Correlator
from .db import Database
from .digest import build_digest
from .dispatch import Dispatcher, format_incident
from .ingest import RawAlert
from .models import Finding, Incident, utcnow
from .notify import EmailChannel, Message, Notifier, NtfyChannel
from .policy import CRIT_ORDER, SEVERITY_ORDER, Policy
from .remediate import RemediationWorker
from .responder import Responder
from .scanners import ALL as SCANNERS
from .scanners import ScanContext, ScanResult
from .sources import Kubernetes, Loki, Prometheus

log = logging.getLogger(__name__)


class AISOC:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = Database(settings.database_url)
        self.db.create_all()
        self.policy = Policy(settings.policy)
        self.correlator = Correlator(settings.correlation, self.policy)
        self.notifier = Notifier(self.db, NtfyChannel(settings.notify.ntfy),
                                 EmailChannel(settings.notify.email))
        self.dispatcher = Dispatcher(settings, self.db, self.policy, self.notifier)
        self.prom = Prometheus(settings.sources.prometheus.url)
        self.loki = Loki(settings.sources.loki.url)
        self.kube = Kubernetes(settings.sources.kubernetes.api_url,
                               on=settings.sources.kubernetes.enabled)
        self.llm = LLM(settings.llm)
        self.analyzer = Analyzer(settings, self.db, self.llm, self.prom, self.loki, self.kube)
        self.remediator = RemediationWorker(settings, self.db)
        self.analyzer.repo_catalog = self.remediator.catalog
        self.responder = Responder(settings, self.kube, self.notifier)
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    # ------------------------------------------------------------------ ingest
    def ingest(self, raws: list[RawAlert]) -> dict:
        watchdog = self.settings.heartbeat.watchdog_alert
        if any(r.name == watchdog for r in raws):
            self.db.set_kv_time("heartbeat:watchdog")
        with self.db.session() as s:
            res = self.correlator.ingest(s, raws)
        metrics.ALERTS_INGESTED.inc(res.accepted)
        for iid in res.new_incidents:
            self._maybe_auto_respond(iid)
        return {"accepted": res.accepted, "ignored": res.ignored,
                "incidents": sorted(res.touched_incidents)}

    def _maybe_auto_respond(self, incident_id: int) -> None:
        if not self.responder.auto_launch:
            return
        with self.db.session() as s:
            inc = s.get(Incident, incident_id)
            if inc is None or inc.category != "security" or inc.criticality != "P1":
                return
        self.responder.launch(reason=f"auto: P1 security incident #{incident_id}",
                              incident_id=incident_id)

    # ------------------------------------------------------------------ findings
    def reconcile(self, scanner: str, result: ScanResult) -> tuple[int, int]:
        """Upsert findings; resolve ones this scanner no longer reports. Returns (new, resolved)."""
        now = utcnow()
        new = resolved = 0
        seen = set()
        with self.db.session() as s:
            for fd in result.findings:
                seen.add(fd.key)
                f = s.scalar(select(Finding).where(Finding.key == fd.key))
                if f is None:
                    f = Finding(key=fd.key, scanner=scanner, first_seen=now)
                    s.add(f)
                    new += 1
                elif f.status == "resolved":
                    f.status = "open"
                    f.resolved_at = None
                    f.notified = 0
                    new += 1
                elif f.status == "accepted" and (SEVERITY_ORDER.get(fd.severity, 9)
                                                 < SEVERITY_ORDER.get(f.severity, 9)):
                    # The risk that was accepted is not this one: it got worse.
                    f.status = "open"
                    f.notified = 0
                    new += 1
                f.title, f.severity, f.category = fd.title[:300], fd.severity, fd.category
                f.resource, f.description = fd.resource[:300], fd.description
                f.evidence, f.remediation_hint = fd.evidence, fd.remediation_hint
                if fd.target_repo and not f.target_repo:
                    f.target_repo = fd.target_repo
                f.last_seen = now
            if result.complete:
                for f in s.scalars(select(Finding).where(Finding.scanner == scanner,
                                                         Finding.status != "resolved")):
                    if f.key not in seen and f.scanner != "manual":
                        f.status = "resolved"
                        f.resolved_at = now
                        resolved += 1
        return new, resolved

    def run_scanner(self, name: str) -> ScanResult:
        cls = SCANNERS[name]
        cfg = self.settings.scanners.get(name)
        ctx = ScanContext(self.settings, self.db, self.kube, self.prom, self.loki,
                          cfg.options if cfg else {})
        started = utcnow()
        try:
            result = cls().scan(ctx)
        except Exception as e:  # noqa: BLE001
            log.exception("scanner %s crashed", name)
            result = ScanResult(errors=[f"crash: {e}"], complete=False)
        new, resolved = self.reconcile(name, result)
        if result.alerts:
            self.ingest(result.alerts)
        self.db.set_kv_time(f"scan:last:{name}", started)
        self.db.set_kv(f"scan:errors:{name}", "\n".join(result.errors)[:4000])
        metrics.SCANS.labels(name, "error" if result.errors else "ok").inc()
        log.info("scanner %s: %d findings (%d new, %d resolved), %d alerts, %d errors",
                 name, len(result.findings), new, resolved, len(result.alerts),
                 len(result.errors))
        self._notify_new_findings()
        return result

    def _notify_new_findings(self) -> None:
        """Critical findings get pushed once; the rest wait for the weekly digest."""
        with self.db.session() as s:
            fresh = s.scalars(select(Finding).where(Finding.status == "open",
                                                    Finding.notified == 0)).all()
            for f in fresh:
                f.notified = 1
                if f.severity != "critical":
                    continue
                route = self.policy.route(self.policy.finding_criticality(f.severity))
                msg = Message(title=f"[finding] {self.settings.cluster_name}: {f.title}",
                              body=f"{f.description}\n\n{f.remediation_hint}".strip(),
                              priority=route.push_priority, tags=["mag"], finding_id=f.id,
                              links=self.finding_links(f))
                msg.click = next((u for _, u in msg.links), "")
                if route.push:
                    self.notifier.push(msg)
                if route.email:
                    self.notifier.mail(msg)

    def finding_links(self, f: Finding) -> list[tuple[str, str]]:
        ev = f.evidence or {}
        out = [("Open in aisoc", links.ui_url(self.settings, f"/findings/{f.id}")),
               ("Fix PR", f.pr_url)]
        for key in ("html_url", "url", "advisory_url", "primary_url"):
            v = str(ev.get(key) or "")
            if v.startswith(("http://", "https://")):
                out.append(("Details", v))
                break
        repo = next((r for r in self.remediator.catalog.all() if r.name == f.target_repo), None)
        if repo:
            out.append((f"Repository {repo.name}", repo.url))
        out.append(("aisoc dashboard", links.dashboard_url(self.settings)))
        return [(lbl, u) for lbl, u in out if u]

    # ----------------------------------------------------------- repositories
    def repo_tick(self) -> None:
        """Ask for a decision on newly discovered repositories, and keep asking."""
        d = self.settings.remediation.discover
        if not (d.owner and d.require_approval):
            return
        pending = self.remediator.catalog.pending()
        if not pending:
            return
        now = utcnow()
        due, oldest = [], now
        for r in pending:
            since = self.db.get_kv_time(f"repo:pending_since:{r.name}")
            if since is None:
                since = now
                self.db.set_kv_time(f"repo:pending_since:{r.name}", now)
            oldest = min(oldest, since)
            last = self.db.get_kv_time(f"repo:reminded:{r.name}")
            if last is None or now - last >= timedelta(hours=d.remind_hours):
                due.append(r)
        if not due:
            return
        reminder = any(self.db.get_kv_time(f"repo:reminded:{r.name}") for r in due)
        lines = [("Still waiting for your decision — " if reminder else "")
                 + "aisoc found repositories it is not allowed to work on yet. Approve to let "
                 "it open fix PRs and run Renovate there; ignore to stop being asked.", ""]
        msg_links: list[tuple[str, str]] = []
        for r in pending:
            lines.append(f"• {r.name}: {r.description or '(no description)'}\n  {r.url}")
            msg_links.append((f"Review {r.name}", links.repo_review_url(self.settings, r.name)))
        msg_links.append(("All repositories in aisoc", links.ui_url(self.settings, "/repos")))
        msg = Message(title=f"[aisoc] {len(pending)} new repositor"
                            f"{'y' if len(pending) == 1 else 'ies'} waiting for approval",
                      body="\n".join(lines), priority=3, tags=["package"],
                      links=[(lbl, u) for lbl, u in msg_links if u])
        msg.click = next((u for _, u in msg.links), "")
        msg.actions = [{"action": "view", "label": lbl[:40], "url": u}
                       for lbl, u in msg.links[:3]]
        self.notifier.mail(msg)
        if now - oldest >= timedelta(hours=d.push_after_hours):
            self.notifier.push(msg)
        for r in due:
            self.db.set_kv_time(f"repo:reminded:{r.name}", now)

    def enabled_scanners(self) -> list[str]:
        return [n for n, c in self.settings.scanners.items() if c.enabled and n in SCANNERS]

    def due_scanners(self) -> list[str]:
        due = []
        now = utcnow()
        for name in self.enabled_scanners():
            cfg = self.settings.scanners[name]
            interval = cfg.interval_minutes or SCANNERS[name].default_interval_minutes
            last = self.db.get_kv_time(f"scan:last:{name}")
            if last is None or now - last >= timedelta(minutes=interval):
                due.append(name)
        return due

    # ------------------------------------------------------------------ loops
    async def _every(self, seconds: float, fn, name: str) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.to_thread(fn)
            except Exception:  # noqa: BLE001
                log.exception("%s iteration failed", name)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=seconds)
            except TimeoutError:
                pass

    def incident_tick(self) -> None:
        self.responder.tick()
        with self.db.session() as s:
            resolved = self.correlator.sweep(s)
        self.dispatcher.tick(resolved)
        with self.db.session() as s:
            open_n = s.query(Incident).filter(Incident.status != "resolved").count()
            metrics.OPEN_INCIDENTS.set(open_n)
            metrics.OPEN_FINDINGS.set(s.query(Finding).filter(
                Finding.status.in_(["open", "queued", "pr_open"])).count())

    def analysis_tick(self) -> None:
        for iid in self.analyzer.pending():
            result = self.analyzer.analyze(iid)
            if result is None:
                continue
            metrics.ANALYSES.inc()
            self._send_analysis_followup(iid)
            if self.remediator.enabled and self.analyzer.wants_remediation(iid):
                self.remediator.enqueue("incident", iid, result.get("target_repo", ""))
            if result.get("suspected_attack"):
                self._escalate_suspected_attack(iid)

    def _send_analysis_followup(self, iid: int) -> None:
        """If the incident was already announced without analysis, send the analysis."""
        with self.db.session() as s:
            inc = s.get(Incident, iid)
            if inc is None or inc.notified_criticality is None:
                return  # first notification will include the analysis
            route = self.policy.route(inc.criticality)
            msg = format_incident(self.settings, inc, kind="new")
            msg.title = f"[{inc.criticality}] analysis: {inc.title}"
            msg.priority = 2
            if route.push:
                self.notifier.push(msg)
            if route.email:
                self.notifier.mail(msg)

    def _escalate_suspected_attack(self, iid: int) -> None:
        with self.db.session() as s:
            inc = s.get(Incident, iid)
            if inc is None or CRIT_ORDER.get(inc.criticality, 9) <= 1:
                return
            # The model can *raise* attention but never lower it, and only one step: a
            # suspected attack in a P3 becomes P2 (pushes), not a 3am P1 on a guess.
            inc.criticality = {"P4": "P3", "P3": "P2", "P2": "P1"}[inc.criticality]
            inc.category = "security"

    def scan_tick(self) -> None:
        for name in self.due_scanners():
            self.run_scanner(name)

    def remediation_tick(self) -> None:
        if not self.remediator.enabled:
            return
        self.remediator.enqueue_eligible_findings()
        job = self.remediator.next_job()
        if job is not None:
            rem = self.remediator.run(job)
            metrics.REMEDIATIONS.labels(rem.status).inc()
            if rem.status == "pr_opened":
                msg = Message(
                    title=f"[fix] PR ready: {rem.summary[:80] or rem.repo}",
                    body=f"aisoc opened a pull request for {rem.subject_type} "
                         f"#{rem.subject_id} in {rem.repo}:\n{rem.pr_url}\n\n"
                         f"{rem.summary}\n\nReview and merge to apply; close it to reject.",
                    priority=2, tags=["wrench"], click=rem.pr_url,
                    actions=[{"action": "view", "label": "Review PR", "url": rem.pr_url}],
                    links=[(lbl, u) for lbl, u in (
                        ("Review the PR", rem.pr_url),
                        ("Open in aisoc", links.ui_url(
                            self.settings, f"/{rem.subject_type}s/{rem.subject_id}")),
                        ("aisoc dashboard", links.dashboard_url(self.settings))) if u])
                self.notifier.push(msg)
                self.notifier.mail(msg)

    def heartbeat_tick(self) -> None:
        hb = self.settings.heartbeat
        now = utcnow()
        last = self.db.get_kv_time("heartbeat:watchdog")
        started = self.db.get_kv_time("service:started") or now
        reference = last or started
        if now - reference > timedelta(minutes=hb.watchdog_timeout_minutes):
            if self.db.get_kv("heartbeat:watchdog_paged") != "1":
                self.db.set_kv("heartbeat:watchdog_paged", "1")
                self.ingest([RawAlert(
                    source="aisoc", name="AlertPipelineSilent", status="firing",
                    severity="critical", category="availability",
                    summary=f"No '{hb.watchdog_alert}' heartbeat from Alertmanager for "
                            f"{int((now - reference).total_seconds() // 60)} minutes. Alerts "
                            f"from Prometheus/Loki are probably not arriving.",
                    labels={"component": "alertmanager"}, fingerprint="aisoc-watchdog")])
        elif last and self.db.get_kv("heartbeat:watchdog_paged") == "1":
            self.db.set_kv("heartbeat:watchdog_paged", "0")
            self.ingest([RawAlert(source="aisoc", name="AlertPipelineSilent",
                                  status="resolved", fingerprint="aisoc-watchdog",
                                  labels={"component": "alertmanager"})])
        if hb.ping_url:
            try:
                httpx.get(hb.ping_url, timeout=10)
            except httpx.HTTPError as e:
                log.warning("heartbeat ping failed: %s", e)

    def digest_tick(self) -> None:
        d = self.settings.digest
        if not d.enabled:
            return
        local = datetime.now(UTC).astimezone(ZoneInfo(d.timezone))
        if local.weekday() != d.weekday or local.hour != d.hour:
            return
        stamp = local.strftime("%Y-%W")
        if self.db.get_kv("digest:last") == stamp:
            return
        msg = build_digest(self.settings, self.db)
        if self.notifier.mail(msg, bypass_limit=True):
            self.db.set_kv("digest:last", stamp)

    async def start(self) -> None:
        self.db.set_kv_time("service:started")
        loops = [
            (10, self.incident_tick, "incident"),
            (15, self.analysis_tick, "analysis"),
            (30, self.scan_tick, "scan"),
            (max(30, self.settings.remediation.interval_seconds), self.remediation_tick,
             "remediation"),
            (max(30, self.settings.heartbeat.ping_interval_seconds), self.heartbeat_tick,
             "heartbeat"),
            (300, self.digest_tick, "digest"),
            (600, self.repo_tick, "repos"),
        ]
        for secs, fn, name in loops:
            self._tasks.append(asyncio.create_task(self._every(secs, fn, name), name=name))
        log.info("aisoc started: scanners=%s llm=%s remediation=%s ntfy=%s email=%s",
                 self.enabled_scanners(), self.settings.llm.provider,
                 "on" if self.remediator.enabled else "off",
                 "on" if self.notifier.ntfy.configured else "off",
                 "on" if self.notifier.email.configured else "off")

    async def stop(self) -> None:
        self._stop.set()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
