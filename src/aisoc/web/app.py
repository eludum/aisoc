"""HTTP surface: ingest webhooks, JSON API, small server-rendered UI, /metrics."""

from __future__ import annotations

import contextlib
import secrets
from pathlib import Path
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import select

from .. import __version__, metrics
from ..ingest.adapters import ADAPTERS
from ..models import Alert, Finding, Incident, Notification, Remediation, utcnow
from ..policy import SEVERITY_ORDER
from ..responder import briefing
from ..scanners import ALL as SCANNERS
from ..service import AISOC

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
basic = HTTPBasic(auto_error=False)


def _eq(a: str, b: str) -> bool:
    return secrets.compare_digest(a.encode(), b.encode())


def incident_dict(inc: Incident, alerts: bool = True) -> dict[str, Any]:
    d = {"id": inc.id, "title": inc.title, "status": inc.status,
         "criticality": inc.criticality, "category": inc.category, "entities": inc.entities,
         "storm": bool(inc.is_storm), "opened_at": inc.opened_at, "updated_at": inc.updated_at,
         "resolved_at": inc.resolved_at, "acknowledged_at": inc.acknowledged_at,
         "analysis": inc.analysis, "analysis_status": inc.analysis_status,
         "alert_count": len(inc.alerts), "firing": inc.firing_count}
    if alerts:
        d["alerts"] = [{"id": a.id, "source": a.source, "name": a.name, "status": a.status,
                        "severity": a.severity, "criticality": a.criticality,
                        "summary": a.summary, "labels": a.labels, "occurrences": a.occurrences,
                        "starts_at": a.starts_at, "ends_at": a.ends_at} for a in inc.alerts]
    return d


def finding_dict(f: Finding) -> dict[str, Any]:
    return {c: getattr(f, c) for c in ("id", "key", "scanner", "title", "description",
                                       "severity", "category", "resource", "evidence",
                                       "remediation_hint", "status", "target_repo", "pr_url",
                                       "first_seen", "last_seen", "resolved_at")}


def create_app(soc: AISOC) -> FastAPI:
    cfg = soc.settings
    metrics.register_state(soc.db)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        await soc.start()
        yield
        await soc.stop()

    app = FastAPI(title="aisoc", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")
    TEMPLATES.env.globals.update(cluster=cfg.cluster_name, version=__version__)

    # ---------------------------------------------------------------- auth
    def ingest_auth(request: Request, token: str | None = Query(default=None)) -> None:
        want = cfg.auth.ingest_token
        if not want:
            return
        got = token or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not got or not _eq(got, want):
            raise HTTPException(401, "invalid ingest token")

    def ui_auth(creds: HTTPBasicCredentials | None = Depends(basic)) -> None:
        if not cfg.auth.ui_username:
            return
        if creds is None or not (_eq(creds.username, cfg.auth.ui_username)
                                 and _eq(creds.password, cfg.auth.ui_password)):
            raise HTTPException(401, "authentication required",
                                headers={"WWW-Authenticate": "Basic"})

    def write_auth(creds: HTTPBasicCredentials | None = Depends(basic)) -> None:
        """Mutations need UI credentials; without configured credentials they are refused."""
        if not cfg.auth.ui_username:
            raise HTTPException(403, "set auth.ui_username/ui_password to enable actions")
        ui_auth(creds)

    # ---------------------------------------------------------------- plumbing
    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        with soc.db.session() as s:
            s.execute(select(1))
        return {"ok": True, "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    def prom_metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---------------------------------------------------------------- ingest
    @app.post("/api/v1/ingest/{source}", dependencies=[Depends(ingest_auth)])
    async def ingest(source: str, request: Request) -> dict:
        adapter = ADAPTERS.get(source)
        if adapter is None:
            raise HTTPException(404, f"unknown source {source!r}; known: {sorted(ADAPTERS)}")
        try:
            payload = await request.json()
        except ValueError as e:
            raise HTTPException(400, "body must be JSON") from e
        raws = adapter(payload)
        return soc.ingest(raws)

    # ---------------------------------------------------------------- incidents
    @app.get("/api/v1/incidents", dependencies=[Depends(ui_auth)])
    def list_incidents(status: str | None = None, limit: int = 100) -> list[dict]:
        with soc.db.session() as s:
            q = select(Incident).order_by(Incident.updated_at.desc()).limit(min(limit, 500))
            if status == "open":
                q = q.where(Incident.status != "resolved")
            elif status:
                q = q.where(Incident.status == status)
            return [incident_dict(i, alerts=False) for i in s.scalars(q)]

    @app.get("/api/v1/incidents/{iid}", dependencies=[Depends(ui_auth)])
    def get_incident(iid: int) -> dict:
        with soc.db.session() as s:
            inc = s.get(Incident, iid)
            if inc is None:
                raise HTTPException(404)
            return incident_dict(inc)

    def _incident_action(iid: int, action: str) -> str:
        with soc.db.session() as s:
            inc = s.get(Incident, iid)
            if inc is None:
                raise HTTPException(404)
            if action == "ack" and inc.status == "open":
                inc.status, inc.acknowledged_at = "acknowledged", utcnow()
            elif action == "resolve":
                inc.status, inc.resolved_at = "resolved", utcnow()
            elif action == "analyze":
                inc.analysis_status = "pending"
        if action == "remediate":
            soc.remediator.enqueue("incident", iid)
        if action == "respond":
            return soc.responder.launch(f"manual launch for incident #{iid}", incident_id=iid)
        return "ok"

    @app.post("/api/v1/incidents/{iid}/{action}", dependencies=[Depends(write_auth)])
    def incident_action(iid: int, action: str) -> dict:
        if action not in ("ack", "resolve", "analyze", "remediate", "respond"):
            raise HTTPException(404)
        return {"result": _incident_action(iid, action)}

    # ---------------------------------------------------------------- findings
    @app.get("/api/v1/findings", dependencies=[Depends(ui_auth)])
    def list_findings(status: str = "active", severity: str | None = None,
                      scanner: str | None = None) -> list[dict]:
        with soc.db.session() as s:
            q = select(Finding)
            if status == "active":
                q = q.where(Finding.status.in_(["open", "queued", "pr_open"]))
            elif status != "all":
                q = q.where(Finding.status == status)
            if severity:
                q = q.where(Finding.severity == severity)
            if scanner:
                q = q.where(Finding.scanner == scanner)
            rows = sorted(s.scalars(q), key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                                        f.first_seen))
            return [finding_dict(f) for f in rows]

    def _finding_action(fid: int, action: str) -> None:
        with soc.db.session() as s:
            f = s.get(Finding, fid)
            if f is None:
                raise HTTPException(404)
            if action == "accept":
                f.status = "accepted"
            elif action == "reopen":
                f.status = "open"
            elif action == "resolve":
                f.status, f.resolved_at = "resolved", utcnow()
        if action == "fix":
            soc.remediator.enqueue("finding", fid)

    @app.post("/api/v1/findings/{fid}/{action}", dependencies=[Depends(write_auth)])
    def finding_action(fid: int, action: str) -> dict:
        if action not in ("accept", "reopen", "fix", "resolve"):
            raise HTTPException(404)
        _finding_action(fid, action)
        return {"result": "ok"}

    @app.post("/api/v1/findings/import", dependencies=[Depends(write_auth)])
    async def import_findings(request: Request) -> dict:
        """Import manual findings (an audit backlog). Body: YAML or JSON list."""
        from ..scanners.base import FindingData, ScanResult

        body = yaml.safe_load(await request.body()) or []
        items = body.get("findings", []) if isinstance(body, dict) else body
        result = ScanResult(findings=[FindingData(**it) for it in items], complete=False)
        new, _ = soc.reconcile("manual", result)
        return {"imported": len(items), "new": new}

    # ---------------------------------------------------------------- scanners
    @app.get("/api/v1/scanners", dependencies=[Depends(ui_auth)])
    def scanners() -> list[dict]:
        return _scanner_rows()

    def _scanner_rows() -> list[dict]:
        out = []
        for name, cls in SCANNERS.items():
            c = cfg.scanners.get(name)
            out.append({"name": name, "description": cls.description,
                        "enabled": bool(c and c.enabled),
                        "interval_minutes": (c.interval_minutes if c else None)
                        or cls.default_interval_minutes,
                        "last_run": soc.db.get_kv(f"scan:last:{name}"),
                        "errors": soc.db.get_kv(f"scan:errors:{name}") or ""})
        return out

    @app.post("/api/v1/scanners/{name}/run", dependencies=[Depends(write_auth)])
    async def run_scanner(name: str) -> dict:
        import asyncio

        if name not in SCANNERS:
            raise HTTPException(404)
        r = await asyncio.to_thread(soc.run_scanner, name)
        return {"findings": len(r.findings), "alerts": len(r.alerts), "errors": r.errors}

    # ---------------------------------------------------------------- responder
    @app.get("/api/v1/responder/brief", response_class=PlainTextResponse,
             dependencies=[Depends(ingest_auth)])
    def responder_brief() -> str:
        inc = None
        if soc.responder.incident_id:
            with soc.db.session() as s:
                i = s.get(Incident, soc.responder.incident_id)
                inc = incident_dict(i) if i else None
        return briefing(cfg, inc)

    @app.post("/api/v1/responder/launch")
    def responder_launch(token: str = Query(default=""), incident: int | None = None,
                         creds: HTTPBasicCredentials | None = Depends(basic)) -> dict:
        # Either UI credentials or the one-tap launch token from a push notification.
        lt = cfg.responder.launch_token
        if not (lt and token and _eq(token, lt)):
            write_auth(creds)
        return {"result": soc.responder.launch("launched from " + ("phone" if token else "UI"),
                                               incident_id=incident)}

    @app.post("/api/v1/responder/stop", dependencies=[Depends(write_auth)])
    def responder_stop() -> dict:
        return {"result": soc.responder.stop()}

    # ---------------------------------------------------------------- UI
    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_home(request: Request):
        with soc.db.session() as s:
            open_incs = s.scalars(select(Incident).where(Incident.status != "resolved")
                                  .order_by(Incident.criticality, Incident.updated_at.desc())).all()
            recent = s.scalars(select(Incident).where(Incident.status == "resolved")
                               .order_by(Incident.resolved_at.desc()).limit(10)).all()
            findings = s.scalars(select(Finding).where(
                Finding.status.in_(["open", "queued", "pr_open"]))).all()
            counts: dict[str, int] = {}
            for f in findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            rems = s.scalars(select(Remediation).order_by(Remediation.id.desc()).limit(8)).all()
            failed = s.scalars(select(Notification).where(Notification.ok == 0)
                               .order_by(Notification.id.desc()).limit(5)).all()
            alerts_24h = s.query(Alert).filter(Alert.last_seen >= utcnow().replace(
                hour=0, minute=0, second=0)).count()
            return TEMPLATES.TemplateResponse(request, "home.html", {
                "open_incs": open_incs, "recent": recent, "counts": counts,
                "rems": rems, "failed": failed, "alerts_today": alerts_24h,
                "scanners": _scanner_rows(), "responder": soc.responder,
                "llm": cfg.llm.provider, "can_write": bool(cfg.auth.ui_username)})

    @app.get("/incidents", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_incidents(request: Request, status: str = "all"):
        return TEMPLATES.TemplateResponse(request, "incidents.html", {
            "incidents": list_incidents(None if status == "all" else status, 300),
            "status": status})

    @app.get("/incidents/{iid}", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_incident(request: Request, iid: int):
        with soc.db.session() as s:
            rems = s.scalars(select(Remediation).where(Remediation.subject_type == "incident",
                                                       Remediation.subject_id == iid)).all()
            notes = s.scalars(select(Notification).where(Notification.incident_id == iid)
                              .order_by(Notification.id)).all()
        return TEMPLATES.TemplateResponse(request, "incident.html", {
            "inc": get_incident(iid), "rems": rems, "notes": notes,
            "can_write": bool(cfg.auth.ui_username), "responder": soc.responder.available})

    @app.post("/incidents/{iid}/{action}", dependencies=[Depends(write_auth)])
    def ui_incident_action(iid: int, action: str):
        incident_action(iid, action)
        return RedirectResponse(f"/incidents/{iid}", status_code=303)

    @app.get("/findings", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_findings(request: Request, status: str = "active", severity: str = "",
                    scanner: str = ""):
        rows = list_findings(status, severity or None, scanner or None)
        return TEMPLATES.TemplateResponse(request, "findings.html", {
            "findings": rows, "status": status, "severity": severity, "scanner": scanner,
            "scanners": sorted(SCANNERS) + ["manual"], "can_write": bool(cfg.auth.ui_username)})

    @app.get("/findings/{fid}", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_finding(request: Request, fid: int):
        with soc.db.session() as s:
            f = s.get(Finding, fid)
            if f is None:
                raise HTTPException(404)
            rems = s.scalars(select(Remediation).where(Remediation.subject_type == "finding",
                                                       Remediation.subject_id == fid)).all()
            return TEMPLATES.TemplateResponse(request, "finding.html", {
                "f": finding_dict(f), "rems": rems, "can_write": bool(cfg.auth.ui_username)})

    @app.post("/findings/{fid}/{action}", dependencies=[Depends(write_auth)])
    def ui_finding_action(fid: int, action: str):
        finding_action(fid, action)
        return RedirectResponse(f"/findings/{fid}", status_code=303)

    @app.get("/remediations", response_class=HTMLResponse, dependencies=[Depends(ui_auth)])
    def ui_remediations(request: Request):
        with soc.db.session() as s:
            rems = s.scalars(select(Remediation).order_by(Remediation.id.desc())
                             .limit(200)).all()
        return TEMPLATES.TemplateResponse(request, "remediations.html", {"rems": rems})

    @app.post("/scanners/{name}/run", dependencies=[Depends(write_auth)])
    async def ui_run_scanner(name: str):
        await run_scanner(name)
        return RedirectResponse("/", status_code=303)

    @app.post("/responder/{action}", dependencies=[Depends(write_auth)])
    def ui_responder(action: str, incident: int | None = Form(default=None)):
        if action == "launch":
            soc.responder.launch("launched from UI", incident_id=incident)
        elif action == "stop":
            soc.responder.stop()
        return RedirectResponse(f"/incidents/{incident}" if incident else "/", status_code=303)

    return app
