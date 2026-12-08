from datetime import timedelta

from fastapi.testclient import TestClient

from aisoc.config import Settings
from aisoc.dispatch import Dispatcher
from aisoc.ingest.adapters import from_alertmanager, from_crowdsec, from_falco
from aisoc.models import Incident, Notification, utcnow
from aisoc.policy import Policy
from aisoc.scanners.base import FindingData, ScanResult
from aisoc.scanners.images import parse_ver, split_image
from aisoc.scanners.kubernetes import PostureScanner, _drift_items
from aisoc.service import AISOC


def settings(**kw) -> Settings:
    base = {"database_url": "sqlite://", "auth": {"ui_username": "u", "ui_password": "p",
                                                  "ingest_token": "t"}}
    base.update(kw)
    return Settings.model_validate(base)


# ----------------------------------------------------------------- adapters
def test_alertmanager_adapter_parses_nanoseconds_and_resolution():
    raws = from_alertmanager({"alerts": [
        {"status": "resolved", "labels": {"alertname": "X", "severity": "Critical"},
         "annotations": {"description": "d"}, "startsAt": "2026-01-01T00:00:00.123456789Z",
         "endsAt": "2026-01-01T01:00:00Z", "fingerprint": "f1"}]})
    r = raws[0]
    assert (r.name, r.status, r.severity, r.summary, r.fingerprint) == \
        ("X", "resolved", "critical", "d", "f1")
    assert r.starts_at.microsecond == 123456 and r.ends_at is not None


def test_falco_adapter_maps_entities():
    r = from_falco({"rule": "Shell", "priority": "Critical", "output": "o",
                    "output_fields": {"k8s.ns.name": "ns", "k8s.pod.name": "p"},
                    "hostname": "n1"})[0]
    assert r.category == "security" and r.severity == "critical"
    assert r.labels["namespace"] == "ns" and r.labels["node"] == "n1"


def test_crowdsec_ban_is_warning():
    r = from_crowdsec([{"scenario": "crowdsecurity/ssh-bf", "source": {"ip": "1.2.3.4"},
                        "decisions": [{"type": "ban"}], "machine_id": "edge"}])[0]
    assert r.severity == "warning" and r.labels["source_ip"] == "1.2.3.4"


# ----------------------------------------------------------------- policy
def test_policy_order_and_ignore():
    p = Policy(Settings().policy)
    assert p.classify(source="alertmanager", name="Watchdog", severity="none",
                      labels={}).ignore
    v = p.classify(source="scanner:k8s-drift", name="ClusterDrift", severity="critical",
                   labels={}, category="security")
    assert v.criticality == "P1"
    assert p.classify(source="alertmanager", name="Y", severity="critical",
                      labels={}).criticality == "P2"
    assert p.classify(source="alertmanager", name="Y", severity="", labels={}).criticality == "P3"


# ----------------------------------------------------------------- dispatch
class FakeNotifier:
    def __init__(self):
        self.pushed, self.mailed = [], []

    def push(self, m):
        self.pushed.append(m)
        return True

    def mail(self, m, **_):
        self.mailed.append(m)
        return True


def test_dispatch_group_wait_escalation_and_resolve():
    soc = AISOC(settings())
    fake = FakeNotifier()
    d = Dispatcher(soc.settings, soc.db, soc.policy, fake)
    soc.ingest(from_alertmanager({"alerts": [{"status": "firing", "labels": {
        "alertname": "Lag", "severity": "warning", "app": "a"}}]}))
    d.tick()
    assert not fake.mailed  # still inside group wait
    with soc.db.session() as s:
        inc = s.query(Incident).one()
        inc.opened_at = utcnow() - timedelta(minutes=1)
    d.tick()
    assert len(fake.mailed) == 1 and not fake.pushed  # P3: email only
    soc.ingest(from_alertmanager({"alerts": [{"status": "firing", "labels": {
        "alertname": "Down", "severity": "critical", "app": "a"}}]}))
    d.tick()
    assert len(fake.pushed) == 1 and "ESCALATED" in fake.pushed[0].title
    assert fake.pushed[0].priority == 4


# ----------------------------------------------------------------- findings
def test_reconcile_resolves_missing_findings():
    soc = AISOC(settings())
    f1 = FindingData(key="k1", title="one", severity="high")
    f2 = FindingData(key="k2", title="two", severity="low")
    assert soc.reconcile("x", ScanResult(findings=[f1, f2])) == (2, 0)
    assert soc.reconcile("x", ScanResult(findings=[f1])) == (0, 1)
    # incomplete scans never resolve
    assert soc.reconcile("x", ScanResult(findings=[], complete=False)) == (0, 0)


class FakeKube:
    enabled = True

    def __init__(self, data):
        self.data = data

    def list(self, path, **_):
        return self.data.get(path, [])


def test_posture_scanner_flags_privileged_latest_and_no_netpol():
    from aisoc.scanners.base import ScanContext

    pod = {"metadata": {"name": "web-abc12345-xyz", "namespace": "shop",
                        "creationTimestamp": "2026-01-01T00:00:00Z",
                        "ownerReferences": [{"kind": "ReplicaSet", "name": "web-abc12345"}]},
           "spec": {"containers": [{"name": "c", "image": "nginx",
                                    "securityContext": {"privileged": True}}]},
           "status": {"phase": "Running"}}
    kube = FakeKube({"/api/v1/pods": [pod],
                     "/api/v1/namespaces": [{"metadata": {"name": "shop"}}]})
    ctx = ScanContext(Settings(), None, kube, None, None, {})
    keys = {f.key for f in PostureScanner().scan(ctx).findings}
    assert "k8s-posture:privileged:shop/Deployment/web" in keys
    assert "k8s-posture:latest:shop/Deployment/web:c" in keys
    assert "k8s-posture:no-netpol:shop" in keys
    assert "k8s-posture:no-mem-limit:shop/Deployment/web:c" in keys


def test_drift_items_only_track_admin_bindings_and_public_services():
    binds = [{"metadata": {"name": "a"}, "roleRef": {"name": "cluster-admin"}, "subjects": []},
             {"metadata": {"name": "b"}, "roleRef": {"name": "view"}}]
    assert list(_drift_items("cluster-admin-binding", binds)) == ["/a"]
    svcs = [{"metadata": {"name": "s", "namespace": "n"}, "spec": {"type": "ClusterIP"}}]
    assert _drift_items("service", svcs) == {}


def test_image_helpers():
    assert split_image("nginx:1.2") == ("registry-1.docker.io", "library/nginx", "1.2")
    assert split_image("ghcr.io/o/a:v1") == ("ghcr.io", "o/a", "v1")
    assert split_image("10.0.0.1:5000/x/y") == ("10.0.0.1:5000", "x/y", "latest")
    assert parse_ver("13.1.8-distroless") == ((13, 1, 8), "-distroless")
    assert parse_ver("latest") is None


# ----------------------------------------------------------------- HTTP
def test_http_ingest_auth_and_ui():
    soc = AISOC(settings())
    from aisoc.web.app import create_app

    with TestClient(create_app(soc)) as c:
        body = {"alerts": [{"status": "firing", "labels": {"alertname": "A",
                                                           "severity": "critical"}}]}
        assert c.post("/api/v1/ingest/alertmanager", json=body).status_code == 401
        r = c.post("/api/v1/ingest/alertmanager?token=t", json=body)
        assert r.status_code == 200 and r.json()["accepted"] == 1
        assert c.get("/api/v1/incidents").status_code == 401
        assert c.get("/api/v1/incidents", auth=("u", "p")).json()[0]["criticality"] == "P2"
        for path in ("/", "/incidents", "/incidents/1", "/findings", "/remediations", "/repos"):
            assert c.get(path, auth=("u", "p")).status_code == 200, path
        r = c.post("/api/v1/findings/import", auth=("u", "p"),
                   content="- {key: m1, title: Manual, severity: high}\n")
        assert r.json() == {"imported": 1, "new": 1}
        assert c.get("/healthz").json()["ok"]


def test_email_daily_limit():
    from aisoc.notify import EmailChannel, Message, Notifier, NtfyChannel

    soc = AISOC(settings(notify={"email": {"host": "h", "sender": "a@b", "recipients": ["c@d"],
                                           "daily_limit": 1}}))
    sent = []
    ch = EmailChannel(soc.settings.notify.email)
    ch.send = lambda m: sent.append(m) or None
    n = Notifier(soc.db, NtfyChannel(soc.settings.notify.ntfy), ch)
    assert n.mail(Message(title="1", body=""))
    assert not n.mail(Message(title="2", body=""))
    assert n.mail(Message(title="digest", body=""), bypass_limit=True)
    with soc.db.session() as s:
        assert s.query(Notification).filter(Notification.ok == 0).count() == 1


def test_dispatch_announces_new_distinct_alerts_in_open_incident():
    soc = AISOC(settings())
    fake = FakeNotifier()
    d = Dispatcher(soc.settings, soc.db, soc.policy, fake)
    def err(msg):
        return from_alertmanager({"alerts": [{"status": "firing", "labels": {
            "alertname": "AppErrorOccurred", "severity": "warning", "app": "shop",
            "error_excerpt": msg}}]})
    soc.ingest(err("db timeout"))
    with soc.db.session() as s:
        s.query(Incident).one().opened_at = utcnow() - timedelta(minutes=1)
    d.tick()
    assert len(fake.mailed) == 1
    soc.ingest(err("db timeout"))          # same error again: silent
    soc.ingest(err("KeyError: price"))     # a different error joins the incident
    d.tick()
    assert len(fake.mailed) == 1           # inside the 5 min update window
    with soc.db.session() as s:
        s.query(Incident).one().last_notified_at = utcnow() - timedelta(minutes=6)
    d.tick()
    assert len(fake.mailed) == 2 and "+1 NEW" in fake.mailed[1].title
    assert "KeyError" not in fake.mailed[0].body
    d.tick()
    assert len(fake.mailed) == 2           # announced once


def test_additive_migration(tmp_path):
    import sqlite3

    from aisoc.db import Database

    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, title VARCHAR(300))")
    con.commit()
    con.close()
    Database(f"sqlite:///{path}").create_all()
    cols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(incidents)")}
    assert {"notified_alert_ids", "criticality", "analysis"} <= cols


def test_falco_fingerprint_ignores_volatile_fields():
    base = {"rule": "Contact K8S API Server From Container", "priority": "Notice",
            "output_fields": {"k8s.ns.name": "ns", "container.name": "c",
                              "container.image.repository": "img"}}
    a = dict(base, output_fields=dict(base["output_fields"], **{"k8s.pod.name": "p-1",
                                                               "fd.name": "1.2.3.4:5"}))
    b = dict(base, output_fields=dict(base["output_fields"], **{"k8s.pod.name": "p-2",
                                                               "fd.name": "1.2.3.4:6"}))
    assert from_falco(a)[0].fingerprint == from_falco(b)[0].fingerprint


def test_p1_security_push_has_launch_button():
    from aisoc.dispatch import format_incident

    soc = AISOC(settings(responder={"enabled": True, "launch_token": "lt",
                                    "public_launch_url": "https://x.example"}))
    soc.ingest([__import__("aisoc.ingest", fromlist=["RawAlert"]).RawAlert(
        source="falco", name="Reverse shell", status="firing", severity="critical",
        labels={"namespace": "a"}, category="security")])
    with soc.db.session() as s:
        inc = s.query(Incident).one()
        msg = format_incident(soc.settings, inc, kind="new")
    assert any(a["label"] == "Launch responder" and "token=lt" in a["url"] for a in msg.actions)


def test_incident_links_auto_fix_and_public_pages(monkeypatch):
    from aisoc.dispatch import format_incident
    from aisoc.ingest import RawAlert
    from aisoc.links import sign
    from aisoc.web.app import create_app

    soc = AISOC(settings(
        responder={"enabled": True, "launch_token": "lt", "allow_auto": True,
                   "public_launch_url": "https://x.example", "launch_security_only": False,
                   "launch_criticalities": ["P1", "P2"]},
        notify={"grafana_url": "https://g.example", "loki_datasource_uid": "loki",
                "link_secret": "k"}))
    soc.ingest([RawAlert(source="alertmanager", name="ApiDown", status="firing",
                         severity="critical", labels={"namespace": "api"},
                         annotations={"runbook_url": "https://wiki.example/api-down"})])
    with soc.db.session() as s:
        msg = format_incident(soc.settings, s.query(Incident).one(), kind="new")
    labels = [a["label"] for a in msg.actions]
    assert labels == ["Open", "Launch responder", "Fix it (auto)"]
    text = msg.text_with_links()
    assert "https://wiki.example/api-down" in text and "/explore?" in text
    assert "mode=auto" in text and "https://g.example/d/aisoc-overview" in text
    assert 'href="https://wiki.example/api-down"' in msg.html_with_links()

    launched = {}
    monkeypatch.setattr(soc.responder.kube, "patch_scale", lambda *a: launched.update(a=a))
    monkeypatch.setattr(soc.responder.kube.__class__, "enabled", property(lambda _: True))
    with TestClient(create_app(soc)) as c:
        # GET never acts (mail scanners pre-fetch links), POST does.
        assert c.get("/api/v1/responder/launch?token=bad").status_code == 401
        assert "Fix it (auto)" in c.get("/api/v1/responder/launch?token=lt&mode=auto&incident=1").text
        assert not launched
        r = c.post("/api/v1/responder/launch", data={"token": "lt", "mode": "auto",
                                                     "incident": "1"})
        assert r.status_code == 200 and launched
        assert soc.responder.session()["mode"] == "auto"
        assert "Autonomous mode" in soc.responder.session()["prompt"]
        # Signed repo links
        assert c.get("/api/v1/public/repo?name=api&sig=nope").status_code == 403
        sig = sign(soc.settings, "repo", "api")
        assert c.get(f"/api/v1/public/repo?name=api&sig={sig}").status_code == 200
        r = c.post("/api/v1/public/repo", data={"name": "api", "sig": sig,
                                                "decision": "approved"})
        assert r.status_code == 200
        assert soc.db.get_kv("repo:state:api") == "approved"
        assert c.get("/api/v1/repos/allowed").status_code == 401
        assert c.get("/api/v1/repos/allowed?token=t").json() == []


def test_point_in_time_incident_resolves_silently():
    soc = AISOC(settings())
    fake = FakeNotifier()
    d = Dispatcher(soc.settings, soc.db, soc.policy, fake)
    soc.ingest(from_falco({"rule": "Drop and execute", "priority": "Critical", "output": "o",
                           "output_fields": {"k8s.ns.name": "a"}}))
    with soc.db.session() as s:
        inc = s.query(Incident).one()
        inc.opened_at = utcnow() - timedelta(minutes=1)
        iid = inc.id
    d.tick()
    assert len(fake.pushed) == 1 and len(fake.mailed) == 1  # P1: push + mail
    with soc.db.session() as s:
        inc = s.get(Incident, iid)
        inc.status = "resolved"
        inc.resolved_at = utcnow()
        for a in inc.alerts:
            a.status = "resolved"
    d.tick(resolved_ids=[iid])
    assert len(fake.pushed) == 1 and len(fake.mailed) == 1  # no RESOLVED page


def test_scanner_event_incident_resolves_silently():
    from aisoc.ingest import RawAlert

    soc = AISOC(settings())
    fake = FakeNotifier()
    d = Dispatcher(soc.settings, soc.db, soc.policy, fake)
    soc.ingest([RawAlert(source="scanner:k8s-drift", name="ClusterDrift namespace added",
                         status="firing", severity="high", labels={"object": "/x"},
                         category="security")])
    with soc.db.session() as s:
        inc = s.query(Incident).one()
        inc.opened_at = utcnow() - timedelta(minutes=1)
        iid = inc.id
    d.tick()
    sent = (len(fake.pushed), len(fake.mailed))
    assert sent[1] == 1
    with soc.db.session() as s:
        inc = s.get(Incident, iid)
        inc.status, inc.resolved_at = "resolved", utcnow()
    d.tick(resolved_ids=[iid])
    assert (len(fake.pushed), len(fake.mailed)) == sent
