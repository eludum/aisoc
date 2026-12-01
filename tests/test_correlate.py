from datetime import timedelta

from aisoc.config import CorrelationConfig, PolicyConfig
from aisoc.correlate import Correlator
from aisoc.db import Database
from aisoc.ingest import RawAlert
from aisoc.models import Alert, Incident, utcnow
from aisoc.policy import Policy


def make(cfg: CorrelationConfig | None = None):
    db = Database("sqlite://")
    db.create_all()
    return db, Correlator(cfg or CorrelationConfig(), Policy(PolicyConfig()))


def ra(name, status="firing", sev="warning", **labels):
    return RawAlert(source="alertmanager", name=name, status=status, severity=sev, labels=labels)


def test_dedupe_same_fingerprint():
    db, c = make()
    with db.session() as s:
        c.ingest(s, [ra("PodDown", namespace="a")])
        c.ingest(s, [ra("PodDown", namespace="a")])
        assert s.query(Alert).count() == 1
        assert s.query(Incident).count() == 1


def test_shared_entity_joins_incident():
    db, c = make()
    with db.session() as s:
        c.ingest(s, [ra("PodCrash", namespace="shop", pod="x")])
        c.ingest(s, [ra("HighLatency", namespace="shop", service="web")])
        c.ingest(s, [ra("DiskFull", node="n1")])
        incs = s.query(Incident).all()
        assert len(incs) == 2
        shop = next(i for i in incs if "namespace=shop" in i.entities)
        assert len(shop.alerts) == 2


def test_heartbeat_ignored():
    db, c = make()
    with db.session() as s:
        r = c.ingest(s, [ra("Watchdog", sev="none")])
        assert r.ignored == 1 and s.query(Alert).count() == 0


def test_security_never_merges_with_ops():
    db, c = make()
    with db.session() as s:
        c.ingest(s, [ra("PodCrash", namespace="shop")])
        c.ingest(s, [RawAlert(source="falco", name="Terminal shell in container",
                              status="firing", severity="warning",
                              labels={"namespace": "shop"}, category="security")])
        incs = s.query(Incident).all()
        assert len(incs) == 2
        sec = next(i for i in incs if i.category == "security")
        assert sec.criticality == "P2"  # falco warning; high/critical would be P1


def test_storm_folds_into_one_incident():
    db, c = make(CorrelationConfig(storm_threshold=3))
    with db.session() as s:
        c.ingest(s, [ra(f"Down{i}", sev="critical", node=f"n{i}") for i in range(6)])
        storms = s.query(Incident).filter(Incident.is_storm == 1).all()
        assert len(storms) == 1
        assert len(storms[0].alerts) == 6
        open_non_storm = s.query(Incident).filter(Incident.is_storm == 0,
                                                  Incident.status != "resolved").count()
        assert open_non_storm == 0


def test_resolve_after_grace_and_escalation():
    db, c = make()
    now = utcnow()
    with db.session() as s:
        c.ingest(s, [ra("Lag", sev="warning", app="a")], now=now)
        inc = s.query(Incident).one()
        assert inc.criticality == "P3"
        c.ingest(s, [ra("Outage", sev="critical", app="a")], now=now)
        s.refresh(inc)
        assert inc.criticality == "P2"
        c.ingest(s, [ra("Lag", status="resolved", app="a"),
                     ra("Outage", status="resolved", sev="critical", app="a")], now=now)
        assert c.sweep(s, now + timedelta(minutes=1)) == []
        assert c.sweep(s, now + timedelta(minutes=6)) == [inc.id]


def test_point_in_time_alerts_expire():
    db, c = make()
    now = utcnow()
    with db.session() as s:
        c.ingest(s, [RawAlert(source="falco", name="Shell", status="firing",
                              severity="warning", labels={"pod": "p"}, category="security")],
                 now=now)
        c.sweep(s, now + timedelta(minutes=6))       # alert expires
        assert c.sweep(s, now + timedelta(minutes=12))  # then the incident resolves


def test_scanner_alerts_expire_like_point_in_time():
    db, c = make()
    now = utcnow()
    with db.session() as s:
        c.ingest(s, [RawAlert(source="scanner:k8s-drift", name="ClusterDrift namespace added",
                              status="firing", severity="high", labels={"object": "/x"},
                              category="security")], now=now)
        c.sweep(s, now + timedelta(minutes=6))
        assert c.sweep(s, now + timedelta(minutes=12))
