from datetime import timedelta

from aisoc.db import Database
from aisoc.metrics import StateCollector
from aisoc.models import Finding, Incident, utcnow


def _samples(db):
    out = {}
    for fam in StateCollector(db).collect():
        out[fam.name] = fam.samples
    return out


def test_state_collector_lists_open_and_recent_items():
    db = Database("sqlite://")
    db.create_all()
    old = utcnow() - timedelta(days=90)
    with db.session() as s:
        s.add_all([
            Finding(key="a", scanner="tls", title="cert expiring", severity="high"),
            Finding(key="b", scanner="tls", title="fixed long ago", severity="low",
                    status="resolved", resolved_at=old, last_seen=old, first_seen=old),
            Finding(key="c", scanner="manual", title="fixed today", severity="critical",
                    status="resolved", resolved_at=utcnow()),
            Incident(title="node down", criticality="P2"),
        ])
    m = _samples(db)
    titles = {x.labels["title"] for x in m["aisoc_finding_info"]}
    assert titles == {"cert expiring", "fixed today"}
    assert {x.labels["rank"] for x in m["aisoc_finding_info"]} == {"1", "2"}
    counts = {(x.labels["status"], x.labels["severity"]): x.value for x in m["aisoc_findings"]}
    assert counts[("resolved", "low")] == 1 and counts[("open", "high")] == 1
    assert m["aisoc_incident_info"][0].labels["criticality"] == "P2"
