from types import SimpleNamespace

from sqlalchemy import select

from aisoc.config import Settings
from aisoc.models import Finding
from aisoc.scanners.base import FindingData, ScanContext, ScanResult
from aisoc.scanners.kubernetes import TrivyOperatorScanner
from aisoc.service import AISOC


def test_accepted_finding_reopens_only_when_it_gets_worse():
    soc = AISOC(Settings.model_validate({"database_url": "sqlite://"}))

    def scan(sev):
        soc.reconcile("t", ScanResult(findings=[FindingData(key="img", title="x", severity=sev)]))
        with soc.db.session() as s:
            return s.scalar(select(Finding)).status

    assert scan("high") == "open"
    with soc.db.session() as s:
        s.scalar(select(Finding)).status = "accepted"
    assert scan("high") == "accepted"
    assert scan("medium") == "accepted"
    assert scan("critical") == "open"


def _report(kind, name):
    return {"metadata": {"namespace": "ns", "name": f"{kind.lower()}-{name}",
                         "labels": {"trivy-operator.resource.kind": kind,
                                    "trivy-operator.resource.name": name}},
            "report": {"checks": [{"checkID": "K1", "severity": "HIGH", "success": False}]}}


def test_hardening_findings_survive_a_rollout():
    def keys(live):
        data = {"configauditreports": [_report("ReplicaSet", "web-5f9d578bd4"),
                                       _report("ReplicaSet", "web-7b87f69c85"),
                                       _report("DaemonSet", "agent")],
                "pods": [{"metadata": {"namespace": "ns", "ownerReferences": [
                    {"kind": "ReplicaSet", "name": n}]}} for n in live]}
        kube = SimpleNamespace(enabled=True, list=lambda p: data.get(p.rsplit("/", 1)[-1], []))
        res = TrivyOperatorScanner().scan(ScanContext(Settings(), None, kube, None, None, {}))
        return sorted(f.key for f in res.findings)

    want = ["trivy:config:ns/daemonset-agent", "trivy:config:ns/deployment-web"]
    assert keys(["web-5f9d578bd4"]) == keys(["web-7b87f69c85"]) == want
    assert keys(["web-5f9d578bd4", "web-7b87f69c85"]) == want
    assert keys([]) == want[:1]
