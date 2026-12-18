from datetime import timedelta

from test_pipeline import settings

from aisoc.models import Finding, Remediation, utcnow
from aisoc.service import AISOC


def make(**remediation):
    soc = AISOC(settings(remediation=remediation))
    with soc.db.session() as s:
        for key, sev in (("a", "critical"), ("b", "critical"), ("c", "high")):
            s.add(Finding(key=key, scanner="t", title=key, severity=sev, target_repo="r"))
    return soc


def finish_next(soc, monkeypatch, status="no_change") -> str:
    """One service round: queue what is eligible, run the most severe job."""
    monkeypatch.setattr(soc.remediator, "_run", lambda rem, out: (status, "", ""))
    soc.remediator.enqueue_eligible_findings()
    job = soc.remediator.next_job()
    if job is None:
        return ""
    soc.remediator.run(job)
    with soc.db.session() as s:
        return s.get(Finding, s.get(Remediation, job).subject_id).key


def test_unfixable_criticals_do_not_starve_the_queue(monkeypatch):
    soc = make()
    assert [finish_next(soc, monkeypatch) for _ in range(4)] == ["a", "b", "c", ""]


def test_retry_after_the_cooldown_and_on_request(monkeypatch):
    soc = make()
    for _ in range(3):
        finish_next(soc, monkeypatch)
    with soc.db.session() as s:
        s.get(Remediation, 1).finished_at = utcnow() - timedelta(days=8)
    assert [finish_next(soc, monkeypatch) for _ in range(2)] == ["a", ""]
    assert soc.remediator.enqueue("finding", 2) is not None  # "Propose fix"


def test_zero_days_never_retries(monkeypatch):
    soc = make(retry_after_days=0)
    for _ in range(3):
        finish_next(soc, monkeypatch)
    with soc.db.session() as s:
        s.get(Remediation, 1).finished_at = utcnow() - timedelta(days=999)
    assert finish_next(soc, monkeypatch) == ""


def test_failed_job_still_gets_its_second_attempt(monkeypatch):
    soc = make()

    def boom(rem, out):
        raise RuntimeError("clone failed")

    monkeypatch.setattr(soc.remediator, "_run", boom)
    soc.remediator.enqueue_eligible_findings()
    job = soc.remediator.next_job()
    assert soc.remediator.run(job).status == "queued"
    assert soc.remediator.next_job() == job
    assert soc.remediator.run(job).status == "failed"
    soc.remediator.enqueue_eligible_findings()
    assert soc.remediator.next_job() != job
