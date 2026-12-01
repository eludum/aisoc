"""Deterministic classification: category and criticality for every alert and finding.

The LLM never decides whether somebody gets woken up. Paging is driven entirely by these
rules, so behaviour is predictable, testable, and immune to prompt injection through alert
text. The LLM only *explains* incidents and *proposes* fixes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from .config import Matcher, PolicyConfig

CRIT_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
SEVERITY_ORDER = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
FINDING_CRIT = {"critical": "P2", "high": "P3", "medium": "P4", "low": "P4", "info": "P4"}


def more_critical(a: str | None, b: str | None) -> str:
    """Return the more urgent of two criticalities (P1 beats P2)."""
    if a is None:
        return b or "P4"
    if b is None:
        return a
    return a if CRIT_ORDER.get(a, 9) <= CRIT_ORDER.get(b, 9) else b


@lru_cache(maxsize=1024)
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def _full(pattern: str | None, value: str | None) -> bool:
    if pattern is None:
        return True
    return _rx(pattern).fullmatch(value or "") is not None


def matches(m: Matcher, *, source: str, name: str, category: str, severity: str,
            labels: dict) -> bool:
    if not (_full(m.source, source) and _full(m.name, name) and _full(m.category, category)
            and _full(m.severity, severity)):
        return False
    return all(_full(p, str(labels.get(k, ""))) for k, p in m.labels.items())


@dataclass
class Verdict:
    criticality: str
    category: str
    ignore: bool = False
    rule: str = ""


class Policy:
    def __init__(self, cfg: PolicyConfig) -> None:
        self.cfg = cfg

    def classify(self, *, source: str, name: str, severity: str, labels: dict,
                 category: str = "general") -> Verdict:
        """First matching rule that sets a value wins for that value; `ignore` short-circuits.

        Rules are evaluated top to bottom. A rule may set only `category` and let a later
        rule set `criticality` (or the other way round).
        """
        crit: str | None = None
        cat: str | None = None
        hit = ""
        for rule in self.cfg.rules:
            if not matches(rule.match, source=source, name=name, category=cat or category,
                           severity=severity, labels=labels):
                continue
            if rule.ignore:
                return Verdict(criticality="P4", category=cat or category, ignore=True,
                               rule=rule.name)
            if cat is None and rule.category:
                cat = rule.category
            if crit is None and rule.criticality:
                crit = rule.criticality
                hit = rule.name
            if crit and cat:
                break
        return Verdict(criticality=crit or self.cfg.default_criticality,
                       category=cat or category, rule=hit)

    def route(self, criticality: str):
        return self.cfg.routes.get(criticality) or self.cfg.routes.get("P3")

    @staticmethod
    def finding_criticality(severity: str) -> str:
        return FINDING_CRIT.get(severity, "P4")
