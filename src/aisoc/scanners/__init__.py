"""Scanner registry. Add a scanner by subclassing `Scanner` and listing it here."""

from __future__ import annotations

from .azure import AzureScanner
from .base import FindingData, ScanContext, Scanner, ScanResult
from .images import ImageFreshnessScanner
from .kubernetes import DriftScanner, PostureScanner, TrivyOperatorScanner
from .network import DNSEmailScanner, ExposureScanner, TLSScanner
from .trivy_image import TrivyImageScanner
from .watchers import GitHubScanner, HeadscaleScanner, LokiWatchScanner, PrometheusChecksScanner

ALL: dict[str, type[Scanner]] = {
    s.name: s for s in (
        PostureScanner, DriftScanner, TrivyOperatorScanner, TLSScanner, DNSEmailScanner,
        ExposureScanner, ImageFreshnessScanner, PrometheusChecksScanner, LokiWatchScanner,
        HeadscaleScanner, GitHubScanner, TrivyImageScanner, AzureScanner,
    )
}

__all__ = ["ALL", "FindingData", "ScanContext", "ScanResult", "Scanner"]
