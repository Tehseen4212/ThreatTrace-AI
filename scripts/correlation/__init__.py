"""
ThreatTrace AI - Multi-Report Automated Correlation & Hidden Link Discovery
"""

from .correlation_engine import (
    ReportCorrelationEngine,
    LinkClassification,
    get_correlation_engine,
    correlate_reports_for_job,
    DEFAULT_CORRELATION_THRESHOLD
)

__all__ = [
    "ReportCorrelationEngine",
    "LinkClassification",
    "get_correlation_engine",
    "correlate_reports_for_job",
    "DEFAULT_CORRELATION_THRESHOLD"
]
