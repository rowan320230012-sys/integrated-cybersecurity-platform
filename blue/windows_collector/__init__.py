"""M05-02: Windows and Active Directory log collector."""
from blue.windows_collector.collector import Result, collect_file, collect_live, collect_text
from blue.windows_collector.normalizer import FIELDS, normalize

__all__ = ["FIELDS", "Result", "collect_file", "collect_live", "collect_text", "normalize"]
