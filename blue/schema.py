"""The normalized event that every Blue collector produces (SRS M05-04).

The SRS field names are used as they are. ECS (Elastic Common Schema) names are
listed in README.md. Exercise tags have no field here on purpose, so they can
never reach a rule or a model.
"""
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from shared.models.common import UtcTime


YEARS = range(1970, 2101)


class Provenance(str, Enum):
    """Where the evidence came from."""

    LAB = "lab"              # recorded on our own lab machines
    SYNTHETIC = "synthetic"  # written by hand or generated


class LogSource(str, Enum):
    AUTH = "auth"
    SYSLOG = "syslog"
    AUDITD = "auditd"
    SURICATA = "suricata"
    FIREWALL = "firewall"
    WINDOWS = "windows"      # converted by windows_adapter.py, not read by `cli parse`
    JOURNAL = "journal"      # systemd journal as JSON, the log of Kali Linux


class EventType(str, Enum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    SUDO_COMMAND = "sudo_command"
    SUDO_FAILURE = "sudo_failure"
    SUDO_DENIED = "sudo_denied"
    CRON_CHANGE = "cron_change"
    CRON_EXECUTION = "cron_execution"
    SYSTEMD_CHANGE = "systemd_change"
    SERVICE_START = "service_start"
    OUTBOUND_CONNECTION = "outbound_connection"
    NETWORK_ALERT = "network_alert"
    NETWORK_TRAFFIC = "network_traffic"
    PROCESS_EXECUTION = "process_execution"
    OTHER = "other"          # a valid line that this collector does not classify


class Event(BaseModel):
    """One normalized log event. Unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp_utc: UtcTime
    source: LogSource
    provenance: Provenance
    event_type: EventType
    raw_log: str = Field(min_length=1)   # the evidence, with exercise tags removed
    hostname: str | None = None          # as written in the log
    host_id: UUID | None = None          # asset_id in the registry, if known
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    user: str | None = None
    process: str | None = None
    mitre_hint: str | None = Field(None, pattern=r"^T\d{4}(\.\d{3})?$")
    attributes: dict[str, str] = Field(default_factory=dict)

    @field_validator("timestamp_utc")
    @classmethod
    def believable_time(cls, value):
        """A clock that was never set (1601, year 1) or a forged year would break the time windows of detection."""
        if value.year not in YEARS:
            raise ValueError(f"the year {value.year} is not believable")
        return value

    @field_validator("hostname", "user", "process", mode="before")
    @classmethod
    def empty_text_is_missing(cls, value):
        return value.strip() or None if isinstance(value, str) else value
