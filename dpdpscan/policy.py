"""The policy manifest (dpdp.yaml): what the organisation says about itself.

A scanner can see data. It cannot see a contract, a notice or a breach plan, so those are declared here. Anything left
out becomes "needs evidence" in the report, never a silent pass.
"""

from __future__ import annotations

from datetime import date
from fnmatch import fnmatch
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .catalog import TYPES


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo in the manifest is an error, not a missed check


def _known(v: list[str]) -> list[str]:
    bad = [t for t in v if t not in TYPES]
    if bad:
        raise ValueError(f"unknown data types {bad}; use {', '.join(TYPES)}")
    return v


class Contact(_M):
    name: str = ""
    email: str = ""
    phone: str = ""
    published_at: str = ""


class Organisation(_M):
    name: str = "Unnamed organisation"
    kind: Literal["ecommerce", "gaming", "social_media", "other"] = "other"
    registered_users: int | None = None
    contact: Contact = Field(default_factory=Contact)


class Notice(_M):
    url: str = ""
    items: list[str] = Field(default_factory=list)
    standalone: bool | None = None
    withdraw_link: str = ""
    rights_link: str = ""
    complaint_info: bool | None = None
    _v = field_validator("items")(_known)


class ConsentLog(_M):
    table: str
    subject: str
    status: str
    withdrawn: str = "withdrawn"
    at: str = ""
    people: str  # table holding the person, same subject column


class Purpose(_M):
    match: str
    purpose: str = ""
    basis: Literal["consent", "voluntary", "legal", "employment", "medical", "state", ""] = ""
    needs: list[str] = Field(default_factory=list)
    retention_days: int | None = None
    date_column: str = ""
    region: str = "IN"
    owner: str = ""
    _v = field_validator("needs")(_known)


class Processor(_M):
    name: str
    service: str = ""
    contract: bool | None = None
    security_clause: bool | None = None
    region: str = "IN"


class Security(_M):
    access_control: bool | None = None
    log_monitoring: bool | None = None
    log_retention_days: int | None = None
    backups: bool | None = None


class Breach(_M):
    plan: bool | None = None
    notify_people: bool | None = None
    board_report_hours: int | None = None


class Rights(_M):
    access: bool | None = None
    correction: bool | None = None
    erasure: bool | None = None
    nomination: bool | None = None
    grievance_days: int | None = None


class Children(_M):
    parental_consent: bool | None = None
    tracking_or_ads: bool | None = None


class Significant(_M):
    notified: bool = False
    dpo_in_india: bool | None = None
    independent_auditor: bool | None = None
    last_dpia: date | None = None
    last_audit: date | None = None


class Policy(_M):
    organisation: Organisation = Field(default_factory=Organisation)
    notice: Notice = Field(default_factory=Notice)
    consent_log: ConsentLog | None = None
    systems: list[Purpose] = Field(default_factory=list)
    processors: list[Processor] | None = None
    security: Security = Field(default_factory=Security)
    breach: Breach = Field(default_factory=Breach)
    rights: Rights = Field(default_factory=Rights)
    children: Children = Field(default_factory=Children)
    significant: Significant = Field(default_factory=Significant)

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})

    def purpose_for(self, asset_id: str) -> Purpose | None:
        """The first entry whose pattern matches, so put specific patterns above general ones."""
        return next((p for p in self.systems if fnmatch(asset_id, p.match)), None)
