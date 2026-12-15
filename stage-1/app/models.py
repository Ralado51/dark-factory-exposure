from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

VersionTuple = tuple[int, int, int]


def parse_version_tuple(version: str) -> VersionTuple:
    a, b, c = version.split(".")
    return (int(a), int(b), int(c))


def sla_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def exposure_weight(
    criticality: int,
    severity: int,
    exploited_day: Optional[int],
    fix_by: int,
    day: int,
) -> int:
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


@dataclass(frozen=True, slots=True)
class Caller:
    caller_id: str  # "feed", "scanner", "ops", or "team:<team_id>"
    role: str       # "feed", "scanner", "ops", "team"
    team_id: Optional[str] = None


@dataclass(frozen=True, slots=True)
class VersionRange:
    introduced: Optional[str]
    fixed: Optional[str]
    introduced_v: Optional[VersionTuple]
    fixed_v: Optional[VersionTuple]

    def contains(self, v: VersionTuple) -> bool:
        if self.introduced_v is not None and v < self.introduced_v:
            return False
        if self.fixed_v is not None and v >= self.fixed_v:
            return False
        return True

    def to_dict(self) -> dict[str, Optional[str]]:
        return {"introduced": self.introduced, "fixed": self.fixed}

    @classmethod
    def from_raw(cls, introduced: Optional[str], fixed: Optional[str]) -> VersionRange:
        return cls(
            introduced=introduced,
            fixed=fixed,
            introduced_v=parse_version_tuple(introduced) if introduced is not None else None,
            fixed_v=parse_version_tuple(fixed) if fixed is not None else None,
        )


@dataclass(slots=True)
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    windows_set: frozenset[int]
    packages: dict[str, str] = field(default_factory=dict)  # package -> version
    last_scan_day: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"package": pkg, "version": self.packages[pkg]}
                for pkg in sorted(self.packages.keys())
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    package: str
    ranges: list[VersionRange]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None

    def matches(self, v: VersionTuple) -> bool:
        for r in self.ranges:
            if r.contains(v):
                return True
        return False

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [r.to_dict() for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass(slots=True)
class Exposure:
    deployment_id: str
    advisory_id: str
    opened_day: int
    fix_by: int


@dataclass(slots=True)
class Plan:
    day: int
    slots: int
    upgrades: list[dict[str, str]]

    def to_dict(self) -> dict:
        return {
            "day": self.day,
            "slots": self.slots,
            "upgrades": [dict(u) for u in self.upgrades],
        }


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    caller_id: str
    key: str
    path: str
    body_hash: str
    status_code: int
    response_json: str
