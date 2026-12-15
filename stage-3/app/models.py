from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .versions import ECOSYSTEMS, VersionKey, parse_version, version_canon_str

PackageKey = tuple[str, str]  # (ecosystem, package_name)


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
    introduced_v: Optional[VersionKey]
    fixed_v: Optional[VersionKey]

    def contains(self, v: VersionKey) -> bool:
        if self.introduced_v is not None and v < self.introduced_v:
            return False
        if self.fixed_v is not None and v >= self.fixed_v:
            return False
        return True

    def to_dict(self) -> dict[str, Optional[str]]:
        return {"introduced": self.introduced, "fixed": self.fixed}

    @classmethod
    def from_raw(
        cls, ecosystem: str, introduced: Optional[str], fixed: Optional[str]
    ) -> VersionRange:
        return cls(
            introduced=introduced,
            fixed=fixed,
            introduced_v=parse_version(ecosystem, introduced) if introduced is not None else None,
            fixed_v=parse_version(ecosystem, fixed) if fixed is not None else None,
        )


@dataclass(frozen=True, slots=True)
class Requirement:
    package: str
    range: VersionRange

    def to_dict(self) -> dict[str, object]:
        return {
            "package": self.package,
            "range": self.range.to_dict(),
        }


@dataclass(slots=True)
class Release:
    ecosystem: str
    package: str
    version: str
    version_key: VersionKey
    canon_key: str
    day: int
    yanked_day: Optional[int] = None
    requires: tuple[Requirement, ...] = ()
    requires_by_pkg: dict[str, VersionRange] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "day": self.day,
            "requires": [req.to_dict() for req in self.requires],
        }

    @classmethod
    def create(
        cls,
        ecosystem: str,
        package: str,
        version: str,
        day: int,
        yanked_day: Optional[int] = None,
        requires: tuple[Requirement, ...] = (),
        version_key: Optional[VersionKey] = None,
    ) -> Release:
        vk = version_key if version_key is not None else parse_version(ecosystem, version)
        req_tuple = tuple(requires)
        req_map = {req.package: req.range for req in req_tuple}
        return cls(
            ecosystem=ecosystem,
            package=package,
            version=version,
            version_key=vk,
            canon_key=version_canon_str(vk),
            day=day,
            yanked_day=yanked_day,
            requires=req_tuple,
            requires_by_pkg=req_map,
        )


@dataclass(frozen=True, slots=True)
class Freeze:
    deployment_id: str
    from_day: int
    until_day: int
    day: int

    def contains(self, d: int) -> bool:
        return self.from_day <= d <= self.until_day

    def to_dict(self) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "from": self.from_day,
            "until": self.until_day,
            "day": self.day,
        }


@dataclass(frozen=True, slots=True)
class ConfigSnapshot:
    day: int
    criticality: int
    windows: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ScanSnapshot:
    effective_day: int
    last_scan_day: Optional[int]
    packages: dict[PackageKey, str]


@dataclass(slots=True)
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    windows_set: frozenset[int]
    packages: dict[PackageKey, str] = field(default_factory=dict)  # (ecosystem, package) -> version_str
    last_scan_day: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": self.packages[(eco, pkg)]}
                for (eco, pkg) in sorted(self.packages.keys())
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[VersionRange]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None
    pkg_key: PackageKey = field(init=False)

    def __post_init__(self) -> None:
        self.pkg_key = (self.ecosystem, self.package)

    def matches(self, v: VersionKey) -> bool:
        for r in self.ranges:
            if r.contains(v):
                return True
        return False

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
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


@dataclass(frozen=True, slots=True)
class ClosedExposure:
    deployment_id: str
    advisory_id: str
    opened_day: int
    fix_by: int
    closed_day: int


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


__all__ = [
    "ECOSYSTEMS",
    "PackageKey",
    "VersionKey",
    "sla_days",
    "exposure_weight",
    "Caller",
    "VersionRange",
    "Requirement",
    "Release",
    "Freeze",
    "ConfigSnapshot",
    "ScanSnapshot",
    "Deployment",
    "Advisory",
    "Exposure",
    "ClosedExposure",
    "Plan",
    "IdempotencyRecord",
]
