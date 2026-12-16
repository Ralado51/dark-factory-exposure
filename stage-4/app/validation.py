from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Optional

from .models import ECOSYSTEMS, PackageKey, Requirement, VersionRange
from .versions import VersionKey, parse_version

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}", re.ASCII)
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)
INT_STR_RE = re.compile(r"-?[0-9]+", re.ASCII)


class ValidationError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _reject_constant(val: str) -> Any:
    raise ValidationError(f"invalid JSON constant: {val}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    if not raw_body:
        raise ValidationError("request body must be a JSON object")
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("request body must be valid UTF-8") from exc
    try:
        data = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("malformed JSON body") from exc
    if type(data) is not dict:
        raise ValidationError("request body must be a JSON object")
    return data


def canonical_body_hash(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def require_exact_keys(
    obj: dict[str, Any], allowed: set[str], required: Optional[set[str]] = None
) -> None:
    if type(obj) is not dict:
        raise ValidationError("expected JSON object")
    req = allowed if required is None else required
    keys = set(obj.keys())
    extra = keys - allowed
    if extra:
        raise ValidationError(f"unexpected field(s): {', '.join(sorted(extra))}")
    missing = req - keys
    if missing:
        raise ValidationError(f"missing required field(s): {', '.join(sorted(missing))}")


def validate_int(
    val: Any, name: str, min_val: Optional[int] = None, max_val: Optional[int] = None
) -> int:
    if type(val) is not int:
        raise ValidationError(f"{name} must be an integer")
    if min_val is not None and val < min_val:
        raise ValidationError(f"{name} must be >= {min_val}")
    if max_val is not None and val > max_val:
        raise ValidationError(f"{name} must be <= {max_val}")
    return val


def validate_day(val: Any, name: str = "day") -> int:
    return validate_int(val, name, min_val=0)


def validate_nonempty_str(val: Any, name: str) -> str:
    if type(val) is not str or len(val) == 0:
        raise ValidationError(f"{name} must be a non-empty string")
    return val


def validate_id(val: Any, name: str) -> str:
    if type(val) is not str or not ID_RE.fullmatch(val):
        raise ValidationError(f"{name} is not a valid id")
    return val


def validate_ecosystem(val: Any, name: str = "ecosystem") -> str:
    if type(val) is not str or val not in ECOSYSTEMS:
        raise ValidationError(f"{name} must be one of plain, wren, heron, crane")
    return val


def validate_package_name(val: Any, name: str = "package") -> str:
    if type(val) is not str or not PACKAGE_RE.fullmatch(val):
        raise ValidationError(f"{name} is not a valid package name")
    return val


def validate_version(val: Any, ecosystem: str, name: str = "version") -> tuple[str, VersionKey]:
    if type(val) is not str:
        raise ValidationError(f"{name} must be a string")
    try:
        vk = parse_version(ecosystem, val)
    except ValueError as exc:
        raise ValidationError(f"{name} is not a valid {ecosystem} version: {exc}") from exc
    return val, vk


def validate_criticality(val: Any) -> int:
    return validate_int(val, "criticality", min_val=1, max_val=5)


def validate_windows(val: Any) -> list[int]:
    if type(val) is not list or len(val) == 0:
        raise ValidationError("windows must be a non-empty list")
    seen: set[int] = set()
    out: list[int] = []
    for item in val:
        w = validate_int(item, "windows element", min_val=0, max_val=6)
        if w in seen:
            raise ValidationError("windows must contain distinct integers")
        seen.add(w)
        out.append(w)
    return out


def validate_range(val: Any, ecosystem: str) -> VersionRange:
    if type(val) is not dict:
        raise ValidationError("range must be an object")
    require_exact_keys(val, {"introduced", "fixed"})
    intro = val["introduced"]
    fixed = val["fixed"]
    intro_v: Optional[VersionKey] = None
    fixed_v: Optional[VersionKey] = None
    if intro is not None:
        intro, intro_v = validate_version(intro, ecosystem, "introduced")
    if fixed is not None:
        fixed, fixed_v = validate_version(fixed, ecosystem, "fixed")
    if intro_v is not None and fixed_v is not None:
        if not (intro_v < fixed_v):
            raise ValidationError("range introduced must be older than fixed")
    return VersionRange(
        introduced=intro,
        fixed=fixed,
        introduced_v=intro_v,
        fixed_v=fixed_v,
    )


def validate_requires(
    raw_reqs: Any, ecosystem: str, own_package: str
) -> tuple[Requirement, ...]:
    if type(raw_reqs) is not list or len(raw_reqs) > 10:
        raise ValidationError("requires must be a list of at most 10 requirements")
    seen: set[str] = set()
    out: list[Requirement] = []
    for item in raw_reqs:
        if type(item) is not dict:
            raise ValidationError("requirement entry must be an object")
        require_exact_keys(item, {"package", "range"})
        req_pkg = validate_package_name(item["package"], "requires.package")
        if req_pkg == own_package:
            raise ValidationError("release requirement cannot name its own package")
        if req_pkg in seen:
            raise ValidationError(f"duplicate package in requires: {req_pkg}")
        seen.add(req_pkg)
        rng = validate_range(item["range"], ecosystem)
        out.append(Requirement(package=req_pkg, range=rng))
    return tuple(out)


def validate_idempotency_key(headers: list[tuple[bytes, bytes]]) -> str:
    found: list[bytes] = []
    for k, v in headers:
        if k.lower() == b"idempotency-key":
            found.append(v)
    if len(found) != 1:
        raise ValidationError("missing or duplicate Idempotency-Key header")
    try:
        key = found[0].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("invalid Idempotency-Key header") from exc
    if not (1 <= len(key) <= 200):
        raise ValidationError("Idempotency-Key must be 1 to 200 characters")
    for ch in key:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            raise ValidationError("Idempotency-Key contains invalid control characters")
    return key


def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
    )
    feed_token = validate_nonempty_str(body["feed_token"], "feed_token")
    scanner_token = validate_nonempty_str(body["scanner_token"], "scanner_token")
    ops_token = validate_nonempty_str(body["ops_token"], "ops_token")

    tokens_seen: set[str] = set()
    for name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in tokens_seen:
            raise ValidationError(f"duplicate token: {name}")
        tokens_seen.add(tok)

    raw_teams = body["teams"]
    if type(raw_teams) is not list:
        raise ValidationError("teams must be a list")
    teams: list[tuple[str, str]] = []
    team_ids: set[str] = set()
    for t in raw_teams:
        if type(t) is not dict:
            raise ValidationError("team entry must be an object")
        require_exact_keys(t, {"team_id", "token"})
        tid = validate_id(t["team_id"], "team_id")
        tok = validate_nonempty_str(t["token"], "token")
        if tid in team_ids:
            raise ValidationError(f"duplicate team_id: {tid}")
        if tok in tokens_seen:
            raise ValidationError("duplicate token across callers")
        team_ids.add(tid)
        tokens_seen.add(tok)
        teams.append((tid, tok))

    raw_deps = body["deployments"]
    if type(raw_deps) is not list:
        raise ValidationError("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for d in raw_deps:
        if type(d) is not dict:
            raise ValidationError("deployment entry must be an object")
        require_exact_keys(d, {"deployment_id", "team_id", "criticality", "windows"})
        did = validate_id(d["deployment_id"], "deployment_id")
        tid = validate_id(d["team_id"], "team_id")
        crit = validate_criticality(d["criticality"])
        windows = validate_windows(d["windows"])
        if did in dep_ids:
            raise ValidationError(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise ValidationError(f"deployment references unknown team_id: {tid}")
        dep_ids.add(did)
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"token", "day", "role", "team_id"}, required={"token", "day"})
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        raise ValidationError("body must specify exactly one of role or team_id")
    token = validate_nonempty_str(body["token"], "token")
    day = validate_day(body["day"])
    if has_role:
        role = body["role"]
        if type(role) is not str or role not in ("feed", "scanner"):
            raise ValidationError("role must be 'feed' or 'scanner'")
        return {"role": role, "team_id": None, "token": token, "day": day}
    else:
        team_id = validate_id(body["team_id"], "team_id")
        return {"role": None, "team_id": team_id, "token": token, "day": day}


def validate_release_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"ecosystem", "package", "version", "day", "requires"},
        required={"package", "version", "day"},
    )
    ecosystem = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    pkg = validate_package_name(body["package"])
    ver_str, ver_key = validate_version(body["version"], ecosystem)
    day = validate_day(body["day"])
    requires = (
        validate_requires(body["requires"], ecosystem, pkg)
        if "requires" in body
        else ()
    )
    return {
        "ecosystem": ecosystem,
        "package": pkg,
        "version": ver_str,
        "version_key": ver_key,
        "day": day,
        "requires": requires,
    }


def validate_yank_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"ecosystem", "package", "version", "day"},
        required={"package", "version", "day"},
    )
    ecosystem = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    pkg = validate_package_name(body["package"])
    ver_str, ver_key = validate_version(body["version"], ecosystem)
    day = validate_day(body["day"])
    return {
        "ecosystem": ecosystem,
        "package": pkg,
        "version": ver_str,
        "version_key": ver_key,
        "day": day,
    }


def validate_freeze_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"deployment_id", "from", "until", "day"})
    dep_id = validate_id(body["deployment_id"], "deployment_id")
    day = validate_day(body["day"], "day")
    from_day = validate_day(body["from"], "from")
    until_day = validate_day(body["until"], "until")
    if from_day < day:
        raise ValidationError("from must be at least day")
    if until_day < from_day:
        raise ValidationError("until must be at least from")
    return {
        "deployment_id": dep_id,
        "from": from_day,
        "until": until_day,
        "day": day,
    }


def validate_acceptance_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"deployment_id", "advisory_id", "until", "day"})
    dep_id = validate_id(body["deployment_id"], "deployment_id")
    adv_id = validate_id(body["advisory_id"], "advisory_id")
    day = validate_day(body["day"], "day")
    until_day = validate_day(body["until"], "until")
    if until_day < day:
        raise ValidationError("until must be at least day")
    return {
        "deployment_id": dep_id,
        "advisory_id": adv_id,
        "until": until_day,
        "day": day,
    }


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"},
        required={"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
    )
    advisory_id = validate_id(body["advisory_id"], "advisory_id")
    ecosystem = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    package = validate_package_name(body["package"])
    raw_ranges = body["ranges"]
    if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
        raise ValidationError("ranges must be a list of 1 to 10 ranges")
    ranges = [validate_range(r, ecosystem) for r in raw_ranges]
    severity = validate_int(body["severity"], "severity", min_val=0, max_val=100)
    likelihood = validate_int(body["likelihood"], "likelihood", min_val=0, max_val=1000)
    day = validate_day(body["day"])
    return {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_amendment_body(body: dict[str, Any], ecosystem: str) -> dict[str, Any]:
    require_exact_keys(body, {"day", "ranges", "severity"}, required={"day"})
    day = validate_day(body["day"])
    has_ranges = "ranges" in body
    has_sev = "severity" in body
    if not has_ranges and not has_sev:
        raise ValidationError("amendment must include at least one of ranges or severity")
    ranges: Optional[list[VersionRange]] = None
    if has_ranges:
        raw_ranges = body["ranges"]
        if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
            raise ValidationError("ranges must be a list of 1 to 10 ranges")
        ranges = [validate_range(r, ecosystem) for r in raw_ranges]
    severity: Optional[int] = None
    if has_sev:
        severity = validate_int(body["severity"], "severity", min_val=0, max_val=100)
    return {"day": day, "ranges": ranges, "severity": severity}


def validate_withdrawal_body(body: dict[str, Any]) -> int:
    require_exact_keys(body, {"day"})
    return validate_day(body["day"])


def validate_exploited_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "since"}, required={"day"})
    day = validate_day(body["day"])
    since: Optional[int] = None
    if "since" in body:
        since = validate_int(body["since"], "since", min_val=0, max_val=day)
    return {"day": day, "since": since}


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "packages"})
    day = validate_day(body["day"])
    raw_pkgs = body["packages"]
    if type(raw_pkgs) is not list:
        raise ValidationError("packages must be a list")
    packages: dict[PackageKey, tuple[str, VersionKey]] = {}
    for entry in raw_pkgs:
        if type(entry) is not dict:
            raise ValidationError("package entry must be an object")
        require_exact_keys(
            entry,
            {"ecosystem", "package", "version"},
            required={"package", "version"},
        )
        eco = validate_ecosystem(entry["ecosystem"]) if "ecosystem" in entry else "plain"
        pkg = validate_package_name(entry["package"])
        ver_str, ver_key = validate_version(entry["version"], eco)
        pkey = (eco, pkg)
        if pkey in packages:
            raise ValidationError(f"duplicate package in scan: {eco} {pkg}")
        packages[pkey] = (ver_str, ver_key)
    return {"day": day, "packages": packages}


def validate_change_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "criticality", "windows"}, required={"day"})
    day = validate_day(body["day"])
    has_crit = "criticality" in body
    has_win = "windows" in body
    if not has_crit and not has_win:
        raise ValidationError("change must include at least one of criticality or windows")
    criticality = validate_criticality(body["criticality"]) if has_crit else None
    windows = validate_windows(body["windows"]) if has_win else None
    return {"day": day, "criticality": criticality, "windows": windows}


def validate_plan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "slots"})
    day = validate_day(body["day"])
    slots = validate_int(body["slots"], "slots", min_val=0, max_val=1000)
    return {"day": day, "slots": slots}


def validate_exposures_limit(val: str) -> int:
    if not INT_STR_RE.fullmatch(val):
        raise ValidationError("limit must be an integer")
    n = int(val)
    if not (1 <= n <= 500):
        raise ValidationError("limit must be between 1 and 500")
    return n


def validate_exposures_after(val: str) -> tuple[str, str]:
    parts = val.split("/")
    if len(parts) != 2:
        raise ValidationError("after must be <deployment_id>/<advisory_id>")
    dep_id, adv_id = parts
    if not ID_RE.fullmatch(dep_id) or not ID_RE.fullmatch(adv_id):
        raise ValidationError("after must be two valid ids joined by /")
    return (dep_id, adv_id)


def validate_as_of(val: str, min_as_of: int, highest_day: int) -> int:
    if not INT_STR_RE.fullmatch(val):
        raise ValidationError("as_of must be an integer")
    d = int(val)
    if d < min_as_of or d > highest_day:
        raise ValidationError(f"as_of must be between {min_as_of} and {highest_day}")
    return d


def validate_known(val: str, as_of: int, min_known: int, highest_day: int) -> int:
    if not INT_STR_RE.fullmatch(val):
        raise ValidationError("known must be an integer")
    k = int(val)
    lo = max(as_of, min_known)
    if k < lo or k > highest_day:
        raise ValidationError(f"known must be between {lo} and {highest_day}")
    return k
