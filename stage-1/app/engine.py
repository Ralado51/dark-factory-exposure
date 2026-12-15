from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from .models import (
    Advisory,
    Caller,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Plan,
    VersionRange,
    exposure_weight,
    parse_version_tuple,
    sla_days,
)
from .planner import plan_optimized
from .storage import Storage
from .validation import (
    ValidationError,
    canonical_body_hash,
    parse_json_object,
    require_exact_keys,
    validate_advisory_body,
    validate_change_body,
    validate_criticality,
    validate_day,
    validate_exploited_body,
    validate_exposures_after,
    validate_exposures_limit,
    validate_id,
    validate_int,
    validate_nonempty_str,
    validate_package_name,
    validate_plan_body,
    validate_range,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_version,
    validate_windows,
)

EXPORT_FORMAT = "exposure-stage1-export-v1"


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _error_response(status: int, code: str, message: str) -> tuple[int, str]:
    return status, _json_dumps({"error": {"code": code, "message": message}})


def _export_checksum(data: dict[str, Any]) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload = f"{EXPORT_FORMAT}:{canonical}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _caller_from_id(caller_id: str) -> Caller:
    if caller_id in ("feed", "scanner", "ops"):
        return Caller(caller_id=caller_id, role=caller_id, team_id=None)
    if caller_id.startswith("team:"):
        return Caller(caller_id=caller_id, role="team", team_id=caller_id[5:])
    raise ValueError(f"invalid caller_id: {caller_id}")


class ExposureEngine:
    def __init__(self, storage: Storage):
        self.storage = storage
        self.highest_day: int = 0
        self.teams: set[str] = set()
        self.deployments: dict[str, Deployment] = {}
        self.active_tokens: dict[str, str] = {}     # token -> caller_id
        self.caller_to_token: dict[str, str] = {}   # caller_id -> token
        self.used_tokens: set[str] = set()
        self.releases: dict[str, dict[str, int]] = {}  # pkg -> {ver: day}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[str, list[str]] = {}  # pkg -> [adv_id]
        self.exposures: dict[tuple[str, str], Exposure] = {}
        self.exposures_by_dep: dict[str, set[str]] = {}    # dep_id -> {adv_id}
        self.plans: dict[int, Plan] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        self._load_from_storage()

    def _load_from_storage(self) -> None:
        state = self.storage.load_all()
        self._install_memory_state(
            highest_day=state["highest_day"],
            teams=state["teams"],
            deployments=state["deployments"],
            active_tokens=state["active_tokens"],
            used_tokens=state["used_tokens"],
            releases=state["releases"],
            advisories=state["advisories"],
            exposures=state["exposures"],
            plans=state["plans"],
            idempotency=state["idempotency"],
        )

    def _install_memory_state(
        self,
        *,
        highest_day: int,
        teams: set[str],
        deployments: dict[str, Deployment],
        active_tokens: dict[str, str],
        used_tokens: set[str],
        releases: dict[str, dict[str, int]],
        advisories: dict[str, Advisory],
        exposures: dict[tuple[str, str], Exposure],
        plans: dict[int, Plan],
        idempotency: dict[tuple[str, str], IdempotencyRecord],
    ) -> None:
        self.highest_day = highest_day
        self.teams = teams
        self.deployments = deployments
        self.active_tokens = active_tokens
        self.caller_to_token = {cid: tok for tok, cid in active_tokens.items()}
        self.used_tokens = used_tokens
        self.releases = releases
        self.advisories = advisories
        self.advisories_by_pkg = {}
        for aid, adv in advisories.items():
            self.advisories_by_pkg.setdefault(adv.package, []).append(aid)
        self.exposures = exposures
        self.exposures_by_dep = {did: set() for did in deployments.keys()}
        for did, aid in exposures.keys():
            self.exposures_by_dep.setdefault(did, set()).add(aid)
        self.plans = plans
        self.idempotency = idempotency

    # --- Auth ---

    def authenticate(self, headers: list[tuple[bytes, bytes]]) -> Optional[Caller]:
        auth_vals = [v for k, v in headers if k.lower() == b"authorization"]
        if len(auth_vals) != 1:
            return None
        try:
            raw = auth_vals[0].decode("utf-8")
        except UnicodeDecodeError:
            return None
        scheme, sep, token = raw.partition(" ")
        if sep != " " or scheme.lower() != "bearer" or not token:
            return None
        caller_id = self.active_tokens.get(token)
        if caller_id is None:
            return None
        return _caller_from_id(caller_id)

    # --- Idempotency helpers ---

    def _check_idempotency(
        self, caller_id: str, key: str, path: str, body_hash: str
    ) -> Optional[tuple[int, str]]:
        rec = self.idempotency.get((caller_id, key))
        if rec is None:
            return None
        if rec.path == path and rec.body_hash == body_hash:
            return (rec.status_code, rec.response_json)
        return _error_response(
            409,
            "idempotency_key_reuse",
            "Idempotency-Key was already used with a different request path or body",
        )

    def _persist_idempotent_refusal(
        self,
        caller_id: str,
        key: str,
        path: str,
        body_hash: str,
        status_code: int,
        code: str,
        message: str,
    ) -> tuple[int, str]:
        status, resp_json = _error_response(status_code, code, message)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            path=path,
            body_hash=body_hash,
            status_code=status,
            response_json=resp_json,
        )
        with self.storage.transaction() as cur:
            self.storage.insert_idempotency_in_tx(cur, rec)
        self.idempotency[(caller_id, key)] = rec
        return status, resp_json

    # --- Test & Admin endpoints ---

    def handle_reset(self, raw_body: bytes) -> tuple[int, str]:
        try:
            body = parse_json_object(raw_body)
            v = validate_reset_body(body)
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        teams: set[str] = set()
        active_tokens: dict[str, str] = {
            v["feed_token"]: "feed",
            v["scanner_token"]: "scanner",
            v["ops_token"]: "ops",
        }
        for tid, tok in v["teams"]:
            teams.add(tid)
            active_tokens[tok] = f"team:{tid}"
        used_tokens = set(active_tokens.keys())

        deployments: dict[str, Deployment] = {}
        for d in v["deployments"]:
            deployments[d["deployment_id"]] = Deployment(
                deployment_id=d["deployment_id"],
                team_id=d["team_id"],
                criticality=d["criticality"],
                windows=list(d["windows"]),
                windows_set=frozenset(d["windows"]),
                packages={},
                last_scan_day=None,
            )

        with self.storage.transaction() as cur:
            self.storage.write_full_state_in_tx(
                cur,
                highest_day=0,
                teams=teams,
                deployments=deployments,
                active_tokens=active_tokens,
                used_tokens=used_tokens,
                releases={},
                advisories={},
                exposures={},
                plans={},
                idempotency={},
            )

        self._install_memory_state(
            highest_day=0,
            teams=teams,
            deployments=deployments,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            releases={},
            advisories={},
            exposures={},
            plans={},
            idempotency={},
        )
        return 204, ""

    def handle_export(self) -> tuple[int, str]:
        data = {
            "highest_day": self.highest_day,
            "teams": sorted(self.teams),
            "deployments": [
                {
                    "deployment_id": d.deployment_id,
                    "team_id": d.team_id,
                    "criticality": d.criticality,
                    "windows": list(d.windows),
                    "packages": [
                        {"package": pkg, "version": d.packages[pkg]}
                        for pkg in sorted(d.packages.keys())
                    ],
                    "last_scan_day": d.last_scan_day,
                }
                for d in sorted(self.deployments.values(), key=lambda x: x.deployment_id)
            ],
            "active_tokens": dict(sorted(self.active_tokens.items())),
            "used_tokens": sorted(self.used_tokens),
            "releases": [
                {"package": pkg, "version": ver, "day": day}
                for pkg in sorted(self.releases.keys())
                for ver, day in sorted(self.releases[pkg].items())
            ],
            "advisories": [
                a.to_dict()
                for a in sorted(self.advisories.values(), key=lambda x: x.advisory_id)
            ],
            "exposures": [
                {
                    "deployment_id": e.deployment_id,
                    "advisory_id": e.advisory_id,
                    "opened_day": e.opened_day,
                    "fix_by": e.fix_by,
                }
                for e in sorted(
                    self.exposures.values(),
                    key=lambda x: (x.deployment_id, x.advisory_id),
                )
            ],
            "plans": [
                p.to_dict()
                for p in sorted(self.plans.values(), key=lambda x: x.day)
            ],
            "idempotency": [
                {
                    "caller_id": rec.caller_id,
                    "key": rec.key,
                    "path": rec.path,
                    "body_hash": rec.body_hash,
                    "status_code": rec.status_code,
                    "response_json": rec.response_json,
                }
                for rec in sorted(
                    self.idempotency.values(),
                    key=lambda x: (x.caller_id, x.key),
                )
            ],
        }
        doc = {
            "format": EXPORT_FORMAT,
            "data": data,
            "checksum": _export_checksum(data),
        }
        return 200, _json_dumps(doc)

    def handle_import(self, raw_body: bytes) -> tuple[int, str]:
        try:
            doc = parse_json_object(raw_body)
            require_exact_keys(doc, {"format", "data", "checksum"})
            if doc["format"] != EXPORT_FORMAT:
                raise ValidationError("unsupported export format")
            data = doc["data"]
            if type(data) is not dict:
                raise ValidationError("export data must be an object")
            checksum = doc["checksum"]
            if type(checksum) is not str or checksum != _export_checksum(data):
                raise ValidationError("invalid export checksum")

            require_exact_keys(
                data,
                {
                    "highest_day",
                    "teams",
                    "deployments",
                    "active_tokens",
                    "used_tokens",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                },
            )

            highest_day = validate_day(data["highest_day"], "highest_day")

            raw_teams = data["teams"]
            if type(raw_teams) is not list:
                raise ValidationError("teams must be a list")
            teams: set[str] = set()
            for t in raw_teams:
                tid = validate_id(t, "team_id")
                if tid in teams:
                    raise ValidationError("duplicate team_id in export")
                teams.add(tid)

            raw_used = data["used_tokens"]
            if type(raw_used) is not list:
                raise ValidationError("used_tokens must be a list")
            used_tokens: set[str] = set()
            for tok in raw_used:
                t = validate_nonempty_str(tok, "used_token")
                used_tokens.add(t)

            raw_active = data["active_tokens"]
            if type(raw_active) is not dict:
                raise ValidationError("active_tokens must be an object")
            active_tokens: dict[str, str] = {}
            callers_seen: set[str] = set()
            for tok, cid in raw_active.items():
                t = validate_nonempty_str(tok, "active_token")
                c = validate_nonempty_str(cid, "caller_id")
                if c not in ("feed", "scanner", "ops"):
                    if not c.startswith("team:") or c[5:] not in teams:
                        raise ValidationError("invalid caller_id in active_tokens")
                if c in callers_seen:
                    raise ValidationError("duplicate caller_id in active_tokens")
                if t not in used_tokens:
                    raise ValidationError("active token missing from used_tokens")
                callers_seen.add(c)
                active_tokens[t] = c

            raw_releases = data["releases"]
            if type(raw_releases) is not list:
                raise ValidationError("releases must be a list")
            releases: dict[str, dict[str, int]] = {}
            for r in raw_releases:
                if type(r) is not dict:
                    raise ValidationError("release must be an object")
                require_exact_keys(r, {"package", "version", "day"})
                pkg = validate_package_name(r["package"])
                ver = validate_version(r["version"])
                d = validate_day(r["day"])
                if ver in releases.get(pkg, {}):
                    raise ValidationError("duplicate release in export")
                releases.setdefault(pkg, {})[ver] = d

            raw_deps = data["deployments"]
            if type(raw_deps) is not list:
                raise ValidationError("deployments must be a list")
            deployments: dict[str, Deployment] = {}
            for d in raw_deps:
                if type(d) is not dict:
                    raise ValidationError("deployment must be an object")
                require_exact_keys(
                    d,
                    {
                        "deployment_id",
                        "team_id",
                        "criticality",
                        "windows",
                        "packages",
                        "last_scan_day",
                    },
                )
                did = validate_id(d["deployment_id"], "deployment_id")
                tid = validate_id(d["team_id"], "team_id")
                if did in deployments or tid not in teams:
                    raise ValidationError("invalid deployment in export")
                crit = validate_criticality(d["criticality"])
                wins = validate_windows(d["windows"])
                last_scan = d["last_scan_day"]
                if last_scan is not None:
                    last_scan = validate_day(last_scan, "last_scan_day")
                raw_pkgs = d["packages"]
                if type(raw_pkgs) is not list:
                    raise ValidationError("deployment packages must be a list")
                pkgs: dict[str, str] = {}
                for p in raw_pkgs:
                    if type(p) is not dict:
                        raise ValidationError("package entry must be an object")
                    require_exact_keys(p, {"package", "version"})
                    pkg = validate_package_name(p["package"])
                    ver = validate_version(p["version"])
                    if pkg in pkgs or ver not in releases.get(pkg, {}):
                        raise ValidationError("invalid deployment package in export")
                    pkgs[pkg] = ver
                deployments[did] = Deployment(
                    deployment_id=did,
                    team_id=tid,
                    criticality=crit,
                    windows=wins,
                    windows_set=frozenset(wins),
                    packages=pkgs,
                    last_scan_day=last_scan,
                )

            raw_advs = data["advisories"]
            if type(raw_advs) is not list:
                raise ValidationError("advisories must be a list")
            advisories: dict[str, Advisory] = {}
            for a in raw_advs:
                if type(a) is not dict:
                    raise ValidationError("advisory must be an object")
                require_exact_keys(
                    a,
                    {
                        "advisory_id",
                        "package",
                        "ranges",
                        "severity",
                        "likelihood",
                        "published_day",
                        "exploited_day",
                    },
                )
                aid = validate_id(a["advisory_id"], "advisory_id")
                if aid in advisories:
                    raise ValidationError("duplicate advisory in export")
                pkg = validate_package_name(a["package"])
                raw_ranges = a["ranges"]
                if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
                    raise ValidationError("invalid ranges in export")
                ranges = [validate_range(r) for r in raw_ranges]
                sev = validate_int(a["severity"], "severity", 0, 100)
                lik = validate_int(a["likelihood"], "likelihood", 0, 1000)
                pub = validate_day(a["published_day"], "published_day")
                exp_day = a["exploited_day"]
                if exp_day is not None:
                    exp_day = validate_day(exp_day, "exploited_day")
                advisories[aid] = Advisory(
                    advisory_id=aid,
                    package=pkg,
                    ranges=ranges,
                    severity=sev,
                    likelihood=lik,
                    published_day=pub,
                    exploited_day=exp_day,
                )

            raw_exps = data["exposures"]
            if type(raw_exps) is not list:
                raise ValidationError("exposures must be a list")
            exposures: dict[tuple[str, str], Exposure] = {}
            for e in raw_exps:
                if type(e) is not dict:
                    raise ValidationError("exposure must be an object")
                require_exact_keys(e, {"deployment_id", "advisory_id", "opened_day", "fix_by"})
                did = validate_id(e["deployment_id"], "deployment_id")
                aid = validate_id(e["advisory_id"], "advisory_id")
                if did not in deployments or aid not in advisories:
                    raise ValidationError("exposure references unknown deployment or advisory")
                opened = validate_day(e["opened_day"], "opened_day")
                fix_by = validate_day(e["fix_by"], "fix_by")
                if (did, aid) in exposures:
                    raise ValidationError("duplicate exposure in export")
                exposures[(did, aid)] = Exposure(
                    deployment_id=did,
                    advisory_id=aid,
                    opened_day=opened,
                    fix_by=fix_by,
                )

            raw_plans = data["plans"]
            if type(raw_plans) is not list:
                raise ValidationError("plans must be a list")
            plans: dict[int, Plan] = {}
            for p in raw_plans:
                if type(p) is not dict:
                    raise ValidationError("plan must be an object")
                require_exact_keys(p, {"day", "slots", "upgrades"})
                d = validate_day(p["day"])
                slots = validate_int(p["slots"], "slots", 0, 1000)
                raw_ups = p["upgrades"]
                if type(raw_ups) is not list:
                    raise ValidationError("upgrades must be a list")
                upgrades: list[dict[str, str]] = []
                for u in raw_ups:
                    if type(u) is not dict:
                        raise ValidationError("upgrade must be an object")
                    require_exact_keys(u, {"deployment_id", "package", "version"})
                    upgrades.append(
                        {
                            "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                            "package": validate_package_name(u["package"]),
                            "version": validate_version(u["version"]),
                        }
                    )
                if d in plans:
                    raise ValidationError("duplicate plan day in export")
                plans[d] = Plan(day=d, slots=slots, upgrades=upgrades)

            raw_idem = data["idempotency"]
            if type(raw_idem) is not list:
                raise ValidationError("idempotency must be a list")
            idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
            for r in raw_idem:
                if type(r) is not dict:
                    raise ValidationError("idempotency record must be an object")
                require_exact_keys(
                    r,
                    {"caller_id", "key", "path", "body_hash", "status_code", "response_json"},
                )
                cid = validate_nonempty_str(r["caller_id"], "caller_id")
                key = validate_nonempty_str(r["key"], "key")
                path = validate_nonempty_str(r["path"], "path")
                bh = validate_nonempty_str(r["body_hash"], "body_hash")
                sc = validate_int(r["status_code"], "status_code", 100, 599)
                rj = r["response_json"]
                if type(rj) is not str:
                    raise ValidationError("response_json must be a string")
                if (cid, key) in idempotency:
                    raise ValidationError("duplicate idempotency entry in export")
                idempotency[(cid, key)] = IdempotencyRecord(
                    caller_id=cid,
                    key=key,
                    path=path,
                    body_hash=bh,
                    status_code=sc,
                    response_json=rj,
                )
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        with self.storage.transaction() as cur:
            self.storage.write_full_state_in_tx(
                cur,
                highest_day=highest_day,
                teams=teams,
                deployments=deployments,
                active_tokens=active_tokens,
                used_tokens=used_tokens,
                releases=releases,
                advisories=advisories,
                exposures=exposures,
                plans=plans,
                idempotency=idempotency,
            )

        self._install_memory_state(
            highest_day=highest_day,
            teams=teams,
            deployments=deployments,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            releases=releases,
            advisories=advisories,
            exposures=exposures,
            plans=plans,
            idempotency=idempotency,
        )
        return 204, ""

    # --- Business Endpoints ---

    def handle_post_tokens(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_token_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        role = v["role"]
        team_id = v["team_id"]
        new_token = v["token"]

        if team_id is not None and team_id not in self.teams:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                404, "not_found", f"unknown team_id: {team_id}",
            )

        if new_token in self.used_tokens:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "token_taken", "token is currently held or was previously held",
            )

        target_caller_id = role if role is not None else f"team:{team_id}"
        old_token = self.caller_to_token.get(target_caller_id)

        if team_id is not None:
            resp_obj = {"token": {"team_id": team_id, "day": day}}
        else:
            resp_obj = {"token": {"role": role, "day": day}}
        resp_json = _json_dumps(resp_obj)
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            if old_token is not None:
                cur.execute("DELETE FROM active_tokens WHERE token = ?", (old_token,))
            cur.execute(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                (new_token, target_caller_id),
            )
            cur.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        if old_token is not None:
            self.active_tokens.pop(old_token, None)
        self.active_tokens[new_token] = target_caller_id
        self.caller_to_token[target_caller_id] = new_token
        self.used_tokens.add(new_token)
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 200, resp_json

    def handle_post_releases(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_release_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        pkg = v["package"]
        ver = v["version"]
        if ver in self.releases.get(pkg, {}):
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_released", f"{pkg} {ver} is already released",
            )

        resp_json = _json_dumps({"release": {"package": pkg, "version": ver, "day": day}})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                (pkg, ver, str(day)),
            )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.releases.setdefault(pkg, {})[ver] = day
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 201, resp_json

    def handle_post_advisories(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_advisory_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        aid = v["advisory_id"]
        if aid in self.advisories:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_exists", f"advisory {aid} already exists",
            )

        adv = Advisory(
            advisory_id=aid,
            package=v["package"],
            ranges=v["ranges"],
            severity=v["severity"],
            likelihood=v["likelihood"],
            published_day=day,
            exploited_day=None,
        )

        # Open exposures for deployments currently running this package in affected ranges
        new_exposures: list[Exposure] = []
        fix_by = day + sla_days(adv.severity)
        for dep in self.deployments.values():
            cur_ver = dep.packages.get(adv.package)
            if cur_ver is not None and adv.matches(parse_version_tuple(cur_ver)):
                new_exposures.append(
                    Exposure(
                        deployment_id=dep.deployment_id,
                        advisory_id=aid,
                        opened_day=day,
                        fix_by=fix_by,
                    )
                )

        resp_json = _json_dumps({"advisory": adv.to_dict()})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (
                    adv.advisory_id,
                    adv.package,
                    json.dumps([r.to_dict() for r in adv.ranges]),
                    adv.severity,
                    adv.likelihood,
                    str(adv.published_day),
                ),
            )
            if new_exposures:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                    [
                        (e.deployment_id, e.advisory_id, str(e.opened_day), str(e.fix_by))
                        for e in new_exposures
                    ],
                )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.advisories[aid] = adv
        self.advisories_by_pkg.setdefault(adv.package, []).append(aid)
        for e in new_exposures:
            self.exposures[(e.deployment_id, e.advisory_id)] = e
            self.exposures_by_dep.setdefault(e.deployment_id, set()).add(e.advisory_id)
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 201, resp_json

    def handle_post_advisory_exploited(
        self,
        caller: Caller,
        advisory_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        day = validate_exploited_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        adv = self.advisories[advisory_id]
        if adv.exploited_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_exploited", f"advisory {advisory_id} is already flagged exploited",
            )

        adv_dict = adv.to_dict()
        adv_dict["exploited_day"] = day
        resp_json = _json_dumps({"advisory": adv_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (str(day), advisory_id),
            )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        adv.exploited_day = day
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 200, resp_json

    def handle_get_advisory(self, advisory_id: str) -> tuple[int, str]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            return _error_response(404, "not_found", f"unknown advisory_id: {advisory_id}")
        return 200, _json_dumps({"advisory": adv.to_dict()})

    def handle_post_scan(
        self,
        caller: Caller,
        deployment_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        v = validate_scan_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        new_packages: dict[str, str] = v["packages"]
        for pkg, ver in new_packages.items():
            if ver not in self.releases.get(pkg, {}):
                return self._persist_idempotent_refusal(
                    caller.caller_id, idem_key, path, body_hash,
                    409, "unknown_release", f"unreleased package version: {pkg} {ver}",
                )

        dep = self.deployments[deployment_id]

        # Reconcile exposures for this deployment
        existing_aids = self.exposures_by_dep.get(deployment_id, set())
        should_be_open: set[str] = set()
        for pkg, ver_str in new_packages.items():
            aids = self.advisories_by_pkg.get(pkg)
            if not aids:
                continue
            vt = parse_version_tuple(ver_str)
            for aid in aids:
                if self.advisories[aid].matches(vt):
                    should_be_open.add(aid)

        to_close = existing_aids - should_be_open
        to_open = should_be_open - existing_aids
        new_exps = [
            Exposure(
                deployment_id=deployment_id,
                advisory_id=aid,
                opened_day=day,
                fix_by=day + sla_days(self.advisories[aid].severity),
            )
            for aid in to_open
        ]

        dep_dict = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": dep.criticality,
            "windows": list(dep.windows),
            "packages": [
                {"package": pkg, "version": new_packages[pkg]}
                for pkg in sorted(new_packages.keys())
            ],
            "last_scan_day": day,
        }
        resp_json = _json_dumps({"deployment": dep_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (str(day), deployment_id),
            )
            cur.execute(
                "DELETE FROM deployment_packages WHERE deployment_id = ?",
                (deployment_id,),
            )
            if new_packages:
                cur.executemany(
                    "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                    [(deployment_id, pkg, ver) for pkg, ver in new_packages.items()],
                )
            if to_close:
                cur.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(deployment_id, aid) for aid in to_close],
                )
            if new_exps:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                    [
                        (e.deployment_id, e.advisory_id, str(e.opened_day), str(e.fix_by))
                        for e in new_exps
                    ],
                )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        dep.packages = new_packages
        dep.last_scan_day = day
        dep_exp_set = self.exposures_by_dep.setdefault(deployment_id, set())
        for aid in to_close:
            self.exposures.pop((deployment_id, aid), None)
            dep_exp_set.discard(aid)
        for e in new_exps:
            self.exposures[(deployment_id, e.advisory_id)] = e
            dep_exp_set.add(e.advisory_id)
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 200, resp_json

    def handle_get_deployment(self, caller: Caller, deployment_id: str) -> tuple[int, str]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return _error_response(404, "not_found", f"unknown deployment_id: {deployment_id}")
        if caller.role == "team" and dep.team_id != caller.team_id:
            return _error_response(404, "not_found", f"unknown deployment_id: {deployment_id}")
        return 200, _json_dumps({"deployment": dep.to_dict()})

    def handle_post_change(
        self,
        caller: Caller,
        deployment_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        v = validate_change_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        dep = self.deployments[deployment_id]
        new_crit = v["criticality"] if v["criticality"] is not None else dep.criticality
        new_wins = list(v["windows"]) if v["windows"] is not None else list(dep.windows)

        dep_dict = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": new_crit,
            "windows": new_wins,
            "packages": [
                {"package": pkg, "version": dep.packages[pkg]}
                for pkg in sorted(dep.packages.keys())
            ],
            "last_scan_day": dep.last_scan_day,
        }
        resp_json = _json_dumps({"deployment": dep_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (new_crit, json.dumps(new_wins), deployment_id),
            )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        dep.criticality = new_crit
        dep.windows = new_wins
        dep.windows_set = frozenset(new_wins)
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 200, resp_json

    def handle_get_exposures(
        self, caller: Caller, query_params: list[tuple[str, str]]
    ) -> tuple[int, str]:
        seen_keys: set[str] = set()
        params: dict[str, str] = {}
        for k, val in query_params:
            if k not in ("deployment_id", "limit", "after"):
                return _error_response(422, "validation_failed", f"unknown query parameter: {k}")
            if k in seen_keys:
                return _error_response(422, "validation_failed", f"duplicate query parameter: {k}")
            seen_keys.add(k)
            params[k] = val

        dep_filter: Optional[str] = None
        if "deployment_id" in params:
            did = params["deployment_id"]
            dep = self.deployments.get(did)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return _error_response(404, "not_found", f"unknown deployment_id: {did}")
            dep_filter = did

        limit = 100
        after_key: Optional[tuple[str, str]] = None
        try:
            if "limit" in params:
                limit = validate_exposures_limit(params["limit"])
            if "after" in params:
                after_key = validate_exposures_after(params["after"])
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        matched_keys: list[tuple[str, str]] = []
        if dep_filter is not None:
            for aid in self.exposures_by_dep.get(dep_filter, ()):
                k = (dep_filter, aid)
                if after_key is None or k > after_key:
                    matched_keys.append(k)
        elif caller.role == "team":
            for dep in self.deployments.values():
                if dep.team_id != caller.team_id:
                    continue
                for aid in self.exposures_by_dep.get(dep.deployment_id, ()):
                    k = (dep.deployment_id, aid)
                    if after_key is None or k > after_key:
                        matched_keys.append(k)
        else:
            for k in self.exposures.keys():
                if after_key is None or k > after_key:
                    matched_keys.append(k)

        matched_keys.sort()
        has_more = len(matched_keys) > limit
        page_keys = matched_keys[:limit]

        out: list[dict[str, Any]] = []
        hday = self.highest_day
        for dep_id, adv_id in page_keys:
            exp = self.exposures[(dep_id, adv_id)]
            dep = self.deployments[dep_id]
            adv = self.advisories[adv_id]
            out.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": adv.package,
                    "version": dep.packages[adv.package],
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                    "exploited": adv.exploited_day is not None,
                    "overdue": hday > exp.fix_by,
                }
            )

        return 200, _json_dumps({"exposures": out, "has_more": has_more})

    def handle_post_plans(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_plan_body(parsed_body)
        body_hash = canonical_body_hash(parsed_body)

        replay = self._check_idempotency(caller.caller_id, idem_key, path, body_hash)
        if replay is not None:
            return replay

        day = v["day"]
        if day < self.highest_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "day is earlier than highest accepted day",
            )

        if day in self.plans:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_planned", f"a plan already exists for day {day}",
            )

        slots = v["slots"]
        upgrades = plan_optimized(
            day=day,
            slots=slots,
            deployments=self.deployments,
            releases=self.releases,
            advisories=self.advisories,
            exposures=self.exposures,
        )
        plan = Plan(day=day, slots=slots, upgrades=upgrades)
        resp_json = _json_dumps({"plan": plan.to_dict()})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )
        new_highest = max(self.highest_day, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (str(day), slots, json.dumps(upgrades)),
            )
            if new_highest != self.highest_day:
                self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.plans[day] = plan
        self.highest_day = new_highest
        self.idempotency[(caller.caller_id, idem_key)] = rec
        return 201, resp_json

    def handle_get_summary(self) -> tuple[int, str]:
        hday = self.highest_day
        open_exposures = len(self.exposures)
        overdue = 0
        exploited_open = 0
        risk = 0
        for (dep_id, adv_id), exp in self.exposures.items():
            dep = self.deployments[dep_id]
            adv = self.advisories[adv_id]
            if hday > exp.fix_by:
                overdue += 1
            if adv.exploited_day is not None:
                exploited_open += 1
            risk += exposure_weight(
                dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, hday
            )
        return 200, _json_dumps(
            {
                "day": hday,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }
        )
