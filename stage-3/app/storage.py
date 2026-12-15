from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator

from .models import (
    Advisory,
    ClosedExposure,
    ConfigSnapshot,
    Deployment,
    Exposure,
    Freeze,
    IdempotencyRecord,
    PackageKey,
    Plan,
    Release,
    Requirement,
    ScanSnapshot,
    VersionKey,
    VersionRange,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL,
    last_scan_day TEXT
);

CREATE TABLE IF NOT EXISTS deployment_packages (
    deployment_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (deployment_id, ecosystem, package)
);

CREATE TABLE IF NOT EXISTS deployment_config_history (
    deployment_id TEXT NOT NULL,
    day TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL,
    PRIMARY KEY (deployment_id, day)
);

CREATE TABLE IF NOT EXISTS deployment_scan_history (
    deployment_id TEXT NOT NULL,
    effective_day TEXT NOT NULL,
    last_scan_day TEXT,
    packages_json TEXT NOT NULL,
    PRIMARY KEY (deployment_id, effective_day)
);

CREATE TABLE IF NOT EXISTS active_tokens (
    token TEXT PRIMARY KEY,
    caller_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS used_tokens (
    token TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    canon_key TEXT NOT NULL,
    version TEXT NOT NULL,
    day TEXT NOT NULL,
    yanked_day TEXT,
    requires_json TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, canon_key)
);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day TEXT NOT NULL,
    exploited_day TEXT
);

CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    opened_day TEXT NOT NULL,
    fix_by TEXT NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);

CREATE TABLE IF NOT EXISTS closed_exposures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    opened_day TEXT NOT NULL,
    fix_by TEXT NOT NULL,
    closed_day TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    from_day TEXT NOT NULL,
    until_day TEXT NOT NULL,
    day TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    day TEXT PRIMARY KEY,
    slots INTEGER NOT NULL,
    upgrades_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency (
    caller_id TEXT NOT NULL,
    key TEXT NOT NULL,
    path TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY (caller_id, key)
);
"""


def _serialize_packages(pkgs: dict[PackageKey, str]) -> str:
    return json.dumps(
        [[eco, pkg, ver] for (eco, pkg), ver in sorted(pkgs.items())],
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _deserialize_packages(raw_json: str) -> dict[PackageKey, str]:
    items = json.loads(raw_json)
    return {(item[0], item[1]): item[2] for item in items}


def _serialize_requires(requires: tuple[Requirement, ...]) -> str:
    return json.dumps(
        [req.to_dict() for req in requires],
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _deserialize_requires(ecosystem: str, raw_json: str) -> tuple[Requirement, ...]:
    items = json.loads(raw_json)
    return tuple(
        Requirement(
            package=item["package"],
            range=VersionRange.from_raw(
                ecosystem, item["range"]["introduced"], item["range"]["fixed"]
            ),
        )
        for item in items
    )


class Storage:
    def __init__(self, db_path: str):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(
            db_path,
            isolation_level=None,  # explicit BEGIN IMMEDIATE / COMMIT
            check_same_thread=False,
        )
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = FULL;")
        self.conn.execute("PRAGMA temp_store = MEMORY;")
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self._batch_active: bool = False
        self._batch_dirty: bool = False
        self.conn.executescript(SCHEMA_SQL)
        with self.transaction() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('highest_day', '0')"
            )
            cur.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('min_as_of', '0')"
            )

    @property
    def batch_active(self) -> bool:
        return self._batch_active

    @property
    def batch_dirty(self) -> bool:
        return self._batch_dirty

    def begin_batch(self) -> None:
        if not self._batch_active:
            self.conn.execute("BEGIN IMMEDIATE")
            self._batch_active = True
            self._batch_dirty = False

    def commit_batch(self) -> None:
        if self._batch_active:
            try:
                if self.conn.in_transaction:
                    self.conn.execute("COMMIT")
            finally:
                self._batch_active = False
                self._batch_dirty = False

    def rollback_batch(self) -> None:
        if self._batch_active:
            try:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
            finally:
                self._batch_active = False
                self._batch_dirty = False

    def close(self) -> None:
        if self._batch_active:
            self.commit_batch()
        self.conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Cursor]:
        cur = self.conn.cursor()
        if self._batch_active:
            cur.execute("SAVEPOINT req_sp")
            try:
                yield cur
                cur.execute("RELEASE SAVEPOINT req_sp")
                self._batch_dirty = True
            except BaseException:
                if self.conn.in_transaction:
                    cur.execute("ROLLBACK TO SAVEPOINT req_sp")
                    cur.execute("RELEASE SAVEPOINT req_sp")
                raise
            finally:
                cur.close()
        else:
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
                cur.execute("COMMIT")
            except BaseException:
                if self.conn.in_transaction:
                    cur.execute("ROLLBACK")
                raise
            finally:
                cur.close()

    def load_all(self) -> dict:
        cur = self.conn.cursor()
        try:
            meta_map = dict(cur.execute("SELECT key, value FROM meta").fetchall())
            highest_day = int(meta_map.get("highest_day", "0"))
            min_as_of = int(meta_map.get("min_as_of", "0"))

            teams: set[str] = {
                r[0] for r in cur.execute("SELECT team_id FROM teams").fetchall()
            }

            deployments: dict[str, Deployment] = {}
            for did, tid, crit, win_json, last_scan_s in cur.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day FROM deployments"
            ).fetchall():
                wins = json.loads(win_json)
                deployments[did] = Deployment(
                    deployment_id=did,
                    team_id=tid,
                    criticality=int(crit),
                    windows=wins,
                    windows_set=frozenset(wins),
                    packages={},
                    last_scan_day=int(last_scan_s) if last_scan_s is not None else None,
                )

            for did, eco, pkg, ver in cur.execute(
                "SELECT deployment_id, ecosystem, package, version FROM deployment_packages"
            ).fetchall():
                if did in deployments:
                    deployments[did].packages[(eco, pkg)] = ver

            dep_config_history: dict[str, list[ConfigSnapshot]] = {
                did: [] for did in deployments.keys()
            }
            for did, day_s, crit, win_json in cur.execute(
                "SELECT deployment_id, day, criticality, windows_json FROM deployment_config_history"
            ).fetchall():
                if did in dep_config_history:
                    dep_config_history[did].append(
                        ConfigSnapshot(
                            day=int(day_s),
                            criticality=int(crit),
                            windows=tuple(json.loads(win_json)),
                        )
                    )
            for did, hist in dep_config_history.items():
                if hist:
                    hist.sort(key=lambda s: s.day)
                else:
                    dep = deployments[did]
                    hist.append(
                        ConfigSnapshot(
                            day=min_as_of,
                            criticality=dep.criticality,
                            windows=tuple(dep.windows),
                        )
                    )

            dep_scan_history: dict[str, list[ScanSnapshot]] = {
                did: [] for did in deployments.keys()
            }
            for did, eff_s, last_s, pkgs_json in cur.execute(
                "SELECT deployment_id, effective_day, last_scan_day, packages_json FROM deployment_scan_history"
            ).fetchall():
                if did in dep_scan_history:
                    dep_scan_history[did].append(
                        ScanSnapshot(
                            effective_day=int(eff_s),
                            last_scan_day=int(last_s) if last_s is not None else None,
                            packages=_deserialize_packages(pkgs_json),
                        )
                    )
            for did, hist in dep_scan_history.items():
                if hist:
                    hist.sort(key=lambda s: s.effective_day)
                else:
                    dep = deployments[did]
                    hist.append(
                        ScanSnapshot(
                            effective_day=min_as_of,
                            last_scan_day=dep.last_scan_day,
                            packages=dict(dep.packages),
                        )
                    )

            active_tokens: dict[str, str] = {
                tok: cid
                for tok, cid in cur.execute(
                    "SELECT token, caller_id FROM active_tokens"
                ).fetchall()
            }
            used_tokens: set[str] = {
                r[0] for r in cur.execute("SELECT token FROM used_tokens").fetchall()
            }

            releases: dict[PackageKey, dict[VersionKey, Release]] = {}
            for eco, pkg, ver, day_s, yank_s, reqs_json in cur.execute(
                "SELECT ecosystem, package, version, day, yanked_day, requires_json FROM releases"
            ).fetchall():
                reqs = _deserialize_requires(eco, reqs_json)
                rel = Release.create(
                    ecosystem=eco,
                    package=pkg,
                    version=ver,
                    day=int(day_s),
                    yanked_day=int(yank_s) if yank_s is not None else None,
                    requires=reqs,
                )
                releases.setdefault((eco, pkg), {})[rel.version_key] = rel

            advisories: dict[str, Advisory] = {}
            for aid, eco, pkg, ranges_json, sev, lik, pub_s, exp_s in cur.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
            ).fetchall():
                raw_ranges = json.loads(ranges_json)
                ranges = [
                    VersionRange.from_raw(eco, r["introduced"], r["fixed"])
                    for r in raw_ranges
                ]
                advisories[aid] = Advisory(
                    advisory_id=aid,
                    ecosystem=eco,
                    package=pkg,
                    ranges=ranges,
                    severity=int(sev),
                    likelihood=int(lik),
                    published_day=int(pub_s),
                    exploited_day=int(exp_s) if exp_s is not None else None,
                )

            exposures: dict[tuple[str, str], Exposure] = {}
            for did, aid, opened_s, fix_s in cur.execute(
                "SELECT deployment_id, advisory_id, opened_day, fix_by FROM exposures"
            ).fetchall():
                exposures[(did, aid)] = Exposure(
                    deployment_id=did,
                    advisory_id=aid,
                    opened_day=int(opened_s),
                    fix_by=int(fix_s),
                )

            closed_exposures: list[ClosedExposure] = []
            for did, aid, opened_s, fix_s, closed_s in cur.execute(
                "SELECT deployment_id, advisory_id, opened_day, fix_by, closed_day FROM closed_exposures ORDER BY id ASC"
            ).fetchall():
                closed_exposures.append(
                    ClosedExposure(
                        deployment_id=did,
                        advisory_id=aid,
                        opened_day=int(opened_s),
                        fix_by=int(fix_s),
                        closed_day=int(closed_s),
                    )
                )

            freezes: list[Freeze] = []
            for did, from_s, until_s, day_s in cur.execute(
                "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id ASC"
            ).fetchall():
                freezes.append(
                    Freeze(
                        deployment_id=did,
                        from_day=int(from_s),
                        until_day=int(until_s),
                        day=int(day_s),
                    )
                )

            plans: dict[int, Plan] = {}
            for day_s, slots, upgrades_json in cur.execute(
                "SELECT day, slots, upgrades_json FROM plans"
            ).fetchall():
                d = int(day_s)
                plans[d] = Plan(
                    day=d,
                    slots=int(slots),
                    upgrades=json.loads(upgrades_json),
                )

            idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
            for cid, key, path, body_hash, status_code, resp_json in cur.execute(
                "SELECT caller_id, key, path, body_hash, status_code, response_json FROM idempotency"
            ).fetchall():
                idempotency[(cid, key)] = IdempotencyRecord(
                    caller_id=cid,
                    key=key,
                    path=path,
                    body_hash=body_hash,
                    status_code=int(status_code),
                    response_json=resp_json,
                )

            return {
                "highest_day": highest_day,
                "min_as_of": min_as_of,
                "teams": teams,
                "deployments": deployments,
                "dep_config_history": dep_config_history,
                "dep_scan_history": dep_scan_history,
                "active_tokens": active_tokens,
                "used_tokens": used_tokens,
                "releases": releases,
                "advisories": advisories,
                "exposures": exposures,
                "closed_exposures": closed_exposures,
                "freezes": freezes,
                "plans": plans,
                "idempotency": idempotency,
            }
        finally:
            cur.close()

    def clear_all_in_tx(self, cur: sqlite3.Cursor) -> None:
        for table in (
            "teams",
            "deployments",
            "deployment_packages",
            "deployment_config_history",
            "deployment_scan_history",
            "active_tokens",
            "used_tokens",
            "releases",
            "advisories",
            "exposures",
            "closed_exposures",
            "freezes",
            "plans",
            "idempotency",
        ):
            cur.execute(f"DELETE FROM {table}")

    def write_full_state_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        highest_day: int,
        min_as_of: int,
        teams: set[str],
        deployments: dict[str, Deployment],
        dep_config_history: dict[str, list[ConfigSnapshot]],
        dep_scan_history: dict[str, list[ScanSnapshot]],
        active_tokens: dict[str, str],
        used_tokens: set[str],
        releases: dict[PackageKey, dict[VersionKey, Release]],
        advisories: dict[str, Advisory],
        exposures: dict[tuple[str, str], Exposure],
        closed_exposures: list[ClosedExposure],
        freezes: list[Freeze],
        plans: dict[int, Plan],
        idempotency: dict[tuple[str, str], IdempotencyRecord],
    ) -> None:
        self.clear_all_in_tx(cur)
        cur.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
            (str(highest_day),),
        )
        cur.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('min_as_of', ?)",
            (str(min_as_of),),
        )
        if teams:
            cur.executemany(
                "INSERT INTO teams (team_id) VALUES (?)",
                [(tid,) for tid in teams],
            )
        if deployments:
            cur.executemany(
                "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        d.deployment_id,
                        d.team_id,
                        d.criticality,
                        json.dumps(d.windows),
                        str(d.last_scan_day) if d.last_scan_day is not None else None,
                    )
                    for d in deployments.values()
                ],
            )
        dep_pkg_rows = [
            (d.deployment_id, eco, pkg, ver)
            for d in deployments.values()
            for (eco, pkg), ver in d.packages.items()
        ]
        if dep_pkg_rows:
            cur.executemany(
                "INSERT INTO deployment_packages (deployment_id, ecosystem, package, version) VALUES (?, ?, ?, ?)",
                dep_pkg_rows,
            )
        cfg_hist_rows = [
            (did, str(snap.day), snap.criticality, json.dumps(list(snap.windows)))
            for did, snaps in dep_config_history.items()
            for snap in snaps
        ]
        if cfg_hist_rows:
            cur.executemany(
                "INSERT INTO deployment_config_history (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
                cfg_hist_rows,
            )
        scan_hist_rows = [
            (
                did,
                str(snap.effective_day),
                str(snap.last_scan_day) if snap.last_scan_day is not None else None,
                _serialize_packages(snap.packages),
            )
            for did, snaps in dep_scan_history.items()
            for snap in snaps
        ]
        if scan_hist_rows:
            cur.executemany(
                "INSERT INTO deployment_scan_history (deployment_id, effective_day, last_scan_day, packages_json) VALUES (?, ?, ?, ?)",
                scan_hist_rows,
            )
        if active_tokens:
            cur.executemany(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                list(active_tokens.items()),
            )
        if used_tokens:
            cur.executemany(
                "INSERT INTO used_tokens (token) VALUES (?)",
                [(t,) for t in used_tokens],
            )
        rel_rows = [
            (
                rel.ecosystem,
                rel.package,
                rel.canon_key,
                rel.version,
                str(rel.day),
                str(rel.yanked_day) if rel.yanked_day is not None else None,
                _serialize_requires(rel.requires),
            )
            for vers in releases.values()
            for rel in vers.values()
        ]
        if rel_rows:
            cur.executemany(
                "INSERT INTO releases (ecosystem, package, canon_key, version, day, yanked_day, requires_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                rel_rows,
            )
        if advisories:
            cur.executemany(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        a.advisory_id,
                        a.ecosystem,
                        a.package,
                        json.dumps([r.to_dict() for r in a.ranges]),
                        a.severity,
                        a.likelihood,
                        str(a.published_day),
                        str(a.exploited_day) if a.exploited_day is not None else None,
                    )
                    for a in advisories.values()
                ],
            )
        if exposures:
            cur.executemany(
                "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                [
                    (e.deployment_id, e.advisory_id, str(e.opened_day), str(e.fix_by))
                    for e in exposures.values()
                ],
            )
        if closed_exposures:
            cur.executemany(
                "INSERT INTO closed_exposures (deployment_id, advisory_id, opened_day, fix_by, closed_day) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        c.deployment_id,
                        c.advisory_id,
                        str(c.opened_day),
                        str(c.fix_by),
                        str(c.closed_day),
                    )
                    for c in closed_exposures
                ],
            )
        if freezes:
            cur.executemany(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                [
                    (f.deployment_id, str(f.from_day), str(f.until_day), str(f.day))
                    for f in freezes
                ],
            )
        if plans:
            cur.executemany(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                [
                    (str(p.day), p.slots, json.dumps(p.upgrades))
                    for p in plans.values()
                ],
            )
        if idempotency:
            cur.executemany(
                "INSERT INTO idempotency (caller_id, key, path, body_hash, status_code, response_json) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        rec.caller_id,
                        rec.key,
                        rec.path,
                        rec.body_hash,
                        rec.status_code,
                        rec.response_json,
                    )
                    for rec in idempotency.values()
                ],
            )

    @staticmethod
    def insert_idempotency_in_tx(cur: sqlite3.Cursor, rec: IdempotencyRecord) -> None:
        cur.execute(
            "INSERT INTO idempotency (caller_id, key, path, body_hash, status_code, response_json) VALUES (?, ?, ?, ?, ?, ?)",
            (
                rec.caller_id,
                rec.key,
                rec.path,
                rec.body_hash,
                rec.status_code,
                rec.response_json,
            ),
        )

    @staticmethod
    def set_highest_day_in_tx(cur: sqlite3.Cursor, day: int) -> None:
        cur.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
            (str(day),),
        )

    @staticmethod
    def upsert_config_history_in_tx(
        cur: sqlite3.Cursor, deployment_id: str, snap: ConfigSnapshot
    ) -> None:
        cur.execute(
            "INSERT OR REPLACE INTO deployment_config_history (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
            (deployment_id, str(snap.day), snap.criticality, json.dumps(list(snap.windows))),
        )

    @staticmethod
    def upsert_scan_history_in_tx(
        cur: sqlite3.Cursor, deployment_id: str, snap: ScanSnapshot
    ) -> None:
        cur.execute(
            "INSERT OR REPLACE INTO deployment_scan_history (deployment_id, effective_day, last_scan_day, packages_json) VALUES (?, ?, ?, ?)",
            (
                deployment_id,
                str(snap.effective_day),
                str(snap.last_scan_day) if snap.last_scan_day is not None else None,
                _serialize_packages(snap.packages),
            ),
        )

    @staticmethod
    def serialize_requires(requires: tuple[Requirement, ...]) -> str:
        return _serialize_requires(requires)
