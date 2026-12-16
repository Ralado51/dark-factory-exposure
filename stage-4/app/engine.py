from __future__ import annotations

from bisect import bisect_left, bisect_right
import hashlib
import json
from typing import Any, Optional

from .models import (
    ECOSYSTEMS,
    Acceptance,
    Advisory,
    AdvisoryRevision,
    Caller,
    ConfigSnapshot,
    Deployment,
    ExposureInterval,
    Freeze,
    IdempotencyRecord,
    PackageKey,
    Plan,
    Release,
    Requirement,
    ScanEvent,
    ScanSnapshot,
    VersionKey,
    VersionRange,
    sla_days,
)
from .planner import plan_optimized_s4
from .storage import Storage
from .validation import (
    ValidationError,
    canonical_body_hash,
    parse_json_object,
    require_exact_keys,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
    validate_as_of,
    validate_change_body,
    validate_criticality,
    validate_day,
    validate_ecosystem,
    validate_exploited_body,
    validate_exposures_after,
    validate_exposures_limit,
    validate_freeze_body,
    validate_id,
    validate_int,
    validate_known,
    validate_nonempty_str,
    validate_package_name,
    validate_plan_body,
    validate_range,
    validate_release_body,
    validate_requires,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_version,
    validate_windows,
    validate_withdrawal_body,
    validate_yank_body,
)
from .versions import parse_version

EXPORT_FORMAT_V1 = "exposure-stage1-export-v1"
EXPORT_FORMAT_V2 = "exposure-stage2-export-v1"
EXPORT_FORMAT_V3 = "exposure-stage3-export-v1"
EXPORT_FORMAT_V4 = "exposure-stage4-export-v1"


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _error_response(status: int, code: str, message: str) -> tuple[int, str]:
    return status, _json_dumps({"error": {"code": code, "message": message}})


def _export_checksum(fmt: str, data: dict[str, Any]) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload = f"{fmt}:{canonical}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _caller_from_id(caller_id: str) -> Caller:
    if caller_id in ("feed", "scanner", "ops"):
        return Caller(caller_id=caller_id, role=caller_id, team_id=None)
    if caller_id.startswith("team:"):
        return Caller(caller_id=caller_id, role="team", team_id=caller_id[5:])
    raise ValueError(f"invalid caller_id: {caller_id}")


def _build_eco_dep_graph(
    dep_packages: dict[PackageKey, str],
    ecosystem: str,
    releases: dict[PackageKey, dict[VersionKey, Release]],
    vk_cache: dict[tuple[str, str], VersionKey],
) -> tuple[dict[str, list[str]], set[str]]:
    """Return (rev_adj, top_level) for all packages of `ecosystem` run by the deployment."""
    eco_pkgs: set[str] = {pkg for (eco, pkg) in dep_packages.keys() if eco == ecosystem}
    rev_adj: dict[str, list[str]] = {pkg: [] for pkg in eco_pkgs}
    in_deg: dict[str, int] = {pkg: 0 for pkg in eco_pkgs}

    for pkg in eco_pkgs:
        ver_str = dep_packages[(ecosystem, pkg)]
        ck = (ecosystem, ver_str)
        vk = vk_cache.get(ck)
        if vk is None:
            vk = parse_version(ecosystem, ver_str)
            vk_cache[ck] = vk
        rel = releases[(ecosystem, pkg)][vk]
        for req in rel.requires:
            target = req.package
            if target in eco_pkgs:
                rev_adj[target].append(pkg)
                in_deg[target] += 1

    top_level = {pkg for pkg, deg in in_deg.items() if deg == 0}
    return rev_adj, top_level


def _compute_via_from_graph(
    target_pkg: str,
    rev_adj: dict[str, list[str]],
    top_level: set[str],
) -> list[str]:
    visited: set[str] = {target_pkg}
    stack: list[str] = [target_pkg]
    roots: list[str] = []
    while stack:
        cur = stack.pop()
        if cur in top_level:
            roots.append(cur)
        for parent in rev_adj.get(cur, ()):
            if parent not in visited:
                visited.add(parent)
                stack.append(parent)
    roots.sort()
    return roots


class ExposureEngine:
    def __init__(self, storage: Storage):
        self.storage = storage
        self.highest_day: int = 0
        self.min_as_of: int = 0
        self.min_known: int = 0
        self.min_scan_day: int = 0
        self.import_day: Optional[int] = None
        self.next_seq: int = 1
        self.day_advances: list[tuple[int, int]] = []
        self.day_advance_days: list[int] = []

        self.teams: set[str] = set()
        self.deployments: dict[str, Deployment] = {}
        self.dep_config_history: dict[str, list[ConfigSnapshot]] = {}
        self.dep_config_days: dict[str, list[int]] = {}

        # Post-reset/import scan events per deployment (sorted by (day, seq))
        self.dep_scans: dict[str, list[ScanEvent]] = {}
        self.dep_scan_days: dict[str, list[int]] = {}
        self.dep_late_scans: dict[str, list[tuple[int, int]]] = {}

        # Imported pre-import baseline state (empty unless imported from stage 1/2/3)
        self.base_scan_history: dict[str, list[ScanSnapshot]] = {}
        self.base_scan_days: dict[str, list[int]] = {}
        self.base_open_exposures: dict[str, dict[str, int]] = {}
        self.base_closed_exposures: dict[str, list[ExposureInterval]] = {}

        self.active_tokens: dict[str, str] = {}     # token -> caller_id
        self.caller_to_token: dict[str, str] = {}   # caller_id -> token
        self.used_tokens: set[str] = set()
        self.releases: dict[PackageKey, dict[VersionKey, Release]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[PackageKey, list[str]] = {}

        # Live exposure state (current knowledge)
        self.dep_intervals: dict[str, list[ExposureInterval]] = {}
        self.exposures: dict[tuple[str, str], ExposureInterval] = {}
        self.exposures_by_dep: dict[str, set[str]] = {}

        self.acceptances: list[Acceptance] = []
        self.acceptances_by_pair: dict[tuple[str, str], list[Acceptance]] = {}
        self.freezes: list[Freeze] = []
        self.freezes_by_dep: dict[str, list[Freeze]] = {}
        self.plans: dict[int, Plan] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}

        self.sorted_dep_ids: list[str] = []
        self.sorted_dep_ids_by_team: dict[str, list[str]] = {}

        self._vk_cache: dict[tuple[str, str], VersionKey] = {}
        self._summary_cache: dict[tuple[int, Optional[int]], str] = {}
        self._exposures_cache: dict[tuple[Any, ...], str] = {}
        self._via_cache: dict[tuple[str, int, Optional[int], str], dict[str, list[str]]] = {}
        self._sorted_exp_aids_by_dep: dict[str, list[str]] = {}
        self._known_dep_intervals_cache: dict[tuple[str, int], list[ExposureInterval]] = {}
        self._load_from_storage()

    def _parse_vk(self, eco: str, ver_str: str) -> VersionKey:
        ck = (eco, ver_str)
        vk = self._vk_cache.get(ck)
        if vk is None:
            vk = parse_version(eco, ver_str)
            if len(self._vk_cache) > 16384:
                self._vk_cache.clear()
            self._vk_cache[ck] = vk
        return vk

    def _invalidate_read_caches(self) -> None:
        self._summary_cache.clear()
        self._exposures_cache.clear()
        self._via_cache.clear()
        self._sorted_exp_aids_by_dep.clear()
        self._known_dep_intervals_cache.clear()

    def _load_from_storage(self) -> None:
        state = self.storage.load_all()
        self._install_memory_state(
            highest_day=state["highest_day"],
            min_as_of=state["min_as_of"],
            min_known=state["min_known"],
            min_scan_day=state["min_scan_day"],
            import_day=state["import_day"],
            next_seq=state["next_seq"],
            day_advances=state["day_advances"],
            teams=state["teams"],
            deployments=state["deployments"],
            dep_config_history=state["dep_config_history"],
            dep_scans=state["dep_scans"],
            base_scan_history=state["base_scan_history"],
            base_open_exposures=state["base_open_exposures"],
            base_closed_exposures=state["base_closed_exposures"],
            active_tokens=state["active_tokens"],
            used_tokens=state["used_tokens"],
            releases=state["releases"],
            advisories=state["advisories"],
            acceptances=state["acceptances"],
            freezes=state["freezes"],
            plans=state["plans"],
            idempotency=state["idempotency"],
        )

    def _install_memory_state(
        self,
        *,
        highest_day: int,
        min_as_of: int,
        min_known: int,
        min_scan_day: int,
        import_day: Optional[int],
        next_seq: int,
        day_advances: list[tuple[int, int]],
        teams: set[str],
        deployments: dict[str, Deployment],
        dep_config_history: dict[str, list[ConfigSnapshot]],
        dep_scans: dict[str, list[ScanEvent]],
        base_scan_history: dict[str, list[ScanSnapshot]],
        base_open_exposures: dict[str, dict[str, int]],
        base_closed_exposures: dict[str, list[ExposureInterval]],
        active_tokens: dict[str, str],
        used_tokens: set[str],
        releases: dict[PackageKey, dict[VersionKey, Release]],
        advisories: dict[str, Advisory],
        acceptances: list[Acceptance],
        freezes: list[Freeze],
        plans: dict[int, Plan],
        idempotency: dict[tuple[str, str], IdempotencyRecord],
    ) -> None:
        self.highest_day = highest_day
        self.min_as_of = min_as_of
        self.min_known = min_known
        self.min_scan_day = min_scan_day
        self.import_day = import_day
        self.next_seq = next_seq
        self.day_advances = sorted(day_advances, key=lambda x: x[0])
        self.day_advance_days = [d for d, _ in self.day_advances]

        self.teams = teams
        self.deployments = deployments
        self.dep_config_history = {}
        self.dep_config_days = {}
        for did in deployments.keys():
            snaps = sorted(dep_config_history.get(did, []), key=lambda s: (s.day, s.seq))
            self.dep_config_history[did] = snaps
            self.dep_config_days[did] = [s.day for s in snaps]

        self.dep_scans = {}
        self.dep_scan_days = {}
        self.dep_late_scans = {}
        for did in deployments.keys():
            evs = sorted(dep_scans.get(did, []), key=lambda e: (e.day, e.seq))
            self.dep_scans[did] = evs
            self.dep_scan_days[did] = [e.day for e in evs]
            late_list = [(e.day, e.seq) for e in evs if e.is_late]
            if late_list:
                self.dep_late_scans[did] = late_list

        self.base_scan_history = {}
        self.base_scan_days = {}
        for did in deployments.keys():
            bsnaps = sorted(base_scan_history.get(did, []), key=lambda s: s.effective_day)
            self.base_scan_history[did] = bsnaps
            self.base_scan_days[did] = [s.effective_day for s in bsnaps]

        self.base_open_exposures = {
            did: dict(base_open_exposures.get(did, {})) for did in deployments.keys()
        }
        self.base_closed_exposures = {
            did: list(base_closed_exposures.get(did, [])) for did in deployments.keys()
        }

        self.active_tokens = active_tokens
        self.caller_to_token = {cid: tok for tok, cid in active_tokens.items()}
        self.used_tokens = used_tokens
        self.releases = releases
        self.advisories = advisories
        self.advisories_by_pkg = {}
        for aid, adv in advisories.items():
            self.advisories_by_pkg.setdefault(adv.pkg_key, []).append(aid)

        self.acceptances = list(acceptances)
        self.acceptances_by_pair = {}
        for acc in self.acceptances:
            self.acceptances_by_pair.setdefault(
                (acc.deployment_id, acc.advisory_id), []
            ).append(acc)

        self.freezes = freezes
        self.freezes_by_dep = {}
        for f in freezes:
            self.freezes_by_dep.setdefault(f.deployment_id, []).append(f)

        self.plans = plans
        self.idempotency = idempotency
        self.sorted_dep_ids = sorted(deployments.keys())
        by_team: dict[str, list[str]] = {}
        for did in self.sorted_dep_ids:
            by_team.setdefault(deployments[did].team_id, []).append(did)
        self.sorted_dep_ids_by_team = by_team

        # Reconstruct live current packages, last_scan_day, and exposure intervals for every deployment
        self.dep_intervals = {}
        self.exposures = {}
        self.exposures_by_dep = {did: set() for did in deployments.keys()}
        for did, dep in deployments.items():
            if self.dep_scans[did]:
                latest_ev = self.dep_scans[did][-1]
                dep.packages = dict(latest_ev.packages)
                dep.last_scan_day = latest_ev.day
            elif self.base_scan_history[did]:
                latest_base = self.base_scan_history[did][-1]
                dep.packages = dict(latest_base.packages)
                dep.last_scan_day = latest_base.last_scan_day
            else:
                dep.packages = {}
                dep.last_scan_day = None
            self._rebuild_dep_live(did)

        self._invalidate_read_caches()

    # --- Moment replay & live interval maintenance ---

    def _replay_deployment(
        self, dep_id: str, cutoff_seq: Optional[int] = None
    ) -> tuple[list[ExposureInterval], dict[str, ExposureInterval], dict[PackageKey, str]]:
        """Compute all exposure intervals, currently held exposures, and running packages for dep_id."""
        if self.import_day is not None:
            bsnaps = self.base_scan_history[dep_id]
            running: dict[PackageKey, str] = dict(bsnaps[-1].packages) if bsnaps else {}
            made: list[ExposureInterval] = [
                ExposureInterval(dep_id, ce.advisory_id, ce.opened_day, ce.closed_day)
                for ce in self.base_closed_exposures[dep_id]
            ]
            held: dict[str, ExposureInterval] = {}
            for aid, opened_day in self.base_open_exposures[dep_id].items():
                iv = ExposureInterval(dep_id, aid, opened_day, None)
                held[aid] = iv
                made.append(iv)
            ran_pkgs: set[PackageKey] = set(running.keys())
            for aid in held.keys():
                ran_pkgs.add(self.advisories[aid].pkg_key)
        else:
            running = {}
            made = []
            held = {}
            ran_pkgs = set()

        moments: list[tuple[int, int, int, Any]] = []
        for ev in self.dep_scans[dep_id]:
            if cutoff_seq is not None and ev.seq > cutoff_seq:
                continue
            moments.append((ev.day, ev.seq, 0, ev.packages))
            if ev.packages:
                ran_pkgs.update(ev.packages.keys())

        advisories = self.advisories
        adv_by_pkg = self.advisories_by_pkg
        for pkey in ran_pkgs:
            aids = adv_by_pkg.get(pkey)
            if not aids:
                continue
            for aid in aids:
                adv = advisories[aid]
                for rev in adv.revisions:
                    if rev.seq == 0:
                        continue
                    if cutoff_seq is not None and rev.seq > cutoff_seq:
                        continue
                    moments.append((rev.day, rev.seq, 1, aid))
                if adv.withdrawn_day is not None:
                    wseq = adv.withdrawn_seq if adv.withdrawn_seq is not None else 0
                    if wseq > 0 and (cutoff_seq is None or wseq <= cutoff_seq):
                        moments.append((adv.withdrawn_day, wseq, 1, aid))

        moments.sort(key=lambda m: (m[0], m[1]))

        for m_day, m_seq, kind, payload in moments:
            if kind == 0:
                running = payload
                check_aids: set[str] = set(held.keys())
                for pkey in running.keys():
                    aids = adv_by_pkg.get(pkey)
                    if aids:
                        check_aids.update(aids)
                for aid in check_aids:
                    adv = advisories[aid]
                    ver_str = running.get(adv.pkg_key)
                    if ver_str is not None:
                        rev = adv.revision_at(m_day, m_seq, cutoff_seq)
                        is_exp = rev is not None and rev.matches(self._parse_vk(adv.ecosystem, ver_str))
                    else:
                        is_exp = False
                    cur_iv = held.get(aid)
                    if not is_exp:
                        if cur_iv is not None:
                            cur_iv.closed_day = m_day
                            del held[aid]
                    elif cur_iv is None:
                        iv = ExposureInterval(dep_id, aid, m_day, None)
                        held[aid] = iv
                        made.append(iv)
            else:
                aid = payload
                if not running and aid not in held:
                    continue
                adv = advisories[aid]
                ver_str = running.get(adv.pkg_key)
                if ver_str is not None:
                    rev = adv.revision_at(m_day, m_seq, cutoff_seq)
                    is_exp = rev is not None and rev.matches(self._parse_vk(adv.ecosystem, ver_str))
                else:
                    is_exp = False
                cur_iv = held.get(aid)
                if not is_exp:
                    if cur_iv is not None:
                        cur_iv.closed_day = m_day
                        del held[aid]
                elif cur_iv is None:
                    iv = ExposureInterval(dep_id, aid, m_day, None)
                    held[aid] = iv
                    made.append(iv)

        return made, held, running

    def _rebuild_dep_live(self, dep_id: str) -> None:
        made, held, _ = self._replay_deployment(dep_id, cutoff_seq=None)
        old_aids = self.exposures_by_dep.get(dep_id, set())
        for aid in old_aids:
            self.exposures.pop((dep_id, aid), None)
        self.dep_intervals[dep_id] = made
        new_set: set[str] = set()
        for aid, iv in held.items():
            self.exposures[(dep_id, aid)] = iv
            new_set.add(aid)
        self.exposures_by_dep[dep_id] = new_set

    def _advance_dep_live_scan(
        self, dep_id: str, day: int, parsed_pkgs: dict[PackageKey, tuple[str, VersionKey]]
    ) -> None:
        """Incremental live exposure update for a non-late scan at (day, req_seq) >= all prior moments."""
        existing_aids = self.exposures_by_dep.setdefault(dep_id, set())
        should_be_open: set[str] = set()
        advisories = self.advisories
        adv_by_pkg = self.advisories_by_pkg
        for pkey, (_, ver_key) in parsed_pkgs.items():
            aids = adv_by_pkg.get(pkey)
            if not aids:
                continue
            for aid in aids:
                if advisories[aid].matches(ver_key):
                    should_be_open.add(aid)

        to_close = existing_aids - should_be_open
        to_open = should_be_open - existing_aids
        dep_ivs = self.dep_intervals.setdefault(dep_id, [])

        for aid in to_close:
            iv = self.exposures.pop((dep_id, aid))
            iv.closed_day = day
            existing_aids.discard(aid)

        for aid in to_open:
            iv = ExposureInterval(dep_id, aid, day, None)
            dep_ivs.append(iv)
            self.exposures[(dep_id, aid)] = iv
            existing_aids.add(aid)

    def _advance_live_for_advisory(self, adv: Advisory, day: int) -> None:
        """Incremental live exposure update after publishing, amending, or withdrawing `adv` on `day`."""
        aid = adv.advisory_id
        pkey = adv.pkg_key
        eco = adv.ecosystem
        for dep_id, dep in self.deployments.items():
            ver_str = dep.packages.get(pkey)
            is_exp = (
                ver_str is not None
                and adv.withdrawn_day is None
                and adv.matches(self._parse_vk(eco, ver_str))
            )
            cur_iv = self.exposures.get((dep_id, aid))
            if not is_exp:
                if cur_iv is not None:
                    cur_iv.closed_day = day
                    del self.exposures[(dep_id, aid)]
                    self.exposures_by_dep[dep_id].discard(aid)
            elif cur_iv is None:
                iv = ExposureInterval(dep_id, aid, day, None)
                self.dep_intervals.setdefault(dep_id, []).append(iv)
                self.exposures[(dep_id, aid)] = iv
                self.exposures_by_dep.setdefault(dep_id, set()).add(aid)

    # --- Historical & `known` lookup helpers ---

    def _cutoff_seq_for_known(self, known: int) -> Optional[int]:
        idx = bisect_right(self.day_advance_days, known)
        if idx < len(self.day_advances):
            return self.day_advances[idx][1] - 1
        return None

    def _config_at(
        self, dep_id: str, day: int, cutoff_seq: Optional[int] = None
    ) -> ConfigSnapshot:
        days = self.dep_config_days[dep_id]
        hist = self.dep_config_history[dep_id]
        idx = bisect_right(days, day) - 1
        if cutoff_seq is not None:
            while idx >= 0 and hist[idx].seq > cutoff_seq:
                idx -= 1
        if idx < 0:
            idx = 0
        return hist[idx]

    def _scan_at(
        self, dep_id: str, day: int, cutoff_seq: Optional[int] = None
    ) -> tuple[dict[PackageKey, str], Optional[int]]:
        days = self.dep_scan_days[dep_id]
        if days:
            scans = self.dep_scans[dep_id]
            idx = bisect_right(days, day) - 1
            if cutoff_seq is not None:
                while idx >= 0 and scans[idx].seq > cutoff_seq:
                    idx -= 1
            if idx >= 0:
                ev = scans[idx]
                return ev.packages, ev.day

        base = self.base_scan_history[dep_id]
        if base:
            bidx = bisect_right(self.base_scan_days[dep_id], day) - 1
            if bidx < 0:
                bidx = 0
            snap = base[bidx]
            return snap.packages, snap.last_scan_day

        return {}, None

    def _dep_intervals_at(
        self, dep_id: str, query_day: int, cutoff_seq: Optional[int]
    ) -> list[ExposureInterval]:
        if cutoff_seq is None:
            return self.dep_intervals[dep_id]
        late_list = self.dep_late_scans.get(dep_id)
        if not late_list:
            return self.dep_intervals[dep_id]
        affected = False
        for s_day, s_seq in late_list:
            if s_day <= query_day and s_seq > cutoff_seq:
                affected = True
                break
        if not affected:
            return self.dep_intervals[dep_id]
        ck = (dep_id, cutoff_seq)
        cached = self._known_dep_intervals_cache.get(ck)
        if cached is None:
            made, _, _ = self._replay_deployment(dep_id, cutoff_seq=cutoff_seq)
            cached = made
            if len(self._known_dep_intervals_cache) >= 2048:
                self._known_dep_intervals_cache.clear()
            self._known_dep_intervals_cache[ck] = cached
        return cached

    def _accepted_until_on(
        self,
        dep_id: str,
        adv_id: str,
        day: int,
        cutoff_seq: Optional[int] = None,
    ) -> Optional[int]:
        accs = self.acceptances_by_pair.get((dep_id, adv_id))
        if not accs:
            return None
        best: Optional[int] = None
        for a in accs:
            if cutoff_seq is not None and a.seq > cutoff_seq:
                continue
            if a.from_day <= day <= a.until_day:
                if best is None or a.until_day > best:
                    best = a.until_day
        return best

    def _record_seq_and_day(self, day: int, req_seq: int) -> None:
        self.next_seq = req_seq + 1
        if day > self.highest_day:
            self.highest_day = day
            self.day_advances.append((day, req_seq))
            self.day_advance_days.append(day)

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
        dep_config_history: dict[str, list[ConfigSnapshot]] = {}
        dep_scans: dict[str, list[ScanEvent]] = {}
        base_scan_history: dict[str, list[ScanSnapshot]] = {}
        base_open_exposures: dict[str, dict[str, int]] = {}
        base_closed_exposures: dict[str, list[ExposureInterval]] = {}

        for d in v["deployments"]:
            did = d["deployment_id"]
            wins = list(d["windows"])
            deployments[did] = Deployment(
                deployment_id=did,
                team_id=d["team_id"],
                criticality=d["criticality"],
                windows=wins,
                windows_set=frozenset(wins),
                packages={},
                last_scan_day=None,
            )
            dep_config_history[did] = [
                ConfigSnapshot(day=0, seq=0, criticality=d["criticality"], windows=tuple(wins))
            ]
            dep_scans[did] = []
            base_scan_history[did] = []
            base_open_exposures[did] = {}
            base_closed_exposures[did] = []

        with self.storage.transaction() as cur:
            self.storage.write_full_state_in_tx(
                cur,
                highest_day=0,
                min_as_of=0,
                min_known=0,
                min_scan_day=0,
                import_day=None,
                next_seq=1,
                day_advances=[],
                teams=teams,
                deployments=deployments,
                dep_config_history=dep_config_history,
                dep_scans=dep_scans,
                base_scan_history=base_scan_history,
                base_open_exposures=base_open_exposures,
                base_closed_exposures=base_closed_exposures,
                active_tokens=active_tokens,
                used_tokens=used_tokens,
                releases={},
                advisories={},
                acceptances=[],
                freezes=[],
                plans={},
                idempotency={},
            )

        self._install_memory_state(
            highest_day=0,
            min_as_of=0,
            min_known=0,
            min_scan_day=0,
            import_day=None,
            next_seq=1,
            day_advances=[],
            teams=teams,
            deployments=deployments,
            dep_config_history=dep_config_history,
            dep_scans=dep_scans,
            base_scan_history=base_scan_history,
            base_open_exposures=base_open_exposures,
            base_closed_exposures=base_closed_exposures,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            releases={},
            advisories={},
            acceptances=[],
            freezes=[],
            plans={},
            idempotency={},
        )
        return 204, ""

    def handle_export(self) -> tuple[int, str]:
        releases_out = []
        for pkey in sorted(self.releases.keys()):
            rels = sorted(self.releases[pkey].values(), key=lambda r: r.version_key)
            for r in rels:
                releases_out.append(
                    {
                        "ecosystem": r.ecosystem,
                        "package": r.package,
                        "version": r.version,
                        "day": r.day,
                        "yanked_day": r.yanked_day,
                        "requires": [req.to_dict() for req in r.requires],
                    }
                )

        cfg_hist_out = {
            did: [
                {
                    "day": snap.day,
                    "seq": snap.seq,
                    "criticality": snap.criticality,
                    "windows": list(snap.windows),
                }
                for snap in self.dep_config_history[did]
            ]
            for did in sorted(self.dep_config_history.keys())
        }

        dep_scans_out = []
        for did in sorted(self.dep_scans.keys()):
            for ev in self.dep_scans[did]:
                dep_scans_out.append(
                    {
                        "seq": ev.seq,
                        "deployment_id": ev.deployment_id,
                        "day": ev.day,
                        "is_late": ev.is_late,
                        "packages": [
                            {"ecosystem": eco, "package": pkg, "version": ev.packages[(eco, pkg)]}
                            for (eco, pkg) in sorted(ev.packages.keys())
                        ],
                    }
                )
        dep_scans_out.sort(key=lambda x: x["seq"])

        base_scan_hist_out = {
            did: [
                {
                    "effective_day": snap.effective_day,
                    "last_scan_day": snap.last_scan_day,
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": snap.packages[(eco, pkg)]}
                        for (eco, pkg) in sorted(snap.packages.keys())
                    ],
                }
                for snap in self.base_scan_history[did]
            ]
            for did in sorted(self.base_scan_history.keys())
        }

        base_open_out = [
            {"deployment_id": did, "advisory_id": aid, "opened_day": opened_day}
            for did in sorted(self.base_open_exposures.keys())
            for aid, opened_day in sorted(self.base_open_exposures[did].items())
        ]

        base_closed_out = [
            {
                "deployment_id": did,
                "advisory_id": ce.advisory_id,
                "opened_day": ce.opened_day,
                "closed_day": ce.closed_day,
            }
            for did in sorted(self.base_closed_exposures.keys())
            for ce in self.base_closed_exposures[did]
            if ce.closed_day is not None
        ]

        advisories_out = [
            {
                "advisory_id": a.advisory_id,
                "ecosystem": a.ecosystem,
                "package": a.package,
                "ranges": [r.to_dict() for r in a.ranges],
                "severity": a.severity,
                "likelihood": a.likelihood,
                "published_day": a.published_day,
                "published_seq": a.published_seq,
                "exploited_day": a.exploited_day,
                "exploited_seq": a.exploited_seq,
                "amended_day": a.amended_day,
                "withdrawn_day": a.withdrawn_day,
                "withdrawn_seq": a.withdrawn_seq,
                "revisions": [rev.to_dict() for rev in a.revisions],
            }
            for a in sorted(self.advisories.values(), key=lambda x: x.advisory_id)
        ]

        data = {
            "highest_day": self.highest_day,
            "min_as_of": self.min_as_of,
            "min_known": self.min_known,
            "min_scan_day": self.min_scan_day,
            "import_day": self.import_day,
            "next_seq": self.next_seq,
            "day_advances": [[d, s] for d, s in self.day_advances],
            "teams": sorted(self.teams),
            "deployments": [
                {
                    "deployment_id": d.deployment_id,
                    "team_id": d.team_id,
                    "criticality": d.criticality,
                    "windows": list(d.windows),
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": d.packages[(eco, pkg)]}
                        for (eco, pkg) in sorted(d.packages.keys())
                    ],
                    "last_scan_day": d.last_scan_day,
                }
                for d in sorted(self.deployments.values(), key=lambda x: x.deployment_id)
            ],
            "dep_config_history": cfg_hist_out,
            "dep_scans": dep_scans_out,
            "base_scan_history": base_scan_hist_out,
            "base_open_exposures": base_open_out,
            "base_closed_exposures": base_closed_out,
            "active_tokens": dict(sorted(self.active_tokens.items())),
            "used_tokens": sorted(self.used_tokens),
            "releases": releases_out,
            "advisories": advisories_out,
            "acceptances": [
                {
                    "deployment_id": a.deployment_id,
                    "advisory_id": a.advisory_id,
                    "from": a.from_day,
                    "until": a.until_day,
                    "seq": a.seq,
                }
                for a in self.acceptances
            ],
            "freezes": [f.to_dict() for f in self.freezes],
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
            "format": EXPORT_FORMAT_V4,
            "data": data,
            "checksum": _export_checksum(EXPORT_FORMAT_V4, data),
        }
        return 200, _json_dumps(doc)

    def handle_import(self, raw_body: bytes) -> tuple[int, str]:
        try:
            doc = parse_json_object(raw_body)
            require_exact_keys(doc, {"format", "data", "checksum"})
            fmt = doc["format"]
            if fmt not in (
                EXPORT_FORMAT_V1,
                EXPORT_FORMAT_V2,
                EXPORT_FORMAT_V3,
                EXPORT_FORMAT_V4,
            ):
                raise ValidationError("unsupported export format")
            is_v1 = fmt == EXPORT_FORMAT_V1
            is_v2 = fmt == EXPORT_FORMAT_V2
            is_v3 = fmt == EXPORT_FORMAT_V3
            is_v4 = fmt == EXPORT_FORMAT_V4
            data = doc["data"]
            if type(data) is not dict:
                raise ValidationError("export data must be an object")
            checksum = doc["checksum"]
            if type(checksum) is not str or checksum != _export_checksum(fmt, data):
                raise ValidationError("invalid export checksum")

            if is_v4:
                expected_data_keys = {
                    "highest_day",
                    "min_as_of",
                    "min_known",
                    "min_scan_day",
                    "import_day",
                    "next_seq",
                    "day_advances",
                    "teams",
                    "deployments",
                    "dep_config_history",
                    "dep_scans",
                    "base_scan_history",
                    "base_open_exposures",
                    "base_closed_exposures",
                    "active_tokens",
                    "used_tokens",
                    "releases",
                    "advisories",
                    "acceptances",
                    "freezes",
                    "plans",
                    "idempotency",
                }
            else:
                expected_data_keys = {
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
                }
                if is_v2 or is_v3:
                    expected_data_keys.add("freezes")
                if is_v3:
                    expected_data_keys.update(
                        {
                            "min_as_of",
                            "dep_config_history",
                            "dep_scan_history",
                            "closed_exposures",
                        }
                    )
            require_exact_keys(data, expected_data_keys)

            highest_day = validate_day(data["highest_day"], "highest_day")
            if is_v4:
                min_as_of = validate_day(data["min_as_of"], "min_as_of")
                min_known = validate_day(data["min_known"], "min_known")
                min_scan_day = validate_day(data["min_scan_day"], "min_scan_day")
                raw_imp = data["import_day"]
                if raw_imp is not None:
                    import_day: Optional[int] = validate_day(raw_imp, "import_day")
                else:
                    import_day = None
                next_seq = validate_int(data["next_seq"], "next_seq", min_val=1)
                if min_as_of > highest_day or min_known > highest_day or min_scan_day > highest_day:
                    raise ValidationError("bounds cannot exceed highest_day")
                raw_advances = data["day_advances"]
                if type(raw_advances) is not list:
                    raise ValidationError("day_advances must be a list")
                day_advances: list[tuple[int, int]] = []
                prev_ad = -1
                prev_as = 0
                for pair in raw_advances:
                    if type(pair) is not list or len(pair) != 2:
                        raise ValidationError("invalid day_advances entry")
                    ad = validate_day(pair[0], "day_advances.day")
                    aseq = validate_int(pair[1], "day_advances.seq", min_val=1)
                    if ad <= prev_ad or aseq <= prev_as or ad > highest_day or aseq >= next_seq:
                        raise ValidationError("invalid day_advances ordering")
                    prev_ad = ad
                    prev_as = aseq
                    day_advances.append((ad, aseq))
            elif is_v3:
                min_as_of = validate_day(data["min_as_of"], "min_as_of")
                if min_as_of > highest_day:
                    raise ValidationError("min_as_of cannot exceed highest_day")
                min_known = highest_day
                min_scan_day = highest_day
                import_day = highest_day
                next_seq = 1
                day_advances = []
            else:
                min_as_of = highest_day
                min_known = highest_day
                min_scan_day = highest_day
                import_day = highest_day
                next_seq = 1
                day_advances = []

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
            releases: dict[PackageKey, dict[VersionKey, Release]] = {}
            for r in raw_releases:
                if type(r) is not dict:
                    raise ValidationError("release must be an object")
                if is_v1:
                    require_exact_keys(r, {"package", "version", "day"})
                    eco = "plain"
                    yanked_day = None
                    reqs: tuple[Requirement, ...] = ()
                elif is_v2:
                    require_exact_keys(
                        r, {"ecosystem", "package", "version", "day", "yanked_day"}
                    )
                    eco = validate_ecosystem(r["ecosystem"])
                    yanked_day = r["yanked_day"]
                    if yanked_day is not None:
                        yanked_day = validate_day(yanked_day, "yanked_day")
                    reqs = ()
                else:
                    require_exact_keys(
                        r,
                        {"ecosystem", "package", "version", "day", "yanked_day", "requires"},
                    )
                    eco = validate_ecosystem(r["ecosystem"])
                    yanked_day = r["yanked_day"]
                    if yanked_day is not None:
                        yanked_day = validate_day(yanked_day, "yanked_day")
                    reqs = validate_requires(
                        r["requires"], eco, validate_package_name(r["package"])
                    )
                pkg = validate_package_name(r["package"])
                ver_str, ver_key = validate_version(r["version"], eco)
                d = validate_day(r["day"])
                pkey = (eco, pkg)
                if ver_key in releases.get(pkey, {}):
                    raise ValidationError("duplicate release in export")
                releases.setdefault(pkey, {})[ver_key] = Release.create(
                    ecosystem=eco,
                    package=pkg,
                    version=ver_str,
                    day=d,
                    yanked_day=yanked_day,
                    requires=reqs,
                    version_key=ver_key,
                )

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
                pkgs: dict[PackageKey, str] = {}
                for p in raw_pkgs:
                    if type(p) is not dict:
                        raise ValidationError("package entry must be an object")
                    if is_v1:
                        require_exact_keys(p, {"package", "version"})
                        eco = "plain"
                    else:
                        require_exact_keys(p, {"ecosystem", "package", "version"})
                        eco = validate_ecosystem(p["ecosystem"])
                    pkg = validate_package_name(p["package"])
                    ver_str, ver_key = validate_version(p["version"], eco)
                    pkey = (eco, pkg)
                    if pkey in pkgs or ver_key not in releases.get(pkey, {}):
                        raise ValidationError("invalid deployment package in export")
                    pkgs[pkey] = ver_str
                deployments[did] = Deployment(
                    deployment_id=did,
                    team_id=tid,
                    criticality=crit,
                    windows=wins,
                    windows_set=frozenset(wins),
                    packages=pkgs,
                    last_scan_day=last_scan,
                )

            dep_config_history: dict[str, list[ConfigSnapshot]] = {}
            dep_scans: dict[str, list[ScanEvent]] = {did: [] for did in deployments.keys()}
            base_scan_history: dict[str, list[ScanSnapshot]] = {
                did: [] for did in deployments.keys()
            }
            base_open_exposures: dict[str, dict[str, int]] = {
                did: {} for did in deployments.keys()
            }
            base_closed_exposures: dict[str, list[ExposureInterval]] = {
                did: [] for did in deployments.keys()
            }

            if is_v4:
                raw_cfg_hist = data["dep_config_history"]
                if type(raw_cfg_hist) is not dict or set(raw_cfg_hist.keys()) != set(
                    deployments.keys()
                ):
                    raise ValidationError("invalid dep_config_history in export")
                for did, raw_snaps in raw_cfg_hist.items():
                    if type(raw_snaps) is not list or len(raw_snaps) == 0:
                        raise ValidationError("dep_config_history entry must be a non-empty list")
                    snaps: list[ConfigSnapshot] = []
                    for s in raw_snaps:
                        if type(s) is not dict:
                            raise ValidationError("config snapshot must be an object")
                        require_exact_keys(s, {"day", "seq", "criticality", "windows"})
                        sd = validate_day(s["day"], "day")
                        sseq = validate_int(s["seq"], "seq", min_val=0)
                        sc = validate_criticality(s["criticality"])
                        sw = validate_windows(s["windows"])
                        snaps.append(
                            ConfigSnapshot(day=sd, seq=sseq, criticality=sc, windows=tuple(sw))
                        )
                    snaps.sort(key=lambda x: (x.day, x.seq))
                    dep_config_history[did] = snaps

                raw_scans = data["dep_scans"]
                if type(raw_scans) is not list:
                    raise ValidationError("dep_scans must be a list")
                seen_scan_seqs: set[int] = set()
                for sc_raw in raw_scans:
                    if type(sc_raw) is not dict:
                        raise ValidationError("scan event must be an object")
                    require_exact_keys(sc_raw, {"seq", "deployment_id", "day", "is_late", "packages"})
                    sseq = validate_int(sc_raw["seq"], "seq", min_val=1)
                    if sseq in seen_scan_seqs or sseq >= next_seq:
                        raise ValidationError("invalid scan seq in export")
                    seen_scan_seqs.add(sseq)
                    did = validate_id(sc_raw["deployment_id"], "deployment_id")
                    if did not in deployments:
                        raise ValidationError("scan references unknown deployment")
                    sd = validate_day(sc_raw["day"], "day")
                    if type(sc_raw["is_late"]) is not bool:
                        raise ValidationError("is_late must be a boolean")
                    raw_spkgs = sc_raw["packages"]
                    if type(raw_spkgs) is not list:
                        raise ValidationError("scan packages must be a list")
                    spkgs: dict[PackageKey, str] = {}
                    for p in raw_spkgs:
                        if type(p) is not dict:
                            raise ValidationError("scan package must be an object")
                        require_exact_keys(p, {"ecosystem", "package", "version"})
                        eco = validate_ecosystem(p["ecosystem"])
                        pkg = validate_package_name(p["package"])
                        ver_str, ver_key = validate_version(p["version"], eco)
                        pkey = (eco, pkg)
                        if pkey in spkgs or ver_key not in releases.get(pkey, {}):
                            raise ValidationError("invalid scan package in export")
                        spkgs[pkey] = ver_str
                    dep_scans[did].append(
                        ScanEvent(
                            deployment_id=did,
                            day=sd,
                            seq=sseq,
                            packages=spkgs,
                            is_late=sc_raw["is_late"],
                        )
                    )

                raw_base_scan = data["base_scan_history"]
                if type(raw_base_scan) is not dict or set(raw_base_scan.keys()) != set(
                    deployments.keys()
                ):
                    raise ValidationError("invalid base_scan_history in export")
                for did, raw_snaps in raw_base_scan.items():
                    if type(raw_snaps) is not list:
                        raise ValidationError("base_scan_history entry must be a list")
                    snaps_s: list[ScanSnapshot] = []
                    prev_day = -1
                    for s in raw_snaps:
                        if type(s) is not dict:
                            raise ValidationError("base scan snapshot must be an object")
                        require_exact_keys(s, {"effective_day", "last_scan_day", "packages"})
                        ed = validate_day(s["effective_day"], "effective_day")
                        if ed <= prev_day:
                            raise ValidationError("invalid base scan snapshot day order")
                        prev_day = ed
                        lsd = s["last_scan_day"]
                        if lsd is not None:
                            lsd = validate_day(lsd, "last_scan_day")
                        raw_spkgs = s["packages"]
                        if type(raw_spkgs) is not list:
                            raise ValidationError("base scan packages must be a list")
                        spkgs = {}
                        for p in raw_spkgs:
                            if type(p) is not dict:
                                raise ValidationError("base scan package must be an object")
                            require_exact_keys(p, {"ecosystem", "package", "version"})
                            eco = validate_ecosystem(p["ecosystem"])
                            pkg = validate_package_name(p["package"])
                            ver_str, ver_key = validate_version(p["version"], eco)
                            pkey = (eco, pkg)
                            if pkey in spkgs or ver_key not in releases.get(pkey, {}):
                                raise ValidationError("invalid base scan package in export")
                            spkgs[pkey] = ver_str
                        snaps_s.append(
                            ScanSnapshot(effective_day=ed, last_scan_day=lsd, packages=spkgs)
                        )
                    base_scan_history[did] = snaps_s
            elif is_v3:
                raw_cfg_hist = data["dep_config_history"]
                if type(raw_cfg_hist) is not dict or set(raw_cfg_hist.keys()) != set(
                    deployments.keys()
                ):
                    raise ValidationError("invalid dep_config_history in export")
                for did, raw_snaps in raw_cfg_hist.items():
                    if type(raw_snaps) is not list or len(raw_snaps) == 0:
                        raise ValidationError("dep_config_history entry must be a non-empty list")
                    snaps = []
                    prev_day = -1
                    for s in raw_snaps:
                        if type(s) is not dict:
                            raise ValidationError("config snapshot must be an object")
                        require_exact_keys(s, {"day", "criticality", "windows"})
                        sd = validate_day(s["day"], "day")
                        if sd <= prev_day or sd > highest_day:
                            raise ValidationError("invalid config snapshot day order")
                        prev_day = sd
                        sc = validate_criticality(s["criticality"])
                        sw = validate_windows(s["windows"])
                        snaps.append(
                            ConfigSnapshot(day=sd, seq=0, criticality=sc, windows=tuple(sw))
                        )
                    dep_config_history[did] = snaps

                raw_scan_hist = data["dep_scan_history"]
                if type(raw_scan_hist) is not dict or set(raw_scan_hist.keys()) != set(
                    deployments.keys()
                ):
                    raise ValidationError("invalid dep_scan_history in export")
                for did, raw_snaps in raw_scan_hist.items():
                    if type(raw_snaps) is not list or len(raw_snaps) == 0:
                        raise ValidationError("dep_scan_history entry must be a non-empty list")
                    snaps_s = []
                    prev_day = -1
                    for s in raw_snaps:
                        if type(s) is not dict:
                            raise ValidationError("scan snapshot must be an object")
                        require_exact_keys(s, {"effective_day", "last_scan_day", "packages"})
                        ed = validate_day(s["effective_day"], "effective_day")
                        if ed <= prev_day or ed > highest_day:
                            raise ValidationError("invalid scan snapshot day order")
                        prev_day = ed
                        lsd = s["last_scan_day"]
                        if lsd is not None:
                            lsd = validate_day(lsd, "last_scan_day")
                        raw_spkgs = s["packages"]
                        if type(raw_spkgs) is not list:
                            raise ValidationError("scan snapshot packages must be a list")
                        spkgs = {}
                        for p in raw_spkgs:
                            if type(p) is not dict:
                                raise ValidationError("scan snapshot package must be an object")
                            require_exact_keys(p, {"ecosystem", "package", "version"})
                            eco = validate_ecosystem(p["ecosystem"])
                            pkg = validate_package_name(p["package"])
                            ver_str, ver_key = validate_version(p["version"], eco)
                            pkey = (eco, pkg)
                            if pkey in spkgs or ver_key not in releases.get(pkey, {}):
                                raise ValidationError("invalid scan snapshot package in export")
                            spkgs[pkey] = ver_str
                        snaps_s.append(
                            ScanSnapshot(effective_day=ed, last_scan_day=lsd, packages=spkgs)
                        )
                    base_scan_history[did] = snaps_s
            else:
                for did, dep in deployments.items():
                    dep_config_history[did] = [
                        ConfigSnapshot(
                            day=highest_day,
                            seq=0,
                            criticality=dep.criticality,
                            windows=tuple(dep.windows),
                        )
                    ]
                    base_scan_history[did] = [
                        ScanSnapshot(
                            effective_day=highest_day,
                            last_scan_day=dep.last_scan_day,
                            packages=dict(dep.packages),
                        )
                    ]

            raw_advs = data["advisories"]
            if type(raw_advs) is not list:
                raise ValidationError("advisories must be a list")
            advisories: dict[str, Advisory] = {}
            for a in raw_advs:
                if type(a) is not dict:
                    raise ValidationError("advisory must be an object")
                if is_v1:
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
                    eco = "plain"
                elif is_v2 or is_v3:
                    require_exact_keys(
                        a,
                        {
                            "advisory_id",
                            "ecosystem",
                            "package",
                            "ranges",
                            "severity",
                            "likelihood",
                            "published_day",
                            "exploited_day",
                        },
                    )
                    eco = validate_ecosystem(a["ecosystem"])
                else:
                    require_exact_keys(
                        a,
                        {
                            "advisory_id",
                            "ecosystem",
                            "package",
                            "ranges",
                            "severity",
                            "likelihood",
                            "published_day",
                            "published_seq",
                            "exploited_day",
                            "exploited_seq",
                            "amended_day",
                            "withdrawn_day",
                            "withdrawn_seq",
                            "revisions",
                        },
                    )
                    eco = validate_ecosystem(a["ecosystem"])
                aid = validate_id(a["advisory_id"], "advisory_id")
                if aid in advisories:
                    raise ValidationError("duplicate advisory in export")
                pkg = validate_package_name(a["package"])
                raw_ranges = a["ranges"]
                if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
                    raise ValidationError("invalid ranges in export")
                ranges = [validate_range(r, eco) for r in raw_ranges]
                sev = validate_int(a["severity"], "severity", 0, 100)
                lik = validate_int(a["likelihood"], "likelihood", 0, 1000)
                pub = validate_day(a["published_day"], "published_day")
                exp_day = a["exploited_day"]
                if exp_day is not None:
                    exp_day = validate_day(exp_day, "exploited_day")

                if is_v4:
                    pub_seq = validate_int(a["published_seq"], "published_seq", min_val=0)
                    exp_seq = a["exploited_seq"]
                    if exp_seq is not None:
                        exp_seq = validate_int(exp_seq, "exploited_seq", min_val=0)
                    am_day = a["amended_day"]
                    if am_day is not None:
                        am_day = validate_day(am_day, "amended_day")
                    wd_day = a["withdrawn_day"]
                    if wd_day is not None:
                        wd_day = validate_day(wd_day, "withdrawn_day")
                    wd_seq = a["withdrawn_seq"]
                    if wd_seq is not None:
                        wd_seq = validate_int(wd_seq, "withdrawn_seq", min_val=0)
                    raw_revs = a["revisions"]
                    if type(raw_revs) is not list or len(raw_revs) == 0:
                        raise ValidationError("advisory revisions must be a non-empty list")
                    revs: list[AdvisoryRevision] = []
                    for rr in raw_revs:
                        if type(rr) is not dict:
                            raise ValidationError("revision must be an object")
                        require_exact_keys(rr, {"day", "seq", "ranges", "severity"})
                        rd = validate_day(rr["day"], "revision.day")
                        rseq = validate_int(rr["seq"], "revision.seq", min_val=0)
                        rranges_raw = rr["ranges"]
                        if type(rranges_raw) is not list or not (1 <= len(rranges_raw) <= 10):
                            raise ValidationError("invalid revision ranges")
                        rranges = [validate_range(r, eco) for r in rranges_raw]
                        rsev = validate_int(rr["severity"], "revision.severity", 0, 100)
                        revs.append(
                            AdvisoryRevision(day=rd, seq=rseq, ranges=rranges, severity=rsev)
                        )
                    revs.sort(key=lambda r: (r.day, r.seq))
                else:
                    pub_seq = 0
                    exp_seq = 0 if exp_day is not None else None
                    am_day = None
                    wd_day = None
                    wd_seq = None
                    revs = [AdvisoryRevision(day=pub, seq=0, ranges=list(ranges), severity=sev)]

                advisories[aid] = Advisory(
                    advisory_id=aid,
                    ecosystem=eco,
                    package=pkg,
                    ranges=ranges,
                    severity=sev,
                    likelihood=lik,
                    published_day=pub,
                    published_seq=pub_seq,
                    exploited_day=exp_day,
                    exploited_seq=exp_seq,
                    amended_day=am_day,
                    withdrawn_day=wd_day,
                    withdrawn_seq=wd_seq,
                    revisions=revs,
                )

            if is_v4:
                raw_bo = data["base_open_exposures"]
                if type(raw_bo) is not list:
                    raise ValidationError("base_open_exposures must be a list")
                for bo in raw_bo:
                    if type(bo) is not dict:
                        raise ValidationError("base_open_exposure must be an object")
                    require_exact_keys(bo, {"deployment_id", "advisory_id", "opened_day"})
                    did = validate_id(bo["deployment_id"], "deployment_id")
                    aid = validate_id(bo["advisory_id"], "advisory_id")
                    if did not in deployments or aid not in advisories:
                        raise ValidationError("base_open_exposure references unknown entity")
                    opened = validate_day(bo["opened_day"], "opened_day")
                    base_open_exposures[did][aid] = opened

                raw_bc = data["base_closed_exposures"]
                if type(raw_bc) is not list:
                    raise ValidationError("base_closed_exposures must be a list")
                for bc in raw_bc:
                    if type(bc) is not dict:
                        raise ValidationError("base_closed_exposure must be an object")
                    require_exact_keys(
                        bc, {"deployment_id", "advisory_id", "opened_day", "closed_day"}
                    )
                    did = validate_id(bc["deployment_id"], "deployment_id")
                    aid = validate_id(bc["advisory_id"], "advisory_id")
                    if did not in deployments or aid not in advisories:
                        raise ValidationError("base_closed_exposure references unknown entity")
                    opened = validate_day(bc["opened_day"], "opened_day")
                    closed = validate_day(bc["closed_day"], "closed_day")
                    if closed <= opened:
                        raise ValidationError("invalid closed_day in base_closed_exposures")
                    base_closed_exposures[did].append(
                        ExposureInterval(did, aid, opened, closed)
                    )
            else:
                raw_exps = data["exposures"]
                if type(raw_exps) is not list:
                    raise ValidationError("exposures must be a list")
                for e in raw_exps:
                    if type(e) is not dict:
                        raise ValidationError("exposure must be an object")
                    require_exact_keys(e, {"deployment_id", "advisory_id", "opened_day", "fix_by"})
                    did = validate_id(e["deployment_id"], "deployment_id")
                    aid = validate_id(e["advisory_id"], "advisory_id")
                    if did not in deployments or aid not in advisories:
                        raise ValidationError("exposure references unknown deployment or advisory")
                    opened = validate_day(e["opened_day"], "opened_day")
                    validate_day(e["fix_by"], "fix_by")
                    if aid in base_open_exposures[did]:
                        raise ValidationError("duplicate exposure in export")
                    base_open_exposures[did][aid] = opened

                if is_v3:
                    raw_closed = data["closed_exposures"]
                    if type(raw_closed) is not list:
                        raise ValidationError("closed_exposures must be a list")
                    for c in raw_closed:
                        if type(c) is not dict:
                            raise ValidationError("closed exposure must be an object")
                        require_exact_keys(
                            c,
                            {"deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day"},
                        )
                        did = validate_id(c["deployment_id"], "deployment_id")
                        aid = validate_id(c["advisory_id"], "advisory_id")
                        if did not in deployments or aid not in advisories:
                            raise ValidationError(
                                "closed exposure references unknown deployment or advisory"
                            )
                        opened = validate_day(c["opened_day"], "opened_day")
                        validate_day(c["fix_by"], "fix_by")
                        closed = validate_day(c["closed_day"], "closed_day")
                        if closed <= opened or closed > highest_day:
                            raise ValidationError("invalid closed_day in closed_exposures")
                        base_closed_exposures[did].append(
                            ExposureInterval(did, aid, opened, closed)
                        )

            acceptances: list[Acceptance] = []
            if is_v4:
                raw_accs = data["acceptances"]
                if type(raw_accs) is not list:
                    raise ValidationError("acceptances must be a list")
                for ac in raw_accs:
                    if type(ac) is not dict:
                        raise ValidationError("acceptance must be an object")
                    require_exact_keys(ac, {"deployment_id", "advisory_id", "from", "until", "seq"})
                    did = validate_id(ac["deployment_id"], "deployment_id")
                    aid = validate_id(ac["advisory_id"], "advisory_id")
                    if did not in deployments or aid not in advisories:
                        raise ValidationError("acceptance references unknown entity")
                    fd = validate_day(ac["from"], "from")
                    ud = validate_day(ac["until"], "until")
                    if ud < fd:
                        raise ValidationError("acceptance until must be >= from")
                    aseq = validate_int(ac["seq"], "seq", min_val=1)
                    acceptances.append(
                        Acceptance(
                            deployment_id=did,
                            advisory_id=aid,
                            from_day=fd,
                            until_day=ud,
                            seq=aseq,
                        )
                    )

            freezes: list[Freeze] = []
            if is_v2 or is_v3 or is_v4:
                raw_freezes = data["freezes"]
                if type(raw_freezes) is not list:
                    raise ValidationError("freezes must be a list")
                for f in raw_freezes:
                    if type(f) is not dict:
                        raise ValidationError("freeze must be an object")
                    fv = validate_freeze_body(f)
                    if fv["deployment_id"] not in deployments:
                        raise ValidationError("freeze references unknown deployment")
                    freezes.append(
                        Freeze(
                            deployment_id=fv["deployment_id"],
                            from_day=fv["from"],
                            until_day=fv["until"],
                            day=fv["day"],
                        )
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
                    if is_v1:
                        require_exact_keys(u, {"deployment_id", "package", "version"})
                        eco = "plain"
                    else:
                        require_exact_keys(u, {"deployment_id", "ecosystem", "package", "version"})
                        eco = validate_ecosystem(u["ecosystem"])
                    ver_str, _ = validate_version(u["version"], eco)
                    upgrades.append(
                        {
                            "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                            "ecosystem": eco,
                            "package": validate_package_name(u["package"]),
                            "version": ver_str,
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
                min_as_of=min_as_of,
                min_known=min_known,
                min_scan_day=min_scan_day,
                import_day=import_day,
                next_seq=next_seq,
                day_advances=day_advances,
                teams=teams,
                deployments=deployments,
                dep_config_history=dep_config_history,
                dep_scans=dep_scans,
                base_scan_history=base_scan_history,
                base_open_exposures=base_open_exposures,
                base_closed_exposures=base_closed_exposures,
                active_tokens=active_tokens,
                used_tokens=used_tokens,
                releases=releases,
                advisories=advisories,
                acceptances=acceptances,
                freezes=freezes,
                plans=plans,
                idempotency=idempotency,
            )

        self._install_memory_state(
            highest_day=highest_day,
            min_as_of=min_as_of,
            min_known=min_known,
            min_scan_day=min_scan_day,
            import_day=import_day,
            next_seq=next_seq,
            day_advances=day_advances,
            teams=teams,
            deployments=deployments,
            dep_config_history=dep_config_history,
            dep_scans=dep_scans,
            base_scan_history=base_scan_history,
            base_open_exposures=base_open_exposures,
            base_closed_exposures=base_closed_exposures,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            releases=releases,
            advisories=advisories,
            acceptances=acceptances,
            freezes=freezes,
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
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)

        with self.storage.transaction() as cur:
            if old_token is not None:
                cur.execute("DELETE FROM active_tokens WHERE token = ?", (old_token,))
            cur.execute(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                (new_token, target_caller_id),
            )
            cur.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        if old_token is not None:
            self.active_tokens.pop(old_token, None)
        self.active_tokens[new_token] = target_caller_id
        self.caller_to_token[target_caller_id] = new_token
        self.used_tokens.add(new_token)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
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

        eco = v["ecosystem"]
        pkg = v["package"]
        ver_str = v["version"]
        ver_key = v["version_key"]
        requires: tuple[Requirement, ...] = v["requires"]
        pkey = (eco, pkg)

        if ver_key in self.releases.get(pkey, {}):
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_released", f"{eco} {pkg} {ver_str} is already released",
            )

        rel = Release.create(
            ecosystem=eco,
            package=pkg,
            version=ver_str,
            day=day,
            yanked_day=None,
            requires=requires,
            version_key=ver_key,
        )
        resp_json = _json_dumps({"release": rel.to_dict()})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO releases (ecosystem, package, canon_key, version, day, yanked_day, requires_json) VALUES (?, ?, ?, ?, ?, NULL, ?)",
                (
                    rel.ecosystem,
                    rel.package,
                    rel.canon_key,
                    rel.version,
                    str(rel.day),
                    self.storage.serialize_requires(rel.requires),
                ),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.releases.setdefault(pkey, {})[ver_key] = rel
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 201, resp_json

    def handle_post_yanks(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_yank_body(parsed_body)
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

        eco = v["ecosystem"]
        pkg = v["package"]
        ver_str = v["version"]
        ver_key = v["version_key"]
        pkey = (eco, pkg)

        rel = self.releases.get(pkey, {}).get(ver_key)
        if rel is None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "unknown_release", f"unreleased package version: {eco} {pkg} {ver_str}",
            )
        if rel.yanked_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_yanked", f"{eco} {pkg} {rel.version} is already yanked",
            )

        resp_json = _json_dumps(
            {
                "yank": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": rel.version,
                    "day": day,
                }
            }
        )
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                (str(day), rel.ecosystem, rel.package, rel.canon_key),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        rel.yanked_day = day
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 200, resp_json

    def handle_post_freezes(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_freeze_body(parsed_body)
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

        dep_id = v["deployment_id"]
        dep = self.deployments.get(dep_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                404, "not_found", f"unknown deployment_id: {dep_id}",
            )

        freeze = Freeze(
            deployment_id=dep_id,
            from_day=v["from"],
            until_day=v["until"],
            day=day,
        )
        resp_json = _json_dumps({"freeze": freeze.to_dict()})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                (freeze.deployment_id, str(freeze.from_day), str(freeze.until_day), str(freeze.day)),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.freezes.append(freeze)
        self.freezes_by_dep.setdefault(dep_id, []).append(freeze)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 201, resp_json

    def handle_post_acceptances(
        self, caller: Caller, path: str, idem_key: str, parsed_body: dict[str, Any]
    ) -> tuple[int, str]:
        v = validate_acceptance_body(parsed_body)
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

        dep_id = v["deployment_id"]
        adv_id = v["advisory_id"]
        dep = self.deployments.get(dep_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                404, "not_found", f"unknown deployment_id: {dep_id}",
            )

        if (dep_id, adv_id) not in self.exposures:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "not_exposed", f"deployment {dep_id} has no open exposure to {adv_id}",
            )

        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        acc = Acceptance(
            deployment_id=dep_id,
            advisory_id=adv_id,
            from_day=day,
            until_day=v["until"],
            seq=req_seq,
        )
        resp_json = _json_dumps({"acceptance": acc.to_dict()})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=201,
            response_json=resp_json,
        )

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO acceptances (seq, deployment_id, advisory_id, from_day, until_day) VALUES (?, ?, ?, ?, ?)",
                (acc.seq, acc.deployment_id, acc.advisory_id, str(acc.from_day), str(acc.until_day)),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.acceptances.append(acc)
        self.acceptances_by_pair.setdefault((dep_id, adv_id), []).append(acc)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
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

        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        init_rev = AdvisoryRevision(
            day=day,
            seq=req_seq,
            ranges=list(v["ranges"]),
            severity=v["severity"],
        )
        adv = Advisory(
            advisory_id=aid,
            ecosystem=v["ecosystem"],
            package=v["package"],
            ranges=v["ranges"],
            severity=v["severity"],
            likelihood=v["likelihood"],
            published_day=day,
            published_seq=req_seq,
            exploited_day=None,
            exploited_seq=None,
            amended_day=None,
            withdrawn_day=None,
            withdrawn_seq=None,
            revisions=[init_rev],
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

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, "
                "likelihood, published_day, published_seq, exploited_day, exploited_seq, "
                "amended_day, withdrawn_day, withdrawn_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)",
                (
                    adv.advisory_id,
                    adv.ecosystem,
                    adv.package,
                    self.storage.serialize_ranges(adv.ranges),
                    adv.severity,
                    adv.likelihood,
                    str(adv.published_day),
                    adv.published_seq,
                ),
            )
            self.storage.insert_advisory_revision_in_tx(cur, adv.advisory_id, init_rev)
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.advisories[aid] = adv
        self.advisories_by_pkg.setdefault(adv.pkg_key, []).append(aid)
        self._advance_live_for_advisory(adv, day)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 201, resp_json

    def handle_post_advisory_amendment(
        self,
        caller: Caller,
        advisory_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        adv = self.advisories[advisory_id]
        v = validate_amendment_body(parsed_body, adv.ecosystem)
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

        if adv.withdrawn_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "withdrawn", f"advisory {advisory_id} has been withdrawn",
            )

        new_ranges = v["ranges"] if v["ranges"] is not None else list(adv.ranges)
        new_severity = v["severity"] if v["severity"] is not None else adv.severity
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        rev = AdvisoryRevision(
            day=day,
            seq=req_seq,
            ranges=list(new_ranges),
            severity=new_severity,
        )

        adv_dict = adv.to_dict()
        adv_dict["ranges"] = [r.to_dict() for r in new_ranges]
        adv_dict["severity"] = new_severity
        adv_dict["amended_day"] = day
        resp_json = _json_dumps({"advisory": adv_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
                (self.storage.serialize_ranges(new_ranges), new_severity, str(day), advisory_id),
            )
            self.storage.insert_advisory_revision_in_tx(cur, advisory_id, rev)
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        adv.ranges = new_ranges
        adv.severity = new_severity
        adv.amended_day = day
        adv.revisions.append(rev)
        if v["ranges"] is not None:
            self._advance_live_for_advisory(adv, day)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 200, resp_json

    def handle_post_advisory_withdrawal(
        self,
        caller: Caller,
        advisory_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        day = validate_withdrawal_body(parsed_body)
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
        if adv.withdrawn_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "withdrawn", f"advisory {advisory_id} is already withdrawn",
            )

        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        adv_dict = adv.to_dict()
        adv_dict["withdrawn_day"] = day
        resp_json = _json_dumps({"advisory": adv_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE advisories SET withdrawn_day = ?, withdrawn_seq = ? WHERE advisory_id = ?",
                (str(day), req_seq, advisory_id),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        adv.withdrawn_day = day
        adv.withdrawn_seq = req_seq
        self._advance_live_for_advisory(adv, day)
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 200, resp_json

    def handle_post_advisory_exploited(
        self,
        caller: Caller,
        advisory_id: str,
        path: str,
        idem_key: str,
        parsed_body: dict[str, Any],
    ) -> tuple[int, str]:
        v = validate_exploited_body(parsed_body)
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

        adv = self.advisories[advisory_id]
        if adv.withdrawn_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "withdrawn", f"advisory {advisory_id} has been withdrawn",
            )

        if adv.exploited_day is not None:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "already_exploited", f"advisory {advisory_id} is already flagged exploited",
            )

        since = v["since"]
        eff_exploited_day = since if since is not None else day
        if eff_exploited_day < adv.published_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "before_publication", "since cannot be earlier than advisory published_day",
            )

        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        adv_dict = adv.to_dict()
        adv_dict["exploited_day"] = eff_exploited_day
        resp_json = _json_dumps({"advisory": adv_dict})
        rec = IdempotencyRecord(
            caller_id=caller.caller_id,
            key=idem_key,
            path=path,
            body_hash=body_hash,
            status_code=200,
            response_json=resp_json,
        )

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE advisories SET exploited_day = ?, exploited_seq = ? WHERE advisory_id = ?",
                (str(eff_exploited_day), req_seq, advisory_id),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        adv.exploited_day = eff_exploited_day
        adv.exploited_seq = req_seq
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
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
        min_allowed_day = max(self.min_scan_day, self.highest_day - 14)
        if day < min_allowed_day:
            return self._persist_idempotent_refusal(
                caller.caller_id, idem_key, path, body_hash,
                409, "stale_time", "scan day is too stale",
            )

        parsed_pkgs: dict[PackageKey, tuple[str, VersionKey]] = v["packages"]
        for pkey, (ver_str, ver_key) in parsed_pkgs.items():
            if ver_key not in self.releases.get(pkey, {}):
                return self._persist_idempotent_refusal(
                    caller.caller_id, idem_key, path, body_hash,
                    409, "unknown_release",
                    f"unreleased package version: {pkey[0]} {pkey[1]} {ver_str}",
                )

        new_packages: dict[PackageKey, str] = {
            pkey: ver_str for pkey, (ver_str, _) in parsed_pkgs.items()
        }
        dep = self.deployments[deployment_id]
        req_seq = self.next_seq
        prev_highest = self.highest_day
        is_late = day < prev_highest
        new_highest = max(prev_highest, day)

        # Determine deployment's resulting current state (only updated if this scan is >= latest scan)
        if dep.last_scan_day is None or day >= dep.last_scan_day:
            res_packages = new_packages
            res_last_scan_day: Optional[int] = day
            updates_current = True
        else:
            res_packages = dep.packages
            res_last_scan_day = dep.last_scan_day
            updates_current = False

        dep_dict = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": dep.criticality,
            "windows": list(dep.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": res_packages[(eco, pkg)]}
                for (eco, pkg) in sorted(res_packages.keys())
            ],
            "last_scan_day": res_last_scan_day,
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
        scan_ev = ScanEvent(
            deployment_id=deployment_id,
            day=day,
            seq=req_seq,
            packages=new_packages,
            is_late=is_late,
        )

        with self.storage.transaction() as cur:
            self.storage.insert_scan_in_tx(cur, scan_ev)
            if updates_current:
                cur.execute(
                    "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                    (str(day), deployment_id),
                )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        # Insert into sorted scan list by (day, seq)
        scans_list = self.dep_scans[deployment_id]
        scan_days = self.dep_scan_days[deployment_id]
        if not scan_days or day >= scan_days[-1]:
            scans_list.append(scan_ev)
            scan_days.append(day)
        else:
            ins_idx = bisect_right(scan_days, day)
            scans_list.insert(ins_idx, scan_ev)
            scan_days.insert(ins_idx, day)

        if is_late:
            self.dep_late_scans.setdefault(deployment_id, []).append((day, req_seq))

        if updates_current:
            dep.packages = new_packages
            dep.last_scan_day = day

        if is_late:
            self._rebuild_dep_live(deployment_id)
        else:
            self._advance_dep_live_scan(deployment_id, day, parsed_pkgs)

        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 200, resp_json

    def handle_get_deployment(
        self,
        caller: Caller,
        deployment_id: str,
        query_params: list[tuple[str, str]] = (),
    ) -> tuple[int, str]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return _error_response(404, "not_found", f"unknown deployment_id: {deployment_id}")
        if caller.role == "team" and dep.team_id != caller.team_id:
            return _error_response(404, "not_found", f"unknown deployment_id: {deployment_id}")

        seen_keys: set[str] = set()
        params: dict[str, str] = {}
        for k, val in query_params:
            if k != "as_of":
                return _error_response(422, "validation_failed", f"unknown query parameter: {k}")
            if k in seen_keys:
                return _error_response(422, "validation_failed", f"duplicate query parameter: {k}")
            seen_keys.add(k)
            params[k] = val

        if "as_of" not in params:
            return 200, _json_dumps({"deployment": dep.to_dict()})

        try:
            as_of = validate_as_of(params["as_of"], self.min_as_of, self.highest_day)
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        if as_of == self.highest_day:
            return 200, _json_dumps({"deployment": dep.to_dict()})

        cfg = self._config_at(deployment_id, as_of)
        pkgs, last_scan = self._scan_at(deployment_id, as_of)
        dep_dict = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": cfg.criticality,
            "windows": list(cfg.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": pkgs[(eco, pkg)]}
                for (eco, pkg) in sorted(pkgs.keys())
            ],
            "last_scan_day": last_scan,
        }
        return 200, _json_dumps({"deployment": dep_dict})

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
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)
        cfg_snap = ConfigSnapshot(day=day, seq=req_seq, criticality=new_crit, windows=tuple(new_wins))

        dep_dict = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": new_crit,
            "windows": new_wins,
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": dep.packages[(eco, pkg)]}
                for (eco, pkg) in sorted(dep.packages.keys())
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

        with self.storage.transaction() as cur:
            cur.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (new_crit, json.dumps(new_wins), deployment_id),
            )
            self.storage.insert_config_history_in_tx(cur, deployment_id, cfg_snap)
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        dep.criticality = new_crit
        dep.windows = new_wins
        dep.windows_set = frozenset(new_wins)
        self.dep_config_history[deployment_id].append(cfg_snap)
        self.dep_config_days[deployment_id].append(day)

        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 200, resp_json

    def handle_get_exposures(
        self, caller: Caller, query_params: list[tuple[str, str]]
    ) -> tuple[int, str]:
        seen_keys: set[str] = set()
        params: dict[str, str] = {}
        for k, val in query_params:
            if k not in ("deployment_id", "limit", "after", "ecosystem", "as_of", "known"):
                return _error_response(422, "validation_failed", f"unknown query parameter: {k}")
            if k in seen_keys:
                return _error_response(422, "validation_failed", f"duplicate query parameter: {k}")
            seen_keys.add(k)
            params[k] = val

        limit = 100
        after_key: Optional[tuple[str, str]] = None
        eco_filter: Optional[str] = None
        as_of: Optional[int] = None
        known: Optional[int] = None
        try:
            if "limit" in params:
                limit = validate_exposures_limit(params["limit"])
            if "after" in params:
                after_key = validate_exposures_after(params["after"])
            if "ecosystem" in params:
                eco_filter = validate_ecosystem(params["ecosystem"])
            if "as_of" in params:
                as_of = validate_as_of(params["as_of"], self.min_as_of, self.highest_day)
            if "known" in params:
                if as_of is None:
                    raise ValidationError("known requires as_of")
                known = validate_known(params["known"], as_of, self.min_known, self.highest_day)
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        dep_filter: Optional[str] = None
        if "deployment_id" in params:
            did = params["deployment_id"]
            dep = self.deployments.get(did)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return _error_response(404, "not_found", f"unknown deployment_id: {did}")
            dep_filter = did

        query_day = self.highest_day if as_of is None else as_of
        cutoff_seq = None if known is None else self._cutoff_seq_for_known(known)
        is_current = query_day == self.highest_day and cutoff_seq is None

        cache_key = (
            caller.team_id if caller.role == "team" else None,
            dep_filter,
            eco_filter,
            after_key,
            limit,
            query_day,
            cutoff_seq,
        )
        cached_resp = self._exposures_cache.get(cache_key)
        if cached_resp is not None:
            return 200, cached_resp

        if dep_filter is not None:
            if after_key is not None and dep_filter < after_key[0]:
                dep_list: list[str] = []
            else:
                dep_list = [dep_filter]
        elif caller.role == "team":
            dep_list = self.sorted_dep_ids_by_team.get(caller.team_id or "", [])
        else:
            dep_list = self.sorted_dep_ids

        start_idx = (
            bisect_left(dep_list, after_key[0])
            if (after_key is not None and dep_list)
            else 0
        )

        page: list[tuple[str, str, ExposureInterval]] = []
        has_more = False
        advisories = self.advisories
        exposures = self.exposures
        exposures_by_dep = self.exposures_by_dep

        if is_current:
            sorted_aids_cache = self._sorted_exp_aids_by_dep
            for idx in range(start_idx, len(dep_list)):
                did = dep_list[idx]
                aids = sorted_aids_cache.get(did)
                if aids is None:
                    raw_aids = exposures_by_dep.get(did)
                    aids = sorted(raw_aids) if raw_aids else []
                    sorted_aids_cache[did] = aids
                if not aids:
                    continue
                if after_key is not None and did == after_key[0]:
                    aid_start = bisect_right(aids, after_key[1])
                else:
                    aid_start = 0
                for j in range(aid_start, len(aids)):
                    aid = aids[j]
                    if eco_filter is not None and advisories[aid].ecosystem != eco_filter:
                        continue
                    if len(page) == limit:
                        has_more = True
                        break
                    page.append((did, aid, exposures[(did, aid)]))
                if has_more:
                    break
        else:
            for idx in range(start_idx, len(dep_list)):
                did = dep_list[idx]
                after_aid = (
                    after_key[1] if (after_key is not None and did == after_key[0]) else None
                )
                ivs = self._dep_intervals_at(did, query_day, cutoff_seq)
                if not ivs:
                    continue
                dep_matches: list[tuple[str, ExposureInterval]] = []
                for iv in ivs:
                    if iv.opened_day > query_day:
                        continue
                    if iv.closed_day is not None and iv.closed_day <= query_day:
                        continue
                    aid = iv.advisory_id
                    if after_aid is not None and aid <= after_aid:
                        continue
                    if eco_filter is not None and advisories[aid].ecosystem != eco_filter:
                        continue
                    dep_matches.append((aid, iv))
                if not dep_matches:
                    continue
                dep_matches.sort(key=lambda x: x[0])
                rem = limit - len(page)
                if len(dep_matches) > rem:
                    for aid, rec_e in dep_matches[:rem]:
                        page.append((did, aid, rec_e))
                    has_more = True
                    break
                for aid, rec_e in dep_matches:
                    page.append((did, aid, rec_e))

        pkgs_cache: dict[str, dict[PackageKey, str]] = {}
        graph_cache: dict[tuple[str, str], tuple[dict[str, list[str]], set[str]]] = {}
        sev_cache: dict[str, int] = {}
        via_cache_global = self._via_cache
        if len(via_cache_global) > 4096:
            via_cache_global.clear()

        out: list[dict[str, Any]] = []
        for dep_id, adv_id, iv in page:
            adv = advisories[adv_id]
            dep_pkgs = pkgs_cache.get(dep_id)
            if dep_pkgs is None:
                if is_current:
                    dep_pkgs = self.deployments[dep_id].packages
                else:
                    dep_pkgs, _ = self._scan_at(dep_id, query_day, cutoff_seq)
                pkgs_cache[dep_id] = dep_pkgs

            eco = adv.ecosystem
            pkg = adv.package
            vmap_key = (dep_id, query_day, cutoff_seq, eco)
            vmap = via_cache_global.get(vmap_key)
            if vmap is None:
                vmap = {}
                via_cache_global[vmap_key] = vmap
            via_list = vmap.get(pkg)
            if via_list is None:
                gkey = (dep_id, eco)
                graph = graph_cache.get(gkey)
                if graph is None:
                    graph = _build_eco_dep_graph(dep_pkgs, eco, self.releases, self._vk_cache)
                    graph_cache[gkey] = graph
                via_list = _compute_via_from_graph(pkg, graph[0], graph[1])
                vmap[pkg] = via_list

            sev = sev_cache.get(adv_id)
            if sev is None:
                sev = adv.severity if is_current else adv.severity_on(query_day, cutoff_seq)
                sev_cache[adv_id] = sev
            fix_by = iv.opened_day + sla_days(sev)
            acc_until = self._accepted_until_on(dep_id, adv_id, query_day, cutoff_seq)
            exploited = adv.is_exploited_on(query_day, cutoff_seq)
            overdue = query_day > fix_by and acc_until is None

            out.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": dep_pkgs[adv.pkg_key],
                    "via": via_list,
                    "opened_day": iv.opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue,
                    "accepted_until": acc_until,
                }
            )

        resp_json = _json_dumps({"exposures": out, "has_more": has_more})
        if len(self._exposures_cache) >= 512:
            self._exposures_cache.clear()
        self._exposures_cache[cache_key] = resp_json
        return 200, resp_json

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
        upgrades = plan_optimized_s4(
            day=day,
            slots=slots,
            deployments=self.deployments,
            releases=self.releases,
            advisories=self.advisories,
            exposures=self.exposures,
            freezes_by_dep=self.freezes_by_dep,
            acceptances_by_pair=self.acceptances_by_pair,
            plans=self.plans,
            dep_scans=self.dep_scans,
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
        req_seq = self.next_seq
        prev_highest = self.highest_day
        new_highest = max(prev_highest, day)

        with self.storage.transaction() as cur:
            cur.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (str(day), slots, json.dumps(upgrades)),
            )
            self.storage.update_seq_and_day_in_tx(
                cur,
                next_seq=req_seq + 1,
                new_highest=new_highest,
                prev_highest=prev_highest,
                req_seq=req_seq,
            )
            self.storage.insert_idempotency_in_tx(cur, rec)

        self.plans[day] = plan
        self._record_seq_and_day(day, req_seq)
        self.idempotency[(caller.caller_id, idem_key)] = rec
        self._invalidate_read_caches()
        return 201, resp_json

    def handle_get_summary(
        self, query_params: list[tuple[str, str]] = ()
    ) -> tuple[int, str]:
        seen_keys: set[str] = set()
        params: dict[str, str] = {}
        for k, val in query_params:
            if k not in ("as_of", "known"):
                return _error_response(422, "validation_failed", f"unknown query parameter: {k}")
            if k in seen_keys:
                return _error_response(422, "validation_failed", f"duplicate query parameter: {k}")
            seen_keys.add(k)
            params[k] = val

        as_of: Optional[int] = None
        known: Optional[int] = None
        try:
            if "as_of" in params:
                as_of = validate_as_of(params["as_of"], self.min_as_of, self.highest_day)
            if "known" in params:
                if as_of is None:
                    raise ValidationError("known requires as_of")
                known = validate_known(params["known"], as_of, self.min_known, self.highest_day)
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        query_day = self.highest_day if as_of is None else as_of
        cutoff_seq = None if known is None else self._cutoff_seq_for_known(known)
        is_current = query_day == self.highest_day and cutoff_seq is None

        cache_key = (query_day, cutoff_seq)
        cached_sum = self._summary_cache.get(cache_key)
        if cached_sum is not None:
            return 200, cached_sum

        advisories = self.advisories
        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0

        if is_current:
            deployments = self.deployments
            open_exposures = len(self.exposures)
            for (dep_id, adv_id), iv in self.exposures.items():
                adv = advisories[adv_id]
                sev = adv.severity
                fix_by = iv.opened_day + sla_days(sev)
                exploited = adv.exploited_day is not None and adv.exploited_day <= query_day
                if exploited:
                    exploited_open += 1
                acc_until = self._accepted_until_on(dep_id, adv_id, query_day, None)
                if acc_until is not None:
                    continue
                is_ov = query_day > fix_by
                if is_ov:
                    overdue += 1
                w = deployments[dep_id].criticality * sev
                if exploited:
                    w *= 10
                if is_ov:
                    w *= 5
                risk += w
        else:
            sev_cache: dict[str, int] = {}
            exp_flag_cache: dict[str, bool] = {}
            for dep_id in self.sorted_dep_ids:
                ivs = self._dep_intervals_at(dep_id, query_day, cutoff_seq)
                if not ivs:
                    continue
                crit: Optional[int] = None
                for iv in ivs:
                    if iv.opened_day > query_day:
                        continue
                    if iv.closed_day is not None and iv.closed_day <= query_day:
                        continue
                    open_exposures += 1
                    adv_id = iv.advisory_id
                    adv = advisories[adv_id]
                    exploited = exp_flag_cache.get(adv_id)
                    if exploited is None:
                        exploited = adv.is_exploited_on(query_day, cutoff_seq)
                        exp_flag_cache[adv_id] = exploited
                    if exploited:
                        exploited_open += 1
                    acc_until = self._accepted_until_on(dep_id, adv_id, query_day, cutoff_seq)
                    if acc_until is not None:
                        continue
                    sev = sev_cache.get(adv_id)
                    if sev is None:
                        sev = adv.severity_on(query_day, cutoff_seq)
                        sev_cache[adv_id] = sev
                    fix_by = iv.opened_day + sla_days(sev)
                    is_ov = query_day > fix_by
                    if is_ov:
                        overdue += 1
                    if crit is None:
                        crit = self._config_at(dep_id, query_day, cutoff_seq).criticality
                    w = crit * sev
                    if exploited:
                        w *= 10
                    if is_ov:
                        w *= 5
                    risk += w

        resp_json = _json_dumps(
            {
                "day": query_day,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }
        )
        if len(self._summary_cache) >= 512:
            self._summary_cache.clear()
        self._summary_cache[cache_key] = resp_json
        return 200, resp_json
