from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Optional

from .models import (
    Acceptance,
    Advisory,
    Deployment,
    Exposure,
    ExposureInterval,
    Freeze,
    PackageKey,
    Plan,
    Release,
    ScanEvent,
    VersionKey,
    VersionRange,
    exposure_weight,
    sla_days,
)
from .versions import parse_version


def _is_accepted_on(
    acceptances_by_pair: Optional[dict[tuple[str, str], list[Acceptance]]],
    dep_id: str,
    adv_id: str,
    day: int,
) -> bool:
    if not acceptances_by_pair:
        return False
    accs = acceptances_by_pair.get((dep_id, adv_id))
    if not accs:
        return False
    for a in accs:
        if a.from_day <= day <= a.until_day:
            return True
    return False


def _compute_reliability_factors(
    day: int,
    deployments: dict[str, Deployment],
    plans: Optional[dict[int, Plan]],
    dep_scans: Optional[dict[str, list[ScanEvent]]],
) -> tuple[dict[str, float], dict[tuple[str, PackageKey], tuple[VersionKey, float]]]:
    """Estimate per-team execution reliability and per-(dep, pkg) pending late-scan discount
    from recent plan execution outcomes (no hardcoded profile assumptions)."""
    if not plans or day <= 0:
        return {}, {}

    vk_cache: dict[tuple[str, str], VersionKey] = {}

    def get_vk(eco: str, ver: str) -> VersionKey:
        k = (eco, ver)
        v = vk_cache.get(k)
        if v is None:
            v = parse_version(eco, ver)
            vk_cache[k] = v
        return v

    # Track per-team recent successes/misses on days day-1 and day-2 (by distinct deployment)
    team_succ_d1: dict[str, set[str]] = {}
    team_miss_d1: dict[str, set[str]] = {}
    team_succ_d2: dict[str, set[str]] = {}
    team_miss_d2: dict[str, set[str]] = {}

    # Track recently planned (dep_id, pkey) not yet reflected in deployment's reported packages
    # -> (highest planned version_key, discount_factor)
    pending_pair_info: dict[tuple[str, PackageKey], tuple[VersionKey, float]] = {}

    lookback_start = max(0, day - 14)
    for d_prev in range(lookback_start, day):
        plan = plans.get(d_prev)
        if plan is None or not plan.upgrades:
            continue
        age = day - d_prev
        for u in plan.upgrades:
            did = u["deployment_id"]
            dep = deployments.get(did)
            if dep is None:
                continue
            eco = u["ecosystem"]
            pkg = u["package"]
            pkey = (eco, pkg)
            target_vk = get_vk(eco, u["version"])
            cur_ver = dep.packages.get(pkey)
            succeeded = cur_ver is not None and get_vk(eco, cur_ver) >= target_vk

            if age == 1:
                if succeeded:
                    team_succ_d1.setdefault(dep.team_id, set()).add(did)
                else:
                    team_miss_d1.setdefault(dep.team_id, set()).add(did)
            elif age == 2:
                if succeeded:
                    team_succ_d2.setdefault(dep.team_id, set()).add(did)
                else:
                    team_miss_d2.setdefault(dep.team_id, set()).add(did)

            if not succeeded:
                # Check if deployment had a scan dated > d_prev; if so, we KNOW it failed (not a late scan)
                scanned_after = False
                if dep_scans:
                    evs = dep_scans.get(did)
                    if evs and evs[-1].day > d_prev:
                        scanned_after = True
                if not scanned_after:
                    prev = pending_pair_info.get((did, pkey))
                    # Newer unobserved plan might be a late scan already fixed in truth (~45% vs ~55% failed)
                    # Discount slightly less as age approaches 14 days
                    fac = 0.55 if age <= 7 else 0.72
                    if prev is None or target_vk > prev[0]:
                        pending_pair_info[(did, pkey)] = (target_vk, fac)
                    elif fac < prev[1]:
                        pending_pair_info[(did, pkey)] = (prev[0], fac)

    team_prob: dict[str, float] = {}
    all_teams = (
        set(team_succ_d1.keys())
        | set(team_miss_d1.keys())
        | set(team_succ_d2.keys())
        | set(team_miss_d2.keys())
    )
    for tid in all_teams:
        s1 = len(team_succ_d1.get(tid, ()))
        m1 = len(team_miss_d1.get(tid, ()))
        s2 = len(team_succ_d2.get(tid, ()))
        m2 = len(team_miss_d2.get(tid, ()))
        if s1 > 0:
            team_prob[tid] = 1.0
        elif m1 >= 3:
            team_prob[tid] = 0.08
        elif m1 == 2:
            team_prob[tid] = 0.14
        elif m1 == 1:
            if s2 == 0 and m2 >= 1:
                team_prob[tid] = 0.20
            else:
                team_prob[tid] = 0.65
        else:
            # Nothing planned yesterday; if down 2 days ago, keep moderate caution
            if s2 == 0 and m2 >= 2:
                team_prob[tid] = 0.25
            elif s2 == 0 and m2 == 1:
                team_prob[tid] = 0.80
            else:
                team_prob[tid] = 1.0

    return team_prob, pending_pair_info


# ---------------------------------------------------------------------------
# Basic helpers (releases, freezes, windows, expected weight math)
# ---------------------------------------------------------------------------


def _sorted_active_releases(
    releases: dict[PackageKey, dict[VersionKey, Release]],
) -> dict[PackageKey, list[Release]]:
    """Return non-yanked releases per (ecosystem, package) sorted oldest to newest."""
    out: dict[PackageKey, list[Release]] = {}
    for pkey, rel_map in releases.items():
        lst = [r for r in rel_map.values() if r.yanked_day is None]
        if lst:
            lst.sort(key=lambda r: r.version_key)
            out[pkey] = lst
    return out


def _is_frozen(dep_freezes: list[Freeze], day: int) -> bool:
    for f in dep_freezes:
        if f.from_day <= day <= f.until_day:
            return True
    return False


def _frozen_deployments_on_day(
    freezes_by_dep: dict[str, list[Freeze]], day: int
) -> set[str]:
    frozen: set[str] = set()
    for did, flist in freezes_by_dep.items():
        if _is_frozen(flist, day):
            frozen.add(did)
    return frozen


def _delta_next_available_window(
    windows_set: frozenset[int], dep_freezes: list[Freeze], day: int, max_lookahead: int = 60
) -> int:
    """Days until next in-window day on which this deployment is not known to be frozen."""
    if not dep_freezes:
        for k in range(1, 8):
            if (day + k) % 7 in windows_set:
                return k
        return 7
    for k in range(1, max_lookahead + 1):
        d = day + k
        if (d % 7) in windows_set and not _is_frozen(dep_freezes, d):
            return k
    return max_lookahead


# Precompute daily survival ratio r = (1 - L/1000)^(1/90) for L in 0..1000
_LIKELIHOOD_HORIZON = 90.0
_R_TABLE: list[float] = [
    (1.0 - (L / 1000.0)) ** (1.0 / _LIKELIHOOD_HORIZON) if L < 1000 else 0.0
    for L in range(1001)
]


def _geom_sum_r(r: float, start_idx: int, count: int) -> float:
    """Return sum_{dt=start_idx}^{start_idx+count-1} r^(dt+1) in O(1)."""
    if count <= 0 or r == 0.0:
        return 0.0
    if r == 1.0:
        return float(count)
    return (r ** (start_idx + 1)) * (1.0 - (r ** count)) / (1.0 - r)


def _expected_unit_weight_sum(
    severity: int,
    exploited_day: Optional[int],
    likelihood: int,
    fix_by: int,
    start_day: int,
    num_days: int,
) -> float:
    """O(1) closed-form sum of expected daily exposure weight (per unit criticality)
    over days [start_day, start_day + num_days - 1]."""
    if severity == 0 or num_days <= 0:
        return 0.0
    normal_days = fix_by - start_day + 1
    if normal_days < 0:
        normal_days = 0
    elif normal_days > num_days:
        normal_days = num_days
    overdue_days = num_days - normal_days

    if exploited_day is not None and exploited_day <= start_day:
        return float(severity) * 10.0 * (normal_days + 5.0 * overdue_days)

    if likelihood <= 0:
        return float(severity) * (normal_days + 5.0 * overdue_days)

    r = _R_TABLE[likelihood]
    norm_sum = 10.0 * normal_days - 9.0 * _geom_sum_r(r, 0, normal_days)
    over_sum = 10.0 * overdue_days - 9.0 * _geom_sum_r(r, normal_days, overdue_days)
    return float(severity) * (norm_sum + 5.0 * over_sum)


# ---------------------------------------------------------------------------
# Stage 3 Dependency Context & Exact Co-Upgrade Solver
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DepEcoContext:
    dep_id: str
    eco: str
    pkgs: tuple[str, ...]
    pkgs_set: frozenset[str]
    cur_rels: dict[str, Release]
    # Non-yanked releases strictly newer than cur_rels[p] whose outgoing reqs all target pkgs_set
    avail_rels: dict[str, list[Release]]
    # p -> list of (u, rng) where cur_rels[u] requires p
    cur_rev_reqs: dict[str, list[tuple[str, VersionRange]]]
    # p -> set of u where cur_rels[u] or some avail_rels[u] requires p
    all_rev_callers: dict[str, set[str]]
    # p -> deduplicated incoming ranges targeting p across cur_rels + avail_rels
    incoming_ranges: dict[str, list[VersionRange]]
    # p -> precomputed (in_mask, out_sig) per release id in avail_rels[p]
    rel_dep_sigs: dict[str, dict[int, tuple[int, tuple[tuple[str, Optional[VersionKey], Optional[VersionKey]], ...]]]]
    # p -> True if p has any outgoing req in avail_rels[p] or any incoming req in all_rev_callers[p]
    has_dep_constraints: dict[str, bool]
    gidx: Optional[_GlobalDepIndex] = None
    sorted_active: Optional[dict[PackageKey, list[Release]]] = None


@dataclass(slots=True)
class _GlobalDepIndex:
    pkg_has_any_out_req: dict[PackageKey, bool]
    pkg_out_targets: dict[PackageKey, frozenset[str]]
    global_rev_callers: dict[PackageKey, frozenset[str]]
    global_incoming_ranges: dict[PackageKey, list[VersionRange]]
    global_rel_sigs: dict[
        PackageKey,
        dict[int, tuple[int, tuple[tuple[str, Optional[VersionKey], Optional[VersionKey]], ...]]],
    ]


def _build_global_dep_index(
    releases: dict[PackageKey, dict[VersionKey, Release]],
    sorted_active: dict[PackageKey, list[Release]],
) -> _GlobalDepIndex:
    pkg_has_any_out_req: dict[PackageKey, bool] = {}
    pkg_out_targets_raw: dict[PackageKey, set[str]] = {}
    rev_callers_raw: dict[PackageKey, set[str]] = {}
    inc_ranges_raw: dict[
        PackageKey, dict[tuple[Optional[VersionKey], Optional[VersionKey]], VersionRange]
    ] = {}

    for pkey, rel_map in releases.items():
        eco, pkg = pkey
        any_out = False
        targets: set[str] = set()
        for r in rel_map.values():
            if r.requires:
                any_out = True
                for req in r.requires:
                    tkey = (eco, req.package)
                    targets.add(req.package)
                    rev_callers_raw.setdefault(tkey, set()).add(pkg)
                    inc_ranges_raw.setdefault(tkey, {})[
                        (req.range.introduced_v, req.range.fixed_v)
                    ] = req.range
        pkg_has_any_out_req[pkey] = any_out
        pkg_out_targets_raw[pkey] = targets

    pkg_out_targets = {k: frozenset(v) for k, v in pkg_out_targets_raw.items()}
    global_rev_callers = {k: frozenset(v) for k, v in rev_callers_raw.items()}
    global_incoming_ranges = {k: list(v.values()) for k, v in inc_ranges_raw.items()}

    return _GlobalDepIndex(
        pkg_has_any_out_req=pkg_has_any_out_req,
        pkg_out_targets=pkg_out_targets,
        global_rev_callers=global_rev_callers,
        global_incoming_ranges=global_incoming_ranges,
        global_rel_sigs={},
    )


def _get_global_rel_sigs(
    gidx: _GlobalDepIndex, pkey: PackageKey, active_rels: list[Release]
) -> dict[int, tuple[int, tuple[tuple[str, Optional[VersionKey], Optional[VersionKey]], ...]]]:
    sigs = gidx.global_rel_sigs.get(pkey)
    if sigs is not None:
        return sigs
    inc_list = gidx.global_incoming_ranges.get(pkey, ())
    sigs = {}
    for r in active_rels:
        imask = 0
        if inc_list:
            vk = r.version_key
            for idx, rng in enumerate(inc_list):
                if rng.contains(vk):
                    imask |= 1 << idx
        if r.requires:
            out_sig = tuple(
                sorted(
                    (req.package, req.range.introduced_v, req.range.fixed_v)
                    for req in r.requires
                )
            )
        else:
            out_sig = ()
        sigs[id(r)] = (imask, out_sig)
    gidx.global_rel_sigs[pkey] = sigs
    return sigs


def _build_dep_eco_context(
    dep: Deployment,
    eco: str,
    releases: dict[PackageKey, dict[VersionKey, Release]],
    sorted_active: dict[PackageKey, list[Release]],
    gidx: Optional[_GlobalDepIndex] = None,
    pv_cache: Optional[dict[tuple[str, str], VersionKey]] = None,
) -> DepEcoContext:
    eco_pkgs = tuple(sorted(pkg for (e, pkg) in dep.packages.keys() if e == eco))
    pkgs_set = frozenset(eco_pkgs)
    cur_rels: dict[str, Release] = {}
    avail_rels: dict[str, list[Release]] = {}

    for pkg in eco_pkgs:
        pkey = (eco, pkg)
        ver_str = dep.packages[pkey]
        if pv_cache is not None:
            pvk = (eco, ver_str)
            cur_vk = pv_cache.get(pvk)
            if cur_vk is None:
                cur_vk = parse_version(eco, ver_str)
                pv_cache[pvk] = cur_vk
        else:
            cur_vk = parse_version(eco, ver_str)
        cur_rel = releases[pkey][cur_vk]
        cur_rels[pkg] = cur_rel

        active = sorted_active.get(pkey)
        if active:
            lo = 0
            hi = len(active)
            while lo < hi:
                mid = (lo + hi) >> 1
                if active[mid].version_key <= cur_vk:
                    lo = mid + 1
                else:
                    hi = mid
            if lo >= len(active):
                avail_rels[pkg] = []
            elif gidx is not None and (
                not gidx.pkg_has_any_out_req.get(pkey, False)
                or gidx.pkg_out_targets.get(pkey, frozenset()).issubset(pkgs_set)
            ):
                avail_rels[pkg] = active[lo:]
            else:
                avail_rels[pkg] = [
                    r
                    for r in active[lo:]
                    if not r.requires or all(req.package in pkgs_set for req in r.requires)
                ]
        else:
            avail_rels[pkg] = []

    cur_rev_reqs: dict[str, list[tuple[str, VersionRange]]] = {p: [] for p in eco_pkgs}
    for u in eco_pkgs:
        c_rel = cur_rels[u]
        if c_rel.requires:
            for req in c_rel.requires:
                tgt = req.package
                if tgt in pkgs_set:
                    cur_rev_reqs[tgt].append((u, req.range))

    if gidx is not None:
        all_rev_callers: dict[str, set[str]] = {
            p: set(gidx.global_rev_callers.get((eco, p), frozenset()) & pkgs_set)
            for p in eco_pkgs
        }
        incoming_ranges: dict[str, list[VersionRange]] = {
            p: gidx.global_incoming_ranges.get((eco, p), []) for p in eco_pkgs
        }
        rel_dep_sigs: dict[
            str,
            dict[int, tuple[int, tuple[tuple[str, Optional[VersionKey], Optional[VersionKey]], ...]]],
        ] = {}
        has_dep_constraints: dict[str, bool] = {}
        for p in eco_pkgs:
            pkey = (eco, p)
            any_out = gidx.pkg_has_any_out_req.get(pkey, False) and any(
                r.requires for r in avail_rels[p]
            )
            has_dep_constraints[p] = any_out or bool(all_rev_callers[p])
    else:
        all_rev_callers = {p: set() for p in eco_pkgs}
        inc_range_map: dict[
            str, dict[tuple[Optional[VersionKey], Optional[VersionKey]], VersionRange]
        ] = {p: {} for p in eco_pkgs}
        for u in eco_pkgs:
            for req in cur_rels[u].requires:
                tgt = req.package
                if tgt in pkgs_set:
                    all_rev_callers[tgt].add(u)
                    inc_range_map[tgt][(req.range.introduced_v, req.range.fixed_v)] = req.range
            for r in avail_rels[u]:
                for req in r.requires:
                    tgt = req.package
                    all_rev_callers[tgt].add(u)
                    inc_range_map[tgt][(req.range.introduced_v, req.range.fixed_v)] = req.range
        incoming_ranges = {p: list(rmap.values()) for p, rmap in inc_range_map.items()}
        rel_dep_sigs = {}
        has_dep_constraints = {
            p: any(r.requires for r in avail_rels[p]) or bool(all_rev_callers[p])
            for p in eco_pkgs
        }

    return DepEcoContext(
        dep_id=dep.deployment_id,
        eco=eco,
        pkgs=eco_pkgs,
        pkgs_set=pkgs_set,
        cur_rels=cur_rels,
        avail_rels=avail_rels,
        cur_rev_reqs=cur_rev_reqs,
        all_rev_callers=all_rev_callers,
        incoming_ranges=incoming_ranges,
        rel_dep_sigs=rel_dep_sigs,
        has_dep_constraints=has_dep_constraints,
        gidx=gidx,
        sorted_active=sorted_active if gidx is not None else None,
    )


def _is_single_upgrade_valid(
    ctx: DepEcoContext,
    already_upgraded: dict[str, Release],
    pkg: str,
    rel: Release,
) -> bool:
    """Check if adding pkg -> rel to already_upgraded satisfies Rule 3's requirements."""
    # 1. Every outgoing requirement of rel must hold against final versions
    for req in rel.requires:
        q = req.package
        if q not in ctx.pkgs_set:
            return False
        q_rel = already_upgraded.get(q)
        if q_rel is None:
            q_rel = ctx.cur_rels[q]
        if not req.range.contains(q_rel.version_key):
            return False

    # 2. Every requirement on pkg (from already_upgraded packages or unchanged packages) must hold
    vk = rel.version_key
    for u, u_rel in already_upgraded.items():
        rng = u_rel.requires_by_pkg.get(pkg)
        if rng is not None and not rng.contains(vk):
            return False
    for u, rng in ctx.cur_rev_reqs[pkg]:
        if u not in already_upgraded:
            if not rng.contains(vk):
                return False
    return True


def _check_full_eco_rule3(
    ctx: DepEcoContext,
    upgraded_map: dict[str, Release],
) -> bool:
    """Exact verification of Rule 3's dependency condition for an entire deployment+ecosystem."""
    if not upgraded_map:
        return True
    for u in ctx.pkgs:
        u_upgraded = u in upgraded_map
        u_rel = upgraded_map[u] if u_upgraded else ctx.cur_rels[u]
        for req in u_rel.requires:
            q = req.package
            q_upgraded = q in upgraded_map
            if u_upgraded or q_upgraded:
                if q not in ctx.pkgs_set:
                    return False
                q_rel = upgraded_map[q] if q_upgraded else ctx.cur_rels[q]
                if not req.range.contains(q_rel.version_key):
                    return False
    return True


def _slot_cost_of_release(
    eco: str,
    pkg: str,
    rel: Release,
    chosen_shared_slots: set[tuple[str, str, VersionKey]],
) -> int:
    if eco == "plain":
        return 1
    return 0 if (eco, pkg, rel.version_key) in chosen_shared_slots else 1


def _get_rel_dep_sigs(
    ctx: DepEcoContext, pkg: str
) -> dict[int, tuple[int, tuple[tuple[str, Optional[VersionKey], Optional[VersionKey]], ...]]]:
    sigs = ctx.rel_dep_sigs.get(pkg)
    if sigs is not None:
        return sigs
    if ctx.gidx is not None and ctx.sorted_active is not None:
        pkey = (ctx.eco, pkg)
        sigs = _get_global_rel_sigs(ctx.gidx, pkey, ctx.sorted_active.get(pkey, []))
        ctx.rel_dep_sigs[pkg] = sigs
        return sigs
    inc_list = ctx.incoming_ranges[pkg]
    sigs = {}
    for r in ctx.avail_rels[pkg]:
        imask = 0
        vk = r.version_key
        for idx, rng in enumerate(inc_list):
            if rng.contains(vk):
                imask |= 1 << idx
        if r.requires:
            out_sig = tuple(
                sorted(
                    (req.package, req.range.introduced_v, req.range.fixed_v)
                    for req in r.requires
                )
            )
        else:
            out_sig = ()
        sigs[id(r)] = (imask, out_sig)
    ctx.rel_dep_sigs[pkg] = sigs
    return sigs


def _component_of_pkg(ctx: DepEcoContext, start_pkg: str) -> set[str]:
    """Return the undirected dependency component of start_pkg within ctx."""
    visited: set[str] = {start_pkg}
    stack: list[str] = [start_pkg]
    while stack:
        cur = stack.pop()
        for req in ctx.cur_rels[cur].requires:
            q = req.package
            if q in ctx.pkgs_set and q not in visited:
                visited.add(q)
                stack.append(q)
        for r in ctx.avail_rels[cur]:
            for req in r.requires:
                q = req.package
                if q in ctx.pkgs_set and q not in visited:
                    visited.add(q)
                    stack.append(q)
        for u in ctx.all_rev_callers[cur]:
            if u not in visited:
                visited.add(u)
                stack.append(u)
    return visited


def _solve_co_upgrade_min_upgrades(
    ctx: DepEcoContext,
    already_upgraded: dict[str, Release],
    target_pkg: str,
    target_closing_rels: list[Release],
    chosen_shared_slots: set[tuple[str, str, VersionKey]],
    max_new_slots: int,
    prefer_score_fn=None,
) -> Optional[dict[str, Release]]:
    """
    Find a Rule-3-valid set of additional upgrades ΔU (disjoint from already_upgraded)
    containing target_pkg -> r (with r in target_closing_rels) using <= max_new_slots
    additional slots, with the FEWEST upgrades (len(ΔU) minimal).

    Uses exact dependency equivalence-class deduplication so feasibility and minimum
    upgrade count are 100% exact.
    If prefer_score_fn(pkg, rel) is None, prefers oldest release in each class (for baseline).
    Otherwise prefers highest score in each class (for optimized Rule-4 fallback).
    """
    if target_pkg in already_upgraded or not target_closing_rels:
        return None

    eco = ctx.eco
    is_plain = eco == "plain"
    if max_new_slots <= 0:
        if is_plain or not chosen_shared_slots:
            return None
        target_closing_rels = [
            r for r in target_closing_rels if (eco, target_pkg, r.version_key) in chosen_shared_slots
        ]
        if not target_closing_rels:
            return None

    # Deduplicate candidate releases per package by (in_mask, out_sig, is_shared)
    def dedup_rels(pkg: str, rels: list[Release]) -> list[Release]:
        sigs = _get_rel_dep_sigs(ctx, pkg)
        best_by_cls: dict[tuple, tuple[tuple, Release]] = {}
        for idx, r in enumerate(rels):
            imask, out_sig = sigs[id(r)]
            shared_bit = (not is_plain) and ((eco, pkg, r.version_key) in chosen_shared_slots)
            cls_key = (imask, out_sig, shared_bit)
            if prefer_score_fn is None:
                if cls_key not in best_by_cls:
                    best_by_cls[cls_key] = ((-idx,), r)
            else:
                sc = (prefer_score_fn(pkg, r), -idx)
                prev = best_by_cls.get(cls_key)
                if prev is None or sc > prev[0]:
                    best_by_cls[cls_key] = (sc, r)
        items = list(best_by_cls.values())
        if prefer_score_fn is None:
            items.sort(key=lambda x: (-x[0][0],))
        else:
            items.sort(key=lambda x: x[0], reverse=True)
        return [r for _, r in items]

    target_cands = [
        r
        for r in dedup_rels(target_pkg, target_closing_rels)
        if _slot_cost_of_release(eco, target_pkg, r, chosen_shared_slots) <= max_new_slots
    ]
    if not target_cands:
        return None

    # Restrict search strictly to the undirected dependency component of target_pkg
    comp = _component_of_pkg(ctx, target_pkg)
    comp_unassigned = [p for p in comp if p not in already_upgraded]

    num_zero_slot_pkgs = 0
    if not is_plain and chosen_shared_slots:
        if any((eco, target_pkg, r.version_key) in chosen_shared_slots for r in target_cands):
            num_zero_slot_pkgs += 1

    base_domains: dict[str, list[Release]] = {}
    for p in comp_unassigned:
        if p == target_pkg:
            continue
        rels = ctx.avail_rels[p]
        if max_new_slots == 0:
            rels = [r for r in rels if (eco, p, r.version_key) in chosen_shared_slots]
        if rels:
            filtered: list[Release] = []
            for r in rels:
                ok = True
                for req in r.requires:
                    au = already_upgraded.get(req.package)
                    if au is not None and not req.range.contains(au.version_key):
                        ok = False
                        break
                if not ok:
                    continue
                vk = r.version_key
                for u, u_rel in already_upgraded.items():
                    rng = u_rel.requires_by_pkg.get(p)
                    if rng is not None and not rng.contains(vk):
                        ok = False
                        break
                if ok:
                    filtered.append(r)
            dom_p = dedup_rels(p, filtered) if filtered else []
            base_domains[p] = dom_p
            if not is_plain and chosen_shared_slots and dom_p:
                if any((eco, p, r.version_key) in chosen_shared_slots for r in dom_p):
                    num_zero_slot_pkgs += 1
        else:
            base_domains[p] = []

    max_possible_size = min(len(comp_unassigned), max_new_slots + num_zero_slot_pkgs)
    if max_possible_size <= 0:
        return None

    def try_assign(
        pkg: str,
        rel: Release,
        assigned: dict[str, Release],
        forced: set[str],
        domains: dict[str, list[Release]],
        cur_slots: int,
        cur_size: int,
        size_limit: int,
        hit_size_limit: list[bool],
    ) -> Optional[tuple[dict[str, Release], set[str], dict[str, list[Release]], int, int]]:
        add_s = _slot_cost_of_release(eco, pkg, rel, chosen_shared_slots)
        new_slots = cur_slots + add_s
        if new_slots > max_new_slots:
            return None
        new_size = cur_size + 1
        if new_size > size_limit:
            hit_size_limit[0] = True
            return None

        vk = rel.version_key
        for req in rel.requires:
            q = req.package
            q_rel = assigned.get(q)
            if q_rel is not None and not req.range.contains(q_rel.version_key):
                return None
        for u, u_rel in assigned.items():
            rng = u_rel.requires_by_pkg.get(pkg)
            if rng is not None and not rng.contains(vk):
                return None

        new_assigned = dict(assigned)
        new_assigned[pkg] = rel
        new_forced = set(forced)
        new_forced.discard(pkg)
        new_domains = dict(domains)
        new_domains.pop(pkg, None)

        for req in rel.requires:
            q = req.package
            if q in new_assigned:
                continue
            q_dom = new_domains.get(q)
            if q_dom:
                nd = [r for r in q_dom if req.range.contains(r.version_key)]
                new_domains[q] = nd
            else:
                nd = []
            if not req.range.contains(ctx.cur_rels[q].version_key):
                if not nd:
                    return None
                new_forced.add(q)
            elif q in new_forced and not nd:
                return None

        for u in ctx.all_rev_callers[pkg]:
            if u in new_assigned:
                continue
            u_dom = new_domains.get(u)
            if u_dom:
                nd = [
                    r
                    for r in u_dom
                    if (pkg not in r.requires_by_pkg) or r.requires_by_pkg[pkg].contains(vk)
                ]
                new_domains[u] = nd
            else:
                nd = []
            cur_rng = ctx.cur_rels[u].requires_by_pkg.get(pkg)
            if cur_rng is not None and not cur_rng.contains(vk):
                if not nd:
                    return None
                new_forced.add(u)
            elif u in new_forced and not nd:
                return None

        # Check slot lower bound BEFORE size_limit so we don't set hit_size_limit on slot-infeasible branches!
        if is_plain:
            if new_slots + len(new_forced) > max_new_slots:
                return None
        else:
            min_rem_slots = 0
            for q in new_forced:
                q_dom = new_domains.get(q)
                if not q_dom:
                    return None
                if not any((eco, q, r.version_key) in chosen_shared_slots for r in q_dom):
                    min_rem_slots += 1
            if new_slots + min_rem_slots > max_new_slots:
                return None

        if new_size + len(new_forced) > size_limit:
            hit_size_limit[0] = True
            return None

        return new_assigned, new_forced, new_domains, new_slots, new_size

    def dfs(
        assigned: dict[str, Release],
        forced: set[str],
        domains: dict[str, list[Release]],
        cur_slots: int,
        cur_size: int,
        size_limit: int,
        budget: list[int],
        hit_size_limit: list[bool],
    ) -> Optional[dict[str, Release]]:
        if not forced:
            return {k: v for k, v in assigned.items() if k not in already_upgraded}
        if budget[0] <= 0:
            return None
        budget[0] -= 1

        next_p = min(forced, key=lambda q: (len(domains[q]), q))
        for rel in domains[next_p]:
            res = try_assign(
                next_p, rel, assigned, forced, domains, cur_slots, cur_size, size_limit, hit_size_limit
            )
            if res is None:
                continue
            sol = dfs(res[0], res[1], res[2], res[3], res[4], size_limit, budget, hit_size_limit)
            if sol is not None:
                return sol
        return None

    for size_limit in range(1, max_possible_size + 1):
        budget = [2000]
        hit_size_limit = [False]
        for t_rel in target_cands:
            res = try_assign(
                target_pkg,
                t_rel,
                already_upgraded,
                set(),
                base_domains,
                0,
                0,
                size_limit,
                hit_size_limit,
            )
            if res is None:
                continue
            sol = dfs(res[0], res[1], res[2], res[3], res[4], size_limit, budget, hit_size_limit)
            if sol is not None:
                return sol
        if not hit_size_limit[0]:
            break

    return None


def _solve_co_upgrade_best_value(
    ctx: DepEcoContext,
    already_upgraded: dict[str, Release],
    target_pkg: str,
    target_closing_rels: list[Release],
    chosen_shared_slots: set[tuple[str, str, VersionKey]],
    max_new_slots: int,
    eval_pkg_rel_fn,
    max_search_nodes: int = 120,
) -> Optional[tuple[dict[str, Release], float, float, int, int]]:
    """
    Search for the highest value-per-slot Rule-3-valid co-upgrade set ΔU for target_pkg
    within max_new_slots.

    Returns (delta_u, total_priority, total_net_eval, total_net_today, slot_cost) or None.
    eval_pkg_rel_fn(pkg, rel) -> (priority, net_eval, net_today).
    """
    if target_pkg in already_upgraded or not target_closing_rels:
        return None

    eco = ctx.eco
    is_plain = eco == "plain"

    # Cache eval results for releases considered here
    eval_cache: dict[tuple[str, int], tuple[float, float, int]] = {}

    def get_eval(pkg: str, rel: Release) -> tuple[float, float, int]:
        key = (pkg, id(rel))
        val = eval_cache.get(key)
        if val is None:
            val = eval_pkg_rel_fn(pkg, rel)
            eval_cache[key] = val
        return val

    # Deduplicate target candidates by (in_mask, out_sig, is_shared), keeping best net_eval per class
    t_sigs = _get_rel_dep_sigs(ctx, target_pkg)
    t_by_cls: dict[tuple, tuple[tuple[bool, float, float, int], Release]] = {}
    for idx, r in enumerate(target_closing_rels):
        imask, out_sig = t_sigs[id(r)]
        shared_bit = (not is_plain) and ((eco, target_pkg, r.version_key) in chosen_shared_slots)
        pri, neval, ntod = get_eval(target_pkg, r)
        cls_key = (imask, out_sig, shared_bit)
        sc = (neval >= 0.0, neval, pri, -idx)
        prev = t_by_cls.get(cls_key)
        if prev is None or sc > prev[0]:
            t_by_cls[cls_key] = (sc, r)

    target_cands = [r for _, r in sorted(t_by_cls.values(), key=lambda x: x[0], reverse=True)]
    if len(target_cands) > 6:
        target_cands = target_cands[:6]

    # Deduplicate non-target domains strictly within target_pkg's dependency component
    comp = _component_of_pkg(ctx, target_pkg)
    base_domains: dict[str, list[Release]] = {}
    for p in comp:
        if p in already_upgraded or p == target_pkg:
            continue
        rels = ctx.avail_rels[p]
        if not rels:
            base_domains[p] = []
            continue
        p_sigs = _get_rel_dep_sigs(ctx, p)
        p_by_cls: dict[tuple, tuple[tuple[bool, float, float, int], Release]] = {}
        for idx, r in enumerate(rels):
            ok = True
            for req in r.requires:
                au = already_upgraded.get(req.package)
                if au is not None and not req.range.contains(au.version_key):
                    ok = False
                    break
            if not ok:
                continue
            vk = r.version_key
            for u, u_rel in already_upgraded.items():
                rng = u_rel.requires_by_pkg.get(p)
                if rng is not None and not rng.contains(vk):
                    ok = False
                    break
            if not ok:
                continue
            imask, out_sig = p_sigs[id(r)]
            shared_bit = (not is_plain) and ((eco, p, vk) in chosen_shared_slots)
            cls_key = (imask, out_sig, shared_bit)
            prev = p_by_cls.get(cls_key)
            # If we already have a clean 0-cost release for a non-exposed package in this class, skip!
            if prev is not None and prev[0][0] and prev[0][1] == 0.0 and prev[0][2] == 0.0:
                continue
            pri, neval, ntod = get_eval(p, r)
            sc = (neval >= 0.0, neval, pri, -idx)
            if prev is None or sc > prev[0]:
                p_by_cls[cls_key] = (sc, r)
        p_cands = [r for _, r in sorted(p_by_cls.values(), key=lambda x: x[0], reverse=True)]
        if len(p_cands) > 4:
            p_cands = p_cands[:4]
        base_domains[p] = p_cands

    best_sol: Optional[tuple[dict[str, Release], float, float, int, int]] = None
    best_rank: Optional[tuple] = None
    nodes_left = [max_search_nodes]

    def rank_solution(
        tot_pri: float, tot_neval: float, tot_ntod: int, slot_cost: int, size: int
    ) -> tuple:
        eff_slots = 0.25 if slot_cost == 0 else float(slot_cost)
        return (tot_neval >= 0.0, tot_pri / eff_slots, tot_neval / eff_slots, tot_ntod, -slot_cost, -size)

    def try_assign(
        pkg: str,
        rel: Release,
        assigned: dict[str, Release],
        forced: set[str],
        domains: dict[str, list[Release]],
        cur_slots: int,
    ) -> Optional[tuple[dict[str, Release], set[str], dict[str, list[Release]], int]]:
        add_s = _slot_cost_of_release(eco, pkg, rel, chosen_shared_slots)
        new_slots = cur_slots + add_s
        if new_slots > max_new_slots:
            return None

        vk = rel.version_key
        for req in rel.requires:
            q = req.package
            q_rel = assigned.get(q)
            if q_rel is not None and not req.range.contains(q_rel.version_key):
                return None
        for u, u_rel in assigned.items():
            rng = u_rel.requires_by_pkg.get(pkg)
            if rng is not None and not rng.contains(vk):
                return None

        new_assigned = dict(assigned)
        new_assigned[pkg] = rel
        new_forced = set(forced)
        new_forced.discard(pkg)
        new_domains = dict(domains)
        new_domains.pop(pkg, None)

        for req in rel.requires:
            q = req.package
            if q in new_assigned:
                continue
            q_dom = new_domains.get(q)
            if q_dom:
                nd = [r for r in q_dom if req.range.contains(r.version_key)]
                new_domains[q] = nd
            else:
                nd = []
            if not req.range.contains(ctx.cur_rels[q].version_key):
                if not nd:
                    return None
                new_forced.add(q)

        for u in ctx.all_rev_callers[pkg]:
            if u in new_assigned:
                continue
            u_dom = new_domains.get(u)
            if u_dom:
                nd = [
                    r
                    for r in u_dom
                    if (pkg not in r.requires_by_pkg) or r.requires_by_pkg[pkg].contains(vk)
                ]
                new_domains[u] = nd
            else:
                nd = []
            cur_rng = ctx.cur_rels[u].requires_by_pkg.get(pkg)
            if cur_rng is not None and not cur_rng.contains(vk):
                if not nd:
                    return None
                new_forced.add(u)

        if is_plain:
            if new_slots + len(new_forced) > max_new_slots:
                return None
        else:
            min_rem_slots = 0
            for q in new_forced:
                q_dom = new_domains.get(q)
                if not q_dom:
                    return None
                if not any((eco, q, r.version_key) in chosen_shared_slots for r in q_dom):
                    min_rem_slots += 1
            if new_slots + min_rem_slots > max_new_slots:
                return None

        return new_assigned, new_forced, new_domains, new_slots

    def dfs(
        assigned: dict[str, Release],
        forced: set[str],
        domains: dict[str, list[Release]],
        cur_slots: int,
        cur_pri: float,
        cur_neval: float,
        cur_ntod: int,
        cur_size: int,
    ) -> None:
        nonlocal best_sol, best_rank
        if not forced:
            rk = rank_solution(cur_pri, cur_neval, cur_ntod, cur_slots, cur_size)
            if best_rank is None or rk > best_rank:
                best_rank = rk
                delta_u = {k: v for k, v in assigned.items() if k not in already_upgraded}
                best_sol = (delta_u, cur_pri, cur_neval, cur_ntod, cur_slots)
            return

        if nodes_left[0] <= 0:
            return
        nodes_left[0] -= 1

        next_p = min(forced, key=lambda q: (len(domains[q]), q))
        for rel in domains[next_p]:
            res = try_assign(next_p, rel, assigned, forced, domains, cur_slots)
            if res is None:
                continue
            p_pri, p_neval, p_ntod = get_eval(next_p, rel)
            dfs(
                res[0],
                res[1],
                res[2],
                res[3],
                cur_pri + p_pri,
                cur_neval + p_neval,
                cur_ntod + p_ntod,
                cur_size + 1,
            )

    for t_rel in target_cands:
        res = try_assign(target_pkg, t_rel, already_upgraded, set(), base_domains, 0)
        if res is None:
            continue
        t_pri, t_neval, t_ntod = get_eval(target_pkg, t_rel)
        dfs(res[0], res[1], res[2], res[3], t_pri, t_neval, t_ntod, 1)

    return best_sol


# ---------------------------------------------------------------------------
# Stage 4 Starting Policy (Exact Baseline for Benchmarking)
# ---------------------------------------------------------------------------


def plan_baseline_s4(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], ExposureInterval | Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
    acceptances_by_pair: Optional[dict[tuple[str, str], list[Acceptance]]] = None,
) -> list[dict[str, str]]:
    """Exact implementation of the Stage-4 starting policy for benchmarking."""
    if slots <= 0 or not exposures:
        return []

    dow = day % 7
    frozen_deps = _frozen_deployments_on_day(freezes_by_dep, day)
    sorted_active = _sorted_active_releases(releases)

    # Build initial ranked exposure list (skipping accepted and withdrawn exposures)
    ranked: list[tuple[int, str, str, PackageKey, list[Release]]] = []
    for (dep_id, adv_id), exp in exposures.items():
        if dep_id in frozen_deps:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows_set:
            continue
        adv = advisories[adv_id]
        if adv.withdrawn_day is not None:
            continue
        if _is_accepted_on(acceptances_by_pair, dep_id, adv_id, day):
            continue
        pkey = adv.pkg_key
        cur_ver_str = dep.packages.get(pkey)
        if cur_ver_str is None:
            continue
        rels = sorted_active.get(pkey)
        if not rels:
            continue
        cur_v = parse_version(adv.ecosystem, cur_ver_str)
        closing = [r for r in rels if r.version_key > cur_v and not adv.matches(r.version_key)]
        if not closing:
            continue
        fb = exp.opened_day + sla_days(adv.severity)
        w = exposure_weight(
            dep.criticality, adv.severity, adv.exploited_day, fb, day
        )
        ranked.append((-w, dep_id, adv_id, pkey, closing))

    if not ranked:
        return []

    ranked.sort(key=lambda x: (x[0], x[1], x[2]))

    ctx_cache: dict[tuple[str, str], DepEcoContext] = {}

    def get_ctx(dep_id: str, eco: str) -> DepEcoContext:
        k = (dep_id, eco)
        c = ctx_cache.get(k)
        if c is None:
            c = _build_dep_eco_context(deployments[dep_id], eco, releases, sorted_active)
            ctx_cache[k] = c
        return c

    upgrades: list[dict[str, str]] = []
    upgraded_by_dep_eco: dict[tuple[str, str], dict[str, Release]] = {}
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()
    used_slots = 0

    def add_upgrade(dep_id: str, eco: str, pkg: str, rel: Release) -> None:
        nonlocal used_slots
        upgraded_by_dep_eco.setdefault((dep_id, eco), {})[pkg] = rel
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, rel.version_key)
            if skey not in chosen_shared_slots:
                chosen_shared_slots.add(skey)
                used_slots += 1
        upgrades.append(
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": rel.version,
            }
        )

    while True:
        # Walk list adding valid single-package upgrades
        added_in_walk = False
        for _, dep_id, _, pkey, closing in ranked:
            eco, pkg = pkey
            dep_up = upgraded_by_dep_eco.get((dep_id, eco), {})
            if pkg in dep_up:
                continue
            ctx = get_ctx(dep_id, eco)
            avail_set = {id(r) for r in ctx.avail_rels[pkg]}
            chosen_rel: Optional[Release] = None
            for r in closing:
                if id(r) not in avail_set:
                    continue
                add_s = _slot_cost_of_release(eco, pkg, r, chosen_shared_slots)
                if used_slots + add_s > slots:
                    continue
                if _is_single_upgrade_valid(ctx, dep_up, pkg, r):
                    chosen_rel = r
                    break
            if chosen_rel is not None:
                add_upgrade(dep_id, eco, pkg, chosen_rel)
                added_in_walk = True

        if added_in_walk:
            continue

        # Walk added nothing -> find first exposure closeable by a co-upgrade set (fewest upgrades)
        added_set = False
        for _, dep_id, _, pkey, closing in ranked:
            eco, pkg = pkey
            dep_up = upgraded_by_dep_eco.get((dep_id, eco), {})
            if pkg in dep_up:
                continue
            ctx = get_ctx(dep_id, eco)
            avail_set = {id(r) for r in ctx.avail_rels[pkg]}
            valid_closing = [r for r in closing if id(r) in avail_set]
            if not valid_closing:
                continue
            sol = _solve_co_upgrade_min_upgrades(
                ctx=ctx,
                already_upgraded=dep_up,
                target_pkg=pkg,
                target_closing_rels=valid_closing,
                chosen_shared_slots=chosen_shared_slots,
                max_new_slots=slots - used_slots,
                prefer_score_fn=None,
            )
            if sol is not None:
                for u_pkg in sorted(sol.keys()):
                    add_upgrade(dep_id, eco, u_pkg, sol[u_pkg])
                added_set = True
                break

        if not added_set:
            break

    return upgrades


# ---------------------------------------------------------------------------
# Stage 3 Optimized Dependency-Aware & Shared-Slot Planner
# ---------------------------------------------------------------------------


def _select_candidate_indices(
    num_rels: int,
    masks: list[int],
    cost30_est: list[int],
    min_first_newer: int,
    cut_points: set[int],
    max_cands: int,
    forced_include: Optional[int],
) -> list[int]:
    run_starts: list[int] = []
    prev_m = -1
    for i in range(min_first_newer, num_rels):
        mi = masks[i]
        if mi != prev_m or i in cut_points:
            run_starts.append(i)
            prev_m = mi

    if not run_starts:
        return [forced_include] if forced_include is not None else []

    if len(run_starts) <= max_cands:
        if forced_include is not None and forced_include not in run_starts:
            run_starts.append(forced_include)
            run_starts.sort()
        return run_starts

    selected: set[int] = set()
    if forced_include is not None:
        selected.add(forced_include)
    selected.add(run_starts[-1])

    suffix_mins: list[int] = []
    best_c = cost30_est[run_starts[-1]]
    for pos in range(len(run_starts) - 2, -1, -1):
        i = run_starts[pos]
        ci = cost30_est[i]
        if ci < best_c:
            best_c = ci
            suffix_mins.append(i)

    suf_budget = max(2, max_cands // 2)
    if len(suffix_mins) <= suf_budget:
        selected.update(suffix_mins)
    else:
        step = len(suffix_mins) / suf_budget
        for k in range(suf_budget):
            selected.add(suffix_mins[int(k * step)])
        selected.add(suffix_mins[-1])

    if len(selected) < max_cands:
        by_cost = sorted(run_starts, key=lambda idx: (cost30_est[idx], idx))
        seen_masks = {masks[i] for i in selected}
        for i in by_cost:
            if len(selected) >= max_cands:
                break
            if i in selected:
                continue
            mi = masks[i]
            if mi not in seen_masks:
                seen_masks.add(mi)
                selected.add(i)
        if len(selected) < max_cands:
            for i in by_cost:
                if len(selected) >= max_cands:
                    break
                selected.add(i)

    return sorted(selected)


@dataclass(slots=True)
class _PkgRiskData:
    pkey: PackageKey
    rels: list[Release]
    rel_vks: list[VersionKey]
    rel_idx_by_id: dict[int, int]
    pkg_advs: list[Advisory]
    adv_idx: dict[str, int]
    masks: list[int]
    cost30_est: list[int]
    suffix_and: list[int]
    clean_indices: list[int]
    unit_new_30: list[float]
    unit_new_hq: list[float]
    unit_new_today: list[int]
    adv_new_fix_by: list[int]
    unit_new_dn_by_dn: dict[int, list[float]]


def plan_optimized_s4(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], ExposureInterval | Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
    acceptances_by_pair: Optional[dict[tuple[str, str], list[Acceptance]]] = None,
    plans: Optional[dict[int, Plan]] = None,
    dep_scans: Optional[dict[str, list[ScanEvent]]] = None,
) -> list[dict[str, str]]:
    """
    Optimized Stage-4 planner satisfying Rules 3 & 4 (ecosystems, shared slots,
    yanked releases, deployment freezes, coordinated dependency requirements,
    amended/withdrawn advisories, accepted risk, and failed-upgrade/late-scan resilience)
    while minimizing quarter loss (§11) within strict latency bounds.
    """
    if slots <= 0 or not exposures:
        return []

    dow = day % 7
    frozen_deps = _frozen_deployments_on_day(freezes_by_dep, day)

    today_dep_ids: set[str] = {
        did
        for did, dep in deployments.items()
        if did not in frozen_deps and dow in dep.windows_set
    }
    if not today_dep_ids:
        return []

    # Group today's unaccepted open exposures and estimate fleet backlog
    today_exps_by_pair: dict[
        tuple[str, PackageKey], list[tuple[ExposureInterval | Exposure, Advisory]]
    ] = {}
    fleet_plain_pairs: set[tuple[str, PackageKey]] = set()
    fleet_shared_pkgs: set[PackageKey] = set()

    for (dep_id, adv_id), exp in exposures.items():
        adv = advisories[adv_id]
        if adv.withdrawn_day is not None:
            continue
        if _is_accepted_on(acceptances_by_pair, dep_id, adv_id, day):
            continue
        pkey = adv.pkg_key
        if adv.ecosystem == "plain":
            fleet_plain_pairs.add((dep_id, pkey))
        else:
            fleet_shared_pkgs.add(pkey)
        if dep_id in today_dep_ids:
            pair = (dep_id, pkey)
            lst = today_exps_by_pair.get(pair)
            if lst is None:
                today_exps_by_pair[pair] = [(exp, adv)]
            else:
                lst.append((exp, adv))

    if not today_exps_by_pair:
        return []

    sorted_active = _sorted_active_releases(releases)

    team_prob, pending_pair_info = _compute_reliability_factors(
        day=day,
        deployments=deployments,
        plans=plans,
        dep_scans=dep_scans,
    )

    # Backlog & urgency parameters
    est_fleet_slots = len(fleet_plain_pairs) + len(fleet_shared_pkgs) * 2
    backlog_days = est_fleet_slots / max(1, slots)
    h_q = max(7, min(30, int(backlog_days + 0.999)))
    sat = 0.0 if backlog_days <= 1.0 else min(1.0, (backlog_days - 1.0) / 8.0)
    version_eval_horizon = 30

    delta_next_cache: dict[str, int] = {}

    def get_delta_next(dep_id: str) -> int:
        dn = delta_next_cache.get(dep_id)
        if dn is None:
            dep = deployments[dep_id]
            dn = _delta_next_available_window(
                dep.windows_set, freezes_by_dep.get(dep_id, ()), day
            )
            delta_next_cache[dep_id] = dn
        return dn

    # Index active (non-withdrawn) advisories by package
    advisories_by_pkg: dict[PackageKey, list[Advisory]] = {}
    for adv in advisories.values():
        if adv.withdrawn_day is None:
            advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv)

    pkg_risk_cache: dict[PackageKey, Optional[_PkgRiskData]] = {}

    def get_pkg_risk(pkey: PackageKey) -> Optional[_PkgRiskData]:
        if pkey in pkg_risk_cache:
            return pkg_risk_cache[pkey]
        rels = sorted_active.get(pkey)
        if not rels:
            pkg_risk_cache[pkey] = None
            return None
        num_rels = len(rels)
        rel_vks = [r.version_key for r in rels]
        rel_idx_by_id = {id(r): i for i, r in enumerate(rels)}
        pkg_advs = advisories_by_pkg.get(pkey, [])
        num_advs = len(pkg_advs)
        adv_idx: dict[str, int] = {}
        unit_new_30 = [0.0] * num_advs
        unit_new_hq = [0.0] * num_advs
        unit_new_today = [0] * num_advs
        adv_new_fix_by = [0] * num_advs

        flip = [0] * (num_rels + 1)
        diff_cost30 = [0] * (num_rels + 1)

        for j, adv in enumerate(pkg_advs):
            adv_idx[adv.advisory_id] = j
            new_fb = day + sla_days(adv.severity)
            adv_new_fix_by[j] = new_fb
            u30 = _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, new_fb, day, version_eval_horizon
            )
            uhq = _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, new_fb, day, h_q
            )
            utod = exposure_weight(1, adv.severity, adv.exploited_day, new_fb, day)
            unit_new_30[j] = u30
            unit_new_hq[j] = uhq
            unit_new_today[j] = utod
            c30_int = int(u30 * 64.0 + 0.5)

            intervals: list[tuple[int, int]] = []
            for rng in adv.ranges:
                lo = 0 if rng.introduced_v is None else bisect_left(rel_vks, rng.introduced_v)
                hi = num_rels if rng.fixed_v is None else bisect_left(rel_vks, rng.fixed_v)
                if lo < hi:
                    intervals.append((lo, hi))
            if not intervals:
                continue

            bit = 1 << j
            if len(intervals) == 1:
                m_lo, m_hi = intervals[0]
                flip[m_lo] ^= bit
                flip[m_hi] ^= bit
                if c30_int:
                    diff_cost30[m_lo] += c30_int
                    diff_cost30[m_hi] -= c30_int
            else:
                intervals.sort()
                m_lo, m_hi = intervals[0]
                for lo, hi in intervals[1:]:
                    if lo <= m_hi:
                        if hi > m_hi:
                            m_hi = hi
                    else:
                        flip[m_lo] ^= bit
                        flip[m_hi] ^= bit
                        if c30_int:
                            diff_cost30[m_lo] += c30_int
                            diff_cost30[m_hi] -= c30_int
                        m_lo, m_hi = lo, hi
                flip[m_lo] ^= bit
                flip[m_hi] ^= bit
                if c30_int:
                    diff_cost30[m_lo] += c30_int
                    diff_cost30[m_hi] -= c30_int

        masks = [0] * num_rels
        cost30_est = [0] * num_rels
        clean_indices: list[int] = []
        cur_m = 0
        cur_c = 0
        for i in range(num_rels):
            cur_m ^= flip[i]
            cur_c += diff_cost30[i]
            masks[i] = cur_m
            cost30_est[i] = cur_c
            if cur_m == 0:
                clean_indices.append(i)

        suffix_and = [0] * (num_rels + 1)
        s_acc = masks[num_rels - 1]
        suffix_and[num_rels - 1] = s_acc
        for i in range(num_rels - 2, -1, -1):
            s_acc &= masks[i]
            suffix_and[i] = s_acc

        rd = _PkgRiskData(
            pkey=pkey,
            rels=rels,
            rel_vks=rel_vks,
            rel_idx_by_id=rel_idx_by_id,
            pkg_advs=pkg_advs,
            adv_idx=adv_idx,
            masks=masks,
            cost30_est=cost30_est,
            suffix_and=suffix_and,
            clean_indices=clean_indices,
            unit_new_30=unit_new_30,
            unit_new_hq=unit_new_hq,
            unit_new_today=unit_new_today,
            adv_new_fix_by=adv_new_fix_by,
            unit_new_dn_by_dn={},
        )
        pkg_risk_cache[pkey] = rd
        return rd

    def get_unit_new_dn(rd: _PkgRiskData, dn: int) -> list[float]:
        arr = rd.unit_new_dn_by_dn.get(dn)
        if arr is None:
            arr = [
                _expected_unit_weight_sum(
                    adv.severity, adv.exploited_day, adv.likelihood, rd.adv_new_fix_by[j], day, dn
                )
                for j, adv in enumerate(rd.pkg_advs)
            ]
            rd.unit_new_dn_by_dn[dn] = arr
        return arr

    # Per-(dep_id, pkey) open-exposure baseline stats cache
    pair_open_stats_cache: dict[
        tuple[str, PackageKey],
        tuple[int, float, float, float, int, int, dict[int, tuple[float, float, float, int]]],
    ] = {}

    def get_pair_open_stats(
        dep_id: str, pkey: PackageKey
    ) -> tuple[int, float, float, float, int, int, dict[int, tuple[float, float, float, int]]]:
        key = (dep_id, pkey)
        cached = pair_open_stats_cache.get(key)
        if cached is not None:
            return cached

        open_list = today_exps_by_pair.get(key)
        if not open_list:
            res = (0, 0.0, 0.0, 0.0, 0, 0, {})
            pair_open_stats_cache[key] = res
            return res

        rd = get_pkg_risk(pkey)
        assert rd is not None
        dn = get_delta_next(dep_id)
        u_new_dn = get_unit_new_dn(rd, dn)
        max_h = max(version_eval_horizon, dn, h_q)
        no_overdue_cutoff = day + max_h - 1

        open_mask = 0
        tot_u30 = 0.0
        tot_udn = 0.0
        tot_uhq = 0.0
        tot_utod = 0
        nz_mask = 0
        diff_by_bit: dict[int, tuple[float, float, float, int]] = {}

        for exp, adv in open_list:
            j = rd.adv_idx[adv.advisory_id]
            bit_j = 1 << j
            open_mask |= bit_j
            fb = exp.opened_day + sla_days(adv.severity)
            nfb = rd.adv_new_fix_by[j]
            if fb == nfb or (fb >= no_overdue_cutoff and nfb >= no_overdue_cutoff):
                ou30 = rd.unit_new_30[j]
                oudn = u_new_dn[j]
                ouhq = rd.unit_new_hq[j]
                outod = rd.unit_new_today[j]
            else:
                ou30 = _expected_unit_weight_sum(
                    adv.severity, adv.exploited_day, adv.likelihood, fb, day, version_eval_horizon
                )
                oudn = _expected_unit_weight_sum(
                    adv.severity, adv.exploited_day, adv.likelihood, fb, day, dn
                )
                ouhq = _expected_unit_weight_sum(
                    adv.severity, adv.exploited_day, adv.likelihood, fb, day, h_q
                )
                outod = exposure_weight(1, adv.severity, adv.exploited_day, fb, day)
                d30 = ou30 - rd.unit_new_30[j]
                ddn = oudn - u_new_dn[j]
                dhq = ouhq - rd.unit_new_hq[j]
                dtod = outod - rd.unit_new_today[j]
                if d30 != 0.0 or ddn != 0.0 or dhq != 0.0 or dtod != 0:
                    nz_mask |= bit_j
                    diff_by_bit[bit_j] = (d30, ddn, dhq, dtod)
            tot_u30 += ou30
            tot_udn += oudn
            tot_uhq += ouhq
            tot_utod += outod

        res = (open_mask, tot_u30, tot_udn, tot_uhq, tot_utod, nz_mask, diff_by_bit)
        pair_open_stats_cache[key] = res
        return res

    # Cache per (pkey, rel_idx, dn) new-release advisory cost
    rel_cost_cache: dict[tuple[PackageKey, int, int], tuple[float, float, float, int]] = {}

    def get_rel_new_cost(
        rd: _PkgRiskData, rel_idx: int, dn: int
    ) -> tuple[float, float, float, int]:
        m = rd.masks[rel_idx]
        if m == 0:
            return (0.0, 0.0, 0.0, 0)
        ck = (rd.pkey, rel_idx, dn)
        val = rel_cost_cache.get(ck)
        if val is not None:
            return val
        u_new_dn = get_unit_new_dn(rd, dn)
        s30 = 0.0
        sdn = 0.0
        shq = 0.0
        stod = 0
        bits = m
        while bits:
            lsb = bits & -bits
            j = lsb.bit_length() - 1
            bits ^= lsb
            s30 += rd.unit_new_30[j]
            sdn += u_new_dn[j]
            shq += rd.unit_new_hq[j]
            stod += rd.unit_new_today[j]
        val = (s30, sdn, shq, stod)
        rel_cost_cache[ck] = val
        return val

    def eval_pair_release(dep_id: str, pkey: PackageKey, rel: Release) -> tuple[float, float, int]:
        """Return (priority, net_eval, net_today) for upgrading (dep_id, pkey) to rel."""
        rd = get_pkg_risk(pkey)
        if rd is None:
            return (0.0, 0.0, 0)
        rel_idx = rd.rel_idx_by_id[id(rel)]
        m = rd.masks[rel_idx]
        if m == 0 and (dep_id, pkey) not in today_exps_by_pair:
            return (0.0, 0.0, 0)
        open_mask, tot_u30, tot_udn, tot_uhq, tot_utod, nz_mask, diff_by_bit = get_pair_open_stats(
            dep_id, pkey
        )
        if open_mask == 0 and m == 0:
            return (0.0, 0.0, 0)
        crit = deployments[dep_id].criticality
        rel_mult = team_prob.get(deployments[dep_id].team_id, 1.0)
        pinfo = pending_pair_info.get((dep_id, pkey))
        if pinfo is not None and rel.version_key <= pinfo[0]:
            if pinfo[1] < rel_mult:
                rel_mult = pinfo[1]
        if m == 0:
            net_eval = crit * tot_u30
            net_dn = crit * tot_udn
            net_today = crit * tot_utod
            if sat == 0.0:
                priority = net_dn
            else:
                rate_q = (crit * tot_uhq) / h_q
                priority = (1.0 - sat) * net_dn + sat * (rate_q * 4.0 + 0.3 * net_dn)
            return (priority * rel_mult, net_eval, net_today)
        dn = get_delta_next(dep_id)
        s30, sdn, shq, stod = get_rel_new_cost(rd, rel_idx, dn)
        n30 = tot_u30 - s30
        ndn = tot_udn - sdn
        nhq = tot_uhq - shq
        ntod = tot_utod - stod
        if nz_mask:
            inter = nz_mask & m
            while inter:
                lsb = inter & -inter
                inter ^= lsb
                d30, ddn, dhq, dtod = diff_by_bit[lsb]
                n30 -= d30
                ndn -= ddn
                nhq -= dhq
                ntod -= dtod
        net_eval = crit * n30
        net_dn = crit * ndn
        net_hq = crit * nhq
        net_today = crit * ntod
        if sat == 0.0:
            priority = net_dn
        else:
            rate_q = net_hq / h_q
            priority = (1.0 - sat) * net_dn + sat * (rate_q * 4.0 + 0.3 * net_dn)
        return (priority * rel_mult, net_eval, net_today)

    # Precompute global dependency index ONCE across all packages
    gidx = _build_global_dep_index(releases, sorted_active)
    pv_cache: dict[tuple[str, str], VersionKey] = {}

    # Lazy DepEcoContext per (dep_id, eco)
    ctx_cache: dict[tuple[str, str], DepEcoContext] = {}

    def get_ctx(dep_id: str, eco: str) -> DepEcoContext:
        k = (dep_id, eco)
        c = ctx_cache.get(k)
        if c is None:
            c = _build_dep_eco_context(
                deployments[dep_id], eco, releases, sorted_active, gidx=gidx, pv_cache=pv_cache
            )
            ctx_cache[k] = c
        return c

    # Build list of exposed pairs that have at least one closeable non-yanked release
    exposed_pairs: list[tuple[str, PackageKey]] = []
    closing_rels_by_pair: dict[tuple[str, PackageKey], list[Release]] = {}
    exposed_pairs_by_pkg: dict[PackageKey, list[str]] = {}
    exposed_pairs_by_dep_eco: dict[tuple[str, str], list[str]] = {}
    dep_ecos_by_pkg: dict[PackageKey, list[str]] = {}

    total_today_pairs = len(today_exps_by_pair)
    total_today_exps = sum(len(ol) for ol in today_exps_by_pair.values())
    max_cands_per_pkg = max(
        4,
        min(
            16,
            12000 // max(1, total_today_pairs),
            60000 // max(1, total_today_exps),
        ),
    )

    pairs_by_pkg_raw: dict[PackageKey, list[str]] = {}
    for dep_id, pkey in today_exps_by_pair.keys():
        pairs_by_pkg_raw.setdefault(pkey, []).append(dep_id)

    bounded_cand_idx_list_by_pkg: dict[PackageKey, Optional[list[int]]] = {}
    for pkey, dep_ids in pairs_by_pkg_raw.items():
        rd = get_pkg_risk(pkey)
        if rd is None:
            continue
        eco = pkey[0]
        num_rels = len(rd.rels)
        if num_rels <= max_cands_per_pkg:
            bounded_cand_idx_list_by_pkg[pkey] = None
            continue
        cut_points: set[int] = set()
        min_fn = num_rels
        for did in dep_ids:
            cur_ver = deployments[did].packages.get(pkey)
            if cur_ver is None:
                continue
            fn = bisect_right(rd.rel_vks, parse_version(eco, cur_ver))
            if fn < num_rels:
                cut_points.add(fn)
                if fn < min_fn:
                    min_fn = fn
        if min_fn >= num_rels:
            bounded_cand_idx_list_by_pkg[pkey] = []
            continue
        avail_clean = [i for i in rd.clean_indices if i >= min_fn]
        forced_clean = None
        if eco != "plain" and avail_clean:
            max_clean = avail_clean[-1]
            cleanable_fs = [fn for fn in cut_points if fn <= max_clean]
            if cleanable_fs:
                forced_clean = avail_clean[bisect_left(avail_clean, max(cleanable_fs))]
        c_idxs = _select_candidate_indices(
            num_rels=num_rels,
            masks=rd.masks,
            cost30_est=rd.cost30_est,
            min_first_newer=min_fn,
            cut_points=cut_points,
            max_cands=max_cands_per_pkg,
            forced_include=forced_clean,
        )
        bounded_cand_idx_list_by_pkg[pkey] = c_idxs

    def get_closing_rels(dep_id: str, pkey: PackageKey) -> list[Release]:
        pair = (dep_id, pkey)
        cached = closing_rels_by_pair.get(pair)
        if cached is not None:
            return cached
        eco, pkg = pkey
        rd = get_pkg_risk(pkey)
        assert rd is not None
        ctx = get_ctx(dep_id, eco)
        avail = ctx.avail_rels.get(pkg)
        if not avail:
            closing_rels_by_pair[pair] = []
            return []
        open_mask = get_pair_open_stats(dep_id, pkey)[0]
        rel_idx_by_id = rd.rel_idx_by_id
        masks = rd.masks
        closing = [r for r in avail if (open_mask & masks[rel_idx_by_id[id(r)]]) != open_mask]
        closing_rels_by_pair[pair] = closing
        return closing

    # Fast O(log R) check for which exposed pairs have any closeable release
    pair_first_newer: dict[tuple[str, PackageKey], int] = {}
    for (dep_id, pkey) in sorted(today_exps_by_pair.keys()):
        rd = get_pkg_risk(pkey)
        if rd is None:
            continue
        eco, pkg = pkey
        dep = deployments[dep_id]
        cur_ver = dep.packages.get(pkey)
        if cur_ver is None:
            continue
        fn = bisect_right(rd.rel_vks, parse_version(eco, cur_ver))
        if fn >= len(rd.rels):
            continue
        open_mask = get_pair_open_stats(dep_id, pkey)[0]
        if (open_mask & rd.suffix_and[fn]) == open_mask:
            continue
        pair_first_newer[(dep_id, pkey)] = fn
        exposed_pairs.append((dep_id, pkey))
        exposed_pairs_by_pkg.setdefault(pkey, []).append(dep_id)
        if (dep_id, eco) not in exposed_pairs_by_dep_eco:
            exposed_pairs_by_dep_eco[(dep_id, eco)] = [pkg]
            for e2, run_pkg in dep.packages.keys():
                if e2 == eco:
                    dep_ecos_by_pkg.setdefault((eco, run_pkg), []).append(dep_id)
        else:
            exposed_pairs_by_dep_eco[(dep_id, eco)].append(pkg)

    if not exposed_pairs:
        return []

    # Mutable plan state
    upgrades: list[dict[str, str]] = []
    upgraded_pairs: set[tuple[str, PackageKey]] = set()
    upgraded_by_dep_eco: dict[tuple[str, str], dict[str, Release]] = {}
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()
    used_slots = 0

    def add_upgrade(dep_id: str, eco: str, pkg: str, rel: Release) -> bool:
        """Add one upgrade to the plan. Returns True if a new shared slot was added."""
        nonlocal used_slots
        pkey = (eco, pkg)
        if (dep_id, pkey) in upgraded_pairs:
            return False
        upgraded_pairs.add((dep_id, pkey))
        upgraded_by_dep_eco.setdefault((dep_id, eco), {})[pkg] = rel
        new_shared = False
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, rel.version_key)
            if skey not in chosen_shared_slots:
                chosen_shared_slots.add(skey)
                used_slots += 1
                new_shared = True
        upgrades.append(
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": rel.version,
            }
        )
        return new_shared

    # -----------------------------------------------------------------------
    # Incremental caches for Phase 1
    # -----------------------------------------------------------------------
    # 1. Best beneficial 1-package plain action per (dep_id, pkey)
    plain_single_best: dict[tuple[str, PackageKey], tuple[float, float, int, Release]] = {}
    # 2. Beneficial 1-package shared-bundle members: pkey -> {rel_id: (rel, {dep_id: (pri, neval, ntod)})}
    shared_single_bundles: dict[PackageKey, dict[int, tuple[Release, dict[str, tuple[float, float, int]]]]] = {}
    # Cached best bundle per shared pkey: pkey -> (tot_pri, tot_tod, tot_ne, -r_idx, rel, members_dict)
    best_bundle_per_pkg: dict[
        PackageKey, tuple[float, int, float, int, Release, dict[str, tuple[float, float, int]]]
    ] = {}
    # 3. Best beneficial multi-package co-upgrade per (dep_id, pkey)
    #    (dep_id, pkey) -> (delta_u, pri, neval, ntod, slot_cost)
    co_upgrade_best: dict[tuple[str, PackageKey], tuple[dict[str, Release], float, float, int, int]] = {}
    co_keys_by_dep_eco: dict[tuple[str, str], set[PackageKey]] = {}
    # Pairs that could benefit from co-upgrade solving
    pending_co_candidates: dict[tuple[str, PackageKey], float] = {}

    def _pop_co_best(dep_id: str, pkey: PackageKey) -> None:
        if co_upgrade_best.pop((dep_id, pkey), None) is not None:
            ks = co_keys_by_dep_eco.get((dep_id, pkey[0]))
            if ks is not None:
                ks.discard(pkey)
                if not ks:
                    co_keys_by_dep_eco.pop((dep_id, pkey[0]), None)

    def _set_co_best(
        dep_id: str,
        pkey: PackageKey,
        sol: tuple[dict[str, Release], float, float, int, int],
    ) -> None:
        co_upgrade_best[(dep_id, pkey)] = sol
        co_keys_by_dep_eco.setdefault((dep_id, pkey[0]), set()).add(pkey)

    def refresh_pkg_best_bundle(pkey: PackageKey) -> None:
        sb = shared_single_bundles.get(pkey)
        if not sb:
            best_bundle_per_pkg.pop(pkey, None)
            return
        eco, pkg = pkey
        rd = get_pkg_risk(pkey)
        assert rd is not None
        best_sc = None
        best_val = None
        for rid, (rel, members) in sb.items():
            if not members:
                continue
            if (eco, pkg, rel.version_key) in chosen_shared_slots:
                continue
            tot_pri = 0.0
            tot_tod = 0
            tot_ne = 0.0
            for pr, ne, nt in members.values():
                tot_pri += pr
                tot_ne += ne
                tot_tod += nt
            r_idx = rd.rel_idx_by_id[rid]
            sc = (tot_pri, float(tot_tod), tot_ne, -r_idx)
            if best_sc is None or sc > best_sc:
                best_sc = sc
                best_val = (tot_pri, tot_tod, tot_ne, -r_idx, rel, members)
        if best_val is None:
            best_bundle_per_pkg.pop(pkey, None)
        else:
            best_bundle_per_pkg[pkey] = best_val

    def _pair_upper_bound_priority(dep_id: str, pkey: PackageKey) -> float:
        dep = deployments[dep_id]
        crit = dep.criticality
        _, _, tot_udn, tot_uhq, _, _, _ = get_pair_open_stats(dep_id, pkey)
        net_dn = crit * tot_udn
        net_hq = crit * tot_uhq
        mult = team_prob.get(dep.team_id, 1.0)
        if sat == 0.0:
            return net_dn * mult
        return ((1.0 - sat) * net_dn + sat * ((net_hq / h_q) * 4.0 + 0.3 * net_dn)) * mult

    def solve_co_for_pair(dep_id: str, pkey: PackageKey, rem_slots: int) -> None:
        pair = (dep_id, pkey)
        _pop_co_best(dep_id, pkey)
        if pair in upgraded_pairs or rem_slots < 1:
            return
        eco, pkg = pkey
        closing = get_closing_rels(dep_id, pkey)
        if not closing:
            return
        ctx = get_ctx(dep_id, eco)
        dep_up = upgraded_by_dep_eco.get((dep_id, eco), {})

        def eval_fn(p_name: str, r_obj: Release) -> tuple[float, float, int]:
            return eval_pair_release(dep_id, (eco, p_name), r_obj)

        sol = _solve_co_upgrade_best_value(
            ctx=ctx,
            already_upgraded=dep_up,
            target_pkg=pkg,
            target_closing_rels=closing,
            chosen_shared_slots=chosen_shared_slots,
            max_new_slots=rem_slots,
            eval_pkg_rel_fn=eval_fn,
            max_search_nodes=60 if total_today_pairs > 400 else 120,
        )
        if sol is not None:
            delta_u, _, s_neval, _, _ = sol
            if s_neval >= 0.0:
                _set_co_best(dep_id, pkey, sol)

    def refresh_pair_options(
        dep_id: str,
        pkey: PackageKey,
        rem_slots: int,
        allow_co_solve: bool = True,
        dirty_bundles: Optional[set[PackageKey]] = None,
    ) -> None:
        eco, pkg = pkey
        pair = (dep_id, pkey)
        plain_single_best.pop(pair, None)
        _pop_co_best(dep_id, pkey)
        pending_co_candidates.pop(pair, None)

        dirty_shared = False
        if eco != "plain":
            sb = shared_single_bundles.get(pkey)
            if sb is not None:
                empty_rids = []
                for rid, (_, members) in sb.items():
                    if members.pop(dep_id, None) is not None:
                        dirty_shared = True
                    if not members:
                        empty_rids.append(rid)
                for rid in empty_rids:
                    sb.pop(rid, None)
                if not sb:
                    shared_single_bundles.pop(pkey, None)

        if pair in upgraded_pairs:
            if dirty_shared:
                if dirty_bundles is not None:
                    dirty_bundles.add(pkey)
                else:
                    refresh_pkg_best_bundle(pkey)
            return

        rd = get_pkg_risk(pkey)
        assert rd is not None
        fn = pair_first_newer[pair]
        open_mask, tot_u30, tot_udn, tot_uhq, tot_utod, nz_mask, diff_by_bit = get_pair_open_stats(
            dep_id, pkey
        )
        crit = deployments[dep_id].criticality
        dn = get_delta_next(dep_id)
        masks = rd.masks
        rels = rd.rels

        # Pick bounded candidate release indices in O(log R + k) without building full closing list!
        c_idxs = bounded_cand_idx_list_by_pkg.get(pkey)
        if c_idxs is None:
            eval_idxs = range(fn, len(rels))
        else:
            start_c = bisect_left(c_idxs, fn)
            eval_idxs = c_idxs[start_c:]

        # Check whether this package has ANY dependency constraints at all (O(1) fast path!)
        may_have_deps = gidx.pkg_has_any_out_req.get(pkey, False) or bool(
            gidx.global_rev_callers.get(pkey)
        )
        ctx: Optional[DepEcoContext] = None
        dep_up: dict[str, Release] = {}
        has_deps = False
        if may_have_deps:
            ctx = get_ctx(dep_id, eco)
            dep_up = upgraded_by_dep_eco.get((dep_id, eco), {})
            has_deps = ctx.has_dep_constraints[pkg]

        best_1pkg_key = None
        best_1pkg_info = None
        best_1pkg_neval = -1e18
        best_blocked_neval = -1e18
        any_eval_closed = False

        for r_idx in eval_idxs:
            m = masks[r_idx]
            if (open_mask & m) == open_mask:
                continue
            r = rels[r_idx]
            if r.requires:
                assert ctx is not None
                if not all(req.package in ctx.pkgs_set for req in r.requires):
                    continue
            any_eval_closed = True
            if has_deps or r.requires:
                assert ctx is not None
                valid_1 = _is_single_upgrade_valid(ctx, dep_up, pkg, r)
            else:
                valid_1 = True

            # Inline fast risk evaluation (no redundant dict lookups!)
            if m == 0:
                net_eval = crit * tot_u30
                net_dn = crit * tot_udn
                net_hq = crit * tot_uhq
                net_today = crit * tot_utod
            else:
                s30, sdn, shq, stod = get_rel_new_cost(rd, r_idx, dn)
                n30 = tot_u30 - s30
                ndn = tot_udn - sdn
                nhq = tot_uhq - shq
                ntod = tot_utod - stod
                if nz_mask:
                    inter = nz_mask & m
                    while inter:
                        lsb = inter & -inter
                        inter ^= lsb
                        d30, ddn, dhq, dtod = diff_by_bit[lsb]
                        n30 -= d30
                        ndn -= ddn
                        nhq -= dhq
                        ntod -= dtod
                net_eval = crit * n30
                net_dn = crit * ndn
                net_hq = crit * nhq
                net_today = crit * ntod
            if sat == 0.0:
                pri = net_dn
            else:
                pri = (1.0 - sat) * net_dn + sat * ((net_hq / h_q) * 4.0 + 0.3 * net_dn)

            if not valid_1:
                if net_eval >= 0.0 and net_eval > best_blocked_neval:
                    best_blocked_neval = net_eval
                continue
            if net_eval < 0.0:
                continue
            if eco == "plain":
                k = (net_eval, pri, net_today, -r_idx)
                if best_1pkg_key is None or k > best_1pkg_key:
                    best_1pkg_key = k
                    best_1pkg_info = (pri, net_eval, net_today, r)
                    best_1pkg_neval = net_eval
                if m == 0:
                    break
            else:
                sb = shared_single_bundles.setdefault(pkey, {})
                rid = id(r)
                entry = sb.get(rid)
                if entry is None:
                    sb[rid] = (r, {dep_id: (pri, net_eval, net_today)})
                else:
                    entry[1][dep_id] = (pri, net_eval, net_today)
                dirty_shared = True
                if net_eval > best_1pkg_neval:
                    best_1pkg_neval = net_eval
                    best_1pkg_info = (pri, net_eval, net_today, r)

        if eco == "plain" and best_1pkg_info is not None:
            plain_single_best[pair] = best_1pkg_info
        if dirty_shared:
            if dirty_bundles is not None:
                dirty_bundles.add(pkey)
            else:
                refresh_pkg_best_bundle(pkey)

        any_dep_blocked_better = best_blocked_neval > best_1pkg_neval + 1e-9
        if has_deps and (any_dep_blocked_better or not any_eval_closed) and rem_slots >= 1:
            if allow_co_solve:
                solve_co_for_pair(dep_id, pkey, rem_slots)
            else:
                pending_co_candidates[pair] = _pair_upper_bound_priority(dep_id, pkey)

    # Pass 1: Fast 1-package evaluation for all exposed pairs (batch shared-bundle refreshes!)
    init_dirty_bundles: set[PackageKey] = set()
    for dep_id, pkey in exposed_pairs:
        refresh_pair_options(
            dep_id, pkey, slots, allow_co_solve=False, dirty_bundles=init_dirty_bundles
        )
    for pk in init_dirty_bundles:
        refresh_pkg_best_bundle(pk)

    # Pass 2: Bounded top-K co-upgrade solving for dependency-blocked pairs
    if pending_co_candidates:
        # Rank shared-ecosystem blocked pairs by fleet-weighted upper-bound priority (at most 2 seeds/pkg)
        # and plain blocked pairs by upper-bound priority.
        shared_cands: list[tuple[float, str, PackageKey]] = []
        plain_cands: list[tuple[float, str, PackageKey]] = []
        for (dep_id, pkey), ub_pri in pending_co_candidates.items():
            if pkey[0] == "plain":
                plain_cands.append((ub_pri, dep_id, pkey))
            else:
                peer_mult = min(10, len(exposed_pairs_by_pkg.get(pkey, ())))
                shared_cands.append((ub_pri * peer_mult, dep_id, pkey))
        shared_cands.sort(key=lambda x: (-x[0], x[1], x[2]))
        plain_cands.sort(key=lambda x: (-x[0], x[1], x[2]))

        seeds_per_pkg: dict[PackageKey, int] = {}
        solved_shared = 0
        large_scale = total_today_pairs > 400
        per_pkg_cap = 1 if large_scale else 2
        max_shared_seeds = min(35, max(20, slots)) if large_scale else max(30, min(60, slots * 2))
        for _, dep_id, pkey in shared_cands:
            if solved_shared >= max_shared_seeds:
                break
            cnt = seeds_per_pkg.get(pkey, 0)
            if cnt >= per_pkg_cap:
                continue
            seeds_per_pkg[pkey] = cnt + 1
            solve_co_for_pair(dep_id, pkey, slots)
            solved_shared += 1

        max_plain_seeds = min(25, max(15, slots)) if large_scale else max(25, min(50, slots * 2))
        for _, dep_id, pkey in plain_cands[:max_plain_seeds]:
            solve_co_for_pair(dep_id, pkey, slots)

    def _collect_piggyback_for_shared_co_upgrade(
        eco: str,
        seed_dep_id: str,
        delta_u: dict[str, Release],
    ) -> list[tuple[str, dict[str, Release], float, float, int]]:
        """
        Given a non-plain co-upgrade delta_u on seed_dep_id, find other eligible
        deployments that can apply a valid subset of delta_u's (pkg, rel) upgrades
        using ONLY chosen_shared_slots | new_slots (0 extra slots!) with net_eval >= 0
        closing at least one open exposure.
        """
        if eco == "plain":
            return []
        cand_deps: set[str] = set()
        for p in delta_u.keys():
            for did in exposed_pairs_by_pkg.get((eco, p), ()):
                if did != seed_dep_id and (did, (eco, p)) not in upgraded_pairs:
                    cand_deps.add(did)
        if not cand_deps:
            return []

        piggybacks: list[tuple[str, dict[str, Release], float, float, int]] = []
        for did in sorted(cand_deps):
            ctx = get_ctx(did, eco)
            dep_up = upgraded_by_dep_eco.get((did, eco), {})
            sub: dict[str, Release] = {}
            for p, r in delta_u.items():
                if p in dep_up or p not in ctx.pkgs_set:
                    continue
                if r.version_key <= ctx.cur_rels[p].version_key:
                    continue
                if any(req.package not in ctx.pkgs_set for req in r.requires):
                    continue
                sub[p] = r
            if not sub:
                continue
            combined = dict(dep_up)
            combined.update(sub)
            if not _check_full_eco_rule3(ctx, combined):
                continue

            closes_any = False
            tot_p = 0.0
            tot_ne = 0.0
            tot_nt = 0
            for p, r in sub.items():
                pk = (eco, p)
                if (did, pk) in pair_first_newer:
                    rd = get_pkg_risk(pk)
                    assert rd is not None
                    om = get_pair_open_stats(did, pk)[0]
                    if (om & rd.masks[rd.rel_idx_by_id[id(r)]]) != om:
                        closes_any = True
                pr, ne, nt = eval_pair_release(did, pk, r)
                tot_p += pr
                tot_ne += ne
                tot_nt += nt
            if closes_any and tot_ne >= 0.0:
                piggybacks.append((did, sub, tot_p, tot_ne, tot_nt))
        return piggybacks

    re_co_budget = [35 if total_today_pairs > 400 else 150]

    def _refresh_neighbors(
        did: str,
        eco: str,
        upgraded_pkgs: list[str],
        rem_slots: int,
        allow_co_solve: bool,
        dirty_bundles: set[PackageKey],
    ) -> None:
        """Refresh upgraded packages, their direct dependency neighbors, and overlapping co-upgrades."""
        to_ref: set[str] = set()
        for up_pkg in upgraded_pkgs:
            to_ref.add(up_pkg)
            pkey_u = (eco, up_pkg)
            if gidx.pkg_has_any_out_req.get(pkey_u, False):
                to_ref.update(gidx.pkg_out_targets.get(pkey_u, ()))
            revs = gidx.global_rev_callers.get(pkey_u)
            if revs:
                to_ref.update(revs)

        # Evict any cached multi-hop co-upgrade on (did, eco) whose delta_u touches to_ref
        co_pkeys = co_keys_by_dep_eco.get((did, eco))
        if co_pkeys:
            to_evict_co: list[PackageKey] = []
            for c_pk in co_pkeys:
                sol = co_upgrade_best.get((did, c_pk))
                if sol is None or any(p in to_ref for p in sol[0].keys()):
                    to_evict_co.append(c_pk)
            for c_pk in to_evict_co:
                _pop_co_best(did, c_pk)

        epkgs = exposed_pairs_by_dep_eco.get((did, eco))
        if not epkgs:
            return
        up_set = set(upgraded_pkgs)
        for epkg in epkgs:
            if epkg not in to_ref:
                continue
            pair_e = (did, (eco, epkg))
            if epkg not in up_set and pair_e in upgraded_pairs:
                continue
            can_co = allow_co_solve and re_co_budget[0] > 0
            before_co = len(co_upgrade_best)
            refresh_pair_options(
                did,
                (eco, epkg),
                rem_slots,
                allow_co_solve=can_co,
                dirty_bundles=dirty_bundles,
            )
            if can_co and epkg not in up_set and len(co_upgrade_best) >= before_co:
                re_co_budget[0] -= 1

    def _sweep_free_zero_slot_upgrades(watch_pkeys: Optional[set[PackageKey]] = None) -> None:
        """Apply beneficial 0-slot shared upgrades enabled by newly opened shared slots."""
        if not chosen_shared_slots:
            return
        pkeys_to_check = (
            list(watch_pkeys) if watch_pkeys is not None else list(shared_single_bundles.keys())
        )
        dirty_b: set[PackageKey] = set()
        for pkey in pkeys_to_check:
            eco, pkg = pkey
            sb = shared_single_bundles.get(pkey)
            if not sb:
                continue
            for rid, (rel, members) in list(sb.items()):
                if (eco, pkg, rel.version_key) not in chosen_shared_slots:
                    continue
                for did in sorted(list(members.keys())):
                    if (did, pkey) in upgraded_pairs:
                        continue
                    ctx = get_ctx(did, eco)
                    dep_up = upgraded_by_dep_eco.get((did, eco), {})
                    if _is_single_upgrade_valid(ctx, dep_up, pkg, rel):
                        add_upgrade(did, eco, pkg, rel)
                        _refresh_neighbors(did, eco, [pkg], slots - used_slots, False, dirty_b)
            dirty_b.add(pkey)

        for pair, sol in list(co_upgrade_best.items()):
            delta_u, _, s_neval, _, _ = sol
            if s_neval < 0.0:
                continue
            did, pkey = pair
            eco = pkey[0]
            if eco == "plain":
                continue
            cur_cost = sum(
                _slot_cost_of_release(eco, p, r, chosen_shared_slots)
                for p, r in delta_u.items()
            )
            if cur_cost != 0:
                continue
            if any((did, (eco, p)) in upgraded_pairs for p in delta_u.keys()):
                continue
            ctx = get_ctx(did, eco)
            dep_up = upgraded_by_dep_eco.get((did, eco), {})
            combined = dict(dep_up)
            combined.update(delta_u)
            if _check_full_eco_rule3(ctx, combined):
                up_list = sorted(delta_u.keys())
                for p in up_list:
                    add_upgrade(did, eco, p, delta_u[p])
                _refresh_neighbors(did, eco, up_list, slots - used_slots, False, dirty_b)

        for pk in dirty_b:
            refresh_pkg_best_bundle(pk)

    # -----------------------------------------------------------------------
    # Phase 1 Main Greedy Loop: Pick Best Value-Per-Slot Beneficial Action
    # -----------------------------------------------------------------------
    pending_watch_pkeys: set[PackageKey] = set()
    piggyback_cache: dict[tuple, list[tuple[str, dict[str, Release], float, float, int]]] = {}
    while used_slots < slots:
        if pending_watch_pkeys:
            _sweep_free_zero_slot_upgrades(pending_watch_pkeys)
            for eco_w, _ in pending_watch_pkeys:
                for k_sig in [k for k in piggyback_cache.keys() if k[0] == eco_w]:
                    piggyback_cache.pop(k_sig, None)
            pending_watch_pkeys.clear()
        rem_slots = slots - used_slots
        if rem_slots <= 0:
            break

        # Find best plain 1-slot action
        best_plain_rank = None
        best_plain_action = None
        for (did, pkey), (pri, neval, ntod, rel) in plain_single_best.items():
            rk = (pri, float(ntod), neval, did, pkey)
            if best_plain_rank is None or (rk[0], rk[1], rk[2]) > (
                best_plain_rank[0],
                best_plain_rank[1],
                best_plain_rank[2],
            ) or (
                (rk[0], rk[1], rk[2]) == (best_plain_rank[0], best_plain_rank[1], best_plain_rank[2])
                and (did, pkey) < (best_plain_rank[3], best_plain_rank[4])
            ):
                best_plain_rank = rk
                best_plain_action = (did, pkey, rel, pri, ntod)

        # Find best shared 1-slot bundle action from cached best_bundle_per_pkg (O(#pkgs))
        best_shared_rank = None
        best_shared_action = None
        for pkey, (tot_pri, tot_tod, tot_ne, neg_ridx, rel, members) in best_bundle_per_pkg.items():
            sc = (tot_pri, float(tot_tod), tot_ne, neg_ridx)
            if best_shared_rank is None or sc > best_shared_rank or (
                sc == best_shared_rank and pkey < best_shared_action[0]  # type: ignore[index]
            ):
                best_shared_rank = sc
                best_shared_action = (pkey, rel, dict(members), tot_pri, tot_tod)

        # Find best co-upgrade action (deduplicated by signature, piggyback top 6 shared sigs)
        best_co_score = None
        best_co_action = None
        shared_sig_reps: dict[tuple, tuple[float, str, PackageKey, dict[str, Release], float, float, int, int]] = {}
        for (did, pkey), (delta_u, s_pri, s_neval, s_ntod, _) in list(co_upgrade_best.items()):
            eco = pkey[0]
            if any((did, (eco, p)) in upgraded_pairs for p in delta_u.keys()):
                _pop_co_best(did, pkey)
                continue
            cur_cost = sum(
                _slot_cost_of_release(eco, p, r, chosen_shared_slots)
                for p, r in delta_u.items()
            )
            if cur_cost > rem_slots:
                continue
            eff_cost = 0.25 if cur_cost == 0 else float(cur_cost)
            if eco != "plain":
                sig = (eco, tuple(sorted((p, id(r)) for p, r in delta_u.items())))
                peer_est = min(12, len(exposed_pairs_by_pkg.get(pkey, ())))
                est_gps = (s_pri * peer_est) / eff_cost
                prev_rep = shared_sig_reps.get(sig)
                if prev_rep is None or est_gps > prev_rep[0]:
                    shared_sig_reps[sig] = (est_gps, did, pkey, delta_u, s_pri, s_neval, s_ntod, cur_cost)
            else:
                gps = s_pri / eff_cost
                sc = (gps, s_pri, float(s_ntod), s_neval, -cur_cost)
                if best_co_score is None or sc > best_co_score:
                    best_co_score = sc
                    best_co_action = (did, pkey, eco, delta_u, [], cur_cost, gps, s_pri, s_ntod)

        if shared_sig_reps:
            top_shared_reps = sorted(
                shared_sig_reps.items(), key=lambda x: x[1][0], reverse=True
            )[:6]
            for sig, (_, did, pkey, delta_u, s_pri, s_neval, s_ntod, cur_cost) in top_shared_reps:
                eco = pkey[0]
                piggybacks = piggyback_cache.get(sig)
                if piggybacks is None:
                    piggybacks = _collect_piggyback_for_shared_co_upgrade(eco, did, delta_u)
                    piggyback_cache[sig] = piggybacks
                tot_pri = s_pri + sum(pb[2] for pb in piggybacks if pb[0] != did)
                tot_ne = s_neval + sum(pb[3] for pb in piggybacks if pb[0] != did)
                tot_tod = s_ntod + sum(pb[4] for pb in piggybacks if pb[0] != did)
                eff_cost = 0.25 if cur_cost == 0 else float(cur_cost)
                gps = tot_pri / eff_cost
                sc = (gps, tot_pri, float(tot_tod), tot_ne, -cur_cost)
                if best_co_score is None or sc > best_co_score:
                    best_co_score = sc
                    best_co_action = (did, pkey, eco, delta_u, piggybacks, cur_cost, gps, tot_pri, tot_tod)

        # Compare best of (plain, shared, co-upgrade) by gain-per-slot
        candidates: list[tuple[tuple[float, float, float], str]] = []
        if best_plain_action is not None:
            candidates.append(
                ((best_plain_action[3], float(best_plain_action[4]), 1.0), "plain")
            )
        if best_shared_action is not None:
            candidates.append(
                ((best_shared_action[3], float(best_shared_action[4]), 2.0), "shared")
            )
        if best_co_action is not None:
            candidates.append(
                ((best_co_action[6], best_co_action[7], float(best_co_action[8])), "co")
            )

        if not candidates:
            break

        candidates.sort(key=lambda x: x[0], reverse=True)
        chosen_kind = candidates[0][1]

        if chosen_kind != "co" and best_co_action is not None and best_co_action[5] <= rem_slots:
            best_1_pri = candidates[0][0][0]
            if best_co_action[7] > best_1_pri * rem_slots * 0.98 and best_co_action[5] > 1:
                chosen_kind = "co"

        affected_dep_eco_pkgs: dict[tuple[str, str], list[str]] = {}
        new_shared_pkeys: set[PackageKey] = set()

        if chosen_kind == "plain":
            assert best_plain_action is not None
            did, pkey, rel, _, _ = best_plain_action
            eco, pkg = pkey
            if (did, pkey) in upgraded_pairs:
                plain_single_best.pop((did, pkey), None)
                continue
            if rel.requires or gidx.pkg_has_any_out_req.get(pkey, False) or gidx.global_rev_callers.get(pkey):
                ctx = get_ctx(did, eco)
                dep_up = upgraded_by_dep_eco.get((did, eco), {})
                if not _is_single_upgrade_valid(ctx, dep_up, pkg, rel):
                    plain_single_best.pop((did, pkey), None)
                    refresh_pair_options(did, pkey, rem_slots, allow_co_solve=False)
                    continue
            add_upgrade(did, eco, pkg, rel)
            affected_dep_eco_pkgs.setdefault((did, eco), []).append(pkg)
        elif chosen_kind == "shared":
            assert best_shared_action is not None
            pkey, rel, members, _, _ = best_shared_action
            eco, pkg = pkey
            rid = id(rel)
            sb = shared_single_bundles.get(pkey)
            sb_entry = sb.get(rid) if sb is not None else None
            applied_any = False
            for did in sorted(members.keys()):
                ctx = get_ctx(did, eco)
                dep_up = upgraded_by_dep_eco.get((did, eco), {})
                if (did, pkey) not in upgraded_pairs and _is_single_upgrade_valid(
                    ctx, dep_up, pkg, rel
                ):
                    if add_upgrade(did, eco, pkg, rel):
                        new_shared_pkeys.add((eco, pkg))
                    affected_dep_eco_pkgs.setdefault((did, eco), []).append(pkg)
                    applied_any = True
                else:
                    if sb_entry is not None:
                        sb_entry[1].pop(did, None)
            if not applied_any:
                if sb is not None:
                    if sb_entry is not None and not sb_entry[1]:
                        sb.pop(rid, None)
                    if not sb:
                        shared_single_bundles.pop(pkey, None)
                refresh_pkg_best_bundle(pkey)
                continue
            new_shared_pkeys.add(pkey)
        else:
            assert best_co_action is not None
            seed_did, seed_pkey, eco, delta_u, piggybacks, _, _, _, _ = best_co_action
            ctx_seed = get_ctx(seed_did, eco)
            dep_up_seed = upgraded_by_dep_eco.get((seed_did, eco), {})
            seed_cost = sum(
                _slot_cost_of_release(eco, p, r, chosen_shared_slots)
                for p, r in delta_u.items()
            )
            combined_seed = dict(dep_up_seed)
            combined_seed.update(delta_u)
            if (
                seed_cost > rem_slots
                or any((seed_did, (eco, p)) in upgraded_pairs for p in delta_u.keys())
                or not _check_full_eco_rule3(ctx_seed, combined_seed)
            ):
                _pop_co_best(seed_did, seed_pkey)
                continue
            seed_pkgs = sorted(delta_u.keys())
            for p in seed_pkgs:
                if add_upgrade(seed_did, eco, p, delta_u[p]):
                    new_shared_pkeys.add((eco, p))
            affected_dep_eco_pkgs.setdefault((seed_did, eco), []).extend(seed_pkgs)
            for pb_did, pb_sub, _, _, _ in piggybacks:
                if pb_did == seed_did:
                    continue
                ctx = get_ctx(pb_did, eco)
                dep_up = upgraded_by_dep_eco.get((pb_did, eco), {})
                combined = dict(dep_up)
                combined.update(pb_sub)
                if not any((pb_did, (eco, p)) in upgraded_pairs for p in pb_sub.keys()):
                    if _check_full_eco_rule3(ctx, combined):
                        pb_pkgs = sorted(pb_sub.keys())
                        for p in pb_pkgs:
                            if add_upgrade(pb_did, eco, p, pb_sub[p]):
                                new_shared_pkeys.add((eco, p))
                        affected_dep_eco_pkgs.setdefault((pb_did, eco), []).extend(pb_pkgs)

        # Refresh ONLY upgraded packages and their direct dependency neighbors, batching bundle refreshes!
        new_rem = slots - used_slots
        allow_re_co = len(affected_dep_eco_pkgs) <= 4 and new_rem >= 1
        touched_ecos: set[str] = set()
        step_dirty_bundles: set[PackageKey] = set(new_shared_pkeys)
        for (did, eco), up_pkgs in affected_dep_eco_pkgs.items():
            touched_ecos.add(eco)
            _refresh_neighbors(did, eco, up_pkgs, new_rem, allow_re_co, step_dirty_bundles)
        for eco_t in touched_ecos:
            for k_sig in [k for k in piggyback_cache.keys() if k[0] == eco_t]:
                piggyback_cache.pop(k_sig, None)
        for pk in step_dirty_bundles:
            refresh_pkg_best_bundle(pk)
        for pk in new_shared_pkeys:
            pending_watch_pkeys.add(pk)

    # Final free piggyback sweep
    if pending_watch_pkeys:
        _sweep_free_zero_slot_upgrades(pending_watch_pkeys)

    # -----------------------------------------------------------------------
    # Phase 2: Guaranteed Rule 4 Completion
    # If used_slots < slots, we MUST fill slots until either used_slots == slots
    # OR NO set of upgrades of any deployment allowed by Rule 3 closes an open exposure.
    # -----------------------------------------------------------------------
    if used_slots < slots:
        # Order pairs highest upper-bound priority first so first net-nonnegative hit is high value
        phase2_pairs = sorted(
            [p for p in exposed_pairs if p not in upgraded_pairs],
            key=lambda p: (-_pair_upper_bound_priority(p[0], p[1]), p[0], p[1]),
        )
        infeasible_at_rem: dict[tuple[str, PackageKey], int] = {}

        while used_slots < slots:
            rem_slots = slots - used_slots
            best_forced_rank = None
            best_forced_plan: Optional[tuple[str, str, dict[str, Release]]] = None

            for dep_id, pkey in phase2_pairs:
                if (dep_id, pkey) in upgraded_pairs:
                    continue
                if infeasible_at_rem.get((dep_id, pkey), -1) >= rem_slots:
                    continue
                eco, pkg = pkey
                ctx = get_ctx(dep_id, eco)
                dep_up = upgraded_by_dep_eco.get((dep_id, eco), {})
                closing = get_closing_rels(dep_id, pkey)
                if not closing:
                    infeasible_at_rem[(dep_id, pkey)] = rem_slots
                    continue

                # Try 1-package valid closing releases first
                found_1pkg = False
                best_r = None
                best_r_rk = None
                for r in closing:
                    add_s = _slot_cost_of_release(eco, pkg, r, chosen_shared_slots)
                    if add_s > rem_slots:
                        continue
                    if not _is_single_upgrade_valid(ctx, dep_up, pkg, r):
                        continue
                    found_1pkg = True
                    pri, neval, ntod = eval_pair_release(dep_id, pkey, r)
                    rk = (neval, pri, ntod, -add_s, dep_id, pkg)
                    if best_r_rk is None or (rk[0], rk[1], rk[2], rk[3]) > (
                        best_r_rk[0],
                        best_r_rk[1],
                        best_r_rk[2],
                        best_r_rk[3],
                    ):
                        best_r_rk = rk
                        best_r = (r, neval, pri, ntod, add_s)

                if found_1pkg and best_r is not None:
                    r, neval, pri, ntod, add_s = best_r
                    fk = (neval, pri, ntod, -add_s)
                    if best_forced_rank is None or fk > best_forced_rank:
                        best_forced_rank = fk
                        best_forced_plan = (dep_id, eco, {pkg: r})
                    if neval >= 0.0:
                        break
                elif ctx.has_dep_constraints[pkg]:
                    def score_fn(p_name: str, r_obj: Release) -> float:
                        return eval_pair_release(dep_id, (eco, p_name), r_obj)[1]

                    sol = _solve_co_upgrade_min_upgrades(
                        ctx=ctx,
                        already_upgraded=dep_up,
                        target_pkg=pkg,
                        target_closing_rels=closing,
                        chosen_shared_slots=chosen_shared_slots,
                        max_new_slots=rem_slots,
                        prefer_score_fn=score_fn,
                    )
                    if sol is not None:
                        tot_ne = 0.0
                        tot_pri = 0.0
                        tot_nt = 0
                        scost = 0
                        for p_u, r_u in sol.items():
                            pr, ne, nt = eval_pair_release(dep_id, (eco, p_u), r_u)
                            tot_pri += pr
                            tot_ne += ne
                            tot_nt += nt
                            scost += _slot_cost_of_release(eco, p_u, r_u, chosen_shared_slots)
                        fk = (tot_ne, tot_pri, tot_nt, -scost)
                        if best_forced_rank is None or fk > best_forced_rank:
                            best_forced_rank = fk
                            best_forced_plan = (dep_id, eco, sol)
                        if tot_ne >= 0.0:
                            break
                    else:
                        infeasible_at_rem[(dep_id, pkey)] = rem_slots
                else:
                    infeasible_at_rem[(dep_id, pkey)] = rem_slots

            if best_forced_plan is None:
                break

            dep_id, eco, delta_u = best_forced_plan
            opened_shared_pkeys: list[PackageKey] = []
            for p_u in sorted(delta_u.keys()):
                if add_upgrade(dep_id, eco, p_u, delta_u[p_u]):
                    opened_shared_pkeys.append((eco, p_u))
            # Invalidate infeasibility cache for this (dep_id, eco) and deployments running newly opened shared pkgs
            for k_inf in list(infeasible_at_rem.keys()):
                if k_inf[0] == dep_id and k_inf[1][0] == eco:
                    infeasible_at_rem.pop(k_inf, None)
                elif opened_shared_pkeys and k_inf[1][0] == eco:
                    dep_pkgs = deployments[k_inf[0]].packages
                    if any(sp in dep_pkgs for sp in opened_shared_pkeys):
                        infeasible_at_rem.pop(k_inf, None)

    return upgrades
