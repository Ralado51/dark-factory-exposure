from __future__ import annotations

from typing import Optional

from .models import (
    Advisory,
    Deployment,
    Exposure,
    Freeze,
    PackageKey,
    Release,
    VersionKey,
    exposure_weight,
    sla_days,
)
from .versions import parse_version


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


def plan_baseline_s2(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
) -> list[dict[str, str]]:
    """Exact implementation of the Stage-2 starting policy for benchmarking."""
    if slots <= 0:
        return []

    dow = day % 7
    frozen_deps = _frozen_deployments_on_day(freezes_by_dep, day)
    sorted_rels = _sorted_active_releases(releases)

    ranked: list[tuple[int, str, str, PackageKey, list[Release]]] = []
    for (dep_id, adv_id), exp in exposures.items():
        if dep_id in frozen_deps:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows_set:
            continue
        adv = advisories[adv_id]
        pkey = adv.pkg_key
        cur_ver_str = dep.packages.get(pkey)
        if cur_ver_str is None:
            continue
        rels = sorted_rels.get(pkey)
        if not rels:
            continue
        cur_v = parse_version(adv.ecosystem, cur_ver_str)
        closing = [r for r in rels if r.version_key > cur_v and not adv.matches(r.version_key)]
        if not closing:
            continue
        w = exposure_weight(
            dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, day
        )
        ranked.append((-w, dep_id, adv_id, pkey, closing))

    ranked.sort(key=lambda x: (x[0], x[1], x[2]))

    upgrades: list[dict[str, str]] = []
    chosen_pairs: set[tuple[str, PackageKey]] = set()
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    used_slots = 0

    for _, dep_id, _, pkey, closing in ranked:
        pair = (dep_id, pkey)
        if pair in chosen_pairs:
            continue
        eco, pkg = pkey
        chosen_rel: Optional[Release] = None
        if eco == "plain":
            if used_slots + 1 <= slots:
                chosen_rel = closing[0]
        else:
            for r in closing:
                skey = (eco, pkg, r.version_key)
                if skey in shared_slots or used_slots + 1 <= slots:
                    chosen_rel = r
                    break
        if chosen_rel is None:
            continue
        chosen_pairs.add(pair)
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, chosen_rel.version_key)
            if skey not in shared_slots:
                shared_slots.add(skey)
                used_slots += 1
        upgrades.append(
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": chosen_rel.version,
            }
        )

    return upgrades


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


def plan_optimized_s2(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
) -> list[dict[str, str]]:
    """
    Optimized Stage-2 planner satisfying §1 rules 3 and 4 (with ecosystems, shared
    slots for wren/heron/crane, yanked releases, and deployment freezes) while
    minimizing quarter loss (§11).
    """
    if slots <= 0 or not exposures:
        return []

    dow = day % 7
    frozen_deps = _frozen_deployments_on_day(freezes_by_dep, day)
    sorted_rels = _sorted_active_releases(releases)

    advisories_by_pkg: dict[PackageKey, list[Advisory]] = {}
    for adv in advisories.values():
        advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv)

    # Group open exposures by (deployment_id, (ecosystem, package))
    exps_by_pair: dict[tuple[str, PackageKey], list[tuple[Exposure, Advisory]]] = {}
    for (dep_id, adv_id), exp in exposures.items():
        adv = advisories[adv_id]
        exps_by_pair.setdefault((dep_id, adv.pkg_key), []).append((exp, adv))

    # For each active package, compute representative non-yanked releases:
    # iterating newest-to-oldest, if two releases produce the exact same matched
    # advisory set m, the newer release strictly dominates the older one for every
    # deployment simultaneously.
    active_pkgs: set[PackageKey] = {pkey for (_, pkey) in exps_by_pair.keys()}
    dom_rels: dict[PackageKey, list[tuple[Release, frozenset[str]]]] = {}
    for pkey in active_pkgs:
        rels = sorted_rels.get(pkey)
        if not rels:
            continue
        pkg_advs = advisories_by_pkg.get(pkey, [])
        seen_m: set[frozenset[str]] = set()
        reps: list[tuple[Release, frozenset[str]]] = []
        for rel in reversed(rels):
            m = frozenset(adv.advisory_id for adv in pkg_advs if adv.matches(rel.version_key))
            if m in seen_m:
                continue
            seen_m.add(m)
            reps.append((rel, m))
        # reps is sorted newest-to-oldest
        dom_rels[pkey] = reps

    # Estimate fleet-wide slot backlog and identify today's eligible (dep_id, pkey) pairs
    fleet_plain_closeable = 0
    fleet_shared_pkgs: set[PackageKey] = set()
    today_pairs: list[tuple[str, PackageKey, VersionKey, list[tuple[Exposure, Advisory]]]] = []

    for (dep_id, pkey), open_list in exps_by_pair.items():
        reps = dom_rels.get(pkey)
        if not reps:
            continue
        dep = deployments[dep_id]
        cur_ver_str = dep.packages.get(pkey)
        if cur_ver_str is None:
            continue
        eco = pkey[0]
        cur_v = parse_version(eco, cur_ver_str)
        # Fast check: newest release must be strictly newer than cur_v
        if reps[0][0].version_key <= cur_v:
            continue

        open_adv_ids = {adv.advisory_id for _, adv in open_list}
        has_closing = False
        for rel, m in reps:
            if rel.version_key <= cur_v:
                break
            if not open_adv_ids.issubset(m):
                has_closing = True
                break
        if not has_closing:
            continue

        if eco == "plain":
            fleet_plain_closeable += 1
        else:
            fleet_shared_pkgs.add(pkey)

        if dep_id not in frozen_deps and dow in dep.windows_set:
            today_pairs.append((dep_id, pkey, cur_v, open_list))

    if not today_pairs:
        return []

    # Estimate slot backlog across the fleet (shared packages typically span ~2 window groups)
    est_fleet_slots = fleet_plain_closeable + len(fleet_shared_pkgs) * 2
    backlog_days = est_fleet_slots / max(1, slots)
    h_q = max(7, min(30, int(backlog_days + 0.999)))
    sat = 0.0 if backlog_days <= 1.0 else min(1.0, (backlog_days - 1.0) / 8.0)

    version_eval_horizon = 30

    # Precompute unit-criticality eval cost for newly opened advisories over 30d, h_q, and today
    unit_new_30: dict[str, float] = {}
    unit_new_hq: dict[str, float] = {}
    unit_new_today: dict[str, int] = {}
    today_pkgs = {pkey for _, pkey, _, _ in today_pairs}
    for pkey in today_pkgs:
        for adv in advisories_by_pkg.get(pkey, []):
            new_fix_by = day + sla_days(adv.severity)
            unit_new_30[adv.advisory_id] = _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, new_fix_by, day, version_eval_horizon
            )
            unit_new_hq[adv.advisory_id] = _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, new_fix_by, day, h_q
            )
            unit_new_today[adv.advisory_id] = exposure_weight(
                1, adv.severity, adv.exploited_day, new_fix_by, day
            )

    # Cache delta_next per deployment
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

    # Evaluate every eligible (dep_id, pkey) against each closing representative release.
    # For plain: we only need the single best closing release per (dep_id, pkey).
    # For non-plain: we keep all closing representative releases so we can bundle deployments!
    plain_beneficial: list[tuple[float, float, str, PackageKey, Release]] = []
    # (dep_id, pkey) -> list of (rel, priority, net_eval, net_today)
    shared_options_by_pkg: dict[
        PackageKey, dict[VersionKey, tuple[Release, list[tuple[str, float, float, int]]]]
    ] = {}
    # Fallback forced candidates (when net_eval < 0) for Rule 4 completion
    forced_options: list[tuple[float, float, int, str, PackageKey, Release]] = []

    for dep_id, pkey, cur_v, open_list in today_pairs:
        dep = deployments[dep_id]
        crit = dep.criticality
        dn = get_delta_next(dep_id)
        open_adv_ids = {adv.advisory_id for _, adv in open_list}
        eco = pkey[0]
        reps = dom_rels[pkey]

        # Precompute open-exposure costs for this (dep_id, pkey)
        open_30 = {
            adv.advisory_id: crit
            * _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, exp.fix_by, day, version_eval_horizon
            )
            for exp, adv in open_list
        }
        open_dn = {
            adv.advisory_id: crit
            * _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, exp.fix_by, day, dn
            )
            for exp, adv in open_list
        }
        open_hq = {
            adv.advisory_id: crit
            * _expected_unit_weight_sum(
                adv.severity, adv.exploited_day, adv.likelihood, exp.fix_by, day, h_q
            )
            for exp, adv in open_list
        }
        open_today = {
            adv.advisory_id: exposure_weight(
                crit, adv.severity, adv.exploited_day, exp.fix_by, day
            )
            for exp, adv in open_list
        }

        pkg_adv_map: Optional[dict[str, Advisory]] = None

        best_plain_key = None
        best_plain_info = None
        best_forced_key = None
        best_forced_info = None

        for rel, m in reps:
            if rel.version_key <= cur_v:
                break
            if open_adv_ids.issubset(m):
                continue

            closed_30 = 0.0
            closed_dn = 0.0
            closed_hq = 0.0
            closed_today = 0
            for aid in open_adv_ids:
                if aid not in m:
                    closed_30 += open_30[aid]
                    closed_dn += open_dn[aid]
                    closed_hq += open_hq[aid]
                    closed_today += open_today[aid]

            opened_30 = 0.0
            opened_dn = 0.0
            opened_hq = 0.0
            opened_today = 0
            for aid in m:
                if aid not in open_adv_ids:
                    opened_30 += crit * unit_new_30[aid]
                    opened_hq += crit * unit_new_hq[aid]
                    opened_today += crit * unit_new_today[aid]
                    if pkg_adv_map is None:
                        pkg_adv_map = {a.advisory_id: a for a in advisories_by_pkg.get(pkey, [])}
                    oadv = pkg_adv_map[aid]
                    opened_dn += crit * _expected_unit_weight_sum(
                        oadv.severity,
                        oadv.exploited_day,
                        oadv.likelihood,
                        day + sla_days(oadv.severity),
                        day,
                        dn,
                    )

            net_eval = closed_30 - opened_30
            net_dn = closed_dn - opened_dn
            net_hq = closed_hq - opened_hq
            net_today = closed_today - opened_today

            if sat == 0.0:
                priority = net_dn
            else:
                rate_q = net_hq / h_q
                priority = (1.0 - sat) * net_dn + sat * (rate_q * 4.0 + 0.3 * net_dn)

            if eco == "plain":
                k = (net_eval >= 0.0, net_eval, net_today, rel.version_key)
                if best_plain_key is None or k > best_plain_key:
                    best_plain_key = k
                    best_plain_info = (priority, net_eval, net_today, rel)
            else:
                if net_eval >= 0.0:
                    pkg_bundles = shared_options_by_pkg.setdefault(pkey, {})
                    entry = pkg_bundles.get(rel.version_key)
                    if entry is None:
                        pkg_bundles[rel.version_key] = (
                            rel,
                            [(dep_id, priority, net_eval, net_today)],
                        )
                    else:
                        entry[1].append((dep_id, priority, net_eval, net_today))
                fk = (net_eval, priority, net_today, rel.version_key)
                if best_forced_key is None or fk > best_forced_key:
                    best_forced_key = fk
                    best_forced_info = (net_eval, priority, net_today, rel)

        if eco == "plain" and best_plain_info is not None:
            priority, net_eval, net_today, rel = best_plain_info
            if net_eval >= 0.0:
                plain_beneficial.append((priority, float(net_today), dep_id, pkey, rel))
            else:
                forced_options.append((net_eval, priority, net_today, dep_id, pkey, rel))
        elif eco != "plain" and best_forced_info is not None:
            net_eval, priority, net_today, rel = best_forced_info
            # Keep as fallback if this (dep_id, pkey) isn't covered by any beneficial bundle
            forced_options.append((net_eval, priority, net_today, dep_id, pkey, rel))

    # Sort plain beneficial candidates descending by priority, then net_today, then dep_id, pkg
    plain_beneficial.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
    plain_idx = 0

    # Precompute current best bundle per non-plain package
    # pkg -> (total_priority, total_today, rel, active_members)
    best_bundle_per_pkg: dict[PackageKey, tuple[float, int, Release, list[tuple[str, float, float, int]]]] = {}
    upgraded_pairs: set[tuple[str, PackageKey]] = set()
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()

    def refresh_pkg_best(pkey: PackageKey) -> None:
        bundles = shared_options_by_pkg.get(pkey)
        if not bundles:
            best_bundle_per_pkg.pop(pkey, None)
            return
        best_score = None
        best_val = None
        for vk, (rel, members) in bundles.items():
            if (pkey[0], pkey[1], vk) in chosen_shared_slots:
                continue
            rem = [m for m in members if (m[0], pkey) not in upgraded_pairs]
            if not rem:
                continue
            tot_pri = sum(m[1] for m in rem)
            tot_today = sum(m[3] for m in rem)
            sc = (tot_pri, tot_today, rel.version_key)
            if best_score is None or sc > best_score:
                best_score = sc
                best_val = (tot_pri, tot_today, rel, rem)
        if best_val is None:
            best_bundle_per_pkg.pop(pkey, None)
        else:
            best_bundle_per_pkg[pkey] = best_val

    for pkey in list(shared_options_by_pkg.keys()):
        refresh_pkg_best(pkey)

    upgrades: list[dict[str, str]] = []
    used_slots = 0

    # Phase 1: Greedily pick highest-gain beneficial 1-slot actions (plain singletons vs shared bundles)
    while used_slots < slots:
        # Advance plain_idx past any already-upgraded (shouldn't happen for plain, safe check)
        while plain_idx < len(plain_beneficial) and (
            plain_beneficial[plain_idx][2],
            plain_beneficial[plain_idx][3],
        ) in upgraded_pairs:
            plain_idx += 1

        plain_cand = plain_beneficial[plain_idx] if plain_idx < len(plain_beneficial) else None

        best_shared_pkey: Optional[PackageKey] = None
        best_shared_key = None
        best_shared_val = None
        for pkey, val in best_bundle_per_pkg.items():
            tot_pri, tot_today, rel, rem = val
            # Higher priority, higher today, then deterministic tie-break (lexicographically smaller pkey)
            k = (tot_pri, float(tot_today), pkey[0], pkey[1])
            if best_shared_key is None or (
                (tot_pri, float(tot_today)) > (best_shared_key[0], best_shared_key[1])
                or (
                    (tot_pri, float(tot_today)) == (best_shared_key[0], best_shared_key[1])
                    and pkey < best_shared_pkey  # type: ignore[operator]
                )
            ):
                best_shared_key = k
                best_shared_pkey = pkey
                best_shared_val = val

        if plain_cand is None and best_shared_val is None:
            break

        choose_shared = False
        if plain_cand is None:
            choose_shared = True
        elif best_shared_val is not None:
            sp, st = best_shared_val[0], float(best_shared_val[1])
            pp, pt = plain_cand[0], plain_cand[1]
            if (sp, st) > (pp, pt):
                choose_shared = True

        if choose_shared:
            assert best_shared_pkey is not None and best_shared_val is not None
            _, _, rel, rem = best_shared_val
            eco, pkg = best_shared_pkey
            chosen_shared_slots.add((eco, pkg, rel.version_key))
            used_slots += 1
            for dep_id, _, _, _ in sorted(rem, key=lambda x: x[0]):
                upgraded_pairs.add((dep_id, best_shared_pkey))
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": rel.version,
                    }
                )
            refresh_pkg_best(best_shared_pkey)
        else:
            assert plain_cand is not None
            _, _, dep_id, pkey, rel = plain_cand
            plain_idx += 1
            upgraded_pairs.add((dep_id, pkey))
            used_slots += 1
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": pkey[0],
                    "package": pkey[1],
                    "version": rel.version,
                }
            )

    # Phase 2: Rule 4 completion — if slots remain unused, we MUST fill slots (or exhaust
    # every remaining allowed closing upgrade), picking the least-negative forced upgrades.
    if used_slots < slots and forced_options:
        # Sort by highest (least-negative) net_eval, then priority, then net_today
        forced_options.sort(key=lambda x: (-x[0], -x[1], -x[2], x[3], x[4]))
        for _, _, _, dep_id, pkey, rel in forced_options:
            if used_slots >= slots:
                break
            if (dep_id, pkey) in upgraded_pairs:
                continue
            eco, pkg = pkey
            upgraded_pairs.add((dep_id, pkey))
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

    return upgrades
