from __future__ import annotations

from bisect import bisect_left, bisect_right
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


def _select_candidate_indices(
    num_rels: int,
    masks: list[int],
    cost30_est: list[int],
    min_first_newer: int,
    cut_points: set[int],
    max_cands: int,
    forced_include: Optional[int],
) -> list[int]:
    """Select up to max_cands representative release indices in [min_first_newer, num_rels - 1].

    Uses minimal-jump contiguous run starts (split at deployment cut_points) so we prefer
    older equivalent releases instead of jumping unnecessarily to newer tip releases, while
    strictly bounding candidate count on high-release-count hot packages.
    """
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

    # Always include the newest run-start (reachable by every active deployment).
    selected.add(run_starts[-1])

    # Collect suffix-minima of intrinsic cost30_est walking backwards from newest to oldest.
    # For any deployment cut-point f, the lowest-cost release >= f is a suffix-minimum.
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
        # Take evenly spaced suffix-minima plus the lowest-cost ones so all cut-points are covered.
        step = len(suffix_mins) / suf_budget
        for k in range(suf_budget):
            selected.add(suffix_mins[int(k * step)])
        selected.add(suffix_mins[-1])

    # Fill remaining budget with lowest intrinsic cost run-starts (distinct masks first, older ties first).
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
    minimizing quarter loss (§11) with strictly bounded worst-case latency.
    """
    if slots <= 0 or not exposures:
        return []

    dow = day % 7
    frozen_deps = _frozen_deployments_on_day(freezes_by_dep, day)

    # Identify deployments eligible to be upgraded today
    today_dep_ids: set[str] = {
        did
        for did, dep in deployments.items()
        if did not in frozen_deps and dow in dep.windows_set
    }
    if not today_dep_ids:
        return []

    # Single pass over open exposures: group today's eligible pairs and estimate fleet backlog
    today_exps_by_pair: dict[tuple[str, PackageKey], list[tuple[Exposure, Advisory]]] = {}
    fleet_plain_pairs: set[tuple[str, PackageKey]] = set()
    fleet_shared_pkgs: set[PackageKey] = set()

    for (dep_id, adv_id), exp in exposures.items():
        adv = advisories[adv_id]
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

    # Group today's pairs by package
    pairs_by_pkg: dict[PackageKey, list[tuple[str, list[tuple[Exposure, Advisory]]]]] = {}
    for (dep_id, pkey), open_list in today_exps_by_pair.items():
        lst_p = pairs_by_pkg.get(pkey)
        if lst_p is None:
            pairs_by_pkg[pkey] = [(dep_id, open_list)]
        else:
            lst_p.append((dep_id, open_list))

    # Index advisories only for packages that have eligible deployments today
    advisories_by_pkg: dict[PackageKey, list[Advisory]] = {}
    for adv in advisories.values():
        pk = adv.pkg_key
        if pk in pairs_by_pkg:
            lst_a = advisories_by_pkg.get(pk)
            if lst_a is None:
                advisories_by_pkg[pk] = [adv]
            else:
                lst_a.append(adv)

    # Estimate slot backlog across the fleet (shared packages typically span ~2 window groups)
    est_fleet_slots = len(fleet_plain_pairs) + len(fleet_shared_pkgs) * 2
    backlog_days = est_fleet_slots / max(1, slots)
    h_q = max(7, min(30, int(backlog_days + 0.999)))
    sat = 0.0 if backlog_days <= 1.0 else min(1.0, (backlog_days - 1.0) / 8.0)
    version_eval_horizon = 30

    # Adaptive candidate budget per package so total (pair * candidate * open_exps) work stays tightly bounded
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

    plain_beneficial: list[tuple[float, float, str, PackageKey, Release]] = []
    # pkey -> {rel_idx: (rel, [(dep_id, priority, net_eval, net_today), ...])}
    shared_options_by_pkg: dict[
        PackageKey, dict[int, tuple[Release, list[tuple[str, float, float, int]]]]
    ] = {}
    # Fallback forced candidates (when net_eval < 0, or non-plain uncovered fallback) for Rule 4
    forced_options: list[tuple[float, float, int, str, PackageKey, Release]] = []

    for pkey, pkg_pairs in pairs_by_pkg.items():
        rel_map = releases.get(pkey)
        if not rel_map:
            continue
        rels = [r for r in rel_map.values() if r.yanked_day is None]
        if not rels:
            continue
        rels.sort(key=lambda r: r.version_key)
        num_rels = len(rels)
        rel_vks = [r.version_key for r in rels]
        eco = pkey[0]

        # Filter to pairs that have at least one non-yanked release strictly newer than cur_v
        eligible_pairs: list[tuple[str, int, list[tuple[Exposure, Advisory]]]] = []
        for dep_id, open_list in pkg_pairs:
            cur_ver_str = deployments[dep_id].packages.get(pkey)
            if cur_ver_str is None:
                continue
            cur_v = parse_version(eco, cur_ver_str)
            first_newer = bisect_right(rel_vks, cur_v)
            if first_newer < num_rels:
                eligible_pairs.append((dep_id, first_newer, open_list))

        if not eligible_pairs:
            continue

        pkg_advs = advisories_by_pkg.get(pkey, [])
        num_advs = len(pkg_advs)
        adv_idx: dict[str, int] = {}
        unit_new_30 = [0.0] * num_advs
        unit_new_hq = [0.0] * num_advs
        unit_new_today = [0] * num_advs
        adv_new_fix_by = [0] * num_advs

        # O((R + total_ranges) log R) sweep-line to compute exact matched-advisory bitmasks,
        # intrinsic 30d cost estimates, and O(1) Rule-4 last_clear index per advisory.
        flip = [0] * (num_rels + 1)
        diff_cost30 = [0] * (num_rels + 1)
        last_clear = [num_rels - 1] * num_advs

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
                last_clear[j] = (m_lo - 1) if m_hi == num_rels else (num_rels - 1)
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
                last_clear[j] = (m_lo - 1) if m_hi == num_rels else (num_rels - 1)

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

        # Suffix AND of masks: bit j is 1 in suffix_and[i] iff advisory j matches EVERY
        # non-yanked release in [i, num_rels - 1].
        suffix_and = [0] * (num_rels + 1)
        s_acc = masks[num_rels - 1]
        suffix_and[num_rels - 1] = s_acc
        for i in range(num_rels - 2, -1, -1):
            s_acc &= masks[i]
            suffix_and[i] = s_acc

        # Filter eligible_pairs to those with at least one closeable open exposure
        active_pairs: list[tuple[str, int, list[tuple[Exposure, Advisory]], int, int]] = []
        for dep_id, first_newer, open_list in eligible_pairs:
            open_mask = 0
            for _, adv in open_list:
                open_mask |= 1 << adv_idx[adv.advisory_id]
            closeable_bits = open_mask & ~suffix_and[first_newer]
            if closeable_bits != 0:
                active_pairs.append((dep_id, first_newer, open_list, open_mask, closeable_bits))

        if not active_pairs:
            continue

        min_first_newer = min(p[1] for p in active_pairs)
        avail_clean = [i for i in clean_indices if i >= min_first_newer]
        max_clean_idx = avail_clean[-1] if avail_clean else -1

        # Precompute unit_new_dn for distinct dn values used by active_pairs of this package
        pair_dns: list[int] = [get_delta_next(p[0]) for p in active_pairs]
        distinct_dns = set(pair_dns)
        unit_new_dn_by_dn: dict[int, list[float]] = {}
        for dn_val in distinct_dns:
            unit_new_dn_by_dn[dn_val] = [
                _expected_unit_weight_sum(
                    adv.severity,
                    adv.exploited_day,
                    adv.likelihood,
                    adv_new_fix_by[j],
                    day,
                    dn_val,
                )
                for j, adv in enumerate(pkg_advs)
            ]

        # Fast-path clean check & candidate selection
        nonclean_pairs_exist = False
        r_clean_all: Optional[int] = None
        if eco == "plain":
            if max_clean_idx == -1:
                nonclean_pairs_exist = True
            else:
                for p in active_pairs:
                    if p[1] > max_clean_idx:
                        nonclean_pairs_exist = True
                        break
        else:
            if max_clean_idx != -1:
                cleanable_fs = [p[1] for p in active_pairs if p[1] <= max_clean_idx]
                if cleanable_fs:
                    r_clean_all = avail_clean[bisect_left(avail_clean, max(cleanable_fs))]
                if len(cleanable_fs) < len(active_pairs):
                    nonclean_pairs_exist = True
            else:
                nonclean_pairs_exist = True

        # Select candidate releases when needed
        cand_indices: list[int]
        cand_masks: list[int]
        cand_c30: list[float]
        cand_chq: list[float]
        cand_ctoday: list[int]
        cand_cdn_by_dn: dict[int, list[float]] = {}

        if eco != "plain" and not nonclean_pairs_exist and r_clean_all is not None:
            # Every active deployment of this shared package can reach r_clean_all (mask == 0),
            # which strictly dominates every other release in 1 shared slot.
            cand_indices = [r_clean_all]
            cand_masks = [0]
            cand_c30 = [0.0]
            cand_chq = [0.0]
            cand_ctoday = [0]
            for dn_val in distinct_dns:
                cand_cdn_by_dn[dn_val] = [0.0]
        elif eco == "plain" and not nonclean_pairs_exist:
            # Every active plain deployment has a clean release > cur_v; handled in O(log R).
            cand_indices = []
            cand_masks = []
            cand_c30 = []
            cand_chq = []
            cand_ctoday = []
        else:
            cut_points = {p[1] for p in active_pairs}
            cand_indices = _select_candidate_indices(
                num_rels=num_rels,
                masks=masks,
                cost30_est=cost30_est,
                min_first_newer=min_first_newer,
                cut_points=cut_points,
                max_cands=max_cands_per_pkg,
                forced_include=r_clean_all if eco != "plain" else None,
            )
            num_cands = len(cand_indices)
            cand_masks = [masks[i] for i in cand_indices]
            cand_c30 = [0.0] * num_cands
            cand_chq = [0.0] * num_cands
            cand_ctoday = [0] * num_cands
            for dn_val in distinct_dns:
                cand_cdn_by_dn[dn_val] = [0.0] * num_cands

            for c_pos, m in enumerate(cand_masks):
                if m == 0:
                    continue
                s30 = 0.0
                shq = 0.0
                stod = 0
                bits = m
                while bits:
                    lsb = bits & -bits
                    j = lsb.bit_length() - 1
                    bits ^= lsb
                    s30 += unit_new_30[j]
                    shq += unit_new_hq[j]
                    stod += unit_new_today[j]
                cand_c30[c_pos] = s30
                cand_chq[c_pos] = shq
                cand_ctoday[c_pos] = stod
                for dn_val, u_dn in unit_new_dn_by_dn.items():
                    sdn = 0.0
                    bits = m
                    while bits:
                        lsb = bits & -bits
                        j = lsb.bit_length() - 1
                        bits ^= lsb
                        sdn += u_dn[j]
                    cand_cdn_by_dn[dn_val][c_pos] = sdn

        # Per-package caches for open-exposure expected weights by (adv_idx, fix_by) and (adv_idx, fix_by, dn)
        fb_base_cache: dict[tuple[int, int], tuple[float, float, int]] = {}
        fb_dn_cache: dict[tuple[int, int, int], float] = {}

        # Evaluate each active (dep_id, pkey) pair
        for pair_i, (dep_id, first_newer, open_list, open_mask, closeable_bits) in enumerate(
            active_pairs
        ):
            dep = deployments[dep_id]
            crit = dep.criticality
            dn = pair_dns[pair_i]
            u_new_dn = unit_new_dn_by_dn[dn]
            max_h = version_eval_horizon if version_eval_horizon >= dn else dn
            if h_q > max_h:
                max_h = h_q
            no_overdue_cutoff = day + max_h - 1

            # Plain fast path: oldest clean release > cur_v closes 100% of exposures with 0 new cost
            if eco == "plain" and first_newer <= max_clean_idx:
                clean_idx = avail_clean[bisect_left(avail_clean, first_newer)]
                tot_u30 = 0.0
                tot_udn = 0.0
                tot_uhq = 0.0
                tot_utod = 0
                for exp, adv in open_list:
                    j = adv_idx[adv.advisory_id]
                    fb = exp.fix_by
                    nfb = adv_new_fix_by[j]
                    if fb == nfb or (fb >= no_overdue_cutoff and nfb >= no_overdue_cutoff):
                        tot_u30 += unit_new_30[j]
                        tot_udn += u_new_dn[j]
                        tot_uhq += unit_new_hq[j]
                        tot_utod += unit_new_today[j]
                    else:
                        bk = (j, fb)
                        base_vals = fb_base_cache.get(bk)
                        if base_vals is None:
                            base_vals = (
                                _expected_unit_weight_sum(
                                    adv.severity, adv.exploited_day, adv.likelihood, fb, day, version_eval_horizon
                                ),
                                _expected_unit_weight_sum(
                                    adv.severity, adv.exploited_day, adv.likelihood, fb, day, h_q
                                ),
                                exposure_weight(1, adv.severity, adv.exploited_day, fb, day),
                            )
                            fb_base_cache[bk] = base_vals
                        dk = (j, fb, dn)
                        oudn = fb_dn_cache.get(dk)
                        if oudn is None:
                            oudn = _expected_unit_weight_sum(
                                adv.severity, adv.exploited_day, adv.likelihood, fb, day, dn
                            )
                            fb_dn_cache[dk] = oudn
                        tot_u30 += base_vals[0]
                        tot_uhq += base_vals[1]
                        tot_utod += base_vals[2]
                        tot_udn += oudn
                net_dn = crit * tot_udn
                net_hq = crit * tot_uhq
                net_today = crit * tot_utod
                if sat == 0.0:
                    priority = net_dn
                else:
                    rate_q = net_hq / h_q
                    priority = (1.0 - sat) * net_dn + sat * (rate_q * 4.0 + 0.3 * net_dn)
                plain_beneficial.append((priority, float(net_today), dep_id, pkey, rels[clean_idx]))
                continue

            # Precompute open-exposure sums and non-zero diffs relative to freshly-opened costs
            tot_u30 = 0.0
            tot_udn = 0.0
            tot_uhq = 0.0
            tot_utod = 0
            nz_mask = 0
            diff_by_bit: dict[int, tuple[float, float, float, int]] = {}

            for exp, adv in open_list:
                j = adv_idx[adv.advisory_id]
                fb = exp.fix_by
                nfb = adv_new_fix_by[j]
                if fb == nfb or (fb >= no_overdue_cutoff and nfb >= no_overdue_cutoff):
                    ou30 = unit_new_30[j]
                    oudn = u_new_dn[j]
                    ouhq = unit_new_hq[j]
                    outod = unit_new_today[j]
                else:
                    bk = (j, fb)
                    base_vals = fb_base_cache.get(bk)
                    if base_vals is None:
                        base_vals = (
                            _expected_unit_weight_sum(
                                adv.severity, adv.exploited_day, adv.likelihood, fb, day, version_eval_horizon
                            ),
                            _expected_unit_weight_sum(
                                adv.severity, adv.exploited_day, adv.likelihood, fb, day, h_q
                            ),
                            exposure_weight(1, adv.severity, adv.exploited_day, fb, day),
                        )
                        fb_base_cache[bk] = base_vals
                    ou30, ouhq, outod = base_vals
                    dk = (j, fb, dn)
                    oudn = fb_dn_cache.get(dk)
                    if oudn is None:
                        oudn = _expected_unit_weight_sum(
                            adv.severity, adv.exploited_day, adv.likelihood, fb, day, dn
                        )
                        fb_dn_cache[dk] = oudn
                    d30 = ou30 - unit_new_30[j]
                    ddn = oudn - u_new_dn[j]
                    dhq = ouhq - unit_new_hq[j]
                    dtod = outod - unit_new_today[j]
                    if d30 != 0.0 or ddn != 0.0 or dhq != 0.0 or dtod != 0:
                        bit_j = 1 << j
                        nz_mask |= bit_j
                        diff_by_bit[bit_j] = (d30, ddn, dhq, dtod)

                tot_u30 += ou30
                tot_udn += oudn
                tot_uhq += ouhq
                tot_utod += outod

            best_plain_key = None
            best_plain_info = None
            best_forced_key = None
            best_forced_info = None
            found_closing = False

            cand_cdn_cur = cand_cdn_by_dn[dn]
            start_c = bisect_left(cand_indices, first_newer)
            num_cands = len(cand_indices)

            for c_pos in range(start_c, num_cands):
                m = cand_masks[c_pos]
                if (open_mask & m) == open_mask:
                    continue
                found_closing = True
                rel_idx = cand_indices[c_pos]

                n30 = tot_u30 - cand_c30[c_pos]
                ndn = tot_udn - cand_cdn_cur[c_pos]
                nhq = tot_uhq - cand_chq[c_pos]
                ntod = tot_utod - cand_ctoday[c_pos]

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

                if eco == "plain":
                    k = (net_eval >= 0.0, net_eval, net_today, -rel_idx)
                    if best_plain_key is None or k > best_plain_key:
                        best_plain_key = k
                        best_plain_info = (priority, net_eval, net_today, rels[rel_idx])
                else:
                    if net_eval >= 0.0:
                        pkg_bundles = shared_options_by_pkg.setdefault(pkey, {})
                        entry = pkg_bundles.get(rel_idx)
                        if entry is None:
                            pkg_bundles[rel_idx] = (
                                rels[rel_idx],
                                [(dep_id, priority, net_eval, net_today)],
                            )
                        else:
                            entry[1].append((dep_id, priority, net_eval, net_today))
                    fk = (net_eval, priority, net_today, -rel_idx)
                    if best_forced_key is None or fk > best_forced_key:
                        best_forced_key = fk
                        best_forced_info = (net_eval, priority, net_today, rels[rel_idx])

            # Guaranteed O(1) Rule-4 fallback if none of the bounded candidates closed an exposure
            if not found_closing:
                best_closeable_j = (closeable_bits & -closeable_bits).bit_length() - 1
                best_closeable_u30 = -1.0
                cbits = closeable_bits
                while cbits:
                    lsb = cbits & -cbits
                    cbits ^= lsb
                    j = lsb.bit_length() - 1
                    u30_j = unit_new_30[j]
                    if lsb in diff_by_bit:
                        u30_j += diff_by_bit[lsb][0]
                    if u30_j > best_closeable_u30:
                        best_closeable_u30 = u30_j
                        best_closeable_j = j
                fb_idx = last_clear[best_closeable_j]
                m = masks[fb_idx]
                s30 = 0.0
                sdn = 0.0
                shq = 0.0
                stod = 0
                bits = m
                while bits:
                    lsb = bits & -bits
                    j = lsb.bit_length() - 1
                    bits ^= lsb
                    s30 += unit_new_30[j]
                    sdn += u_new_dn[j]
                    shq += unit_new_hq[j]
                    stod += unit_new_today[j]

                n30 = tot_u30 - s30
                ndn = tot_udn - sdn
                nhq = tot_uhq - shq
                ntod = tot_utod - stod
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

                fb_rel = rels[fb_idx]
                if eco == "plain":
                    best_plain_info = (priority, net_eval, net_today, fb_rel)
                else:
                    if net_eval >= 0.0:
                        pkg_bundles = shared_options_by_pkg.setdefault(pkey, {})
                        entry = pkg_bundles.get(fb_idx)
                        if entry is None:
                            pkg_bundles[fb_idx] = (
                                fb_rel,
                                [(dep_id, priority, net_eval, net_today)],
                            )
                        else:
                            entry[1].append((dep_id, priority, net_eval, net_today))
                    best_forced_info = (net_eval, priority, net_today, fb_rel)

            if eco == "plain" and best_plain_info is not None:
                priority, net_eval, net_today, rel = best_plain_info
                if net_eval >= 0.0:
                    plain_beneficial.append((priority, float(net_today), dep_id, pkey, rel))
                else:
                    forced_options.append((net_eval, priority, net_today, dep_id, pkey, rel))
            elif eco != "plain" and best_forced_info is not None:
                net_eval, priority, net_today, rel = best_forced_info
                forced_options.append((net_eval, priority, net_today, dep_id, pkey, rel))

    # Sort plain beneficial candidates descending by priority, then net_today, then dep_id, pkg
    plain_beneficial.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
    plain_idx = 0

    # Precompute current best bundle per non-plain package
    # pkey -> (total_priority, total_today, rel, active_members)
    best_bundle_per_pkg: dict[
        PackageKey, tuple[float, int, Release, list[tuple[str, float, float, int]]]
    ] = {}
    upgraded_pairs: set[tuple[str, PackageKey]] = set()
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()

    def refresh_pkg_best(pkey: PackageKey) -> None:
        bundles = shared_options_by_pkg.get(pkey)
        if not bundles:
            best_bundle_per_pkg.pop(pkey, None)
            return
        best_score = None
        best_val = None
        for rel_idx, (rel, members) in bundles.items():
            if (pkey[0], pkey[1], rel.version_key) in chosen_shared_slots:
                continue
            rem = [m for m in members if (m[0], pkey) not in upgraded_pairs]
            if not rem:
                continue
            tot_pri = sum(m[1] for m in rem)
            tot_today = sum(m[3] for m in rem)
            sc = (tot_pri, tot_today, -rel_idx)
            if best_score is None or sc > best_score:
                best_score = sc
                best_val = (tot_pri, tot_today, rel, rem)
        if best_val is None:
            best_bundle_per_pkg.pop(pkey, None)
        else:
            best_bundle_per_pkg[pkey] = best_val

    for pkey in list(shared_options_by_pkg.keys()):
        refresh_pkg_best(pkey)

    def find_best_shared() -> tuple[
        Optional[PackageKey],
        Optional[tuple[float, int, Release, list[tuple[str, float, float, int]]]],
    ]:
        best_pkey: Optional[PackageKey] = None
        best_key: Optional[tuple[float, float]] = None
        best_val = None
        for pkey, val in best_bundle_per_pkg.items():
            k = (val[0], float(val[1]))
            if best_key is None or k > best_key or (k == best_key and pkey < best_pkey):  # type: ignore[operator]
                best_key = k
                best_pkey = pkey
                best_val = val
        return best_pkey, best_val

    best_shared_pkey, best_shared_val = find_best_shared()

    upgrades: list[dict[str, str]] = []
    used_slots = 0

    # Phase 1: Greedily pick highest-gain beneficial 1-slot actions (plain singletons vs shared bundles)
    while used_slots < slots:
        while plain_idx < len(plain_beneficial) and (
            plain_beneficial[plain_idx][2],
            plain_beneficial[plain_idx][3],
        ) in upgraded_pairs:
            plain_idx += 1

        plain_cand = plain_beneficial[plain_idx] if plain_idx < len(plain_beneficial) else None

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
            best_shared_pkey, best_shared_val = find_best_shared()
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
