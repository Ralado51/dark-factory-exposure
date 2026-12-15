from __future__ import annotations

from typing import Optional

from .models import (
    Advisory,
    Deployment,
    Exposure,
    VersionTuple,
    exposure_weight,
    parse_version_tuple,
    sla_days,
)


def _sorted_pkg_releases(
    releases: dict[str, dict[str, int]],
) -> dict[str, list[tuple[VersionTuple, str]]]:
    out: dict[str, list[tuple[VersionTuple, str]]] = {}
    for pkg, vers in releases.items():
        lst = [(parse_version_tuple(v), v) for v in vers.keys()]
        lst.sort(key=lambda x: x[0])
        out[pkg] = lst
    return out


def plan_baseline_s14(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[str, dict[str, int]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
) -> list[dict[str, str]]:
    """Exact implementation of the §14 starting policy for benchmarking."""
    if slots <= 0:
        return []

    dow = day % 7
    sorted_rels = _sorted_pkg_releases(releases)

    ranked: list[tuple[int, str, str, str, str]] = []
    for (dep_id, adv_id), exp in exposures.items():
        dep = deployments[dep_id]
        if dow not in dep.windows_set:
            continue
        adv = advisories[adv_id]
        cur_ver_str = dep.packages.get(adv.package)
        if cur_ver_str is None:
            continue
        cur_v = parse_version_tuple(cur_ver_str)
        rels = sorted_rels.get(adv.package)
        if not rels:
            continue
        target: Optional[str] = None
        for rv, rstr in rels:
            if rv > cur_v and not adv.matches(rv):
                target = rstr
                break
        if target is None:
            continue
        w = exposure_weight(
            dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, day
        )
        ranked.append((-w, dep_id, adv_id, adv.package, target))

    ranked.sort(key=lambda x: (x[0], x[1], x[2]))

    upgrades: list[dict[str, str]] = []
    chosen_pairs: set[tuple[str, str]] = set()
    for _, dep_id, _, pkg, target in ranked:
        if len(upgrades) >= slots:
            break
        pair = (dep_id, pkg)
        if pair in chosen_pairs:
            continue
        chosen_pairs.add(pair)
        upgrades.append(
            {"deployment_id": dep_id, "package": pkg, "version": target}
        )
    return upgrades


def _delta_next_window(windows_set: frozenset[int], day: int) -> int:
    for k in range(1, 8):
        if (day + k) % 7 in windows_set:
            return k
    return 7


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
    """
    O(1) exact closed-form sum of expected daily exposure weight (per unit criticality)
    over days [start_day, start_day + num_days - 1].
    """
    if severity == 0 or num_days <= 0:
        return 0.0
    # Number of days in [start_day, start_day + num_days - 1] that are NOT overdue (t <= fix_by)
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
    # On day dt: exp_mult = 10 - 9 * r^(dt+1)
    # Normal days: dt in [0, normal_days)
    # Overdue days: dt in [normal_days, num_days)
    norm_sum = 10.0 * normal_days - 9.0 * _geom_sum_r(r, 0, normal_days)
    over_sum = 10.0 * overdue_days - 9.0 * _geom_sum_r(r, normal_days, overdue_days)
    return float(severity) * (norm_sum + 5.0 * over_sum)


def _build_candidates(
    day: int,
    deployments: dict[str, Deployment],
    releases: dict[str, dict[str, int]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
    version_eval_horizon: int = 30,
) -> tuple[list[dict], int]:
    sorted_rels = _sorted_pkg_releases(releases)

    advisories_by_pkg: dict[str, list[Advisory]] = {}
    for adv in advisories.values():
        advisories_by_pkg.setdefault(adv.package, []).append(adv)

    # Group open exposures by (deployment_id, package)
    exps_by_pair: dict[tuple[str, str], list[tuple[Exposure, Advisory]]] = {}
    for (dep_id, adv_id), exp in exposures.items():
        adv = advisories[adv_id]
        exps_by_pair.setdefault((dep_id, adv.package), []).append((exp, adv))

    # Precompute which advisories match each released (package, version) for active packages
    active_pkgs = {pkg for (_, pkg) in exps_by_pair.keys()}
    matched_advs: dict[tuple[str, str], frozenset[str]] = {}
    for pkg in active_pkgs:
        pkg_advs = advisories_by_pkg.get(pkg, [])
        for rv, rstr in sorted_rels.get(pkg, []):
            matched_advs[(pkg, rstr)] = frozenset(
                adv.advisory_id for adv in pkg_advs if adv.matches(rv)
            )

    # Precompute unit-criticality eval cost for newly opened advisories (shared across all deployments!)
    unit_new_eval_cost: dict[str, float] = {}
    unit_new_today_cost: dict[str, int] = {}
    for pkg in active_pkgs:
        for adv in advisories_by_pkg.get(pkg, []):
            new_fix_by = day + sla_days(adv.severity)
            unit_new_eval_cost[adv.advisory_id] = _expected_unit_weight_sum(
                adv.severity,
                adv.exploited_day,
                adv.likelihood,
                new_fix_by,
                day,
                version_eval_horizon,
            )
            unit_new_today_cost[adv.advisory_id] = exposure_weight(
                1, adv.severity, adv.exploited_day, new_fix_by, day
            )

    dow = day % 7
    fleet_closeable = 0
    today_candidates: list[dict] = []

    for (dep_id, pkg), open_list in exps_by_pair.items():
        dep = deployments[dep_id]
        cur_ver_str = dep.packages.get(pkg)
        if cur_ver_str is None:
            continue
        cur_v = parse_version_tuple(cur_ver_str)
        rels = sorted_rels.get(pkg)
        if not rels or rels[-1][0] <= cur_v:
            continue

        open_adv_ids = {adv.advisory_id for _, adv in open_list}

        if dow not in dep.windows_set:
            # Only need to know whether ANY newer release closes ANY open exposure
            for rv, rstr in reversed(rels):
                if rv <= cur_v:
                    break
                if not open_adv_ids.issubset(matched_advs[(pkg, rstr)]):
                    fleet_closeable += 1
                    break
            continue

        # Iterate newest-to-oldest: if two newer releases produce the exact same
        # matched advisory set m, the newer version strictly dominates the older one.
        closing_rels: list[tuple[VersionTuple, str, frozenset[str]]] = []
        seen_m: set[frozenset[str]] = set()
        for rv, rstr in reversed(rels):
            if rv <= cur_v:
                break
            m = matched_advs[(pkg, rstr)]
            if m in seen_m:
                continue
            seen_m.add(m)
            if not open_adv_ids.issubset(m):
                closing_rels.append((rv, rstr, m))

        if not closing_rels:
            continue

        fleet_closeable += 1

        crit = dep.criticality
        open_eval_value = {
            adv.advisory_id: crit
            * _expected_unit_weight_sum(
                adv.severity,
                adv.exploited_day,
                adv.likelihood,
                exp.fix_by,
                day,
                version_eval_horizon,
            )
            for exp, adv in open_list
        }
        open_today_value = {
            adv.advisory_id: exposure_weight(
                crit, adv.severity, adv.exploited_day, exp.fix_by, day
            )
            for exp, adv in open_list
        }

        best_tuple = None
        best_choice = None
        for rv, rstr, m in closing_rels:
            closed_eval = 0.0
            closed_today = 0
            for aid, val in open_eval_value.items():
                if aid not in m:
                    closed_eval += val
                    closed_today += open_today_value[aid]

            opened_eval = 0.0
            opened_today = 0
            for aid in m:
                if aid not in open_adv_ids:
                    opened_eval += crit * unit_new_eval_cost[aid]
                    opened_today += crit * unit_new_today_cost[aid]

            net_eval = closed_eval - opened_eval
            net_today = closed_today - opened_today

            key = (net_eval, net_today, rv)
            if best_tuple is None or key > best_tuple:
                best_tuple = key
                best_choice = (rv, rstr, m, net_eval, net_today)

        assert best_choice is not None
        rv, rstr, m, net_eval, net_today = best_choice
        closed_exps = [(exp, adv) for exp, adv in open_list if adv.advisory_id not in m]
        pkg_advs = advisories_by_pkg.get(pkg, [])
        opened_advs = [
            adv
            for adv in pkg_advs
            if adv.advisory_id in m and adv.advisory_id not in open_adv_ids
        ]
        delta_next = _delta_next_window(dep.windows_set, day)

        today_candidates.append(
            {
                "deployment_id": dep_id,
                "package": pkg,
                "version": rstr,
                "criticality": crit,
                "delta_next": delta_next,
                "closed_exps": closed_exps,
                "opened_advs": opened_advs,
                "net_eval": net_eval,
                "net_today": net_today,
            }
        )

    return today_candidates, fleet_closeable


def plan_optimized(
    day: int,
    slots: int,
    deployments: dict[str, Deployment],
    releases: dict[str, dict[str, int]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
) -> list[dict[str, str]]:
    """
    Optimized Stage 1 planner satisfying §1 rules 3 and 4 while minimizing quarter loss (§11).
    """
    if slots <= 0:
        return []

    today_candidates, fleet_closeable = _build_candidates(
        day, deployments, releases, advisories, exposures
    )
    if not today_candidates:
        return []

    backlog_days = fleet_closeable / max(1, slots)
    h_q = max(7, min(30, int(backlog_days + 0.999)))
    sat = 0.0 if backlog_days <= 1.0 else min(1.0, (backlog_days - 1.0) / 8.0)

    beneficial: list[tuple[float, float, str, str, str]] = []
    forced: list[tuple[float, float, str, str, str]] = []

    for c in today_candidates:
        crit = c["criticality"]
        delta_next = c["delta_next"]
        closed_exps = c["closed_exps"]
        opened_advs = c["opened_advs"]

        def net_sum(num_days: int) -> float:
            closed_v = 0.0
            for exp, adv in closed_exps:
                closed_v += _expected_unit_weight_sum(
                    adv.severity,
                    adv.exploited_day,
                    adv.likelihood,
                    exp.fix_by,
                    day,
                    num_days,
                )
            opened_v = 0.0
            for adv in opened_advs:
                opened_v += _expected_unit_weight_sum(
                    adv.severity,
                    adv.exploited_day,
                    adv.likelihood,
                    day + sla_days(adv.severity),
                    day,
                    num_days,
                )
            return crit * (closed_v - opened_v)

        win_savings = net_sum(delta_next)
        if sat == 0.0:
            priority = win_savings
        else:
            rate_q = net_sum(h_q) / h_q
            priority = (1.0 - sat) * win_savings + sat * (
                rate_q * 4.0 + 0.3 * win_savings
            )

        entry = (
            priority,
            float(c["net_today"]),
            c["deployment_id"],
            c["package"],
            c["version"],
        )
        if c["net_eval"] >= 0.0:
            beneficial.append(entry)
        else:
            forced.append(entry)

    beneficial.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
    forced.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))

    selected = beneficial[:slots]
    if len(selected) < slots and forced:
        selected.extend(forced[: slots - len(selected)])

    return [
        {"deployment_id": dep_id, "package": pkg, "version": ver}
        for _, _, dep_id, pkg, ver in selected
    ]
