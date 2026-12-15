from __future__ import annotations

import copy
import random
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    VersionRange,
    exposure_weight,
    parse_version_tuple,
    sla_days,
)
from app.planner import plan_baseline_s14, plan_optimized


def verify_plan_invariants(
    day: int,
    slots: int,
    upgrades: list[dict[str, str]],
    deployments: dict[str, Deployment],
    releases: dict[str, dict[str, int]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
) -> None:
    """Strictly verify §1 rules 3 and 4 on a produced plan."""
    assert len(upgrades) <= slots, f"exceeded slots: {len(upgrades)} > {slots}"
    dow = day % 7
    seen_pairs: set[tuple[str, str]] = set()
    for u in upgrades:
        dep_id = u["deployment_id"]
        pkg = u["package"]
        ver = u["version"]
        assert dep_id in deployments, f"unknown deployment {dep_id}"
        dep = deployments[dep_id]
        assert dow in dep.windows_set, f"deployment {dep_id} not in window on day {day}"
        assert pkg in dep.packages, f"deployment {dep_id} does not run {pkg}"
        assert ver in releases.get(pkg, {}), f"unreleased version {pkg} {ver}"
        assert parse_version_tuple(ver) > parse_version_tuple(dep.packages[pkg]), (
            f"target {ver} not newer than {dep.packages[pkg]}"
        )
        pair = (dep_id, pkg)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)

    # Rule 4: if len(upgrades) < slots, NO other allowed upgrade may close any open exposure
    if len(upgrades) < slots:
        for (dep_id, adv_id), _ in exposures.items():
            dep = deployments[dep_id]
            if dow not in dep.windows_set:
                continue
            adv = advisories[adv_id]
            pair = (dep_id, adv.package)
            if pair in seen_pairs:
                continue
            cur_ver = dep.packages.get(adv.package)
            if cur_ver is None:
                continue
            cur_v = parse_version_tuple(cur_ver)
            for rver in releases.get(adv.package, {}):
                rv = parse_version_tuple(rver)
                if rv > cur_v and not adv.matches(rv):
                    raise AssertionError(
                        f"Rule 4 violated on day {day}: unused slots ({len(upgrades)}/{slots}) "
                        f"while ({dep_id}, {adv.package}) -> {rver} would close {adv_id}"
                    )


def simulate_quarter(
    seed: int,
    num_days: int = 180,
    num_deployments: int = 80,
    num_packages: int = 30,
    pkgs_per_dep: int = 10,
    num_advisories: int = 180,
    slots_per_day: int = 12,
    rare_window_bias: float = 0.3,
    trap_advisory_prob: float = 0.2,
    exploit_scale: float = 1.0,
    planner_fn: Callable = plan_optimized,
    check_invariants: bool = True,
) -> dict:
    rng = random.Random(seed)

    # Initial setup
    pkg_names = [f"pkg-{i:03d}" for i in range(num_packages)]
    releases: dict[str, dict[str, int]] = {}
    pkg_versions: dict[str, list[str]] = {}

    # Seed initial versions 1.0.0 .. 1.5.0 on day 0
    for p in pkg_names:
        releases[p] = {}
        pkg_versions[p] = []
        for minor in range(6):
            v = f"1.{minor}.0"
            releases[p][v] = 0
            pkg_versions[p].append(v)

    # Deployments
    deployments: dict[str, Deployment] = {}
    for i in range(num_deployments):
        did = f"d-{i:03d}"
        tid = f"t-{i % 10}"
        crit = rng.randint(1, 5)
        r = rng.random()
        if r < rare_window_bias:
            win_count = 1
        elif r < rare_window_bias + 0.35:
            win_count = 2
        elif r < 0.85:
            win_count = 3
        else:
            win_count = 7
        wins = sorted(rng.sample(range(7), win_count))
        chosen_pkgs = rng.sample(pkg_names, min(pkgs_per_dep, num_packages))
        dep_pkgs = {p: rng.choice(pkg_versions[p][:4]) for p in chosen_pkgs}
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=tid,
            criticality=crit,
            windows=wins,
            windows_set=frozenset(wins),
            packages=dep_pkgs,
            last_scan_day=0,
        )

    # Pre-generate future release schedule (up to ~30 versions per package)
    release_events: dict[int, list[tuple[str, str]]] = {}
    next_minor = {p: 6 for p in pkg_names}
    for p in pkg_names:
        extra_rels = rng.randint(10, 22)
        rel_days = sorted(rng.randint(1, num_days - 1) for _ in range(extra_rels))
        for d in rel_days:
            v = f"1.{next_minor[p]}.0"
            next_minor[p] += 1
            release_events.setdefault(d, []).append((p, v))

    # Pre-generate advisory schedule + exploit schedule
    # Build full timeline of versions per package to craft realistic ranges
    all_pkg_vers_by_day: dict[str, list[tuple[int, str]]] = {
        p: [(0, v) for v in pkg_versions[p]] for p in pkg_names
    }
    for d in sorted(release_events.keys()):
        for p, v in release_events[d]:
            all_pkg_vers_by_day[p].append((d, v))

    adv_events: dict[int, list[dict]] = {}
    exploit_events: dict[int, list[str]] = {}
    for idx in range(num_advisories):
        aid = f"ADV-{idx:04d}"
        pub_day = rng.randint(0, max(1, num_days - 10))
        pkg = rng.choice(pkg_names)
        avail = [v for (rd, v) in all_pkg_vers_by_day[pkg] if rd <= pub_day]
        # Pick range(s)
        if len(avail) >= 4 and rng.random() < trap_advisory_prob:
            # Trap / intermediate range: affects [v_a, v_b) where v_a > 1.0.0
            a_i = rng.randint(1, len(avail) - 2)
            b_i = rng.randint(a_i + 1, len(avail) - 1)
            ranges = [VersionRange.from_raw(avail[a_i], avail[b_i])]
        else:
            # Classic vulnerability affecting old versions up to a recent release (or unfixed briefly)
            if len(avail) >= 2 and rng.random() < 0.85:
                fix_idx = rng.randint(max(1, len(avail) - 4), len(avail) - 1)
                intro = None if rng.random() < 0.4 else avail[0]
                fixed = avail[fix_idx]
                if intro is not None and parse_version_tuple(intro) >= parse_version_tuple(fixed):
                    intro = None
                ranges = [VersionRange.from_raw(intro, fixed)]
            else:
                # Initially fixed in a future release (or unfixed)
                future = [v for (rd, v) in all_pkg_vers_by_day[pkg] if rd > pub_day]
                fixed = future[0] if future and rng.random() < 0.7 else None
                ranges = [VersionRange.from_raw(avail[0], fixed)]

        sev = rng.choice([25, 45, 60, 75, 85, 92, 98])
        lik = rng.choice([5, 20, 50, 120, 300, 600, 850])
        adv_events.setdefault(pub_day, []).append(
            {
                "advisory_id": aid,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
            }
        )
        # Exploit event correlated with likelihood
        p_exp = min(0.95, (lik / 1000.0) * exploit_scale)
        if rng.random() < p_exp:
            delay = rng.randint(0, min(60, max(0, num_days - 1 - pub_day)))
            exp_day = min(num_days - 1, pub_day + delay)
            exploit_events.setdefault(exp_day, []).append(aid)

    # Criticality / window change events
    change_events: dict[int, list[tuple[str, int]]] = {}
    for _ in range(num_deployments // 3):
        d = rng.randint(10, num_days - 10)
        did = f"d-{rng.randint(0, num_deployments - 1):03d}"
        change_events.setdefault(d, []).append((did, rng.randint(1, 5)))

    advisories: dict[str, Advisory] = {}
    advisories_by_pkg: dict[str, list[str]] = {}
    exposures: dict[tuple[str, str], Exposure] = {}

    total_loss = 0
    total_upgrades = 0
    plan_times: list[float] = []

    for day in range(num_days):
        # 1. Publish releases
        for pkg, ver in release_events.get(day, []):
            releases.setdefault(pkg, {})[ver] = day

        # 2. Publish advisories
        for item in adv_events.get(day, []):
            adv = Advisory(
                advisory_id=item["advisory_id"],
                package=item["package"],
                ranges=item["ranges"],
                severity=item["severity"],
                likelihood=item["likelihood"],
                published_day=day,
                exploited_day=None,
            )
            advisories[adv.advisory_id] = adv
            advisories_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
            fix_by = day + sla_days(adv.severity)
            for dep in deployments.values():
                cver = dep.packages.get(adv.package)
                if cver is not None and adv.matches(parse_version_tuple(cver)):
                    exposures[(dep.deployment_id, adv.advisory_id)] = Exposure(
                        deployment_id=dep.deployment_id,
                        advisory_id=adv.advisory_id,
                        opened_day=day,
                        fix_by=fix_by,
                    )

        # 3. Flag exploits
        for aid in exploit_events.get(day, []):
            if aid in advisories and advisories[aid].exploited_day is None:
                advisories[aid].exploited_day = day

        # 4. Criticality changes
        for did, new_crit in change_events.get(day, []):
            deployments[did].criticality = new_crit

        # 5. Ask for plan
        t0 = time.perf_counter()
        upgrades = planner_fn(day, slots_per_day, deployments, releases, advisories, exposures)
        plan_times.append(time.perf_counter() - t0)

        if check_invariants:
            verify_plan_invariants(
                day, slots_per_day, upgrades, deployments, releases, advisories, exposures
            )

        # 6. Carry out upgrades and scan
        touched_deps: set[str] = set()
        for u in upgrades:
            did = u["deployment_id"]
            deployments[did].packages[u["package"]] = u["version"]
            deployments[did].last_scan_day = day
            touched_deps.add(did)
        total_upgrades += len(upgrades)

        # Reconcile exposures for touched deployments
        for did in touched_deps:
            dep = deployments[did]
            # Close exposures no longer matching
            for key in [k for k in exposures if k[0] == did]:
                adv = advisories[key[1]]
                cver = dep.packages.get(adv.package)
                if cver is None or not adv.matches(parse_version_tuple(cver)):
                    del exposures[key]
            # Open newly matched exposures
            for pkg, cver in dep.packages.items():
                vt = parse_version_tuple(cver)
                for aid in advisories_by_pkg.get(pkg, []):
                    if (did, aid) not in exposures:
                        adv = advisories[aid]
                        if adv.matches(vt):
                            exposures[(did, aid)] = Exposure(
                                deployment_id=did,
                                advisory_id=aid,
                                opened_day=day,
                                fix_by=day + sla_days(adv.severity),
                            )

        # 7. Accumulate day's loss (§11: weights of exposures holding after day's plan is carried out)
        day_loss = 0
        for (did, aid), exp in exposures.items():
            dep = deployments[did]
            adv = advisories[aid]
            day_loss += exposure_weight(
                dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, day
            )
        total_loss += day_loss

    return {
        "total_loss": total_loss,
        "total_upgrades": total_upgrades,
        "max_plan_ms": max(plan_times) * 1000.0,
        "avg_plan_ms": (sum(plan_times) / len(plan_times)) * 1000.0,
        "end_open_exposures": len(exposures),
    }


def test_rule4_forced_negative_upgrade() -> None:
    """Rule 4 forbids leaving slots unused even when the only closing upgrade opens a worse exposure."""
    deps = {
        "d1": Deployment("d1", "t1", 5, [0], frozenset([0]), {"libz": "1.0.0"}, 0),
    }
    rels = {"libz": {"1.0.0": 0, "2.0.0": 0}}
    advs = {
        "A1": Advisory("A1", "libz", [VersionRange.from_raw("1.0.0", "2.0.0")], 10, 0, 0),
        "A2": Advisory("A2", "libz", [VersionRange.from_raw("2.0.0", None)], 100, 1000, 0, exploited_day=0),
    }
    exps = {("d1", "A1"): Exposure("d1", "A1", 0, 180)}
    upgrades = plan_optimized(0, 1, deps, rels, advs, exps)
    verify_plan_invariants(0, 1, upgrades, deps, rels, advs, exps)
    assert upgrades == [{"deployment_id": "d1", "package": "libz", "version": "2.0.0"}]


def test_avoids_trap_version_and_closes_multiple() -> None:
    """Planner avoids intermediate trap release 1.1.0 and closes both A1 and A3 with 1.2.0."""
    deps = {
        "d1": Deployment("d1", "t1", 3, [0], frozenset([0]), {"libz": "1.0.0"}, 0),
    }
    rels = {"libz": {"1.0.0": 0, "1.1.0": 0, "1.2.0": 0}}
    advs = {
        "A1": Advisory("A1", "libz", [VersionRange.from_raw("1.0.0", "1.1.0")], 50, 0, 0),
        "A2": Advisory("A2", "libz", [VersionRange.from_raw("1.1.0", "1.2.0")], 95, 500, 0),
        "A3": Advisory("A3", "libz", [VersionRange.from_raw("1.0.0", "1.2.0")], 60, 0, 0),
    }
    exps = {
        ("d1", "A1"): Exposure("d1", "A1", 0, 90),
        ("d1", "A3"): Exposure("d1", "A3", 0, 90),
    }
    upgrades = plan_optimized(0, 1, deps, rels, advs, exps)
    verify_plan_invariants(0, 1, upgrades, deps, rels, advs, exps)
    assert upgrades == [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]


def test_beats_s14_across_scenarios() -> None:
    scenarios = [
        ("balanced_quarter", dict(seed=101, num_days=180, num_deployments=80, num_packages=30, pkgs_per_dep=10, num_advisories=180, slots_per_day=15)),
        ("tight_slots_backlog", dict(seed=202, num_days=180, num_deployments=120, num_packages=40, pkgs_per_dep=12, num_advisories=250, slots_per_day=8)),
        ("rare_windows_overdue", dict(seed=303, num_days=180, num_deployments=60, num_packages=25, pkgs_per_dep=10, num_advisories=160, slots_per_day=10, rare_window_bias=0.6)),
        ("multi_advisory_traps", dict(seed=404, num_days=180, num_deployments=70, num_packages=20, pkgs_per_dep=10, num_advisories=240, slots_per_day=12, trap_advisory_prob=0.45)),
        ("exploit_storm", dict(seed=505, num_days=180, num_deployments=80, num_packages=30, pkgs_per_dep=10, num_advisories=200, slots_per_day=10, exploit_scale=1.5)),
        ("max_scale_180d", dict(seed=606, num_days=180, num_deployments=300, num_packages=100, pkgs_per_dep=30, num_advisories=600, slots_per_day=35)),
    ]

    print("\n=== Quarter Loss Benchmark (180 days): Optimized Planner vs §14 Baseline ===")
    for name, kwargs in scenarios:
        base = simulate_quarter(**kwargs, planner_fn=plan_baseline_s14, check_invariants=True)
        opt = simulate_quarter(**kwargs, planner_fn=plan_optimized, check_invariants=True)
        pct = (1.0 - opt["total_loss"] / base["total_loss"]) * 100.0 if base["total_loss"] > 0 else 0.0
        print(
            f"{name:22s} | s14_loss={base['total_loss']:12,d} | opt_loss={opt['total_loss']:12,d} "
            f"| reduction={pct:6.2f}% | opt_max_plan={opt['max_plan_ms']:6.1f}ms"
        )
        assert opt["total_loss"] < base["total_loss"], (
            f"Optimized planner did not beat §14 on {name}: {opt['total_loss']} >= {base['total_loss']}"
        )
        assert opt["max_plan_ms"] < 500.0, f"Plan too slow on {name}: {opt['max_plan_ms']}ms"


if __name__ == "__main__":
    test_rule4_forced_negative_upgrade()
    test_avoids_trap_version_and_closes_multiple()
    test_beats_s14_across_scenarios()
    print("\nAll planner tests passed!")
