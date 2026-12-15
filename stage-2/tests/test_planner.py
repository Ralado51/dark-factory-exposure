from __future__ import annotations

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
    Freeze,
    PackageKey,
    Release,
    VersionKey,
    VersionRange,
    exposure_weight,
    sla_days,
)
from app.planner import plan_baseline_s2, plan_optimized_s2
from app.versions import parse_version


def count_plan_slots(upgrades: list[dict[str, str]]) -> int:
    plain_count = 0
    shared: set[tuple[str, str, VersionKey]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            plain_count += 1
        else:
            shared.add((eco, u["package"], parse_version(eco, u["version"])))
    return plain_count + len(shared)


def verify_plan_invariants_s2(
    day: int,
    slots: int,
    upgrades: list[dict[str, str]],
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
) -> None:
    """Strictly verify Stage-2 rules 3 and 4 (ecosystems, shared slots, yanks, freezes)."""
    used_slots = count_plan_slots(upgrades)
    assert used_slots <= slots, f"exceeded slots on day {day}: {used_slots} > {slots}"

    dow = day % 7
    seen_pairs: set[tuple[str, PackageKey]] = set()
    for u in upgrades:
        dep_id = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        ver = u["version"]
        pkey = (eco, pkg)
        assert dep_id in deployments, f"unknown deployment {dep_id}"
        dep = deployments[dep_id]
        assert dow in dep.windows_set, f"deployment {dep_id} not in window on day {day}"
        assert not any(f.contains(day) for f in freezes_by_dep.get(dep_id, ())), (
            f"deployment {dep_id} is frozen on day {day}"
        )
        assert pkey in dep.packages, f"deployment {dep_id} does not run {pkey}"
        vk = parse_version(eco, ver)
        rel = releases.get(pkey, {}).get(vk)
        assert rel is not None, f"unreleased version {pkey} {ver}"
        assert rel.yanked_day is None, f"yanked version {pkey} {ver}"
        assert rel.version == ver, f"upgrade version {ver!r} != released text {rel.version!r}"
        cur_vk = parse_version(eco, dep.packages[pkey])
        assert vk > cur_vk, f"target {ver} not newer than {dep.packages[pkey]}"
        pair = (dep_id, pkey)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)

    # Rule 4: if used_slots < slots, NO further upgrade allowed by 3 may close an open exposure
    if used_slots < slots:
        for (dep_id, adv_id), _ in exposures.items():
            dep = deployments[dep_id]
            if dow not in dep.windows_set:
                continue
            if any(f.contains(day) for f in freezes_by_dep.get(dep_id, ())):
                continue
            adv = advisories[adv_id]
            pkey = adv.pkg_key
            if (dep_id, pkey) in seen_pairs:
                continue
            cur_ver = dep.packages.get(pkey)
            if cur_ver is None:
                continue
            cur_vk = parse_version(adv.ecosystem, cur_ver)
            for vk, rel in releases.get(pkey, {}).items():
                if rel.yanked_day is not None:
                    continue
                if vk > cur_vk and not adv.matches(vk):
                    raise AssertionError(
                        f"Rule 4 violated on day {day}: used_slots={used_slots}/{slots} "
                        f"while ({dep_id}, {pkey}) -> {rel.version} closes {adv_id}"
                    )


def _make_version(eco: str, idx: int) -> str:
    if eco == "plain":
        return f"1.{idx}.0"
    if eco == "wren":
        return f"1.{idx}.0" if idx % 3 != 1 else f"1.{idx}.0-rc.1"
    if eco == "heron":
        return f"1.{idx}" if idx % 4 != 2 else f"1.{idx}rc1"
    if eco == "crane":
        return f"1.{idx}-1" if idx % 3 != 0 else f"1.{idx}~rc1-1"
    raise ValueError(eco)


def simulate_quarter_s2(
    seed: int,
    num_days: int = 180,
    num_deployments: int = 80,
    num_packages: int = 30,
    pkgs_per_dep: int = 10,
    num_advisories: int = 180,
    slots_per_day: int = 10,
    eco_weights: tuple[float, float, float, float] = (0.25, 0.25, 0.25, 0.25),
    rare_window_bias: float = 0.3,
    trap_advisory_prob: float = 0.2,
    yank_prob: float = 0.12,
    freeze_count: int = 40,
    exploit_scale: float = 1.0,
    planner_fn: Callable = plan_optimized_s2,
    check_invariants: bool = True,
) -> dict:
    rng = random.Random(seed)
    eco_list = ["plain", "wren", "heron", "crane"]

    pkg_keys: list[PackageKey] = []
    for i in range(num_packages):
        eco = rng.choices(eco_list, weights=eco_weights, k=1)[0]
        pkg_keys.append((eco, f"pkg-{i:03d}"))

    releases: dict[PackageKey, dict[VersionKey, Release]] = {}
    pkg_versions: dict[PackageKey, list[str]] = {}
    for pkey in pkg_keys:
        eco, pkg = pkey
        releases[pkey] = {}
        pkg_versions[pkey] = []
        for idx in range(6):
            v = _make_version(eco, idx)
            rel = Release.create(eco, pkg, v, day=0)
            releases[pkey][rel.version_key] = rel
            pkg_versions[pkey].append(v)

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
        chosen_pkgs = rng.sample(pkg_keys, min(pkgs_per_dep, len(pkg_keys)))
        dep_pkgs = {pkey: rng.choice(pkg_versions[pkey][:4]) for pkey in chosen_pkgs}
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=tid,
            criticality=crit,
            windows=wins,
            windows_set=frozenset(wins),
            packages=dep_pkgs,
            last_scan_day=0,
        )

    # Future releases & yanks
    release_events: dict[int, list[tuple[PackageKey, str]]] = {}
    yank_events: dict[int, list[tuple[PackageKey, str]]] = {}
    next_idx = {pkey: 6 for pkey in pkg_keys}
    for pkey in pkg_keys:
        eco, _ = pkey
        extra_rels = rng.randint(10, 22)
        rel_days = sorted(rng.randint(1, num_days - 1) for _ in range(extra_rels))
        for d in rel_days:
            v = _make_version(eco, next_idx[pkey])
            next_idx[pkey] += 1
            release_events.setdefault(d, []).append((pkey, v))
            if rng.random() < yank_prob and d + 3 < num_days:
                yday = rng.randint(d + 1, min(num_days - 1, d + 10))
                yank_events.setdefault(yday, []).append((pkey, v))

    all_pkg_vers_by_day: dict[PackageKey, list[tuple[int, str]]] = {
        pkey: [(0, v) for v in pkg_versions[pkey]] for pkey in pkg_keys
    }
    for d in sorted(release_events.keys()):
        for pkey, v in release_events[d]:
            all_pkg_vers_by_day[pkey].append((d, v))

    # Advisories & exploits
    adv_events: dict[int, list[dict]] = {}
    exploit_events: dict[int, list[str]] = {}
    for idx in range(num_advisories):
        aid = f"ADV-{idx:04d}"
        pub_day = rng.randint(0, max(1, num_days - 10))
        pkey = rng.choice(pkg_keys)
        eco, pkg = pkey
        avail = [v for (rd, v) in all_pkg_vers_by_day[pkey] if rd <= pub_day]
        avail.sort(key=lambda v: parse_version(eco, v))
        if len(avail) >= 4 and rng.random() < trap_advisory_prob:
            a_i = rng.randint(1, len(avail) - 2)
            b_i = rng.randint(a_i + 1, len(avail) - 1)
            ranges = [VersionRange.from_raw(eco, avail[a_i], avail[b_i])]
        else:
            if len(avail) >= 2 and rng.random() < 0.85:
                fix_idx = rng.randint(max(1, len(avail) - 4), len(avail) - 1)
                intro = None if rng.random() < 0.4 else avail[0]
                fixed = avail[fix_idx]
                if intro is not None and parse_version(eco, intro) >= parse_version(eco, fixed):
                    intro = None
                ranges = [VersionRange.from_raw(eco, intro, fixed)]
            else:
                future = [v for (rd, v) in all_pkg_vers_by_day[pkey] if rd > pub_day]
                future.sort(key=lambda v: parse_version(eco, v))
                fixed = future[0] if future and rng.random() < 0.7 else None
                ranges = [VersionRange.from_raw(eco, avail[0], fixed)]

        sev = rng.choice([25, 45, 60, 75, 85, 92, 98])
        lik = rng.choice([5, 20, 50, 120, 300, 600, 850])
        adv_events.setdefault(pub_day, []).append(
            {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
            }
        )
        p_exp = min(0.95, (lik / 1000.0) * exploit_scale)
        if rng.random() < p_exp:
            delay = rng.randint(0, min(60, max(0, num_days - 1 - pub_day)))
            exp_day = min(num_days - 1, pub_day + delay)
            exploit_events.setdefault(exp_day, []).append(aid)

    # Freeze events (registered 2..7 days ahead of freeze start!)
    freeze_events: dict[int, list[Freeze]] = {}
    for _ in range(freeze_count):
        reg_day = rng.randint(0, max(1, num_days - 20))
        start_day = reg_day + rng.randint(2, 7)
        end_day = min(num_days - 1, start_day + rng.randint(5, 16))
        did = f"d-{rng.randint(0, num_deployments - 1):03d}"
        freeze_events.setdefault(reg_day, []).append(
            Freeze(deployment_id=did, from_day=start_day, until_day=end_day, day=reg_day)
        )

    advisories: dict[str, Advisory] = {}
    advisories_by_pkg: dict[PackageKey, list[str]] = {}
    exposures: dict[tuple[str, str], Exposure] = {}
    freezes_by_dep: dict[str, list[Freeze]] = {}

    total_loss = 0
    total_upgrades = 0
    plan_times: list[float] = []

    for day in range(num_days):
        for pkey, ver in release_events.get(day, []):
            rel = Release.create(pkey[0], pkey[1], ver, day=day)
            releases.setdefault(pkey, {})[rel.version_key] = rel

        for pkey, ver in yank_events.get(day, []):
            vk = parse_version(pkey[0], ver)
            rel = releases.get(pkey, {}).get(vk)
            if rel is not None and rel.yanked_day is None:
                rel.yanked_day = day

        for f in freeze_events.get(day, []):
            freezes_by_dep.setdefault(f.deployment_id, []).append(f)

        for item in adv_events.get(day, []):
            adv = Advisory(
                advisory_id=item["advisory_id"],
                ecosystem=item["ecosystem"],
                package=item["package"],
                ranges=item["ranges"],
                severity=item["severity"],
                likelihood=item["likelihood"],
                published_day=day,
                exploited_day=None,
            )
            advisories[adv.advisory_id] = adv
            advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv.advisory_id)
            fix_by = day + sla_days(adv.severity)
            for dep in deployments.values():
                cver = dep.packages.get(adv.pkg_key)
                if cver is not None and adv.matches(parse_version(adv.ecosystem, cver)):
                    exposures[(dep.deployment_id, adv.advisory_id)] = Exposure(
                        deployment_id=dep.deployment_id,
                        advisory_id=adv.advisory_id,
                        opened_day=day,
                        fix_by=fix_by,
                    )

        for aid in exploit_events.get(day, []):
            if aid in advisories and advisories[aid].exploited_day is None:
                advisories[aid].exploited_day = day

        t0 = time.perf_counter()
        upgrades = planner_fn(
            day, slots_per_day, deployments, releases, advisories, exposures, freezes_by_dep
        )
        plan_times.append(time.perf_counter() - t0)

        if check_invariants:
            verify_plan_invariants_s2(
                day, slots_per_day, upgrades, deployments, releases, advisories, exposures, freezes_by_dep
            )

        touched_deps: set[str] = set()
        for u in upgrades:
            did = u["deployment_id"]
            deployments[did].packages[(u["ecosystem"], u["package"])] = u["version"]
            deployments[did].last_scan_day = day
            touched_deps.add(did)
        total_upgrades += len(upgrades)

        for did in touched_deps:
            dep = deployments[did]
            for key in [k for k in exposures if k[0] == did]:
                adv = advisories[key[1]]
                cver = dep.packages.get(adv.pkg_key)
                if cver is None or not adv.matches(parse_version(adv.ecosystem, cver)):
                    del exposures[key]
            for pkey, cver in dep.packages.items():
                vk = parse_version(pkey[0], cver)
                for aid in advisories_by_pkg.get(pkey, []):
                    if (did, aid) not in exposures:
                        adv = advisories[aid]
                        if adv.matches(vk):
                            exposures[(did, aid)] = Exposure(
                                deployment_id=did,
                                advisory_id=aid,
                                opened_day=day,
                                fix_by=day + sla_days(adv.severity),
                            )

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


def test_shared_slot_bundling_beats_baseline() -> None:
    """With 1 slot, upgrading 5 heron deployments to 2.0 beats 1 plain deployment with higher single weight."""
    deps = {
        "d0": Deployment("d0", "t1", 5, [0], frozenset([0]), {("plain", "p"): "1.0.0"}, 0),
    }
    for i in range(1, 6):
        deps[f"d{i}"] = Deployment(f"d{i}", "t1", 2, [0], frozenset([0]), {("heron", "h"): "1.0"}, 0)

    rels = {
        ("plain", "p"): {
            parse_version("plain", "1.0.0"): Release.create("plain", "p", "1.0.0", 0),
            parse_version("plain", "2.0.0"): Release.create("plain", "p", "2.0.0", 0),
        },
        ("heron", "h"): {
            parse_version("heron", "1.0"): Release.create("heron", "h", "1.0", 0),
            parse_version("heron", "2.0"): Release.create("heron", "h", "2.0", 0),
        },
    }
    advs = {
        "A-PLAIN": Advisory("A-PLAIN", "plain", "p", [VersionRange.from_raw("plain", "1.0.0", "2.0.0")], 80, 0, 0),
        "A-HERON": Advisory("A-HERON", "heron", "h", [VersionRange.from_raw("heron", "1.0", "2.0")], 75, 0, 0),
    }
    exps = {("d0", "A-PLAIN"): Exposure("d0", "A-PLAIN", 0, 30)}
    for i in range(1, 6):
        exps[(f"d{i}", "A-HERON")] = Exposure(f"d{i}", "A-HERON", 0, 30)

    # Baseline picks d0 (weight 400 vs single heron weight 150)
    b_up = plan_baseline_s2(0, 1, deps, rels, advs, exps, {})
    assert len(b_up) == 1 and b_up[0]["deployment_id"] == "d0"

    # Optimized picks all 5 heron deployments (combined weight 750 > 400) in 1 slot!
    o_up = plan_optimized_s2(0, 1, deps, rels, advs, exps, {})
    verify_plan_invariants_s2(0, 1, o_up, deps, rels, advs, exps, {})
    assert len(o_up) == 5
    assert all(u["ecosystem"] == "heron" for u in o_up)


def test_beats_s2_baseline_across_scenarios() -> None:
    scenarios = [
        ("mixed_ecosystems", dict(seed=101, num_days=180, num_deployments=80, num_packages=30, pkgs_per_dep=10, num_advisories=180, slots_per_day=8)),
        ("tight_slots_shared", dict(seed=202, num_days=180, num_deployments=120, num_packages=35, pkgs_per_dep=12, num_advisories=240, slots_per_day=5, eco_weights=(0.15, 0.30, 0.30, 0.25))),
        ("heavy_freezes", dict(seed=303, num_days=180, num_deployments=80, num_packages=25, pkgs_per_dep=10, num_advisories=180, slots_per_day=7, freeze_count=120)),
        ("heavy_yanks_traps", dict(seed=404, num_days=180, num_deployments=70, num_packages=20, pkgs_per_dep=10, num_advisories=220, slots_per_day=8, yank_prob=0.30, trap_advisory_prob=0.45)),
        ("exploit_storm", dict(seed=505, num_days=180, num_deployments=80, num_packages=30, pkgs_per_dep=10, num_advisories=200, slots_per_day=7, exploit_scale=1.5)),
        ("all_plain_compat", dict(seed=606, num_days=180, num_deployments=80, num_packages=30, pkgs_per_dep=10, num_advisories=180, slots_per_day=10, eco_weights=(1.0, 0.0, 0.0, 0.0))),
        ("max_scale_180d", dict(seed=707, num_days=180, num_deployments=300, num_packages=100, pkgs_per_dep=30, num_advisories=600, slots_per_day=20, freeze_count=150)),
    ]

    print("\n=== Stage-2 Quarter Loss Benchmark (180 days): Optimized vs Starting Policy ===")
    for name, kwargs in scenarios:
        base = simulate_quarter_s2(**kwargs, planner_fn=plan_baseline_s2, check_invariants=True)
        opt = simulate_quarter_s2(**kwargs, planner_fn=plan_optimized_s2, check_invariants=True)
        pct = (1.0 - opt["total_loss"] / base["total_loss"]) * 100.0 if base["total_loss"] > 0 else 0.0
        print(
            f"{name:20s} | base_loss={base['total_loss']:12,d} | opt_loss={opt['total_loss']:12,d} "
            f"| reduction={pct:6.2f}% | opt_max_plan={opt['max_plan_ms']:6.1f}ms"
        )
        assert opt["total_loss"] < base["total_loss"], (
            f"Optimized planner did not beat baseline on {name}: {opt['total_loss']} >= {base['total_loss']}"
        )
        assert opt["max_plan_ms"] < 500.0, f"Plan too slow on {name}: {opt['max_plan_ms']}ms"


def test_minimal_jump_avoids_unnecessary_tip_version() -> None:
    """When an older clean release covers all exposed deployments in 1 slot, do not jump to a newer rc/tip."""
    deps = {
        f"d{i}": Deployment(f"d{i}", "t1", 3, [0], frozenset([0]), {("wren", "lib"): "1.2.0"}, 0)
        for i in range(6)
    }
    rels = {
        ("wren", "lib"): {
            parse_version("wren", v): Release.create("wren", "lib", v, 0)
            for v in ("1.2.0", "1.3.0", "1.4.0", "2.0.0-rc.1")
        }
    }
    advs = {
        "A1": Advisory("A1", "wren", "lib", [VersionRange.from_raw("wren", "1.0.0", "1.3.0")], 75, 100, 0),
    }
    exps = {(f"d{i}", "A1"): Exposure(f"d{i}", "A1", 0, 30) for i in range(6)}

    ups = plan_optimized_s2(0, 1, deps, rels, advs, exps, {})
    verify_plan_invariants_s2(0, 1, ups, deps, rels, advs, exps, {})
    assert len(ups) == 6
    assert all(u["version"] == "1.3.0" for u in ups), f"Expected minimal jump 1.3.0, got {ups}"


def test_hot_package_high_release_count_bounded_latency() -> None:
    """Verify bounded latency (<= 500ms) and strict Rule 3/4 compliance on hot-package volume shapes."""
    ecos = ["plain", "wren", "wren", "heron", "crane"]
    fmt = {
        "plain": lambda i: f"1.{i}.0",
        "wren": lambda i: f"1.{i}.0",
        "heron": lambda i: f"1.{i}",
        "crane": lambda i: f"1.{i}-1",
    }

    for hot_rels in (60, 100, 250, 590):
        rng = random.Random(5)
        deps: dict[str, Deployment] = {}
        for i in range(300):
            wins = sorted(rng.sample(range(7), rng.randint(2, 7)))
            deps[f"d{i:03d}"] = Deployment(
                f"d{i:03d}", f"t{i % 20}", 1 + (i % 5), wins, frozenset(wins), {}, 1
            )
        pk = [(ecos[j], f"hot{j}") for j in range(5)]
        rels: dict[PackageKey, dict[VersionKey, Release]] = {}
        for e, name in pk:
            rm: dict[VersionKey, Release] = {}
            for i in range(hot_rels):
                r = Release.create(e, name, fmt[e](i), 0)
                rm[r.version_key] = r
            rels[(e, name)] = rm

        advs: dict[str, Advisory] = {}
        for k in range(600):
            e, name = pk[k % 5]
            ranges = []
            for q in range(10):
                lo = (k * 7 + q * 3 * max(1, hot_rels // 30)) % (hot_rels - 5)
                ranges.append(
                    VersionRange.from_raw(e, fmt[e](lo), fmt[e](lo + max(1, hot_rels // 60)))
                )
            advs[f"A{k:03d}"] = Advisory(
                f"A{k:03d}", e, name, ranges, [20, 50, 75, 95][k % 4], rng.randint(0, 1000), 0
            )

        exps: dict[tuple[str, str], Exposure] = {}
        for dep in deps.values():
            for e, name in pk:
                v = fmt[e](rng.randint(0, min(hot_rels - 1, 40)))
                dep.packages[(e, name)] = v
                vk = parse_version(e, v)
                for aid, adv in advs.items():
                    if adv.pkg_key == (e, name) and adv.matches(vk):
                        exps[(dep.deployment_id, aid)] = Exposure(
                            dep.deployment_id, aid, 1, 1 + sla_days(adv.severity)
                        )

        max_ms = 0.0
        for day, slots in [(2, 5), (3, 20), (4, 100), (5, 1000)]:
            t0 = time.perf_counter()
            ups = plan_optimized_s2(day, slots, deps, rels, advs, exps, {})
            dt_ms = (time.perf_counter() - t0) * 1000.0
            max_ms = max(max_ms, dt_ms)
            verify_plan_invariants_s2(day, slots, ups, deps, rels, advs, exps, {})

        print(f"hot_rels={hot_rels:3d} | exps={len(exps):5d} | max_plan={max_ms:5.1f}ms")
        assert max_ms < 500.0, f"Plan exceeded 500ms on hot_rels={hot_rels}: {max_ms:.1f}ms"


if __name__ == "__main__":
    test_shared_slot_bundling_beats_baseline()
    test_minimal_jump_avoids_unnecessary_tip_version()
    test_hot_package_high_release_count_bounded_latency()
    test_beats_s2_baseline_across_scenarios()
    print("\nAll Stage-2 planner tests passed!")
