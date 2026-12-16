from __future__ import annotations

import random
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.models import (
    Acceptance,
    Advisory,
    Deployment,
    Exposure,
    ExposureInterval,
    Freeze,
    PackageKey,
    Plan,
    Release,
    Requirement,
    VersionKey,
    VersionRange,
    exposure_weight,
    sla_days,
)
from app.planner import (
    _build_dep_eco_context,
    _check_full_eco_rule3,
    _solve_co_upgrade_min_upgrades,
    _sorted_active_releases,
    plan_baseline_s4,
    plan_optimized_s4,
)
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


def verify_plan_invariants_s3(
    day: int,
    slots: int,
    upgrades: list[dict[str, str]],
    deployments: dict[str, Deployment],
    releases: dict[PackageKey, dict[VersionKey, Release]],
    advisories: dict[str, Advisory],
    exposures: dict[tuple[str, str], Exposure],
    freezes_by_dep: dict[str, list[Freeze]],
) -> None:
    """Strictly verify Stage-3 Rules 3 and 4 (ecosystems, shared slots, yanks, freezes, dependencies)."""
    used_slots = count_plan_slots(upgrades)
    assert used_slots <= slots, f"exceeded slots on day {day}: {used_slots} > {slots}"

    dow = day % 7
    seen_pairs: set[tuple[str, PackageKey]] = set()
    upgraded_by_dep_eco: dict[tuple[str, str], dict[str, Release]] = {}
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()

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
        upgraded_by_dep_eco.setdefault((dep_id, eco), {})[pkg] = rel
        if eco != "plain":
            chosen_shared_slots.add((eco, pkg, vk))

    # Rule 3 dependency sentence: after a deployment's upgrades are carried out together,
    # every requirement of an upgraded package holds, and so does every requirement on an upgraded package.
    for (dep_id, eco), up_map in upgraded_by_dep_eco.items():
        dep = deployments[dep_id]
        eco_pkgs = {pkg for (e, pkg) in dep.packages.keys() if e == eco}
        after_rels: dict[str, Release] = {}
        for pkg in eco_pkgs:
            if pkg in up_map:
                after_rels[pkg] = up_map[pkg]
            else:
                after_rels[pkg] = releases[(eco, pkg)][parse_version(eco, dep.packages[(eco, pkg)])]

        for pkg, rel in after_rels.items():
            pkg_upgraded = pkg in up_map
            for req in rel.requires:
                tgt = req.package
                tgt_upgraded = tgt in up_map
                if pkg_upgraded or tgt_upgraded:
                    assert tgt in after_rels, (
                        f"Rule 3 violated on day {day}: {dep_id} {eco} {pkg}->{rel.version} requires missing {tgt}"
                    )
                    assert req.range.contains(after_rels[tgt].version_key), (
                        f"Rule 3 violated on day {day}: {dep_id} {eco} {pkg}({rel.version}) requires "
                        f"{tgt} in {req.range.to_dict()}, got {after_rels[tgt].version}"
                    )

    # Rule 4: if used_slots < slots, NO set of upgrades of one deployment allowed by Rule 3
    # (within remaining slots) may close an open exposure!
    if used_slots < slots:
        rem_slots = slots - used_slots
        sorted_active = _sorted_active_releases(releases)
        ctx_cache = {}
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
            eco, pkg = pkey
            if pkey not in dep.packages:
                continue
            ckey = (dep_id, eco)
            ctx = ctx_cache.get(ckey)
            if ctx is None:
                ctx = _build_dep_eco_context(dep, eco, releases, sorted_active)
                ctx_cache[ckey] = ctx
            closing = [r for r in ctx.avail_rels[pkg] if not adv.matches(r.version_key)]
            if not closing:
                continue
            dep_up = upgraded_by_dep_eco.get(ckey, {})
            sol = _solve_co_upgrade_min_upgrades(
                ctx=ctx,
                already_upgraded=dep_up,
                target_pkg=pkg,
                target_closing_rels=closing,
                chosen_shared_slots=chosen_shared_slots,
                max_new_slots=rem_slots,
                prefer_score_fn=None,
            )
            if sol is not None:
                # Double-check the witness solution is truly Rule 3 valid
                comb = dict(dep_up)
                comb.update(sol)
                assert _check_full_eco_rule3(ctx, comb)
                raise AssertionError(
                    f"Rule 4 violated on day {day}: used_slots={used_slots}/{slots}, "
                    f"witness co-upgrade for ({dep_id}, {adv_id}) exists: "
                    f"{ {p: r.version for p, r in sol.items()} }"
                )


def _make_version(eco: str, major: int, minor: int) -> str:
    if eco == "plain":
        return f"{major}.{minor}.0"
    if eco == "wren":
        return f"{major}.{minor}.0" if minor % 3 != 1 else f"{major}.{minor}.0-rc.1"
    if eco == "heron":
        return f"{major}.{minor}" if minor % 4 != 2 else f"{major}.{minor}rc1"
    if eco == "crane":
        return f"{major}.{minor}-1" if minor % 3 != 0 else f"{major}.{minor}~rc1-1"
    raise ValueError(eco)


def simulate_quarter_s3(
    seed: int,
    num_days: int = 180,
    num_deployments: int = 80,
    num_stacks: int = 10,
    stack_size: int = 4,
    num_standalone_pkgs: int = 10,
    num_advisories: int = 180,
    slots_per_day: int = 10,
    eco_weights: tuple[float, float, float, float] = (0.25, 0.25, 0.25, 0.25),
    rare_window_bias: float = 0.3,
    trap_advisory_prob: float = 0.2,
    yank_prob: float = 0.1,
    freeze_count: int = 35,
    exploit_scale: float = 1.0,
    planner_fn: Callable = plan_optimized_s4,
    check_invariants: bool = True,
) -> dict:
    """
    Simulate a 180-day Stage-3 quarter with multi-package dependency stacks
    (base library <- mid layer <- clients, with major-version compatibility boundaries
    forcing coordinated co-upgrades when advisories span a major version), standalone
    packages, ecosystems, yanks, freezes, trap advisories, and exploits.
    """
    rng = random.Random(seed)
    eco_list = ["plain", "wren", "heron", "crane"]

    # Build dependency stacks: within each stack (same ecosystem), pkg 0 is base lib,
    # pkg 1..stack_size-1 depend on earlier packages with major-version-locked ranges!
    stacks: list[list[PackageKey]] = []
    all_pkg_keys: list[PackageKey] = []
    pkg_deps: dict[PackageKey, list[PackageKey]] = {}

    for s in range(num_stacks):
        eco = rng.choices(eco_list, weights=eco_weights, k=1)[0]
        stack_keys: list[PackageKey] = []
        for k in range(stack_size):
            pkey = (eco, f"s{s:02d}-p{k}")
            stack_keys.append(pkey)
            all_pkg_keys.append(pkey)
            if k == 0:
                pkg_deps[pkey] = []
            elif k == 1:
                pkg_deps[pkey] = [stack_keys[0]]
            else:
                # Depend on base lib and optionally mid layer (fan-in + diamond)
                deps = [stack_keys[0]]
                if rng.random() < 0.5:
                    deps.append(stack_keys[1])
                pkg_deps[pkey] = deps
        stacks.append(stack_keys)

    standalone_keys: list[PackageKey] = []
    for i in range(num_standalone_pkgs):
        eco = rng.choices(eco_list, weights=eco_weights, k=1)[0]
        pkey = (eco, f"solo-{i:02d}")
        standalone_keys.append(pkey)
        all_pkg_keys.append(pkey)
        pkg_deps[pkey] = []

    # Generate releases across major tracks 1, 2, 3, 4 (with minor versions 0..3 per major)
    # Within major M, a dependent package at major M requires its dependency at [M.0, (M+1).0)!
    releases: dict[PackageKey, dict[VersionKey, Release]] = {pk: {} for pk in all_pkg_keys}
    initial_vers: dict[PackageKey, list[tuple[int, str]]] = {pk: [] for pk in all_pkg_keys}
    release_events: dict[int, list[tuple[PackageKey, Release]]] = {}
    yank_events: dict[int, list[tuple[PackageKey, VersionKey]]] = {}
    all_vers_by_day: dict[PackageKey, list[tuple[int, str]]] = {pk: [] for pk in all_pkg_keys}

    def make_reqs_for_major(pkey: PackageKey, major: int) -> tuple[Requirement, ...]:
        eco = pkey[0]
        deps = pkg_deps[pkey]
        if not deps:
            return ()
        reqs = []
        lo_s = _make_version(eco, major, 0)
        hi_s = _make_version(eco, major + 1, 0)
        for dep_pk in deps:
            reqs.append(
                Requirement(
                    package=dep_pk[1],
                    range=VersionRange.from_raw(eco, lo_s, hi_s),
                )
            )
        return tuple(reqs)

    # Initial releases on day 0: major 1 minors 0..2, plus major 2 minor 0 for half the stacks
    for pkey in all_pkg_keys:
        eco, pkg = pkey
        for minor in range(3):
            v = _make_version(eco, 1, minor)
            rel = Release.create(eco, pkg, v, day=0, requires=make_reqs_for_major(pkey, 1))
            releases[pkey][rel.version_key] = rel
            initial_vers[pkey].append((1, v))
            all_vers_by_day[pkey].append((0, v))

    # Future releases for stacks (synchronized major bumps on same day so co-upgrades are feasible!)
    for stack in stacks:
        for major in (2, 3, 4):
            bump_day = rng.randint((major - 2) * 45 + 1, min(num_days - 5, (major - 1) * 55))
            for minor in range(3):
                rday = min(num_days - 2, bump_day + minor * rng.randint(4, 12))
                for pkey in stack:
                    eco, pkg = pkey
                    v = _make_version(eco, major, minor)
                    rel = Release.create(eco, pkg, v, day=rday, requires=make_reqs_for_major(pkey, major))
                    release_events.setdefault(rday, []).append((pkey, rel))
                    all_vers_by_day[pkey].append((rday, v))
                    if minor > 0 and rng.random() < yank_prob and rday + 3 < num_days:
                        yday = rng.randint(rday + 1, min(num_days - 1, rday + 10))
                        yank_events.setdefault(yday, []).append((pkey, rel.version_key))

    for pkey in standalone_keys:
        eco, pkg = pkey
        for major in (2, 3, 4):
            for minor in range(3):
                rday = rng.randint(1, num_days - 2)
                v = _make_version(eco, major, minor)
                rel = Release.create(eco, pkg, v, day=rday, requires=())
                release_events.setdefault(rday, []).append((pkey, rel))
                all_vers_by_day[pkey].append((rday, v))
                if minor > 0 and rng.random() < yank_prob and rday + 3 < num_days:
                    yday = rng.randint(rday + 1, min(num_days - 1, rday + 10))
                    yank_events.setdefault(yday, []).append((pkey, rel.version_key))

    # Deployments: each deployment runs 2-3 whole stacks (at major 1) + 2-3 standalone pkgs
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
        chosen_stacks = rng.sample(stacks, min(3, len(stacks)))
        dep_pkgs: dict[PackageKey, str] = {}
        for st in chosen_stacks:
            for pk in st:
                dep_pkgs[pk] = rng.choice([v for (_, v) in initial_vers[pk][:2]])
        for pk in rng.sample(standalone_keys, min(3, len(standalone_keys))):
            dep_pkgs[pk] = rng.choice([v for (_, v) in initial_vers[pk][:2]])
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=tid,
            criticality=crit,
            windows=wins,
            windows_set=frozenset(wins),
            packages=dep_pkgs,
            last_scan_day=0,
        )

    # Advisories & exploits (bias toward base libs in stacks to force lots of co-upgrades!)
    base_lib_keys = [st[0] for st in stacks]
    adv_events: dict[int, list[Advisory]] = {}
    exploit_events: dict[int, list[str]] = {}
    for idx in range(num_advisories):
        aid = f"ADV-{idx:04d}"
        pub_day = rng.randint(0, max(1, num_days - 10))
        if rng.random() < 0.55 and base_lib_keys:
            pkey = rng.choice(base_lib_keys)
        else:
            pkey = rng.choice(all_pkg_keys)
        eco, pkg = pkey
        avail = sorted(
            {v for (rd, v) in all_vers_by_day[pkey] if rd <= pub_day},
            key=lambda v: parse_version(eco, v),
        )
        if not avail:
            continue
        if len(avail) >= 4 and rng.random() < trap_advisory_prob:
            a_i = rng.randint(1, len(avail) - 2)
            b_i = rng.randint(a_i + 1, len(avail) - 1)
            ranges = [VersionRange.from_raw(eco, avail[a_i], avail[b_i])]
        else:
            # Often force a major version jump!
            fixed_cands = [v for (rd, v) in all_vers_by_day[pkey] if rd <= pub_day + 20]
            fixed_cands = sorted(set(fixed_cands), key=lambda v: parse_version(eco, v))
            if len(fixed_cands) >= 2:
                fix_v = fixed_cands[rng.randint(max(1, len(fixed_cands) // 2), len(fixed_cands) - 1)]
                intro = None if rng.random() < 0.5 else avail[0]
                if intro is not None and parse_version(eco, intro) >= parse_version(eco, fix_v):
                    intro = None
                ranges = [VersionRange.from_raw(eco, intro, fix_v)]
            else:
                ranges = [VersionRange.from_raw(eco, avail[0], None)]

        sev = rng.choice([25, 45, 60, 75, 85, 92, 98])
        lik = rng.choice([5, 20, 50, 120, 300, 600, 850])
        adv = Advisory(
            advisory_id=aid,
            ecosystem=eco,
            package=pkg,
            ranges=ranges,
            severity=sev,
            likelihood=lik,
            published_day=pub_day,
            exploited_day=None,
        )
        adv_events.setdefault(pub_day, []).append(adv)
        p_exp = min(0.95, (lik / 1000.0) * exploit_scale)
        if rng.random() < p_exp:
            delay = rng.randint(0, min(60, max(0, num_days - 1 - pub_day)))
            exp_day = min(num_days - 1, pub_day + delay)
            exploit_events.setdefault(exp_day, []).append(aid)

    # Freezes
    freeze_events: dict[int, list[Freeze]] = {}
    dep_id_list = sorted(deployments.keys())
    for _ in range(freeze_count):
        f_day = rng.randint(0, max(0, num_days - 15))
        f_from = rng.randint(f_day, min(num_days - 1, f_day + 10))
        f_until = rng.randint(f_from, min(num_days - 1, f_from + rng.randint(2, 12)))
        did = rng.choice(dep_id_list)
        freeze_events.setdefault(f_day, []).append(
            Freeze(deployment_id=did, from_day=f_from, until_day=f_until, day=f_day)
        )

    advisories: dict[str, Advisory] = {}
    advisories_by_pkg: dict[PackageKey, list[str]] = {}
    exposures: dict[tuple[str, str], Exposure] = {}
    freezes_by_dep: dict[str, list[Freeze]] = {}

    total_loss = 0
    total_plan_ms = 0.0
    max_plan_ms = 0.0
    total_upgrades = 0
    total_co_upgrade_deps = 0

    for d in range(num_days):
        for pkey, rel in release_events.get(d, ()):
            releases[pkey].setdefault(rel.version_key, rel)
        for pkey, vk in yank_events.get(d, ()):
            rel_obj = releases[pkey].get(vk)
            if rel_obj is not None and rel_obj.yanked_day is None:
                rel_obj.yanked_day = d
        for fr in freeze_events.get(d, ()):
            freezes_by_dep.setdefault(fr.deployment_id, []).append(fr)
        for adv in adv_events.get(d, ()):
            advisories[adv.advisory_id] = adv
            advisories_by_pkg.setdefault(adv.pkg_key, []).append(adv.advisory_id)
            fb = d + sla_days(adv.severity)
            for dep in deployments.values():
                vstr = dep.packages.get(adv.pkg_key)
                if vstr is not None and adv.matches(parse_version(adv.ecosystem, vstr)):
                    exposures[(dep.deployment_id, adv.advisory_id)] = Exposure(
                        deployment_id=dep.deployment_id,
                        advisory_id=adv.advisory_id,
                        opened_day=d,
                        fix_by=fb,
                    )
        for aid in exploit_events.get(d, ()):
            if aid in advisories and advisories[aid].exploited_day is None:
                advisories[aid].exploited_day = d

        t0 = time.perf_counter()
        ups = planner_fn(
            day=d,
            slots=slots_per_day,
            deployments=deployments,
            releases=releases,
            advisories=advisories,
            exposures=exposures,
            freezes_by_dep=freezes_by_dep,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        total_plan_ms += dt_ms
        if dt_ms > max_plan_ms:
            max_plan_ms = dt_ms

        if check_invariants:
            verify_plan_invariants_s3(
                d, slots_per_day, ups, deployments, releases, advisories, exposures, freezes_by_dep
            )

        total_upgrades += len(ups)
        per_dep_counts: dict[str, int] = {}
        for u in ups:
            per_dep_counts[u["deployment_id"]] = per_dep_counts.get(u["deployment_id"], 0) + 1
        total_co_upgrade_deps += sum(1 for c in per_dep_counts.values() if c >= 2)

        # Apply upgrades (simulating team rollout + scanner report on day d)
        by_dep: dict[str, list[dict[str, str]]] = {}
        for u in ups:
            by_dep.setdefault(u["deployment_id"], []).append(u)
        for dep_id, dep_ups in by_dep.items():
            dep = deployments[dep_id]
            for u in dep_ups:
                dep.packages[(u["ecosystem"], u["package"])] = u["version"]
            dep.last_scan_day = d
            # Reconcile exposures for dep
            existing = {aid for (did, aid) in exposures.keys() if did == dep_id}
            should_open = set()
            for pkey, vstr in dep.packages.items():
                vk = parse_version(pkey[0], vstr)
                for aid in advisories_by_pkg.get(pkey, ()):
                    if advisories[aid].matches(vk):
                        should_open.add(aid)
            for aid in existing - should_open:
                exposures.pop((dep_id, aid), None)
            for aid in should_open - existing:
                exposures[(dep_id, aid)] = Exposure(
                    deployment_id=dep_id,
                    advisory_id=aid,
                    opened_day=d,
                    fix_by=d + sla_days(advisories[aid].severity),
                )

        # Accumulate day d's loss (§11)
        for (dep_id, adv_id), exp in exposures.items():
            dep = deployments[dep_id]
            adv = advisories[adv_id]
            total_loss += exposure_weight(
                dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, d
            )

    return {
        "loss": total_loss,
        "avg_ms": total_plan_ms / num_days,
        "max_ms": max_plan_ms,
        "upgrades": total_upgrades,
        "co_upgrade_deps": total_co_upgrade_deps,
    }


def run_max_scale_stress_test() -> None:
    """Stress test at full Stage-1 resource limits (300 deps, 100 pkgs, 3000 rels, 600 advs, 30 pkgs/dep)."""
    rng = random.Random(4242)
    ecos = ["plain", "wren", "heron", "crane"]

    # 20 stacks of 4 packages = 80 stack packages + 20 standalone packages = 100 packages
    stacks: list[list[PackageKey]] = []
    all_pkgs: list[PackageKey] = []
    pkg_deps: dict[PackageKey, list[PackageKey]] = {}
    for s in range(20):
        eco = ecos[s % 4]
        st = []
        for k in range(4):
            pk = (eco, f"st{s:02d}-p{k}")
            st.append(pk)
            all_pkgs.append(pk)
            pkg_deps[pk] = [] if k == 0 else [st[0]]
        stacks.append(st)
    for i in range(20):
        pk = (ecos[i % 4], f"ind-{i:02d}")
        all_pkgs.append(pk)
        pkg_deps[pk] = []

    # 30 releases per package = 3,000 releases total
    releases: dict[PackageKey, dict[VersionKey, Release]] = {}
    pkg_vers: dict[PackageKey, list[str]] = {}
    for pk in all_pkgs:
        eco, pkg = pk
        releases[pk] = {}
        pkg_vers[pk] = []
        for m in range(1, 7):
            for n in range(5):
                v = _make_version(eco, m, n)
                reqs = tuple(
                    Requirement(
                        package=dp[1],
                        range=VersionRange.from_raw(
                            eco, _make_version(eco, m, 0), _make_version(eco, m + 1, 0)
                        ),
                    )
                    for dp in pkg_deps[pk]
                )
                rel = Release.create(eco, pkg, v, day=0, requires=reqs)
                releases[pk][rel.version_key] = rel
                pkg_vers[pk].append(v)

    # 300 deployments, 30 packages each (7 stacks * 4 + 2 standalone = 30)
    deployments: dict[str, Deployment] = {}
    for i in range(300):
        did = f"dep-{i:03d}"
        wins = sorted(rng.sample(range(7), rng.randint(1, 4)))
        chosen_stacks = rng.sample(stacks, 7)
        dpkgs: dict[PackageKey, str] = {}
        for st in chosen_stacks:
            m = rng.randint(1, 3)
            for pk in st:
                dpkgs[pk] = pkg_vers[pk][(m - 1) * 5 + rng.randint(0, 2)]
        for pk in rng.sample(all_pkgs[80:], 2):
            dpkgs[pk] = pkg_vers[pk][rng.randint(0, 10)]
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=f"team-{i % 20}",
            criticality=rng.randint(1, 5),
            windows=wins,
            windows_set=frozenset(wins),
            packages=dpkgs,
            last_scan_day=0,
        )

    # 600 advisories
    advisories: dict[str, Advisory] = {}
    exposures: dict[tuple[str, str], Exposure] = {}
    for i in range(600):
        aid = f"ADV-{i:04d}"
        pk = rng.choice(all_pkgs)
        eco, pkg = pk
        vers = pkg_vers[pk]
        lo_idx = rng.randint(0, 15)
        hi_idx = rng.randint(lo_idx + 1, min(len(vers) - 1, lo_idx + 10))
        adv = Advisory(
            advisory_id=aid,
            ecosystem=eco,
            package=pkg,
            ranges=[VersionRange.from_raw(eco, vers[lo_idx], vers[hi_idx])],
            severity=rng.choice([30, 50, 75, 90, 98]),
            likelihood=rng.choice([20, 100, 400, 800]),
            published_day=0,
            exploited_day=0 if rng.random() < 0.15 else None,
        )
        advisories[aid] = adv
        for dep in deployments.values():
            vstr = dep.packages.get(pk)
            if vstr is not None and adv.matches(parse_version(eco, vstr)):
                exposures[(dep.deployment_id, aid)] = Exposure(
                    deployment_id=dep.deployment_id,
                    advisory_id=aid,
                    opened_day=0,
                    fix_by=sla_days(adv.severity),
                )

    freezes_by_dep: dict[str, list[Freeze]] = {}
    times = []
    for d in range(7):
        t0 = time.perf_counter()
        ups = plan_optimized_s4(
            day=d,
            slots=25,
            deployments=deployments,
            releases=releases,
            advisories=advisories,
            exposures=exposures,
            freezes_by_dep=freezes_by_dep,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        times.append(dt_ms)
        verify_plan_invariants_s3(
            d, 25, ups, deployments, releases, advisories, exposures, freezes_by_dep
        )
    print(
        f"Max-scale stress (300 deps, 100 pkgs, 3000 rels, 600 advs, {len(exposures)} open exps): "
        f"avg={sum(times)/len(times):.1f}ms, max={max(times):.1f}ms"
    )
    assert max(times) < 900.0, f"Max-scale latency too high: {max(times):.1f}ms"


def main() -> None:
    scenarios = [
        ("mixed-deps-balanced", dict(seed=101, slots_per_day=10, eco_weights=(0.25, 0.25, 0.25, 0.25))),
        ("shared-heavy-stacks", dict(seed=202, slots_per_day=8, eco_weights=(0.05, 0.35, 0.30, 0.30))),
        ("tight-slots-exploits", dict(seed=303, slots_per_day=5, exploit_scale=1.6, rare_window_bias=0.45)),
        ("plain-deps-traps", dict(seed=404, slots_per_day=12, eco_weights=(1.0, 0.0, 0.0, 0.0), trap_advisory_prob=0.35)),
        ("high-freeze-pressure", dict(seed=505, slots_per_day=8, freeze_count=80, stack_size=5, num_stacks=8)),
    ]

    print(f"{'Scenario':24s} | {'Baseline Loss':>14s} | {'Optimized Loss':>14s} | {'Reduction':>9s} | {'Opt avg/max ms':>15s}")
    print("-" * 88)
    for name, kwargs in scenarios:
        base = simulate_quarter_s3(**kwargs, planner_fn=plan_baseline_s4, check_invariants=True)
        opt = simulate_quarter_s3(**kwargs, planner_fn=plan_optimized_s4, check_invariants=True)
        red = (base["loss"] - opt["loss"]) / max(1, base["loss"]) * 100.0
        print(
            f"{name:24s} | {base['loss']:14,d} | {opt['loss']:14,d} | {red:8.2f}% | "
            f"{opt['avg_ms']:6.2f} / {opt['max_ms']:6.2f}"
        )
        assert opt["loss"] < base["loss"], f"Optimized planner did not beat baseline on {name}!"

    run_max_scale_stress_test()
    print("ALL STAGE 4 PLANNER INVARIANTS, BENCHMARKS & STRESS TESTS PASSED!")


if __name__ == "__main__":
    main()
