from __future__ import annotations

import concurrent.futures
import subprocess
import time
from pathlib import Path

import httpx

STAGE2_DIR = Path(__file__).resolve().parent.parent
STAGE1_DIR = STAGE2_DIR.parent / "stage-1"
IMAGE_S2 = "exposure-stage2:test"
IMAGE_S1 = "exposure-stage1:s2-upgrade-test"


def run_cmd(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, check=check)


def wait_health(base_url: str, timeout: float = 30.0) -> float:
    t0 = time.perf_counter()
    deadline = t0 + timeout
    while time.perf_counter() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200:
                return time.perf_counter() - t0
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Service at {base_url} did not become healthy within {timeout}s")


def h(tok: str, idem: str | None = None) -> dict[str, str]:
    d = {"Authorization": f"Bearer {tok}"}
    if idem:
        d["Idempotency-Key"] = idem
    return d


def verify_dashboard_with_playwright(base_url: str) -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("   (Playwright not installed; skipping headless browser check)")
        return

    print("7. Running live headless Chromium verification of /dashboard...")
    external_requests: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.on(
            "request",
            lambda req: external_requests.append(req.url)
            if not req.url.startswith(base_url) and not req.url.startswith("data:")
            else None,
        )

        page.goto(f"{base_url}/dashboard", wait_until="networkidle")
        # Before dashboard-open succeeds, no summary-* or exposure-* is visible, error hidden
        assert not page.get_by_test_id("summary-day").is_visible()
        assert not page.get_by_test_id("summary-risk").is_visible()
        assert not page.get_by_test_id("dashboard-error").is_visible()

        # Non-ops token (team token) -> dashboard-error visible, no fleet shown
        page.get_by_test_id("dashboard-token").fill("tok-t1")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=5000)
        assert page.get_by_test_id("dashboard-error").inner_text().strip() != ""
        assert not page.get_by_test_id("summary-day").is_visible()
        assert page.locator('[data-testid^="exposure-"]').count() == 0

        # Valid ops token -> summary & exposures shown, error hidden
        page.get_by_test_id("dashboard-token").fill("tok-ops")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)
        assert not page.get_by_test_id("dashboard-error").is_visible()

        api_sum = httpx.get(f"{base_url}/summary", headers=h("tok-ops")).json()
        assert page.get_by_test_id("summary-day").inner_text() == str(api_sum["day"])
        assert page.get_by_test_id("summary-open-exposures").inner_text() == str(api_sum["open_exposures"])
        assert page.get_by_test_id("summary-overdue").inner_text() == str(api_sum["overdue"])
        assert page.get_by_test_id("summary-exploited-open").inner_text() == str(api_sum["exploited_open"])
        assert page.get_by_test_id("summary-risk").inner_text() == str(api_sum["risk"])

        # Check exposure row fields & direct children of [data-testid="exposures"]
        rows = page.locator('[data-testid="exposures"] > *')
        assert rows.count() == 2
        assert page.get_by_test_id("exposure-d1/A-CRANE-package").inner_text() == "crane libz"
        assert page.get_by_test_id("exposure-d1/A-CRANE-version").inner_text() == "1.0~rc1"
        assert page.get_by_test_id("exposure-d1/A-CRANE-due").inner_text() == "12"
        assert page.get_by_test_id("exposure-d1/A-CRANE-state").inner_text() == "exploited"
        assert page.get_by_test_id("exposure-d1/A-HERON-package").inner_text() == "heron libz"
        assert page.get_by_test_id("exposure-d1/A-HERON-state").inner_text() == "open"

        # Filter by ecosystem heron -> only 1 row
        page.get_by_test_id("exposures-ecosystem").select_option("heron")
        page.wait_for_function(
            "() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 1",
            timeout=5000,
        )
        assert page.get_by_test_id("exposure-d1/A-HERON").is_visible()

        # Mutate backend state (advance day past A-HERON fix_by=35 via a release on day 40), click dashboard-refresh
        assert httpx.post(
            f"{base_url}/releases",
            headers=h("tok-feed", "dash-rel-day40"),
            json={"ecosystem": "plain", "package": "bump", "version": "1.0.0", "day": 40},
        ).status_code == 201

        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_function(
            "() => document.querySelector('[data-testid=\"summary-day\"]').textContent === '40'",
            timeout=5000,
        )
        # Ecosystem filter preserved ("heron") and A-HERON is now overdue!
        assert page.get_by_test_id("exposures-ecosystem").input_value() == "heron"
        assert page.locator('[data-testid="exposures"] > *').count() == 1
        assert page.get_by_test_id("exposure-d1/A-HERON-state").inner_text() == "overdue"

        # Invalid token after open hides fleet again
        page.get_by_test_id("dashboard-token").fill("wrong-token")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=5000)
        assert not page.get_by_test_id("summary-day").is_visible()

        browser.close()

    assert external_requests == [], f"Dashboard made external requests: {external_requests}"
    print("   Playwright /dashboard verification PASSED (0 external requests)!")


def main() -> None:
    print("1. Building Stage-2 Docker image...")
    t0 = time.perf_counter()
    run_cmd(["docker", "build", "-t", IMAGE_S2, str(STAGE2_DIR)])
    print(f"   Built {IMAGE_S2} in {time.perf_counter() - t0:.1f}s")

    # 2. Offline runtime (--network none)
    c_offline = "exposure-stage2-offline-test"
    run_cmd(["docker", "rm", "-f", c_offline], check=False)
    try:
        print("2. Verifying --network none runtime with PORT=9091...")
        run_cmd([
            "docker", "run", "-d", "--name", c_offline,
            "--network", "none", "-e", "PORT=9091", IMAGE_S2,
        ])
        probe = """
import urllib.request, time
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9091/health", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("health timeout")
with urllib.request.urlopen("http://127.0.0.1:9091/dashboard", timeout=2) as r:
    assert r.status == 200
    assert b'data-testid="dashboard-open"' in r.read()
print("OFFLINE_OK")
"""
        out = run_cmd(["docker", "exec", c_offline, "python", "-c", probe])
        assert "OFFLINE_OK" in out.stdout, out.stdout + out.stderr
        print("   --network none runtime verified: OFFLINE_OK")
    finally:
        run_cmd(["docker", "rm", "-f", c_offline], check=False)

    # 3. Live Stage-1 -> Stage-2 container export/import upgrade
    c_s1 = "exposure-s1-upgrade-src"
    c_main = "exposure-stage2-main-test"
    run_cmd(["docker", "rm", "-f", c_s1, c_main], check=False)
    try:
        print("3. Building Stage-1 image and verifying live container Stage-1 -> Stage-2 upgrade...")
        run_cmd(["docker", "build", "-t", IMAGE_S1, str(STAGE1_DIR)])
        run_cmd([
            "docker", "run", "-d", "--name", c_s1,
            "-e", "PORT=18091", "-p", "127.0.0.1:18091:18091", IMAGE_S1,
        ])
        run_cmd([
            "docker", "run", "-d", "--name", c_main,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=18092", "-p", "127.0.0.1:18092:18092", IMAGE_S2,
        ])
        base1 = "http://127.0.0.1:18091"
        base2 = "http://127.0.0.1:18092"
        wait_health(base1)
        s2_start = wait_health(base2)
        print(f"   Stage-2 healthy in {s2_start:.2f}s")

        reset_payload = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        assert httpx.post(f"{base1}/_test/reset", json=reset_payload).status_code == 204
        assert httpx.post(f"{base1}/releases", headers=h("tok-feed", "s1-r1"), json={"package": "libz", "version": "1.0.0", "day": 1}).status_code == 201
        assert httpx.post(f"{base1}/advisories", headers=h("tok-feed", "s1-a1"), json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 75, "likelihood": 100, "day": 2}).status_code == 201
        assert httpx.post(f"{base1}/deployments/d1/scans", headers=h("tok-scanner", "s1-sc1"), json={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
        s1_export = httpx.get(f"{base1}/_test/export").content

        # Import into Stage-2 container
        assert httpx.post(f"{base2}/_test/import", content=s1_export).status_code == 204
        # Exact replay of stage-1 release response
        rep = httpx.post(f"{base2}/releases", headers=h("tok-feed", "s1-r1"), json={"package": "libz", "version": "1.0.0", "day": 1})
        assert rep.status_code == 201 and rep.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}
        # Stage-2 exposures include ecosystem="plain"
        exps = httpx.get(f"{base2}/exposures?ecosystem=plain", headers=h("tok-ops")).json()
        assert len(exps["exposures"]) == 1 and exps["exposures"][0]["ecosystem"] == "plain"
        print("   Live Stage-1 -> Stage-2 container import verified!")

        # 4. Full Stage-2 features + SIGKILL durability
        print("4. Populating Stage-2 state (ecosystems, yanks, freezes) and testing kill -9 durability...")
        assert httpx.post(f"{base2}/_test/reset", json=reset_payload).status_code == 204
        assert httpx.post(f"{base2}/releases", headers=h("tok-feed", "r-h1"), json={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}).status_code == 201
        assert httpx.post(f"{base2}/releases", headers=h("tok-feed", "r-h2"), json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}).status_code == 201
        assert httpx.post(f"{base2}/releases", headers=h("tok-feed", "r-c1"), json={"ecosystem": "crane", "package": "libz", "version": "1.0~rc1", "day": 1}).status_code == 201
        assert httpx.post(f"{base2}/yanks", headers=h("tok-feed", "y-h2"), json={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2}).status_code == 200
        assert httpx.post(f"{base2}/freezes", headers=h("tok-t1", "f-d1"), json={"deployment_id": "d1", "from": 7, "until": 10, "day": 3}).status_code == 201
        assert httpx.post(
            f"{base2}/deployments/d1/scans", headers=h("tok-scanner", "sc-1"),
            json={"day": 5, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1"},
            ]},
        ).status_code == 200
        assert httpx.post(
            f"{base2}/advisories", headers=h("tok-feed", "adv-h"),
            json={"advisory_id": "A-HERON", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 5},
        ).status_code == 201
        assert httpx.post(
            f"{base2}/advisories", headers=h("tok-feed", "adv-c"),
            json={"advisory_id": "A-CRANE", "ecosystem": "crane", "package": "libz", "ranges": [{"introduced": "0", "fixed": "1.0"}], "severity": 95, "likelihood": 500, "day": 5},
        ).status_code == 201
        assert httpx.post(f"{base2}/advisories/A-CRANE/exploited", headers=h("tok-feed", "exp-c"), json={"day": 5}).status_code == 200

        sum_before = httpx.get(f"{base2}/summary", headers=h("tok-ops")).json()
        run_cmd(["docker", "kill", "-s", "KILL", c_main])
        run_cmd(["docker", "start", c_main])
        rec_s = wait_health(base2)
        print(f"   Recovered healthy after kill -9 in {rec_s:.2f}s")

        assert httpx.get(f"{base2}/summary", headers=h("tok-ops")).json() == sum_before
        # Yank and freeze survived kill -9!
        assert httpx.post(f"{base2}/yanks", headers=h("tok-feed", "y-h2-again"), json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 5}).json()["error"]["code"] == "already_yanked"
        assert httpx.post(f"{base2}/releases", headers=h("tok-feed", "r-h3"), json={"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 5}).status_code == 201
        p7 = httpx.post(f"{base2}/plans", headers=h("tok-ops", "p7"), json={"day": 7, "slots": 5})
        assert p7.status_code == 201 and p7.json()["plan"]["upgrades"] == []  # d1 frozen on day 7!
        print("   kill -9 durability for ecosystems, yanks, freezes verified!")

        # 5. Dashboard live Playwright check (before concurrency test mutates state!)
        verify_dashboard_with_playwright(base2)

        # 6. 50 concurrent requests in flight
        print("6. Firing 50 concurrent HTTP requests against live Stage-2 container...")
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
        with httpx.Client(limits=limits, timeout=5.0) as http_client:
            def worker(i: int):
                pkg_idx = i % 25
                t_start = time.perf_counter()
                resp = http_client.post(
                    f"{base2}/releases",
                    headers=h("tok-feed", f"conc-{pkg_idx}"),
                    json={"ecosystem": "wren", "package": f"c-pkg-{pkg_idx}", "version": "1.0.0-rc.1", "day": 41},
                )
                return resp.status_code, time.perf_counter() - t_start

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
                results = list(ex.map(worker, range(50)))

        max_ms = max(el for _, el in results) * 1000.0
        for st, el in results:
            assert st == 201, f"unexpected status {st}"
            assert el < 1.0, f"request exceeded 1s timeout: {el:.3f}s"
        print(f"   50 concurrent requests succeeded! max latency = {max_ms:.1f}ms (< 1000ms)")

    finally:
        run_cmd(["docker", "rm", "-f", c_s1, c_main], check=False)

    print("\nALL STAGE-2 DOCKER & DASHBOARD VERIFICATION CHECKS PASSED!")


if __name__ == "__main__":
    main()
