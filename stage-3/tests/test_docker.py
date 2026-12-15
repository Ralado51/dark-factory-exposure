from __future__ import annotations

import concurrent.futures
import subprocess
import time
from pathlib import Path

import httpx

STAGE3_DIR = Path(__file__).absolute().parent.parent
STAGE2_DIR = STAGE3_DIR.parent / "stage-2"
IMAGE_S3 = "exposure-stage3:test"
IMAGE_S2 = "exposure-stage2:s3-upgrade-test"


def run_cmd(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(args, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command {args!r} exited {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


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

    print("5. Running live headless Chromium verification of /dashboard...")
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
        assert not page.get_by_test_id("summary-day").is_visible()
        assert not page.get_by_test_id("dashboard-error").is_visible()

        # Non-ops token -> error shown
        page.get_by_test_id("dashboard-token").fill("tok-t1")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=5000)
        assert not page.get_by_test_id("summary-day").is_visible()

        # Ops token -> fleet shown
        page.get_by_test_id("dashboard-token").fill("tok-ops")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)
        assert not page.get_by_test_id("dashboard-error").is_visible()

        api_sum = httpx.get(f"{base_url}/summary", headers=h("tok-ops")).json()
        assert page.get_by_test_id("summary-day").inner_text() == str(api_sum["day"])
        assert page.get_by_test_id("summary-open-exposures").inner_text() == str(api_sum["open_exposures"])
        assert page.get_by_test_id("summary-risk").inner_text() == str(api_sum["risk"])

        browser.close()

    assert external_requests == [], f"Dashboard made external requests: {external_requests}"
    print("   Playwright /dashboard verification PASSED (0 external requests)!")


def main() -> None:
    print("1. Building Stage-3 Docker image...")
    t0 = time.perf_counter()
    run_cmd(["docker", "build", "-t", IMAGE_S3, str(STAGE3_DIR)])
    print(f"   Built {IMAGE_S3} in {time.perf_counter() - t0:.1f}s")

    # 2. Offline runtime (--network none)
    c_offline = "exposure-stage3-offline-test"
    run_cmd(["docker", "rm", "-f", c_offline], check=False)
    try:
        print("2. Verifying --network none runtime with PORT=9093...")
        run_cmd([
            "docker", "run", "-d", "--name", c_offline,
            "--network", "none", "-e", "PORT=9093", IMAGE_S3,
        ])
        probe = """
import urllib.request, time
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9093/health", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("health timeout")
with urllib.request.urlopen("http://127.0.0.1:9093/dashboard", timeout=2) as r:
    assert r.status == 200
    assert b'data-testid="dashboard-open"' in r.read()
print("OFFLINE_OK")
"""
        out = run_cmd(["docker", "exec", c_offline, "python", "-c", probe])
        assert "OFFLINE_OK" in out.stdout, out.stdout + out.stderr
        print("   --network none runtime verified: OFFLINE_OK")
    finally:
        run_cmd(["docker", "rm", "-f", c_offline], check=False)

    # 3. Live Stage-2 -> Stage-3 container export/import upgrade
    c_s2 = "exposure-s2-upgrade-src"
    c_main = "exposure-stage3-main-test"
    run_cmd(["docker", "rm", "-f", c_s2, c_main], check=False)
    try:
        print("3. Building Stage-2 image and verifying live container Stage-2 -> Stage-3 upgrade...")
        run_cmd(["docker", "build", "-t", IMAGE_S2, str(STAGE2_DIR)])
        run_cmd([
            "docker", "run", "-d", "--name", c_s2,
            "-e", "PORT=18191", "-p", "127.0.0.1:18191:18191", IMAGE_S2,
        ])
        run_cmd([
            "docker", "run", "-d", "--name", c_main,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=18193", "-p", "127.0.0.1:18193:18193", IMAGE_S3,
        ])
        base2 = "http://127.0.0.1:18191"
        base3 = "http://127.0.0.1:18193"
        wait_health(base2)
        s3_start = wait_health(base3)
        print(f"   Stage-3 healthy in {s3_start:.2f}s")

        reset_payload = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        assert httpx.post(f"{base2}/_test/reset", json=reset_payload).status_code == 204
        assert httpx.post(f"{base2}/releases", headers=h("tok-feed", "s2-r1"), json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2}).status_code == 201
        assert httpx.post(f"{base2}/advisories", headers=h("tok-feed", "s2-a1"), json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 75, "likelihood": 100, "day": 5}).status_code == 201
        assert httpx.post(f"{base2}/deployments/d1/scans", headers=h("tok-scanner", "s2-sc1"), json={"day": 6, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}).status_code == 200
        s2_export = httpx.get(f"{base2}/_test/export").content

        # Import into Stage-3 container
        assert httpx.post(f"{base3}/_test/import", content=s2_export).status_code == 204
        # Verbatim replay of pre-export Stage-2 release (no requires field)
        rep = httpx.post(f"{base3}/releases", headers=h("tok-feed", "s2-r1"), json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2})
        assert rep.status_code == 201 and rep.json() == {"release": {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2}}
        # as_of < 6 -> 422, as_of == 6 -> 200 with via=["libz"]
        assert httpx.get(f"{base3}/summary?as_of=5", headers=h("tok-ops")).status_code == 422
        ex6 = httpx.get(f"{base3}/exposures?as_of=6", headers=h("tok-ops")).json()
        assert len(ex6["exposures"]) == 1 and ex6["exposures"][0]["via"] == ["libz"]
        print("   Live Stage-2 -> Stage-3 container import verified!")

        # 4. Stage-3 requires, via, co-upgrade plan, as_of history + SIGKILL durability
        print("4. Populating Stage-3 state (requires, via, co-upgrade, as_of) and testing kill -9 durability...")
        assert httpx.post(f"{base3}/_test/reset", json=reset_payload).status_code == 204
        for idx, (pkg, ver, reqs) in enumerate([
            ("libz", "1.0.0", []),
            ("libz", "1.1.0", []),
            ("libz", "2.0.0", []),
            ("api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
            ("worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
        ]):
            r = httpx.post(
                f"{base3}/releases",
                headers=h("tok-feed", f"s3-r-{idx}"),
                json={"ecosystem": "wren", "package": pkg, "version": ver, "day": 1, "requires": reqs},
            )
            assert r.status_code == 201 and r.json()["release"]["requires"] == reqs

        assert httpx.post(
            f"{base3}/deployments/d1/scans",
            headers=h("tok-scanner", "s3-sc-d2"),
            json={"day": 2, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ]},
        ).status_code == 200
        assert httpx.post(
            f"{base3}/advisories",
            headers=h("tok-feed", "s3-adv-1"),
            json={"advisory_id": "A-LIBZ", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 80, "likelihood": 200, "day": 2},
        ).status_code == 201
        assert httpx.post(
            f"{base3}/deployments/d1/changes",
            headers=h("tok-ops", "s3-chg-d5"),
            json={"day": 5, "criticality": 5},
        ).status_code == 200

        # Co-upgrade plan on day 7 (window 0) with 3 slots -> upgrades libz 1.1.0, api 2.0.0, worker 2.0.0
        p7 = httpx.post(f"{base3}/plans", headers=h("tok-ops", "s3-p7"), json={"day": 7, "slots": 3})
        assert p7.status_code == 201
        ups = {u["package"]: u["version"] for u in p7.json()["plan"]["upgrades"]}
        assert ups == {"libz": "1.1.0", "api": "2.0.0", "worker": "2.0.0"}

        # Verify summary & historical state before kill -9
        sm2_before = httpx.get(f"{base3}/summary?as_of=2", headers=h("tok-ops")).json()
        sm5_before = httpx.get(f"{base3}/summary?as_of=5", headers=h("tok-ops")).json()
        ex2_before = httpx.get(f"{base3}/exposures?as_of=2", headers=h("tok-ops")).json()
        assert sm2_before["risk"] == 4 * 80
        assert sm5_before["risk"] == 5 * 80
        assert ex2_before["exposures"][0]["via"] == ["api", "worker"]

        run_cmd(["docker", "kill", "-s", "KILL", c_main])
        run_cmd(["docker", "start", c_main])
        rec_s = wait_health(base3)
        print(f"   Recovered healthy after kill -9 in {rec_s:.2f}s")

        assert httpx.get(f"{base3}/summary?as_of=2", headers=h("tok-ops")).json() == sm2_before
        assert httpx.get(f"{base3}/summary?as_of=5", headers=h("tok-ops")).json() == sm5_before
        assert httpx.get(f"{base3}/exposures?as_of=2", headers=h("tok-ops")).json() == ex2_before
        print("   kill -9 durability for requires, via, plans, and as_of history verified!")

        # 5. Dashboard check
        verify_dashboard_with_playwright(base3)

        # 6. 50 concurrent requests in flight
        print("6. Firing 50 concurrent HTTP requests against live Stage-3 container...")
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
        with httpx.Client(limits=limits, timeout=5.0) as http_client:
            def worker(i: int):
                pkg_idx = i % 25
                t_start = time.perf_counter()
                resp = http_client.post(
                    f"{base3}/releases",
                    headers=h("tok-feed", f"conc-{pkg_idx}"),
                    json={
                        "ecosystem": "wren",
                        "package": f"c-pkg-{pkg_idx}",
                        "version": "1.0.0",
                        "day": 8,
                        "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
                    },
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
        run_cmd(["docker", "rm", "-f", c_s2, c_main], check=False)

    print("\nALL STAGE-3 DOCKER, UPGRADE & DASHBOARD VERIFICATION CHECKS PASSED!")


if __name__ == "__main__":
    main()
