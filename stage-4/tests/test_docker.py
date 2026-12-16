from __future__ import annotations

import concurrent.futures
import subprocess
import time
from pathlib import Path

import httpx

STAGE4_DIR = Path(__file__).absolute().parent.parent
STAGE3_DIR = STAGE4_DIR.parent / "stage-3"
IMAGE_S4 = "exposure-stage4:test"
IMAGE_S3 = "exposure-stage3:s4-upgrade-test"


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
    print("1. Building Stage-4 Docker image...")
    t0 = time.perf_counter()
    run_cmd(["docker", "build", "-t", IMAGE_S4, str(STAGE4_DIR)])
    print(f"   Built {IMAGE_S4} in {time.perf_counter() - t0:.1f}s")

    # 2. Offline runtime (--network none)
    c_offline = "exposure-stage4-offline-test"
    run_cmd(["docker", "rm", "-f", c_offline], check=False)
    try:
        print("2. Verifying --network none runtime with PORT=9094...")
        run_cmd([
            "docker", "run", "-d", "--name", c_offline,
            "--network", "none", "-e", "PORT=9094", IMAGE_S4,
        ])
        probe = """
import json, urllib.request, time
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9094/health", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("health timeout")
with urllib.request.urlopen("http://127.0.0.1:9094/dashboard", timeout=2) as r:
    assert r.status == 200
    body = r.read()
    assert b'data-testid="dashboard-open"' in body
print("OFFLINE_OK")
"""
        out = run_cmd(["docker", "exec", c_offline, "python", "-c", probe])
        assert "OFFLINE_OK" in out.stdout, out.stdout + out.stderr
        print("   --network none runtime verified: OFFLINE_OK")
    finally:
        run_cmd(["docker", "rm", "-f", c_offline], check=False)

    # 3. Live Stage-3 -> Stage-4 container export/import upgrade
    c_s3 = "exposure-s3-upgrade-src"
    c_main = "exposure-stage4-main-test"
    run_cmd(["docker", "rm", "-f", c_s3, c_main], check=False)
    try:
        print("3. Building Stage-3 image and verifying live container Stage-3 -> Stage-4 upgrade...")
        run_cmd(["docker", "build", "-t", IMAGE_S3, str(STAGE3_DIR)])
        run_cmd([
            "docker", "run", "-d", "--name", c_s3,
            "-e", "PORT=18293", "-p", "127.0.0.1:18293:18293", IMAGE_S3,
        ])
        run_cmd([
            "docker", "run", "-d", "--name", c_main,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=18294", "-p", "127.0.0.1:18294:18294", IMAGE_S4,
        ])
        base3 = "http://127.0.0.1:18293"
        base4 = "http://127.0.0.1:18294"
        wait_health(base3)
        s4_start = wait_health(base4)
        print(f"   Stage-4 healthy in {s4_start:.2f}s")

        reset_payload = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        assert httpx.post(f"{base3}/_test/reset", json=reset_payload).status_code == 204
        assert httpx.post(f"{base3}/releases", headers=h("tok-feed", "s3-r1"), json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2}).status_code == 201
        assert httpx.post(f"{base3}/releases", headers=h("tok-feed", "s3-r2"), json={"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 2}).status_code == 201
        s3_adv_resp = httpx.post(
            f"{base3}/advisories",
            headers=h("tok-feed", "s3-a1"),
            json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 75, "likelihood": 100, "day": 5},
        )
        assert s3_adv_resp.status_code == 201
        assert httpx.post(f"{base3}/deployments/d1/scans", headers=h("tok-scanner", "s3-sc1"), json={"day": 6, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}).status_code == 200
        s3_export = httpx.get(f"{base3}/_test/export").content

        # Import into Stage-4 container
        assert httpx.post(f"{base4}/_test/import", content=s3_export).status_code == 204
        # Verbatim replay of pre-export Stage-3 advisory (no amended_day / withdrawn_day)
        rep = httpx.post(
            f"{base4}/advisories",
            headers=h("tok-feed", "s3-a1"),
            json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 75, "likelihood": 100, "day": 5},
        )
        assert rep.status_code == 201 and rep.json() == s3_adv_resp.json()
        # Scan dated < 6 -> 409 stale_time; known < 6 -> 422; as_of=5 without known -> 200!
        assert httpx.post(f"{base4}/deployments/d1/scans", headers=h("tok-scanner", "s4-stale"), json={"day": 5, "packages": []}).status_code == 409
        assert httpx.get(f"{base4}/exposures?as_of=5&known=5", headers=h("tok-ops")).status_code == 422
        assert httpx.get(f"{base4}/exposures?as_of=5", headers=h("tok-ops")).status_code == 200
        print("   Live Stage-3 -> Stage-4 container import verified!")

        # 4. Stage-4 amendments, withdrawal, late exploit, late scan, known, acceptance + SIGKILL durability
        print("4. Populating Stage-4 state and testing kill -9 durability...")
        assert httpx.post(f"{base4}/_test/reset", json=reset_payload).status_code == 204
        for idx, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
            assert httpx.post(
                f"{base4}/releases",
                headers=h("tok-feed", f"s4-r-{idx}"),
                json={"ecosystem": "wren", "package": "libz", "version": ver, "day": 0},
            ).status_code == 201
        assert httpx.post(
            f"{base4}/advisories",
            headers=h("tok-feed", "s4-a1"),
            json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 100, "day": 1},
        ).status_code == 201
        assert httpx.post(
            f"{base4}/advisories",
            headers=h("tok-feed", "s4-a2"),
            json={"advisory_id": "A2", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 60, "likelihood": 100, "day": 1},
        ).status_code == 201
        assert httpx.post(
            f"{base4}/releases",
            headers=h("tok-feed", "s4-r-d10"),
            json={"ecosystem": "wren", "package": "libq", "version": "1.0.0", "day": 10},
        ).status_code == 201
        # Late scan dated day 3 arriving on day 10
        assert httpx.post(
            f"{base4}/deployments/d1/scans",
            headers=h("tok-scanner", "s4-late-sc"),
            json={"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        # Amend A1 severity -> 95 on day 10, withdraw A2 on day 10, late exploit A1 since 4, accept A1 until 20
        assert httpx.post(
            f"{base4}/advisories/A1/amendments",
            headers=h("tok-feed", "s4-am1"),
            json={"day": 10, "severity": 95},
        ).status_code == 200
        assert httpx.post(
            f"{base4}/advisories/A2/withdrawal",
            headers=h("tok-feed", "s4-wd2"),
            json={"day": 10},
        ).status_code == 200
        assert httpx.post(
            f"{base4}/advisories/A1/exploited",
            headers=h("tok-feed", "s4-exp1"),
            json={"day": 10, "since": 4},
        ).status_code == 200
        assert httpx.post(
            f"{base4}/acceptances",
            headers=h("tok-t1", "s4-acc1"),
            json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
        ).status_code == 201

        sm_now_before = httpx.get(f"{base4}/summary", headers=h("tok-ops")).json()
        sm_asof5_now = httpx.get(f"{base4}/summary?as_of=5", headers=h("tok-ops")).json()
        sm_asof5_k9 = httpx.get(f"{base4}/summary?as_of=5&known=9", headers=h("tok-ops")).json()
        ex_now_before = httpx.get(f"{base4}/exposures", headers=h("tok-ops")).json()
        assert sm_now_before == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0}
        assert sm_asof5_k9["open_exposures"] == 0
        assert sm_asof5_now["open_exposures"] == 2 and sm_asof5_now["exploited_open"] == 1

        run_cmd(["docker", "kill", "-s", "KILL", c_main])
        run_cmd(["docker", "start", c_main])
        rec_s = wait_health(base4)
        print(f"   Recovered healthy after kill -9 in {rec_s:.2f}s")

        assert httpx.get(f"{base4}/summary", headers=h("tok-ops")).json() == sm_now_before
        assert httpx.get(f"{base4}/summary?as_of=5", headers=h("tok-ops")).json() == sm_asof5_now
        assert httpx.get(f"{base4}/summary?as_of=5&known=9", headers=h("tok-ops")).json() == sm_asof5_k9
        assert httpx.get(f"{base4}/exposures", headers=h("tok-ops")).json() == ex_now_before
        print("   kill -9 durability for amendments, withdrawals, late scans, known, and acceptances verified!")

        # 5. Dashboard check
        verify_dashboard_with_playwright(base4)

        # 6. 50 concurrent requests in flight
        print("6. Firing 50 concurrent HTTP requests against live Stage-4 container...")
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
        transport = httpx.HTTPTransport(limits=limits, retries=2)
        with httpx.Client(transport=transport, timeout=5.0) as http_client:
            def worker(i: int):
                pkg_idx = i % 25
                t_start = time.perf_counter()
                resp = http_client.post(
                    f"{base4}/releases",
                    headers=h("tok-feed", f"conc-{pkg_idx}"),
                    json={
                        "ecosystem": "wren",
                        "package": f"c-pkg-{pkg_idx}",
                        "version": "1.0.0",
                        "day": 11,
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
        run_cmd(["docker", "rm", "-f", c_s3, c_main], check=False)

    print("\nALL STAGE-4 DOCKER, UPGRADE & DASHBOARD VERIFICATION CHECKS PASSED!")


if __name__ == "__main__":
    main()
