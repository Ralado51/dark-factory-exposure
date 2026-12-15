from __future__ import annotations

import concurrent.futures
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import httpx

STAGE1_DIR = Path(__file__).resolve().parent.parent
IMAGE_TAG = "exposure-stage1:test"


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


def main() -> None:
    print("1. Building Docker image...")
    t0 = time.perf_counter()
    res = run_cmd(["docker", "build", "-t", IMAGE_TAG, str(STAGE1_DIR)])
    print(f"   Built {IMAGE_TAG} in {time.perf_counter() - t0:.1f}s")

    # 2. Test --network none (true offline runtime)
    c_offline = "exposure-stage1-offline-test"
    run_cmd(["docker", "rm", "-f", c_offline], check=False)
    try:
        print("2. Starting container with --network none and PORT=9090...")
        run_cmd([
            "docker", "run", "-d", "--name", c_offline,
            "--network", "none",
            "-e", "PORT=9090",
            IMAGE_TAG,
        ])
        probe = """
import json, time, urllib.request
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9090/health", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("health timeout")

req = urllib.request.Request(
    "http://127.0.0.1:9090/_test/reset",
    data=json.dumps({
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
        "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=2) as r:
    assert r.status == 204
print("OFFLINE_OK")
"""
        out = run_cmd(["docker", "exec", c_offline, "python", "-c", probe])
        assert "OFFLINE_OK" in out.stdout, out.stdout + out.stderr
        print("   --network none runtime verified: OFFLINE_OK")
    finally:
        run_cmd(["docker", "rm", "-f", c_offline], check=False)

    # 3. Test -e PORT=18080 -p 127.0.0.1:18080:18080, full lifecycle, kill -9 + restart, 50 concurrent, export/import
    c_main = "exposure-stage1-main-test"
    c_clone = "exposure-stage1-clone-test"
    run_cmd(["docker", "rm", "-f", c_main, c_clone], check=False)
    try:
        print("3. Starting container with -e PORT=18080 -p 127.0.0.1:18080:18080...")
        run_cmd([
            "docker", "run", "-d", "--name", c_main,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=18080",
            "-p", "127.0.0.1:18080:18080",
            IMAGE_TAG,
        ])
        base = "http://127.0.0.1:18080"
        startup_s = wait_health(base)
        print(f"   Healthy in {startup_s:.2f}s")

        # Reset
        r = httpx.post(
            f"{base}/_test/reset",
            json={
                "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 2, 4]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
            timeout=5.0,
        )
        assert r.status_code == 204

        # Populate state + refusal idempotency + token rotation + plan
        def h(tok: str, idem: str | None = None) -> dict[str, str]:
            d = {"Authorization": f"Bearer {tok}"}
            if idem:
                d["Idempotency-Key"] = idem
            return d

        assert httpx.post(f"{base}/releases", headers=h("tok-feed", "r1"), json={"package": "libz", "version": "1.0.0", "day": 1}).status_code == 201
        assert httpx.post(f"{base}/releases", headers=h("tok-feed", "r2"), json={"package": "libz", "version": "1.2.0", "day": 1}).status_code == 201
        assert httpx.post(
            f"{base}/advisories", headers=h("tok-feed", "a1"),
            json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 200, "day": 2},
        ).status_code == 201
        assert httpx.post(
            f"{base}/deployments/d1/scans", headers=h("tok-scanner", "s1"),
            json={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        # Refusal that must survive kill -9
        r_ref = httpx.post(
            f"{base}/deployments/d1/scans", headers=h("tok-scanner", "s-bad"),
            json={"day": 3, "packages": [{"package": "libz", "version": "9.9.9"}]},
        )
        assert r_ref.status_code == 409 and r_ref.json()["error"]["code"] == "unknown_release"
        # Plan on day 7 (7 % 7 == 0 in d1 windows)
        r_plan = httpx.post(f"{base}/plans", headers=h("tok-ops", "p7"), json={"day": 7, "slots": 5})
        assert r_plan.status_code == 201
        assert r_plan.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
        # Rotate feed token
        assert httpx.post(f"{base}/tokens", headers=h("tok-ops", "rot1"), json={"role": "feed", "token": "tok-feed-v2", "day": 7}).status_code == 200

        summary_before = httpx.get(f"{base}/summary", headers=h("tok-ops")).json()
        export_before = httpx.get(f"{base}/_test/export").content

        # 4. Abrupt SIGKILL (kill -9) and restart!
        print("4. Sending SIGKILL (docker kill -s KILL) and restarting container...")
        run_cmd(["docker", "kill", "-s", "KILL", c_main])
        run_cmd(["docker", "start", c_main])
        restart_s = wait_health(base)
        print(f"   Recovered healthy after kill -9 in {restart_s:.2f}s")

        # Verify ALL state & idempotency survived kill -9
        summary_after = httpx.get(f"{base}/summary", headers=h("tok-ops")).json()
        assert summary_after == summary_before, f"summary mismatch: {summary_after} != {summary_before}"
        # Old feed token still invalid, new feed token still valid + keeps idempotency key r1!
        assert httpx.post(f"{base}/releases", headers=h("tok-feed", "r-new"), json={"package": "libz", "version": "2.0.0", "day": 7}).status_code == 401
        r_replay = httpx.post(f"{base}/releases", headers=h("tok-feed-v2", "r1"), json={"package": "libz", "version": "1.0.0", "day": 1})
        assert r_replay.status_code == 201 and r_replay.json()["release"]["day"] == 1
        # Refusal replay survived kill -9!
        r_ref_replay = httpx.post(
            f"{base}/deployments/d1/scans", headers=h("tok-scanner", "s-bad"),
            json={"day": 3, "packages": [{"package": "libz", "version": "9.9.9"}]},
        )
        assert r_ref_replay.status_code == 409 and r_ref_replay.json()["error"]["code"] == "unknown_release"
        # Plan replay survived kill -9!
        r_plan_replay = httpx.post(f"{base}/plans", headers=h("tok-ops", "p7"), json={"day": 7, "slots": 5})
        assert r_plan_replay.status_code == 201
        print("   kill -9 durability & idempotency verified!")

        # 5. Cross-container export -> import
        print("5. Verifying cross-container export -> import...")
        run_cmd([
            "docker", "run", "-d", "--name", c_clone,
            "-e", "PORT=18081",
            "-p", "127.0.0.1:18081:18081",
            IMAGE_TAG,
        ])
        base2 = "http://127.0.0.1:18081"
        wait_health(base2)
        assert httpx.post(f"{base2}/_test/import", content=export_before).status_code == 204
        assert httpx.get(f"{base2}/summary", headers=h("tok-ops")).json() == summary_before
        assert httpx.post(f"{base2}/plans", headers=h("tok-ops", "p7"), json={"day": 7, "slots": 5}).status_code == 201
        assert httpx.post(f"{base2}/_test/import", json={"not": "ours"}).status_code == 422
        print("   Cross-container export/import verified!")

        # 6. 50 concurrent requests in flight against container
        print("6. Firing 50 concurrent HTTP requests against live container...")
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
        with httpx.Client(limits=limits, timeout=5.0) as http_client:
            assert http_client.get(f"{base}/health").status_code == 200

            def worker(i: int):
                pkg_idx = i % 25
                t_start = time.perf_counter()
                resp = http_client.post(
                    f"{base}/releases",
                    headers=h("tok-feed-v2", f"docker-conc-{pkg_idx}"),
                    json={"package": f"c-pkg-{pkg_idx}", "version": "1.0.0", "day": 8},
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
        run_cmd(["docker", "rm", "-f", c_main, c_clone], check=False)

    print("\nALL DOCKER VERIFICATION CHECKS PASSED!")


if __name__ == "__main__":
    main()
