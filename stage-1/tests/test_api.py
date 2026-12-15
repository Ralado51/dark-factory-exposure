from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.asgi import create_app


class ASGIClient:
    """Synchronous wrapper around httpx AsyncClient + ASGITransport for crisp testing."""

    def __init__(self, app):
        self.app = app

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        content: bytes | str | None = None,
    ) -> httpx.Response:
        async def _go():
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                kwargs: dict[str, Any] = {"headers": headers or {}}
                if content is not None:
                    kwargs["content"] = content
                elif json_body is not None:
                    kwargs["json"] = json_body
                return await client.request(method, url, **kwargs)

        return asyncio.run(_go())


def default_reset_payload() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def auth(tok: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture
def client(tmp_path: Path):
    db_path = str(tmp_path / "exposure.db")
    app, engine = create_app(db_path=db_path)
    c = ASGIClient(app)
    r = c.request("POST", "/_test/reset", json_body=default_reset_payload())
    assert r.status_code == 204
    yield c, db_path
    engine.storage.close()


def test_health_and_reset_validation(client):
    c, _ = client
    r = c.request("GET", "/health")
    assert r.status_code == 200

    # Invalid resets must return 422 and NOT disturb existing state
    bad_payloads = [
        {},
        {**default_reset_payload(), "extra": 1},
        {**default_reset_payload(), "feed_token": "tok-ops"},  # duplicate token
        {**default_reset_payload(), "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t1", "token": "tok-t2"}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 3, "windows": [0]}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}]},
        {**default_reset_payload(), "deployments": [{"deployment_id": "bad/id", "team_id": "t1", "criticality": 3, "windows": [0]}]},
    ]
    for bad in bad_payloads:
        r = c.request("POST", "/_test/reset", json_body=bad)
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "validation_failed"

    # Malformed JSON & duplicate JSON keys & NaN
    for raw in [b"{", b"[]", b'{"a":1,"a":2}', b'{"day": NaN}']:
        r = c.request("POST", "/_test/reset", content=raw)
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "validation_failed"

    # State intact after failed resets
    r = c.request("GET", "/deployments/d1", headers=auth("tok-t1"))
    assert r.status_code == 200
    assert r.json()["deployment"]["deployment_id"] == "d1"
    assert r.json()["deployment"]["last_scan_day"] is None


def test_auth_rbac_and_check_order(client):
    c, _ = client

    # 1. Missing / invalid token -> 401 BEFORE role/path/body
    r = c.request("POST", "/advisories/NOPE/exploited", content=b"not-json")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"

    # 2. Wrong role -> 403 BEFORE path 404 / body 422
    r = c.request("POST", "/advisories/NOPE/exploited", headers=auth("tok-scanner"), content=b"not-json")
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"

    # 3. Unknown path ID -> 404 BEFORE body 422 / missing Idempotency-Key
    r = c.request("POST", "/advisories/NOPE/exploited", headers=auth("tok-feed"), content=b"not-json")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    # Create release and advisory on day 5
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-1"), json_body={"package": "libz", "version": "1.0.0", "day": 5})
    assert r.status_code == 201
    r = c.request(
        "POST", "/advisories", headers=auth("tok-feed", "adv-1"),
        json_body={
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": 5,
        },
    )
    assert r.status_code == 201

    # 4. Body 422 BEFORE repeated key 409
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-1"), json_body={"package": "BAD_UPPER", "version": "1.0.0", "day": 5})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"

    # Missing Idempotency-Key -> 422
    r = c.request("POST", "/releases", headers=auth("tok-feed"), json_body={"package": "libz", "version": "1.1.0", "day": 5})
    assert r.status_code == 422

    # 5. Repeated key BEFORE stale_time (advance day to 10 first)
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-2"), json_body={"package": "libz", "version": "1.2.0", "day": 10})
    assert r.status_code == 201

    # Retry rel-1 (day 5 < highest_day 10): must replay 201!
    r = c.request(
        "POST", "/releases", headers=auth("tok-feed", "rel-1"),
        content=b'{"day":5, "version": "1.0.0", "package": "libz"}',
    )
    assert r.status_code == 201
    assert r.json()["release"]["day"] == 5

    # Reuse rel-1 with different body -> 409 idempotency_key_reuse (before stale_time)
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-1"), json_body={"package": "libz", "version": "1.9.0", "day": 1})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # Reuse rel-1 on different path -> 409 idempotency_key_reuse
    r = c.request("POST", "/advisories/A1/exploited", headers=auth("tok-feed", "rel-1"), json_body={"day": 10})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # 6. stale_time BEFORE state conflict (already_released)
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-stale"), json_body={"package": "libz", "version": "1.0.0", "day": 3})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"

    # 7. Refusal does NOT advance highest_day; replay of refusal still returns refusal
    r = c.request("POST", "/releases", headers=auth("tok-feed", "rel-dup"), json_body={"package": "libz", "version": "1.0.0", "day": 99})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_released"
    # highest_day must still be 10 (not 99!)
    r = c.request("GET", "/summary", headers=auth("tok-ops"))
    assert r.status_code == 200
    assert r.json()["day"] == 10

    # Team isolation: t1 cannot see t2's deployment (404, not 403)
    r = c.request("GET", "/deployments/d2", headers=auth("tok-t1"))
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    r = c.request("GET", "/exposures?deployment_id=d2", headers=auth("tok-t1"))
    assert r.status_code == 404


def test_tokens_rotation_and_idempotency_scope(client):
    c, _ = client

    # Rotate feed token
    r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-rot-1"), json_body={"role": "feed", "token": "tok-feed-2", "day": 2})
    assert r.status_code == 200
    assert r.json() == {"token": {"role": "feed", "day": 2}}

    # Old feed token now 401
    r = c.request("POST", "/releases", headers=auth("tok-feed", "r1"), json_body={"package": "libz", "version": "1.0.0", "day": 2})
    assert r.status_code == 401

    # New feed token works
    r = c.request("POST", "/releases", headers=auth("tok-feed-2", "r1"), json_body={"package": "libz", "version": "1.0.0", "day": 2})
    assert r.status_code == 201

    # Rotate feed token AGAIN and check idempotency key r1 is preserved across rotation!
    r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-rot-2"), json_body={"role": "feed", "token": "tok-feed-3", "day": 3})
    assert r.status_code == 200
    r = c.request("POST", "/releases", headers=auth("tok-feed-3", "r1"), json_body={"package": "libz", "version": "1.0.0", "day": 2})
    assert r.status_code == 201  # replayed!

    # Cannot reuse previously held token -> 409 token_taken
    r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-rot-3"), json_body={"role": "scanner", "token": "tok-feed", "day": 4})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "token_taken"

    # Rotate team token
    r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-rot-4"), json_body={"team_id": "t1", "token": "tok-t1-new", "day": 4})
    assert r.status_code == 200
    assert r.json() == {"token": {"team_id": "t1", "day": 4}}
    assert c.request("GET", "/deployments/d1", headers=auth("tok-t1")).status_code == 401
    assert c.request("GET", "/deployments/d1", headers=auth("tok-t1-new")).status_code == 200

    # Unknown team -> 404
    r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-rot-5"), json_body={"team_id": "no-such-team", "token": "tok-x", "day": 4})
    assert r.status_code == 404

    # Validation errors on POST /tokens
    for bad in [
        {"token": "tok-a", "day": 4},
        {"role": "feed", "team_id": "t1", "token": "tok-a", "day": 4},
        {"role": "ops", "token": "tok-a", "day": 4},
        {"role": "team", "token": "tok-a", "day": 4},
        {"feed": True, "token": "tok-a", "day": 4},
    ]:
        r = c.request("POST", "/tokens", headers=auth("tok-ops", "tok-bad"), json_body=bad)
        assert r.status_code == 422


def test_versions_ranges_exposures_lifecycle_and_summary(client):
    c, _ = client

    # Version validation edge cases
    for bad_ver in ["01.0.0", "1.02.0", "1.2.00", "1.2", "1.2.3.4", "v1.2.3", "1000000000.0.0", "-1.0.0", "1.2.3\n"]:
        r = c.request("POST", "/releases", headers=auth("tok-feed", "vbad"), json_body={"package": "libz", "version": bad_ver, "day": 0})
        assert r.status_code == 422, f"expected 422 for {bad_ver!r}"

    # Publish releases 1.9.0, 1.10.0, 1.11.0 (tests numeric ordering 1.10.0 > 1.9.0!)
    for i, ver in enumerate(["0.0.0", "1.9.0", "1.10.0", "1.11.0"]):
        r = c.request("POST", "/releases", headers=auth("tok-feed", f"rel-{i}"), json_body={"package": "libz", "version": ver, "day": 0})
        assert r.status_code == 201

    # Range validation
    for bad_ranges in [
        [],
        [{"introduced": "1.10.0", "fixed": "1.9.0"}],
        [{"introduced": "1.9.0", "fixed": "1.9.0"}],
        [{"introduced": "1.9.0"}],
        [{"introduced": "1.9.0", "fixed": "1.10.0", "extra": "x"}],
        [{"introduced": None, "fixed": None}] * 11,
    ]:
        r = c.request(
            "POST", "/advisories", headers=auth("tok-feed", "abad"),
            json_body={"advisory_id": "AX", "package": "libz", "ranges": bad_ranges, "severity": 50, "likelihood": 10, "day": 0},
        )
        assert r.status_code == 422

    # Scan d1 with unknown release -> 409 unknown_release (and replay stays 409 even after release!)
    r = c.request(
        "POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-unknown"),
        json_body={"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "unknown_release"
    c.request("POST", "/releases", headers=auth("tok-feed", "rel-999"), json_body={"package": "libz", "version": "9.9.9", "day": 1})
    r = c.request(
        "POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-unknown"),
        json_body={"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "unknown_release"

    # Scan d1 running libz 1.9.0 on day 2
    r = c.request(
        "POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-1"),
        json_body={"day": 2, "packages": [{"package": "libz", "version": "1.9.0"}]},
    )
    assert r.status_code == 200
    assert r.json()["deployment"]["last_scan_day"] == 2

    # Publish A1 [1.9.0, 1.11.0) sev=90 (SLA +7) on day 3 -> opens exposure on d1 (fix_by=10)
    r = c.request(
        "POST", "/advisories", headers=auth("tok-feed", "adv-1"),
        json_body={
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.9.0", "fixed": "1.11.0"}],
            "severity": 90, "likelihood": 500, "day": 3,
        },
    )
    assert r.status_code == 201

    # Upgrade d1 to 1.10.0 on day 5 (STILL in [1.9.0, 1.11.0)) -> opened_day=3, fix_by=10 MUST NOT CHANGE!
    r = c.request(
        "POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-2"),
        json_body={"day": 5, "packages": [{"package": "libz", "version": "1.10.0"}]},
    )
    assert r.status_code == 200
    r = c.request("GET", "/exposures", headers=auth("tok-t1"))
    assert r.status_code == 200
    exps = r.json()["exposures"]
    assert len(exps) == 1
    assert exps[0] == {
        "deployment_id": "d1", "advisory_id": "A1", "package": "libz",
        "version": "1.10.0", "opened_day": 3, "fix_by": 10,
        "exploited": False, "overdue": False,
    }

    # Change d1 criticality to 5 on day 10 (does NOT move fix_by; on day 10 overdue is STILL False since 10 > 10 is False)
    r = c.request("POST", "/deployments/d1/changes", headers=auth("tok-ops", "chg-1"), json_body={"day": 10, "criticality": 5})
    assert r.status_code == 200
    r = c.request("GET", "/summary", headers=auth("tok-ops"))
    assert r.json() == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 5 * 90}

    # Flag A1 exploited on day 11 -> now overdue (11 > 10) AND exploited! weight = 5 * 90 * 10 * 5 = 22500
    r = c.request("POST", "/advisories/A1/exploited", headers=auth("tok-feed", "exp-1"), json_body={"day": 11})
    assert r.status_code == 200
    assert r.json()["advisory"]["exploited_day"] == 11
    # Double exploit -> 409 already_exploited
    r = c.request("POST", "/advisories/A1/exploited", headers=auth("tok-feed", "exp-2"), json_body={"day": 11})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_exploited"

    r = c.request("GET", "/summary", headers=auth("tok-ops"))
    assert r.json() == {"day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}

    # Plan on day 14 (14 % 7 == 0, in d1 windows [0, 3])
    r = c.request("POST", "/plans", headers=auth("tok-ops", "plan-14"), json_body={"day": 14, "slots": 5})
    assert r.status_code == 201
    assert r.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "package": "libz", "version": "9.9.9"}]
    # Duplicate plan on day 14 -> 409 already_planned
    r = c.request("POST", "/plans", headers=auth("tok-ops", "plan-14-dup"), json_body={"day": 14, "slots": 5})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_planned"
    # Plan does NOT change what d1 runs (§1 rule 1)
    assert c.request("GET", "/deployments/d1", headers=auth("tok-ops")).json()["deployment"]["packages"] == [
        {"package": "libz", "version": "1.10.0"}
    ]

    # Close exposure via scan to 1.11.0 on day 14, then reopen via scan back to 1.9.0 on day 15 -> NEW fix_by = 22!
    r = c.request("POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-3"), json_body={"day": 14, "packages": [{"package": "libz", "version": "1.11.0"}]})
    assert r.status_code == 200
    assert c.request("GET", "/exposures", headers=auth("tok-ops")).json()["exposures"] == []

    r = c.request("POST", "/deployments/d1/scans", headers=auth("tok-scanner", "scan-4"), json_body={"day": 15, "packages": [{"package": "libz", "version": "1.9.0"}]})
    assert r.status_code == 200
    exps = c.request("GET", "/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert len(exps) == 1
    assert exps[0]["opened_day"] == 15
    assert exps[0]["fix_by"] == 22
    assert exps[0]["exploited"] is True
    assert exps[0]["overdue"] is False


def test_exposures_pagination_and_export_import_and_restart(client, tmp_path: Path):
    c, db_path = client

    c.request("POST", "/releases", headers=auth("tok-feed", "r0"), json_body={"package": "pkg-a", "version": "1.0.0", "day": 0})
    for aid in ["A1", "A2", "A3"]:
        c.request(
            "POST", "/advisories", headers=auth("tok-feed", f"a-{aid}"),
            json_body={"advisory_id": aid, "package": "pkg-a", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 0},
        )
    c.request("POST", "/deployments/d1/scans", headers=auth("tok-scanner", "s1"), json_body={"day": 1, "packages": [{"package": "pkg-a", "version": "1.0.0"}]})
    c.request("POST", "/deployments/d2/scans", headers=auth("tok-scanner", "s2"), json_body={"day": 1, "packages": [{"package": "pkg-a", "version": "1.0.0"}]})

    # Paginate ops view (6 exposures total) with limit=2
    page1 = c.request("GET", "/exposures?limit=2", headers=auth("tok-ops")).json()
    assert len(page1["exposures"]) == 2
    assert page1["has_more"] is True
    cursor = f"{page1['exposures'][-1]['deployment_id']}/{page1['exposures'][-1]['advisory_id']}"
    page2 = c.request("GET", f"/exposures?limit=2&after={cursor}", headers=auth("tok-ops")).json()
    assert len(page2["exposures"]) == 2
    assert page2["has_more"] is True
    cursor2 = f"{page2['exposures'][-1]['deployment_id']}/{page2['exposures'][-1]['advisory_id']}"
    page3 = c.request("GET", f"/exposures?limit=2&after={cursor2}", headers=auth("tok-ops")).json()
    assert len(page3["exposures"]) == 2
    assert page3["has_more"] is False

    # Invalid pagination params -> 422
    assert c.request("GET", "/exposures?limit=0", headers=auth("tok-ops")).status_code == 422
    assert c.request("GET", "/exposures?limit=501", headers=auth("tok-ops")).status_code == 422
    assert c.request("GET", "/exposures?after=invalid", headers=auth("tok-ops")).status_code == 422
    assert c.request("GET", "/exposures?after=a/b/c", headers=auth("tok-ops")).status_code == 422

    # Export state
    exp_resp = c.request("GET", "/_test/export")
    assert exp_resp.status_code == 200
    exported_bytes = exp_resp.content

    # Tampered / foreign import -> 422, changes nothing
    assert c.request("POST", "/_test/import", json_body={"foo": "bar"}).status_code == 422
    tampered = json.loads(exported_bytes)
    tampered["data"]["highest_day"] = 999
    assert c.request("POST", "/_test/import", json_body=tampered).status_code == 422
    assert c.request("GET", "/summary", headers=auth("tok-ops")).json()["day"] == 1

    # Import into a brand new database instance -> identical behaviour + idempotency preserved!
    db2 = str(tmp_path / "exposure2.db")
    app2, eng2 = create_app(db_path=db2)
    c2 = ASGIClient(app2)
    try:
        r = c2.request("POST", "/_test/import", content=exported_bytes)
        assert r.status_code == 204
        assert c2.request("GET", "/summary", headers=auth("tok-ops")).json() == c.request("GET", "/summary", headers=auth("tok-ops")).json()
        # Idempotency key replay works on imported service!
        r = c2.request("POST", "/releases", headers=auth("tok-feed", "r0"), json_body={"package": "pkg-a", "version": "1.0.0", "day": 0})
        assert r.status_code == 201
    finally:
        eng2.storage.close()

    # Reopen original DB from disk (simulating restart) -> state & idempotency preserved!
    app_reopen, eng_reopen = create_app(db_path=db_path)
    c_reopen = ASGIClient(app_reopen)
    try:
        assert c_reopen.request("GET", "/summary", headers=auth("tok-ops")).json()["open_exposures"] == 6
        r = c_reopen.request("POST", "/releases", headers=auth("tok-feed", "r0"), json_body={"package": "pkg-a", "version": "1.0.0", "day": 0})
        assert r.status_code == 201
    finally:
        eng_reopen.storage.close()


def test_50_concurrent_requests_live_server(tmp_path: Path):
    """Exercise 50 concurrent in-flight HTTP requests against a real uvicorn server."""
    db_path = str(tmp_path / "concurrent.db")
    app, engine = create_app(db_path=db_path)

    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error", access_log=False)
    server = uvicorn.Server(config)

    # Bind socket explicitly so we know the chosen ephemeral port
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)

    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        # Wait for health
        for _ in range(50):
            try:
                r = httpx.get(f"{base}/health", timeout=1.0)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        r = httpx.post(f"{base}/_test/reset", json=default_reset_payload(), timeout=5.0)
        assert r.status_code == 204

        # Fire 50 concurrent release requests (25 distinct + 25 duplicate-key retries)
        async def run_50():
            limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
            async with httpx.AsyncClient(limits=limits, timeout=5.0) as ac:
                assert (await ac.get(f"{base}/health")).status_code == 200

                async def one(i: int):
                    pkg_idx = i % 25
                    t0 = time.perf_counter()
                    resp = await ac.post(
                        f"{base}/releases",
                        headers=auth("tok-feed", f"conc-rel-{pkg_idx}"),
                        json={"package": f"pkg-{pkg_idx}", "version": "1.0.0", "day": 1},
                    )
                    return resp.status_code, resp.json(), (time.perf_counter() - t0)

                return await asyncio.gather(*(one(i) for i in range(50)))

        results = asyncio.run(run_50())

        for status, body, elapsed in results:
            assert status == 201, f"unexpected status {status}: {body}"
            assert elapsed < 1.0, f"request took {elapsed:.3f}s (> 1s)"

        # Verify exactly 25 releases were persisted
        exp = httpx.get(f"{base}/_test/export", timeout=5.0).json()
        assert len(exp["data"]["releases"]) == 25
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        engine.storage.close()
