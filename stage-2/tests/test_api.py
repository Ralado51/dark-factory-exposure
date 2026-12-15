from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

STAGE2_DIR = Path(__file__).resolve().parent.parent
STAGE1_DIR = STAGE2_DIR.parent / "stage-1"
sys.path.insert(0, str(STAGE2_DIR))

from app.asgi import create_app


class ASGIClient:
    def __init__(self, app):
        self.app = app

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        if raw_body is not None:
            body_bytes = raw_body
        elif json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
        else:
            body_bytes = b""

        path_part, _, qs = path.partition("?")
        asgi_headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in (headers or {}).items()
        ]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path_part,
            "raw_path": path_part.encode("ascii"),
            "query_string": qs.encode("ascii"),
            "headers": asgi_headers,
        }

        sent = False

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        resp_status = 500
        resp_headers: dict[str, str] = {}
        resp_chunks: list[bytes] = []

        async def send(msg):
            nonlocal resp_status
            if msg["type"] == "http.response.start":
                resp_status = msg["status"]
                for k, v in msg.get("headers", []):
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
            elif msg["type"] == "http.response.body":
                resp_chunks.append(msg.get("body", b""))

        asyncio.run(self.app(scope, receive, send))
        return resp_status, resp_headers, b"".join(resp_chunks)

    def req_json(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, Any]:
        st, _, body = self.request(method, path, headers=headers, json_body=json_body, raw_body=raw_body)
        if not body:
            return st, None
        return st, json.loads(body.decode("utf-8"))


def h(tok: str, idem: str | None = None) -> dict[str, str]:
    d = {"Authorization": f"Bearer {tok}"}
    if idem is not None:
        d["Idempotency-Key"] = idem
    return d


def default_reset_payload() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [0, 2, 4]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


@pytest.fixture
def client(tmp_path):
    db_path = str(tmp_path / "exposure.db")
    app, engine = create_app(db_path=db_path)
    c = ASGIClient(app)
    st, _ = c.req_json("POST", "/_test/reset", json_body=default_reset_payload())
    assert st == 204
    yield c, engine, db_path
    engine.storage.close()


def test_ecosystems_releases_scans_advisories_and_sorting(client) -> None:
    c, _, _ = client

    # Release without ecosystem defaults to plain
    st, data = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r1"),
        json_body={"package": "libz", "version": "1.0.0", "day": 0},
    )
    assert st == 201
    assert data == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}

    # Same package name in heron, wren, crane
    st, data = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r2"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
    )
    assert st == 201
    assert data["release"]["ecosystem"] == "heron"

    # Equivalent heron version -> 409 already_released
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r2-dup"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 0},
    )
    assert st == 409 and err["error"]["code"] == "already_released"

    # Wren release + equivalent build metadata -> 409 already_released
    st, _ = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r3"),
        json_body={"ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2+exp.1", "day": 0},
    )
    assert st == 201
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r3-dup"),
        json_body={"ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2+exp.999", "day": 0},
    )
    assert st == 409 and err["error"]["code"] == "already_released"

    # Crane release + equivalent leading zero/revision -> 409 already_released
    st, _ = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r4"),
        json_body={"ecosystem": "crane", "package": "libz", "version": "1.2", "day": 0},
    )
    assert st == 201
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r4-dup"),
        json_body={"ecosystem": "crane", "package": "libz", "version": "0:1.02-00", "day": 0},
    )
    assert st == 409 and err["error"]["code"] == "already_released"

    # Invalid ecosystem -> 422
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "r-bad-eco"),
        json_body={"ecosystem": "npm", "package": "libz", "version": "1.0.0", "day": 0},
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Scan reporting all 4 ecosystems on same deployment using equivalent version spellings!
    st, data = c.req_json(
        "POST", "/deployments/d1/scans", headers=h("tok-scanner", "s1"),
        json_body={
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2+scan"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "0:1.02-0"},
            ],
        },
    )
    assert st == 200
    # Packages sorted by (ecosystem, package) and preserve scan's version text!
    assert data["deployment"]["packages"] == [
        {"ecosystem": "crane", "package": "libz", "version": "0:1.02-0"},
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2+scan"},
    ]

    # Duplicate (ecosystem, package) in scan -> 422 (even if one omits ecosystem and one specifies plain)
    st, err = c.req_json(
        "POST", "/deployments/d1/scans", headers=h("tok-scanner", "s-dup"),
        json_body={
            "day": 1,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
        },
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Advisory with equal range bounds (in heron order) -> 422
    st, err = c.req_json(
        "POST", "/advisories", headers=h("tok-feed", "a-bad-range"),
        json_body={
            "advisory_id": "A-BAD",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 1,
        },
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Advisories across ecosystems
    st, adv_h = c.req_json(
        "POST", "/advisories", headers=h("tok-feed", "a1"),
        json_body={
            "advisory_id": "A-HERON",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.1"}],
            "severity": 80,
            "likelihood": 200,
            "day": 2,
        },
    )
    assert st == 201 and adv_h["advisory"]["ecosystem"] == "heron"

    st, adv_w = c.req_json(
        "POST", "/advisories", headers=h("tok-feed", "a2"),
        json_body={
            "advisory_id": "A-WREN",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.4.0-alpha", "fixed": "1.4.0-1"}],
            "severity": 95,
            "likelihood": 500,
            "day": 2,
        },
    )
    assert st == 201

    # Verify exposures & ecosystem filtering
    st, exps_all = c.req_json("GET", "/exposures", headers=h("tok-ops"))
    assert st == 200
    assert len(exps_all["exposures"]) == 2
    assert exps_all["exposures"][0]["advisory_id"] == "A-HERON"
    assert exps_all["exposures"][0]["ecosystem"] == "heron"
    assert exps_all["exposures"][0]["version"] == "2.0.0"  # scan spelling preserved!
    assert exps_all["exposures"][1]["advisory_id"] == "A-WREN"
    assert exps_all["exposures"][1]["ecosystem"] == "wren"
    assert exps_all["exposures"][1]["version"] == "1.4.0-rc.2+scan"

    st, exps_heron = c.req_json("GET", "/exposures?ecosystem=heron", headers=h("tok-ops"))
    assert st == 200 and len(exps_heron["exposures"]) == 1
    assert exps_heron["exposures"][0]["advisory_id"] == "A-HERON"

    st, exps_crane = c.req_json("GET", "/exposures?ecosystem=crane", headers=h("tok-ops"))
    assert st == 200 and exps_crane["exposures"] == []

    # Invalid ecosystem query param (including empty string) -> 422
    st, err = c.req_json("GET", "/exposures?ecosystem=", headers=h("tok-ops"))
    assert st == 422 and err["error"]["code"] == "validation_failed"
    st, err = c.req_json("GET", "/exposures?ecosystem=bogus", headers=h("tok-ops"))
    assert st == 422 and err["error"]["code"] == "validation_failed"


def test_yanks_freezes_and_shared_slot_plans(client) -> None:
    c, _, _ = client

    # Release heron libz 1.0, 2.0, 2.1
    for idx, v in enumerate(["1.0", "2.0", "2.1"]):
        st, _ = c.req_json(
            "POST", "/releases", headers=h("tok-feed", f"rh-{idx}"),
            json_body={"ecosystem": "heron", "package": "libz", "version": v, "day": 0},
        )
        assert st == 201

    # Yank 2.0 using equivalent spelling 2.0.0 -> returns 200 with "2.0" as originally released!
    st, y = c.req_json(
        "POST", "/yanks", headers=h("tok-feed", "y1"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1},
    )
    assert st == 200
    assert y == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}}

    # Replay yank idempotently
    st, y_rep = c.req_json(
        "POST", "/yanks", headers=h("tok-feed", "y1"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1},
    )
    assert st == 200 and y_rep == y

    # Double yank with new key -> 409 already_yanked
    st, err = c.req_json(
        "POST", "/yanks", headers=h("tok-feed", "y2"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
    )
    assert st == 409 and err["error"]["code"] == "already_yanked"

    # Yank unreleased -> 409 unknown_release
    st, err = c.req_json(
        "POST", "/yanks", headers=h("tok-feed", "y3"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 1},
    )
    assert st == 409 and err["error"]["code"] == "unknown_release"

    # Non-feed cannot yank -> 403
    st, err = c.req_json(
        "POST", "/yanks", headers=h("tok-ops", "y4"),
        json_body={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 1},
    )
    assert st == 403 and err["error"]["code"] == "forbidden"

    # Scan MAY still report yanked release (2.0)!
    for dep_id, ver in [("d1", "1.0"), ("d2", "1.0"), ("d3", "2.0")]:
        st, _ = c.req_json(
            "POST", f"/deployments/{dep_id}/scans", headers=h("tok-scanner", f"sc-{dep_id}"),
            json_body={"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": ver}]},
        )
        assert st == 200

    # Advisory affecting < 2.1 (so 1.0 and yanked 2.0 are both exposed; 2.0 would NOT fix it, wait: make it < 2.0 for d1/d2 so 2.0 would fix if not yanked!)
    st, _ = c.req_json(
        "POST", "/advisories", headers=h("tok-feed", "adv1"),
        json_body={
            "advisory_id": "A1",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
            "severity": 80,
            "likelihood": 100,
            "day": 3,
        },
    )
    assert st == 201

    # Freezes auth & validation
    # Scanner / feed forbidden
    st, _ = c.req_json(
        "POST", "/freezes", headers=h("tok-feed", "f-forb"),
        json_body={"deployment_id": "d1", "from": 7, "until": 10, "day": 3},
    )
    assert st == 403
    # Team t2 cannot freeze t1's deployment d1 -> 404
    st, err = c.req_json(
        "POST", "/freezes", headers=h("tok-t2", "f-other"),
        json_body={"deployment_id": "d1", "from": 7, "until": 10, "day": 3},
    )
    assert st == 404 and err["error"]["code"] == "not_found"
    # Invalid bounds: from < day -> 422, until < from -> 422
    st, _ = c.req_json(
        "POST", "/freezes", headers=h("tok-t1", "f-bad1"),
        json_body={"deployment_id": "d1", "from": 2, "until": 5, "day": 3},
    )
    assert st == 422
    st, _ = c.req_json(
        "POST", "/freezes", headers=h("tok-t1", "f-bad2"),
        json_body={"deployment_id": "d1", "from": 8, "until": 7, "day": 3},
    )
    assert st == 422

    # Team t1 freezes d1 on [7, 10]
    st, f_res = c.req_json(
        "POST", "/freezes", headers=h("tok-t1", "f1"),
        json_body={"deployment_id": "d1", "from": 7, "until": 10, "day": 4},
    )
    assert st == 201
    assert f_res == {"freeze": {"deployment_id": "d1", "from": 7, "until": 10, "day": 4}}

    # Plan on day 7 (7 % 7 == 0, in windows of d1 and d2, slots=1):
    # - d1 is FROZEN on day 7 -> must NOT be upgraded!
    # - d2 is NOT frozen, exposed to A1; 2.0 is YANKED -> must upgrade to 2.1 (NOT 2.0)!
    st, plan7 = c.req_json(
        "POST", "/plans", headers=h("tok-ops", "p7"),
        json_body={"day": 7, "slots": 1},
    )
    assert st == 201
    assert plan7["plan"]["upgrades"] == [
        {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.1"}
    ]

    # Now also scan d3 back to 1.0, and plan on day 14 (d1 freeze ended on day 10, all of d1, d2, d3 in window 0!):
    # With slots=1, heron libz -> 2.1 upgrades ALL THREE (d1, d2, d3) in 1 shared slot!
    st, _ = c.req_json(
        "POST", "/deployments/d3/scans", headers=h("tok-scanner", "sc-d3-2"),
        json_body={"day": 11, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
    )
    assert st == 200
    st, plan14 = c.req_json(
        "POST", "/plans", headers=h("tok-ops", "p14"),
        json_body={"day": 14, "slots": 1},
    )
    assert st == 201
    assert plan14["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"},
        {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.1"},
        {"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "2.1"},
    ]


def test_stage1_export_import_upgrade(tmp_path) -> None:
    """Generate a real export from stage-1's service and import it into stage-2."""
    assert STAGE1_DIR.is_dir(), "stage-1 directory not found"

    # Load stage-1 create_app in isolated module namespace to avoid name collision with stage-2 app
    saved_modules = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in list(saved_modules.keys()):
        del sys.modules[k]
    sys.path.insert(0, str(STAGE1_DIR))
    try:
        from app.asgi import create_app as create_app_s1
        s1_app, s1_engine = create_app_s1(db_path=str(tmp_path / "s1.db"))
        c1 = ASGIClient(s1_app)

        st, _ = c1.req_json("POST", "/_test/reset", json_body=default_reset_payload())
        assert st == 204
        assert c1.req_json("POST", "/releases", headers=h("tok-feed", "s1-r1"), json_body={"package": "libz", "version": "1.0.0", "day": 1})[0] == 201
        assert c1.req_json("POST", "/releases", headers=h("tok-feed", "s1-r2"), json_body={"package": "libz", "version": "1.2.0", "day": 1})[0] == 201
        assert c1.req_json(
            "POST", "/advisories", headers=h("tok-feed", "s1-a1"),
            json_body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 150, "day": 2},
        )[0] == 201
        assert c1.req_json(
            "POST", "/deployments/d1/scans", headers=h("tok-scanner", "s1-sc1"),
            json_body={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )[0] == 200
        # Record a refusal in stage-1 idempotency
        st_ref, body_ref = c1.req_json(
            "POST", "/deployments/d1/scans", headers=h("tok-scanner", "s1-ref"),
            json_body={"day": 3, "packages": [{"package": "libz", "version": "9.9.9"}]},
        )
        assert st_ref == 409 and body_ref["error"]["code"] == "unknown_release"
        # Plan on day 7 in stage-1
        st_p7, body_p7 = c1.req_json(
            "POST", "/plans", headers=h("tok-ops", "s1-p7"),
            json_body={"day": 7, "slots": 3},
        )
        assert st_p7 == 201
        assert body_p7["plan"]["upgrades"] == [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
        # Rotate feed token in stage-1
        assert c1.req_json("POST", "/tokens", headers=h("tok-ops", "s1-rot"), json_body={"role": "feed", "token": "tok-feed-v2", "day": 7})[0] == 200

        st_exp, _, s1_export_bytes = c1.request("GET", "/_test/export")
        assert st_exp == 200
        s1_summary = c1.req_json("GET", "/summary", headers=h("tok-ops"))[1]
        s1_engine.storage.close()
    finally:
        sys.path.remove(str(STAGE1_DIR))
        for k in list(sys.modules.keys()):
            if k == "app" or k.startswith("app."):
                del sys.modules[k]
        sys.modules.update(saved_modules)

    # Import into Stage-2!
    s2_app, s2_engine = create_app(db_path=str(tmp_path / "s2.db"))
    try:
        c2 = ASGIClient(s2_app)
        st, _ = c2.req_json("POST", "/_test/import", raw_body=s1_export_bytes)
        assert st == 204

        # Summary matches exactly
        assert c2.req_json("GET", "/summary", headers=h("tok-ops")) == (200, s1_summary)

        # Deployment and exposures now carry ecosystem="plain"
        st, dep1 = c2.req_json("GET", "/deployments/d1", headers=h("tok-t1"))
        assert st == 200
        assert dep1["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]

        st, exps = c2.req_json("GET", "/exposures?ecosystem=plain", headers=h("tok-ops"))
        assert st == 200 and len(exps["exposures"]) == 1
        assert exps["exposures"][0]["ecosystem"] == "plain"
        assert exps["exposures"][0]["advisory_id"] == "A1"

        # Pre-export completed responses replay EXACTLY as they were (even without "ecosystem"!)
        st, rep_r1 = c2.req_json(
            "POST", "/releases", headers=h("tok-feed-v2", "s1-r1"),
            json_body={"package": "libz", "version": "1.0.0", "day": 1},
        )
        assert st == 201
        assert rep_r1 == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}

        st, rep_p7 = c2.req_json(
            "POST", "/plans", headers=h("tok-ops", "s1-p7"),
            json_body={"day": 7, "slots": 3},
        )
        assert st == 201 and rep_p7 == body_p7

        st, rep_ref = c2.req_json(
            "POST", "/deployments/d1/scans", headers=h("tok-scanner", "s1-ref"),
            json_body={"day": 3, "packages": [{"package": "libz", "version": "9.9.9"}]},
        )
        assert st == 409 and rep_ref == body_ref

        # Old rotated feed token stays invalid
        assert c2.req_json("POST", "/releases", headers=h("tok-feed", "r-new"), json_body={"package": "libz", "version": "2.0.0", "day": 8})[0] == 401

        # Quarter continues cleanly on day 10 with Stage-2 features (new ecosystem + yank + freeze + plan)
        assert c2.req_json("POST", "/releases", headers=h("tok-feed-v2", "s2-r1"), json_body={"ecosystem": "crane", "package": "openssl", "version": "1:1.1.1-1", "day": 10})[0] == 201
        assert c2.req_json("POST", "/yanks", headers=h("tok-feed-v2", "s2-y1"), json_body={"package": "libz", "version": "1.2.0", "day": 10})[0] == 200
        # Day 10 plan: 1.2.0 is now yanked so d1 cannot upgrade to 1.2.0!
        st, p10 = c2.req_json("POST", "/plans", headers=h("tok-ops", "s2-p10"), json_body={"day": 10, "slots": 5})
        assert st == 201 and p10["plan"]["upgrades"] == []

        # Foreign / tampered import returns 422 and changes nothing
        st, err = c2.req_json("POST", "/_test/import", json_body={"not": "ours"})
        assert st == 422 and err["error"]["code"] == "validation_failed"
        assert c2.req_json("GET", "/summary", headers=h("tok-ops"))[1]["day"] == 10
    finally:
        s2_engine.storage.close()


def test_stage2_export_import_roundtrip_and_restart(client, tmp_path) -> None:
    c, _, db_path = client

    assert c.req_json("POST", "/releases", headers=h("tok-feed", "r1"), json_body={"ecosystem": "crane", "package": "pkg", "version": "1.0~rc1", "day": 1})[0] == 201
    assert c.req_json("POST", "/releases", headers=h("tok-feed", "r2"), json_body={"ecosystem": "crane", "package": "pkg", "version": "1.0", "day": 1})[0] == 201
    assert c.req_json("POST", "/yanks", headers=h("tok-feed", "y1"), json_body={"ecosystem": "crane", "package": "pkg", "version": "0:1.0-0", "day": 2})[0] == 200
    assert c.req_json("POST", "/freezes", headers=h("tok-t1", "f1"), json_body={"deployment_id": "d1", "from": 5, "until": 8, "day": 2})[0] == 201
    assert c.req_json("POST", "/deployments/d1/scans", headers=h("tok-scanner", "sc1"), json_body={"day": 3, "packages": [{"ecosystem": "crane", "package": "pkg", "version": "1.0~rc1"}]})[0] == 200
    assert c.req_json("POST", "/advisories", headers=h("tok-feed", "a1"), json_body={"advisory_id": "A1", "ecosystem": "crane", "package": "pkg", "ranges": [{"introduced": None, "fixed": "1.0"}], "severity": 70, "likelihood": 100, "day": 3})[0] == 201

    st, _, exported = c.request("GET", "/_test/export")
    assert st == 200

    # Import into fresh app
    app2, eng2 = create_app(db_path=str(tmp_path / "fresh.db"))
    try:
        c2 = ASGIClient(app2)
        assert c2.req_json("POST", "/_test/import", raw_body=exported)[0] == 204
        # Yank survived import
        st, err = c2.req_json("POST", "/yanks", headers=h("tok-feed", "y-again"), json_body={"ecosystem": "crane", "package": "pkg", "version": "1.0", "day": 4})
        assert st == 409 and err["error"]["code"] == "already_yanked"
        # Freeze survived import: release 1.1 and plan on day 7 (inside freeze [5, 8], window 0) -> no upgrade!
        assert c2.req_json("POST", "/releases", headers=h("tok-feed", "r3"), json_body={"ecosystem": "crane", "package": "pkg", "version": "1.1", "day": 4})[0] == 201
        st, p7 = c2.req_json("POST", "/plans", headers=h("tok-ops", "p7"), json_body={"day": 7, "slots": 5})
        assert st == 201 and p7["plan"]["upgrades"] == []
        # Day 10 (outside freeze [5, 8], 10 % 7 == 3 in d1 windows) -> upgrades to 1.1!
        st, p10 = c2.req_json("POST", "/plans", headers=h("tok-ops", "p10"), json_body={"day": 10, "slots": 5})
        assert st == 201 and p10["plan"]["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "crane", "package": "pkg", "version": "1.1"}
        ]
    finally:
        eng2.storage.close()


def test_dashboard_html_contract(client) -> None:
    c, _, _ = client
    st, hdrs, body = c.request("GET", "/dashboard")
    assert st == 200
    assert "text/html" in hdrs["content-type"]
    html = body.decode("utf-8")
    # Must load nothing from any other host
    assert not re.search(r"https?://", html), "dashboard must not reference external hosts"
    for tid in [
        "dashboard-token",
        "dashboard-open",
        "dashboard-refresh",
        "dashboard-error",
        "summary-day",
        "summary-open-exposures",
        "summary-overdue",
        "summary-exploited-open",
        "summary-risk",
        "exposures-ecosystem",
        "exposures",
    ]:
        assert f'data-testid="{tid}"' in html, f"missing data-testid={tid}"
    for eco in ["", "plain", "wren", "heron", "crane"]:
        assert f'value="{eco}"' in html, f"missing ecosystem option value={eco!r}"


def test_check_order_idempotency_and_edge_cases(client) -> None:
    c, _, _ = client

    # Bool is not int (type(True) is bool, not int)
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "bool-day"),
        json_body={"package": "libz", "version": "1.0.0", "day": True},
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Extra unknown field -> 422
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "extra-fld"),
        json_body={"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Duplicate JSON keys -> 422
    st, err = c.req_json(
        "POST", "/releases", headers=h("tok-feed", "dup-key"),
        raw_body=b'{"package":"libz","package":"libz","version":"1.0.0","day":0}',
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"

    # Check order on POST /freezes: 401 -> 403 -> 422 -> idempotency -> 409 stale_time -> 404 not_found
    assert c.req_json("POST", "/freezes", json_body={"bad": 1})[0] == 401
    assert c.req_json("POST", "/freezes", headers=h("tok-scanner"), json_body={"bad": 1})[0] == 403
    # Advance highest_day to 10
    assert c.req_json("POST", "/releases", headers=h("tok-feed", "r-d10"), json_body={"package": "libz", "version": "1.0.0", "day": 10})[0] == 201
    # Bad body beats stale_time (422 before 409)
    st, err = c.req_json(
        "POST", "/freezes", headers=h("tok-ops", "f-order-1"),
        json_body={"deployment_id": "unknown-dep", "from": 2, "until": 1, "day": 5},
    )
    assert st == 422 and err["error"]["code"] == "validation_failed"
    # Stale_time beats unknown deployment_id in body (409 before 404 per §4)
    st, err = c.req_json(
        "POST", "/freezes", headers=h("tok-ops", "f-order-2"),
        json_body={"deployment_id": "unknown-dep", "from": 5, "until": 5, "day": 5},
    )
    assert st == 409 and err["error"]["code"] == "stale_time"
    # Replay of that refusal returns 409 stale_time
    st, err = c.req_json(
        "POST", "/freezes", headers=h("tok-ops", "f-order-2"),
        json_body={"deployment_id": "unknown-dep", "from": 5, "until": 5, "day": 5},
    )
    assert st == 409 and err["error"]["code"] == "stale_time"
    # Reuse key with different body -> 409 idempotency_key_reuse
    st, err = c.req_json(
        "POST", "/freezes", headers=h("tok-ops", "f-order-2"),
        json_body={"deployment_id": "d1", "from": 10, "until": 10, "day": 10},
    )
    assert st == 409 and err["error"]["code"] == "idempotency_key_reuse"

    # Ops can freeze any deployment on same-day 1-day freeze (from == until == day)
    st, f_ops = c.req_json(
        "POST", "/freezes", headers=h("tok-ops", "f-ops-1"),
        json_body={"deployment_id": "d3", "from": 10, "until": 10, "day": 10},
    )
    assert st == 201 and f_ops == {"freeze": {"deployment_id": "d3", "from": 10, "until": 10, "day": 10}}

    # Plain yank with omitted ecosystem defaults to plain
    st, y_plain = c.req_json(
        "POST", "/yanks", headers=h("tok-feed", "y-plain"),
        json_body={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert st == 200 and y_plain == {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 10}}

    # Team token rotation preserves team's idempotency keys
    assert c.req_json(
        "POST", "/freezes", headers=h("tok-t1", "t1-freeze"),
        json_body={"deployment_id": "d1", "from": 12, "until": 14, "day": 10},
    )[0] == 201
    assert c.req_json(
        "POST", "/tokens", headers=h("tok-ops", "rot-t1"),
        json_body={"team_id": "t1", "token": "tok-t1-v2", "day": 11},
    )[0] == 200
    # Replay on day 10 using new token still replays 201 (recognised before stale_time!)
    st, f_rep = c.req_json(
        "POST", "/freezes", headers=h("tok-t1-v2", "t1-freeze"),
        json_body={"deployment_id": "d1", "from": 12, "until": 14, "day": 10},
    )
    assert st == 201 and f_rep["freeze"]["day"] == 10

    # Plans with slots=0 + already_planned
    st, p0 = c.req_json(
        "POST", "/plans", headers=h("tok-ops", "p-zero"),
        json_body={"day": 11, "slots": 0},
    )
    assert st == 201 and p0 == {"plan": {"day": 11, "slots": 0, "upgrades": []}}
    st, err = c.req_json(
        "POST", "/plans", headers=h("tok-ops", "p-zero-2"),
        json_body={"day": 11, "slots": 5},
    )
    assert st == 409 and err["error"]["code"] == "already_planned"


def test_exposures_pagination_and_team_isolation(client) -> None:
    c, _, _ = client
    assert c.req_json("POST", "/releases", headers=h("tok-feed", "rp1"), json_body={"ecosystem": "wren", "package": "pkg", "version": "1.0.0", "day": 0})[0] == 201
    assert c.req_json("POST", "/releases", headers=h("tok-feed", "rp2"), json_body={"ecosystem": "heron", "package": "pkg", "version": "1.0", "day": 0})[0] == 201

    for dep_id in ("d1", "d2", "d3"):
        assert c.req_json(
            "POST", f"/deployments/{dep_id}/scans", headers=h("tok-scanner", f"sc-{dep_id}"),
            json_body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "pkg", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "pkg", "version": "1.0"},
                ],
            },
        )[0] == 200

    for i in range(5):
        assert c.req_json(
            "POST", "/advisories", headers=h("tok-feed", f"aw-{i}"),
            json_body={"advisory_id": f"AW{i}", "ecosystem": "wren", "package": "pkg", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 50, "likelihood": 10, "day": 2},
        )[0] == 201
        assert c.req_json(
            "POST", "/advisories", headers=h("tok-feed", f"ah-{i}"),
            json_body={"advisory_id": f"AH{i}", "ecosystem": "heron", "package": "pkg", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 50, "likelihood": 10, "day": 2},
        )[0] == 201

    # Team t1 owns d1, d2 (10 wren exposures); cannot filter by d3 (t2's deployment) -> 404
    assert c.req_json("GET", "/exposures?deployment_id=d3", headers=h("tok-t1"))[0] == 404
    st, p1 = c.req_json("GET", "/exposures?ecosystem=wren&limit=4", headers=h("tok-t1"))
    assert st == 200 and p1["has_more"] is True and len(p1["exposures"]) == 4
    last = p1["exposures"][-1]
    cursor = f"{last['deployment_id']}/{last['advisory_id']}"
    st, p2 = c.req_json("GET", f"/exposures?ecosystem=wren&limit=10&after={cursor}", headers=h("tok-t1"))
    assert st == 200 and p2["has_more"] is False and len(p2["exposures"]) == 6
    all_ids = [(e["deployment_id"], e["advisory_id"]) for e in p1["exposures"] + p2["exposures"]]
    assert all_ids == sorted(all_ids)
    assert all(did in ("d1", "d2") for did, _ in all_ids)
