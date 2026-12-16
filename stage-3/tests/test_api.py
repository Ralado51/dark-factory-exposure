from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Optional

import pytest

STAGE3_DIR = Path(__file__).resolve().parent.parent
STAGE2_DIR = STAGE3_DIR.parent / "stage-2"
STAGE1_DIR = STAGE3_DIR.parent / "stage-1"
sys.path.insert(0, str(STAGE3_DIR))

from app.asgi import create_app


class ASGIClient:
    def __init__(self, app):
        self.app = app

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        raw_body: Optional[bytes] = None,
        token: Optional[str] = None,
        idem_key: Optional[str] = None,
        extra_headers: Optional[list[tuple[str, str]]] = None,
    ) -> tuple[int, Any, str]:
        if raw_body is not None:
            payload = raw_body
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
        else:
            payload = b""

        if "?" in path:
            path_part, qs_part = path.split("?", 1)
        else:
            path_part, qs_part = path, ""

        headers: list[tuple[bytes, bytes]] = []
        if token is not None:
            headers.append((b"authorization", f"Bearer {token}".encode("utf-8")))
        if idem_key is not None:
            headers.append((b"idempotency-key", idem_key.encode("utf-8")))
        if extra_headers:
            for k, v in extra_headers:
                headers.append((k.lower().encode("utf-8"), v.encode("utf-8")))

        scope = {
            "type": "http",
            "method": method.upper(),
            "path": path_part,
            "raw_path": path_part.encode("ascii"),
            "query_string": qs_part.encode("utf-8"),
            "headers": headers,
        }

        sent_body = False
        status_code = 0
        resp_chunks: list[bytes] = []
        resp_ctype = ""

        async def receive():
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            nonlocal status_code, resp_ctype
            if message["type"] == "http.response.start":
                status_code = message["status"]
                for k, v in message.get("headers", []):
                    if k.lower() == b"content-type":
                        resp_ctype = v.decode("latin-1")
            elif message["type"] == "http.response.body":
                b = message.get("body", b"")
                if b:
                    resp_chunks.append(b)

        asyncio.run(self.app(scope, receive, send))
        raw_resp = b"".join(resp_chunks)
        if not raw_resp:
            return status_code, None, resp_ctype
        if "application/json" in resp_ctype:
            return status_code, json.loads(raw_resp.decode("utf-8")), resp_ctype
        return status_code, raw_resp.decode("utf-8"), resp_ctype


@pytest.fixture
def env(tmp_path: Path):
    db_path = str(tmp_path / "test.db")
    app, engine = create_app(db_path=db_path)
    client = ASGIClient(app)
    reset_payload = {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }
    st, body, _ = client.request("POST", "/_test/reset", body=reset_payload)
    assert st == 204 and body is None
    yield client, engine, db_path
    engine.storage.close()


# ---------------------------------------------------------------------------
# 1. Stage 3 Release Requirements Validation & Persistence
# ---------------------------------------------------------------------------


def test_release_requires_validation_and_response(env) -> None:
    client, _, db_path = env

    # Release without requires -> response includes requires: []
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r1",
        body={"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 1},
    )
    assert st == 201
    assert b["release"] == {
        "ecosystem": "wren",
        "package": "libz",
        "version": "1.2.0",
        "day": 1,
        "requires": [],
    }

    # Release with requires naming an unreleased package -> allowed!
    reqs = [
        {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}},
        {"package": "future-pkg", "range": {"introduced": None, "fixed": "3.0.0-rc.1"}},
    ]
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r2",
        body={
            "ecosystem": "wren",
            "package": "app",
            "version": "2.1.0",
            "day": 3,
            "requires": reqs,
        },
    )
    assert st == 201
    assert b["release"]["requires"] == reqs

    # Self-requirement -> 422
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-bad1",
        body={
            "ecosystem": "wren",
            "package": "app",
            "version": "2.2.0",
            "day": 3,
            "requires": [{"package": "app", "range": {"introduced": "1.0.0", "fixed": None}}],
        },
    )
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # Duplicate package in requires -> 422
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-bad2",
        body={
            "ecosystem": "wren",
            "package": "app",
            "version": "2.2.0",
            "day": 3,
            "requires": [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}},
            ],
        },
    )
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # More than 10 requirements -> 422 (10 is OK)
    ten_reqs = [
        {"package": f"dep-{i}", "range": {"introduced": "1.0.0", "fixed": None}}
        for i in range(10)
    ]
    st, _, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-10",
        body={"package": "big", "version": "1.0.0", "day": 3, "requires": ten_reqs},
    )
    assert st == 201

    eleven_reqs = ten_reqs + [{"package": "dep-10", "range": {"introduced": "1.0.0", "fixed": None}}]
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-11",
        body={"package": "big", "version": "1.0.1", "day": 3, "requires": eleven_reqs},
    )
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # Invalid range in ecosystem (introduced >= fixed in heron: 2.0 == 2.0.0) -> 422
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-heron-bad",
        body={
            "ecosystem": "heron",
            "package": "app",
            "version": "1.0",
            "day": 3,
            "requires": [{"package": "libz", "range": {"introduced": "2.0", "fixed": "2.0.0"}}],
        },
    )
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # Extra key inside requirement -> 422
    st, b, _ = client.request(
        "POST",
        "/releases",
        token="tok-feed",
        idem_key="r-extra",
        body={
            "ecosystem": "wren",
            "package": "app",
            "version": "2.3.0",
            "day": 3,
            "requires": [
                {
                    "ecosystem": "wren",
                    "package": "libz",
                    "range": {"introduced": "1.0.0", "fixed": None},
                }
            ],
        },
    )
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # Restart durability: requires survive reload from SQLite
    app2, engine2 = create_app(db_path=db_path)
    try:
        rel_app = engine2.releases[("wren", "app")]
        r_obj = next(iter(rel_app.values()))
        assert [req.to_dict() for req in r_obj.requires] == reqs
    finally:
        engine2.storage.close()


# ---------------------------------------------------------------------------
# 2. Stage 3 Top-Level Packages & Exposure `via`
# ---------------------------------------------------------------------------


def test_exposure_via_graphs_and_cycles(env) -> None:
    client, _, _ = env

    # Create packages in wren:
    # top1 -> mid1 -> libz
    # top2 -> mid1, top2 -> libz (diamond + direct)
    # solo (top-level itself)
    # cyc1 <-> cyc2 (pure cycle -> via == [])
    # entry -> cyc3 <-> cyc4 (cycle fed by top-level -> via == ["entry"])
    # broken_client -> libz (with range [9.0.0, None) NOT holding for libz 1.0.0 — still requires!)
    rels = [
        ("wren", "libz", "1.0.0", []),
        ("wren", "mid1", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("wren", "top1", "1.0.0", [{"package": "mid1", "range": {"introduced": "1.0.0", "fixed": None}}]),
        (
            "wren",
            "top2",
            "1.0.0",
            [
                {"package": "mid1", "range": {"introduced": "1.0.0", "fixed": None}},
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
            ],
        ),
        ("wren", "solo", "1.0.0", [{"package": "not-installed", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "cyc1", "1.0.0", [{"package": "cyc2", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "cyc2", "1.0.0", [{"package": "cyc1", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "cyc3", "1.0.0", [{"package": "cyc4", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "cyc4", "1.0.0", [{"package": "cyc3", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "entry", "1.0.0", [{"package": "cyc3", "range": {"introduced": None, "fixed": None}}]),
        ("wren", "broken-client", "1.0.0", [{"package": "libz", "range": {"introduced": "9.0.0", "fixed": None}}]),
        # Same package name libz in crane (isolated ecosystem!)
        ("crane", "libz", "1.0", []),
    ]
    for i, (eco, pkg, ver, reqs) in enumerate(rels):
        st, _, _ = client.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key=f"rel-{i}",
            body={"ecosystem": eco, "package": pkg, "version": ver, "day": 1, "requires": reqs},
        )
        assert st == 201

    # Scan d1 with all of them
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="scan-1",
        body={
            "day": 2,
            "packages": [{"ecosystem": eco, "package": pkg, "version": ver} for eco, pkg, ver, _ in rels],
        },
    )
    assert st == 200

    # Publish advisories on wren libz, wren solo, wren cyc1, wren cyc4, crane libz
    for i, (aid, eco, pkg) in enumerate(
        [
            ("A-LIBZ", "wren", "libz"),
            ("A-SOLO", "wren", "solo"),
            ("A-CYC1", "wren", "cyc1"),
            ("A-CYC4", "wren", "cyc4"),
            ("A-CRANE", "crane", "libz"),
        ]
    ):
        st, _, _ = client.request(
            "POST",
            "/advisories",
            token="tok-feed",
            idem_key=f"adv-{i}",
            body={
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": [{"introduced": None, "fixed": None}],
                "severity": 70,
                "likelihood": 100,
                "day": 2,
            },
        )
        assert st == 201

    st, b, _ = client.request("GET", "/exposures?deployment_id=d1", token="tok-ops")
    assert st == 200
    by_aid = {e["advisory_id"]: e for e in b["exposures"]}
    assert by_aid["A-LIBZ"]["via"] == ["broken-client", "top1", "top2"]
    assert by_aid["A-SOLO"]["via"] == ["solo"]
    assert by_aid["A-CYC1"]["via"] == []
    assert by_aid["A-CYC4"]["via"] == ["entry"]
    assert by_aid["A-CRANE"]["via"] == ["libz"]


# ---------------------------------------------------------------------------
# 3. Stage 3 Plans: Worked Example & Dependency Edge Cases
# ---------------------------------------------------------------------------


def test_plan_stage3_spec_example(env) -> None:
    """Exact example from stage-3.md: libz, api, worker with 3 slots vs 2 slots."""
    client, _, _ = env

    # Use plain ecosystem so 3 packages take 3 slots (also works with wren since distinct packages take 3 slots!)
    rels = [
        ("wren", "libz", "1.0.0", []),
        ("wren", "libz", "1.1.0", []),
        ("wren", "libz", "2.0.0", []),
        ("wren", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
        ("wren", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
        ("wren", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
        ("wren", "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
    ]
    for i, (eco, pkg, ver, reqs) in enumerate(rels):
        st, _, _ = client.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key=f"ex-r-{i}",
            body={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
        )
        assert st == 201

    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="ex-scan",
        body={
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ],
        },
    )
    assert st == 200

    st, _, _ = client.request(
        "POST",
        "/advisories",
        token="tok-feed",
        idem_key="ex-adv",
        body={
            "advisory_id": "A-LIBZ",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 80,
            "likelihood": 200,
            "day": 0,
        },
    )
    assert st == 201

    # Day 0 (d1 in window [0, 3]) with 2 slots -> cannot fit 3-package co-upgrade!
    st, b, _ = client.request(
        "POST",
        "/plans",
        token="tok-ops",
        idem_key="plan-d0",
        body={"day": 0, "slots": 2},
    )
    assert st == 201
    assert b["plan"]["upgrades"] == []

    # Day 3 (d1 in window [0, 3]) with 3 slots -> must upgrade api 2.0.0, worker 2.0.0, libz 1.1.0 (NOT 2.0.0!)
    st, b, _ = client.request(
        "POST",
        "/plans",
        token="tok-ops",
        idem_key="plan-d3",
        body={"day": 3, "slots": 3},
    )
    assert st == 201
    ups = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in b["plan"]["upgrades"]}
    assert ups == {
        ("d1", "wren", "api"): "2.0.0",
        ("d1", "wren", "worker"): "2.0.0",
        ("d1", "wren", "libz"): "1.1.0",
    }


def test_plan_dependency_edge_cases(env) -> None:
    """Test non-running requirement, untouched broken req, and shared-slot multi-deployment co-upgrade."""
    client, _, _ = env

    rels = [
        # Missing dependency blocks release 2.0.0, must choose 1.5.0
        ("wren", "core", "1.0.0", []),
        ("wren", "core", "1.5.0", []),
        ("wren", "core", "2.0.0", [{"package": "missing-pkg", "range": {"introduced": None, "fixed": None}}]),
        # Untouched broken requirement (broken-a 1.0 requires broken-b >= 2.0 while broken-b is 1.0)
        ("wren", "broken-b", "1.0.0", []),
        ("wren", "broken-a", "1.0.0", [{"package": "broken-b", "range": {"introduced": "2.0.0", "fixed": None}}]),
        # Shared-slot co-upgrade across d1 and d2 in wren: both run libz 1.0 + app 1.0
        ("wren", "libz", "1.0.0", []),
        ("wren", "libz", "1.1.0", []),
        ("wren", "app", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
        ("wren", "app", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
    ]
    for i, (eco, pkg, ver, reqs) in enumerate(rels):
        st, _, _ = client.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key=f"de-r-{i}",
            body={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
        )
        assert st == 201

    # d1 runs core 1.0, broken-a 1.0, broken-b 1.0, libz 1.0, app 1.0
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="de-s1",
        body={
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": "core", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "broken-a", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "broken-b", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
            ],
        },
    )
    assert st == 200

    # d2 runs libz 1.0, app 1.0
    st, _, _ = client.request(
        "POST",
        "/deployments/d2/scans",
        token="tok-scan",
        idem_key="de-s2",
        body={
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
            ],
        },
    )
    assert st == 200

    # Advisories on core (<1.5.0) and libz (<1.1.0)
    st, _, _ = client.request(
        "POST",
        "/advisories",
        token="tok-feed",
        idem_key="de-a1",
        body={
            "advisory_id": "A-CORE",
            "ecosystem": "wren",
            "package": "core",
            "ranges": [{"introduced": None, "fixed": "1.5.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert st == 201
    st, _, _ = client.request(
        "POST",
        "/advisories",
        token="tok-feed",
        idem_key="de-a2",
        body={
            "advisory_id": "A-LIBZ",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 95,
            "likelihood": 500,
            "day": 0,
        },
    )
    assert st == 201

    # Day 0 with 3 slots:
    # 2 shared slots upgrade (libz 1.1.0, app 2.0.0) on BOTH d1 and d2!
    # 1 slot upgrades (core 1.5.0) on d1 (untouched broken-a->broken-b does NOT block, and core 2.0.0 is avoided!)
    st, b, _ = client.request(
        "POST",
        "/plans",
        token="tok-ops",
        idem_key="de-plan",
        body={"day": 0, "slots": 3},
    )
    assert st == 201
    ups = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in b["plan"]["upgrades"]}
    assert ups == {
        ("d1", "wren", "core"): "1.5.0",
        ("d1", "wren", "libz"): "1.1.0",
        ("d1", "wren", "app"): "2.0.0",
        ("d2", "wren", "libz"): "1.1.0",
        ("d2", "wren", "app"): "2.0.0",
    }


# ---------------------------------------------------------------------------
# 4. Stage 3 Reading the Past (`as_of`)
# ---------------------------------------------------------------------------


def test_as_of_deployments_exposures_summary(env) -> None:
    client, _, db_path = env

    # Day 0: initial state (no scans)
    # Day 2: release libz 1.0, 1.1, 1.2, api 1.0 (requires libz); scan d1 with libz 1.0
    for i, (pkg, ver, reqs) in enumerate(
        [
            ("libz", "1.0.0", []),
            ("libz", "1.1.0", []),
            ("libz", "1.2.0", []),
            ("api", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ]
    ):
        st, _, _ = client.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key=f"h-r-{i}",
            body={"ecosystem": "wren", "package": pkg, "version": ver, "day": 2, "requires": reqs},
        )
        assert st == 201

    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="h-s-d2",
        body={"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
    )
    assert st == 200

    # Day 3: publish advisory A1 (severity 90 -> fix_by = 3 + 7 = 10) covering libz < 1.2.0
    st, _, _ = client.request(
        "POST",
        "/advisories",
        token="tok-feed",
        idem_key="h-a1",
        body={
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            "severity": 90,
            "likelihood": 200,
            "day": 3,
        },
    )
    assert st == 201

    # Day 5: change d1 criticality 3 -> 5, windows [0, 3] -> [1, 4], then second change on SAME day 5 windows -> [2, 5]
    # Also scan d1 with libz 1.1.0 + api 1.0.0 (still vulnerable to A1! version & via change, fix_by stays 10!)
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/changes",
        token="tok-ops",
        idem_key="h-c1",
        body={"day": 5, "criticality": 5, "windows": [1, 4]},
    )
    assert st == 200
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/changes",
        token="tok-ops",
        idem_key="h-c2",
        body={"day": 5, "windows": [2, 5]},
    )
    assert st == 200
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="h-s-d5",
        body={
            "day": 5,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            ],
        },
    )
    assert st == 200

    # Day 8: flag A1 exploited
    st, _, _ = client.request(
        "POST",
        "/advisories/A1/exploited",
        token="tok-feed",
        idem_key="h-exp",
        body={"day": 8},
    )
    assert st == 200

    # Day 12: scan d1 to libz 1.2.0 (closes A1! A1 was overdue on day 11)
    # Also on day 12, d2 opens and closes A1 on the SAME day 12 -> should NOT appear at as_of=12!
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="h-s-d12",
        body={
            "day": 12,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.2.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            ],
        },
    )
    assert st == 200
    st, _, _ = client.request(
        "POST",
        "/deployments/d2/scans",
        token="tok-scan",
        idem_key="h-s-d2-open",
        body={"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
    )
    assert st == 200
    st, _, _ = client.request(
        "POST",
        "/deployments/d2/scans",
        token="tok-scan",
        idem_key="h-s-d2-close",
        body={"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]},
    )
    assert st == 200

    # Day 15: d1 downgrades to libz 1.0.0 (reopens A1 with opened_day=15, fix_by=22)
    st, _, _ = client.request(
        "POST",
        "/deployments/d1/scans",
        token="tok-scan",
        idem_key="h-s-d15",
        body={"day": 15, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
    )
    assert st == 200

    # --- Verify GET /deployments/d1?as_of=... ---
    st, b, _ = client.request("GET", "/deployments/d1?as_of=0", token="tok-ops")
    assert st == 200
    assert b["deployment"] == {
        "deployment_id": "d1",
        "team_id": "t1",
        "criticality": 3,
        "windows": [0, 3],
        "packages": [],
        "last_scan_day": None,
    }

    st, b, _ = client.request("GET", "/deployments/d1?as_of=4", token="tok-t1")
    assert st == 200
    assert b["deployment"]["criticality"] == 3
    assert b["deployment"]["windows"] == [0, 3]
    assert b["deployment"]["last_scan_day"] == 2
    assert b["deployment"]["packages"] == [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]

    st, b, _ = client.request("GET", "/deployments/d1?as_of=5", token="tok-ops")
    assert st == 200
    assert b["deployment"]["criticality"] == 5
    assert b["deployment"]["windows"] == [2, 5]
    assert b["deployment"]["last_scan_day"] == 5
    assert len(b["deployment"]["packages"]) == 2

    # Path ID check (404) precedes as_of validation (422) per §4
    st, b, _ = client.request("GET", "/deployments/d2?as_of=999", token="tok-t1")
    assert st == 404 and b["error"]["code"] == "not_found"
    st, b, _ = client.request("GET", "/deployments/unknown?as_of=abc", token="tok-ops")
    assert st == 404 and b["error"]["code"] == "not_found"

    # Invalid as_of -> 422
    for bad_q in ("as_of=-1", "as_of=16", "as_of=abc", "as_of=", "as_of=1&as_of=2", "foo=1"):
        st, b, _ = client.request("GET", f"/deployments/d1?{bad_q}", token="tok-ops")
        assert st == 422 and b["error"]["code"] == "validation_failed", bad_q
        st, b, _ = client.request("GET", f"/summary?{bad_q}", token="tok-ops")
        assert st == 422 and b["error"]["code"] == "validation_failed", bad_q
        st, b, _ = client.request("GET", f"/exposures?{bad_q}", token="tok-ops")
        assert st == 422 and b["error"]["code"] == "validation_failed", bad_q

    # --- Verify GET /exposures?as_of=... and GET /summary?as_of=... across timeline ---
    # Day 2: no advisories yet
    st, ex, _ = client.request("GET", "/exposures?as_of=2", token="tok-ops")
    assert st == 200 and ex["exposures"] == []
    st, sm, _ = client.request("GET", "/summary?as_of=2", token="tok-ops")
    assert st == 200 and sm == {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

    # Day 4: A1 open on d1, version 1.0.0, via ["libz"], crit=3, sev=90, not exploited, not overdue -> risk=270
    st, ex, _ = client.request("GET", "/exposures?as_of=4", token="tok-ops")
    assert st == 200 and len(ex["exposures"]) == 1
    assert ex["exposures"][0] == {
        "deployment_id": "d1",
        "advisory_id": "A1",
        "ecosystem": "wren",
        "package": "libz",
        "version": "1.0.0",
        "via": ["libz"],
        "opened_day": 3,
        "fix_by": 10,
        "exploited": False,
        "overdue": False,
    }
    st, sm, _ = client.request("GET", "/summary?as_of=4", token="tok-ops")
    assert st == 200 and sm == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270}

    # Day 5: crit=5, version 1.1.0, via ["api"], not exploited, not overdue -> risk=450
    st, ex, _ = client.request("GET", "/exposures?as_of=5", token="tok-ops")
    assert ex["exposures"][0]["version"] == "1.1.0"
    assert ex["exposures"][0]["via"] == ["api"]
    assert ex["exposures"][0]["opened_day"] == 3
    assert ex["exposures"][0]["fix_by"] == 10
    assert ex["exposures"][0]["exploited"] is False
    st, sm, _ = client.request("GET", "/summary?as_of=5", token="tok-ops")
    assert sm == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450}

    # Day 8: exploited=True, overdue=False -> risk = 5 * 90 * 10 = 4500
    st, ex, _ = client.request("GET", "/exposures?as_of=8", token="tok-ops")
    assert ex["exposures"][0]["exploited"] is True and ex["exposures"][0]["overdue"] is False
    st, sm, _ = client.request("GET", "/summary?as_of=8", token="tok-ops")
    assert sm == {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500}

    # Day 11: exploited=True, overdue=True (11 > 10) -> risk = 5 * 90 * 10 * 5 = 22500
    st, ex, _ = client.request("GET", "/exposures?as_of=11", token="tok-ops")
    assert ex["exposures"][0]["exploited"] is True and ex["exposures"][0]["overdue"] is True
    st, sm, _ = client.request("GET", "/summary?as_of=11", token="tok-ops")
    assert sm == {"day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}

    # Day 12: closed on d1 AND opened+closed same day on d2 -> 0 open exposures!
    st, ex, _ = client.request("GET", "/exposures?as_of=12", token="tok-ops")
    assert ex["exposures"] == []
    st, sm, _ = client.request("GET", "/summary?as_of=12", token="tok-ops")
    assert sm == {"day": 12, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

    # Day 15: reopened on d1 (opened_day=15, fix_by=22, exploited=True, overdue=False, via=["libz"]) -> risk=4500
    st, ex, _ = client.request("GET", "/exposures?as_of=15", token="tok-ops")
    assert ex["exposures"][0]["opened_day"] == 15
    assert ex["exposures"][0]["fix_by"] == 22
    assert ex["exposures"][0]["via"] == ["libz"]
    assert ex["exposures"][0]["exploited"] is True
    assert ex["exposures"][0]["overdue"] is False
    st, sm, _ = client.request("GET", "/summary?as_of=15", token="tok-ops")
    assert sm == {"day": 15, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500}

    # Restart SQLite and re-verify as_of=4, as_of=11, as_of=12, as_of=15!
    app2, engine2 = create_app(db_path=db_path)
    try:
        c2 = ASGIClient(app2)
        st, sm11, _ = c2.request("GET", "/summary?as_of=11", token="tok-ops")
        assert st == 200 and sm11 == {"day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}
        st, dep4, _ = c2.request("GET", "/deployments/d1?as_of=4", token="tok-ops")
        assert st == 200 and dep4["deployment"]["criticality"] == 3 and dep4["deployment"]["last_scan_day"] == 2
    finally:
        engine2.storage.close()


# ---------------------------------------------------------------------------
# 5. Stage 3 Export / Import & Stage-2 / Stage-1 Upgrade Compatibility
# ---------------------------------------------------------------------------


def _load_stage_create_app(stage_dir: Path, pkg_alias: str):
    """Dynamically load another stage's app package under an isolated module prefix."""
    spec = importlib.util.spec_from_file_location(
        pkg_alias,
        stage_dir / "app" / "__init__.py",
        submodule_search_locations=[str(stage_dir / "app")],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_alias] = mod
    spec.loader.exec_module(mod)
    asgi_mod = importlib.import_module(f"{pkg_alias}.asgi")
    return asgi_mod.create_app


def test_stage2_to_stage3_upgrade_and_as_of_floor(tmp_path: Path) -> None:
    s2_create_app = _load_stage_create_app(STAGE2_DIR, "_stage2_app_for_test")
    s2_app, s2_engine = s2_create_app(db_path=str(tmp_path / "s2.db"))
    s2 = ASGIClient(s2_app)

    try:
        st, _, _ = s2.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scan",
                "ops_token": "tok-ops",
            },
        )
        assert st == 204

        st, s2_rel_resp, _ = s2.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="s2-rel-1",
            body={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 5},
        )
        assert st == 201 and "requires" not in s2_rel_resp["release"]

        st, _, _ = s2.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scan",
            idem_key="s2-scan-1",
            body={"day": 6, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
        )
        assert st == 200

        st, _, _ = s2.request(
            "POST",
            "/advisories",
            token="tok-feed",
            idem_key="s2-adv-1",
            body={
                "advisory_id": "A-S2",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "2.0"}],
                "severity": 75,
                "likelihood": 100,
                "day": 10,
            },
        )
        assert st == 201

        st, export_doc, _ = s2.request("GET", "/_test/export")
        assert st == 200 and export_doc["format"] == "exposure-stage2-export-v1"
    finally:
        s2_engine.storage.close()

    # Import into Stage 3
    s3_app, s3_engine = create_app(db_path=str(tmp_path / "s3.db"))
    s3 = ASGIClient(s3_app)
    try:
        st, _, _ = s3.request("POST", "/_test/import", body=export_doc)
        assert st == 204

        # Replay pre-export Stage-2 release -> MUST repeat verbatim (no "requires" key!)
        st, replay_resp, _ = s3.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="s2-rel-1",
            body={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 5},
        )
        assert st == 201 and replay_resp == s2_rel_resp

        # as_of < 10 -> 422!
        for path in ("/summary?as_of=9", "/exposures?as_of=9", "/deployments/d1?as_of=9", "/summary?as_of=0"):
            st, b, _ = s3.request("GET", path, token="tok-ops")
            assert st == 422 and b["error"]["code"] == "validation_failed", path

        # as_of == 10 -> 200, with via=["libz"] and last_scan_day=6!
        st, ex10, _ = s3.request("GET", "/exposures?as_of=10", token="tok-ops")
        assert st == 200 and len(ex10["exposures"]) == 1
        assert ex10["exposures"][0]["via"] == ["libz"]
        assert ex10["exposures"][0]["ecosystem"] == "heron"

        st, dep10, _ = s3.request("GET", "/deployments/d1?as_of=10", token="tok-ops")
        assert st == 200 and dep10["deployment"]["last_scan_day"] == 6

        # Continue quarter on day 12: release heron libz 2.0 + change criticality + scan
        st, _, _ = s3.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="s3-rel-2",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 12},
        )
        assert st == 201
        st, _, _ = s3.request(
            "POST",
            "/deployments/d1/changes",
            token="tok-ops",
            idem_key="s3-chg-1",
            body={"day": 12, "criticality": 1},
        )
        assert st == 200
        st, _, _ = s3.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scan",
            idem_key="s3-scan-2",
            body={"day": 12, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]},
        )
        assert st == 200

        # Check as_of=10 vs as_of=12!
        st, sm10, _ = s3.request("GET", "/summary?as_of=10", token="tok-ops")
        assert st == 200 and sm10 == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 300}
        st, sm12, _ = s3.request("GET", "/summary?as_of=12", token="tok-ops")
        assert st == 200 and sm12 == {"day": 12, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

        # Export from Stage 3 and import into a second Stage 3 instance -> min_as_of=10 & history preserved!
        st, s3_export, _ = s3.request("GET", "/_test/export")
        assert st == 200 and s3_export["format"] == "exposure-stage3-export-v1"
    finally:
        s3_engine.storage.close()

    s3b_app, s3b_engine = create_app(db_path=str(tmp_path / "s3b.db"))
    s3b = ASGIClient(s3b_app)
    try:
        st, _, _ = s3b.request("POST", "/_test/import", body=s3_export)
        assert st == 204
        st, _, _ = s3b.request("GET", "/summary?as_of=9", token="tok-ops")
        assert st == 422
        st, sm10, _ = s3b.request("GET", "/summary?as_of=10", token="tok-ops")
        assert st == 200 and sm10["risk"] == 300
        st, sm12, _ = s3b.request("GET", "/summary?as_of=12", token="tok-ops")
        assert st == 200 and sm12["risk"] == 0
    finally:
        s3b_engine.storage.close()


def test_stage1_to_stage3_upgrade(tmp_path: Path) -> None:
    s1_create_app = _load_stage_create_app(STAGE1_DIR, "_stage1_app_for_test")
    s1_app, s1_engine = s1_create_app(db_path=str(tmp_path / "s1.db"))
    s1 = ASGIClient(s1_app)

    try:
        st, _, _ = s1.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0]}],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scan",
                "ops_token": "tok-ops",
            },
        )
        assert st == 204
        st, s1_rel_resp, _ = s1.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="s1-rel-1",
            body={"package": "libz", "version": "1.0.0", "day": 3},
        )
        assert st == 201
        st, _, _ = s1.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scan",
            idem_key="s1-scan-1",
            body={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        assert st == 200
        st, s1_export, _ = s1.request("GET", "/_test/export")
        assert st == 200 and s1_export["format"] == "exposure-stage1-export-v1"
    finally:
        s1_engine.storage.close()

    s3_app, s3_engine = create_app(db_path=str(tmp_path / "s3_from_s1.db"))
    s3 = ASGIClient(s3_app)
    try:
        st, _, _ = s3.request("POST", "/_test/import", body=s1_export)
        assert st == 204
        st, replay, _ = s3.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="s1-rel-1",
            body={"package": "libz", "version": "1.0.0", "day": 3},
        )
        assert st == 201 and replay == s1_rel_resp
        st, _, _ = s3.request("GET", "/summary?as_of=3", token="tok-ops")
        assert st == 422
        st, dep4, _ = s3.request("GET", "/deployments/d1?as_of=4", token="tok-ops")
        assert st == 200 and dep4["deployment"]["packages"] == [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}
        ]
    finally:
        s3_engine.storage.close()


def test_dashboard_preserved(env) -> None:
    client, _, _ = env
    st, html, ctype = client.request("GET", "/dashboard")
    assert st == 200
    assert "text/html" in ctype
    for tid in (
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
    ):
        assert f'data-testid="{tid}"' in html
    assert "http://" not in html and "https://" not in html


def test_check_order_and_as_of_after_limit_and_after(env) -> None:
    client, _, _ = env

    # Missing token -> 401 before anything
    st, b, _ = client.request("GET", "/exposures?limit=0&as_of=999")
    assert st == 401 and b["error"]["code"] == "unauthenticated"

    # Wrong role -> 403 before query/body validation
    st, b, _ = client.request("GET", "/summary?as_of=999", token="tok-t1")
    assert st == 403 and b["error"]["code"] == "forbidden"

    # On /exposures, limit and after are validated before as_of (all 422), and all before deployment_id (404)
    st, b, _ = client.request("GET", "/exposures?limit=0&as_of=999&deployment_id=unknown", token="tok-ops")
    assert st == 422 and b["error"]["code"] == "validation_failed"
    assert "limit" in b["error"]["message"]

    st, b, _ = client.request("GET", "/exposures?after=bad&as_of=999&deployment_id=unknown", token="tok-ops")
    assert st == 422 and b["error"]["code"] == "validation_failed"
    assert "after" in b["error"]["message"]

    st, b, _ = client.request("GET", "/exposures?as_of=999&deployment_id=unknown", token="tok-ops")
    assert st == 422 and b["error"]["code"] == "validation_failed"
    assert "as_of" in b["error"]["message"]

    # Valid params, unknown deployment_id -> 404
    st, b, _ = client.request("GET", "/exposures?as_of=0&deployment_id=unknown", token="tok-ops")
    assert st == 404 and b["error"]["code"] == "not_found"


def test_same_day_close_and_reopen_as_of(env) -> None:
    """Exposure opened day 2, closed AND reopened on day 6 -> as_of=5 sees old fix_by, as_of=6 sees new fix_by."""
    client, _, _ = env
    for idx, ver in enumerate(("1.0.0", "2.0.0")):
        assert client.request(
            "POST", "/releases", token="tok-feed", idem_key=f"sr-{idx}",
            body={"package": "libz", "version": ver, "day": 1},
        )[0] == 201
    assert client.request(
        "POST", "/advisories", token="tok-feed", idem_key="sa-1",
        body={
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
            "severity": 95, "likelihood": 100, "day": 1,
        },
    )[0] == 201
    assert client.request(
        "POST", "/deployments/d1/scans", token="tok-scan", idem_key="ss-2",
        body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
    )[0] == 200
    # Day 6: close then reopen on SAME day 6
    assert client.request(
        "POST", "/deployments/d1/scans", token="tok-scan", idem_key="ss-6a",
        body={"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]},
    )[0] == 200
    assert client.request(
        "POST", "/deployments/d1/scans", token="tok-scan", idem_key="ss-6b",
        body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
    )[0] == 200
    # Advance highest_day to 10 so as_of=6 uses historical branch too
    assert client.request(
        "POST", "/releases", token="tok-feed", idem_key="sr-10",
        body={"package": "other", "version": "1.0.0", "day": 10},
    )[0] == 201

    st, ex5, _ = client.request("GET", "/exposures?as_of=5", token="tok-ops")
    assert st == 200 and len(ex5["exposures"]) == 1
    assert ex5["exposures"][0]["opened_day"] == 2
    assert ex5["exposures"][0]["fix_by"] == 9  # 2 + 7

    st, ex6, _ = client.request("GET", "/exposures?as_of=6", token="tok-ops")
    assert st == 200 and len(ex6["exposures"]) == 1
    assert ex6["exposures"][0]["opened_day"] == 6
    assert ex6["exposures"][0]["fix_by"] == 13  # 6 + 7

    st, ex10, _ = client.request("GET", "/exposures?as_of=10", token="tok-ops")
    assert st == 200 and len(ex10["exposures"]) == 1
    assert ex10["exposures"][0]["opened_day"] == 6
    assert ex10["exposures"][0]["overdue"] is False


def test_tampered_import_rejected_without_state_change(env) -> None:
    client, _, _ = env
    assert client.request(
        "POST", "/releases", token="tok-feed", idem_key="ti-r1",
        body={"package": "libz", "version": "1.0.0", "day": 4},
    )[0] == 201

    st, doc, _ = client.request("GET", "/_test/export")
    assert st == 200
    doc["data"]["highest_day"] = 99  # tamper without updating checksum
    st, b, _ = client.request("POST", "/_test/import", body=doc)
    assert st == 422 and b["error"]["code"] == "validation_failed"

    # State unchanged
    st, sm, _ = client.request("GET", "/summary", token="tok-ops")
    assert st == 200 and sm["day"] == 4


def test_token_rotation_keeps_idempotency_keys(env) -> None:
    client, _, _ = env
    st, r1, _ = client.request(
        "POST", "/releases", token="tok-feed", idem_key="rot-k1",
        body={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert st == 201

    st, _, _ = client.request(
        "POST", "/tokens", token="tok-ops", idem_key="rot-t1",
        body={"role": "feed", "token": "tok-feed-v2", "day": 2},
    )
    assert st == 200

    # Old token rejected
    assert client.request(
        "POST", "/releases", token="tok-feed", idem_key="rot-k2",
        body={"package": "libz", "version": "2.0.0", "day": 2},
    )[0] == 401

    # New token replays old idempotency key even though day=1 < highest_day=2
    st, r1_rep, _ = client.request(
        "POST", "/releases", token="tok-feed-v2", idem_key="rot-k1",
        body={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert st == 201 and r1_rep == r1


@pytest.mark.parametrize("eco", ["plain", "wren", "heron", "crane"])
def test_plan_requirement_on_unrun_package_all_ecosystems(tmp_path: Path, eco: str) -> None:
    """Upgrading to a release that requires a package not run by the deployment is forbidden (Rule 3) and must never hang."""
    app, engine = create_app(db_path=str(tmp_path / f"unrun_{eco}.db"))
    try:
        client = ASGIClient(app)
        st, _, _ = client.request(
            "POST", "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scan",
                "ops_token": "tok-ops",
            },
        )
        assert st == 204

        eco_field = {} if eco == "plain" else {"ecosystem": eco}
        for i, (pkg, ver, reqs) in enumerate([
            ("libz", "1.0.0", []),
            ("libz", "2.0.0", []),
            ("app", "1.0.0", []),
            ("app", "2.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ]):
            st, b, _ = client.request(
                "POST", "/releases", token="tok-feed", idem_key=f"r-{eco}-{i}",
                body={"package": pkg, "version": ver, "day": 0, "requires": reqs, **eco_field},
            )
            assert st == 201, b

        st, b, _ = client.request(
            "POST", "/advisories", token="tok-feed", idem_key=f"a-{eco}",
            body={
                "advisory_id": "A1", "package": "app",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": 90, "likelihood": 100, "day": 0, **eco_field,
            },
        )
        assert st == 201, b

        st, b, _ = client.request(
            "POST", "/deployments/d1/scans", token="tok-scan", idem_key=f"s-{eco}",
            body={"day": 1, "packages": [{"package": "app", "version": "1.0.0", **eco_field}]},
        )
        assert st == 200, b

        for day_i, slots in [(2, 0), (3, 1), (4, 5)]:
            st, b, _ = client.request(
                "POST", "/plans", token="tok-ops", idem_key=f"p-{eco}-{day_i}",
                body={"day": day_i, "slots": slots},
            )
            assert st == 201, b
            assert b["plan"]["upgrades"] == []
    finally:
        engine.storage.close()


def test_plan_randomized_partial_subset_rule3_rule4_invariants() -> None:
    """Randomized partial-package-run scenarios with yanks, freezes, windows, and mixed ecosystems satisfy Rules 3 & 4."""
    import random
    from app.models import Caller

    def vt(s: str) -> tuple[int, ...]:
        return tuple(int(x) for x in s.split("."))

    def inr(v: tuple[int, ...], rg: dict[str, Any]) -> bool:
        lo, hi = rg["introduced"], rg["fixed"]
        return (lo is None or v >= vt(lo)) and (hi is None or v < vt(hi))

    def closure_ok(releases_map, run_map, ups_map) -> bool:
        post = dict(run_map)
        post.update(ups_map)
        for k in ups_map:
            r = next(x for x in releases_map[k] if x[1] == post[k])
            for req in r[2]:
                tgt = (k[0], req["package"])
                if tgt not in post or not inr(vt(post[tgt]), req["range"]):
                    return False
        for q, vq in post.items():
            r = next(x for x in releases_map[q] if x[1] == vq)
            for req in r[2]:
                tgt = (q[0], req["package"])
                if tgt in ups_map and (tgt not in post or not inr(vt(post[tgt]), req["range"])):
                    return False
        return True

    feed_c = Caller("feed", "feed", None)
    scan_c = Caller("scanner", "scanner", None)
    ops_c = Caller("ops", "ops", None)
    _, engine = create_app(db_path=":memory:")
    try:
        for seed in range(160):
            rnd = random.Random(seed)
            ecos = [None, "wren"] if seed % 2 == 0 else [None, "wren", "heron", "crane"]
            pkgs = [(rnd.choice(ecos), f"p{i}") for i in range(6)]
            deps = [
                {
                    "deployment_id": f"d{i}",
                    "team_id": "t1",
                    "criticality": rnd.randint(1, 5),
                    "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7))),
                }
                for i in range(4)
            ]
            st, _ = engine.handle_reset(json.dumps({
                "feed_token": "ft", "scanner_token": "st", "ops_token": "ot",
                "teams": [{"team_id": "t1", "token": "tt1"}], "deployments": deps,
            }).encode())
            assert st == 204
            kc = 0

            def nk() -> str:
                nonlocal kc
                kc += 1
                return f"k{seed}-{kc}"

            releases_map: dict[tuple[str, str], list[list[Any]]] = {}
            for e, p in pkgs:
                vs = sorted(rnd.sample([(a, b, 0) for a in range(1, 4) for b in range(0, 3)], rnd.randint(2, 5)))
                releases_map[(e or "plain", p)] = [[v, ".".join(map(str, v)), []] for v in vs]
            for (e, p), lst in releases_map.items():
                for r in lst:
                    cand = [(e2 or "plain", p2) for (e2, p2) in pkgs if (e2 or "plain") == e and p2 != p]
                    rq = []
                    if cand and rnd.random() < 0.6:
                        for _, p2 in rnd.sample(cand, min(len(cand), rnd.randint(1, 2))):
                            allv = [x[0] for x in releases_map.get((e, p2), [])] or [(1, 0, 0)]
                            lo = rnd.choice([None] + allv)
                            hi = rnd.choice([None] + allv)
                            if lo and hi and not lo < hi:
                                lo, hi = (None, hi) if rnd.random() < 0.5 else (lo, None)
                            rq.append({
                                "package": p2,
                                "range": {
                                    "introduced": ".".join(map(str, lo)) if lo else None,
                                    "fixed": ".".join(map(str, hi)) if hi else None,
                                },
                            })
                    r[2] = rq
            for (e, p), lst in releases_map.items():
                for _, ver_s, rq in lst:
                    body = {"package": p, "version": ver_s, "day": 0, "requires": rq}
                    if e != "plain":
                        body["ecosystem"] = e
                    assert engine.handle_post_releases(feed_c, "/releases", nk(), body)[0] == 201
            for i in range(rnd.randint(2, 6)):
                e, p = rnd.choice(list(releases_map))
                allv = [x[0] for x in releases_map[(e, p)]]
                rs = []
                for _ in range(rnd.randint(1, 2)):
                    lo = rnd.choice([None] + allv)
                    hi = rnd.choice([None] + allv)
                    if lo and hi and not lo < hi:
                        lo, hi = None, hi
                    rs.append({
                        "introduced": ".".join(map(str, lo)) if lo else None,
                        "fixed": ".".join(map(str, hi)) if hi else None,
                    })
                sev = rnd.choice([10, 50, 75, 95])
                body = {"advisory_id": f"A{i}", "package": p, "ranges": rs, "severity": sev, "likelihood": 100, "day": 0}
                if e != "plain":
                    body["ecosystem"] = e
                assert engine.handle_post_advisories(feed_c, "/advisories", nk(), body)[0] == 201
            run_by_dep = {}
            for d in deps:
                mine = rnd.sample(list(releases_map), rnd.randint(2, min(5, len(releases_map))))
                run_by_dep[d["deployment_id"]] = {k: rnd.choice(releases_map[k])[1] for k in mine}
                pkgs_b = [
                    ({"package": k[1], "version": v} | ({"ecosystem": k[0]} if k[0] != "plain" else {}))
                    for k, v in run_by_dep[d["deployment_id"]].items()
                ]
                assert engine.handle_post_scan(
                    scan_c, d["deployment_id"], f"/deployments/{d['deployment_id']}/scans", nk(),
                    {"day": 1, "packages": pkgs_b},
                )[0] == 200
            yanked = set()
            for k in releases_map:
                if rnd.random() < 0.15:
                    v = rnd.choice(releases_map[k])[1]
                    body = {"package": k[1], "version": v, "day": 1} | ({"ecosystem": k[0]} if k[0] != "plain" else {})
                    if engine.handle_post_yanks(feed_c, "/yanks", nk(), body)[0] == 200:
                        yanked.add((k, v))
            pd = 2 + rnd.randint(0, 6)
            for d in deps:
                if rnd.random() < 0.25:
                    assert engine.handle_post_freezes(
                        ops_c, "/freezes", nk(),
                        {"deployment_id": d["deployment_id"], "from": pd, "until": pd, "day": 1},
                    )[0] == 201
            slots = rnd.randint(1, 6)
            st, resp_raw = engine.handle_post_plans(ops_c, "/plans", nk(), {"day": pd, "slots": slots})
            assert st == 201
            resp = json.loads(resp_raw)
            ups_by_dep: dict[str, dict[tuple[str, str], str]] = {}
            slotkeys = set()
            for u in resp["plan"]["upgrades"]:
                e = u["ecosystem"]
                k = (e, u["package"])
                d = u["deployment_id"]
                assert k in run_by_dep[d]
                assert (k, u["version"]) not in yanked
                assert vt(u["version"]) > vt(run_by_dep[d][k])
                assert k not in ups_by_dep.setdefault(d, {})
                ups_by_dep[d][k] = u["version"]
                slotkeys.add((e, u["package"], u["version"]) if e != "plain" else (d, k, u["version"]))
            assert len(slotkeys) <= slots
            for d, uu in ups_by_dep.items():
                assert closure_ok(releases_map, run_by_dep[d], uu), f"seed={seed} dep={d} uu={uu}"
    finally:
        engine.storage.close()


def test_exposures_pagination_and_read_cache_invalidation(env) -> None:
    """Verify paginated GET /exposures & GET /summary (current and as_of) stay exact across mutations."""
    client, _, _ = env
    for i, (eco, pkg) in enumerate([("plain", "p1"), ("wren", "p2"), ("heron", "p3")]):
        ef = {} if eco == "plain" else {"ecosystem": eco}
        assert client.request(
            "POST", "/releases", token="tok-feed", idem_key=f"ci-r{i}a",
            body={"package": pkg, "version": "1.0.0", "day": 0, **ef},
        )[0] == 201
        assert client.request(
            "POST", "/releases", token="tok-feed", idem_key=f"ci-r{i}b",
            body={"package": pkg, "version": "2.0.0", "day": 0, **ef},
        )[0] == 201
        assert client.request(
            "POST", "/advisories", token="tok-feed", idem_key=f"ci-a{i}",
            body={
                "advisory_id": f"A{i}", "package": pkg,
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": 80, "likelihood": 100, "day": 0, **ef,
            },
        )[0] == 201

    pkgs = [
        {"package": "p1", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "p2", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "p3", "version": "1.0.0"},
    ]
    assert client.request("POST", "/deployments/d1/scans", token="tok-scan", idem_key="ci-s1", body={"day": 1, "packages": pkgs})[0] == 200
    assert client.request("POST", "/deployments/d2/scans", token="tok-scan", idem_key="ci-s2", body={"day": 1, "packages": pkgs})[0] == 200

    # Paginate all 6 exposures with limit=2 (populates read caches)
    seen = []
    after = None
    while True:
        qs = "limit=2" + (f"&after={after}" if after else "")
        st, body, _ = client.request("GET", f"/exposures?{qs}", token="tok-ops")
        assert st == 200
        for e in body["exposures"]:
            seen.append((e["deployment_id"], e["advisory_id"]))
        if not body["has_more"]:
            break
        last = body["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    assert seen == [("d1", "A0"), ("d1", "A1"), ("d1", "A2"), ("d2", "A0"), ("d2", "A1"), ("d2", "A2")]

    # Warm summary cache on day 1
    st, sm1, _ = client.request("GET", "/summary", token="tok-ops")
    assert st == 200 and sm1["open_exposures"] == 6

    # Mutate on day 2: close A0 on d1, exploit A1
    assert client.request(
        "POST", "/deployments/d1/scans", token="tok-scan", idem_key="ci-s3",
        body={
            "day": 2,
            "packages": [
                {"package": "p1", "version": "2.0.0"},
                {"ecosystem": "wren", "package": "p2", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "p3", "version": "1.0.0"},
            ],
        },
    )[0] == 200
    assert client.request("POST", "/advisories/A1/exploited", token="tok-feed", idem_key="ci-e1", body={"day": 2})[0] == 200

    # Current reads must reflect mutations immediately (no stale cache)
    st, sm2, _ = client.request("GET", "/summary", token="tok-ops")
    assert st == 200 and sm2["open_exposures"] == 5 and sm2["exploited_open"] == 2
    st, ex_cur, _ = client.request("GET", "/exposures?limit=2&after=d1/A0", token="tok-ops")
    assert st == 200 and [(e["deployment_id"], e["advisory_id"]) for e in ex_cur["exposures"]] == [("d1", "A1"), ("d1", "A2")]
    assert ex_cur["has_more"] is True

    # Historical as_of=1 pagination must still return all 6 exposures unexploited
    st, ex_asof, _ = client.request("GET", "/exposures?as_of=1&limit=2&after=d1/A1", token="tok-ops")
    assert st == 200 and [(e["deployment_id"], e["advisory_id"]) for e in ex_asof["exposures"]] == [("d1", "A2"), ("d2", "A0")]
    assert ex_asof["has_more"] is True and all(not e["exploited"] for e in ex_asof["exposures"])
    st, sm_asof, _ = client.request("GET", "/summary?as_of=1", token="tok-ops")
    assert st == 200 and sm_asof == sm1
