# Exposure — Stage 4

HTTP backend and browser operations dashboard tracking multi-ecosystem deployment package inventories (`plain`, `wren`, `heron`, `crane`), release dependency requirements (`requires`), top-level reachability (`via`), advisory amendments and withdrawals, late exploit flags (`since`), moment-based exposure intervals, late scans (up to 14 days behind), point-in-time (`as_of`) and knowledge-time (`known`) historical queries, accepted risk (`POST /acceptances`), yanked releases, deployment freezes, dependency-aware and failure-resilient daily patch plans, and Stage-1/Stage-2/Stage-3/Stage-4 state migration.

## Build and Run

From this `stage-4/` directory:

```bash
docker build -t exposure-stage4 .
docker run -d --name exposure-stage4 -e PORT=8080 -p 8080:8080 exposure-stage4
```

To run with outbound networking disabled (matches the evaluation runtime):

```bash
docker run -d --name exposure-stage4 --network none -e PORT=8080 exposure-stage4
```

Or bind only to localhost:

```bash
docker run -d --name exposure-stage4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage4
```

Check readiness and open the operations dashboard:

```bash
curl -f http://127.0.0.1:8080/health
# Browser dashboard (self-contained, no external hosts):
# http://127.0.0.1:8080/dashboard
```

## Configuration & Durability

- `PORT` (default `8080`): TCP port the HTTP service listens on (`0.0.0.0:$PORT`).
- `DATA_DIR` (default `/data`, declared as a Docker `VOLUME`): directory holding the SQLite database (`exposure.db`).
- SQLite runs with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, committing every event, advisory revision, scan, acceptance, config change, plan, and idempotency record atomically before any HTTP response is sent. State survives abrupt container termination (`kill -9`) and restart.
- No outbound network access is used at runtime; `/dashboard` is completely self-contained HTML/CSS/JS with zero external hosts.

## Stage 4 Capabilities & Upgrade Support

- **Advisory Amendments & Withdrawals (`POST /advisories/{id}/amendments`, `POST /advisories/{id}/withdrawal`)**: feed updates `ranges` and/or `severity` or withdraws an advisory; advisory records always carry `amended_day` and `withdrawn_day`; amending, withdrawing, or flagging a withdrawn advisory returns `409 withdrawn`; `fix_by` follows the advisory's severity on the day read.
- **Late Exploit Flags (`POST /advisories/{id}/exploited`)**: accepts optional `since` (`0 <= since <= day`; `< published_day` returns `409 before_publication`), updating `exploited_day` retroactively while preserving `known`-time views.
- **Moment-Based Exposures & Late Scans (`POST /deployments/{id}/scans`)**: scans may lag up to 14 days behind `highest_day` (older returns `409 stale_time`); late scans rewrite deployment software only until any later scan and replay moment-ordered exposure intervals; `last_scan_day` is the highest scan day.
- **Reading What Was Known (`GET /exposures`, `GET /summary`)**: accepts `known` alongside `as_of` (`as_of <= known <= highest_day`), returning `as_of` as known before the first accepted request with `day > known`.
- **Accepted Risk (`POST /acceptances`)**: teams (for own deployments) and ops accept an open exposure until a day (`>= day`); exposure records include `accepted_until`; accepted exposures are not `overdue`, weigh `0` in `risk`, and are excluded from Rule 4 on the plan's day.
- **Resilient Coordinated Planning (`POST /plans`)**: skips withdrawn advisories and accepted exposures, enforces Rules 3 & 4 with multi-package co-upgrades and shared-slot bundling, and adapts priority to recent failed upgrades, team interruptions, and late scans.
- **Upgrades (`POST /_test/import`)**: accepts Stage-4 (`exposure-stage4-export-v1`), Stage-3 (`exposure-stage3-export-v1`), Stage-2 (`exposure-stage2-export-v1`), and Stage-1 (`exposure-stage1-export-v1`) exports, preserving pre-export idempotency responses verbatim and enforcing the imported `highest_day` floor for late scans and `known` queries.

## Running Tests

```bash
pytest -v tests/test_versions.py tests/test_api.py
python tests/test_planner.py
python tests/test_docker.py
```
