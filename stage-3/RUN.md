# Exposure — Stage 3

HTTP backend and browser operations dashboard tracking multi-ecosystem deployment package inventories (`plain`, `wren`, `heron`, `crane`), release dependency requirements (`requires`), top-level reachability (`via`), historical point-in-time queries (`as_of`), yanked releases, deployment freezes, security advisories, open exposures, risk summaries, dependency-aware coordinated daily patch plans, and Stage-1/Stage-2/Stage-3 state migration.

## Build and Run

From this `stage-3/` directory:

```bash
docker build -t exposure-stage3 .
docker run -d --name exposure-stage3 -e PORT=8080 -p 8080:8080 exposure-stage3
```

To run with outbound networking disabled (matches the evaluation runtime):

```bash
docker run -d --name exposure-stage3 --network none -e PORT=8080 exposure-stage3
```

Or bind only to localhost:

```bash
docker run -d --name exposure-stage3 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage3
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
- SQLite runs with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, committing every state change, historical snapshot, and idempotency record atomically before any HTTP response is sent. State survives abrupt container termination (`kill -9`) and restart.
- No outbound network access is used at runtime; `/dashboard` is completely self-contained HTML/CSS/JS with zero external hosts.

## Stage 3 Capabilities & Upgrade Support

- **Release Requirements (`POST /releases`)**: accepts optional `"requires"` (up to 10 requirements on distinct other packages of the same ecosystem with ecosystem-validated ranges) and always includes `"requires"` (default `[]`) in the release record.
- **Top-Level Reachability (`GET /exposures`)**: every exposure includes `"via"`, listing the sorted top-level packages on the deployment from which the exposed package is reachable through requirements between running packages (empty when no top-level package reaches it, e.g. pure cycles).
- **Dependency-Aware Coordinated Planning (`POST /plans`)**: enforces Rules 3 and 4 jointly across each deployment's upgrades, verifying all requirements of and on upgraded packages hold simultaneously, coordinating multi-package co-upgrades and shared-slot fleet bundling while minimizing quarter loss.
- **Reading the Past (`as_of`)**: `GET /deployments/{deployment_id}`, `GET /exposures`, and `GET /summary` accept optional `as_of` (integer day from `0` — or the imported document's `highest_day` after a Stage-1/Stage-2 import — up to `highest_day`), returning exact end-of-day state including criticality, windows, packages, `last_scan_day`, open exposures, `via`, `exploited`, `overdue`, and risk.
- **Upgrades (`POST /_test/import`)**: accepts Stage-3 (`exposure-stage3-export-v1`), Stage-2 (`exposure-stage2-export-v1`), and Stage-1 (`exposure-stage1-export-v1`) exports, preserving pre-export idempotency responses verbatim and enforcing the `as_of` lower bound after Stage-1/Stage-2 imports.

## Running Tests

```bash
pytest -v tests/test_versions.py tests/test_api.py
python tests/test_planner.py
python tests/test_docker.py
```
