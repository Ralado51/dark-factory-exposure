# Exposure — Stage 2

HTTP backend and browser operations dashboard tracking multi-ecosystem deployment package inventories (`plain`, `wren`, `heron`, `crane`), yanked releases, deployment freezes, security advisories, open exposures, risk summaries, shared-slot daily patch plans, and Stage-1 to Stage-2 state migration.

## Build and Run

From this `stage-2/` directory:

```bash
docker build -t exposure-stage2 .
docker run -d --name exposure-stage2 -e PORT=8080 -p 8080:8080 exposure-stage2
```

To run with outbound networking disabled (matches the evaluation runtime):

```bash
docker run -d --name exposure-stage2 --network none -e PORT=8080 exposure-stage2
```

Or bind only to localhost:

```bash
docker run -d --name exposure-stage2 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage2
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
- SQLite runs with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, committing every state change and idempotency record atomically before any HTTP response is sent. State survives abrupt container termination (`kill -9`) and restart.
- No outbound network access is used at runtime; `/dashboard` is completely self-contained HTML/CSS/JS with zero external hosts.

## Stage 2 Endpoints & Upgrade Support

- All Stage 1 endpoints continue to work, with optional `"ecosystem"` (defaults to `"plain"`) on `POST /releases`, `POST /advisories`, and scan package entries, and `"ecosystem"` included in all package-bearing responses.
- `POST /yanks` (feed, `Idempotency-Key`): yanks a released version (by ecosystem equivalence) and returns `200 {"yank": ...}` naming the release as originally released.
- `POST /freezes` (team for own deployments, ops; `Idempotency-Key`): freezes a deployment over `[from, until]` (`day <= from <= until`) and returns `201 {"freeze": ...}`.
- `GET /exposures`: supports optional `ecosystem` query filter (`plain`, `wren`, `heron`, `crane`).
- `POST /_test/import`: accepts exports produced by both Stage 2 (`exposure-stage2-export-v1`) and Stage 1 (`exposure-stage1-export-v1`), assigning Stage 1 packages to `plain` and replaying pre-export idempotency responses verbatim.
- `GET /dashboard`: serves the self-contained operations dashboard with all required `data-testid` attributes.

## Running Tests

```bash
pytest -v tests/test_versions.py tests/test_api.py
python tests/test_planner.py
python tests/test_docker.py
```
