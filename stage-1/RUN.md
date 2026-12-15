# Exposure — Stage 1

HTTP backend tracking deployment package inventories, published security advisories, open exposures, risk summaries, and daily patch plans.

## Build and Run

From this `stage-1/` directory:

```bash
docker build -t exposure-stage1 .
docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
```

To run with outbound networking disabled (matches the evaluation runtime):

```bash
docker run -d --name exposure-stage1 --network none -e PORT=8080 exposure-stage1
```

Or with host port publishing on an isolated internal network / standard bridge mapping:

```bash
docker run -d --name exposure-stage1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage1
```

Check readiness:

```bash
curl -f http://127.0.0.1:8080/health
```

## Configuration & Durability

- `PORT` (default `8080`): TCP port the HTTP service listens on (`0.0.0.0:$PORT`).
- `DATA_DIR` (default `/data`, declared as a Docker `VOLUME`): directory holding the SQLite database (`exposure.db`).
- SQLite runs with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, committing every state change and idempotency record atomically before any HTTP response is sent. State survives abrupt container termination (`kill -9`) and restart.
- No outbound network access is used at runtime; all Python dependencies (`uvicorn`) are installed during `docker build`.

## `POST /tokens` Request Schema

Per Stage 1 §5 ("Ops gives the feed, the scanner or a team a new token. The body names exactly one of `role`, `feed` or `scanner`, and `team_id`; anything else is `422 validation_failed`"):

- Team token rotation:
  - Request: `{"team_id": "<team_id>", "token": "<new_token>", "day": <int>}`
  - Response `200`: `{"token": {"team_id": "<team_id>", "day": <int>}}`
- Feed or scanner token rotation:
  - Request: `{"role": "feed", "token": "<new_token>", "day": <int>}` (or `"role": "scanner"`)
  - Response `200`: `{"token": {"role": "feed", "day": <int>}}` (or `"scanner"`)
- Supplying both `role` and `team_id`, neither, an invalid `role` (such as `"ops"` or `"team"`), or any unnamed field returns `422 validation_failed`.

## Running Tests

```bash
pytest -v tests/test_api.py
python tests/test_planner.py
```
