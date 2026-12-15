from __future__ import annotations

import asyncio
import concurrent.futures
import os
from typing import Any, Callable, Awaitable, Optional
from urllib.parse import parse_qsl, unquote

from .engine import ExposureEngine, _error_response, _json_dumps
from .storage import Storage
from .validation import ValidationError, parse_json_object, validate_idempotency_key


async def _read_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        msg_type = message.get("type")
        if msg_type == "http.request":
            body = message.get("body", b"")
            if body:
                chunks.append(body)
            if not message.get("more_body", False):
                break
        elif msg_type == "http.disconnect":
            break
    return b"".join(chunks)


async def _send_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status: int,
    body_str: str,
) -> None:
    if status == 204:
        await send(
            {
                "type": "http.response.start",
                "status": 204,
                "headers": [],
            }
        )
        await send({"type": "http.response.body", "body": b""})
        return

    body_bytes = body_str.encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body_bytes)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body_bytes})


def _extract_segments(scope: dict[str, Any]) -> list[str]:
    raw_path: bytes | None = scope.get("raw_path")
    if raw_path is not None:
        try:
            path_str = raw_path.decode("ascii")
        except UnicodeDecodeError:
            path_str = raw_path.decode("latin-1")
        # Strip query string if any (ASGI raw_path shouldn't have it, but be safe)
        path_str = path_str.split("?", 1)[0]
    else:
        path_str = scope.get("path", "/")
    if not path_str.startswith("/"):
        path_str = "/" + path_str
    if path_str == "/":
        return []
    # Keep trailing slash significant so /health/ does not match /health
    return [unquote(seg) for seg in path_str[1:].split("/")]


def create_app(db_path: str | None = None) -> tuple[Callable, ExposureEngine]:
    if db_path is None:
        data_dir = os.environ.get("DATA_DIR", "/data")
        db_path = os.path.join(data_dir, "exposure.db")

    storage = Storage(db_path)
    engine = ExposureEngine(storage)

    def dispatch_sync(
        method: str,
        segments: list[str],
        query_string: bytes,
        headers: list[tuple[bytes, bytes]],
        raw_body: bytes,
    ) -> tuple[int, str]:
        # --- Unauthenticated endpoints ---
        if segments == ["health"]:
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            return 200, _json_dumps({"status": "ok"})

        if segments == ["_test", "reset"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            return engine.handle_reset(raw_body)

        if segments == ["_test", "export"]:
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            return engine.handle_export()

        if segments == ["_test", "import"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            return engine.handle_import(raw_body)

        # --- Match known authenticated routes ---
        route: str | None = None
        path_id: str | None = None
        allowed_roles: set[str] = set()
        needs_idem = False
        canonical_path = ""

        if segments == ["tokens"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_tokens"
            allowed_roles = {"ops"}
            needs_idem = True
            canonical_path = "/tokens"
        elif segments == ["releases"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_releases"
            allowed_roles = {"feed"}
            needs_idem = True
            canonical_path = "/releases"
        elif segments == ["advisories"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_advisories"
            allowed_roles = {"feed"}
            needs_idem = True
            canonical_path = "/advisories"
        elif len(segments) == 3 and segments[0] == "advisories" and segments[2] == "exploited":
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_advisory_exploited"
            path_id = segments[1]
            allowed_roles = {"feed"}
            needs_idem = True
            canonical_path = f"/advisories/{path_id}/exploited"
        elif len(segments) == 2 and segments[0] == "advisories":
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "get_advisory"
            path_id = segments[1]
            allowed_roles = {"ops"}
        elif len(segments) == 3 and segments[0] == "deployments" and segments[2] == "scans":
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_scan"
            path_id = segments[1]
            allowed_roles = {"scanner"}
            needs_idem = True
            canonical_path = f"/deployments/{path_id}/scans"
        elif len(segments) == 3 and segments[0] == "deployments" and segments[2] == "changes":
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_change"
            path_id = segments[1]
            allowed_roles = {"ops"}
            needs_idem = True
            canonical_path = f"/deployments/{path_id}/changes"
        elif len(segments) == 2 and segments[0] == "deployments":
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "get_deployment"
            path_id = segments[1]
            allowed_roles = {"team", "ops"}
        elif segments == ["exposures"]:
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "get_exposures"
            allowed_roles = {"team", "ops"}
        elif segments == ["plans"]:
            if method != "POST":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "post_plans"
            allowed_roles = {"ops"}
            needs_idem = True
            canonical_path = "/plans"
        elif segments == ["summary"]:
            if method != "GET":
                return _error_response(405, "method_not_allowed", "method not allowed")
            route = "get_summary"
            allowed_roles = {"ops"}
        else:
            return _error_response(404, "not_found", "unknown endpoint")

        # --- §4 Check Order ---
        # 1. Token
        caller = engine.authenticate(headers)
        if caller is None:
            return _error_response(401, "unauthenticated", "missing or unknown bearer token")

        # 2. What the caller may do
        if caller.role not in allowed_roles:
            return _error_response(403, "forbidden", "caller is not permitted for this operation")

        # 3. IDs in the path
        if route in ("post_advisory_exploited", "get_advisory"):
            assert path_id is not None
            if path_id not in engine.advisories:
                return _error_response(404, "not_found", f"unknown advisory_id: {path_id}")
        elif route in ("post_scan", "post_change"):
            assert path_id is not None
            if path_id not in engine.deployments:
                return _error_response(404, "not_found", f"unknown deployment_id: {path_id}")
        elif route == "get_deployment":
            assert path_id is not None
            return engine.handle_get_deployment(caller, path_id)

        # Read-only endpoints with no body
        if route == "get_advisory":
            assert path_id is not None
            return engine.handle_get_advisory(path_id)
        if route == "get_summary":
            return engine.handle_get_summary()
        if route == "get_exposures":
            try:
                qs_str = query_string.decode("utf-8")
            except UnicodeDecodeError:
                return _error_response(422, "validation_failed", "invalid query string encoding")
            qparams = parse_qsl(qs_str, keep_blank_values=True) if qs_str else []
            return engine.handle_get_exposures(caller, qparams)

        # 4. Body + Idempotency-Key header validation
        try:
            parsed_body = parse_json_object(raw_body)
            idem_key = validate_idempotency_key(headers) if needs_idem else ""
            # Steps 4 (schema), 5 (repeated key), 6 (stale_time), 7 (state), 8 (commit)
            if route == "post_tokens":
                return engine.handle_post_tokens(caller, canonical_path, idem_key, parsed_body)
            if route == "post_releases":
                return engine.handle_post_releases(caller, canonical_path, idem_key, parsed_body)
            if route == "post_advisories":
                return engine.handle_post_advisories(caller, canonical_path, idem_key, parsed_body)
            if route == "post_advisory_exploited":
                assert path_id is not None
                return engine.handle_post_advisory_exploited(
                    caller, path_id, canonical_path, idem_key, parsed_body
                )
            if route == "post_scan":
                assert path_id is not None
                return engine.handle_post_scan(
                    caller, path_id, canonical_path, idem_key, parsed_body
                )
            if route == "post_change":
                assert path_id is not None
                return engine.handle_post_change(
                    caller, path_id, canonical_path, idem_key, parsed_body
                )
            if route == "post_plans":
                return engine.handle_post_plans(caller, canonical_path, idem_key, parsed_body)
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        return _error_response(500, "internal_error", "unhandled route")

    in_flight = 0
    flushing = False
    flush_done: Optional[asyncio.Future] = None
    batch_future: Optional[asyncio.Future] = None
    batch_timer: Optional[asyncio.TimerHandle] = None
    commit_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)

    async def _do_commit(fut: Optional[asyncio.Future], fd: asyncio.Future) -> None:
        nonlocal flushing, flush_done
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(commit_executor, storage.commit_batch)
        except BaseException as exc:
            storage.rollback_batch()
            engine._load_from_storage()
            flushing = False
            flush_done = None
            if fut is not None and not fut.done():
                fut.set_exception(exc)
            if not fd.done():
                fd.set_result(None)
        else:
            flushing = False
            flush_done = None
            if fut is not None and not fut.done():
                fut.set_result(None)
            if not fd.done():
                fd.set_result(None)

    def start_flush() -> Optional[asyncio.Future]:
        """Synchronously transition COLLECTING -> FLUSHING with zero race window."""
        nonlocal flushing, flush_done, batch_future, batch_timer
        if batch_timer is not None:
            batch_timer.cancel()
            batch_timer = None
        if flushing:
            return flush_done
        fut = batch_future
        batch_future = None
        if not storage.batch_active:
            if fut is not None and not fut.done():
                fut.set_result(None)
            return None
        loop = asyncio.get_running_loop()
        flushing = True
        fd = loop.create_future()
        flush_done = fd
        loop.create_task(_do_commit(fut, fd))
        return fd

    async def wait_idle() -> None:
        while True:
            if flushing and flush_done is not None:
                await flush_done
            elif storage.batch_active:
                fd = start_flush()
                if fd is not None:
                    await fd
            else:
                return

    async def app(scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        nonlocal in_flight, batch_future, batch_timer
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await wait_idle()
                    commit_executor.shutdown(wait=True)
                    storage.close()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        if scope["type"] != "http":
            return

        in_flight += 1
        try:
            # Read full request body WITHOUT blocking on any ongoing fsync
            raw_body = await _read_body(receive)
            method = scope["method"].upper()
            segments = _extract_segments(scope)
            query_string = scope.get("query_string", b"")
            headers = scope.get("headers", [])

            if segments == ["health"]:
                status, resp_body = dispatch_sync(
                    method=method,
                    segments=segments,
                    query_string=query_string,
                    headers=headers,
                    raw_body=raw_body,
                )
                await _send_response(send, status, resp_body)
                return

            # Wait if a background SQLite COMMIT is currently running
            while flushing and flush_done is not None:
                await flush_done

            if segments in (["_test", "reset"], ["_test", "import"]):
                await wait_idle()
                status, resp_body = dispatch_sync(
                    method=method,
                    segments=segments,
                    query_string=query_string,
                    headers=headers,
                    raw_body=raw_body,
                )
                await _send_response(send, status, resp_body)
                return

            if storage.batch_active or method == "POST":
                started_alone = False
                if not storage.batch_active:
                    storage.begin_batch()
                    loop = asyncio.get_running_loop()
                    batch_future = loop.create_future()
                    if in_flight > 1:
                        batch_timer = loop.call_later(0.002, start_flush)
                    else:
                        started_alone = True
                fut = batch_future
                status, resp_body = dispatch_sync(
                    method=method,
                    segments=segments,
                    query_string=query_string,
                    headers=headers,
                    raw_body=raw_body,
                )
                if started_alone and storage.batch_active and not flushing:
                    start_flush()
                if fut is not None and not fut.done():
                    await fut
            else:
                status, resp_body = dispatch_sync(
                    method=method,
                    segments=segments,
                    query_string=query_string,
                    headers=headers,
                    raw_body=raw_body,
                )
            await _send_response(send, status, resp_body)
        finally:
            in_flight -= 1

    return app, engine
