"""FastAPI application factory, lifespan wiring, Admin REST API, SSE, and /healthz."""

from __future__ import annotations

from contextlib import asynccontextmanager
import io
import logging
from pathlib import Path
from typing import Any
import zipfile

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .alerts import AlertNotifier
from .auth import AdminAuthMiddleware, JwksFetcher
from .config import Settings
from .cookies import CookieParseError
from .crypto import SecretBox
from .db import Database
from .models import (
    AccountCreate,
    AccountEventPublic,
    AccountPublic,
    AccountUpdate,
    BulkImportRequest,
    BulkImportResult,
    CookieUpdate,
    SystemStatusPublic,
    TestCallCapabilitiesResponse,
    TestCallEndResponse,
    TestCallHeartbeatResponse,
    TestCallStartRequest,
    TestCallStartResponse,
    TestCallState,
    TestCallStatusResponse,
    TestChatApprovalDecideRequest,
    TestChatApprovalDecideResponse,
    TestChatCloseResponse,
    TestChatCreateRequest,
    TestChatCreateResponse,
    TestChatHistoryResponse,
    TestChatSendRequest,
    TestChatSendResponse,
    WakeAllStatusPublic,
)
from .muse_client import (
    ApprovalNotFoundError,
    CookieExpiredError,
    MediaNotFoundError,
    MediaTooLargeError,
    MuseClient,
    RateLimitError,
    SessionStartUnknownError,
    TransientGatewayError,
    VmSleepingError,
    VoiceJoinRejectedError,
)
from .scheduler import ProbeScheduler
from .service import (
    AccountNotFoundError,
    MuseAccountService,
    TestCallCleanupPendingError,
    TestCallConflictError,
    TestCallInvalidStateError,
    TestCallNotFoundError,
    TestCallStartUnknownError,
    TestChatCleanupPendingError,
    TestChatClosedError,
    TestChatInvalidStateError,
    TestChatNotFoundError,
)
from .sse import EventBroker
from .voice_protocol import VoiceProtocolError

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_EXTENSION_DIR = Path(__file__).resolve().parent / "extension"
logger = logging.getLogger("muse_warden.api")


def _chat_conflict(exc: ValueError) -> HTTPException:
    headers = {"X-Test-Chat-Error": "session_closed"} if isinstance(exc, TestChatClosedError) else None
    return HTTPException(status_code=409, detail=str(exc), headers=headers)


def create_app(
    settings: Settings | None = None,
    *,
    client_override: MuseClient | None = None,
    jwks_fetcher: JwksFetcher | None = None,
    enable_scheduler: bool = True,
) -> FastAPI:
    cfg = settings or Settings()
    db = Database(
        cfg.warden_db_path,
        retention_per_account=cfg.warden_event_retention_per_account,
        retention_days=cfg.warden_event_retention_days,
    )
    box = SecretBox(cfg.warden_master_key)
    client = client_override or MuseClient(
        http_timeout_sec=cfg.warden_http_timeout_sec,
        gateway_timeout_sec=cfg.warden_gateway_timeout_sec,
        proxy_url=cfg.warden_proxy_url,
        proxy_wss_mode=cfg.warden_proxy_wss_mode,
        voice_proxy_wss_mode=cfg.warden_voice_proxy_wss_mode,
    )
    logger.info(
        "proxy_routing_config proxy_configured=%s proxy_wss_mode=%s voice_proxy_wss_mode=%s",
        bool(cfg.warden_proxy_url.strip()),
        cfg.warden_proxy_wss_mode,
        cfg.warden_voice_proxy_wss_mode,
    )
    alerts = AlertNotifier(
        webhook_url=cfg.warden_alert_webhook_url,
        provider=cfg.warden_alert_provider,
        telegram_chat_id=cfg.warden_alert_telegram_chat_id,
        public_url=cfg.warden_public_url,
    )
    broker = EventBroker()
    service = MuseAccountService(
        settings=cfg,
        db=db,
        secret_box=box,
        client=client,
        alerts=alerts,
        broker=broker,
    )
    scheduler = ProbeScheduler(service=service)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        service.startup_backfill_cookie_meta()
        service.startup_recover_test_chats()
        service.startup_recover_test_calls()
        if enable_scheduler:
            scheduler.start()
        try:
            yield
        finally:
            if enable_scheduler:
                await scheduler.stop()
            await service.shutdown()
            db.close()

    app = FastAPI(title="muse-warden", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.settings = cfg
    app.state.db = db
    app.state.service = service
    app.state.scheduler = scheduler
    app.state.broker = broker

    app.add_middleware(AdminAuthMiddleware, settings=cfg, jwks_fetcher=jwks_fetcher)

    @app.middleware("http")
    async def _cache_control_headers(request: Request, call_next):
        resp = await call_next(request)
        path = request.url.path
        if path.startswith("/api/test-chat") or path.startswith("/api/test-call"):
            resp.headers["Cache-Control"] = "no-store"
        elif path in ("/", "/static/app.js", "/static/styles.css"):
            resp.headers["Cache-Control"] = "no-cache, must-revalidate"
        return resp

    @app.exception_handler(RequestValidationError)
    async def _sanitized_validation_handler(
        request: Request, exc: RequestValidationError
    ) -> Response:
        if request.url.path.startswith("/api/test-chat") or request.url.path.startswith(
            "/api/test-call"
        ):
            return JSONResponse(
                {"detail": "Invalid test session request."},
                status_code=422,
                headers={"Cache-Control": "no-store"},
            )
        return await request_validation_exception_handler(request, exc)

    if _STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.get("/healthz", response_class=PlainTextResponse)
    async def healthz() -> str:
        return "ok"

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(str(_STATIC_DIR / "index.html"))

    @app.get("/api/system", response_model=SystemStatusPublic)
    async def get_system() -> SystemStatusPublic:
        return service.get_system_status()

    @app.get("/api/extension.zip")
    async def download_extension_zip() -> Response:
        if not _EXTENSION_DIR.is_dir():
            raise HTTPException(status_code=404, detail="Extension bundle not found")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_path in sorted(_EXTENSION_DIR.rglob("*")):
                if file_path.is_file():
                    arcname = f"muse-warden-extension/{file_path.relative_to(_EXTENSION_DIR).as_posix()}"
                    zf.write(file_path, arcname=arcname)
        return Response(
            content=buf.getvalue(),
            media_type="application/zip",
            headers={
                "Content-Disposition": 'attachment; filename="muse-warden-extension.zip"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/accounts", response_model=list[AccountPublic])
    async def list_accounts() -> list[AccountPublic]:
        return service.list_accounts()

    @app.post("/api/accounts", response_model=AccountPublic, status_code=201)
    async def create_account(payload: AccountCreate, response: Response) -> AccountPublic:
        try:
            acc, action = await service.create_or_upsert_account(payload)
            response.headers["X-Account-Action"] = action
            if action == "updated":
                response.status_code = 200
            return acc
        except CookieParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=400, detail=f"Live cookie check failed: {exc}") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except TransientGatewayError as exc:
            raise HTTPException(status_code=502, detail=f"Muse auth/check failed: {exc}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/accounts/bulk", response_model=BulkImportResult)
    async def bulk_import(payload: BulkImportRequest) -> BulkImportResult:
        try:
            return await service.bulk_import(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.patch("/api/accounts/{account_id}", response_model=AccountPublic)
    async def patch_account(account_id: str, payload: AccountUpdate) -> AccountPublic:
        try:
            return await service.update_account(account_id, payload)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc

    @app.put("/api/accounts/{account_id}/cookie", response_model=AccountPublic)
    async def put_cookie(account_id: str, payload: CookieUpdate) -> AccountPublic:
        try:
            return await service.update_cookie(
                account_id, payload.cookies, skip_live_check=payload.skip_live_check
            )
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc
        except CookieParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=400, detail=f"Live cookie check failed: {exc}") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except TransientGatewayError as exc:
            raise HTTPException(status_code=502, detail=f"Muse auth/check failed: {exc}") from exc

    @app.delete("/api/accounts/{account_id}")
    async def delete_account(account_id: str) -> dict[str, Any]:
        try:
            deleted = await service.delete_account(account_id)
        except (TestChatCleanupPendingError, TestCallCleanupPendingError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=404, detail="Account not found")
        return {"deleted": True, "id": account_id}

    @app.post("/api/accounts/{account_id}/probe", response_model=AccountPublic)
    async def probe_account(account_id: str) -> AccountPublic:
        try:
            return await service.probe_account(account_id, interactive=True)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc

    @app.post("/api/accounts/{account_id}/wake", response_model=AccountPublic)
    async def wake_account(account_id: str) -> AccountPublic:
        try:
            return await service.wake_account(account_id, interactive=True)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc

    @app.get("/api/accounts/{account_id}/events", response_model=list[AccountEventPublic])
    async def account_events(
        account_id: str, limit: int = Query(default=50, ge=1, le=200)
    ) -> list[AccountEventPublic]:
        try:
            return service.list_events(account_id, limit=limit)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc

    @app.post("/api/jobs/wake-all", response_model=WakeAllStatusPublic)
    async def wake_all() -> WakeAllStatusPublic:
        return await service.start_wake_all()

    @app.post("/api/jobs/wake-all/cancel", response_model=WakeAllStatusPublic)
    async def cancel_wake_all() -> WakeAllStatusPublic:
        return await service.cancel_wake_all()

    @app.post("/api/test-chat", response_model=TestChatCreateResponse, status_code=201)
    async def create_test_chat(
        payload: TestChatCreateRequest, response: Response
    ) -> TestChatCreateResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.create_test_chat(payload.account_id)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc
        except TestChatInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post(
        "/api/test-chat/{chat_id}/messages",
        response_model=TestChatSendResponse,
        status_code=202,
    )
    async def send_test_chat_message(
        chat_id: str, payload: TestChatSendRequest, response: Response
    ) -> TestChatSendResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.send_test_chat_message(
                chat_id, payload.text, instructions=payload.instructions
            )
        except (AccountNotFoundError, TestChatNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="Test chat or account not found") from exc
        except TestChatInvalidStateError as exc:
            raise _chat_conflict(exc) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail="Muse rate limited; try again shortly") from exc
        except (VmSleepingError, TransientGatewayError, SessionStartUnknownError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

    @app.get("/api/test-chat/{chat_id}/history", response_model=TestChatHistoryResponse)
    async def get_test_chat_history(
        chat_id: str,
        response: Response,
        limit: int = Query(default=40, ge=1, le=200),
    ) -> TestChatHistoryResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.get_test_chat_history(chat_id, limit=limit)
        except (AccountNotFoundError, TestChatNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="Test chat or account not found") from exc
        except TestChatInvalidStateError as exc:
            raise _chat_conflict(exc) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail="Muse rate limited; try again shortly") from exc
        except (VmSleepingError, TransientGatewayError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

    @app.post(
        "/api/test-chat/{chat_id}/approvals/{approval_id}/decide",
        response_model=TestChatApprovalDecideResponse,
    )
    async def decide_test_chat_approval(
        chat_id: str,
        approval_id: str,
        payload: TestChatApprovalDecideRequest,
        response: Response,
    ) -> TestChatApprovalDecideResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.decide_test_chat_approval(
                chat_id, approval_id, payload.decision
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=404, detail="Approval no longer pending",
                headers={"X-Test-Chat-Error": "approval_not_pending"},
            ) from exc
        except (AccountNotFoundError, TestChatNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="Test chat or account not found") from exc
        except ValueError as exc:
            raise _chat_conflict(exc) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(
                status_code=429, detail="Muse rate limited; try again shortly"
            ) from exc
        except (VmSleepingError, TransientGatewayError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

    @app.get("/api/test-chat/{chat_id}/stream")
    async def stream_test_chat(
        chat_id: str,
        request: Request,
        after_seq: int = Query(default=0, ge=0),
    ) -> StreamingResponse:
        try:
            stream_ctx = await service.prepare_test_chat_stream(chat_id)
        except (AccountNotFoundError, TestChatNotFoundError) as exc:
            raise HTTPException(
                status_code=404, detail="Test chat or account not found"
            ) from exc
        except TestChatInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(
                status_code=429, detail="Muse rate limited; try again shortly"
            ) from exc
        except (VmSleepingError, TransientGatewayError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

        return StreamingResponse(
            service.stream_test_chat_events(
                stream_ctx,
                after_seq=after_seq,
                is_disconnected=request.is_disconnected,
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/test-chat/{chat_id}/media/{media_id}")
    async def stream_test_chat_media(
        chat_id: str,
        media_id: str,
        request: Request,
        download: bool = Query(default=False),
    ) -> StreamingResponse:
        try:
            headers, body_gen = await service.open_test_chat_media_stream(
                chat_id,
                media_id,
                download=download,
                is_disconnected=request.is_disconnected,
            )
        except (AccountNotFoundError, TestChatNotFoundError, MediaNotFoundError) as exc:
            raise HTTPException(
                status_code=404, detail="Test chat or media not found"
            ) from exc
        except MediaTooLargeError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except TestChatInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(
                status_code=429, detail="Muse rate limited; try again shortly"
            ) from exc
        except (VmSleepingError, TransientGatewayError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

        media_type = headers.pop("Content-Type", "application/octet-stream")
        return StreamingResponse(body_gen, media_type=media_type, headers=headers)

    @app.delete("/api/test-chat/{chat_id}", response_model=TestChatCloseResponse)
    async def close_test_chat(
        chat_id: str,
        force: bool = Query(default=False),
        force_dismiss_unknown: bool = Query(default=False),
    ) -> JSONResponse:
        res = await service.close_test_chat(
            chat_id, force_dismiss_unknown=force_dismiss_unknown or force
        )
        return JSONResponse(
            content=res.model_dump(),
            status_code=200 if res.deleted else 202,
            headers={"Cache-Control": "no-store"},
        )

    # -- Ephemeral Test Call (Cosmos WebRTC) --------------------------------

    @app.get(
        "/api/test-call/accounts/{account_id}/capabilities",
        response_model=TestCallCapabilitiesResponse,
    )
    async def get_test_call_capabilities(
        account_id: str, response: Response
    ) -> TestCallCapabilitiesResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.get_test_call_capabilities(account_id)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc
        except TestCallInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail="Muse rate limited; try again shortly") from exc
        except (VmSleepingError, TransientGatewayError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

    @app.post("/api/test-call", response_model=TestCallStartResponse, status_code=201)
    async def start_test_call(
        payload: TestCallStartRequest, response: Response
    ) -> TestCallStartResponse | JSONResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.start_test_call(payload)
        except VoiceJoinRejectedError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "detail": str(exc),
                    "upstream_status": exc.status,
                    "error_code": exc.error_code or f"VOICE_JOIN_{exc.status}",
                },
                headers={"Cache-Control": "no-store"},
            )
        except VoiceProtocolError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc
        except TestCallConflictError as exc:
            if exc.call_id:
                return JSONResponse(
                    status_code=409,
                    content={
                        "detail": str(exc),
                        "call_id": exc.call_id,
                        "state": exc.state,
                    },
                    headers={
                        "Cache-Control": "no-store",
                        "X-Test-Call-Id": exc.call_id,
                    },
                )
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except TestCallInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CookieExpiredError as exc:
            raise HTTPException(status_code=401, detail="Muse cookie expired") from exc
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail="Muse rate limited; try again shortly") from exc
        except TestCallStartUnknownError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "detail": str(exc),
                    "call_id": exc.call_id,
                    "state": TestCallState.START_UNKNOWN.value,
                    "error_code": "START_UNKNOWN",
                },
                headers={
                    "Cache-Control": "no-store",
                    "X-Test-Call-Id": exc.call_id,
                },
            )
        except (VmSleepingError, TransientGatewayError, SessionStartUnknownError) as exc:
            raise HTTPException(status_code=502, detail="Muse gateway error") from exc

    @app.get(
        "/api/test-call/accounts/{account_id}/lookup",
        response_model=TestCallStatusResponse,
    )
    async def lookup_test_call(
        account_id: str,
        response: Response,
        client_call_key: str | None = Query(default=None, min_length=8, max_length=64),
    ) -> TestCallStatusResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return service.lookup_test_call(account_id, client_call_key=client_call_key)
        except AccountNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Account not found") from exc
        except TestCallNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Test call not found") from exc

    @app.post(
        "/api/test-call/{call_id}/heartbeat",
        response_model=TestCallHeartbeatResponse,
    )
    async def heartbeat_test_call(
        call_id: str, response: Response
    ) -> TestCallHeartbeatResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return await service.heartbeat_test_call(call_id)
        except TestCallNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Test call not found") from exc
        except TestCallInvalidStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/test-call/{call_id}/end", response_model=TestCallEndResponse)
    async def end_test_call(
        call_id: str,
        force_dismiss_unknown: bool = Query(default=False),
    ) -> JSONResponse:
        res = await service.end_test_call(
            call_id, force_dismiss_unknown=force_dismiss_unknown
        )
        return JSONResponse(
            content=res.model_dump(),
            status_code=200 if res.deleted else 202,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/test-call/{call_id}", response_model=TestCallStatusResponse)
    async def get_test_call_status(
        call_id: str, response: Response
    ) -> TestCallStatusResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            return service.get_test_call_status(call_id)
        except TestCallNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Test call not found") from exc

    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        async def event_gen():
            async for chunk in broker.subscribe():
                if await request.is_disconnected():
                    break
                yield chunk

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return app
