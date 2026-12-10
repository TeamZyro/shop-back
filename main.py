import asyncio
import hashlib
import os
import re
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv()

try:
    from pyrogram import Client, raw
    from pyrogram.errors import (
        AuthKeyDuplicated,
        AuthKeyUnregistered,
        FloodWait,
        SessionExpired,
        SessionRevoked,
        UserDeactivated,
        UserDeactivatedBan,
    )
    import pyrogram

    PYROGRAM_VERSION = getattr(pyrogram, "__version__", "2.x")
except Exception as exc:  # pragma: no cover
    raise RuntimeError(
        "Pyrogram v2 (or pyrofork/kurigram) is required. Install dependencies from requirements.txt."
    ) from exc

API_ID = int(os.getenv("TELEGRAM_API_ID", "0") or "0")
API_HASH = (os.getenv("TELEGRAM_API_HASH", "") or "").strip()
SHOP_BACKEND_SECRET = (os.getenv("SHOP_BACKEND_SECRET", "") or "").strip()
CLIENT_IDLE_TTL_SECONDS = int(os.getenv("CLIENT_IDLE_TTL_SECONDS", "180") or "180")

OTP_PATTERNS = [
    re.compile(r"(?:login\s*code|code|otp|confirmation\s*code)\s*[:\-]?\s*(\d{5,6})\b", re.IGNORECASE),
    re.compile(r"\b(\d{5})\b"),
]


class PooledSession:
    def __init__(self, client: Client):
        self.client = client
        self.lock = asyncio.Lock()
        self.last_used = time.time()


_session_pool: Dict[str, PooledSession] = {}
_pool_guard = asyncio.Lock()


def _session_key(session_string: str) -> str:
    return hashlib.sha256(session_string.strip().encode("utf-8")).hexdigest()[:24]


async def _cleanup_idle_sessions() -> None:
    while True:
        await asyncio.sleep(30)
        now = time.time()
        stale_keys: List[str] = []
        async with _pool_guard:
            for key, entry in list(_session_pool.items()):
                if now - entry.last_used > CLIENT_IDLE_TTL_SECONDS and not entry.lock.locked():
                    stale_keys.append(key)
        for key in stale_keys:
            await release_pooled_client(key)


async def release_pooled_client(key: str) -> None:
    entry: Optional[PooledSession] = None
    async with _pool_guard:
        entry = _session_pool.pop(key, None)
    if entry:
        async with entry.lock:
            try:
                if entry.client.is_connected:
                    await entry.client.stop()
            except Exception:
                pass


async def get_pooled_session(session_string: str, api_id: Optional[int] = None, api_hash: Optional[str] = None) -> PooledSession:
    use_api_id = int(api_id or API_ID or 0)
    use_api_hash = (api_hash or API_HASH or "").strip()
    if not use_api_id or not use_api_hash:
        raise HTTPException(
            status_code=500,
            detail="TELEGRAM_API_ID and TELEGRAM_API_HASH must be configured on the ID Shop backend.",
        )

    key = _session_key(session_string)
    async with _pool_guard:
        existing = _session_pool.get(key)
        if existing is not None:
            existing.last_used = time.time()
            return existing

        client = Client(
            name=f"aoi_shop_{key}",
            api_id=use_api_id,
            api_hash=use_api_hash,
            session_string=session_string.strip(),
            in_memory=True,
            no_updates=True,
            sleep_threshold=15,
        )
        entry = PooledSession(client)
        _session_pool[key] = entry
        return entry


async def ensure_started(entry: PooledSession) -> Client:
    entry.last_used = time.time()
    if not entry.client.is_connected:
        await entry.client.start()
    return entry.client


def _normalize_phone(raw_phone: Optional[str]) -> str:
    digits = re.sub(r"[^0-9]", "", str(raw_phone or ""))
    return f"+{digits}" if digits else ""


def _extract_otp(text: str) -> Optional[str]:
    if not text:
        return None
    for pat in OTP_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)
    return None


def _handle_pyrogram_error(exc: Exception) -> HTTPException:
    if isinstance(exc, (AuthKeyUnregistered, SessionRevoked, SessionExpired)):
        return HTTPException(status_code=400, detail="Pyrogram v2 session is expired or revoked.")
    if isinstance(exc, AuthKeyDuplicated):
        return HTTPException(status_code=409, detail="Pyrogram session is active on another IP simultaneously.")
    if isinstance(exc, (UserDeactivated, UserDeactivatedBan)):
        return HTTPException(status_code=400, detail="Telegram account is deactivated or banned.")
    if isinstance(exc, FloodWait):
        return HTTPException(status_code=429, detail=f"Telegram FloodWait: retry after {exc.value}s.")
    return HTTPException(status_code=500, detail=f"Telegram session error: {exc}")


def verify_secret(
    x_shop_secret: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> None:
    if not SHOP_BACKEND_SECRET:
        return
    token = (x_shop_secret or "").strip()
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if token != SHOP_BACKEND_SECRET:
        raise HTTPException(status_code=401, detail="Invalid ID Shop backend secret.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_cleanup_idle_sessions())
    try:
        yield
    finally:
        task.cancel()
        keys = list(_session_pool.keys())
        for k in keys:
            await release_pooled_client(k)


app = FastAPI(
    title="AoiNetwork ID Shop Backend",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class InspectRequest(BaseModel):
    session_string: str = Field(..., min_length=20)
    api_id: Optional[int] = None
    api_hash: Optional[str] = None


class PollOrderRequest(BaseModel):
    session_string: str = Field(..., min_length=20)
    baseline_auth_hashes: List[str] = Field(default_factory=list)
    started_at: float = Field(..., description="Unix epoch seconds when the order started")
    api_id: Optional[int] = None
    api_hash: Optional[str] = None


class ReleaseRequest(BaseModel):
    session_string: str = Field(..., min_length=20)


@app.get("/health")
async def health():
    return {
        "ok": True,
        "service": "aoi-id-shop-backend",
        "pyrogram_version": PYROGRAM_VERSION,
        "api_configured": bool(API_ID and API_HASH),
        "secret_enabled": bool(SHOP_BACKEND_SECRET),
        "pooled_sessions": len(_session_pool),
    }


@app.post("/inspect", dependencies=[Depends(verify_secret)])
async def inspect_session(req: InspectRequest):
    key = _session_key(req.session_string)
    entry = await get_pooled_session(req.session_string, req.api_id, req.api_hash)
    try:
        async with entry.lock:
            client = await ensure_started(entry)
            me = await client.get_me()
            pwd = await client.invoke(raw.functions.account.GetPassword())
            auths_res = await client.invoke(raw.functions.account.GetAuthorizations())
            auths = getattr(auths_res, "authorizations", []) or []
            baseline_hashes = [str(a.hash) for a in auths]

            full_name = " ".join(
                part for part in [getattr(me, "first_name", "") or "", getattr(me, "last_name", "") or ""] if part
            ).strip()

            return {
                "ok": True,
                "phone_number": _normalize_phone(getattr(me, "phone_number", "")),
                "telegram_user_id": str(getattr(me, "id", "")),
                "telegram_username": getattr(me, "username", "") or "",
                "telegram_name": full_name,
                "has_two_step": bool(getattr(pwd, "has_password", False)),
                "two_step_hint": getattr(pwd, "hint", "") or "",
                "baseline_auth_hashes": baseline_hashes,
                "active_sessions_count": len(auths),
            }
    except HTTPException:
        raise
    except Exception as exc:
        await release_pooled_client(key)
        raise _handle_pyrogram_error(exc)


@app.post("/poll-order", dependencies=[Depends(verify_secret)])
async def poll_order(req: PollOrderRequest):
    key = _session_key(req.session_string)
    entry = await get_pooled_session(req.session_string, req.api_id, req.api_hash)
    baseline_set = {str(h) for h in (req.baseline_auth_hashes or [])}
    cutoff_ts = float(req.started_at) - 15.0

    try:
        async with entry.lock:
            client = await ensure_started(entry)

            # 1. Read recent messages from Telegram official service account (777000)
            otp_messages: List[Dict[str, Any]] = []
            try:
                async for msg in client.get_chat_history(777000, limit=8):
                    msg_ts = msg.date.timestamp() if getattr(msg, "date", None) else 0.0
                    if msg_ts < cutoff_ts:
                        continue
                    body = (msg.text or msg.caption or "").strip()
                    code = _extract_otp(body)
                    if code:
                        otp_messages.append(
                            {
                                "code": code,
                                "text": body[:280],
                                "received_at": int(msg_ts * 1000),
                            }
                        )
            except Exception:
                # 777000 chat may have no history yet
                pass

            otp_messages.sort(key=lambda item: item["received_at"], reverse=True)
            latest_otp = otp_messages[0]["code"] if otp_messages else ""

            # 2. Check active authorizations for any new device login
            auths_res = await client.invoke(raw.functions.account.GetAuthorizations())
            auths = getattr(auths_res, "authorizations", []) or []

            new_device_info: Optional[Dict[str, Any]] = None
            for auth in auths:
                if getattr(auth, "current", False):
                    continue
                auth_hash = str(getattr(auth, "hash", ""))
                date_created = int(getattr(auth, "date_created", 0) or 0)
                is_new_hash = bool(baseline_set) and auth_hash not in baseline_set
                is_recent = date_created >= int(req.started_at) - 60
                if is_new_hash or (not baseline_set and is_recent):
                    new_device_info = {
                        "device_model": getattr(auth, "device_model", "") or "",
                        "platform": getattr(auth, "platform", "") or "",
                        "system_version": getattr(auth, "system_version", "") or "",
                        "app_name": getattr(auth, "app_name", "") or "",
                        "country": getattr(auth, "country", "") or "",
                        "date_created": date_created * 1000,
                    }
                    break

            return {
                "ok": True,
                "otp_code": latest_otp,
                "otp_messages": otp_messages[:5],
                "new_device_logged_in": bool(new_device_info),
                "new_device_info": new_device_info,
                "active_sessions_count": len(auths),
            }
    except HTTPException:
        raise
    except Exception as exc:
        await release_pooled_client(key)
        raise _handle_pyrogram_error(exc)


@app.post("/release-session", dependencies=[Depends(verify_secret)])
async def release_session(req: ReleaseRequest):
    key = _session_key(req.session_string)
    await release_pooled_client(key)
    return {"ok": True}
