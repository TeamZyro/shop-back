import asyncio
import hashlib
import os
import re
import secrets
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
        PasswordHashInvalid,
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

# Easy-to-read alphabet (excludes ambiguous 0/O, 1/I/l)
TWO_STEP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"


def _generate_two_step_password() -> str:
    part1 = "".join(secrets.choice(TWO_STEP_ALPHABET) for _ in range(4))
    part2 = "".join(secrets.choice(TWO_STEP_ALPHABET) for _ in range(4))
    return f"Aoi-{part1}-{part2}"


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


async def get_pooled_session(
    session_string: str,
    api_id: Optional[int] = None,
    api_hash: Optional[str] = None,
) -> PooledSession:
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


async def _read_recent_otps(client: Client, started_at: float) -> List[Dict[str, Any]]:
    cutoff_ts = float(started_at) - 15.0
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
    return otp_messages


async def _detect_new_device(
    client: Client,
    baseline_auth_hashes: List[str],
    started_at: float,
) -> tuple[Optional[Dict[str, Any]], int]:
    baseline_set = {str(h) for h in (baseline_auth_hashes or [])}
    auths_res = await client.invoke(raw.functions.account.GetAuthorizations())
    auths = getattr(auths_res, "authorizations", []) or []

    new_device_info: Optional[Dict[str, Any]] = None
    for auth in auths:
        if getattr(auth, "current", False):
            continue
        auth_hash = str(getattr(auth, "hash", ""))
        date_created = int(getattr(auth, "date_created", 0) or 0)
        is_new_hash = bool(baseline_set) and auth_hash not in baseline_set
        is_recent = date_created >= int(started_at) - 60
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

    return new_device_info, len(auths)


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
    version="1.1.0",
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


class FinalizeExpiredRequest(BaseModel):
    session_string: str = Field(..., min_length=20)
    baseline_auth_hashes: List[str] = Field(default_factory=list)
    started_at: float = Field(..., description="Unix epoch seconds when the order started")
    had_otp: bool = False
    current_two_step_password: Optional[str] = None
    new_two_step_hint: str = "AoiNetwork"
    api_id: Optional[int] = None
    api_hash: Optional[str] = None


class ReleaseRequest(BaseModel):
    session_string: str = Field(..., min_length=20)


@app.get("/health")
async def health():
    return {
        "ok": True,
        "service": "aoi-id-shop-backend",
        "version": "1.1.0",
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

    try:
        async with entry.lock:
            client = await ensure_started(entry)
            otp_messages = await _read_recent_otps(client, req.started_at)
            latest_otp = otp_messages[0]["code"] if otp_messages else ""
            new_device_info, active_count = await _detect_new_device(
                client, req.baseline_auth_hashes, req.started_at
            )

            return {
                "ok": True,
                "otp_code": latest_otp,
                "otp_messages": otp_messages[:5],
                "new_device_logged_in": bool(new_device_info),
                "new_device_info": new_device_info,
                "active_sessions_count": active_count,
            }
    except HTTPException:
        raise
    except Exception as exc:
        await release_pooled_client(key)
        raise _handle_pyrogram_error(exc)


@app.post("/finalize-expired-order", dependencies=[Depends(verify_secret)])
async def finalize_expired_order(req: FinalizeExpiredRequest):
    """
    Anti-exploit expiry check before issuing a refund:
    1. Performs a final GetAuthorizations check so last-second logins are marked Sold, not refunded.
    2. Checks whether any OTP was sent during the order window (either already shown or sitting in 777000).
    3. If an OTP was exposed and no new device logged in, automatically rotates/enables a fresh
       2-Step cloud password so any leftover OTP cannot be used to log in after refund.
    """
    key = _session_key(req.session_string)
    entry = await get_pooled_session(req.session_string, req.api_id, req.api_hash)

    try:
        async with entry.lock:
            client = await ensure_started(entry)

            # 1. Final login check before refund
            new_device_info, active_count = await _detect_new_device(
                client, req.baseline_auth_hashes, req.started_at
            )
            if new_device_info:
                return {
                    "ok": True,
                    "new_device_logged_in": True,
                    "new_device_info": new_device_info,
                    "active_sessions_count": active_count,
                    "otp_exposed": True,
                    "two_step_rotated": False,
                    "new_two_step_password": "",
                    "new_two_step_hint": "",
                    "two_step_error": "",
                }

            # 2. Check if any OTP was sent during the order window (even if buyer closed the tab)
            otp_messages = await _read_recent_otps(client, req.started_at)
            otp_exposed = bool(req.had_otp or otp_messages)

            two_step_rotated = False
            new_password = ""
            new_hint = (req.new_two_step_hint or "AoiNetwork").strip()[:32] or "AoiNetwork"
            two_step_error = ""

            # 3. Rotate or enable 2-Step cloud password whenever an OTP was exposed
            if otp_exposed:
                pwd_state = await client.invoke(raw.functions.account.GetPassword())
                has_password = bool(getattr(pwd_state, "has_password", False))
                candidate_password = _generate_two_step_password()
                try:
                    if has_password:
                        cur_pwd = (req.current_two_step_password or "").strip()
                        if not cur_pwd:
                            two_step_error = "Existing 2-Step password missing; could not rotate automatically."
                        else:
                            await client.change_cloud_password(
                                current_password=cur_pwd,
                                new_password=candidate_password,
                                new_hint=new_hint,
                            )
                            two_step_rotated = True
                            new_password = candidate_password
                    else:
                        await client.enable_cloud_password(
                            password=candidate_password,
                            hint=new_hint,
                        )
                        two_step_rotated = True
                        new_password = candidate_password
                except PasswordHashInvalid:
                    two_step_error = "Stored 2-Step password did not match Telegram; auto-rotation skipped."
                except FloodWait as fw:
                    two_step_error = f"Telegram FloodWait ({fw.value}s) while rotating 2-Step password."
                except Exception as exc:
                    two_step_error = f"Could not rotate 2-Step password: {exc}"

        await release_pooled_client(key)
        return {
            "ok": True,
            "new_device_logged_in": False,
            "new_device_info": None,
            "active_sessions_count": active_count,
            "otp_exposed": otp_exposed,
            "two_step_rotated": two_step_rotated,
            "new_two_step_password": new_password,
            "new_two_step_hint": new_hint if two_step_rotated else "",
            "two_step_error": two_step_error,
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
