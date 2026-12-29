"""
Your Partner AI — Day-1 Zero-Trust FastAPI Gateway & Multi-Provider Proxy
Hardened per Pre-Launch Security, PQC-Readiness & Compliance Audits.

Run locally:
  pip install fastapi uvicorn httpx python-jose[cryptography] pydantic
  uvicorn backend_main:app --reload --port 8000
"""

from __future__ import annotations

import ipaddress
import os
import random
import socket
import time
import asyncio
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------
# 1. ENVIRONMENT CONFIG (NEVER expose these keys to frontend/HTML)
# ---------------------------------------------------------------------
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
JWT_ISSUER = os.environ.get("JWT_ISSUER", f"{SUPABASE_URL}/auth/v1" if SUPABASE_URL else "")
JWKS_URL = f"{JWT_ISSUER}/.well-known/jwks.json" if JWT_ISSUER else ""
JWT_AUDIENCE = os.environ.get("JWT_AUDIENCE", "authenticated")
ALLOWED_ALGS = [a.strip() for a in os.environ.get("JWT_ALGS", "ES256,RS256").split(",") if a.strip()]
ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000").split(",") if o.strip()]

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")

app = FastAPI(title="Your Partner AI — Secure API Gateway", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,  # NEVER "*" with allow_credentials=True
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
    max_age=600,
)

security = HTTPBearer(auto_error=True)

# ---------------------------------------------------------------------
# 2. PQC-READY CRYPTO ABSTRACTION (Crypto-Agility Interface)
# ---------------------------------------------------------------------
class CryptoProvider:
    """Interface allowing future migration to NIST ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."""
    def generate_data_key(self) -> bytes:
        raise NotImplementedError
    def encrypt_envelope(self, plaintext: bytes, key_version: int = 1) -> Dict[str, Any]:
        raise NotImplementedError
    def decrypt_envelope(self, envelope: Dict[str, Any]) -> bytes:
        raise NotImplementedError


# ---------------------------------------------------------------------
# 3. JWKS CACHE & STRICT JWT VALIDATION (user_id from `sub` ONLY)
# ---------------------------------------------------------------------
_JWKS_CACHE: Dict[str, Any] = {"keys": [], "fetched_at": 0.0}
JWKS_TTL_SECONDS = 300


async def _get_jwks() -> Dict[str, Any]:
    now = time.time()
    if _JWKS_CACHE["keys"] and (now - _JWKS_CACHE["fetched_at"] < JWKS_TTL_SECONDS):
        return _JWKS_CACHE
    if not JWKS_URL:
        raise HTTPException(status_code=503, detail="JWT issuer not configured")
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(JWKS_URL)
        r.raise_for_status()
        data = r.json()
    _JWKS_CACHE["keys"] = data.get("keys", [])
    _JWKS_CACHE["fetched_at"] = now
    return _JWKS_CACHE


async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> Dict[str, Any]:
    token = credentials.credentials
    try:
        jwks = await _get_jwks()
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Disallowed JWT algorithm")
        kid = header.get("kid")
        key = next((k for k in jwks["keys"] if k.get("kid") == kid), None)
        if not key:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown signing key")
        payload = jwt.decode(
            token,
            key,
            algorithms=ALLOWED_ALGS,
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
        )
        sub = payload.get("sub")
        if not sub:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing subject")
        return {"user_id": sub, "role": payload.get("role", "authenticated")}
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")


# ---------------------------------------------------------------------
# 4. SSRF GUARD (HTTPS only + DNS resolution + private IP blocking)
# ---------------------------------------------------------------------
def validate_safe_https_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Only valid HTTPS URLs are permitted")
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Hostname could not be resolved")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise HTTPException(status_code=403, detail="Blocked private/metadata IP destination (SSRF guard)")
    return url


# ---------------------------------------------------------------------
# 5. CIRCUIT BREAKER & 429 RECOVERY FOR PROVIDERS
# ---------------------------------------------------------------------
class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, cooldown_seconds: int = 60):
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.failures = 0
        self.opened_at: Optional[float] = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if (time.time() - self.opened_at) >= self.cooldown_seconds:
            return True  # HALF-OPEN probe
        return False

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = time.time()


BREAKERS: Dict[str, CircuitBreaker] = {
    "gemini": CircuitBreaker(),
    "groq": CircuitBreaker(),
    "openrouter": CircuitBreaker(),
}


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=12000)
    provider: str = Field(default="auto")


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "providers": {
            "gemini": {"configured": bool(GEMINI_API_KEY), "circuit_open": BREAKERS["gemini"].opened_at is not None},
            "groq": {"configured": bool(GROQ_API_KEY), "circuit_open": BREAKERS["groq"].opened_at is not None},
            "openrouter": {"configured": bool(OPENROUTER_API_KEY), "circuit_open": BREAKERS["openrouter"].opened_at is not None},
        },
    }


async def _call_provider(prov: str, prompt: str, api_key: str) -> str:
    async with httpx.AsyncClient(timeout=30.0) as client:
        if prov == "gemini":
            url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
            r = await client.post(
                url,
                headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
            r.raise_for_status()
            data = r.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]
        if prov == "groq":
            url = "https://api.groq.com/openai/v1/chat/completions"
            r = await client.post(
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": "llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        if prov == "openrouter":
            url = "https://openrouter.ai/api/v1/chat/completions"
            r = await client.post(
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": "meta-llama/llama-3.3-70b-instruct:free",
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
    raise ValueError(f"Unknown provider: {prov}")


@app.post("/api/chat")
async def chat_proxy(body: ChatRequest, user: Dict[str, Any] = Depends(get_current_user)):
    order: List[str] = (
        [body.provider] if body.provider in BREAKERS else ["gemini", "groq", "openrouter"]
    )
    for prov in order:
        br = BREAKERS[prov]
        if not br.allow():
            continue
        api_key = {"gemini": GEMINI_API_KEY, "groq": GROQ_API_KEY, "openrouter": OPENROUTER_API_KEY}[prov]
        if not api_key:
            continue
        try:
            reply_text = await _call_provider(prov, body.prompt, api_key)
            br.record_success()
            return {
                "provider": prov,
                "user_id": user["user_id"],
                "ai_label": "AI-generated response",
                "reply": reply_text,
            }
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 429:
                br.record_failure()
                continue
            br.record_failure()
            continue
        except Exception:
            br.record_failure()
            continue

    raise HTTPException(
        status_code=429,
        detail="All configured AI providers are temporarily unavailable or cooling down.",
        headers={"Retry-After": "60"},
    )

@app.post("/api/transcribe")
async def transcribe_audio(file: UploadFile = File(...)):
    """Auto-detects Bengali, English, Hindi & mixed speech via Groq Whisper (no forced lang)."""
    if not GROQ_API_KEY:
        raise HTTPException(status_code=503, detail="GROQ_API_KEY not configured on server.")
    audio_bytes = await file.read()
    if not audio_bytes or len(audio_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Audio file empty or too large (max 15 MB).")
    filename = file.filename or "voice.webm"
    mime = file.content_type or "audio/webm"
    async with httpx.AsyncClient(timeout=45.0) as client:
        r = await client.post(
            "https://api.groq.com/openai/v1/audio/transcriptions",
            headers={"Authorization": f"Bearer {GROQ_API_KEY}"},
            data={"model": "whisper-large-v3-turbo", "response_format": "json"},
            files={"file": (filename, audio_bytes, mime)},
        )
        if r.status_code != 200:
            raise HTTPException(status_code=r.status_code, detail=r.text[:300])
        return {"text": r.json().get("text", "").strip()}
