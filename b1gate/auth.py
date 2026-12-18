"""Server-side identity & role resolver (rejects bare client-supplied role overrides)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class AuthenticationError(PermissionError):
    """Raised when caller credentials are missing, invalid, or expired."""

    def __init__(self, message: str, reason_code: str = "AUTH_REQUIRED") -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass(frozen=True)
class AuthenticatedCaller:
    actor: str
    role: str
    tenant_id: str
    auth_method: str
    jti: str = ""


class AuthResolver:
    """Resolves caller identity & role strictly from env-backed API keys or signed tokens."""

    def __init__(self, users_path: Path | str, signing_secret: str | None = None) -> None:
        self.users_path = Path(users_path)
        env_secret = signing_secret or os.environ.get("B1_AUTH_SECRET")
        if env_secret:
            self._secret = env_secret.encode("utf-8")
        elif os.environ.get("VERCEL_DEPLOYMENT_ID") or os.environ.get("VERCEL"):
            # Consistent across all serverless instances of the same Vercel deployment
            dep_seed = f"{os.environ.get('VERCEL_DEPLOYMENT_ID', 'vercel')}:{os.environ.get('VERCEL_URL', 'b1gate')}"
            self._secret = hashlib.sha256(dep_seed.encode("utf-8")).digest()
        else:
            self._secret = secrets.token_bytes(32)
        self._api_keys: dict[str, dict[str, str]] = {}
        self._runtime_keys: dict[str, dict[str, str]] = {}
        self._users_by_actor: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        self._revoked_jtis: dict[str, float] = {}
        self._active_sessions: dict[str, dict[str, Any]] = {}
        self._failed_logins: dict[str, list[float]] = {}
        self._lockouts: dict[str, float] = {}
        self.reload()

    def reload(self) -> None:
        with self.users_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        users_raw = data.get("users", [])
        api_keys: dict[str, dict[str, str]] = dict(self._runtime_keys)
        by_actor: dict[str, dict[str, str]] = {r["actor"]: r for r in self._runtime_keys.values()}

        if isinstance(users_raw, list):
            for rec in users_raw:
                actor = rec["actor"]
                by_actor[actor] = rec
                env_name = rec.get("api_key_env")
                key_val = os.environ.get(env_name, "") if env_name else ""
                if key_val:
                    api_keys[key_val] = rec
        elif isinstance(users_raw, dict):
            for key_val, rec in users_raw.items():
                api_keys[key_val] = rec
                by_actor[rec["actor"]] = rec

        self._api_keys = api_keys
        self._users_by_actor = by_actor

    def register_runtime_key(self, api_key: str, *, actor: str, role: str, tenant_id: str = "saffron_in") -> None:
        """Register an ephemeral API key in memory (primarily for isolated tests)."""
        rec = {"actor": actor, "role": role, "tenant_id": tenant_id}
        self._runtime_keys[api_key] = rec
        self._api_keys[api_key] = rec
        self._users_by_actor[actor] = rec

    def issue_signed_token(
        self, actor: str, role: str, tenant_id: str = "saffron_in", ttl_seconds: int = 3600
    ) -> str:
        now = int(time.time())
        jti = secrets.token_hex(12)
        payload = {
            "actor": actor,
            "role": role,
            "tenant_id": tenant_id,
            "jti": jti,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        with self._lock:
            self._active_sessions[jti] = {
                "jti": jti,
                "actor": actor,
                "role": role,
                "tenant_id": tenant_id,
                "issued_at": now,
                "expires_at": now + ttl_seconds,
                "revoked": False,
            }
        return f"b1.{payload_b64}.{sig}"

    def revoke_token(self, token_or_jti: str) -> bool:
        """Revoke a signed token (full token string or jti) until its expiry."""
        jti = token_or_jti
        if token_or_jti.startswith("b1."):
            try:
                payload = json.loads(base64.urlsafe_b64decode(token_or_jti.split(".")[1].encode("ascii")))
                jti = str(payload.get("jti", ""))
            except Exception:
                return False
        if not jti:
            return False
        with self._lock:
            self._revoked_jtis[jti] = time.time() + 86400
            if jti in self._active_sessions:
                self._active_sessions[jti]["revoked"] = True
        return True

    def list_sessions(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            return [
                dict(s)
                for s in self._active_sessions.values()
                if s["expires_at"] >= now and not s["revoked"]
            ]

    def check_lockout(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            until = self._lockouts.get(key, 0.0)
            if until > now:
                return True
            self._lockouts.pop(key, None)
            return False

    def record_failed_login(self, key: str, max_attempts: int = 5, window_sec: int = 300, lock_sec: int = 120) -> bool:
        now = time.time()
        with self._lock:
            attempts = [t for t in self._failed_logins.get(key, []) if now - t <= window_sec]
            attempts.append(now)
            self._failed_logins[key] = attempts
            if len(attempts) >= max_attempts:
                self._lockouts[key] = now + lock_sec
                return True
            return False

    def clear_failed_logins(self, key: str) -> None:
        with self._lock:
            self._failed_logins.pop(key, None)
            self._lockouts.pop(key, None)

    @staticmethod
    def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
        """Verify 6-digit RFC 6238 TOTP code using Python stdlib only."""
        if not code or not code.isdigit() or len(code) != 6:
            return False
        padded = secret_b32.strip().upper() + "=" * ((8 - len(secret_b32.strip()) % 8) % 8)
        try:
            key = base64.b32decode(padded, casefold=True)
        except Exception:
            return False
        counter = int(time.time()) // 30
        for offset in range(-window, window + 1):
            msg = struct.pack(">Q", counter + offset)
            digest = hmac.new(key, msg, hashlib.sha1).digest()
            pos = digest[-1] & 0x0F
            truncated = struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF
            if f"{truncated % 1000000:06d}" == code:
                return True
        return False

    def verify_signed_token(self, token: str) -> AuthenticatedCaller:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "b1":
            raise AuthenticationError("Malformed signed session token.", "AUTH_INVALID_TOKEN")
        _, payload_b64, sig = parts
        expected_sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise AuthenticationError("Invalid token signature.", "AUTH_BAD_SIGNATURE")
        try:
            payload: dict[str, Any] = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")))
        except Exception as exc:
            raise AuthenticationError("Corrupt token payload.", "AUTH_INVALID_TOKEN") from exc
        if int(payload.get("exp", 0)) < int(time.time()):
            raise AuthenticationError("Session token expired.", "AUTH_EXPIRED")
        jti = str(payload.get("jti", ""))
        with self._lock:
            if jti and jti in self._revoked_jtis:
                raise AuthenticationError("Session token has been revoked.", "AUTH_REVOKED")
        return AuthenticatedCaller(
            actor=str(payload["actor"]),
            role=str(payload["role"]),
            tenant_id=str(payload.get("tenant_id", "saffron_in")),
            auth_method="signed_token",
            jti=jti,
        )

    def authenticate(
        self,
        *,
        authorization: str | None = None,
        api_key: str | None = None,
        claimed_role: str | None = None,
    ) -> AuthenticatedCaller:
        """Authenticate caller and reject any unauthenticated or mismatched role claim."""
        caller: AuthenticatedCaller | None = None

        if api_key and api_key in self._api_keys:
            rec = self._api_keys[api_key]
            caller = AuthenticatedCaller(
                actor=rec["actor"],
                role=rec["role"],
                tenant_id=rec.get("tenant_id", "saffron_in"),
                auth_method="api_key",
            )
        elif authorization:
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() == "bearer" and token:
                if token in self._api_keys:
                    rec = self._api_keys[token]
                    caller = AuthenticatedCaller(
                        actor=rec["actor"],
                        role=rec["role"],
                        tenant_id=rec.get("tenant_id", "saffron_in"),
                        auth_method="bearer_key",
                    )
                else:
                    caller = self.verify_signed_token(token)

        if caller is None:
            raise AuthenticationError(
                "Missing or invalid server-side credentials (API key or signed Bearer token required).",
                "AUTH_REQUIRED",
            )

        if claimed_role and claimed_role != caller.role:
            raise AuthenticationError(
                f"Role override rejected: caller '{caller.actor}' is '{caller.role}', cannot claim '{claimed_role}'.",
                "ROLE_OVERRIDE_BLOCKED",
            )

        return caller
