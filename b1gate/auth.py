"""Server-side identity & role resolver (rejects bare client-supplied role overrides)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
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
        payload = {
            "actor": actor,
            "role": role,
            "tenant_id": tenant_id,
            "exp": int(time.time()) + ttl_seconds,
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"b1.{payload_b64}.{sig}"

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
        return AuthenticatedCaller(
            actor=str(payload["actor"]),
            role=str(payload["role"]),
            tenant_id=str(payload.get("tenant_id", "saffron_in")),
            auth_method="signed_token",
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
