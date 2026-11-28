"""Attenuated HMAC-chained capability tokens for multi-agent delegation."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import List, Optional, Set


@dataclass
class DelegationToken:
    token_id: str
    principal: str
    expires_at: float
    caveats: List[dict] = field(default_factory=list)
    signature: str = ""


@dataclass
class VerificationOutcome:
    valid: bool
    principal: str
    effective_actions: Set[str]
    reason: str


class DelegationAuthority:
    """Mints, attenuates, revokes, and verifies chained HMAC agent capability tokens."""

    def __init__(self, secret_key: bytes):
        if len(secret_key) < 8:
            raise ValueError("secret_key must be at least 8 bytes")
        self._secret = secret_key
        self._revoked_ids: Set[str] = set()

    @staticmethod
    def _mac(key: bytes, payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(key, raw, hashlib.sha256).hexdigest()

    def mint_root(
        self,
        principal: str,
        allowed_actions: List[str],
        ttl_seconds: float = 300.0,
        now: Optional[float] = None,
    ) -> DelegationToken:
        current = time.time() if now is None else now
        tid = f"dlg_{secrets.token_hex(8)}"
        expires = current + ttl_seconds
        base_cav = {"allowed_actions": sorted(set(allowed_actions)), "hop": 0}
        sig = self._mac(self._secret, {"id": tid, "principal": principal, "exp": expires, "cav": base_cav})
        return DelegationToken(token_id=tid, principal=principal, expires_at=expires, caveats=[base_cav], signature=sig)

    def attenuate(
        self,
        token: DelegationToken,
        allowed_actions: Optional[List[str]] = None,
        max_hops: Optional[int] = None,
    ) -> DelegationToken:
        new_cav = {"hop": len(token.caveats)}
        if allowed_actions is not None:
            new_cav["allowed_actions"] = sorted(set(allowed_actions))
        if max_hops is not None:
            new_cav["max_hops"] = max_hops
        prev_key = bytes.fromhex(token.signature)
        new_sig = self._mac(prev_key, new_cav)
        return DelegationToken(
            token_id=token.token_id,
            principal=token.principal,
            expires_at=token.expires_at,
            caveats=list(token.caveats) + [new_cav],
            signature=new_sig,
        )

    def revoke(self, token_id: str) -> None:
        self._revoked_ids.add(token_id)

    def verify(
        self,
        token: DelegationToken,
        required_action: str,
        now: Optional[float] = None,
    ) -> VerificationOutcome:
        if token.token_id in self._revoked_ids:
            return VerificationOutcome(False, token.principal, set(), "Token revoked")
        current = time.time() if now is None else now
        if current > token.expires_at:
            return VerificationOutcome(False, token.principal, set(), "Token expired")
        if not token.caveats:
            return VerificationOutcome(False, token.principal, set(), "Missing root caveat")

        # Recompute HMAC chain
        sig = self._mac(
            self._secret,
            {"id": token.token_id, "principal": token.principal, "exp": token.expires_at, "cav": token.caveats[0]},
        )
        for cav in token.caveats[1:]:
            sig = self._mac(bytes.fromhex(sig), cav)
        if not hmac.compare_digest(sig, token.signature):
            return VerificationOutcome(False, token.principal, set(), "Invalid HMAC chain signature")

        # Intersect caveats monotonically (can only shrink, never expand)
        effective: Optional[Set[str]] = None
        hop_count = len(token.caveats) - 1
        for cav in token.caveats:
            if "allowed_actions" in cav:
                act_set = set(cav["allowed_actions"])
                effective = act_set if effective is None else (effective & act_set)
            if "max_hops" in cav and hop_count > int(cav["max_hops"]):
                return VerificationOutcome(False, token.principal, set(), "Max delegation hops exceeded")

        eff = effective or set()
        if required_action not in eff:
            return VerificationOutcome(False, token.principal, eff, f"Action '{required_action}' denied by attenuated caveats")
        return VerificationOutcome(True, token.principal, eff, "Authorized")
