"""Short-lived handles to explicit native workspace reviews (no saved prompts or actions)."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass

from backend.workspaces.manifest_policy import ManifestReapprovalPreview


@dataclass(frozen=True)
class ReviewIdentity:
    workspace_id: str
    registry: str
    revision: str

    @classmethod
    def from_preview(cls, preview: ManifestReapprovalPreview | None) -> ReviewIdentity | None:
        if not preview or preview.blocking_errors or not preview.has_changes or not preview.manifest_changes:
            return None
        snap = preview.snapshot
        if (not snap or snap.root_identity is None or not snap.root_path or not snap.state_fingerprint
                or not snap.plan_fingerprint or not snap.proposal_fingerprint):
            return None
        # plan_fingerprint binds all manifest digests and proposed settings; never retain their contents.
        packed = json.dumps([snap.root_path, snap.root_identity, snap.plan_fingerprint, snap.proposal_fingerprint])
        return cls(preview.workspace_id, snap.state_fingerprint, hashlib.sha256(packed.encode()).hexdigest())


class DeferredManifestReviews:
    """GUI-thread-only, bounded, non-persistent and incapable of executing an action."""

    MAX_ITEMS = 16
    TTL_SECONDS = 15 * 60

    def __init__(self) -> None:
        self._tickets: dict[str, tuple[ReviewIdentity, float]] = {}

    def clear(self) -> None:
        self._tickets.clear()

    def active(self) -> dict[str, ReviewIdentity]:
        now = time.monotonic()
        self._tickets = {k: v for k, v in self._tickets.items() if v[1] > now}
        return {k: v[0] for k, v in self._tickets.items()}

    def forget(self, workspace_id: str) -> None:
        self._tickets = {k: v for k, v in self._tickets.items() if v[0].workspace_id != workspace_id}

    def defer(self, identity: ReviewIdentity) -> None:
        self.active()
        self.forget(identity.workspace_id)
        if len(self._tickets) >= self.MAX_ITEMS:
            self._tickets.pop(next(iter(self._tickets)))
        self._tickets[secrets.token_urlsafe(18)] = (identity, time.monotonic() + self.TTL_SECONDS)

    def reconcile(self, registry: str) -> None:
        self._tickets = {k: v for k, v in self._tickets.items() if v[0].registry == registry}

    def take(self, key: str) -> tuple[ReviewIdentity, float] | None:
        if not isinstance(key, str) or len(key) != 24:
            return None
        self.active()
        return self._tickets.pop(key, None)
