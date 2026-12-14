"""One verified document, one read-only Codex turn, one short-lived receipt.

The host owns the provider boundary. No workspace, command line, account state,
local path, client token, previous transcript or session selector crosses it.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from app.core.secret_store import SecretStore

if TYPE_CHECKING:
    from backend.workspaces.manager import WorkspaceManager
    from backend.workspaces.models import WorkspaceProfile

DOCUMENTS = ("README.md", "CHANGELOG.md", "pyproject.toml", "package.json")
QUESTIONS = {
    "setup": "Which installation steps are missing or ambiguous?",
    "consistency": "What contradictions or unclear requirements does the document contain?",
    "summary": "Summarize the project and its prerequisites. State what the document cannot establish.",
}
MAX_DOCUMENT = 16384
MAX_OUTPUT = 65536
MAX_ANSWER = 4096
RUN_SECONDS = 60
RECEIPT_SECONDS = 300
_DENIED = "Review unavailable"
_TERMINAL = frozenset(("completed", "failed", "offline", "missing", "timeout", "unsupported", "cancelled", "awaiting"))


class ReviewError(ValueError):
    """Invalid request or unverified terminal response."""


@dataclass(frozen=True)
class Principal:
    client_id: str
    issuer: str
    resource: str
    profile: str
    session: str = field(repr=False)

    def check(self) -> None:
        if self is LOCAL:
            return
        if (not self.client_id.strip() or self.client_id.strip().casefold() == "owner"
                or not self.issuer or not self.resource or not self.session
                or self.profile not in ("allowlist", "full")):
            raise PermissionError(_DENIED)

    def live(self, approvals: Any) -> bool:
        try:
            self.check()
            return bool(
                self is not LOCAL and approvals and self.issuer == approvals.store.issuer
                and self.resource == approvals.store.resource_url
                and self.profile == _eligible(approvals, self.client_id)
                and approvals.store.access_session_active(self.client_id, self.session)
            )
        except (PermissionError, RuntimeError, ValueError, OSError):
            return False


LOCAL = Principal("owner", "", "", "full", "")


def _fingerprint(profile: WorkspaceProfile) -> str:
    data = json.dumps(profile.to_dict(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


class _Once:
    """In-memory grants and receipts remain single-use across service instances."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spent = False

    def __call__(self) -> bool:
        with self._lock:
            if self._spent:
                return False
            self._spent = True
            return True


@dataclass(frozen=True)
class Grant:
    workspace_id: str
    fingerprint: str
    principal: Principal
    document: str
    expires: float
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))
    provider: str = "codex"
    claim: Callable[[], bool] = field(default_factory=_Once, repr=False, compare=False)

    @classmethod
    def bind(cls, profile: WorkspaceProfile, principal: Principal, document: str, *, expires: float) -> Grant:
        principal.check()
        if document not in DOCUMENTS or not math.isfinite(expires):
            raise ReviewError("Invalid review scope")
        return cls(profile.workspace_id, _fingerprint(profile), principal, document, expires)


def review_document(manager: WorkspaceManager, grant: Grant) -> dict:
    """Use workspace handle verification, exclusions and the same redaction as read_file."""
    actor = grant.principal
    actor.check()
    if grant.document not in DOCUMENTS:
        raise PermissionError(_DENIED)
    profile = manager._authorize(
        grant.workspace_id, client_id=actor.client_id, client_profile=actor.profile, required=("read",)
    )
    if (not profile.enabled or _fingerprint(profile) != grant.fingerprint
            or (actor is LOCAL and not profile.permissions.read)
            or (actor is not LOCAL and actor.client_id not in profile.allowed_clients)):
        raise PermissionError(_DENIED)
    doc = manager.read_file(
        grant.workspace_id, grant.document, client_id=actor.client_id,
        client_profile=actor.profile, max_lines=200,
    )
    content = doc["content"]
    if (not content.strip() or doc["path"] != grant.document or doc["workspace_id"] != grant.workspace_id
            or manager.store.get_workspace(grant.workspace_id) != profile):
        raise ReviewError("Document unavailable")
    text = content.encode("utf8")[:MAX_DOCUMENT].decode("utf8", "ignore")
    return {"content": text, "sha256": doc["sha256"], "truncated": bool(doc["has_more"] or text != content)}


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ReviewError("Ambiguous response")
        obj[key] = value
    return obj


def _json_frame(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > MAX_OUTPUT:
        raise ReviewError("Invalid frame")
    try:
        obj = json.loads(raw.decode("utf8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        raise ReviewError("Malformed response") from exc
    if not isinstance(obj, dict):
        raise ReviewError("Invalid event")
    return obj


class ReviewHandshake:
    """One in-memory initialization transcript. No transport, prompt, tools or model turn.

    A synthetic channel can hand this receipt to the review service instead of
    a completed answer. Even a verified thread is never a completed review.
    """

    def __init__(self) -> None:
        self._stage = "new"
        self._request = secrets.token_hex(16)
        self._take = _Once()

    def begin(self) -> dict:
        if self._stage != "new":
            raise ReviewError("Handshake already started")
        self._stage = "initialize"
        return {"method": "initialize", "id": self._request, "params": {
            "clientInfo": {"name": "mcp_review_fixture", "title": "Offline review test", "version": "1"},
        }}

    def receive(self, raw: bytes) -> tuple[dict, ...]:
        step, self._stage = self._stage, "failed"
        if step not in ("initialize", "thread"):
            return ()
        try:
            msg = _json_frame(raw)
        except ReviewError:
            return ()
        result = msg.get("result")
        if set(msg) != {"id", "result"} or msg["id"] != self._request or not isinstance(result, dict):
            return ()
        if step == "initialize":
            agent = result.get("userAgent")
            if set(result) != {"userAgent"} or not isinstance(agent, str) or not agent.strip() or len(agent) > 512:
                return ()
            self._stage = "thread"
            self._request = secrets.token_hex(16)
            return (
                {"method": "initialized", "params": {}},
                {"method": "thread/start", "id": self._request, "params": {"ephemeral": True}},
            )
        thread = result.get("thread")
        if set(result) != {"thread"} or not isinstance(thread, dict) or set(thread) != {"id"}:
            return ()
        uid = thread["id"]
        if isinstance(uid, str) and re.fullmatch(r"[0-9a-zA-Z_-]{1,128}", uid):
            self._stage = "awaiting"
        return ()

    def take(self) -> str:
        if not self._take():
            raise ReviewError("Handshake already consumed")
        step, self._stage = self._stage, "spent"
        return "awaiting" if step == "awaiting" else "failed"


class Runner(Protocol):
    """Only a trusted, sealed host adapter may implement this boundary.

    It must enforce no tools/hooks, sandbox + network isolation, a fresh profile,
    bounded stdout and hard cancellation of the entire process tree.
    """

    def readiness(self) -> str: ...
    def run(self, payload: bytes, stop: threading.Event) -> tuple[int, bytes] | ReviewHandshake: ...


def decode_turn(raw: bytes) -> str:
    """Accept exactly one successful, text-only codex exec --json turn."""
    if len(raw) > MAX_OUTPUT:
        raise ReviewError("Oversize response")
    rows = [_json_frame(line) for line in raw.splitlines() if line.strip()]
    if [row.get("type") for row in rows] != ["thread.started", "turn.started", "item.completed", "turn.completed"]:
        raise ReviewError("Unverified turn")
    item = rows[2].get("item")
    thread_id = rows[0].get("thread_id")
    if (not isinstance(thread_id, str) or not re.fullmatch(r"[0-9a-zA-Z_-]{1,128}", thread_id)
            or any(row.get("thread_id", thread_id) != thread_id for row in rows)
            or not isinstance(item, dict) or item.get("type") != "agent_message"
            or item.get("phase") not in (None, "final_answer")
            or rows[-1].get("status", "completed") != "completed"
            or any(row.get("error") is not None for row in (*rows, item))):
        raise ReviewError("Invalid turn")
    answer = item.get("text")
    if not isinstance(answer, str) or not answer.strip() or len(answer) > MAX_ANSWER:
        raise ReviewError("Invalid answer")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]", answer):
        raise ReviewError("Unsafe text")
    return answer.strip()


@dataclass
class _Job:
    grant: Grant
    created: float
    uid: str = field(default_factory=lambda: secrets.token_hex(16))
    state: str = "accepted"
    stop: threading.Event = field(default_factory=threading.Event)
    answer: str = ""
    revision: str = ""
    truncated: bool = False

    def receipt(self, include_result: bool) -> dict:
        out: dict[str, object] = {
            "review_id": self.uid, "state": self.state, "workspace_id": self.grant.workspace_id,
            "document": self.grant.document, "provider": "codex",
        }
        if self.revision:
            out.update(sha256=self.revision, truncated=self.truncated)
        if include_result and self.state == "completed":
            out["answer"] = self.answer
        return out


class CodexReviews:
    """Single-slot, memory-only channel; no queue, resume or implicit provider."""

    def __init__(
        self, manager: WorkspaceManager, grant: Callable[[Principal], Grant | None] = lambda _: None,
        runner: Runner | None = None, *, clock: Callable[[], float] = time.time,
        live: Callable[[Principal], bool] = lambda actor: True,
    ):
        self.manager = manager
        self._grant = grant
        self._runner = runner
        self._live = live
        self._clock = clock
        self._lock = threading.RLock()
        self._job: _Job | None = None
        self._thread: threading.Thread | None = None
        self._closed = False
        self._expiry: threading.Timer | None = None

    def readiness(self) -> str:
        # A CLI on PATH or successful sandbox probe alone is not a sealed runner.
        if self._runner is None:
            return "unsupported"
        try:
            state = self._runner.readiness()
        except OSError:
            return "offline"
        return state if state in ("ready", "offline", "missing") else "unsupported"

    def _authorize(self, grant: Grant, actor: Principal, workspace: str) -> None:
        actor.check()
        if (self._closed or grant.provider != "codex" or grant.principal != actor
                or grant.workspace_id != workspace or grant.document not in DOCUMENTS
                or not math.isfinite(grant.expires) or grant.expires <= self._clock() or not self._live(actor)):
            raise PermissionError(_DENIED)
        profile = self.manager._authorize(
            workspace, client_id=actor.client_id, client_profile=actor.profile, required=("read",)
        )
        if (not profile.enabled or _fingerprint(profile) != grant.fingerprint
                or (actor is LOCAL and not profile.permissions.read)
                or (actor is not LOCAL and actor.client_id not in profile.allowed_clients)):
            raise PermissionError(_DENIED)

    def _expire(self, job: _Job) -> None:
        with self._lock:
            if self._job is job:
                self._discard()

    def _discard(self) -> None:
        if self._expiry:
            self._expiry.cancel()
            self._expiry = None
        if self._job:
            self._job.answer = ""
            self._job.stop.set()
            self._job = None

    def _check(self, job: _Job) -> None:
        if job is not self._job:
            raise PermissionError(_DENIED)
        try:
            if self._grant(job.grant.principal) != job.grant or self._clock() - job.created >= RECEIPT_SECONDS:
                raise PermissionError(_DENIED)
            self._authorize(job.grant, job.grant.principal, job.grant.workspace_id)
        except Exception as exc:
            self._discard()
            raise PermissionError(_DENIED) from exc
        if job.state not in _TERMINAL and self._clock() - job.created >= RUN_SECONDS:
            job.stop.set()
            job.state = "timeout"

    def call(self, actor: Principal, workspace_id: str, operation: str, *, brief: str = "", review_id: str = "") -> dict:
        actor.check()
        if not isinstance(workspace_id, str) or not 1 <= len(workspace_id) <= 128:
            raise ReviewError("Expected a workspace ID")
        with self._lock:
            if operation == "start":
                if review_id or not isinstance(brief, str) or brief not in QUESTIONS:
                    raise ReviewError("Choose one review brief")
                return self._start(actor, workspace_id, brief)
            if (operation not in ("status", "result") or brief or not isinstance(review_id, str)
                    or not re.fullmatch("[0-9a-f]{32}", review_id)):
                raise ReviewError("Expected an exact review ID")
            job = self._job
            if (not job or job.grant.principal != actor or job.grant.workspace_id != workspace_id
                    or not secrets.compare_digest(job.uid, review_id)):
                raise PermissionError(_DENIED)
            self._check(job)
            return job.receipt(operation == "result")

    def _start(self, actor: Principal, workspace: str, brief: str) -> dict:
        grant = self._grant(actor)
        if grant is None or self._closed:
            return {"state": "disabled"}
        self._authorize(grant, actor, workspace)
        if self._thread and self._thread.is_alive():
            return {"state": "busy"}
        ready = self.readiness()
        if ready != "ready":
            return {"state": ready}
        if not grant.claim():
            return {"state": "spent"}
        self._discard()
        job = self._job = _Job(grant, self._clock())
        self._thread = threading.Thread(target=self._run, args=(job, brief), name="codex-review", daemon=True)
        age_limit = min(RECEIPT_SECONDS, grant.expires - job.created)
        self._expiry = threading.Timer(max(0, age_limit), self._expire, (job,))
        self._expiry.daemon = True
        self._expiry.start()
        self._thread.start()
        return job.receipt(False)

    def _run(self, job: _Job, brief: str) -> None:
        timer = threading.Timer(RUN_SECONDS, self._timeout, (job,))
        timer.daemon = True
        timer.start()
        try:
            self._execute(job, brief)
        except CancelledError:
            self._finish(job, "cancelled")
        except TimeoutError:
            self._finish(job, "timeout")
        except ConnectionError:
            self._finish(job, "offline")
        except Exception:
            # No provider stderr, paths or document excerpts in logs or receipts.
            self._finish(job, "failed")
        finally:
            timer.cancel()

    def _timeout(self, job: _Job) -> None:
        with self._lock:
            if job is self._job and job.state not in _TERMINAL:
                job.stop.set()
                job.state = "timeout"

    def _execute(self, job: _Job, brief: str) -> None:
        grant = job.grant
        with self._lock:
            self._check(job)
            if job.stop.is_set():
                return
            job.state = "running"
        doc = review_document(self.manager, grant)
        text = doc["content"]
        payload = json.dumps({
            "document": grant.document, "question": QUESTIONS[brief], "content": text,
        }, ensure_ascii=False).encode("utf8")
        if len(payload) > MAX_DOCUMENT * 2:
            raise ReviewError("Oversize document")
        with self._lock:
            self._check(job)
            if job.stop.is_set() or self._runner is None:
                return
            job.revision = doc["sha256"]
            job.truncated = doc["truncated"]
        response = self._runner.run(payload, job.stop)
        if isinstance(response, ReviewHandshake):
            self._finish(job, response.take())
            return
        code, raw = response
        if code != 0:
            raise ReviewError("Provider error")
        answer = self.manager.redactor.redact_text(decode_turn(raw))
        if not answer.strip() or len(answer) > MAX_ANSWER:
            raise ReviewError("Invalid result")
        self._finish(job, "completed", answer)

    def _finish(self, job: _Job, state: str, answer: str = "") -> None:
        with self._lock:
            try:
                self._check(job)
            except PermissionError:
                return
            if job.state in _TERMINAL:
                return
            job.state = "cancelled" if job.stop.is_set() else state
            job.answer = answer if job.state == "completed" else ""

    def wait(self, seconds: float) -> bool:
        thread = self._thread
        if thread:
            thread.join(seconds)
        return not (thread and thread.is_alive())

    def discard(self) -> None:
        with self._lock:
            self._discard()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._discard()


def _eligible(approvals: Any, client_id: str) -> str:
    if (not isinstance(client_id, str) or not client_id.strip() or client_id.strip().casefold() == "owner"
            or not approvals or approvals.emergency_stopped() or not approvals.client_approved(client_id)):
        raise PermissionError(_DENIED)
    profile = approvals.profile_for(client_id)
    policy = approvals.client_tool_policy(client_id)
    only = set(policy["allowed_tools_only"])
    denied = set(policy["denied_tools"])
    required = {"codex_review", "workspace_read_file"}
    if profile not in ("allowlist", "full") or not required <= only or denied & (required | {"*"}):
        raise PermissionError(_DENIED)
    return profile


def oauth_principal(approvals: Any, token: Any) -> Principal:
    """Bind to the verified request, not to a client-supplied identifier or label."""
    if not token or "mcp:read" not in (token.scopes or ()) or not token.token:
        raise PermissionError(_DENIED)
    mode = _eligible(approvals, token.client_id)
    store = approvals.store
    if not token.resource or token.resource.rstrip("/") != store.resource_url:
        raise PermissionError(_DENIED)
    verified = store.get_token(token.token, "access")
    if not verified or verified.client_id != token.client_id or "mcp:read" not in verified.scopes:
        raise PermissionError(_DENIED)
    actor = Principal(token.client_id, store.issuer, store.resource_url, mode,
                      hashlib.sha256(token.token.encode("utf8")).hexdigest())
    if not actor.live(approvals):
        raise PermissionError(_DENIED)
    return actor


class ReviewLease:
    """Owner-only, short-lived opt-in. Workspace import/export never carries this grant."""

    def __init__(self, manager: WorkspaceManager):
        self.manager = manager
        self.directory = manager.store.path.parent / "codex-review"

    def _vault(self) -> SecretStore:
        return SecretStore(self.directory, use_credman=False)

    def _record(self) -> dict:
        if not self.directory.is_dir() or self.directory.resolve() != self.directory:
            return {}
        raw = self._vault().get_secret("workspaces", "review-scope")
        return json.loads(raw) if raw else {}

    def enable(self, profile: WorkspaceProfile, approvals: Any, client_id: str, document: str) -> None:
        mode = _eligible(approvals, client_id)
        if client_id not in profile.allowed_clients:
            raise PermissionError(_DENIED)
        current = self.manager._authorize(
            profile.workspace_id, client_id=client_id, client_profile=mode, required=("read",)
        )
        if current != profile or self.directory.resolve() != self.directory:
            raise PermissionError(_DENIED)
        actor = Principal(client_id, approvals.store.issuer, approvals.store.resource_url, mode, "lease")
        grant = Grant.bind(profile, actor, document, expires=time.time() + RECEIPT_SECONDS)
        self.revoke()
        record = {
            "client_id": actor.client_id, "issuer": actor.issuer, "resource": actor.resource,
            "profile": actor.profile, "workspace": grant.workspace_id, "fingerprint": grant.fingerprint,
            "document": document, "nonce": grant.nonce, "expires": grant.expires, "provider": grant.provider,
        }
        self._vault().set_secret("workspaces", "review-scope", json.dumps(record))

    def read(self, actor: Principal) -> Grant | None:
        record = self._record()
        if not record or record["expires"] <= time.time():
            return None
        if (actor is LOCAL or record["provider"] != "codex" or record["client_id"] != actor.client_id
                or record["issuer"] != actor.issuer or record["resource"] != actor.resource
                or record["profile"] != actor.profile or not re.fullmatch("[0-9a-f]{32}", record["nonce"])):
            raise PermissionError(_DENIED)
        return Grant(
            record["workspace"], record["fingerprint"], actor, record["document"], record["expires"],
            nonce=record["nonce"], claim=lambda: self._consume(record["nonce"]),
        )

    def _consume(self, nonce: str) -> bool:
        try:
            with (self.directory / (nonce + ".spent")).open("xb"):
                pass
        except FileExistsError:
            return False
        return self._record().get("nonce") == nonce

    def revoke(self) -> None:
        if not self.directory.is_dir():
            return
        record = self._record()
        if record:
            self._vault().delete_secret("workspaces", "review-scope")
            nonce = record.get("nonce", "")
            if re.fullmatch("[0-9a-f]{32}", nonce):
                (self.directory / (nonce + ".spent")).unlink(missing_ok=True)
