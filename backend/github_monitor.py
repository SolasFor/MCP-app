"""Read-only GitHub Actions & Pull Requests client with ETag caching and bounded rate limiting (LH-07).

Security & API invariants:
- Strict read-only ``GET`` against ``https://api.github.com/repos/<owner>/<repo>/...`` only.
- Never triggers CI workflows, never performs commits/pushes/releases, and never logs tokens.
- Uses ``If-None-Match`` ETag caching (HTTP 304 consumes zero GitHub rate-limit quota) and
  respects ``X-RateLimit-Remaining`` / ``Retry-After`` backoff with a minimum 60 s refresh floor.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import ssl
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.core.redaction import SecretRedactor

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$")
GITHUB_API_ORIGIN = "https://api.github.com"
MIN_POLL_INTERVAL_S = 60.0
MAX_RESPONSE_BYTES = 131_072


def validate_repo_slug(raw: Any) -> str:
    """Validate ``owner/repo`` slug, failing closed on URLs, path traversal, or query injection."""
    slug = str(raw or "").strip()
    if not slug or ".." in slug or not _REPO_SLUG_RE.fullmatch(slug):
        raise ValueError(f"Invalid GitHub repository slug: {raw!r}")
    return slug


def parse_repo_list(raw: Any, *, max_repos: int = 5) -> list[str]:
    """Parse comma/newline-separated ``owner/repo`` list into unique validated slugs."""
    if not raw:
        return []
    text = ",".join(raw) if isinstance(raw, (list, tuple)) else str(raw)
    seen: list[str] = []
    for part in re.split(r"[,;\s]+", text):
        token = part.strip()
        if not token:
            continue
        slug = validate_repo_slug(token)
        if slug not in seen:
            seen.append(slug)
        if len(seen) >= max_repos:
            break
    return seen


def _build_ssl_context() -> ssl.SSLContext:
    try:
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001
        return ssl.create_default_context()


@dataclass
class _CachedEndpoint:
    etag: str = ""
    payload: Any = None
    fetched_at: float = 0.0
    next_allowed_at: float = 0.0
    from_cache: bool = False


@dataclass(frozen=True)
class GitHubRepoSnapshot:
    repo: str
    availability: str  # "ready" | "unavailable"
    reason: str = ""
    source: str = "GitHub REST API v3"
    fetched_at: float = 0.0
    cached_etag: bool = False
    rate_remaining: int | None = None
    runs: list[dict[str, Any]] = field(default_factory=list)
    pull_requests: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "availability": self.availability,
            "reason": self.reason,
            "source": self.source,
            "fetched_at": round(self.fetched_at, 3) if self.fetched_at > 0 else 0.0,
            "cached_etag": self.cached_etag,
            "rate_remaining": self.rate_remaining,
            "runs": list(self.runs),
            "pull_requests": list(self.pull_requests),
        }


class GitHubActionsMonitor:
    """Thread-safe, ETag-cached, read-only GitHub Actions & PR status reader."""

    def __init__(
        self,
        *,
        min_interval_s: float = MIN_POLL_INTERVAL_S,
        redactor: SecretRedactor | None = None,
        opener: Any = None,
        monotonic_fn: Any = time.monotonic,
        wall_clock_fn: Any = time.time,
    ) -> None:
        self._min_interval_s = max(5.0, float(min_interval_s))
        self._redactor = redactor or SecretRedactor()
        self._opener = opener
        self._monotonic = monotonic_fn
        self._wall_clock = wall_clock_fn
        self._lock = threading.Lock()
        self._cache: dict[str, _CachedEndpoint] = {}
        self._backoff_until: float = 0.0
        self._last_rate_remaining: int | None = None
        self._ssl_ctx: ssl.SSLContext | None = None

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()
            self._backoff_until = 0.0

    def backoff_remaining_seconds(self) -> float:
        with self._lock:
            return max(0.0, self._backoff_until - float(self._monotonic()))

    def _get_endpoint(
        self,
        path: str,
        *,
        token: str = "",
        force: bool = False,
        timeout_s: float = 6.0,
    ) -> tuple[Any, bool, float, str]:
        if not path.startswith("/repos/"):
            raise ValueError("Only /repos/<owner>/<repo>/... endpoints are permitted")
        url = f"{GITHUB_API_ORIGIN}{path}"
        now_m = float(self._monotonic())
        now_w = float(self._wall_clock())
        clean_tok = (token or "").strip()
        if clean_tok:
            self._redactor.register(clean_tok)

        with self._lock:
            entry = self._cache.get(path)
            if now_m < self._backoff_until:
                if entry is not None and entry.payload is not None:
                    return entry.payload, True, entry.fetched_at, ""
                rem_s = max(1, int(round(self._backoff_until - now_m)))
                return None, False, 0.0, f"GitHub API rate-limit backoff ({rem_s}s remaining)"
            if (
                not force
                and entry is not None
                and entry.payload is not None
                and now_m < entry.next_allowed_at
            ):
                return entry.payload, True, entry.fetched_at, ""
            etag = entry.etag if entry is not None else ""

        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "MCPApp-LiveHub/1.4.0 (Read-Only)",
        }
        if clean_tok:
            headers["Authorization"] = f"Bearer {clean_tok}"
        if etag:
            headers["If-None-Match"] = etag

        req = Request(url, headers=headers, method="GET")
        try:
            if self._opener is not None:
                resp_ctx = self._opener(req, timeout=timeout_s)
            else:
                if self._ssl_ctx is None:
                    self._ssl_ctx = _build_ssl_context()
                resp_ctx = urlopen(req, timeout=timeout_s, context=self._ssl_ctx)  # noqa: S310
            with resp_ctx as resp:
                raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) > MAX_RESPONSE_BYTES:
                    return None, False, 0.0, "GitHub API response exceeded bounded size limit"
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                new_etag = str(resp_headers.get("etag") or "").strip()
                self._update_rate_limits(resp_headers, now_m)
                parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                with self._lock:
                    self._cache[path] = _CachedEndpoint(
                        etag=new_etag or etag,
                        payload=parsed,
                        fetched_at=now_w,
                        next_allowed_at=now_m + self._min_interval_s,
                        from_cache=False,
                    )
                return parsed, False, now_w, ""
        except HTTPError as exc:
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else ())}
            self._update_rate_limits(resp_headers, now_m, status_code=exc.code)
            if exc.code == 304:
                with self._lock:
                    cached = self._cache.get(path)
                    if cached is not None and cached.payload is not None:
                        cached.fetched_at = now_w
                        cached.next_allowed_at = now_m + self._min_interval_s
                        cached.from_cache = True
                        return cached.payload, True, now_w, ""
            if exc.code in (401, 403, 404, 429):
                msg = f"GitHub API HTTP {exc.code}"
                if exc.code == 401:
                    msg = "GitHub token rejected (HTTP 401)"
                elif exc.code == 403:
                    msg = "GitHub rate limit or repository access denied (HTTP 403)"
                elif exc.code == 404:
                    msg = "Repository not found or private without read-only PAT (HTTP 404)"
                elif exc.code == 429:
                    msg = "GitHub API rate limited (HTTP 429)"
                return None, False, 0.0, msg
            return None, False, 0.0, f"GitHub API HTTP {exc.code}"
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            clean_err = self._redactor.redact_text(str(exc) or type(exc).__name__)
            return None, False, 0.0, f"GitHub API unreachable: {clean_err[:120]}"

    def _update_rate_limits(
        self,
        headers: dict[str, str],
        now_m: float,
        *,
        status_code: int = 200,
    ) -> None:
        rem_raw = headers.get("x-ratelimit-remaining")
        retry_raw = headers.get("retry-after")
        reset_raw = headers.get("x-ratelimit-reset")
        with self._lock:
            if rem_raw is not None and rem_raw.isdigit():
                self._last_rate_remaining = int(rem_raw)
            if retry_raw is not None and retry_raw.isdigit():
                self._backoff_until = max(self._backoff_until, now_m + min(900.0, float(int(retry_raw))))
            elif (status_code in (403, 429)) or (self._last_rate_remaining is not None and self._last_rate_remaining <= 1):
                wait_s = 120.0
                if reset_raw is not None and reset_raw.isdigit():
                    delta = float(int(reset_raw)) - float(self._wall_clock())
                    if 1.0 <= delta <= 900.0:
                        wait_s = delta
                self._backoff_until = max(self._backoff_until, now_m + wait_s)

    def fetch_repo_snapshot(
        self,
        repo: str,
        *,
        token: str = "",
        force: bool = False,
        timeout_s: float = 6.0,
    ) -> GitHubRepoSnapshot:
        """Fetch bounded read-only workflow runs & open pull requests for ``owner/repo``."""
        try:
            slug = validate_repo_slug(repo)
        except ValueError as exc:
            return GitHubRepoSnapshot(repo=str(repo or ""), availability="unavailable", reason=str(exc))

        runs_raw, runs_cached, fetched_ts, err_runs = self._get_endpoint(
            f"/repos/{slug}/actions/runs?per_page=5",
            token=token,
            force=force,
            timeout_s=timeout_s,
        )
        if err_runs or not isinstance(runs_raw, dict):
            return GitHubRepoSnapshot(
                repo=slug,
                availability="unavailable",
                reason=err_runs or "Invalid GitHub Actions response",
                rate_remaining=self._last_rate_remaining,
            )

        prs_raw, prs_cached, _pr_ts, _err_prs = self._get_endpoint(
            f"/repos/{slug}/pulls?state=open&per_page=5",
            token=token,
            force=force,
            timeout_s=timeout_s,
        )

        runs_out: list[dict[str, Any]] = []
        for item in list(runs_raw.get("workflow_runs") or [])[:5]:
            if not isinstance(item, dict):
                continue
            runs_out.append({
                "id": int(item.get("id") or 0),
                "name": str(item.get("name") or item.get("display_title") or "Workflow")[:80],
                "branch": str(item.get("head_branch") or "")[:48],
                "event": str(item.get("event") or "")[:32],
                "status": str(item.get("status") or "")[:24],
                "conclusion": str(item.get("conclusion") or "")[:24],
                "sha": str(item.get("head_sha") or "")[:7],
                "updated_at": str(item.get("updated_at") or "")[:32],
            })

        prs_out: list[dict[str, Any]] = []
        if isinstance(prs_raw, list):
            for pr in prs_raw[:5]:
                if not isinstance(pr, dict):
                    continue
                prs_out.append({
                    "number": int(pr.get("number") or 0),
                    "title": str(pr.get("title") or "")[:90],
                    "draft": bool(pr.get("draft", False)),
                    "branch": str((pr.get("head") or {}).get("ref") or "")[:48] if isinstance(pr.get("head"), dict) else "",
                })

        return GitHubRepoSnapshot(
            repo=slug,
            availability="ready",
            fetched_at=fetched_ts or float(self._wall_clock()),
            cached_etag=bool(runs_cached and prs_cached),
            rate_remaining=self._last_rate_remaining,
            runs=runs_out,
            pull_requests=prs_out,
        )
