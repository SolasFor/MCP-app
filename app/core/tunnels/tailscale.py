"""Tailscale Funnel TunnelProvider: tailnet status, Funnel grants, route ownership, non-destructive stop."""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from app.core.tunnels.base import (
    PROVIDER_TAILSCALE,
    ConnectionIdentity,
    DiagnosticCheck,
    ProviderDetection,
    ProviderState,
    ProviderStatus,
    TunnelProvider,
    run_cli_capture,
)

ALLOWED_FUNNEL_PORTS = (443, 8443, 10000)
_IDENTITY_DNS_CACHE_TTL_S = 30.0


def _find_tailscale(configured: str = "") -> str:
    if configured and Path(configured).is_file():
        return configured
    found = shutil.which("tailscale")
    if found:
        return found
    for prefix in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        if prefix:
            candidate = Path(prefix) / "Tailscale" / "tailscale.exe"
            if candidate.is_file():
                return str(candidate)
    return ""


class TailscaleFunnelProvider(TunnelProvider):
    provider_id = PROVIDER_TAILSCALE
    is_external = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._dns_cache: tuple[float, str] | None = None

    def detect(self) -> ProviderDetection:
        exe = _find_tailscale(str(self._config.get("binary_path") or "").strip())
        if not exe:
            return ProviderDetection(
                installed=False,
                detail="tailscale CLI не найден. Установите: winget install --id Tailscale.Tailscale (https://tailscale.com/download).",
            )
        version = ""
        try:
            rc, out, err = run_cli_capture([exe, "version"], timeout=4.0)
            if rc == 0:
                version = (out or err).strip().splitlines()[0]
        except OSError:
            version = ""
        return ProviderDetection(installed=True, executable=exe, version=version)

    def _query_status_json(self, exe: str, cancel_event: threading.Event | None = None) -> tuple[dict[str, Any], str]:
        try:
            rc, out, err = run_cli_capture([exe, "status", "--json"], timeout=3.0, cancel_event=cancel_event)
        except (OSError, Exception) as exc:
            return {}, str(exc)
        if rc != 0:
            return {}, (err or out or "tailscale status failed").strip()
        try:
            data = json.loads(out)
        except ValueError:
            return {}, "Invalid JSON from tailscale status --json"
        return (data if isinstance(data, dict) else {}), ""

    def _query_funnel_json(self, exe: str, cancel_event: threading.Event | None = None) -> tuple[dict[str, Any], str]:
        try:
            rc, out, err = run_cli_capture([exe, "funnel", "status", "--json"], timeout=3.0, cancel_event=cancel_event)
        except (OSError, Exception) as exc:
            return {}, str(exc)
        if rc != 0:
            return {}, (err or out or "tailscale funnel status failed").strip()
        if not out.strip():
            return {}, ""
        try:
            data = json.loads(out)
        except ValueError:
            return {}, "Invalid JSON from tailscale funnel status --json"
        return (data if isinstance(data, dict) else {}), ""

    def validate_config(self, config: dict[str, Any] | None = None) -> list[str]:
        cfg = config if config is not None else self._config
        errors: list[str] = []
        raw_port = cfg.get("https_port", 443)
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            return ["Tailscale Funnel HTTPS port must be an integer (443, 8443, or 10000)."]
        if port not in ALLOWED_FUNNEL_PORTS:
            errors.append(
                f"Tailscale Funnel only allows HTTPS ports {', '.join(map(str, ALLOWED_FUNNEL_PORTS))} (got {port})."
            )
        return errors

    def _selected_https_port(self) -> int:
        raw = self._config.get("https_port", 443)
        try:
            port = int(raw)
        except (TypeError, ValueError):
            return 443
        return port if port in ALLOWED_FUNNEL_PORTS else 443

    def _resolve_dns_name(self, status_data: dict[str, Any]) -> str:
        override = str(self._config.get("hostname_override") or "").strip().rstrip(".")
        if override:
            return override
        self_node = status_data.get("Self")
        if isinstance(self_node, dict):
            dns = str(self_node.get("DNSName") or "").strip().rstrip(".")
            if dns:
                return dns
        certs = status_data.get("CertDomains")
        if isinstance(certs, list) and certs:
            return str(certs[0]).strip().rstrip(".")
        return ""

    @staticmethod
    def _has_funnel_capability(status_data: dict[str, Any]) -> bool:
        self_node = status_data.get("Self")
        if not isinstance(self_node, dict):
            return False
        caps = self_node.get("Capabilities")
        if isinstance(caps, list):
            for cap in caps:
                if "funnel" in str(cap).lower():
                    return True
        cap_map = self_node.get("CapMap")
        if isinstance(cap_map, dict):
            for key in cap_map:
                if "funnel" in str(key).lower():
                    return True
        return False

    def _foreign_conflict(
        self,
        funnel_cfg: dict[str, Any],
        *,
        dns_name: str,
        https_port: int,
        mcp_path: str,
        local_port: int,
    ) -> str | None:
        web = funnel_cfg.get("Web")
        if not isinstance(web, dict) or not dns_name:
            return None
        host_key = f"{dns_name}:{https_port}"
        entry = web.get(host_key)
        if not isinstance(entry, dict):
            return None
        handlers = entry.get("Handlers")
        if not isinstance(handlers, dict):
            return None
        existing = handlers.get(mcp_path)
        if not isinstance(existing, dict):
            return None
        owned = self._ownership.get_route(self.provider_id)
        if (owned and owned.get("host_key") == host_key and owned.get("mcp_path") == mcp_path
                and owned.get("proxy_target") and existing.get("Proxy") == owned["proxy_target"]):
            return None
        return "Foreign Tailscale Funnel route (foreign_route)."

    def connection_identity(
        self,
        *,
        local_host: str,
        local_port: int,
        mcp_path: str,
        runtime_url: str = "",
    ) -> ConnectionIdentity:
        path = mcp_path if mcp_path.startswith("/") else f"/{mcp_path}"
        local_url = f"http://{local_host}:{local_port}{path}"
        clean_runtime = runtime_url.strip().rstrip("/")
        if clean_runtime:
            host_base = f"{urlsplit_scheme_netloc(clean_runtime)}"
            full = clean_runtime
        else:
            dns = str(self._config.get("hostname_override") or "").strip().rstrip(".")
            if not dns:
                owned_route = self._ownership.get_route(self.provider_id)
                if owned_route and owned_route.get("host_key"):
                    dns = str(owned_route["host_key"]).split(":", 1)[0].strip().rstrip(".")
            if not dns and self._dns_cache is not None:
                dns = self._dns_cache[1]
            # Identity/UI refresh is read-only and never runs a CLI in the GUI thread.
            port = self._selected_https_port()
            if dns:
                netloc = dns if port == 443 else f"{dns}:{port}"
                host_base = f"https://{netloc}"
                full = f"{host_base}{path}"
            else:
                host_base = ""
                full = ""
        return ConnectionIdentity(
            provider_id=self.provider_id,
            is_public_url=bool(full),
            public_url=full,
            local_url=local_url,
            private_tunnel_id="",
            oauth_issuer=host_base,
            oauth_resource_url=full,
            is_ephemeral=False,
            supports_sse=True,
        )

    def check_owned_route(self, *, cancel_event: threading.Event | None = None) -> tuple[bool, str]:
        route = self._ownership.get_route(self.provider_id)
        if not route or not route.get("proxy_target"):
            return False, "route_missing"
        exe = _find_tailscale(str(self._config.get("binary_path") or "").strip())
        if not exe:
            return False, "agent_missing"
        state, error = self._query_status_json(exe, cancel_event)
        if error:
            return False, "provider_unavailable"
        if state.get("BackendState") != "Running":
            return False, "auth_error"
        config, error = self._query_funnel_json(exe, cancel_event)
        if error:
            return False, "provider_unavailable"
        entry = config.get("Web", {}).get(route["host_key"], {}).get("Handlers", {}).get(route["mcp_path"])
        if not isinstance(entry, dict):
            return False, "route_missing"
        if entry.get("Proxy") != route["proxy_target"]:
            return False, "foreign_route"
        if not config.get("AllowFunnel", {}).get(route["host_key"]):
            return False, "auth_error"
        return True, str(route.get("public_url") or "")

    def start(
        self,
        *,
        local_host: str,
        local_port: int,
        mcp_path: str,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, str]:
        if cancel_event is not None and cancel_event.is_set():
            return False, "cancelled"
        exe = _find_tailscale(str(self._config.get("binary_path") or "").strip())
        if not exe:
            return False, "agent_missing"
        if self.validate_config():
            return False, "configuration_error"
        if self._ownership.get_route(self.provider_id):
            return self.check_owned_route(cancel_event=cancel_event)
        state, error = self._query_status_json(exe, cancel_event)
        if error:
            return False, "provider_unavailable"
        if state.get("BackendState") != "Running":
            return False, "auth_error"
        dns = self._resolve_dns_name(state)
        from app.core.health import canonical_public_origin, loopback_http_url
        port = self._selected_https_port()
        netloc = dns if port == 443 else f"{dns}:{port}"
        origin = canonical_public_origin(f"https://{netloc}")
        if not origin or not dns.endswith(".ts.net"):
            return False, "configuration_error"
        self._dns_cache = (time.monotonic(), dns)
        path = mcp_path if mcp_path.startswith("/") else f"/{mcp_path}"
        config, error = self._query_funnel_json(exe, cancel_event)
        if error:
            return False, "provider_unavailable"
        conflict = self._foreign_conflict(config, dns_name=dns, https_port=port, mcp_path=path, local_port=local_port)
        if conflict:
            return False, conflict
        if cancel_event is not None and cancel_event.is_set():
            return False, "cancelled"
        target = loopback_http_url(local_host, local_port, path)
        cmd = [exe, "funnel", "--bg", f"--https={port}", f"--set-path={path}", target]
        # A route mutation must finish before cancellation cleanup verifies ownership.
        rc, _out, _err = run_cli_capture(cmd, timeout=5.0)
        if rc != 0:
            return False, "provider_unavailable"
        url = origin + path
        self._ownership.record_route(self.provider_id, {"https_port": port, "mcp_path": path,
                                    "host_key": f"{dns}:{port}", "public_url": url, "proxy_target": target})
        return True, url

    def stop(self) -> tuple[bool, str]:
        route = self._ownership.get_route(self.provider_id)
        if route is None:
            return True, ""
        ok, reason = self.check_owned_route()
        if not ok:
            # Stale ownership never authorizes deleting a replacement route.
            return False, reason
        exe = _find_tailscale(str(self._config.get("binary_path") or "").strip())
        cmd = [exe, "funnel", f"--https={route['https_port']}", f"--set-path={route['mcp_path']}", "off"]
        rc, _out, _err = run_cli_capture(cmd, timeout=5.0)
        if rc == 0:
            self._ownership.clear_route(self.provider_id)
            return True, ""
        return False, "route_cleanup_failed"

    def status(
        self,
        *,
        local_host: str,
        local_port: int,
        mcp_path: str,
        runtime_url: str = "",
        running: bool = False,
    ) -> ProviderStatus:
        ident = self.connection_identity(
            local_host=local_host,
            local_port=local_port,
            mcp_path=mcp_path,
            runtime_url=runtime_url,
        )
        warnings = (
            "Funnel exposes the endpoint publicly on HTTPS (unlike Serve which stays tailnet-private). URL follows device MagicDNS hostname.",
        )
        return ProviderStatus(
            provider_id=self.provider_id,
            state=ProviderState.RUNNING if running else ProviderState.STOPPED,
            identity=ident,
            message=ident.public_url or "Tailscale Funnel ready",
            warnings=warnings,
        )

    def diagnose(
        self,
        *,
        local_host: str,
        local_port: int,
        mcp_path: str,
    ) -> list[DiagnosticCheck]:
        det = self.detect()
        if not det.installed:
            return [DiagnosticCheck("tailscale CLI", False, det.detail)]
        checks: list[DiagnosticCheck] = [
            DiagnosticCheck("tailscale CLI", True, det.version or det.executable)
        ]
        st_json, st_err = self._query_status_json(det.executable)
        if st_err:
            checks.append(DiagnosticCheck("Tailscale client state", False, st_err))
            return checks
        state = str(st_json.get("BackendState") or "Unknown")
        checks.append(DiagnosticCheck("Tailscale BackendState", state == "Running", state))
        dns = self._resolve_dns_name(st_json)
        checks.append(
            DiagnosticCheck("MagicDNS HTTPS hostname", bool(dns), dns or "Enable MagicDNS and HTTPS certificates in tailnet")
        )
        funnel_cap = self._has_funnel_capability(st_json)
        checks.append(
            DiagnosticCheck(
                "Funnel ACL grant vs private Serve",
                funnel_cap,
                "Public Funnel capability present on node"
                if funnel_cap
                else "Funnel nodeAttr/grant not detected (only private Serve may work until Funnel is enabled in tailnet ACL).",
            )
        )
        port = self._selected_https_port()
        checks.append(
            DiagnosticCheck("Configured HTTPS port", port in ALLOWED_FUNNEL_PORTS, f"Port {port} (allowed: 443, 8443, 10000)")
        )
        return checks


def urlsplit_scheme_netloc(url: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
