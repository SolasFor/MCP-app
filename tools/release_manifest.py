"""CLI utility to build, validate, and optionally sign canonical `update-manifest.json`."""
from __future__ import annotations

import argparse
import base64
import hashlib
import getpass
import json
import os
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from app.updater.models import CHANNEL_STABLE, UpdateManifest, parse_semver  # noqa: E402
from app.updater.trust import (  # noqa: E402
    TrustPolicy, canonical_manifest_bytes, sign_manifest_bytes,
    verify_release_manifest_signature, verify_windows_authenticode,
)


def _safe_cli_path(raw: Path, *, expected_suffix: str) -> Path:
    text = str(raw)
    if "\x00" in text:
        raise ValueError("Null byte forbidden in path")
    if raw.is_symlink():
        raise ValueError(f"Symlink forbidden: {raw}")
    resolved = os.path.realpath(os.path.abspath(text))
    if not resolved.lower().endswith(expected_suffix):
        raise ValueError(f"Unexpected extension for {resolved}; expected {expected_suffix}")
    allowed_roots = (
        os.path.realpath(str(ROOT)),
        os.path.realpath(str(Path.cwd())),
        os.path.realpath(tempfile.gettempdir()),
    )
    for base in allowed_roots:
        if resolved == base or resolved.startswith(base + os.sep):
            return Path(resolved)
    raise ValueError(f"Path outside allowed workspace/temp roots: {resolved}")


def _sha256_and_size(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            size += len(chunk)
            h.update(chunk)
    return h.hexdigest().lower(), size


def build_manifest_payload(
    *,
    version: str,
    installer_path: Path,
    portable_path: Path,
    min_supported_version: str = "1.0.0",
    changelog: str = "",
    published_at: str | None = None,
    thumbprints: list[str] | None = None,
    require_authenticode: bool = True,
) -> tuple[UpdateManifest, bytes]:
    """Construct and validate canonical UpdateManifest bytes from built artifacts."""
    if not installer_path.is_file():
        raise FileNotFoundError(f"Installer artifact not found: {installer_path}")
    if not portable_path.is_file():
        raise FileNotFoundError(f"Portable artifact not found: {portable_path}")

    inst_sha, inst_size = _sha256_and_size(installer_path)
    port_sha, port_size = _sha256_and_size(portable_path)
    pub_iso = published_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    payload = {
        "schema_version": 1,
        "version": version,
        "channel": CHANNEL_STABLE,
        "published_at": pub_iso,
        "min_supported_version": min_supported_version,
        "changelog": changelog or f"MCP App {version}",
        "installer": {
            "name": installer_path.name,
            "sha256": inst_sha,
            "size": inst_size,
            "authenticode_required": require_authenticode,
        },
        "portable": {
            "name": portable_path.name,
            "sha256": port_sha,
            "size": port_size,
            "authenticode_required": False,
        },
        "publisher_thumbprints": thumbprints or [],
    }
    raw = canonical_manifest_bytes(payload)
    return UpdateManifest.from_json_bytes(raw), raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build canonical N02 update-manifest.json")
    parser.add_argument("--version", required=True)
    parser.add_argument("--installer", required=True, type=Path)
    parser.add_argument("--portable", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--min-supported", default="1.0.0")
    parser.add_argument("--changelog", default="")
    parser.add_argument("--key-id", default=os.environ.get("MCPAPP_UPDATER_KEY_ID", ""))
    parser.add_argument("--privkey-env", default="MCPAPP_UPDATER_ED25519_PRIV_B64")
    parser.add_argument("--thumbprint", action="append", default=[])
    parser.add_argument("--require-production-signature", action="store_true")
    parser.add_argument("--app-exe", type=Path)
    parser.add_argument("--signing-key-file", type=Path, help="Encrypted owner PKCS8 PEM; local interactive use only")
    args = parser.parse_args(argv)
    ver = parse_semver(args.version).raw
    installer_path = _safe_cli_path(args.installer, expected_suffix=".exe")
    portable_path = _safe_cli_path(args.portable, expected_suffix=".zip")
    output_path = _safe_cli_path(args.output, expected_suffix=".json")

    policy = TrustPolicy.production_default()
    _, raw = build_manifest_payload(
        version=ver,
        installer_path=installer_path,
        portable_path=portable_path,
        min_supported_version=parse_semver(args.min_supported).raw,
        changelog=args.changelog,
        thumbprints=args.thumbprint,
        require_authenticode=policy.require_authenticode_for_installer if args.require_production_signature else True,
    )
    priv_b64 = os.environ.get(args.privkey_env, "").strip()
    if args.signing_key_file is not None:
        if priv_b64 or not args.require_production_signature or not args.key_id:
            raise ValueError("Use an encrypted key file exclusively with production verification and a pinned key ID")
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ValueError("Local signing requires an interactive terminal")
        key_path = args.signing_key_file.resolve(strict=True)
        if key_path == ROOT or ROOT in key_path.parents:
            raise ValueError("Private keys must remain outside the repository")
        pem = key_path.read_bytes()
        if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            raise ValueError("Encrypted PKCS8 private key required")
        key = serialization.load_pem_private_key(pem, password=getpass.getpass("Signing passphrase: ").encode("utf-8"))
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Ed25519 private key required")
        sig_b64 = base64.b64encode(key.sign(raw)).decode("ascii")
    else:
        if bool(priv_b64) != bool(args.key_id):
            raise ValueError("Both signing key and key ID must be configured")
        sig_b64 = ""
        if priv_b64:
            priv_raw = base64.b64decode(priv_b64, validate=True)
            sig_b64 = sign_manifest_bytes(raw, priv_raw)
    if args.require_production_signature:
        if not sig_b64 or not policy.trust_roots or args.app_exe is None:
            raise ValueError("Production release requires provisioned trust roots, signing key and app executable")
        manifest = verify_release_manifest_signature(
            manifest_bytes=raw, key_id=args.key_id, signature_b64=sig_b64, policy=policy,
        )
        app_exe = _safe_cli_path(args.app_exe, expected_suffix=".exe")
        if policy.require_authenticode_for_installer:
            allowed = {thumb.upper() for thumb in policy.allowed_thumbprints}
            if not manifest.publisher_thumbprints or not set(manifest.publisher_thumbprints) <= allowed:
                raise ValueError("Manifest publisher pins do not match embedded production policy")
            for artifact in (installer_path, app_exe):
                auth = verify_windows_authenticode(artifact, allowed_thumbprints=policy.allowed_thumbprints)
                if not auth.verified or auth.thumbprint.upper() not in manifest.publisher_thumbprints:
                    raise ValueError("Production Authenticode check failed: " + artifact.name)
        elif manifest.publisher_thumbprints:
            raise ValueError("Ed25519-only release must not claim publisher certificate pins")
        with zipfile.ZipFile(portable_path) as archive:
            with archive.open("MCPApp/MCPApp.exe") as bundled:
                digest = hashlib.file_digest(bundled, "sha256").hexdigest()
        if digest != _sha256_and_size(app_exe)[0]:
            raise ValueError("Portable bundle does not contain the verified executable")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw)
    sig_path = output_path.with_name(f"{output_path.name}.sig")
    if sig_b64:
        sig_path.write_text(
            json.dumps({"key_id": args.key_id, "signature_b64": sig_b64}, indent=2) + "\n",
            encoding="utf-8",
        )
    else:
        sig_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
