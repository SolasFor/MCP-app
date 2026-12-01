"""Owner-only, interactive creation of an encrypted Ed25519 update signing key."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.platform import get_platform  # noqa: E402
from app.core.atomic_io import is_reparse_or_symlink  # noqa: E402


def create_keypair(directory: Path, password: bytes) -> dict[str, str]:
    """Create a new private directory; never overwrite keys or return private material."""
    if len(password) < 16:
        raise ValueError("Use a unique passphrase of at least 16 UTF-8 bytes")
    directory = Path(os.path.abspath(directory))
    if directory == ROOT or ROOT in directory.parents:
        raise ValueError("Signing keys must be stored outside the source repository")
    if any(is_reparse_or_symlink(path) for path in (directory, *directory.parents)):
        raise ValueError("Signing key directory must not use symlinks or reparse points")
    if not directory.parent.is_dir():
        raise ValueError("Choose a new directory under an existing private parent")
    directory.mkdir(mode=0o700, exist_ok=False)
    if not get_platform().restrict_path_acl(directory, is_dir=True):
        raise OSError("Cannot protect signing directory; no key generated")
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public = {
        "key_id": "mcpapp-ed25519-" + hashlib.sha256(raw).hexdigest()[:24],
        "public_key_b64": base64.b64encode(raw).decode("ascii"),
        "fingerprint_sha256": hashlib.sha256(raw).hexdigest(),
    }
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    private_path = directory / "mcpapp-update-private.pem"
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            if not get_platform().restrict_path_acl(private_path, is_dir=False):
                raise OSError("Cannot protect encrypted private key")
            fh.write(pem)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        private_path.unlink(missing_ok=True)
        raise
    with (directory / "mcpapp-update-public.json").open("x", encoding="utf-8") as fh:
        json.dump(public, fh, indent=2)
        fh.write("\n")
    return public


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New directory outside repository and synced folders")
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("Run interactively in your own terminal; do not pass passwords to automation")
    password = getpass.getpass("New signing key passphrase: ")
    if password != getpass.getpass("Confirm passphrase: "):
        parser.error("Passphrases differ")
    public = create_keypair(args.directory, password.encode("utf-8"))
    print("Public key only:")
    print(json.dumps(public, indent=2))
    print("Keep the encrypted PEM and its passphrase private. Preserve a secure offline copy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
