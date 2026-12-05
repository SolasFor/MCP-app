"""Identify every bundled native binary by original installed distribution bytes."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sqlite3
import ssl
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SUFFIXES = {".dll", ".pyd", ".exe", ".qm"}


def is_microsoft_runtime(name: str) -> bool:
    name = name.lower()
    return name == "ucrtbase.dll" or name.startswith(("api-ms-win-", "ext-ms-win-", "msvcp140", "vcruntime140", "concrt140", "vcomp140"))


def inventory(internal: Path) -> dict:
    import pefile
    from cryptography.hazmat.backends.openssl.backend import backend

    lookup: dict[str, list[tuple[str, str, str]]] = {}
    for dist in metadata.distributions():
        for file in dist.files or ():
            if file.suffix.lower() in NATIVE_SUFFIXES and file.hash and file.hash.mode == "sha256":
                lookup.setdefault(file.hash.value, []).append((dist.metadata["Name"], dist.version, str(file).replace("\\", "/")))
    base = Path(sys.base_prefix)
    cf = json.loads((ROOT / "packaging/cloudflared.json").read_text(encoding="utf-8"))
    records = []
    for path in sorted(internal.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in NATIVE_SUFFIXES:
            continue
        rel = path.relative_to(internal).as_posix()
        if is_microsoft_runtime(path.name):
            raise ValueError(f"Microsoft runtime must be external: {rel}")
        if path.suffix.lower() in {".dll", ".pyd", ".exe"}:
            # Prove optional Qt/OpenSSL DLLs are not PE imports of retained binaries.
            with pefile.PE(str(path), fast_load=True) as pe:
                pe.parse_data_directories(directories=[1, 13])
                imports = {item.dll.decode("ascii", errors="replace").lower()
                           for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT")
                           for item in getattr(pe, table, [])}
            optional = {"libcrypto-3-x64.dll", "libssl-3-x64.dll"}
            if path.name.lower() in optional or imports & optional:
                raise ValueError(f"Unexpected Qt OpenSSL binary/dependency: {rel}")
        digest = hashlib.sha256(path.read_bytes()).digest()
        entry = {"path": "_internal/" + rel, "sha256": digest.hex()}
        if rel == "bin/cloudflared.exe" and digest.hex() == cf["sha256"]:
            entry.update(source="cloudflared", version=cf["version"])
        else:
            candidates = lookup.get(base64.urlsafe_b64encode(digest).decode().rstrip("="), [])
            if candidates:
                name, version, record = sorted(candidates)[0]
                entry.update(source=name, version=version, original=record, source_url=f"https://pypi.org/project/{name}/{version}/")
            else:
                matches = [q for q in (base / path.name, base / "DLLs" / path.name) if q.is_file() and hashlib.sha256(q.read_bytes()).digest() == digest]
                if not matches:
                    raise ValueError(f"Unknown native binary provenance: {rel}")
                entry.update(source="CPython", version=sys.version.split()[0], original=matches[0].relative_to(base).as_posix(), source_url=f"https://github.com/python/cpython/tree/v{sys.version.split()[0]}")
        records.append(entry)
    if not records or not any(x["source"] == "PyQt6-Qt6" for x in records):
        raise ValueError("Missing native Qt inventory")
    return {"python": sys.version.split()[0], "python_openssl": ssl.OPENSSL_VERSION,
            "python_sqlite": sqlite3.sqlite_version, "cryptography_openssl": backend.openssl_version_text(),
            "records": records, "note": "Byte identity against pinned wheel RECORD or installed CPython, not upstream bit-for-bit build reproduction."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=None, help="Distribution root (default: dist/MCPApp)")
    args = parser.parse_args()
    dist = (args.dist or (ROOT / "dist/MCPApp")).resolve()
    report = inventory(dist / "_internal")
    (dist / "licenses-and-source/NATIVE-PROVENANCE.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified provenance of {len(report['records'])} native binaries/translations; external Microsoft runtime")


if __name__ == "__main__":
    main()
