"""Verify the generated notice inventory inside a Windows distribution."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def verify(read) -> int:
    sources = json.loads((ROOT / "packaging/license-sources.json").read_text(encoding="utf-8"))
    if hashlib.sha256(read("LICENSE")).hexdigest() != sources["project"]["license_sha256"]:
        raise ValueError("Missing or modified root GPL license")
    base = "licenses-and-source/"
    if read(base + "LICENSE") != read("LICENSE"):
        raise ValueError("Distribution GPL copies differ")
    report = json.loads(read(base + "NOTICE-INVENTORY.json"))
    for item in report["distributions"]:
        if not item["files"]:
            raise ValueError(f"Missing license for {item['name']}")
        for notice in item["files"]:
            path = PurePosixPath(notice["path"])
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Unsafe notice path")
            if hashlib.sha256(read(base + path.as_posix())).hexdigest() != notice["sha256"]:
                raise ValueError(f"Modified notice: {path}")
    for required in ("SOURCE-LOCATIONS.json", "THIRD-PARTY-LICENSES.md", "CORRESPONDING-SOURCE.md", "licenses/CPython-LICENSE.txt", "licenses/cloudflared-LICENSE.txt"):
        if not read(base + required):
            raise ValueError(f"Empty notice file: {required}")
    go_base = base + "licenses/cloudflared-modules/"
    go = json.loads(read(go_base + "inventory.json"))
    if go["cloudflared_sha256"] != sources["cloudflared"]["binary_sha256"] or len(go["modules"]) != report["cloudflared_go_modules"]:
        raise ValueError("Cloudflared notice inventory mismatch")
    for notice in [n for item in go["modules"] for n in item["notices"]] + go["go_notices"]:
        relative = PurePosixPath(notice["file"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe Go notice path")
        if hashlib.sha256(read(go_base + relative.as_posix())).hexdigest() != notice["sha256"]:
            raise ValueError(f"Modified Go notice: {relative}")
    qt_base = base + "licenses/qt-" + sources["PyQt6-Qt6"]["version"] + "/"
    qt = json.loads(read(qt_base + "inventory.json"))
    if sum(len(m["notices"]) for m in qt) != report["qt_notice_count"]:
        raise ValueError("Qt notice inventory mismatch")
    for module in qt:
        for notice in module["notices"]:
            relative = PurePosixPath(notice["file"])
            if relative.is_absolute() or ".." in relative.parts or hashlib.sha256(read(qt_base + relative.as_posix())).hexdigest() != notice["sha256"]:
                raise ValueError(f"Invalid Qt notice: {relative}")
    native_base = base + "licenses/native-python/"
    native = json.loads(read(native_base + "inventory.json"))
    rust = json.loads(read(native_base + "rust/inventory.json"))
    if len(rust["crates"]) != report["rust_source_count"]:
        raise ValueError("Rust inventory mismatch")
    for prefix, notices in ((native_base, native["notices"]),
                            (native_base + "rust/", [n for item in rust["crates"] for n in item["notices"]])):
        for notice in notices:
            relative = PurePosixPath(notice["file"])
            if relative.is_absolute() or ".." in relative.parts or hashlib.sha256(read(prefix + relative.as_posix())).hexdigest() != notice["sha256"]:
                raise ValueError(f"Invalid native notice: {relative}")
    provenance = json.loads(read(base + "NATIVE-PROVENANCE.json"))
    if provenance["python"] != report["python"] or not provenance["records"]:
        raise ValueError("Missing native provenance")
    for item in provenance["records"]:
        path = PurePosixPath(item["path"])
        if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "_internal" or hashlib.sha256(read(path.as_posix())).hexdigest() != item["sha256"]:
            raise ValueError(f"Native binary hash mismatch: {path}")
    return len(report["distributions"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.path.is_dir():
        count = verify(lambda name: (args.path / name).read_bytes())
    else:
        with ZipFile(args.path) as archive:
            count = verify(lambda name: archive.read("MCPApp/" + name))
    print(f"Verified distribution notice files and hashes for {count} Python distributions")


if __name__ == "__main__":
    main()
