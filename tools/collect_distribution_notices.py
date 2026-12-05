"""Collect verbatim license files from the exact installed build environment.

This inventory is a distribution prerequisite, not an assertion of full legal
compliance. Nested native/static components require a separate review.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import __version__  # noqa: E402


def pinned_packages() -> list[tuple[str, str]]:
    result = []
    for raw in (ROOT / "requirements/runtime.lock").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ";" in line and "win32" in line and sys.platform != "win32":
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^;\s]+)", line)
        if not match:
            raise ValueError(f"Expected exact pin: {line}")
        result.append((match[1], match[2]))
    for raw in (ROOT / "requirements/build.txt").read_text(encoding="utf-8").splitlines():
        if raw.startswith("pyinstaller=="):
            result.append(("pyinstaller", raw.split("==", 1)[1].strip()))
    return result


def collect(dist_dir: Path | None = None) -> dict:
    target_dist = (dist_dir or (ROOT / "dist" / "MCPApp")).resolve()
    output = target_dist / "licenses-and-source"
    if output.resolve() != output:
        raise ValueError("Distribution notice directory must not traverse links")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output directory must be empty")
    output.mkdir(parents=True, exist_ok=True)
    sources = json.loads((ROOT / "packaging/license-sources.json").read_text(encoding="utf-8"))
    license_bytes = (ROOT / "LICENSE").read_bytes()
    if hashlib.sha256(license_bytes).hexdigest() != sources["project"]["license_sha256"]:
        raise ValueError("Root GPL license differs from pinned official text")
    (output / "LICENSE").write_bytes(license_bytes)
    inventory = []
    for name, expected in pinned_packages():
        dist = metadata.distribution(name)
        if dist.version != expected:
            raise ValueError(f"{name}: expected {expected}, found {dist.version}")
        package_dir = output / "licenses" / f"{name}-{expected}"
        files = []
        for file in dist.files or ():
            if not any(part.endswith(".dist-info") for part in file.parts):
                continue
            if not ("licenses" in file.parts or any(k in file.name.lower() for k in ("license", "licence", "copying", "notice", "copyright"))):
                continue
            if file.is_absolute() or ".." in file.parts:
                raise ValueError(f"Unsafe distribution notice path: {name}")
            source = Path(dist.locate_file(file))
            if not source.is_file():
                raise ValueError(f"Missing notice: {name}/{file}")
            relative = Path(*file.parts[1:])
            target = package_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            files.append({"path": target.relative_to(output).as_posix(), "sha256": hashlib.sha256(target.read_bytes()).hexdigest()})
        if not files:
            raise ValueError(f"No distribution license text for {name}=={expected}")
        inventory.append({"name": name, "version": expected, "files": files})
    cf = sources["cloudflared"]
    pinned = json.loads((ROOT / "packaging/cloudflared.json").read_text(encoding="utf-8"))
    source = ROOT / "packaging/licenses/cloudflared-LICENSE.txt"
    if pinned["version"] != cf["version"] or pinned["sha256"] != cf["binary_sha256"] or hashlib.sha256(source.read_bytes()).hexdigest() != cf["license_sha256"]:
        raise ValueError("cloudflared notices do not match binary pin")
    dst = output / "licenses/cloudflared-LICENSE.txt"
    shutil.copyfile(source, dst)
    go_dir = ROOT / "packaging/licenses/cloudflared-modules"
    go = json.loads((go_dir / "inventory.json").read_text(encoding="utf-8"))
    if go["cloudflared_sha256"] != pinned["sha256"] or any(item["status"] != "HASH_MATCH_NOTICE_FOUND" for item in go["modules"]):
        raise ValueError("Cloudflared module inventory is not verified for the pinned binary")
    for notice in [n for item in go["modules"] for n in item["notices"]] + go["go_notices"]:
        relative = Path(notice["file"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe Go notice path")
        if hashlib.sha256((go_dir / relative).read_bytes()).hexdigest() != notice["sha256"]:
            raise ValueError(f"Modified Go notice: {relative}")
    shutil.copytree(go_dir, output / "licenses/cloudflared-modules")
    qt_dir = ROOT / "packaging/licenses" / f"qt-{sources['PyQt6-Qt6']['version']}"
    qt = json.loads((qt_dir / "inventory.json").read_text(encoding="utf-8"))
    for module in qt:
        if module["status"] != "HASH_MATCH_NOTICES_FOUND" or module["version"] != sources["PyQt6-Qt6"]["version"]:
            raise ValueError("Qt notice inventory does not match the pinned runtime")
        for notice in module["notices"]:
            relative = Path(notice["file"])
            if relative.is_absolute() or ".." in relative.parts or hashlib.sha256((qt_dir / relative).read_bytes()).hexdigest() != notice["sha256"]:
                raise ValueError(f"Invalid Qt notice: {relative}")
    shutil.copytree(qt_dir, output / "licenses" / qt_dir.name)
    native_dir = ROOT / "packaging/licenses/native-python"
    native = json.loads((native_dir / "inventory.json").read_text(encoding="utf-8"))
    rust = json.loads((native_dir / "rust/inventory.json").read_text(encoding="utf-8"))
    if any(not item["status"].startswith("HASH_MATCH") for item in rust["crates"]):
        raise ValueError("Unverified Rust dependency source")
    for item in native["sources"]:
        if metadata.version(item["name"]) != item["version"]:
            raise ValueError("Native notice version mismatch")
    for notice in native["notices"]:
        relative = Path(notice["file"])
        if relative.is_absolute() or ".." in relative.parts or hashlib.sha256((native_dir / relative).read_bytes()).hexdigest() != notice["sha256"]:
            raise ValueError(f"Invalid native notice: {relative}")
    for notice in [n for item in rust["crates"] for n in item["notices"]]:
        relative = Path(notice["file"])
        if relative.is_absolute() or ".." in relative.parts or hashlib.sha256((native_dir / "rust" / relative).read_bytes()).hexdigest() != notice["sha256"]:
            raise ValueError(f"Invalid Rust notice: {relative}")
    shutil.copytree(native_dir, output / "licenses/native-python")
    py = Path(sys.base_prefix) / "LICENSE.txt"
    if not py.is_file():
        raise ValueError("CPython distribution LICENSE.txt is missing")
    shutil.copyfile(py, output / "licenses/CPython-LICENSE.txt")
    report = {"python": sys.version.split()[0], "distributions": inventory, "cloudflared": cf["version"],
              "cloudflared_go_modules": len(go["modules"]), "qt_notice_count": sum(len(m["notices"]) for m in qt),
              "rust_source_count": len(rust["crates"]),
              "scope": "Wheel, CPython, cloudflared, Qt source archives and Rust lockfile notices; native provenance reviewed separately."}
    (output / "NOTICE-INVENTORY.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(ROOT / "packaging/license-sources.json", output / "SOURCE-LOCATIONS.json")
    shutil.copyfile(ROOT / "docs/third-party-licenses.md", output / "THIRD-PARTY-LICENSES.md")
    compliance_doc = ROOT / "docs/releases" / f"v{__version__}-compliance.md"
    if not compliance_doc.is_file():
        raise ValueError(f"Missing release compliance document: {compliance_doc.relative_to(ROOT)}")
    shutil.copyfile(compliance_doc, output / "CORRESPONDING-SOURCE.md")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=None, help="Distribution root (default: dist/MCPApp)")
    args = parser.parse_args()
    report = collect(args.dist)
    print(f"Collected notices for {len(report['distributions'])} pinned Python distributions, CPython and cloudflared")


if __name__ == "__main__":
    main()
