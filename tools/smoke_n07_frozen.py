"""Isolated frozen smoke: version, selftest, loopback health and unauthenticated MCP."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


def isolated_smoke_paths(exe_argument: Path, report_argument: Path) -> tuple[Path, Path]:
    """CLI input must not select a working install, real profile, or arbitrary output file."""
    root = Path(__file__).resolve().parents[1]
    exe = root / "build" / "n07-isolated" / "dist" / "MCPApp" / "MCPApp.exe"
    report = root / "build" / "n07-frozen-smoke.json"
    if exe_argument.resolve() != exe or exe.resolve() != exe:
        raise ValueError("Only build/n07-isolated/dist/MCPApp/MCPApp.exe may be executed")
    if report_argument.resolve() != report or report.resolve() != report:
        raise ValueError("Report must be build/n07-frozen-smoke.json without symlinks")
    # Return the fixed trusted paths, not strings derived from CLI arguments.
    return exe, report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    exe, output_report = isolated_smoke_paths(args.exe, args.report)
    results: dict = {"exe": str(exe), "sha256": hashlib.sha256(exe.read_bytes()).hexdigest()}
    with tempfile.TemporaryDirectory(prefix="n07-frozen-") as tmp:
        root = Path(tmp)
        env = {key: value for key, value in os.environ.items() if not key.startswith("MCP_")}
        env.update(APPDATA=tmp, LOCALAPPDATA=tmp, QT_QPA_PLATFORM="offscreen")
        version = subprocess.run([str(exe), "--version"], cwd=tmp, env=env, capture_output=True, timeout=20)
        assert version.returncode == 0
        results["version_exit"] = version.returncode
        report = root / "selftest.txt"
        selftest = subprocess.run([str(exe), "--selftest", str(report)], cwd=tmp, env=env, capture_output=True, timeout=60)
        text = report.read_text(encoding="utf-8-sig")
        assert selftest.returncode == 0 and "RESULT OK" in text, text
        results["selftest_exit"] = selftest.returncode
        results["selftest"] = text
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env.update(MCP_HOST="127.0.0.1", MCP_PORT=str(port), MCP_PUBLIC_URL=f"http://127.0.0.1:{port}/mcp",
                   MCP_TRANSPORT_PROVIDER="local_only", MCP_DEFAULT_ACCESS_PROFILE="allowlist", MCP_JSON_RESPONSE="1")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        token_sha = None
        for _ in range(2):
            proc = subprocess.Popen([str(exe), "--headless"], cwd=tmp, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 20
                while True:
                    try:
                        with opener.open(f"http://127.0.0.1:{port}/health", timeout=.5) as response:
                            assert response.status == 200
                            break
                    except OSError:
                        assert time.monotonic() < deadline and proc.poll() is None, "frozen backend failed to start"
                        threading.Event().wait(.1)
                request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=b'{}',
                                                  headers={"Content-Type": "application/json"})
                try:
                    opener.open(request, timeout=3)
                    raise AssertionError("Unauthenticated MCP was not rejected")
                except urllib.error.HTTPError as error:
                    assert error.code == 401
                token = root / "MCPApp" / "token.json"
                digest = hashlib.sha256(token.read_bytes()).hexdigest()
                if token_sha is not None:
                    assert digest == token_sha, "owner token changed on restart"
                token_sha = digest
            finally:
                proc.kill()  # this exact child handle, never a PID discovered elsewhere
                proc.wait(timeout=5)
        results.update(health=200, unauthenticated_mcp=401, owner_token_preserved=True)
    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: value for key, value in results.items() if key != "selftest"}))


if __name__ == "__main__":
    main()
