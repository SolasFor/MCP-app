"""Conservative docs-only PR gate; manual Transport always runs every check."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path, PurePosixPath

ROOT_DOCS = frozenset({"AGENTS.md", "README.md", "ROADMAP.md", "CHANGELOG.md"})


def docs_only(paths: list[str]) -> bool:
    def allowed(path: str) -> bool:
        parts = PurePosixPath(path).parts
        if path in ROOT_DOCS:
            return True
        if len(parts) == 2 and parts[0] == "docs" and path.endswith(".md"):
            return True
        # These folders contain only historical Markdown and static screenshot evidence.
        return (len(parts) >= 3 and parts[:2] in (("docs", "archive"), ("docs", "screenshots"))
                and path.endswith((".md", ".png", ".jpg", ".jpeg", ".webp")))
    return bool(paths) and all(allowed(path) for path in paths)


def main() -> None:
    full = True
    if os.environ.get("CI_EVENT") == "pull_request":
        base = os.environ.get("CI_BASE_SHA", "")
        if not re.fullmatch(r"[0-9a-f]{40}", base):
            raise ValueError("Invalid PR base SHA")
        # Use the exact checked-out merge tree; disable rename detection to inspect both paths.
        subprocess.run(["git", "diff", "--check", base, "HEAD"], check=True)
        raw = subprocess.check_output(["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"])
        full = not docs_only(raw.decode("utf-8").rstrip("\0").split("\0"))
    print("CI scope: full source regression" if full else "CI scope: documentation only (git diff --check passed)")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
        out.write(f"full={str(full).lower()}\n")


if __name__ == "__main__":
    main()
