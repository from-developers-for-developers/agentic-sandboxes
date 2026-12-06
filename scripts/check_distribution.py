# SPDX-License-Identifier: GPL-3.0-or-later

"""Build and validate release artifacts in an environment outside the checkout."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "agentic-sandboxes"
# What the sandbox image is built from: without them `agbox` cannot start one.
IMAGE_FILES = (
    "agentic_sandboxes/sandbox_proxy.py",
    "agentic_sandboxes/sandbox_ssh_agent.py",
    "agentic_sandboxes/assets/setup.sh",
    "agentic_sandboxes/assets/entrypoint.sh",
)
REQUIRED_WHEEL_PATHS = {*IMAGE_FILES, "agentic_sandboxes/agents/claude.py"}
REQUIRED_SDIST_PATHS = {
    *(f"src/{name}" for name in IMAGE_FILES),
    "README.md",
    "CHANGELOG.md",
}


def _run(*command: str, cwd: Path) -> None:
    subprocess.run(command, cwd=cwd, check=True)


def _archive_members(path: Path) -> set[str]:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            return set(archive.namelist())
    with tarfile.open(path) as archive:
        return {member.name.split("/", 1)[-1] for member in archive.getmembers()}


def _require_members(path: Path, required: set[str]) -> None:
    members = _archive_members(path)
    missing = sorted(name for name in required if name not in members)
    if missing:
        detail = ", ".join(missing)
        raise RuntimeError(f"{path.name} is missing required files: {detail}")


def _require_license(path: Path) -> None:
    members = _archive_members(path)
    has_license = any(
        member.endswith("/licenses/LICENSE") or member == "LICENSE"
        for member in members
    )
    if not has_license:
        raise RuntimeError(f"{path.name} is missing the LICENSE file")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dist-dir", type=Path, help="Validate existing artifacts without rebuilding"
    )
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="agbox-distribution-") as temporary:
        temporary_root = Path(temporary)
        if arguments.dist_dir is None:
            dist = temporary_root / "dist"
            _run(sys.executable, "-m", "build", "--outdir", str(dist), cwd=ROOT)
        else:
            dist = arguments.dist_dir.resolve()

        (wheel,) = dist.glob("*.whl")
        (sdist,) = dist.glob("*.tar.gz")
        _require_members(wheel, REQUIRED_WHEEL_PATHS)
        _require_license(wheel)
        _require_members(sdist, REQUIRED_SDIST_PATHS)
        _require_license(sdist)

        environment = temporary_root / "venv"
        _run(sys.executable, "-m", "venv", str(environment), cwd=temporary_root)
        python = environment / "bin" / "python"
        _run(str(python), "-m", "pip", "install", str(wheel), cwd=temporary_root)
        # The installed package, not the checkout: generating the image files
        # reads the bundled scripts, so a missing one fails here.
        _run(
            str(python),
            "-c",
            (
                "from importlib.metadata import version\n"
                "import agentic_sandboxes\n"
                "from agentic_sandboxes import generate\n"
                f"assert agentic_sandboxes.__version__ == version({PACKAGE!r})\n"
                "assert generate.ENTRYPOINT_SH.startswith('#!/bin/sh')\n"
                "assert '@HOME@' not in generate.SETUP_SH\n"
                "assert 'class Rules' in generate.PROXY_PY\n"
            ),
            cwd=temporary_root,
        )
        _run(str(environment / "bin" / "agbox"), "--version", cwd=temporary_root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
