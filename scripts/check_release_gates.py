# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the release gates: the tests that hold the sandbox's protections, and a
syntax check of the shell scripts the sandbox image runs."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("setup.sh", "entrypoint.sh")
GATE_TESTS = (
    # Hidden files are found at any depth, and hidden folders are not searched.
    "tests/unit/test_hidden.py",
    # The folder is the only host path mounted; hidden paths are covered, and a
    # replacement wins over hiding without exposing the original.
    "tests/unit/test_generate.py::test_mounts_folder_at_same_path_and_hides_secrets",
    "tests/unit/test_generate.py::test_replace_wins_over_hidden",
    "tests/unit/test_generate.py::test_replace_refuses_missing_source_and_outside_target",
    # The agent never gains privileges, and the host is blocked by default.
    "tests/unit/test_generate.py::test_blocks_host_by_default_and_never_gains_privileges",
    # Strict outbound goes through the proxy, with the list read-only inside.
    "tests/unit/test_generate.py::test_strict_outbound_goes_through_the_proxy_with_the_list_read_only",
    # Nothing the agent can write decides what the sandbox may do.
    "tests/unit/test_generate.py::test_settings_files_are_read_only_inside",
    "tests/unit/test_generate.py::test_git_hooks_and_config_are_read_only",
    "tests/unit/test_generate.py::test_claude_settings_are_enforced_with_prompts_on_by_default",
    "tests/unit/test_outbound.py::test_the_list_lives_outside_the_folder",
    # Settings run only once approved, and every change is approved again.
    "tests/unit/test_approval.py",
    # The proxy refuses unlisted and denied hosts, and connects to the address
    # it checked.
    "tests/unit/test_sandbox_proxy.py",
    # Global settings never sandbox home, or a folder above it.
    "tests/integration/test_init.py::test_home_and_above_are_refused",
)


def check_scripts() -> int:
    """`sh -n` every shell script the image runs."""
    failed = 0
    for name in SCRIPTS:
        path = ROOT / "src" / "agentic_sandboxes" / "assets" / name
        result = subprocess.run(("sh", "-n", str(path)), check=False)
        if result.returncode != 0:
            print(f"{path}: does not parse", file=sys.stderr)
            failed = 1
    return failed


def main() -> int:
    # Serially: under xdist a gate ID that no longer exists ends the run with
    # "no tests ran" instead of naming the missing test.
    tests = subprocess.call(
        (sys.executable, "-m", "pytest", "-n", "0", *GATE_TESTS), cwd=ROOT
    )
    return check_scripts() or tests


if __name__ == "__main__":
    raise SystemExit(main())
