# SPDX-License-Identifier: GPL-3.0-or-later
"""agentic-sandboxes (agbox): keep your coding agent contained."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("agentic-sandboxes")
except PackageNotFoundError:
    # Only a source tree that was never installed; releases are numbered by
    # CI from PyPI (scripts/release_version.py), never here.
    __version__ = "0+unknown"
