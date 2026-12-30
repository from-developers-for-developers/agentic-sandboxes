# SPDX-License-Identifier: GPL-3.0-or-later
"""`sandbox.setup`: the commands that set the project up in the sandbox, as
the host hands them over.

They run in the sandbox alone, as the agent's user, before the agent starts
(sandbox_project_setup.py, which also decides whether they have to). What they
need goes in one file of the folder's state, mounted read-only.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import workspace
from .config import Config

FILE_NAME = "project-setup.json"


def file(config: Config) -> Path:
    return config.state_dir / FILE_NAME


def image_key(config: Config, labels: dict[str, str]) -> str:
    """What the image gives the commands, from its labels: its base, the
    install steps and the host values they use. Not the agent's version, whose
    upgrades would run a project's setup again each time."""
    values = {k: v for k, v in labels.items() if k.startswith("agbox.value.")}
    record = [labels.get("agbox.base-id"), values, config.install]
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def text(config: Config, image: str, busy: bool) -> str:
    """The file: the commands, where they run, the agent's variables (given
    to the commands too, and in no environment of root's or the proxy's), and
    the clones whose dependency files count. busy: another sandbox of the
    folder is at work in them."""
    return json.dumps(
        {
            "commands": config.setup,
            "folder": str(config.root),
            "clones": [str(clone.root) for clone in workspace.clones(config)],
            "env": config.environment,
            "image": image,
            "busy": busy,
        }
    )
