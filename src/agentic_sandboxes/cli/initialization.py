# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`: settings for a folder, or your global ones."""

from __future__ import annotations

from pathlib import Path

from .. import approval, docker, generate
from .. import config as cfg
from .sandbox import known_agent


def init(start: Path, name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    root = start.resolve()
    # Every folder below would be sandboxed with all of it in reach.
    cfg.refuse_broad(root)
    exists = (root / cfg.CONFIG_NAME).exists()
    if interactive:
        return _init_interactive(root, name, exists)
    agent = known_agent(name or "claude")
    if exists:
        added = cfg.add_agent(root, agent.name)
        print(
            f"agbox: {'added ' + agent.name + ' to' if added else 'kept'} "
            f"{cfg.CONFIG_NAME}"
        )
    else:
        cfg.create(root, agent.name)
        print(f"agbox: created {cfg.CONFIG_NAME}")
    state = _write_generated(root)
    print(
        f"agbox: generated the sandbox files in {state}\n\n"
        f"Next: check `hidden` and the other settings in {cfg.CONFIG_NAME}, then\n"
        f"  agbox agent"
    )
    return 0


def init_global(name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    folder = cfg.global_dir()
    folder.mkdir(parents=True, exist_ok=True)
    exists = (folder / cfg.CONFIG_NAME).exists()
    if interactive:
        return _init_interactive(folder, name, exists, global_=True)
    if exists:
        print(f"agbox: kept {folder / cfg.CONFIG_NAME}")
        return 0
    cfg.create(folder, name or "claude")
    approval.approve(cfg.load(folder))
    print(
        f"agbox: created {folder / cfg.CONFIG_NAME}\n\n"
        f"Now `agbox` in any folder without its own {cfg.CONFIG_NAME} starts the "
        "agent there."
    )
    return 0


def _init_interactive(
    root: Path, name: str | None, exists: bool, global_: bool = False
) -> int:
    # Only here: the terminal UI and the wizard are not needed for anything else.
    from .. import tui, wizard

    ui = tui.Terminal()
    try:
        if exists and not ui.confirm(
            f"{cfg.CONFIG_NAME} already exists here. Start over and replace it?", False
        ):
            print(
                f"agbox: kept {cfg.CONFIG_NAME}; `agbox init {name or 'AGENT'} --yes` "
                "adds an agent to it"
            )
            return 0
        answers = wizard.run(root, ui, preselect=name, global_=global_)
    except (tui.AbortedError, KeyboardInterrupt):
        print("\nagbox: stopped; nothing was written")
        return 130
    if answers is None:
        print("agbox: nothing was written")
        return 0
    wizard.write(root, answers)
    if global_:
        approval.approve(cfg.load(root))  # written by you just now
        ui.done(f"wrote {root / cfg.CONFIG_NAME}")
        ui.write()
        ui.write(
            f"   Now {ui.accent('agbox')} in any folder without its own "
            f"{cfg.CONFIG_NAME} starts the agent there;"
        )
        ui.write(
            "   the first start builds the image (a minute or two), and you sign in "
            "once for all folders."
        )
        return 0
    _write_generated(root)
    ui.done(
        f"wrote {cfg.CONFIG_NAME}" + (" and .gitignore" if answers.gitignore else "")
    )
    ui.write()
    ui.write(
        f"   Start it with {ui.accent('agbox')}; the first start builds the image (a "
        "minute or two)."
    )
    ui.write(
        f"   Later: {ui.accent('agbox domains')} / {ui.accent('agbox allow DOMAIN')} "
        "for the internet,"
        f" {cfg.CONFIG_NAME} for the rest."
    )
    return 0


def _write_generated(root: Path) -> Path:
    """Approve the settings just written and generate the files; returns
    where they went."""
    config = cfg.load(root)
    approval.approve(config)  # written by you just now
    # No docker calls here: base image and network are resolved at the first start.
    base = _placeholder_base(config)
    for name in config.agents:
        agent = known_agent(name)
        text = generate.dockerfile(config, agent, base)[0] if base else None
        generate.write_all(config, agent, dockerfile_text=text, networks=[])
    return config.state_dir


def _placeholder_base(config: cfg.Config) -> str | None:
    """The base image if known without docker; else the Dockerfile waits."""
    if not config.image:
        return docker.DEFAULT_IMAGE
    if config.image.startswith(("service:", ".", "~", "/")):
        return None
    return config.image
