# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox add-project`, `agbox remove-project` and `agbox projects`: the
projects added to this folder's sandbox (`sandbox.projects`, see
documentation/projects.md).

They edit agbox.yaml's `sandbox.projects` alone, keeping the rest of the
file as it is, and approve nothing: the next start shows the change and asks.
"""

from __future__ import annotations

import dataclasses
import difflib
import os
import re
import sys
from pathlib import Path
from typing import Any

from .. import access, detect, gitrepos, proposal, tui, workspace
from .. import config as cfg
from ..approval import shown
from ..errors import AgboxError


def show(config: cfg.Config) -> int:
    """`agbox projects`: what is added, and what each brings."""
    if not config.projects:
        print(
            "agbox: no projects added to this sandbox; `agbox add-project PATH` "
            "adds one"
        )
        return 0
    for project in config.projects:
        own = project.config.texts.get(cfg.CONFIG_NAME) is not None
        print(f"{project.name}  {project.root}")
        print(f"  its own {cfg.CONFIG_NAME}: {'yes, merged' if own else 'none'}")
        for service, name in project.services.items():
            print(f"  service {service} as `{name}`")
    return 0


def add(
    config: cfg.Config,
    path: str | None,
    name: str | None,
    services: list[str] | None,
    yes: bool,
    interactive: bool,
) -> int:
    """`agbox add-project [PATH]`: check the folder, name it, pick its
    services, say what its own settings bring and what still needs you, then
    write it into agbox.yaml."""
    _editable(config)
    ui = tui.Terminal()
    if path is None:
        if not interactive:
            raise AgboxError("add-project: which folder? `agbox add-project PATH`")
        path = ui.text("Folder of the project to add (e.g. ../billing)")
    folder = cfg.project_folder(path, config.root, "add-project")
    for project in config.projects:
        if project.root == folder:
            raise AgboxError(f"{folder} is already added, as `{project.name}`")
    default = cfg.project_name(folder)
    if name is None:
        name = (
            ui.text("Its name here (a prefix for its services)", default)
            if interactive
            else default
        )
    if not cfg.PROJECT_NAME.fullmatch(name):
        raise AgboxError(f"name {name!r}: lower-case letters, digits and dashes")
    if any(project.name == name for project in config.projects):
        raise AgboxError(f"another project is named `{name}`; pass --name")

    own = cfg.project_settings(folder, config.hidden)
    if workspace.isolated(config):
        # Cloned like the main folder: refused now rather than at the start.
        workspace.check_repository(workspace.Clone(config, own, name))
    _tell_own_settings(ui, own, config)
    mapping = _services(ui, config, folder, name, services, interactive)
    for line in _env_hints(folder, mapping):
        ui.note(line)

    entry: dict[str, Any] = {"path": _written_path(path, folder, config.root)}
    if name != default:
        entry["name"] = name
    if mapping:
        prefixed = {s: f"{name}-{s}" for s in mapping}
        entry["services"] = list(mapping) if mapping == prefixed else mapping
    before = config.settings_file.read_text(encoding="utf-8")
    entries = [*_entries(before), entry]
    text = _edited(before, entries)
    after = cfg.load(config.root, config.settings, text=text)
    _tell_git(ui, after, name)
    return _write(config.settings_file, before, text, yes, interactive, f"add {name}")


def remove(root: Path, name: str, yes: bool, interactive: bool) -> int:
    """`agbox remove-project NAME`: take it out of `sandbox.projects`. Read
    as written, not loaded: a project whose folder is gone, or whose own
    settings no longer read, must still be removable."""
    settings = cfg.settings_file(root)
    if settings is None:
        raise AgboxError(f"no {cfg.CONFIG_NAME} in {root}")
    before = settings.read_text(encoding="utf-8")
    entries = _entries(before)
    names = [_entry_name(entry, root) for entry in entries]
    if name not in names:
        shown_names = ", ".join(n for n in names if n)
        raise AgboxError(
            f"no project `{name}` here"
            + (f" (added: {shown_names})" if shown_names else "")
        )
    del entries[names.index(name)]
    text = _edited(before, entries)
    data = cfg.parse(before) or {}
    sandbox = data.get("sandbox") if isinstance(data, dict) else None
    if isinstance(sandbox, dict) and sandbox.get("workspace") == cfg.WORKSPACE_ISOLATED:
        print(
            f"agbox: {name}'s clone stays, but nothing fetches from it once it is "
            "out: run `agbox fetch` first for what the agent committed there "
            "(adding the same folder back reaches it again)",
            file=sys.stderr,
        )
    return _write(settings, before, text, yes, interactive, f"remove {name}")


def _entry_name(entry: Any, root: Path) -> str | None:
    """The name a `sandbox.projects` entry goes by, as config.load would give
    it, without needing its folder to be there."""
    item = {"path": entry} if isinstance(entry, str) else entry
    if not isinstance(item, dict) or not isinstance(item.get("path"), str):
        return None
    if isinstance(item.get("name"), str):
        return str(item["name"])
    folder = Path(item["path"]).expanduser()
    folder = Path(os.path.normpath(folder if folder.is_absolute() else root / folder))
    return cfg.project_name(folder.resolve() if folder.is_dir() else folder)


def _editable(config: cfg.Config) -> None:
    if config.is_global:
        raise AgboxError(
            "added projects are for a folder's own agbox.yaml; run `agbox init` "
            "here first"
        )


def _entries(text: str) -> list[Any]:
    """`sandbox.projects` as written, each entry as it is."""
    data = cfg.parse(text) or {}
    found = data.get("sandbox", {}) if isinstance(data, dict) else {}
    value = found.get("projects") if isinstance(found, dict) else None
    return list(value) if isinstance(value, list) else []


def _edited(text: str, entries: list[Any]) -> str:
    try:
        return proposal.with_projects(text, entries)
    except proposal.ProposalError as error:
        raise AgboxError(str(error)) from None


def _written_path(given: str, folder: Path, root: Path) -> str:
    """As agbox.yaml should say it: relative to the folder when you gave it
    so, else as found."""
    if Path(given).expanduser().is_absolute():
        return str(folder)
    return os.path.relpath(folder, root.resolve())


def _tell_own_settings(ui: tui.Terminal, own: cfg.Config, main: cfg.Config) -> None:
    if own.texts.get(cfg.CONFIG_NAME) is None:
        ui.note(
            f"{own.root} has no {cfg.CONFIG_NAME}: this sandbox's protections "
            "apply there as they are."
        )
        return
    lines = []
    extra = [p for p in own.hidden if p not in main.hidden]  # main's apply too
    if extra:
        lines.append(f"hidden: {', '.join(extra)}")
    for target, source in own.replace.items():
        lines.append(f"replace: {target} with {source}")
    for key, entry in own.git_access.items():
        if cfg.access_pattern(key) and cfg.covered_pattern(key, main.git_access):
            lines.append(
                f"git.access: {key} is not used: this project's own rules cover "
                "those repositories"
            )
        else:
            lines.append(f"git.access: {key} uses its `{entry}`")
    ui.box(
        f"From its {cfg.CONFIG_NAME}, merged in",
        lines or ["nothing that belongs to its folder"],
    )
    ui.note(
        "Its other settings (image, install, domains, MCP servers) are not used: "
        "this project's serve the whole sandbox."
    )


def _services(
    ui: tui.Terminal,
    config: cfg.Config,
    folder: Path,
    name: str,
    given: list[str] | None,
    interactive: bool,
) -> dict[str, str]:
    """Its compose services the sandbox may reach, each with the name it is
    reached by; a name already taken is refused or asked again."""
    compose = detect.compose(folder)
    available = [s.name for s in compose.services] if compose else []
    if given is None:
        if not (interactive and available):
            return {}
        ui.note(f"Which of {name}'s compose services may the sandbox reach?")
        picked = ui.checkbox(available, [False] * len(available))
        given = [available[i] for i in picked]
    unknown = [s for s in given if available and s not in available]
    if unknown:
        raise AgboxError(
            f"{name}'s compose file has no service {', '.join(unknown)} "
            f"(it has: {', '.join(available)})"
        )
    taken = dict(config.service_names)
    mapping: dict[str, str] = {}
    for service in given:
        shown_as = f"{name}-{service}"
        while shown_as in taken or shown_as in mapping.values():
            if not interactive:
                raise AgboxError(
                    f"service name `{shown_as}` is taken in this sandbox; give "
                    f"{name} another --name"
                )
            shown_as = ui.text(f"`{shown_as}` is taken; another name for {service}")
            if not cfg.SERVICE_NAME.fullmatch(shown_as):
                raise AgboxError(f"{shown_as!r}: letters, digits and dashes")
        mapping[service] = shown_as
    return mapping


def _env_hints(folder: Path, mapping: dict[str, str]) -> list[str]:
    """Lines of the project's .env naming a service by its compose name,
    which this sandbox gives another name: its code would reach the wrong
    host, or none. Only said, never fixed: .env holds secrets."""
    env = folder / ".env"
    if env.is_symlink() or not env.is_file():
        return []
    renamed = {s: n for s, n in mapping.items() if s != n}
    hints = []
    try:
        lines = env.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        found = re.fullmatch(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
        if not found:
            continue
        value = found.group(2).strip().strip("'\"")
        for service, shown_as in renamed.items():
            if re.search(rf"(^|[/@:]){re.escape(service)}($|[:/])", value):
                hints.append(
                    f"{folder.name}/.env: {found.group(1)} names `{service}`, which "
                    f"is `{shown_as}` here. To point it there, keep a copy of .env "
                    "without its secrets (.env.agbox) and add `replace: {.env: "
                    f".env.agbox}}` under `security` in {folder.name}'s "
                    f"{cfg.CONFIG_NAME}."
                )
    return hints


def _tell_git(ui: tui.Terminal, config: cfg.Config, name: str) -> None:
    """Its remotes that no credential reaches: the sandbox can't push or
    fetch a private one. Said, with where to give one."""
    project = next(p for p in config.projects if p.name == name)
    left = []
    for remote in gitrepos.read(project.root):
        named = dataclasses.replace(remote, name=f"{name}:{remote.name}")
        if access.credential(named, config.git_access) is None and not remote.secret:
            left.append(f"{remote.name} ({remote.shown})")
    if left:
        ui.note(
            f"No credential reaches {name}'s remotes {', '.join(left)}: give one "
            f"in {name}'s own {cfg.CONFIG_NAME} (git.access, by remote name), or "
            "here by repository pattern (git.access: {host/team/*: ENTRY})."
        )


def _write(
    settings: Path,
    before: str,
    text: str,
    yes: bool,
    interactive: bool,
    what: str,
) -> int:
    diff = difflib.unified_diff(
        before.splitlines(),
        text.splitlines(),
        f"{cfg.CONFIG_NAME} (now)",
        f"{cfg.CONFIG_NAME} ({what})",
        lineterm="",
    )
    sys.stdout.writelines(f"{shown(line)}\n" for line in diff)
    if not yes:
        if not interactive:
            raise AgboxError("not written; run it in a terminal, or with --yes")
        if not tui.Terminal().confirm(f"Write this to {cfg.CONFIG_NAME}?"):
            print("agbox: nothing written")
            return 1
    cfg.write_in_folder(settings, text)
    print(
        f"agbox: {cfg.CONFIG_NAME} written; the next start shows the change and "
        "asks you to approve it"
    )
    return 0
