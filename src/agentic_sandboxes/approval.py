# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings the sandbox starts with must be ones you approved.

agbox.yaml and agbox.local.yaml live in the folder the agent can write to.
Without this check an agent could weaken its next sandbox (stop hiding .env),
mount anything through agbox.local.yaml, or have `host_values` run commands on
this machine. The approved copies live outside the folder, in the user's
config directory, where the sandbox cannot reach them.

What is compared and stored is the text the settings were loaded from
(Config.texts), never a second read of the files: an agent changing them in
between cannot get unapproved settings used. Compose is given the `compose:`
of the approved copy of agbox.local.yaml (approved_override), never the
folder's file.
"""

from __future__ import annotations

import difflib
import hashlib
import shutil
import sys
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from .config import (
    COMPOSE_KEY,
    CONFIG_NAME,
    OVERRIDE_NAME,
    Config,
    ConfigError,
    compose_node,
    compose_part,
    config_home,
)

if TYPE_CHECKING:
    from .gitrepos import Remote

FILES = (CONFIG_NAME, OVERRIDE_NAME)
# Where added projects' approved settings are kept, in the store.
PROJECTS_DIR = "projects"
# The approved `compose:` of agbox.local.yaml, as compose reads it.
APPROVED_COMPOSE = "compose.yaml"
# Container settings in agbox.local.yaml's `compose:` that take a protection
# away.
HOST_NAMESPACES = ("network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup")
# Lists of agbox's own protections: compose's `!reset` or `!override` tags
# on them drop what agbox set (cap_drop ALL, no-new-privileges).
PROTECTIONS = ("cap_drop", "security_opt")
COMPOSE_TAGS = ("!reset", "!override")
# Mount sources that hand over Docker (and with it the host) or the host's
# system.
HOST_PATHS = ("/", "/proc", "/sys", "/dev", "/run", "/var/run", "/etc")
SOCKETS = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock")


def store(config: Config) -> Path:
    key = hashlib.sha256(str(config.config_dir).encode()).hexdigest()[:16]
    return config_home() / "approved" / key


def approved_settings(config: Config) -> str | None:
    """The approved text of agbox.yaml; None before the first approval."""
    return approved_text(config, CONFIG_NAME)


def approved_override(config: Config) -> Path | None:
    """The `compose:` of the approved copy of agbox.local.yaml, as a file for
    compose; None without one."""
    folder = store(config)
    path = folder / OVERRIDE_NAME
    if not path.is_file():
        return None
    try:
        text = compose_part(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ConfigError(f"{OVERRIDE_NAME} (approved): {error}") from None
    target = folder / APPROVED_COMPOSE
    if text is None:
        target.unlink(missing_ok=True)
        return None
    target.write_text(text, encoding="utf-8")
    return target


def check(
    config: Config,
    interactive: bool | None = None,
    remotes: list[Remote] | None = None,
) -> None:
    """Return if the settings, and the remotes `git.access` gives a
    credential, are approved; ask about changes; raise if refused. `remotes`:
    the folder's, as read once for this start (read here without)."""
    pins = remotes_text(config, remotes)
    changes = pin_changes(config, pins)
    if _settings_approved(config):
        if not changes:
            if _read_pins(config) is None:
                _save_pins(config, pins)  # nothing to approve: no credential given
            return
        print(
            "agbox: the remotes git.access gives a credential changed since you "
            "approved them:",
            file=sys.stderr,
        )
        _show_changes(changes)
        confirm(interactive, "give the credentials to these remotes?")
        _save_pins(config, pins)
        return
    _check_settings(config, interactive, changes)
    _save_pins(config, pins)


def _settings_approved(config: Config) -> bool:
    folder = store(config)
    current = _current(config)
    return folder.exists() and current == _read(folder, list(current))


def _label(config: Config, name: str) -> str:
    """How a settings file of `_current` is shown: by its name, an added
    project's by its path."""
    project, _, file = name.removeprefix(PROJECTS_DIR + "/").partition("/")
    if not file:
        return config.file_name(name)
    for added in config.projects:
        if added.name == project:
            return str(added.config.config_dir / added.config.file_name(file))
    return name


def _check_settings(
    config: Config, interactive: bool | None, changes: list[str]
) -> None:
    folder = store(config)
    current = _current(config)
    if not folder.exists():
        # Settings that came with the folder (e.g. a cloned repository) were
        # written by someone else, and host_values run on this machine.
        print(
            "agbox: first start in this folder; it comes with these sandbox settings:",
            file=sys.stderr,
        )
        for name, text in current.items():
            if text is not None:
                # Whole: a line starting with "#" may be content (inside a
                # block scalar), not a comment.
                sys.stderr.write(
                    f"--- {_label(config, name)}\n"
                    + "".join(f"  {shown(line)}\n" for line in text.splitlines())
                )
        _show_changes(changes)
        _confirm_risks(current[OVERRIDE_NAME], interactive, config.local_name)
        approve(config, git=False, pins=False)
        return
    approved = _read(folder, list(current))
    print(
        "agbox: the sandbox settings changed since you last approved them:",
        file=sys.stderr,
    )
    for name in current:
        if current[name] != approved[name]:
            diff = difflib.unified_diff(
                (approved[name] or "").splitlines(),
                (current[name] or "").splitlines(),
                f"{_label(config, name)} (approved)",
                f"{_label(config, name)} (now)",
                lineterm="",
            )
            sys.stderr.writelines(f"{shown(line)}\n" for line in diff)
            sys.stderr.write("\n")
    _show_changes(changes)
    _confirm_risks(current[OVERRIDE_NAME], interactive, config.local_name)
    approve(config, git=False, pins=False)


def _confirm_risks(
    override: str | None, interactive: bool | None, name: str = OVERRIDE_NAME
) -> None:
    """Ask to start, saying first what agbox.local.yaml (`name`) takes away."""
    found = risks(override)
    if found:
        print(
            f"agbox: warning: {name} takes these protections away:",
            file=sys.stderr,
        )
        for risk in found:
            print(f"  - {shown(risk)}", file=sys.stderr)
    confirm(
        interactive,
        "start with these settings, without those protections?" if found else None,
    )


def risks(text: str | None) -> list[str]:
    """What agbox.local.yaml (its text) does in its `compose:` that takes a
    protection of the sandbox away, in words, one entry each."""
    try:
        node = compose_node(text)
        data = yaml.load(text or "", Loader=_ComposeLoader)
    except yaml.YAMLError as error:
        # Fail closed: what can't be read here can't be said to be safe.
        return [f"{OVERRIDE_NAME} could not be checked ({error.__class__.__name__})"]
    data = data.get(COMPOSE_KEY) if isinstance(data, dict) else None
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return []
    found = []
    for name, spec in services.items():
        if isinstance(spec, dict):
            found += [f"{name}: {risk}" for risk in _service_risks(spec)]
    found += [
        f"{service}: {key} {tag}: drops the protections agbox sets there"
        for service, key, tag in _replaced(node)
    ]
    return found


class _ComposeLoader(yaml.SafeLoader):
    """YAML as compose reads it: `!reset` and `!override` (and any other tag)
    load as the plain value they carry."""


def _plain(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


_ComposeLoader.add_multi_constructor("!", _plain)


def _replaced(node: yaml.Node | None) -> list[tuple[str, str, str]]:
    """(service, key, tag) for each protection list a compose tag replaces."""
    found: list[tuple[str, str, str]] = []
    if not isinstance(node, yaml.MappingNode):
        return found
    for key, services in node.value:
        if key.value != "services" or not isinstance(services, yaml.MappingNode):
            continue
        for name, spec in services.value:
            if not isinstance(spec, yaml.MappingNode):
                continue
            for field, value in spec.value:
                if field.value in PROTECTIONS and value.tag in COMPOSE_TAGS:
                    found.append((str(name.value), field.value, value.tag))
    return found


def _service_risks(spec: dict[str, Any]) -> list[str]:
    found = []
    if spec.get("privileged"):
        found.append("privileged: every capability and device of the host")
    for added in _strings(spec.get("cap_add")):
        found.append(f"cap_add {added}: a capability the agent's sessions keep")
    for option in _strings(spec.get("security_opt")):
        lowered = option.lower().replace("=", ":")
        if "unconfined" in lowered or lowered in (
            "no-new-privileges:false",
            "label:disable",
        ):
            found.append(f"security_opt {option}: a kernel protection turned off")
    for key in HOST_NAMESPACES:
        value = str(spec.get(key) or "")
        if value == "host" or value.startswith(("container:", "service:")):
            found.append(f"{key}: {value}: shares what should be the sandbox's own")
    if spec.get("devices"):
        found.append("devices: host devices inside the sandbox")
    if spec.get("user") is not None:
        found.append("user: the network block is set up as root; agbox won't start")
    if spec.get("entrypoint") is not None:
        found.append("entrypoint: skips the network block and the drop of privileges")
    environment = spec.get("environment")
    names = (
        list(environment)
        if isinstance(environment, dict)
        else [str(e).split("=", 1)[0] for e in _strings(environment)]
    )
    for variable in names:
        if str(variable).startswith("AGBOX_"):
            found.append(
                f"environment {variable}: changes how agbox sets the sandbox up"
            )
    for source in _mount_sources(spec.get("volumes")):
        clean = source.rstrip("/") or "/"
        if clean.endswith(SOCKETS):
            found.append(f"volumes {source}: control of Docker, and with it the host")
        elif clean in HOST_PATHS:
            found.append(f"volumes {source}: the host's system files")
    return found


def _strings(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _mount_sources(volumes: Any) -> list[str]:
    sources = []
    for volume in volumes if isinstance(volumes, list) else []:
        if isinstance(volume, dict):
            sources.append(str(volume.get("source") or ""))
        else:
            sources.append(str(volume).split(":", 1)[0])
    return [s for s in sources if s.startswith(("/", "~", "."))]


def shown(line: str) -> str:
    """`line` as it may be shown in a terminal: control characters (escape
    sequences could erase or redraw what the text says) as visible codes."""
    return "".join(
        c
        if c == "\t" or unicodedata.category(c)[0] != "C"
        else c.encode("unicode_escape").decode("ascii")
        for c in line
    )


def confirm(interactive: bool | None, question: str | None = None) -> None:
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        raise ConfigError("not started; review the settings, then run `agbox approve`")
    question = question or "start with these settings?"
    try:
        answer = input(f"agbox: {question} [y/N] ").strip().lower()
    except EOFError:  # Ctrl-D: no
        print(file=sys.stderr)
        answer = ""
    if answer not in ("y", "yes"):
        raise ConfigError("not started; the settings were not approved")


def approve(
    config: Config,
    git: bool = True,
    pins: bool = True,
    remotes: list[Remote] | None = None,
) -> None:
    """Store the settings as they were loaded into `config` as approved and,
    with `git`, what git in the folder would run as it is now (see gitguard);
    with `pins`, the remotes git.access gives a credential, as they are now
    (`remotes`, read here without). Approving a settings change at a start
    leaves git out: gitguard shows and asks about its own changes."""
    from . import gitguard

    folder = store(config)
    if git:
        gitguard.save(folder, gitguard.sandbox_findings(config))
    if pins:
        _save_pins(config, remotes_text(config, remotes))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    # Projects no longer added leave nothing approved behind.
    shutil.rmtree(folder / PROJECTS_DIR, ignore_errors=True)
    for name, text in _current(config).items():
        target = folder / name
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")


def approve_written(config: Config, written: str, name: str = CONFIG_NAME) -> bool:
    """`agbox init`: approve exactly the text it wrote to `name` (agbox.yaml,
    or agbox.local.yaml), `written`, and only while the file still holds it
    (changed since, by anyone: nothing is approved, and the next start shows
    it and asks). The caller approves only what it wrote from what is
    approved or chosen by you: a kept part (agbox.local.yaml's `compose:`,
    say) that wasn't approved is shown and asked about at the next start,
    with its risks. Never the remotes (the next start shows those that get a
    credential). What git would run is not approved either: an approved
    baseline stays, and the next start asks about anything new; with none yet
    (a folder's first start), that start takes what git runs then as yours,
    as it always has. Returns whether it approved."""
    path = config.config_dir / config.file_name(name)
    try:
        on_disk = path.read_text(encoding="utf-8") if not path.is_symlink() else None
    except OSError:
        on_disk = None
    if on_disk != written:
        return False
    folder = store(config)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    (folder / name).write_text(written, encoding="utf-8")
    return True


def approved_text(config: Config, name: str) -> str | None:
    """The approved text of one settings file; None if there is none."""
    path = store(config) / name
    return path.read_text(encoding="utf-8") if path.is_file() else None


def is_approved(config: Config) -> bool:
    """Whether the settings as loaded are the approved ones, every file."""
    return _settings_approved(config)


def _current(config: Config) -> dict[str, str | None]:
    """The settings as loaded (a Config built by hand has no texts: read
    them), and each added project's own, as `projects/NAME/FILE`: they
    decide what the sandbox gives that project, so they are approved too."""
    if config.texts:
        current = {name: config.texts.get(name) for name in FILES}
    else:
        current = {
            name: _read_file(config.config_dir / config.file_name(name))
            for name in FILES
        }
    for project in config.projects:
        for name in FILES:
            current[f"{PROJECTS_DIR}/{project.name}/{name}"] = project.config.texts.get(
                name
            )
    return current


def _read_file(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _read(folder: Path, names: list[str]) -> dict[str, str | None]:
    return {name: _read_file(folder / name) for name in names}


# ---- the remotes git.access gives a credential
#
# `git.access` gives a credential to a remote by its name, to the remotes a
# pattern matches, or ("*", SSH keys only) to every remote; the URLs are in
# the folder's git config, and an agent that moved .git aside and wrote its
# own could point them elsewhere. So every remote that gets a credential is
# kept, with its URL, when you approve the settings ("pinned"), and any new
# or changed one is shown and asked about before a start.


def _pins_store(config: Config) -> Path:
    key = hashlib.sha256(str(config.root).encode()).hexdigest()[:16]
    return config_home() / "approved-remotes" / key


def remotes_text(config: Config, remotes: list[Remote] | None = None) -> str:
    """Each remote that gets a credential: "name<TAB>url<TAB>auth<TAB>where"
    lines, `where` the repository it reaches (host/path, an alias resolved)."""
    from . import access

    if not config.git_access:
        return ""
    if remotes is None:
        from . import projects

        remotes = projects.remotes(config)
    lines = []
    for remote in remotes:
        if remote.secret:
            continue  # gets nothing (access.plan), and its URL is never kept
        name = access.credential(remote, config.git_access)
        if name is not None:
            line = f"{remote.name}\t{remote.url}\t{name}\t{remote.shown}"
            if line not in lines:
                lines.append(line)
    return "".join(line + "\n" for line in sorted(lines))


def _parse_pins(text: str) -> tuple[set[tuple[str, str, str]], dict[str, str]]:
    """The (name, url, auth) pins, and where each URL goes (host/path)."""
    found = set()
    where: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) in (3, 4):  # noqa: PLR2004
            found.add((parts[0], parts[1], parts[2]))
            where[parts[1]] = parts[3] if len(parts) == 4 else _where(parts[1])  # noqa: PLR2004
    return found, where


def _read_pins(config: Config) -> str | None:
    path = _pins_store(config)
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _save_pins(config: Config, text: str) -> None:
    path = _pins_store(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def pin_changes(config: Config, now: str) -> list[str]:
    """What changed since the remotes were last approved, in words: "remote
    origin: OLD → NEW, gets work"; for a credential of your global settings,
    the first time it goes to a host from this folder. Empty when nothing."""
    from .config import GLOBAL_SCOPE

    before, where_before = _parse_pins(_read_pins(config) or "")
    after, where = _parse_pins(now)
    where = {**where_before, **where}

    def shown_url(url: str) -> str:
        # Where it goes first: `https://github.com@evil.example/…` reads as
        # GitHub, and goes to evil.example.
        place = where.get(url) or _where(url)
        return place if place == url else f"{place} ({url})"

    lines: list[str] = []
    for name in sorted({n for n, _, _ in before | after}):
        gone = sorted((u, a) for n, u, a in before - after if n == name)
        for url, auth in sorted((u, a) for n, u, a in after - before if n == name):
            if gone:
                old, _ = gone.pop(0)
                lines.append(
                    f"remote {name}: {shown_url(old)} → {shown_url(url)}, gets {auth}"
                )
            else:
                lines.append(f"remote {name}: {shown_url(url)} gets {auth} (new)")
            entry = config.auth.get(auth)
            host = _host(where.get(url) or _where(url))
            known = {
                _host(where.get(u) or _where(u)) for _, u, a in before if a == auth
            }
            if entry is not None and entry.scope == GLOBAL_SCOPE and host not in known:
                lines.append(
                    f"  `{auth}` is from your global settings: its credential goes "
                    f"to {host} for the first time from this folder"
                )
        for url, auth in gone:
            lines.append(f"remote {name}: {shown_url(url)} no longer gets {auth}")
    return lines


def _where(url: str) -> str:
    """host/path of a URL, read as written (no alias resolved)."""
    from . import gitrepos

    repo = gitrepos.parse(url)
    return f"{repo.host}/{repo.path}" if repo else url


def _host(where: str) -> str:
    return where.partition("/")[0]


def _show_changes(changes: list[str]) -> None:
    if changes:
        sys.stderr.write(
            "--- remotes that get a credential\n"
            + "".join(f"  {shown(line)}\n" for line in changes)
        )


def forget_remotes(config: Config) -> None:
    """Drop the folder's approved remote URLs (`agbox reset --all`)."""
    _pins_store(config).unlink(missing_ok=True)
