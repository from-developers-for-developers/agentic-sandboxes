# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings the sandbox starts with must be ones you approved.

agbox.yaml and agbox.local.yaml live in the folder the agent can write to.
Without this check an agent could weaken its next sandbox (stop hiding .env),
mount anything through agbox.local.yaml, or have `host_values` run commands on
this machine. The approved copies live outside the folder, in the user's
config directory, where the sandbox cannot reach them.

What is compared and stored is the text the settings were loaded from
(Config.texts), never a second read of the files: an agent changing them in
between cannot get unapproved settings used. Compose is given the approved
copy of agbox.local.yaml (approved_override), not the folder's file.
"""

from __future__ import annotations

import difflib
import hashlib
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

from .config import CONFIG_NAME, OVERRIDE_NAME, Config, ConfigError, config_home

FILES = (CONFIG_NAME, OVERRIDE_NAME)
# Container settings in agbox.local.yaml that take a protection away.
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


def approved_override(config: Config) -> Path | None:
    """The approved copy of agbox.local.yaml, for compose; None without one."""
    path = store(config) / OVERRIDE_NAME
    return path if path.is_file() else None


def check(config: Config, interactive: bool | None = None) -> None:
    """Return if the settings are approved; ask about changes; raise if refused.
    Then the same for the URLs of the remotes `git.access` names."""
    _check_settings(config, interactive)
    _check_remotes(config, interactive)


def _check_settings(config: Config, interactive: bool | None) -> None:
    folder = store(config)
    current = _current(config)
    if not folder.exists():
        # Settings that came with the folder (e.g. a cloned repository) were
        # written by someone else, and host_values run on this machine.
        print(
            "agbox: first start in this folder; it comes with these sandbox settings:",
            file=sys.stderr,
        )
        for name in FILES:
            text = current[name]
            if text is not None:
                # Whole: a line starting with "#" may be content (inside a
                # block scalar), not a comment.
                sys.stderr.write(
                    f"--- {name}\n"
                    + "".join(f"  {shown(line)}\n" for line in text.splitlines())
                )
        _show_remotes(config)
        _confirm_risks(current[OVERRIDE_NAME], interactive)
        approve(config, git=False)
        return
    approved = _read(folder)
    if current == approved:
        return
    print(
        "agbox: the sandbox settings changed since you last approved them:",
        file=sys.stderr,
    )
    for name in FILES:
        if current[name] != approved[name]:
            diff = difflib.unified_diff(
                (approved[name] or "").splitlines(),
                (current[name] or "").splitlines(),
                f"{name} (approved)",
                f"{name} (now)",
                lineterm="",
            )
            sys.stderr.writelines(f"{shown(line)}\n" for line in diff)
            sys.stderr.write("\n")
    _show_remotes(config)
    _confirm_risks(current[OVERRIDE_NAME], interactive)
    approve(config, git=False)


def _confirm_risks(override: str | None, interactive: bool | None) -> None:
    """Ask to start, saying first what agbox.local.yaml takes away."""
    found = risks(override)
    if found:
        print(
            f"agbox: warning: {OVERRIDE_NAME} takes these protections away:",
            file=sys.stderr,
        )
        for risk in found:
            print(f"  - {shown(risk)}", file=sys.stderr)
    confirm(
        interactive,
        "start with these settings, without those protections?" if found else None,
    )


def risks(text: str | None) -> list[str]:
    """What agbox.local.yaml (its text) does that takes a protection of the
    sandbox away, in words, one entry each."""
    try:
        node = yaml.compose(text or "", Loader=_ComposeLoader)
        data = yaml.load(text or "", Loader=_ComposeLoader)
    except yaml.YAMLError as error:
        # Fail closed: what can't be read here can't be said to be safe.
        return [f"{OVERRIDE_NAME} could not be checked ({error.__class__.__name__})"]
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


def approve(config: Config, git: bool = True) -> None:
    """Store the settings as they were loaded into `config` as approved and,
    with `git`, what git in the folder would run as it is now (see gitguard).
    Approving a settings change at a start leaves git out: gitguard shows and
    asks about its own changes."""
    from . import gitguard

    folder = store(config)
    if git:
        gitguard.save(folder, gitguard.findings(config.root))
    _save_remotes(config)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    for name, text in _current(config).items():
        target = folder / name
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.write_text(text, encoding="utf-8")


def _current(config: Config) -> dict[str, str | None]:
    """The settings as loaded; a Config built by hand has no texts: read them."""
    if config.texts:
        return {name: config.texts.get(name) for name in FILES}
    return _read(config.config_dir)


def _read(folder: Path) -> dict[str, str | None]:
    return {
        name: (folder / name).read_text(encoding="utf-8")
        if (folder / name).is_file()
        else None
        for name in FILES
    }


# ---- the remotes git.access names
#
# `git.access` gives a credential to a remote by its name, and the URL behind
# the name is in the folder's git config: an agent that moved .git aside and
# wrote its own could point the name elsewhere. Each such remote's URLs are
# kept when you approve the settings; a change is asked about like any other.


def _remotes_store(config: Config) -> Path:
    key = hashlib.sha256(str(config.root).encode()).hexdigest()[:16]
    return config_home() / "approved-remotes" / key


def remotes_text(config: Config) -> str:
    """The URLs of the remotes `git.access` names, one line each."""
    from . import gitrepos
    from .config import access_pattern

    named = {k: v for k, v in config.git_access.items() if not access_pattern(k)}
    if not named:
        return ""
    urls: dict[str, list[str]] = {}
    for name, url in gitrepos.remotes(config.root):
        urls.setdefault(name, []).append(url)
    lines = []
    for name, auth in sorted(named.items()):
        for url in urls.get(name) or ["(no such remote)"]:
            lines.append(f"{name} {url} -> {auth}")
    return "".join(line + "\n" for line in lines)


def _show_remotes(config: Config) -> None:
    text = remotes_text(config)
    if text:
        sys.stderr.write(
            "--- the remotes git.access names, as they are now\n"
            + "".join(f"  {shown(line)}\n" for line in text.splitlines())
        )


def _save_remotes(config: Config) -> None:
    path = _remotes_store(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(remotes_text(config), encoding="utf-8")


def forget_remotes(config: Config) -> None:
    """Drop the folder's approved remote URLs (`agbox reset --all`)."""
    _remotes_store(config).unlink(missing_ok=True)


def _check_remotes(config: Config, interactive: bool | None) -> None:
    path = _remotes_store(config)
    current = remotes_text(config)
    approved = path.read_text(encoding="utf-8") if path.is_file() else None
    if approved is None:
        _save_remotes(config)  # nothing approved before: today's are yours
        return
    if current == approved:
        return
    print(
        "agbox: a remote that git.access gives a credential points elsewhere "
        "since you approved it:",
        file=sys.stderr,
    )
    diff = difflib.unified_diff(
        approved.splitlines(), current.splitlines(), "approved", "now", lineterm=""
    )
    sys.stderr.writelines(f"{shown(line)}\n" for line in diff)
    confirm(interactive, "give the credentials to these remotes?")
    _save_remotes(config)
