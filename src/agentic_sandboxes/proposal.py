# SPDX-License-Identifier: GPL-3.0-or-later
"""What the agent proposes for its own sandbox, applied once you agree.

The agent can't change agbox.yaml (read-only inside), and the outbound list
lives on this machine. It can write one file, the proposal, in a folder of
agbox's state mounted into the sandbox (MOUNT_TARGET): commands to install,
commands that set the project up, a base image, the folder's compose
services to reach and domains to allow, each with its reason. When its
session ends, agbox reads the file here (never through a link), refuses
anything else, shows it and asks; only on a yes does agbox itself edit
agbox.yaml and allow the domains. Until then nothing written there decides
anything. While the agent sets the sandbox up (agentsetup.py), and in no other
run, the proposal may hold more: see setupproposal.py.
"""

from __future__ import annotations

import copy
import errno
import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import approval, outbound, review, setupproposal
from .config import (
    CONFIG_NAME,
    OVERRIDE_NAME,
    Config,
    ConfigError,
    flatten,
    load,
    parse,
    refuse_link,
    replacements,
    scalar,
    write_in_folder,
)
from .proposalentry import (
    MAX_ENTRIES,
    MAX_VALUE,
    Entry,
    ProposalError,
    control,
    entries,
    reason,
)

__all__ = ["MAX_ENTRIES", "Entry", "Proposal", "ProposalError"]

MOUNT_TARGET = "/run/agbox/proposal"
FILE_NAME = "proposal.yaml"
FOLDER_NAME = "proposal"
MAX_BYTES = 64 * 1024
MAX_IMAGE = 300
# What may be proposed, and the field naming each entry's value: additions to
# sandbox.install, sandbox.setup and sandbox.services, a sandbox.image, domains
# to allow.
KINDS = {
    "install": "command",
    "setup": "command",
    "image": "name",
    "services": "name",
    "domains": "name",
}
# agbox.yaml's lists a proposal adds to, by `group.key`.
LISTS = (
    "sandbox.install",
    "sandbox.setup",
    "sandbox.services",
    "sandbox.copy",
    "security.hidden",
)
INSTALL_TITLE = "Run a command as root while the image is built"
SETUP_TITLE = "Run a command in the clone before the agent starts"
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


@dataclass
class Proposal:
    install: list[Entry] = field(default_factory=list)
    setup: list[Entry] = field(default_factory=list)
    image: Entry | None = None
    services: list[Entry] = field(default_factory=list)
    domains: list[Entry] = field(default_factory=list)
    # Only while the agent sets the sandbox up.
    more: list[setupproposal.Item] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.settings or self.domains or self.more)

    @property
    def settings(self) -> bool:
        """Whether it changes agbox.yaml (not only the outbound list, or
        agbox.local.yaml)."""
        return bool(
            self.image
            or any(new for _, new in self.lists)
            or any(not item.own for item in self.more)
        )

    @property
    def lists(self) -> list[tuple[str, list[Entry]]]:
        """What it adds to each list of agbox.yaml's `sandbox:`, by key."""
        return [
            ("install", self.install),
            ("setup", self.setup),
            ("services", self.services),
        ]


@dataclass(frozen=True)
class Applied:
    """A proposal as applied: the settings now, and how to go back."""

    config: Config
    before: str | None  # agbox.yaml's text before; None: left as it was
    approved: bool  # the new text is approved (the old one was)
    summary: str
    # agbox.local.yaml likewise; `local_before` None: there was none.
    local: bool = False  # whether it was written
    local_before: str | None = None
    local_approved: bool = False
    # The remotes approved to get a token before it.
    pins: str | None = None


def folder(config: Config) -> Path:
    """The folder mounted, writable, at MOUNT_TARGET."""
    return config.state_dir / FOLDER_NAME


def read(config: Config, wide: bool = False) -> Proposal | None:
    """The agent's proposal, less what the sandbox has already; None when
    there is none. Raises ProposalError for one agbox won't apply. wide: the
    agent sets the sandbox up, and may propose setupproposal's keys too."""
    text = _read_text(folder(config) / FILE_NAME)
    if text is None:
        return None
    return _new(config, parse_text(text, wide))


def pending(config: Config) -> bool:
    """Whether the agent left a proposal (read or not)."""
    path = folder(config) / FILE_NAME
    return path.exists() or path.is_symlink()


def clear(config: Config) -> None:
    """Empty the proposal folder (never following a link the agent made)."""
    base = folder(config)
    if base.is_symlink() or not base.is_dir():
        return
    for entry in base.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


def _read_text(path: Path) -> str | None:
    where = f"the agent's proposal ({path.name})"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ProposalError(f"{where} is a symbolic link; not read") from None
        raise ProposalError(f"{where} could not be read ({error.strerror})") from None
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ProposalError(f"{where} is not a plain file; not read")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ProposalError(f"{where} is larger than {MAX_BYTES // 1024} KiB")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ProposalError(f"{where} is not UTF-8 text") from None


def parse_text(text: str, wide: bool = False) -> Proposal:
    """A proposal from its YAML; anything but the known keys, each entry
    with its reason, is refused whole."""
    try:
        # An alias can make a few lines endless.
        if any(isinstance(t, yaml.AliasToken) for t in yaml.scan(text)):
            raise ProposalError("the proposal uses a YAML alias (*name): write it out")
        data = parse(text)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise ProposalError(f"the proposal is not valid YAML ({error})") from None
    if data is None:
        return Proposal()
    if not isinstance(data, dict):
        raise ProposalError("the proposal must be a mapping (install, image, ...)")
    known = [*KINDS, *(setupproposal.FIELDS if wide else ())]
    unknown = sorted(str(k) for k in data if k not in known)
    if unknown:
        raise ProposalError(
            f"the proposal asks for {', '.join(f'`{k}`' for k in unknown)}, which "
            f"only you can change; it may hold {', '.join(known)}. Nothing was applied"
        )
    image = data.get("image")
    return Proposal(
        install=[_entry(e, "install") for e in entries(data, "install")],
        setup=[_entry(e, "setup") for e in entries(data, "setup")],
        image=_entry(image, "image") if image is not None else None,
        services=[_entry(e, "services") for e in entries(data, "services")],
        domains=[_entry(e, "domains") for e in entries(data, "domains")],
        more=setupproposal.parse_items(data) if wide else [],
    )


def _entry(item: Any, key: str) -> Entry:
    name = KINDS[key]
    where = f"proposal: `{key}`"
    if not isinstance(item, dict) or set(item) != {name, "why"}:
        raise ProposalError(f"{where}: each entry is `{name}:` and `why:`, no more")
    value = item[name]
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_VALUE:
        raise ProposalError(f"{where}: `{name}` must be text")
    why = reason(item, where, value)
    value = value.strip()
    if any(control(c) for c in value if c not in "\n\t"):
        raise ProposalError(f"{where}: `{name}` holds control characters")
    if key == "image" and (any(c.isspace() for c in value) or len(value) > MAX_IMAGE):
        raise ProposalError(f"{where}: `{value[:60]}` is not an image")
    if key == "services" and not SERVICE.fullmatch(value):
        raise ProposalError(f"{where}: `{value[:60]}` is not a service name")
    if key == "domains":
        try:
            value = outbound.normalize(value)
        except ConfigError as error:
            raise ProposalError(f"{where}: {error}") from None
    return Entry(value, why)


def _new(config: Config, proposal: Proposal) -> Proposal:
    """`proposal` without what is there already; a domain your list refuses,
    or a Dockerfile outside the folder, is refused."""
    if proposal.image is not None and _outside(config, proposal.image.value):
        raise ProposalError(
            f"the proposal sets `sandbox.image` to {proposal.image.value}, a "
            "Dockerfile outside this folder (built with its folder's files); only "
            "you can point the image there. Nothing was applied"
        )
    more = setupproposal.resolve(config, proposal.more)
    needed = [Entry(host, why) for host, why in setupproposal.hosts(more)]
    allowed, denied = outbound.effective(config)
    domains: list[Entry] = []
    for entry in [*proposal.domains, *needed]:
        name = entry.value
        host = name.partition(":")[0]
        if any(host == d or host.endswith("." + d) for d in denied):
            raise ProposalError(
                f"the proposal asks for {name}, which your outbound list refuses; "
                f"only you can lift that (`agbox allow {name}`). Nothing was applied"
            )
        covered = name in allowed or (
            ":" not in name and outbound.reaches(config, name)
        )
        if not covered and name not in (d.value for d in domains):
            domains.append(entry)
    return Proposal(
        install=_unique(proposal.install, config.install),
        setup=_unique(proposal.setup, config.setup),
        image=proposal.image
        if proposal.image and proposal.image.value != config.image
        else None,
        services=_unique(proposal.services, config.services),
        domains=domains,
        more=more,
    )


def _outside(config: Config, image: str) -> bool:
    """Whether `image` names a path outside the folder (as docker.resolve_base
    reads it: from where agbox.yaml is), not an image by name: its build would
    send that folder's files, which the agent may not see."""
    if image.startswith("service:"):
        return False
    path = Path(os.path.normpath(config.config_dir / Path(image).expanduser()))
    if not (image.startswith((".", "/", "~")) or path.exists()):
        return False
    root = Path(os.path.normpath(config.root))
    return path != root and root not in path.parents


def _unique(entries: list[Entry], present: list[str]) -> list[Entry]:
    found: list[Entry] = []
    for entry in entries:
        if entry.value not in present and entry.value not in (e.value for e in found):
            found.append(entry)
    return found


def changes(config: Config, proposal: Proposal) -> list[review.Change]:
    """The proposal as the changes you go through, each with its reason."""
    shared = str(config.settings_file)
    if config.is_global:
        shared += " (your global settings: every folder that uses them)"
    found = [
        review.Change(title, f"{key} in {shared}", review.body(e.value), e.why)
        for title, key, new in (
            (INSTALL_TITLE, "sandbox.install", proposal.install),
            (SETUP_TITLE, "sandbox.setup", proposal.setup),
        )
        for e in new
    ]
    if proposal.image is not None:
        old = config.image or "(agbox's default)"
        found.append(
            review.Change(
                "Build the sandbox from another base image",
                f"sandbox.image in {shared}",
                review.body(proposal.image.value, old),
                proposal.image.why,
            )
        )
    found += [
        review.Change(
            "Let the agent reach a service of your compose project",
            f"sandbox.services in {shared}",
            review.body(e.value),
            e.why,
        )
        for e in proposal.services
    ]
    found += setupproposal.changes(proposal.more, shared)
    found += [
        review.Change(
            "Let the sandbox connect to a domain, with its subdomains",
            "this folder's outbound list, on this machine; applies at once",
            review.body(e.value),
            e.why,
            ("it can receive anything the agent can read",),
        )
        for e in proposal.domains
    ]
    return found


def summary(proposal: Proposal) -> str:
    """The proposal in one line, for the agent's next prompt."""
    parts = [f"sandbox.install + `{e.value}`" for e in proposal.install]
    parts += [f"sandbox.setup + `{e.value}`" for e in proposal.setup]
    if proposal.image is not None:
        parts.append(f"sandbox.image `{proposal.image.value}`")
    parts += [f"sandbox.services + {e.value}" for e in proposal.services]
    parts += setupproposal.summary(proposal.more)
    parts += [f"allowed domain {e.value}" for e in proposal.domains]
    return "; ".join(parts)


def preview(config: Config, proposal: Proposal) -> Config:
    """The settings as `proposal` would leave them, nothing written; raises
    ProposalError when they would not be valid."""
    return _after(config, proposal, *_texts(config, proposal, {}))


def _texts(
    config: Config, proposal: Proposal, auth: dict[str, dict[str, str]]
) -> tuple[str | None, str | None]:
    """agbox.yaml's and agbox.local.yaml's new texts (None: not changed)."""
    shared = None
    if proposal.settings:
        path = config.settings_file
        refuse_link(path)
        shared = edited(path.read_text(encoding="utf-8"), proposal)
    return shared, setupproposal.local_text(config, proposal.more, auth)


def _after(
    config: Config, proposal: Proposal, shared: str | None, local: str | None
) -> Config:
    """The settings as these texts leave them, checked."""
    try:
        after = load(config.root, config.settings, text=shared, local_text=local)
        if proposal.more:
            replacements(after)
    except ConfigError as error:
        raise ProposalError(f"the settings would not be valid: {error}") from None
    return after


def apply(
    config: Config, proposal: Proposal, auth: dict[str, dict[str, str]] | None = None
) -> Applied:
    """Write the proposal into agbox.yaml (and what is yours alone into
    agbox.local.yaml) and allow its domains. Each new text is approved when
    the one it changes was: you have just agreed to the difference. auth:
    where you keep each token it needs, by `auth` name. Raises ProposalError,
    changing nothing, when the edit can't be made safely."""
    shared, local = _texts(config, proposal, auth or {})
    _after(config, proposal, shared, local)
    before = local_before = None
    approved = local_approved = False
    pins = approval.pins(config)
    started = approval.approved_settings(config) is not None
    if local is not None:
        path = config.override_file
        refuse_link(path)
        if path.is_file():
            local_before = path.read_text(encoding="utf-8")
        local_approved = started and (
            approval.approved_text(config, OVERRIDE_NAME) == local_before
        )
    if shared is not None:
        before = config.settings_file.read_text(encoding="utf-8")
        approved = approval.approved_settings(config) == before
        write_in_folder(config.settings_file, shared)
        if approved:
            approval.approve_written(config, shared)
    if local is not None:
        write_in_folder(config.override_file, local)
        if local_approved:
            approval.approve_written(config, local, OVERRIDE_NAME)
    if proposal.domains:
        outbound.change(config, [e.value for e in proposal.domains], True, False)
    after = load(config.root, config.settings)
    if local_approved:
        approval.approve_remotes(after, setupproposal.pins(proposal.more))
    return Applied(
        after,
        before,
        approved,
        summary(proposal),
        local=local is not None,
        local_before=local_before,
        local_approved=local_approved,
        pins=pins,
    )


def undo(applied: Applied) -> Config:
    """Put agbox.yaml and agbox.local.yaml back as they were before `applied`
    (its domains stay allowed); returns the settings."""
    config = applied.config
    if applied.before is not None:
        write_in_folder(config.settings_file, applied.before)
        if applied.approved:
            approval.approve_written(config, applied.before)
    if applied.local:
        if applied.local_before is None:
            config.override_file.unlink(missing_ok=True)
            if applied.local_approved:
                approval.approve_gone(config, OVERRIDE_NAME)
        else:
            write_in_folder(config.override_file, applied.local_before)
            if applied.local_approved:
                approval.approve_written(config, applied.local_before, OVERRIDE_NAME)
        approval.restore_pins(config, applied.pins)
    return load(config.root, config.settings)


# ---- editing agbox.yaml's text, keeping everything else (comments included)


def edited(text: str, proposal: Proposal) -> str:
    """agbox.yaml's `text` with the proposal's settings added. Checked: the
    result must mean what was there plus the proposal, nothing else."""
    expected = _flat(text)
    result = text
    for group, key, new in _added(proposal):
        name = f"{group}.{key}"
        present = expected.get(name, [])
        result = _add_items(result, key, present, new, group)
        expected[name] = present + [e.value for e in new]
    if proposal.image is not None:
        result = _set_scalar(result, "image", proposal.image)
        expected["sandbox.image"] = proposal.image.value
    for name, value in _mappings(expected, proposal).items():
        group, _, key = name.partition(".")
        result = _set_block(result, group, key, value)
        expected[name] = value
    try:
        same = _flat(result) == expected
    except ProposalError:  # the edit broke it (a layout it didn't expect)
        same = False
    if not same:
        raise ProposalError(
            "agbox.yaml is laid out in a way agbox can't edit safely; add these "
            "yourself:\n" + _block(proposal)
        )
    return result


def _added(proposal: Proposal) -> list[tuple[str, str, list[Entry]]]:
    """What it adds to each list of agbox.yaml: (group, key, new items)."""

    def items(kind: str) -> list[Entry]:
        return [Entry(i.name, i.why) for i in proposal.more if i.key == kind]

    lists = [("sandbox", key, new) for key, new in proposal.lists]
    lists.append(("sandbox", "copy", items(setupproposal.COPY)))
    lists.append(("security", "hidden", items(setupproposal.HIDDEN)))
    return [each for each in lists if each[2]]


def _mappings(flat: dict[str, Any], proposal: Proposal) -> dict[str, Any]:
    """agbox.yaml's mappings the proposal changes, by `group.key`, whole."""
    found: dict[str, Any] = {}

    def now(name: str) -> dict[str, Any]:
        if name not in found:
            found[name] = copy.deepcopy(flat.get(name) or {})
        value: dict[str, Any] = found[name]
        return value

    for item in proposal.more:
        if item.own:
            continue
        if item.key == setupproposal.ENV:
            now("agent.env")[item.name] = item.value
        elif item.key == setupproposal.REPLACE:
            now("security.replace")[item.name] = item.value
        elif item.key == setupproposal.MCP:
            servers = now("agent.mcp")
            present = servers.get(item.agent) or {}
            servers[item.agent] = {**present, item.name: item.value}
    return found


def _flat(text: str) -> dict[str, Any]:
    """agbox.yaml's settings as `group.key` -> value, the lists agbox edits
    as lists of strings (one string is a list of one, as config reads it)."""
    try:
        data = parse(text) or {}
    except yaml.YAMLError as error:
        raise ProposalError(f"agbox.yaml can't be read ({error})") from None
    if not isinstance(data, dict):
        raise ProposalError("agbox.yaml is not a mapping of settings")
    try:
        flat = flatten(data, Path(CONFIG_NAME))
    except ConfigError as error:
        raise ProposalError(str(error)) from None
    for key in LISTS:
        if key in flat:
            flat[key] = _strings(flat[key])
    return flat


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _block(proposal: Proposal) -> str:
    """What to paste into agbox.yaml by hand."""
    groups: dict[str, list[str]] = {}
    if proposal.image is not None:
        groups["sandbox"] = [_item_line("  image: ", proposal.image)]
    for group, key, new in _added(proposal):
        lines = groups.setdefault(group, [])
        lines.append(f"  {key}:")
        lines += [_item_line("    - ", e) for e in new]
    for name, value in _mappings({}, proposal).items():
        group, _, key = name.partition(".")
        lines = groups.setdefault(group, [])
        lines += "".join(_dumped(key, value, 2)).splitlines()
    return "\n".join(
        line for group, lines in groups.items() for line in (f"{group}:", *lines)
    )


def _item_line(prefix: str, entry: Entry) -> str:
    return f"{prefix}{scalar(entry.value)}  # {entry.why}"


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _find(
    lines: list[str], key: str, group: str = "sandbox"
) -> tuple[int, int, int, int] | None:
    """In the `group:` of the settings: (key line, end of its value, key indent, end
    of the group's last content); the key line is -1 when the group lacks
    it. None when there is no such group to edit."""
    header = re.compile(rf"{group}:[ \t]*(#.*)?\n?")
    start = next((i for i, line in enumerate(lines) if header.fullmatch(line)), None)
    if start is None:
        return None
    end = start + 1
    last = start + 1
    while end < len(lines) and not (_content(lines[end]) and _indent(lines[end]) == 0):
        if _content(lines[end]):
            last = end + 1
        end += 1
    body = [i for i in range(start + 1, last) if _content(lines[i])]
    indent = _indent(lines[body[0]]) if body else 2
    pattern = re.compile(rf"{' ' * indent}{re.escape(key)}:(\s|$)")
    found = next((i for i in body if pattern.match(lines[i])), None)
    if found is None:
        return -1, -1, indent, last
    stop = found + 1
    value_end = found + 1
    while stop < last:
        line = lines[stop]
        if _content(line):
            if _indent(line) < indent or (
                _indent(line) == indent and not line.lstrip().startswith("-")
            ):
                break
            value_end = stop + 1
        stop += 1
    return found, value_end, indent, last


def _lines(text: str) -> list[str]:
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    return lines


def _add_items(
    text: str, key: str, present: list[str], new: list[Entry], group: str = "sandbox"
) -> str:
    lines = _lines(text)
    spot = _find(lines, key, group)

    def items(indent: int) -> list[str]:
        return [_item_line(" " * indent + "- ", entry) + "\n" for entry in new]

    if spot is None:
        return "".join(lines) + f"\n{group}:\n  {key}:\n" + "".join(items(4))
    found, value_end, indent, last = spot
    if found == -1:
        added = [f"{' ' * indent}{key}:\n", *items(indent + 2)]
        return "".join(lines[:last] + added + lines[last:])
    rest = lines[found].split(":", 1)[1]
    following = [i for i in range(found + 1, value_end) if _content(lines[i])]
    block = rest.strip() == "" or rest.strip().startswith("#")
    if block and following and lines[following[0]].lstrip().startswith("-"):
        # A block list: the new items go after its last one, alike indented.
        return "".join(
            lines[:value_end] + items(_indent(lines[following[0]])) + lines[value_end:]
        )
    comment = re.fullmatch(r"\s*(?:\[\s*\])?\s*(#.*)?\s*", rest)
    note = f"  {comment.group(1)}" if comment and comment.group(1) else ""
    replaced = [f"{' ' * indent}{key}:{note}\n"]
    replaced += [f"{' ' * (indent + 2)}- {scalar(v)}\n" for v in present]
    replaced += items(indent + 2)
    return "".join(lines[:found] + replaced + lines[value_end:])


def _set_scalar(text: str, key: str, entry: Entry) -> str:
    lines = _lines(text)
    spot = _find(lines, key)

    def line(indent: int) -> str:
        return _item_line(f"{' ' * indent}{key}: ", entry) + "\n"

    if spot is None:
        return "".join(lines) + "\nsandbox:\n" + line(2)
    found, value_end, indent, last = spot
    if found == -1:
        return "".join(lines[:last] + [line(indent)] + lines[last:])
    return "".join(lines[:found] + [line(indent)] + lines[value_end:])


def _dumped(key: str, value: Any, indent: int) -> list[str]:
    """`key: value` as a block's lines, `indent` spaces in."""
    pad = " " * indent
    if not value:
        return [f"{pad}{key}: {'[]' if isinstance(value, list) else '{}'}\n"]
    dumped = yaml.safe_dump(
        value, default_flow_style=False, sort_keys=False, allow_unicode=True
    )
    return [f"{pad}{key}:\n", *(f"{pad}  {line}\n" for line in dumped.splitlines())]


def _set_block(text: str, group: str, key: str, value: Any) -> str:
    """The text with `group.key` set to `value`, whole."""
    lines = _lines(text)
    spot = _find(lines, key, group)
    if spot is None:
        return "".join(lines) + f"\n{group}:\n" + "".join(_dumped(key, value, 2))
    found, value_end, indent, last = spot
    block = _dumped(key, value, indent)
    if found == -1:
        return "".join(lines[:last] + block + lines[last:])
    return "".join(lines[:found] + block + lines[value_end:])


def with_projects(text: str, entries: list[dict[str, Any]]) -> str:
    """agbox.yaml's `text` with `sandbox.projects` set to `entries`, the rest
    as it was (comments included). Checked as a proposal's edit is: nothing
    else may change."""
    expected = _flat(text)
    result = _set_block(text, "sandbox", "projects", entries)
    expected["sandbox.projects"] = entries
    try:
        same = _flat(result) == expected
    except ProposalError:
        same = False
    if not same:
        raise ProposalError(
            "agbox.yaml is laid out in a way agbox can't edit safely; set this "
            "yourself:\nsandbox:\n" + "".join(_dumped("projects", entries, 2))
        )
    return result
