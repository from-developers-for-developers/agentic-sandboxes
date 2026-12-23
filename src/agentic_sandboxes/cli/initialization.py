# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`: settings for a folder, or your global ones."""

from __future__ import annotations

import difflib
import getpass
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from .. import (
    approval,
    credentials,
    docker,
    generate,
    gitrepos,
    onepassword,
    outbound,
    sshkeys,
    workspace,
)
from .. import config as cfg
from ..errors import AgboxError
from . import token as token_cli
from .sandbox import known_agent

if TYPE_CHECKING:
    from .. import tui, wizard


def init(start: Path, name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    root = start.resolve()
    # Every folder below would be sandboxed with all of it in reach.
    cfg.refuse_broad(root)
    # The file this folder uses: a second instance's own (agbox-dev.yaml)
    # when it has one, see cfg.settings_names.
    file = cfg.settings_names(root)[0]
    # A link (dangling too) is never written through: refused up front.
    cfg.refuse_link(root / file)
    exists = (root / file).exists()
    if interactive:
        return _init_interactive(root, name, exists)
    agent = known_agent(name or "claude")
    written = None
    if exists:
        added = cfg.add_agent(root, agent.name)
        print(f"agbox: {'added ' + agent.name + ' to' if added else 'kept'} {file}")
    else:
        from .. import wizard  # what a folder of repositories holds

        found = [] if cfg.is_repository(root) else wizard.repositories(root)
        written = cfg.create(
            root, agent.name, projects=wizard.project_entries(root, found)
        )
        print(f"agbox: created {cfg.CONFIG_NAME}")
        if found:
            print(
                "agbox: a folder of repositories: "
                f"{', '.join(found)} are its projects, each cloned at its own path; "
                "the folder itself is not cloned"
            )
    # Only what init wrote whole is approved: a kept file (the agent may have
    # changed it) is asked about at the next start, as any change is.
    state = _write_generated(root, written)
    print(
        f"agbox: generated the sandbox files in {state}\n\n"
        "Next: check `security.hidden` and the other settings in "
        f"{file}, then\n"
        f"  agbox agent"
    )
    return 0


def init_global(name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    folder = cfg.global_dir()
    folder.mkdir(parents=True, exist_ok=True)
    exists = cfg.settings_file(folder) is not None
    if interactive:
        return _init_interactive(folder, name, exists, global_=True)
    if exists:
        print(f"agbox: kept {cfg.settings_file(folder)}")
        return 0
    written = cfg.create(folder, name or "claude", shared=False)
    approval.approve_written(cfg.load(folder), written)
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
    loaded: cfg.Config | None = None
    current: wizard.Answers | None = None
    try:
        # A file from when it held `compose:`: what maps moves to today's
        # settings, the rest goes (said here); never approved as it is.
        local_text, migrated = _migrate_local(ui, root)
        if exists:
            how, loaded = _existing(ui, root, global_, local_text)
            if how == KEEP:
                print(
                    f"agbox: kept {cfg.settings_names(root)[0]}; `agbox init "
                    f"{name or 'AGENT'} --yes` adds an agent to it"
                )
                return 0
            if how == CHANGE and loaded is not None:
                current = wizard.current(loaded)
        # Starting over: agbox.local.yaml's agent.env, sandbox.memory,
        # sandbox.mounts, agent.mcp and the auth entries its servers use
        # stay; read first, so a file they can't be kept from fails before
        # any question.
        kept_local, kept_mcp, kept_auth = None, None, None
        if current is None:
            local_path = root / cfg.settings_names(root)[1]
            kept_local = cfg.local_kept(local_text, local_path)
            kept_mcp = cfg.local_mcp(local_text, local_path)
            kept_auth = cfg.local_mcp_auth(local_text, local_path, kept_mcp)
        answers = wizard.run(
            root,
            ui,
            preselect=name,
            global_=global_,
            checks=docker.checks(),
            current=current,
            kept_local=kept_local,
            kept_mcp=kept_mcp,
            kept_auth=kept_auth,
        )
        if answers is None and current is not None and migrated:
            # Nothing picked to change: the migrated file is still written.
            answers = current
        if answers is not None:
            _set_up_git(ui, answers, root.name)
            if current is not None and not _confirm_changes(
                ui, root, wizard.texts(answers, global_)
            ):
                answers = None
    except (tui.AbortedError, KeyboardInterrupt):
        print("\nagbox: stopped; nothing was written")
        return 130
    if answers is None:
        print("agbox: nothing was written")
        return 0
    written = wizard.write(root, answers, global_)
    if not global_:
        try:
            _offer_git_init(ui, root, answers)
        except (tui.AbortedError, KeyboardInterrupt):
            ui.write()
    # Approved: what init wrote from what you chose or had approved; a kept
    # part nobody approved (the agent may have written it) is asked about at
    # the next start, as any change is.
    trusted = loaded is None or current is None or approval.is_approved(loaded)
    approve = {
        file: text
        for file, text in written.items()
        if trusted
        and (
            file == cfg.CONFIG_NAME
            or (
                not migrated
                and (
                    (not answers.local_kept and not answers.local_mcp)
                    or (
                        loaded is not None
                        and approval.approved_text(loaded, cfg.OVERRIDE_NAME)
                        == local_text
                    )
                )
            )
        )
    }
    try:
        tokens = [c for c in answers.git if c.token]
        if tokens and not global_:
            loaded = cfg.load(root)
            for name in dict.fromkeys(wizard.token_name(c.remote) for c in tokens):
                _offer_git_token(ui, loaded.auth[name])
            hosts = sorted({c.remote.repo.host for c in tokens if c.remote.repo})
            for host in hosts:
                if loaded.outbound == "strict" and not outbound.reaches(loaded, host):
                    ui.write(
                        f"   {host} is not on the outbound list: run "
                        f"{ui.accent(f'agbox allow {host}')} before the first start."
                    )
    except (tui.AbortedError, KeyboardInterrupt):
        ui.write()
    if global_:
        for file, text in approve.items():
            approval.approve_written(cfg.load(root), text, file)
        _offer_tokens(ui, answers, None)
        ui.done(f"wrote {root / cfg.settings_names(root)[0]}")
        ui.write()
        ui.write(
            f"   Now {ui.accent('agbox')} in any folder without its own "
            f"{cfg.CONFIG_NAME} starts the agent there;"
        )
        ui.write(
            "   the first start builds the image (a minute or two); one stored "
            "token serves every folder."
        )
        return 0
    _write_generated(root, approve)
    # After the approval: getting the token in a container builds the image.
    _offer_tokens(ui, answers, root)
    shared, local = cfg.settings_names(root)
    names = {cfg.CONFIG_NAME: shared, cfg.OVERRIDE_NAME: local}
    ui.done(
        "wrote "
        + " and ".join(names[file] for file in written)
        + (" and .gitignore" if answers.gitignore else "")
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


def _offer_git_init(ui: tui.Terminal, root: Path, answers: wizard.Answers) -> None:
    """A folder that is no repository, holds none and is in none: the
    sandbox clones a repository, so offer to make it one and commit what is
    here, never a file `hidden` matches."""
    if (
        shutil.which("git") is None
        or cfg.is_repository(root)
        or answers.kept.get("projects")
        or workspace.git_repositories(root)
        or subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    ):
        return
    ui.write(f"   {root} is not a git repository; the sandbox works in a clone of one.")
    ui.note(
        "What `security.hidden` matches is never committed: those files go into "
        ".gitignore first, and so does "
        f"{cfg.settings_names(root)[1]}."
    )
    if not ui.confirm("Make it a repository (git init) and commit what is here?"):
        ui.note(
            "Before the first start: `git init` and commit here, with what "
            "`security.hidden` matches kept out (.gitignore)."
        )
        return
    try:
        ignored = workspace.first_commit(
            root, answers.hidden, [cfg.settings_names(root)[1]]
        )
    except AgboxError as error:
        ui.note(f"⚠ {approval.shown(str(error))}")
        return
    if ignored:
        ui.note(f"kept out, in .gitignore: {', '.join(ignored)}")
    ui.done("made a git repository here and committed what it holds")


# What to do with settings already there.
CHANGE, START_OVER, KEEP = "change", "start over", "keep"


def _existing(
    ui: tui.Terminal, root: Path, global_: bool, local_text: str | None
) -> tuple[str, cfg.Config | None]:
    """Ask what to do with the settings there: change some (when they load,
    agbox.local.yaml's as `local_text`), start over or keep them; with them
    as loaded."""
    loaded = None
    try:
        loaded = cfg.load(
            Path.home() if global_ else root,
            settings=root if global_ else None,
            local_text=local_text,
        )
    except AgboxError as error:
        ui.note(f"⚠ {approval.shown(str(error))}")
    ui.write(f"   {cfg.settings_names(root)[0]} is already here.")
    options, values = [], []
    if loaded is not None:
        options.append("Change some settings  you pick which; the rest stays")
        values.append(CHANGE)
    options += [
        "Start over  replace them with what is proposed from what is here",
        "Keep them  change nothing",
    ]
    values += [START_OVER, KEEP]
    return values[ui.select(options, 0)], loaded


def _migrate_local(ui: tui.Terminal, root: Path) -> tuple[str | None, bool]:
    """agbox.local.yaml's text, with its `compose:` (gone) migrated
    (cfg.migrate_local), each part's fate shown; and whether it was."""
    text = _read_local(root)
    try:
        migrated, notes = cfg.migrate_local(text)
    except yaml.YAMLError:  # not YAML: loading it says so
        return text, False
    if not notes:
        return text, False
    ui.note(
        f"{cfg.settings_names(root)[1]}'s `compose:` is gone; what maps moves to "
        "agent.env, sandbox.memory and sandbox.mounts:"
    )
    for note in notes:
        ui.write(f"     {approval.shown(note)}")
    return migrated, True


def _read_local(root: Path) -> str | None:
    """agbox.local.yaml's text as it is now, never through a link."""
    path = root / cfg.settings_names(root)[1]
    cfg.refuse_link(path)
    try:
        return path.read_text(encoding="utf-8") if path.is_file() else None
    except (OSError, UnicodeDecodeError) as error:
        raise AgboxError(f"{path}: {error}") from None


def _confirm_changes(
    ui: tui.Terminal, root: Path, texts: dict[str, str | None]
) -> bool:
    """Show what writing `texts` changes in each file and ask; False when
    nothing changes or the user says no."""
    changed = False
    for name, text in texts.items():
        if text is None:
            continue
        path = root / name
        cfg.refuse_link(path)  # it is about to be written: never through one
        before = path.read_text(encoding="utf-8") if path.is_file() else ""
        if before == text:
            continue
        changed = True
        for line in difflib.unified_diff(
            before.splitlines(), text.splitlines(), f"{name} (now)", name, lineterm=""
        ):
            ui.write(f"   {approval.shown(line)}")
    if not changed:
        ui.note("Nothing changes.")
        return False
    return ui.confirm("Write these changes?", True)


def _set_up_git(ui: tui.Terminal, answers: wizard.Answers, name: str) -> None:
    """`auth` and `git.access` from the git step's choices, each SSH key made
    ready in its agent first (a new one made, a key file added)."""
    from .. import wizard

    made: dict[wizard.SshChoice, str | None] = {}  # each key set up once
    for choice in answers.git:
        remote = choice.remote.name
        if choice.token:
            auth_name = wizard.token_name(choice.remote)
            answers.auth[auth_name] = {"token": cfg.TOKEN_STORED}
            answers.access[remote] = auth_name
            continue
        assert choice.ssh is not None
        if choice.ssh not in made:
            key = _set_up_ssh(ui, choice.ssh, name)
            made[choice.ssh] = None
            if key is not None:
                same = next(
                    (n for n, e in answers.auth.items() if e.get("ssh") == key.line),
                    None,
                )
                made[choice.ssh] = same or _auth_name(key, answers.auth)
                answers.auth[made[choice.ssh] or ""] = {"ssh": key.line}
        if made[choice.ssh] is not None:
            answers.access[remote] = made[choice.ssh] or ""


def _auth_name(key: sshkeys.PublicKey, taken: dict[str, dict[str, str]]) -> str:
    """An `auth` name for a key: its comment, made a name, unused."""
    base = re.sub(r"[^A-Za-z0-9_-]+", "-", key.comment.split("@")[0]).strip("-")
    base = base or "ssh-key"
    name, number = base, 2
    while name in taken:
        name, number = f"{base}-{number}", number + 1
    return name


def _set_up_ssh(
    ui: tui.Terminal, choice: wizard.SshChoice, name: str
) -> sshkeys.PublicKey | None:
    """Make the chosen key ready in its SSH agent: a new one made, a key
    file added. A failure leaves this key out and says so."""
    agent = choice.agent
    try:
        if choice.key is not None:
            key = choice.key
            if choice.key_file is not None and not sshkeys.add_to_agent(
                choice.key_file, agent
            ):
                raise AgboxError(f"ssh-add could not add {choice.key_file}")
        elif choice.new_file is None:
            title = f"agbox: {name}" + (
                f" ({choice.for_remote})" if choice.for_remote else ""
            )
            vault = _choose_vault(ui)
            key, where = sshkeys.create_in_onepassword(
                title, vault.id if vault else None
            )
            ui.done(
                f"made a new SSH key in 1Password, in the vault {where}"
                if where
                else "made a new SSH key in 1Password (your default vault)"
            )
            _check_served(ui, agent, key, where or (vault.name if vault else ""))
        else:
            path = choice.new_file
            ui.write(f"   Making {path}; a passphrase is asked for (recommended).")
            key = sshkeys.create_file(path, f"agbox {name}")
            try:
                added = sshkeys.add_to_agent(path, agent)
            except KeyboardInterrupt:
                ui.note(f"stopped; the new key {path} is kept, nothing else written")
                raise
            if not added:
                raise AgboxError(f"made {path}, but ssh-add could not add it")
            ui.done(f"made {path} and added it to your SSH agent")
    except AgboxError as error:
        ui.note(f"⚠ {error}; agbox.yaml gets no SSH key for it (add one to auth later)")
        return None
    if choice.key is None:
        ui.write(
            "   Its public key; add it on the host as a deploy key"
            + (f" of {choice.for_remote}" if choice.for_remote else "")
            + ", with write access:"
        )
        ui.write(f"   {ui.accent(key.line)} {key.comment}".rstrip())
    return key


def _choose_vault(ui: tui.Terminal) -> onepassword.Vault | None:
    """The vault a new SSH key goes to, those 1Password's SSH agent serves
    marked, the first of them proposed; None (your default vault) when
    1Password doesn't list them."""
    vaults = onepassword.vaults()
    if not vaults:
        ui.note("1Password didn't list your vaults; the key goes to your default vault")
        return None
    toml = sshkeys.agent_toml()
    served = [toml.serves(vault) for vault in vaults]
    try:
        readable = onepassword.service_account_vaults() or set()
    except AgboxError as error:
        ui.note(f"⚠ {error}; whether it can read the new key is not checked")
        readable = set()
    labels = []
    for vault, serves in zip(vaults, served, strict=True):
        marks = ["1Password's SSH agent serves it"] if serves else []
        if vault.id in readable:
            marks.append("agbox's service account reads it")
        labels.append("  ".join([vault.name, "; ".join(marks)]).rstrip())
    default = next((i for i, serves in enumerate(served) if serves), None)
    if default is None:
        default = next(
            (i for i, vault in enumerate(vaults) if sshkeys.is_built_in(vault)), 0
        )
    ui.write("   Which 1Password vault gets the new key?")
    if toml.problem:
        ui.note(
            f"{toml.path} {toml.problem}: which vaults 1Password's SSH agent "
            "serves is checked once the key is made"
        )
    elif toml.partial:
        ui.note(
            f"{toml.path} also lists single keys or whole accounts; only the "
            "vaults it lists whole are marked"
        )
    chosen = vaults[ui.select(labels, default)]
    if chosen.id in readable:
        ui.note(
            f"⚠ the 1Password service account agbox reads op:// tokens with can "
            f"read the vault {chosen.name}, so it could read the new private "
            "key: a vault it can't read is safer"
        )
    return chosen


def _check_served(
    ui: tui.Terminal, agent: sshkeys.Agent, key: sshkeys.PublicKey, vault: str
) -> None:
    """Say whether 1Password's SSH agent serves the new key, which a start
    needs, and if not, what to add to its agent.toml (never written here)."""
    ui.write("   Checking that 1Password's SSH agent serves it…")
    served = sshkeys.serves_key(agent, key.fingerprint)
    if served:
        ui.done("1Password's SSH agent serves it")
        return
    toml = sshkeys.agent_toml()
    ui.note(
        (
            "⚠ 1Password's SSH agent doesn't serve the new key"
            if served is False
            else "⚠ 1Password's SSH agent listed no keys (is 1Password locked?), "
            "so agbox couldn't check that it serves the new key"
        )
        + f"; a start needs it to. 1Password serves only the vaults {toml.path} "
        "lists (with no such file, the Private/Personal vault). Add:"
    )
    # json.dumps writes a TOML basic string (quotes, backslashes and control
    # characters escaped), but for DEL, which TOML wants escaped too.
    quoted = json.dumps(vault or "VAULT", ensure_ascii=False).replace("\x7f", "\\u007f")
    ui.write("   [[ssh-keys]]")
    ui.write(f"   vault = {quoted}")
    ui.note(
        "Once agent.toml lists any [[ssh-keys]], 1Password serves only what it "
        "lists: to keep the keys of your Private/Personal vault served, list "
        "that vault too. agbox never changes agent.toml."
    )


def _offer_tokens(ui: tui.Terminal, answers: wizard.Answers, root: Path | None) -> None:
    """Store each agent's token now, if none is stored yet and the user wants
    to; `root`: the folder whose sandbox image the token can be made in (None:
    your global settings, where it can't be)."""
    from .. import tui

    try:
        for agent_name in answers.agents:
            _offer_token(ui, agent_name, root)
    except (tui.AbortedError, KeyboardInterrupt):
        ui.write()


def _offer_token(ui: tui.Terminal, agent_name: str, root: Path | None) -> None:
    """The agent's token: made with its CLI on this machine when it is here,
    else, in a folder, in a throwaway container of the sandbox image
    (`agbox token setup`); or pasted (a token or an API key)."""
    agent = known_agent(agent_name)
    credential = agent.credential
    if credential is None or credentials.load(agent.name) is not None:
        return
    later = f"Before starting: {credential.how_to_get}."
    setup = " ".join(credential.setup)
    if credential.setup and shutil.which(credential.setup[0]):
        if ui.confirm(
            f"Run `{setup}` now for {agent.title}'s token? (it opens your browser)",
            True,
        ):
            # From your home folder: the project's own settings (which the
            # agent can write) must not apply to it.
            subprocess.run(list(credential.setup), check=False, cwd=Path.home())
    elif (
        credential.setup
        and root is not None
        and ui.confirm(
            f"Sign in now? `{setup}` runs in a throwaway container of the "
            "sandbox image (built first, a minute or two), and agbox stores the "
            "token it prints",
            True,
        )
    ):
        try:
            image = token_cli.ensure_image(cfg.find(root), agent)
            kind = token_cli.setup_here(agent, image)
        except AgboxError as error:
            ui.note(f"⚠ {error}")
            ui.note(later)
            return
        ui.done(f"stored {agent.title}'s {kind.title} on this machine")
        return
    text = getpass.getpass(
        f"   › Paste {agent.title}'s token or API key (not shown; empty: later): "
    )
    if not text.strip():
        ui.note(later)
        return
    try:
        kind = token_cli.store(agent, text)
    except AgboxError as error:
        ui.note(f"⚠ {error}")
        return
    ui.done(f"stored {agent.title}'s {kind.title} on this machine")


def _offer_git_token(ui: tui.Terminal, entry: cfg.Auth) -> None:
    """Store a token entry's token now, if none is stored yet."""
    from .auth import ask_secret

    if credentials.load(entry.token_name) is not None:
        ui.done(f"the token of `{entry.name}` is stored already")
        return
    ui.write(f"   The token of `{entry.name}`, kept on this machine;")
    ui.write(f"   {gitrepos.HOW_TO_GET}.")
    secret = ask_secret(
        entry.name,
        lambda prompt: input(f"   › {prompt}"),
        lambda prompt: getpass.getpass(f"   › {prompt}"),
    )
    later = f"at the first start, or `agbox auth set {entry.name}`"
    if secret is None:
        ui.note(f"Later: {later}.")
        return
    try:
        credentials.store(entry.token_name, credentials.checked(secret))
    except AgboxError as error:
        ui.note(f"⚠ {error}; later: {later}")
        return
    ui.done(f"stored the token of `{entry.name}` on this machine")


def _write_generated(root: Path, written: str | dict[str, str] | None) -> Path:
    """Approve the settings text init just wrote (`written`: agbox.yaml's, or
    each file's by name; None: init kept the file, nothing is approved; see
    approval.approve_written) and generate the files; returns where they
    went."""
    config = cfg.load(root)
    if isinstance(written, str):
        written = {cfg.CONFIG_NAME: written}
    for name, text in (written or {}).items():
        approval.approve_written(config, text, name)
    try:
        # The compose file mounts over what the clone's commit holds.
        workspace.check_repositories(config)
    except AgboxError as error:
        print(f"agbox: before the first start: {error}")
        return config.state_dir
    # No docker calls here: base image and network are resolved at the first start.
    base = _placeholder_base(config)
    for name in config.agents:
        agent = known_agent(name)
        dockerfile = generate.dockerfile(config, agent, base)[0] if base else None
        generate.write_all(config, agent, dockerfile_text=dockerfile, networks=[])
    return config.state_dir


def _placeholder_base(config: cfg.Config) -> str | None:
    """The base image if known without docker; else the Dockerfile waits."""
    if not config.image:
        return docker.DEFAULT_IMAGE
    if config.image.startswith(("service:", ".", "~", "/")):
        return None
    return config.image
