# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`: settings for a folder, or your global ones."""

from __future__ import annotations

import difflib
import getpass
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from .. import (
    agentsetup,
    approval,
    auth,
    credentials,
    detect,
    docker,
    generate,
    gitrepos,
    outbound,
    providers,
    shared,
    workspace,
)
from .. import config as cfg
from ..agents import Agent
from ..errors import AgboxError
from . import token as token_cli
from .sandbox import known_agent

if TYPE_CHECKING:
    from .. import tui, wizard
    from ..providers import PasswordManager


# What init returns, not an exit code, when you left the settings to the agent:
# it starts next, to propose them.
AGENT_NEXT = -1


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
            root,
            agent.name,
            projects=wizard.project_entries(root, found),
            agent_settings=proposed_settings(agent),
        )
        print(f"agbox: created {cfg.CONFIG_NAME}")
        if found:
            print(
                "agbox: a folder of repositories: "
                f"{', '.join(found)} are its projects, each cloned at its own path; "
                "the folder itself is not cloned"
            )
    _ignore_shared(root)
    # Only what init wrote whole is approved: a kept file (the agent may have
    # changed it) is asked about at the next start, as any change is.
    state = write_generated(root, written)
    print(
        f"agbox: generated the sandbox files in {state}\n\n"
        "Next: check `security.hidden` and the other settings in "
        f"{file}, then\n"
        f"  agbox agent"
    )
    return 0


def _ignore_shared(root: Path) -> None:
    """The folder files are exchanged in, in .gitignore: of this project, or
    of each one a folder of repositories holds."""
    config = cfg.load(root)
    folders = [config] if config.cloned else config.folders[1:]
    for folder in folders:
        if not cfg.is_repository(folder.root):
            continue
        try:
            added = shared.add_to_gitignore(folder.root, folder.shared)
        except (AgboxError, OSError) as error:
            print(f"agbox: warning: {approval.shown(str(error))}")
            continue
        if added:
            print(f"agbox: added {folder.shared} to {folder.root / '.gitignore'}")


def proposed_settings(agent: Agent) -> dict[str, dict[str, str]]:
    """What init sets for an agent without asking: the model it starts with."""
    model, _ = detect.model(agent)
    return {agent.name: {"model": model}} if model else {}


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
    agent = known_agent(name or "claude")
    written = cfg.create(
        folder, agent.name, shared=False, agent_settings=proposed_settings(agent)
    )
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
                if not global_ and loaded is not None:
                    _ignore_shared(root)
                print(
                    f"agbox: kept {cfg.settings_names(root)[0]}; `agbox init "
                    f"{name or 'AGENT'} --yes` adds an agent to it"
                )
                return 0
            if how == CHANGE and loaded is not None:
                current = wizard.current(loaded)
        # Starting over: agbox.local.yaml's agent.env, sandbox.memory,
        # sandbox.mounts, sandbox.shared, security.api_tokens, security.inject,
        # agent.mcp and the auth entries those use stay; read first, so a file
        # they can't be kept from fails before any question.
        kept_local, kept_mcp, kept_auth = None, None, None
        if current is None:
            local_path = root / cfg.settings_names(root)[1]
            kept_local = cfg.local_kept(local_text, local_path)
            kept_mcp = cfg.local_mcp(local_text, local_path)
            kept_auth = cfg.local_used_auth(
                local_text,
                local_path,
                kept_mcp,
                kept_local.get("api_tokens"),
                kept_local.get("inject"),
            )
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
            _set_up_git(ui, answers)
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
        _ignore_shared(root)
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
                alone = auth.token_alone(loaded, name, gitrepos.read(root))
                _offer_git_token(ui, loaded.auth[name], alone)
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
        offer_tokens(ui, answers)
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
    write_generated(root, approve)
    agentsetup.end(cfg.load(root))  # an earlier choice, if any
    offer_tokens(ui, answers)
    main, local = cfg.settings_names(root)
    names = {cfg.CONFIG_NAME: main, cfg.OVERRIDE_NAME: local}
    ui.done(
        "wrote "
        + " and ".join(names[file] for file in written)
        + (" and .gitignore" if answers.gitignore else "")
    )
    ui.write()
    if answers.by_agent:
        agentsetup.begin(cfg.load(root))
        ui.write("   Starting the agent to set it up; the first start builds the image")
        ui.write("   (a minute or two). If it doesn't start, `agbox` goes on with it.")
        return AGENT_NEXT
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
        shared.add_to_gitignore(root, cfg.SHARED)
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
    from .. import tui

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
            ui.write(f"   {tui.diff_line(approval.shown(line), ui.color)}")
    if not changed:
        ui.note("Nothing changes.")
        return False
    return ui.confirm("Write these changes?", True)


def _set_up_git(ui: tui.Terminal, answers: wizard.Answers) -> None:
    """`auth` and `git.access` from the git step's choices: a token per
    remote that gets one, stored on this machine, or in a password manager
    when you use one here and choose so."""
    from .. import wizard

    remotes: dict[str, list[gitrepos.Remote]] = {}
    for choice in answers.git:
        if choice.token:
            name = wizard.token_name(choice.remote)
            remotes.setdefault(name, []).append(choice.remote)
            answers.access[choice.remote.name] = name
    managers = _managers(ui) if remotes else []
    for name, given in remotes.items():
        entry = _from_manager(ui, managers, given) if managers else None
        answers.auth[name] = entry or {"token": cfg.TOKEN_STORED}


def _managers(ui: tui.Terminal) -> list[PasswordManager]:
    """The password managers you use here."""
    found = []
    for manager in providers.MANAGERS:
        try:
            if manager.available():
                found.append(manager)
        except AgboxError as error:
            # Nothing is written yet: your answers are not lost for it. It is
            # still offered; using it says so again.
            ui.note(f"⚠ {approval.shown(str(error))}")
            found.append(manager)
    return found


# Where a git token is: for each password manager these two, then this machine.
CHOOSE_ITEM, NEW_ITEM = WAYS = range(2)
# With a password manager's app alone: what to do without its command.
NOW_READY, TYPE_REFERENCE, NOT_READY = range(3)
# As many items as a terminal shows at once; more are searched by name.
ITEMS_SHOWN = 15


def _from_manager(
    ui: tui.Terminal,
    managers: list[PasswordManager],
    remotes: list[gitrepos.Remote],
    how_to_get: str = gitrepos.HOW_TO_GET,
) -> dict[str, str] | None:
    """The `auth` entry of a token in a password manager: a field picked there,
    or an item made for it now; None: the token is kept on this machine."""
    shown = ", ".join(dict.fromkeys(r.shown for r in remotes))
    ui.write(f"   Where is the token for {shown}?")
    ui.write(f"   ({how_to_get})")
    while True:
        where = ui.select(
            [
                *(
                    f"{manager.title}  {way}"
                    for manager in managers
                    for way in (
                        "choose an item you have",
                        "a new item: paste the token, agbox saves it there",
                    )
                ),
                "This machine  paste the token next",
            ],
            CHOOSE_ITEM,
        )
        if where == len(managers) * len(WAYS):
            return None
        manager, way = managers[where // len(WAYS)], where % len(WAYS)
        if not manager.ready():
            ui.note(f"To use {manager.title}, {manager.setup}.")
            ready = ui.select(
                [
                    "Done, go on",
                    f"Type a secret reference instead  {manager.reference_form}",
                    "Back",
                ],
                NOW_READY,
            )
            if ready == TYPE_REFERENCE:
                reference = _typed_reference(ui, manager)
                if reference is not None:
                    return {"token": reference}
            if ready != NOW_READY or not manager.ready():
                continue
        try:
            if way == CHOOSE_ITEM:
                entry = _chosen_item(ui, manager, remotes)
            else:
                entry = _new_item(ui, manager, remotes)
        except AgboxError as error:
            ui.note(f"⚠ {approval.shown(str(error))}")
            continue
        if entry is not None:
            ui.done(f"the token is read from {entry['token']} at each start")
            return entry


def place_token(
    ui: tui.Terminal, where: str, host: str, how_to_get: str
) -> dict[str, str] | None:
    """The `auth` entry of a token the agent's setup needs, in a password
    manager when you use one here and choose so; None: kept on this machine."""
    managers = _managers(ui)
    if not managers:
        return None
    remote = gitrepos.Remote(where, where, gitrepos.parse(f"https://{where}"))
    if remote.repo is None:  # a host alone
        remote = gitrepos.Remote(host, host, None)
    return _from_manager(ui, managers, [remote], how_to_get)


def _typed_reference(ui: tui.Terminal, manager: PasswordManager) -> str | None:
    while True:
        text = ui.text("Secret reference (empty: back)").strip().strip("\"'")
        if not text or manager.is_reference(text):
            return text or None
        ui.note(f"Not a secret reference: {manager.reference_form}, by names or IDs.")


def _place(ui: tui.Terminal, manager: PasswordManager, to: str) -> str:
    """The vault (or what it calls one) to use, the last one proposed; "":
    back."""
    prompt = f"{manager.place} to {to} (its name; empty: back)"
    place = ui.text(prompt, manager.last_place()).strip()
    if place:
        ui.write(f"   Asking {manager.title}; approve it there if it asks…")
    return place


def _chosen_item(
    ui: tui.Terminal, manager: PasswordManager, remotes: list[gitrepos.Remote]
) -> dict[str, str] | None:
    """The field picked in a vault; None: back."""
    place = _place(ui, manager, "look in")
    if not place:
        return None
    items = manager.items(place)
    manager.remember_place(place)
    if not items:
        ui.note(f"{approval.shown(place)} holds no items yet: a new one, then.")
        return _new_item(ui, manager, remotes)
    shown = items
    while len(shown) > ITEMS_SHOWN:
        part = ui.text(f"{len(shown)} items; part of the name").strip().casefold()
        shown = [item for item in shown if part in item.title.casefold()]
        if not shown:
            ui.note("No item is named like that.")
            shown = items
    new = "None of these  make a new item: paste the token"
    picked = ui.select([*(approval.shown(i.title) for i in shown), new, "Back"], 0)
    if picked == len(shown):
        return _new_item(ui, manager, remotes)
    if picked > len(shown):
        return None
    fields = manager.fields(place, shown[picked])
    if not fields:
        ui.note(f"{approval.shown(shown[picked].title)} has no field with a value.")
        return None
    ui.write("   Which field is the token?")
    labels = [
        approval.shown(f.label) + ("  hidden value" if f.concealed else "")
        for f in fields
    ]
    likely = next((i for i, field in enumerate(fields) if field.concealed), 0)
    choice = ui.select([*labels, "Back"], likely)
    return None if choice == len(fields) else {"token": fields[choice].reference}


def _new_item(
    ui: tui.Terminal, manager: PasswordManager, remotes: list[gitrepos.Remote]
) -> dict[str, str] | None:
    """An API Credential item made in a vault, for a token pasted now; None:
    back. Made at once: it stays if init is stopped after."""
    from .auth import ask_secret

    title = ui.text("Name of the new item", f"agbox {remotes[0].shown}")
    secret = ask_secret(
        title,
        lambda prompt: input(f"   › {prompt}"),
        lambda prompt: getpass.getpass(f"   › {prompt}"),
        {r.repo.host if r.repo else "" for r in remotes} <= gitrepos.TOKEN_ALONE,
    )
    if secret is None:
        return None
    user, _, token = credentials.checked(secret).partition(":")
    if user == gitrepos.DEFAULT_USER:
        user = ""  # what a token alone goes with anyway
    while True:
        place = _place(ui, manager, "save it in")
        if not place:
            return None
        try:
            reference = manager.create(place, title, token, user)
            break
        except AgboxError as error:  # a name mistyped: the token isn't lost
            ui.note(f"⚠ {approval.shown(str(error))}")
    manager.remember_place(place)
    ui.done(f"saved the token in {manager.title}, as {approval.shown(title)}")
    return {"token": reference, **({"user": user} if user else {})}


def offer_tokens(ui: tui.Terminal, answers: wizard.Answers) -> None:
    """Store each agent's token now, if none is stored yet and the user wants
    to; `root`: the folder whose sandbox image the token can be made in (None:
    your global settings, where it can't be)."""
    from .. import tui

    try:
        for agent_name in answers.agents:
            _offer_token(ui, agent_name)
    except (tui.AbortedError, KeyboardInterrupt):
        ui.write()


def _is_stored(ui: tui.Terminal, name: str) -> bool | None:
    """Whether a token is stored; None when the Keychain won't say, which is
    noted: the settings are written by then, and init goes on to finish them."""
    try:
        return credentials.load(name) is not None
    except AgboxError as error:
        ui.note(f"⚠ {approval.shown(str(error))}")
        return None


def _offer_token(ui: tui.Terminal, agent_name: str) -> None:
    """The agent's token: made with its CLI on this machine when it is here,
    else in a throwaway container of agbox's own sign-in image (`agbox token
    setup`); or pasted (a token or an API key)."""
    agent = known_agent(agent_name)
    credential = agent.credential
    if credential is None or _is_stored(ui, agent.name) is not False:
        return
    later = f"Before starting: {credential.how_to_get}."
    setup = " ".join(credential.setup)
    if (
        credential.setup
        and not credential.setup_file
        and shutil.which(credential.setup[0])
    ):
        if ui.confirm(
            f"Run `{setup}` now for {agent.title}'s token? (it opens your browser)",
            True,
        ):
            # From your home folder: the project's own settings (which the
            # agent can write) must not apply to it.
            subprocess.run(list(credential.setup), check=False, cwd=Path.home())
    elif credential.setup and ui.confirm(
        f"Sign in now? `{setup}` runs in a throwaway container of agbox's own "
        f"image with {agent.title} alone (built first, a minute or two), and "
        "agbox stores the login it makes",
        True,
    ):
        try:
            image = token_cli.ensure_image(agent)
            kind = token_cli.setup_here(agent, image)
        except AgboxError as error:
            ui.note(f"⚠ {error}")
            ui.note(later)
            return
        ui.done(f"stored {agent.title}'s {kind.title} on this machine")
        if kind.login:
            ui.note(
                f"{agent.title} is signed in through agbox: don't sign in inside "
                f"{agent.title} or its app."
            )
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


def _offer_git_token(ui: tui.Terminal, entry: cfg.Auth, alone: bool = False) -> None:
    """Store a token entry's token now, if none is stored yet; one in
    a password manager stays there. alone: no user name is asked for."""
    from .auth import ask_secret

    if entry.reference is not None:
        manager = providers.manager_of(entry.reference)
        if manager is not None and not manager.ready():
            ui.note(f"Before the first start: {manager.setup}.")
        return
    stored = _is_stored(ui, entry.token_name)
    if stored is None:
        return
    if stored:
        ui.done(f"the token of `{entry.name}` is stored already")
        return
    ui.write(f"   The token of `{entry.name}`, kept on this machine;")
    ui.write(f"   {gitrepos.HOW_TO_GET}.")
    secret = ask_secret(
        entry.name,
        lambda prompt: input(f"   › {prompt}"),
        lambda prompt: getpass.getpass(f"   › {prompt}"),
        alone,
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


def write_generated(root: Path, written: str | dict[str, str] | None) -> Path:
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
        workspace.check_folders(config, None)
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
