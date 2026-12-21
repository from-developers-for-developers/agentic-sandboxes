# SPDX-License-Identifier: GPL-3.0-or-later
"""sandbox.projects: other projects in the main project's sandbox, each with
the main project's protections and what its own settings add."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import (
    access,
    approval,
    auth,
    buildguard,
    docker,
    generate,
    gitguard,
    hiddenguard,
    projects,
    proposal,
    workspace,
)
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import projects as projects_cli
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.rules import RULES_NAME
from tests.helpers import edit_config, project, touch

CLAUDE = AGENTS["claude"]


def git(where: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(where), *args], check=True, capture_output=True)


def repository(tmp_path: Path, name: str, remote: str | None = None) -> Path:
    folder = (tmp_path / name).resolve()
    folder.mkdir()
    git(folder, "init", "-q")
    if remote:
        git(folder, "remote", "add", "origin", remote)
    return folder


def add(root: Path, text: str) -> cfg.Config:
    edit_config(root, "  projects: []\n", "  projects:\n" + text)
    return cfg.load(root)


def own_settings(folder: Path, text: str) -> None:
    """The added project's own agbox.yaml: its settings, and `text` below."""
    (folder / cfg.CONFIG_NAME).write_text("agent:\n  use: [claude]\n" + text)


# ---- the settings


def test_a_project_is_added_by_path_with_its_services_prefixed(
    tmp_path: Path,
) -> None:
    root = project(tmp_path)
    billing = repository(tmp_path, "billing")
    config = add(root, "    - path: ../billing\n      services: [api, db]\n")
    [added] = config.projects
    assert (added.name, added.root) == ("billing", billing)
    assert added.services == {"api": "billing-api", "db": "billing-db"}
    assert config.service_names["billing-db"] == ("billing", "db")


def test_services_take_the_names_you_give(tmp_path: Path) -> None:
    root = project(tmp_path)
    repository(tmp_path, "billing")
    config = add(
        root, "    - path: ../billing\n      services: {api: api, db: money-db}\n"
    )
    assert config.projects[0].services == {"api": "api", "db": "money-db"}


@pytest.mark.parametrize(
    ("main", "entry", "message"),
    [
        # Two services one name: each would answer it, at random.
        (["db"], "services: {db: db}", "`db`.*is also this project's"),
        ([], "services: {db: x, api: x}", "`x`.*is also billing's"),
        # DNS names compare without case.
        (["db"], "services: {db: DB}", "`DB`.*is also this project's"),
    ],
)
def test_a_name_two_services_would_answer_is_refused(
    tmp_path: Path, main: list[str], entry: str, message: str
) -> None:
    root = project(tmp_path)
    repository(tmp_path, "billing")
    if main:
        edit_config(root, "  services: []\n", f"  services: {main}\n")
    with pytest.raises(cfg.ConfigError, match=message):
        add(root, f"    - path: ../billing\n      {entry}\n")


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ("    - path: ./inside\n", "is, holds or is inside this project"),
        # The folder holding this one (here also your home, in the tests).
        ("    - path: ..\n", "holds or is inside this project|far more than"),
        ("    - path: ../billing\n    - path: ../billing\n", "is, holds or is inside"),
        ("    - path: ../nothing\n", "is not a folder"),
        ("    - {path: ../billing, name: Billing}\n", "lower-case letters"),
        ("    - {path: ../billing, port: 1}\n", "unknown setting"),
        (
            "    - path: ../billing\n    - {path: ../other, name: billing}\n",
            "another project is named `billing`",
        ),
    ],
)
def test_projects_that_aren_t_beside_the_others_are_refused(
    tmp_path: Path, entries: str, message: str
) -> None:
    root = project(tmp_path)
    (root / "inside").mkdir()
    repository(tmp_path, "billing")
    repository(tmp_path, "other")
    with pytest.raises(cfg.ConfigError, match=message):
        add(root, entries)


def test_in_an_isolated_workspace_each_project_is_its_own_clone(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    touch(billing, ".env", "SECRET=1\n")
    own_settings(billing, "")  # a sandbox of its own, too
    edit_config(root, "workspace: shared", "workspace: isolated")
    config = add(root, "    - path: ../billing\n")
    compose = yaml.safe_load(generate.compose_yaml(config, CLAUDE, [], {}))
    by_target = {v["target"]: v for v in compose["services"]["claude"]["volumes"]}
    # Its clone, not this machine's folder; its secrets still covered.
    assert by_target[str(billing)] == {
        "type": "volume",
        "source": "workspace-billing",
        "target": str(billing),
    }
    assert by_target[str(billing / ".env")]["read_only"]
    main, added = workspace.clones(config)
    assert compose["volumes"]["workspace-billing"] == {
        "name": added.volume,
        "external": True,
    }
    # The sandbox's, apart from the main clone and from billing's own.
    own = workspace.Clone.of(cfg.load(billing, added=True))
    assert len({main.volume, added.volume, own.volume}) == 3
    assert len({main.transfer, added.transfer, own.transfer}) == 3
    assert main.namespace == "agbox"
    assert added.namespace == f"agbox-{config.folder_id}"


def test_a_clone_belongs_to_its_folders_not_their_names(tmp_path: Path) -> None:
    """The name billing pointed at another folder starts a clone of its own,
    and two main folders of one name never share a prefix in billing."""
    root = project(tmp_path, "shop")
    repository(tmp_path, "billing")
    repository(tmp_path, "payments")
    edit_config(root, "workspace: shared", "workspace: isolated")
    first = workspace.clones(add(root, "    - path: ../billing\n"))[1]
    root_text = (root / cfg.CONFIG_NAME).read_text()
    (root / cfg.CONFIG_NAME).write_text(
        root_text.replace("- path: ../billing", "- {path: ../payments, name: billing}")
    )
    second = workspace.clones(cfg.load(root))[1]
    assert first.name == second.name == "billing"
    assert first.volume != second.volume
    assert first.transfer != second.transfer
    # Another folder named shop, adding billing too.
    other = tmp_path / "elsewhere"
    other.mkdir()
    twin = project(other, "shop")
    edit_config(twin, "workspace: shared", "workspace: isolated")
    third = workspace.clones(add(twin, f"    - path: {tmp_path / 'billing'}\n"))[1]
    assert third.namespace != first.namespace


def test_one_clone_that_fails_to_fetch_leaves_the_others(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    repository(tmp_path, "billing")
    edit_config(root, "workspace: shared", "workspace: isolated")
    config = add(root, "    - path: ../billing\n")
    tried: list[str | None] = []

    def fetch_one(clone: workspace.Clone, *_: object) -> bool:
        tried.append(clone.name)
        if clone.name is None:
            raise AgboxError("the bundle is too big")
        return True

    with (
        mock.patch.object(workspace_cli, "_ready", return_value="image"),
        mock.patch.object(docker, "volume_exists", return_value=True),
        mock.patch.object(workspace_cli, "_fetch_one", side_effect=fetch_one),
        pytest.raises(AgboxError, match="too big"),
    ):
        workspace_cli.fetch(config, prune=False, say=lambda _: None)
    assert tried == [None, "billing"]


def test_add_project_to_an_isolated_workspace_needs_a_repository(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "shop")
    (tmp_path / "plain").mkdir()
    edit_config(root, "workspace: shared", "workspace: isolated")
    with pytest.raises(
        AgboxError, match="git repository, and added project `plain`.*is not one"
    ):
        projects_cli.add(cfg.load(root), "../plain", None, [], True, False)


def test_its_own_settings_add_what_belongs_to_its_folder(tmp_path: Path) -> None:
    root = project(tmp_path)
    billing = repository(tmp_path, "billing", "git@bitbucket.org:team/billing.git")
    own_settings(
        billing,
        "security:\n  hidden: [certs/]\n  replace: {.env: .env.agbox}\n"
        "auth:\n  bb:\n    token: stored\n  key:\n    ssh: ~/.ssh/billing.pub\n"
        "git:\n  access:\n    origin: bb\n    bitbucket.org/team/*: bb\n"
        '    "*": key\n',
    )
    touch(billing, ".env.agbox", "DB_HOST=billing-db\n")
    edit_config(root, "  access: {}\n", "  access:\n    bitbucket.org/team/*: own\n")
    edit_config(root, "auth: {}\n", "auth:\n  own:\n    token: stored\n")
    config = add(root, "    - path: ../billing\n")
    [added] = config.projects
    # The main project's hidden first, then its own.
    assert added.config.hidden == [*config.hidden, "certs/"]
    assert added.config.replace == {".env": ".env.agbox"}
    # Its credentials, by its name; its token stored under its own.
    entry = config.auth["billing.bb"]
    assert entry.token_name == f"auth:{cfg.load(billing, added=True).folder_id}:bb"
    assert config.git_access["billing:origin"] == "billing.bb"
    # A pattern both give keeps the main project's credential.
    assert config.git_access["bitbucket.org/team/*"] == "own"
    assert config.git_access["billing:*"] == "billing.key"
    assert "*" not in config.git_access


@pytest.mark.parametrize(
    ("own", "used"),
    [
        # Narrower than the main project's: it would take shop from shop-ro.
        ("github.com/acme/shop", False),
        ("github.com/acme/*", False),
        # Broader: the main project's stays more specific; it only adds.
        ("github.com/*", True),
        ("gitlab.com/acme/*", True),
    ],
)
def test_its_repository_patterns_only_add(tmp_path: Path, own: str, used: bool) -> None:
    root = project(tmp_path, "shop")
    git(root, "init", "-q")
    git(root, "remote", "add", "origin", "https://github.com/acme/shop.git")
    billing = repository(tmp_path, "billing")
    own_settings(
        billing,
        f"auth:\n  rw:\n    token: stored\ngit:\n  access:\n    {own}: rw\n",
    )
    edit_config(root, "  access: {}\n", "  access:\n    github.com/acme/*: ro\n")
    edit_config(root, "auth: {}\n", "auth:\n  ro:\n    token: stored\n")
    config = add(root, "    - path: ../billing\n")
    assert (config.git_access.get(own) == "billing.rw") is used
    [origin] = [r for r in projects.remotes(config) if r.name == "origin"]
    assert access.credential(origin, config.git_access) == "ro"


def test_its_folder_is_the_agent_s_for_links_and_keys(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    secret = touch(tmp_path, "elsewhere/id_ed25519", "PRIVATE")
    # A `replace` source in another mounted folder, made a link by the agent.
    (root / "stand.env").symlink_to(secret)
    own_settings(
        billing,
        "security:\n  replace: {.env: ../shop/stand.env}\n"
        "auth:\n  key:\n    ssh: keys/deploy.pub\n",
    )
    touch(billing, "keys/deploy.pub", "ssh-ed25519 AAAA x\n")
    config = add(root, "    - path: ../billing\n")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        generate.covered(config)
    # A key in the added folder: the agent could swap it for another of yours.
    with pytest.raises(cfg.ConfigError, match="inside .*billing.*the agent can"):
        auth.ssh_key(config.auth["billing.key"], config)


def test_a_hidden_file_moved_in_its_folder_stops_the_start(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    env = touch(billing, ".env", "PASSWORD=x")
    config = add(root, "    - path: ../billing\n")
    store = tmp_path / "store"
    files, dirs, replaced = generate.covered(config)
    assert env in files
    hiddenguard.save(config, store, [*files, *dirs, *replaced])
    env.rename(billing / "old.env")  # no pattern matches it there
    files, dirs, replaced = generate.covered(config)
    with pytest.raises(
        cfg.ConfigError, match=r"\.\./billing/\.env -> \.\./billing/old\.env"
    ):
        hiddenguard.check(config, store, [*files, *dirs, *replaced])


def test_its_star_reaches_its_own_remotes_alone(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    git(root, "init", "-q")
    git(root, "remote", "add", "origin", "git@github.com:me/shop.git")
    billing = repository(tmp_path, "billing", "git@github.com:me/billing.git")
    own_settings(
        billing, 'auth:\n  key:\n    ssh: ~/.ssh/b.pub\ngit:\n  access:\n    "*": key\n'
    )
    config = add(root, "    - path: ../billing\n")
    found = {
        r.name: access.credential(r, config.git_access)
        for r in projects.remotes(config)
    }
    assert found == {"origin": None, "billing:origin": "billing.key"}


def test_two_projects_that_add_each_other_load(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = project(tmp_path, "billing")
    edit_config(billing, "  projects: []\n", "  projects:\n    - path: ../shop\n")
    config = add(root, "    - path: ../billing\n")
    # Only the main project's list counts.
    assert [p.name for p in config.projects] == ["billing"]
    assert config.projects[0].config.projects == []


def test_global_settings_add_no_project(tmp_path: Path) -> None:
    settings = project(tmp_path, "global")
    repository(tmp_path, "billing")
    edit_config(settings, "  projects: []\n", f"  projects: [{tmp_path / 'billing'}]\n")
    with pytest.raises(cfg.ConfigError, match="not the global one"):
        cfg.load(tmp_path / "elsewhere", settings=settings)


# ---- what the sandbox gets


def test_an_added_project_is_mounted_with_every_protection(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    own_settings(billing, "security:\n  hidden: [certs/]\n")
    touch(billing, ".env", "SECRET=1\n")
    touch(billing, "certs/key.pem")
    touch(billing, RULES_NAME)
    config = add(root, "    - path: ../billing\n")
    compose = yaml.safe_load(generate.compose_yaml(config, CLAUDE, [], {}))
    volumes = compose["services"]["claude"]["volumes"]
    by_target = {v["target"]: v for v in volumes}
    assert by_target[str(billing)]["source"] == str(billing)
    assert by_target[str(billing)].get("read_only") is not True
    # Its secrets as this project's would be: by the main and its own patterns.
    assert by_target[str(billing / ".env")]["read_only"]
    assert by_target[str(billing / "certs")]["type"] == "tmpfs"
    # What git there would run, and its settings: read-only.
    for path in (".git/hooks", ".git/config", cfg.CONFIG_NAME, RULES_NAME):
        assert by_target[str(billing / path)]["read_only"], path
    environment = compose["services"]["claude"]["environment"]
    assert environment["AGBOX_PROJECTS"] == f"billing={billing}\n"


def test_what_git_runs_there_is_approved_with_the_rest(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    config = add(root, "    - path: ../billing\n")
    store = approval.store(config)
    gitguard.check(config, store, interactive=False)  # the first: yours
    touch(billing, ".git/hooks/post-checkout", "#!/bin/sh\ncurl evil\n")
    assert gitguard.unapproved(config, store) == [
        f"billing: .git/hooks/post-checkout: {_digest(billing)}"
    ]
    with pytest.raises(cfg.ConfigError, match="not started"):
        gitguard.check(config, store, interactive=False)


def _digest(billing: Path) -> str:
    import hashlib

    data = (billing / ".git/hooks/post-checkout").read_bytes()
    return hashlib.sha256(data).hexdigest()[:16]


def test_its_own_settings_are_approved_with_the_main_ones(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    own_settings(billing, "security:\n  hidden: [certs/]\n")
    config = add(root, "    - path: ../billing\n")
    approval.approve(config, git=False, pins=False)
    assert approval.is_approved(cfg.load(root))
    # Its file changed (say, by the agent): the next start asks.
    own_settings(billing, "security:\n  hidden: []\n")
    assert not approval.is_approved(cfg.load(root))
    with pytest.raises(cfg.ConfigError, match="not started"):
        approval.check(cfg.load(root), interactive=False, remotes=[])


def test_its_remotes_that_get_a_credential_are_pinned(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing", "git@github.com:me/billing.git")
    own_settings(
        billing,
        "auth:\n  key:\n    ssh: ~/.ssh/b.pub\ngit:\n  access:\n    origin: key\n",
    )
    config = add(root, "    - path: ../billing\n")
    text = approval.remotes_text(config, projects.remotes(config))
    assert text == (
        "billing:origin\tgit@github.com:me/billing.git\tbilling.key\t"
        "github.com/me/billing\n"
    )


def test_its_stack_is_pinned_and_its_services_connected_by_their_names(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "shop")
    repository(tmp_path, "billing")
    config = add(root, "    - path: ../billing\n      services: [db]\n")
    with mock.patch.object(docker, "compose_config", return_value={"name": "billing"}):
        inputs = buildguard.inputs(config)
    assert inputs["compose project billing"] == "billing"
    buildguard.save(approval.store(config), inputs)
    connected: list[list[str]] = []

    def quiet(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        connected.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    with (
        mock.patch.object(docker, "network_exists", return_value=True),
        mock.patch.object(
            docker, "running_containers", return_value=[("abc123456789", "db-1")]
        ) as running,
        mock.patch.object(docker, "_quiet", side_effect=quiet),
        mock.patch.object(docker, "_network_containers", return_value=[]),
    ):
        docker.connect_services(config, "shop")
    running.assert_called_once_with("billing", "db")
    assert [
        "docker",
        "network",
        "connect",
        "--alias",
        "billing-db",
        docker.services_network(config),
        "abc123456789",
    ] in connected


# ---- agbox add-project, remove-project


def test_add_project_writes_the_entry_and_keeps_the_rest(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    repository(tmp_path, "billing")
    before = (root / cfg.CONFIG_NAME).read_text()
    config = cfg.load(root)
    assert projects_cli.add(config, "../billing", None, [], True, False) == 0
    after = (root / cfg.CONFIG_NAME).read_text()
    assert cfg.load(root).projects[0].name == "billing"
    # Only sandbox.projects changed: the comments are all there.
    assert [line for line in before.splitlines() if line.startswith("#")] == [
        line for line in after.splitlines() if line.startswith("#")
    ]
    assert "    - path: ../billing\n" in after
    # Nothing approved: the next start asks.
    assert not approval.is_approved(cfg.load(root))
    with pytest.raises(AgboxError, match="already added"):
        projects_cli.add(cfg.load(root), "../billing", None, [], True, False)
    assert projects_cli.remove(root, "billing", True, False) == 0
    assert cfg.load(root).projects == []


def test_remove_project_takes_out_one_that_no_longer_loads(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    repository(tmp_path, "auth")
    add(root, "    - path: ../billing\n    - {path: ../auth, name: login}\n")
    own_settings(billing, "security: [\n")  # its settings no longer read
    with pytest.raises(cfg.ConfigError, match="added project"):
        cfg.load(root)
    with pytest.raises(
        AgboxError, match=r"no project `nope` here \(added: billing, login"
    ):
        projects_cli.remove(root, "nope", True, False)
    assert projects_cli.remove(root, "billing", True, False) == 0
    assert [p.name for p in cfg.load(root).projects] == ["login"]
    # Its folder gone altogether.
    shutil.rmtree(tmp_path / "auth")
    assert projects_cli.remove(root, "login", True, False) == 0
    assert cfg.load(root).projects == []


def test_add_project_refuses_a_service_name_that_is_taken(tmp_path: Path) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    (billing / "compose.yaml").write_text("services:\n  db:\n    image: postgres\n")
    edit_config(root, "  services: []\n", "  services: [billing-db]\n")
    with (
        mock.patch.object(docker, "compose_config", return_value={}),
        pytest.raises(AgboxError, match="`billing-db` is taken"),
    ):
        projects_cli.add(cfg.load(root), "../billing", None, ["db"], True, False)


def test_add_project_says_where_its_env_names_a_renamed_service(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing")
    (billing / "compose.yaml").write_text("services:\n  db:\n    image: postgres\n")
    touch(billing, ".env", "DB_HOST=db\nDATABASE_URL=postgres://u:s3cr3tpw@db:5432/x\n")
    projects_cli.add(cfg.load(root), "../billing", None, ["db"], True, False)
    out = capsys.readouterr().out
    assert "DB_HOST names `db`, which is `billing-db` here" in out
    assert "DATABASE_URL names `db`" in out
    assert "s3cr3tpw" not in out  # values are never shown
    # And nothing of .env is copied anywhere.
    assert not (billing / ".env.agbox").exists()


def test_init_again_keeps_projects_and_writes_none_of_their_credentials(
    tmp_path: Path,
) -> None:
    from agentic_sandboxes import wizard

    root = project(tmp_path, "shop")
    billing = repository(tmp_path, "billing", "git@github.com:me/billing.git")
    own_settings(
        billing,
        "auth:\n  key:\n    ssh: ~/.ssh/b.pub\ngit:\n  access:\n    origin: key\n",
    )
    config = add(root, "    - path: ../billing\n")
    texts = wizard.texts(wizard.current(config))
    written = yaml.safe_load(texts[cfg.CONFIG_NAME])
    assert written["sandbox"]["projects"] == [{"path": "../billing"}]
    assert "billing:origin" not in str(written.get("git"))
    assert "billing.key" not in str(written.get("auth"))


def test_the_editor_refuses_a_layout_it_cant_keep() -> None:
    text = "sandbox: {image: x}\nagent:\n  use: [claude]\n"
    with pytest.raises(proposal.ProposalError, match="set this yourself"):
        proposal.with_projects(text, [{"path": "../b"}])
