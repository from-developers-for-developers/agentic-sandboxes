# SPDX-License-Identifier: GPL-3.0-or-later
"""What the agent proposes for its sandbox: only what it may propose, read
without following links, written into agbox.yaml only as asked."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentic_sandboxes import approval, outbound, proposal, review
from agentic_sandboxes import config as cfg
from agentic_sandboxes.proposal import Entry, Proposal, ProposalError
from tests.helpers import edit_config, project

PHP = "apt-get update && apt-get install -y php8.3-cli"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def propose(config: cfg.Config, text: str) -> Path:
    folder = proposal.folder(config)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / proposal.FILE_NAME
    path.write_text(text)
    return path


def test_a_proposal_names_each_change_with_its_reason() -> None:
    found = proposal.parse_text(
        f"""
install:
  - command: {PHP}
    why: composer.json requires
      PHP ^8.3
image: {{name: php:8.3-cli, why: the CI uses it}}
services: [{{name: mysql, why: tests use it}}]
domains: [{{name: "https://Repo.Packagist.org/x", why: composer}}]
"""
    )
    assert found.install == [Entry(PHP, "composer.json requires PHP ^8.3")]
    assert found.image == Entry("php:8.3-cli", "the CI uses it")
    assert found.services == [Entry("mysql", "tests use it")]
    assert found.domains == [Entry("repo.packagist.org", "composer")]
    assert proposal.parse_text("").empty


@pytest.mark.parametrize(
    "text",
    [
        "host_values: {X: id}",
        "security: {host_ports: [22]}",
        "install: [{command: x, why: y}]\nhidden: []",
        "install: [{command: x}]",
        "install: [{command: x, why: y, as: root}]",
        "install: x",
        "image: {name: 'a b', why: y}",
        "services: [{name: '../x', why: y}]",
        "domains: [{name: 'not a domain', why: y}]",
        "install: [{command: 'a\x1b[2Jb', why: y}]",
        "- a list",
        "install: [{command: x, why: y}]\ninstall: []",
    ],
)
def test_anything_else_is_refused_whole(text: str) -> None:
    with pytest.raises(ProposalError):
        proposal.parse_text(text)


def test_too_many_entries_are_refused() -> None:
    entries = "".join(
        f"  - {{command: c{n}, why: w}}\n" for n in range(proposal.MAX_ENTRIES + 1)
    )
    with pytest.raises(ProposalError, match="more than"):
        proposal.parse_text("install:\n" + entries)


def test_no_file_is_no_proposal_and_what_is_there_is_left_out(root: Path) -> None:
    edit_config(root, "install: []", "install: [make]")
    config = cfg.load(root)
    assert proposal.read(config) is None
    propose(
        config,
        """
install: [{command: make, why: a}, {command: cargo build, why: b}]
domains:
  - {name: pypi.org, why: there}
  - {name: api.github.com, why: covered by github.com}
  - {name: crates.io, why: new}
""",
    )
    found = proposal.read(config)
    assert found is not None
    assert [e.value for e in found.install] == ["cargo build"]
    assert [e.value for e in found.domains] == ["crates.io"]


def test_a_domain_the_list_refuses_is_only_yours_to_allow(root: Path) -> None:
    config = cfg.load(root)
    propose(config, "domains: [{name: upload.pypi.org, why: publish}]")
    with pytest.raises(ProposalError, match="agbox allow upload.pypi.org"):
        proposal.read(config)


@pytest.mark.parametrize(
    "image", ["/etc/Dockerfile", "~/other/Dockerfile", "../other/Dockerfile"]
)
def test_a_dockerfile_outside_the_folder_is_only_yours_to_name(
    root: Path, image: str
) -> None:
    config = cfg.load(root)
    propose(config, f"image: {{name: '{image}', why: w}}")
    with pytest.raises(ProposalError, match="outside this folder"):
        proposal.read(config)
    (root / "docker").mkdir()
    (root / "docker" / "Dockerfile").write_text("FROM debian\n")
    for inside in ("./docker/Dockerfile", "docker/Dockerfile", "php:8.3-cli"):
        propose(config, f"image: {{name: '{inside}', why: w}}")
        found = proposal.read(config)
        assert found is not None and found.image == Entry(inside, "w")


def test_a_link_or_anything_but_a_file_is_not_read(root: Path, tmp_path: Path) -> None:
    config = cfg.load(root)
    secret = tmp_path / "secret"
    secret.write_text("install: [{command: x, why: y}]")
    folder = proposal.folder(config)
    folder.mkdir(parents=True)
    (folder / proposal.FILE_NAME).symlink_to(secret)
    with pytest.raises(ProposalError, match="symbolic link"):
        proposal.read(config)
    proposal.clear(config)
    assert secret.exists() and not (folder / proposal.FILE_NAME).is_symlink()
    os.mkfifo(folder / proposal.FILE_NAME)
    with pytest.raises(ProposalError, match="not a plain file"):
        proposal.read(config)
    proposal.clear(config)
    (folder / proposal.FILE_NAME).write_text("#" * (proposal.MAX_BYTES + 1))
    with pytest.raises(ProposalError, match="larger"):
        proposal.read(config)
    proposal.clear(config)
    assert not proposal.pending(config) and folder.is_dir()


def test_the_edit_keeps_agbox_yaml_and_adds_only_the_proposal(root: Path) -> None:
    before = (root / cfg.CONFIG_NAME).read_text()
    text = proposal.edited(
        before,
        Proposal(
            install=[Entry(PHP, "composer.json requires PHP ^8.3")],
            image=Entry("php:8.3-cli", "the CI uses it"),
            services=[Entry("mysql", "tests use it")],
        ),
    )
    assert f"  install:\n    - {PHP}  # composer.json requires PHP ^8.3\n" in text
    assert "  image: php:8.3-cli  # the CI uses it\n" in text
    assert "  # Base image. Empty: a small Debian image" in text  # comments kept
    edit_config(root, before, text)
    config = cfg.load(root)
    assert config.install == [PHP]
    assert config.image == "php:8.3-cli"
    assert config.services == ["mysql"]
    assert config.hidden == cfg.DEFAULT_HIDDEN


def test_a_block_list_gets_the_new_items_after_its_own() -> None:
    text = (
        "agent:\n  use: [claude]\nsandbox:\n  install:\n    - make  # mine\n"
        "  # about security\nsecurity:\n  hidden: [.env]\n"
    )
    result = proposal.edited(text, Proposal(install=[Entry("cargo", "rust")]))
    assert result == text.replace("# mine\n", "# mine\n    - cargo  # rust\n")


def test_a_missing_group_or_key_is_added() -> None:
    text = proposal.edited(
        "agent:\n  use: [claude]\n",
        Proposal(install=[Entry("make", "a")], image=Entry("debian", "b")),
    )
    assert cfg.parse(text)["sandbox"] == {"install": ["make"], "image": "debian"}


def test_a_layout_it_cant_edit_safely_says_what_to_add() -> None:
    with pytest.raises(ProposalError, match="add these yourself") as refused:
        proposal.edited(
            "agent: {use: [claude]}\nsandbox: {install: [make]}\n",
            Proposal(install=[Entry("cargo", "rust")]),
        )
    assert "    - cargo  # rust" in str(refused.value)


def test_applying_approves_the_new_text_when_the_old_one_was(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config, pins=False)
    applied = proposal.apply(
        config,
        Proposal(
            install=[Entry("make", "build")], domains=[Entry("crates.io", "rust")]
        ),
    )
    assert applied.config.install == ["make"]
    assert approval.approved_settings(config) == applied.config.texts[cfg.CONFIG_NAME]
    assert outbound.effective(config)[0]["crates.io"] == "this folder"
    assert "sandbox.install + `make`" in applied.summary
    back = proposal.undo(applied)
    assert back.install == []
    assert approval.approved_settings(config) == back.texts[cfg.CONFIG_NAME]
    assert "crates.io" in outbound.effective(config)[0]  # domains stay


def test_unapproved_changes_are_not_approved_along(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config, pins=False)
    edit_config(root, "host_ports: []", "host_ports: [22]")
    config = cfg.load(root)
    proposal.apply(config, Proposal(install=[Entry("make", "build")]))
    assert "host_ports: [22]" not in (approval.approved_settings(config) or "")


def test_settings_that_would_not_load_change_nothing(tmp_path: Path) -> None:
    folder = (tmp_path / "work").resolve()
    folder.mkdir()
    cfg.global_dir().mkdir(parents=True)
    cfg.create(cfg.global_dir(), "claude")
    config = cfg.find(folder)
    before = (cfg.global_dir() / cfg.CONFIG_NAME).read_text()
    with pytest.raises(ProposalError, match="not the global one"):
        proposal.apply(config, Proposal(services=[Entry("mysql", "db")]))
    assert (cfg.global_dir() / cfg.CONFIG_NAME).read_text() == before


def test_what_is_shown_escapes_what_the_agent_wrote(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    found = Proposal(domains=[Entry("crates.io", "a\x1b[2J")])
    review.show(proposal.changes(cfg.load(root), found))
    err = capsys.readouterr().err
    assert "\x1b" not in err and "a\\x1b[2J" in err
