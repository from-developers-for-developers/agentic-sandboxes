# SPDX-License-Identifier: GPL-3.0-or-later
"""Hidden files stay hidden when the agent moves them, and installed code
(Python environments, node_modules, …) is not searched."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, hidden, hiddenguard, spellings
from tests.helpers import edit_config, project, touch


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    touch(root, "config/prod.key", "SECRET")
    touch(root, ".env", "A=1")
    return root


def covered(config: cfg.Config) -> list[Path]:
    files, dirs, replaced = generate.covered(config)
    return [*files, *dirs, *replaced]


def start(config: cfg.Config, store: Path) -> None:
    """What a start does: check, then remember."""
    now = covered(config)
    hiddenguard.check(config, store, now)
    hiddenguard.save(config, store, now)


def test_a_folder_moved_into_node_modules_stops_the_start(
    root: Path, tmp_path: Path
) -> None:
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    (root / "config").rename(root / "node_modules")
    assert root / "node_modules/prod.key" not in covered(config)
    with pytest.raises(cfg.ConfigError, match="moved where it would be visible") as e:
        start(config, store)
    assert "config/prod.key -> node_modules/prod.key" in str(e.value)


def test_a_marker_planted_beside_a_secret_stops_the_start(
    root: Path, tmp_path: Path
) -> None:
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    touch(root, "config/pyvenv.cfg", "home = /usr/bin\n")
    with pytest.raises(cfg.ConfigError, match="config/prod.key -> config/prod.key"):
        start(config, store)


def test_a_file_renamed_out_of_every_pattern_stops_the_start(
    root: Path, tmp_path: Path
) -> None:
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    (root / ".env").rename(root / "notes.txt")
    with pytest.raises(cfg.ConfigError, match=r"\.env -> notes\.txt"):
        start(config, store)


def test_deleted_or_still_hidden_files_are_fine(root: Path, tmp_path: Path) -> None:
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    (root / ".env").unlink()
    (root / "config").rename(root / "settings")  # *.key still matches there
    start(config, store)
    start(config, store)


def test_changed_patterns_or_approve_take_the_layout_as_it_is(
    root: Path, tmp_path: Path
) -> None:
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    (root / ".env").rename(root / "notes.txt")
    hiddenguard.save(config, store, covered(config))  # `agbox approve`
    start(config, store)
    (root / "config").rename(root / "vendor")
    edit_config(root, "- .env", "- .env\n    - vendor/")  # approved by the user
    start(cfg.load(root), store)


def test_each_folder_has_its_own_baseline(tmp_path: Path) -> None:
    """Global settings share one approval store between folders."""
    store = tmp_path / "store"
    a = cfg.load(project(tmp_path, "a"))
    b = cfg.load(project(tmp_path, "b"))
    touch(a.root, ".env")
    touch(b.root, ".env")
    start(a, store)
    start(b, store)
    (b.root / ".env").rename(b.root / "x")
    start(a, store)
    with pytest.raises(cfg.ConfigError):
        start(b, store)


@pytest.mark.parametrize(
    "environment",
    [".venv", "venv", "env-3.12", ".tox", ".nox"],
)
def test_installed_code_is_not_searched(tmp_path: Path, environment: str) -> None:
    root = project(tmp_path)
    folder = root / environment
    if not environment.startswith((".tox", ".nox")):
        touch(folder, "pyvenv.cfg", "home = /usr/bin\n")
    touch(folder, "lib/site-packages/certifi/cacert.pem")
    touch(root, "certs/server.pem")
    files, _ = hidden.resolve(root, ["*.pem"])
    assert files == [root / "certs/server.pem"]


def test_installed_code_can_still_be_hidden_whole(tmp_path: Path) -> None:
    root = project(tmp_path)
    touch(root, ".venv/pyvenv.cfg", "home = /usr/bin\n")
    touch(root, ".venv/lib/cacert.pem")
    touch(root, "node_modules/p/.env")
    files, dirs = hidden.resolve(root, ["*.pem", ".env", ".venv/", "node_modules/"])
    assert files == []
    assert dirs == [root / ".venv", root / "node_modules"]


def test_a_conda_environment_is_not_searched(tmp_path: Path) -> None:
    root = project(tmp_path)
    (root / "env" / "conda-meta").mkdir(parents=True)
    touch(root, "env/ssl/cacert.pem")
    assert hidden.resolve(root, ["*.pem"]) == ([], [])


def test_too_many_spellings_under_installed_code_names_the_folder(
    tmp_path: Path,
) -> None:
    root = tmp_path / "proj"
    path = touch(tmp_path, "proj/node_modules/pkg/certificates.pem")
    message = spellings._too_many(path, root, 512)
    assert "add `node_modules/` to `security.hidden`" in message
    other = touch(tmp_path, "proj/config/certs/server.pem")
    message = spellings._too_many(other, root, 768)
    assert message.startswith("not started: config/certs/server.pem can't be hidden")
    assert "768 spellings (SERVER.PEM, Server.pem, …)" in message
    assert "add `/config/certs/` to `security.hidden`" in message
    top = touch(tmp_path, "proj/server.pem")
    assert "e.g. `secrets/`" in spellings._too_many(top, root, 768)
    assert "in all" in spellings._too_many(top, root, None)
    # Installed code above the project is out of `hidden`'s reach.
    inner = touch(tmp_path, "vendor/app/certs[1]/server.pem")
    message = spellings._too_many(inner, tmp_path / "vendor/app", 768)
    assert "add `/certs[[]1]/` to `security.hidden`" in message


def test_a_secret_moved_deep_into_installed_code_is_found_by_its_listing(
    root: Path, tmp_path: Path
) -> None:
    """The whole folder is searched by the inodes folders list, with no
    lstat of every entry: node_modules can hold a million."""
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    for n in range(20):
        touch(root, f"node_modules/p{n}/index.js")
    (root / "node_modules/p7/lib").mkdir()
    (root / ".env").rename(root / "node_modules/p7/lib/settings")
    identity = hiddenguard._identity(root / "node_modules/p7/lib/settings")
    assert identity is not None
    found = hiddenguard._find_listed(root, {identity})
    assert found == {identity: root / "node_modules/p7/lib/settings"}
    with pytest.raises(cfg.ConfigError, match=r"\.env -> node_modules/p7/lib/settings"):
        start(config, store)


def test_a_listing_that_disagrees_with_lstat_searches_by_lstat(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some filesystems list other inodes than lstat gives: then every entry
    is looked at by lstat, and a moved file is still found."""
    store = tmp_path / "store"
    config = cfg.load(root)
    touch(root, "node_modules/p/index.js")
    start(config, store)
    (root / ".env").rename(root / "node_modules/settings")
    identity = hiddenguard._identity(root / "node_modules/settings")
    assert identity is not None
    real = hiddenguard._identity

    def shifted(path: Path) -> tuple[int, int] | None:
        found = real(path)
        if found is None or path.name != "node_modules":
            return found
        return found[0], found[1] + 1  # what lstat says, not the listing

    monkeypatch.setattr(hiddenguard, "_identity", shifted)
    with pytest.raises(hiddenguard._UnreliableListingError):
        hiddenguard._find_listed(root, {identity})
    with pytest.raises(cfg.ConfigError, match=r"\.env -> node_modules/settings"):
        start(config, store)


def test_a_search_says_so_with_verbose(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AGBOX_VERBOSE", "1")
    store = tmp_path / "store"
    config = cfg.load(root)
    start(config, store)
    (root / ".env").unlink()
    start(config, store)
    assert "1 hidden last time no longer hidden" in capsys.readouterr().err
