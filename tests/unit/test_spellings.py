# SPDX-License-Identifier: GPL-3.0-or-later
"""Case-insensitive folders: every spelling of a covered file is covered."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, hidden, spellings
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import project, touch


def test_spellings_cover_ascii_case_and_unicode_folds() -> None:
    assert spellings.spellings(".env") == sorted(
        [".env", ".enV", ".eNv", ".eNV", ".Env", ".EnV", ".ENv", ".ENV"]
    )
    assert set(spellings.equivalents("s")) == {"s", "S", "ſ"}
    assert set(spellings.equivalents("k")) == {"k", "K", "K"}
    assert spellings.equivalents("_") == ("_",)
    assert spellings.count("id_ed25519") == 16
    assert spellings.count("server.key") == 1152


@pytest.mark.real_case
def test_detects_a_case_insensitive_folder(tmp_path: Path) -> None:
    path = touch(tmp_path, "Folder/name.txt")
    insensitive = (tmp_path / "FOLDER" / "NAME.TXT").exists()
    assert spellings.case_insensitive(path) is insensitive


@pytest.mark.real_case
def test_a_failed_case_check_refuses_to_start(tmp_path: Path) -> None:
    path = touch(tmp_path, "name.txt")
    with (
        mock.patch.object(Path, "samefile", side_effect=PermissionError("denied")),
        pytest.raises(cfg.ConfigError, match="cannot tell whether the disk") as caught,
    ):
        spellings.case_insensitive(path)
    assert str(path) in str(caught.value)
    assert "denied" in str(caught.value)
    with mock.patch.object(Path, "samefile", side_effect=FileNotFoundError):
        assert spellings.case_insensitive(path) is False


@pytest.fixture
def insensitive() -> Iterator[mock.MagicMock]:
    with mock.patch.object(spellings, "case_insensitive", return_value=True) as m:
        yield m


def volumes(root: Path) -> list[dict]:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text="FROM x", networks=[], git_identity={}
    )
    return yaml.safe_load(path.read_text())["services"]["claude"]["volumes"]


def targets(volumes: list[dict]) -> list[str]:
    return [v["target"] for v in volumes]


def test_every_spelling_of_hidden_files_and_git_config_is_covered(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    root = project(tmp_path)
    touch(root, ".env")
    touch(root, ".git/config", "[core]\n")
    found = volumes(root)
    for name in (".ENV", ".Env", ".eNv"):
        mount = next(v for v in found if v["target"] == str(root / name))
        assert mount["read_only"] and mount["source"].endswith("/empty")
    for name in ("CONFIG", "Config", "cOnFiG"):
        mount = next(v for v in found if v["target"] == str(root / ".git" / name))
        assert mount["source"] == str(root / ".git" / "config")
        assert mount["read_only"]
    # Folders need one spelling.
    assert str(root / ".git" / "HOOKS") not in targets(found)


def test_a_replaced_file_in_a_hidden_folder_is_mounted_after_it(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    root = project(tmp_path)
    touch(root, "secrets/app.env")
    touch(root, "local.env")
    config = cfg.load(root)
    config.replace = {"secrets/app.env": "local.env"}
    path = generate.write_all(
        config, CLAUDE, dockerfile_text="FROM x", networks=[], git_identity={}
    )
    found = targets(yaml.safe_load(path.read_text())["services"]["claude"]["volumes"])
    assert found.index(str(root / "secrets")) < found.index(
        str(root / "secrets/APP.ENV")
    )


def test_a_name_with_too_many_spellings_is_refused_with_advice(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    root = project(tmp_path)
    touch(root, ".env.production")
    config = cfg.load(root)
    config.hidden = [".env.production"]
    with pytest.raises(
        cfg.ConfigError,
        match=r"\.env\.production can.t be hidden.*e.g. `secrets/`.*case-sensitive",
    ):
        generate.compose_yaml(config, CLAUDE, [], {})


def test_check_spellings_refuses_without_generating(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    root = project(tmp_path)
    for index in range(33):  # 33 x 256 > 8192
        touch(root, f"a/{index}/.env.local")
    config = cfg.load(root)
    config.hidden = [".env.local"]
    with pytest.raises(cfg.ConfigError, match="in all"):
        generate.check_spellings(config)
    config.hidden = [".env"]
    generate.check_spellings(config)


def test_names_of_up_to_ten_characters_with_a_dot_are_covered() -> None:
    for name in ("auth.json", "server.key", "master.key", ".env.local"):
        assert spellings.count(name) <= spellings.MAX_PER_FILE, name


def test_too_many_spellings_in_all_are_refused(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    root = project(tmp_path)
    for index in range(33):  # 33 x 256 > 8192
        touch(root, f"a/{index}/.env.local")
    config = cfg.load(root)
    config.hidden = [".env.local"]
    with pytest.raises(cfg.ConfigError, match="in all"):
        generate.compose_yaml(config, CLAUDE, [], {})


def test_a_missing_file_gets_no_other_spellings(
    tmp_path: Path, insensitive: mock.MagicMock
) -> None:
    assert spellings.cover([tmp_path / ".env"]) == {}


def test_case_sensitive_folders_get_one_mount(tmp_path: Path) -> None:
    root = project(tmp_path)
    touch(root, ".env")
    with mock.patch.object(spellings, "case_insensitive", return_value=False):
        assert str(root / ".ENV") not in targets(volumes(root))


def test_hidden_patterns_ignore_case_in_a_case_insensitive_folder(
    tmp_path: Path,
) -> None:
    touch(tmp_path, ".ENV")
    touch(tmp_path, "Secrets/a")
    with mock.patch.object(spellings, "case_insensitive", return_value=True):
        files, dirs = hidden.resolve(tmp_path, [".env", "secrets/"])
    assert files == [tmp_path / ".ENV"]
    assert dirs == [tmp_path / "Secrets"]
    with mock.patch.object(spellings, "case_insensitive", return_value=False):
        assert hidden.resolve(tmp_path, [".env", "secrets/"]) == ([], [])
