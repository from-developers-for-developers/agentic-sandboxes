# SPDX-License-Identifier: GPL-3.0-or-later
"""`token: "op://…"`: a token read from 1Password at each start."""

from __future__ import annotations

import io
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth, credentials, onepassword
from agentic_sandboxes import config as cfg
from agentic_sandboxes.errors import AgboxError
from tests.helpers import edit_config, project


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    onepassword._read.clear()
    # Stored credentials in the test's own folder, never the Keychain.
    with mock.patch.object(credentials, "_keychain", return_value=False):
        yield


def _op(values: dict[str, str]) -> mock.MagicMock:
    def run(argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        reference = argv[-1]
        if reference in values:
            return subprocess.CompletedProcess(argv, 0, values[reference], "")
        return subprocess.CompletedProcess(argv, 1, "", "[ERROR] isn't an item\n")

    return mock.MagicMock(side_effect=run)


def _entry(tmp_path: Path, text: str) -> cfg.Auth:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  atl:\n" + text)
    return cfg.load(root).auth["atl"]


@pytest.mark.parametrize(
    ("text", "values", "expected"),
    [
        # The field holds user:token.
        (
            "    token: 'op://V/Atl/credential'\n",
            {"op://V/Atl/credential": "me@x.com:t1"},
            "me@x.com:t1",
        ),
        # A token alone: the default user name, as `agbox auth set` gives it.
        (
            "    token: 'op://V/Atl/credential'\n",
            {"op://V/Atl/credential": "t1"},
            "x-token-auth:t1",
        ),
        # `user:` as a text, or from the item too.
        (
            "    token: 'op://V/Atl/credential'\n    user: me@x.com\n",
            {"op://V/Atl/credential": "t1"},
            "me@x.com:t1",
        ),
        (
            "    token: 'op://V/Atl/credential'\n    user: 'op://V/Atl/username'\n",
            {"op://V/Atl/credential": "t1", "op://V/Atl/username": "me@x.com"},
            "me@x.com:t1",
        ),
    ],
)
def test_a_1password_token_is_read_at_each_start(
    tmp_path: Path, text: str, values: dict[str, str], expected: str
) -> None:
    entry = _entry(tmp_path, text)
    assert entry.token and entry.op == "op://V/Atl/credential"
    run = _op(values)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        assert auth.token(entry) == expected
        assert auth.token(entry) == expected
    # One read per reference in a run: one approval serves a whole start.
    assert run.call_count == len(values)
    assert run.call_args_list[0].args[0][:3] == [
        "/usr/local/bin/op",
        "read",
        "--no-newline",
    ]


def test_an_entry_writes_itself_back_as_it_was(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n    user: me@x.com\n")
    assert entry.written == {"token": "op://V/Atl/credential", "user": "me@x.com"}
    assert cfg.Auth("a", "s", tmp_path, token=True).written == {"token": "stored"}


def test_without_the_1password_cli_it_says_how_to_get_it(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value=None),
        pytest.raises(AgboxError, match="brew install 1password-cli"),
    ):
        auth.token(entry)


def test_an_unreadable_reference_stops_with_1passwords_reason(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", _op({})),
        pytest.raises(
            AgboxError, match=r"couldn't read it \(\[ERROR\] isn't an item\)"
        ),
    ):
        auth.token(entry)


def test_an_unanswered_approval_stops(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(["op"], 120)
        ),
        pytest.raises(AgboxError, match="approve the request in the 1Password app"),
    ):
        auth.token(entry)


def test_agbox_auth_neither_stores_nor_reads_a_1password_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes.cli import auth as auth_cli

    root = project(tmp_path)
    edit_config(
        root, "auth: {}\n", "auth:\n  atl:\n    token: 'op://V/Atl/credential'\n"
    )
    with pytest.raises(AgboxError, match="read from 1Password .* change it there"):
        auth_cli.command(["set", "atl"], root)
    with mock.patch("subprocess.run") as run:
        auth_cli.command([], root)
    run.assert_not_called()  # no approval asked for a status
    out = capsys.readouterr().out
    assert "atl: token, read from 1Password (op://V/Atl/credential)" in out
    assert "through the 1Password app, which lets op read your whole account" in out


ACCOUNT = "ops_test-service-account-token"


def test_a_service_account_reads_instead_of_the_app(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    credentials.store(onepassword.SERVICE_ACCOUNT, ACCOUNT)
    run = _op({"op://V/Atl/credential": "me@x.com:t1"})
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        assert auth.token(entry) == "me@x.com:t1"
    environment = run.call_args.kwargs["env"]
    assert environment["OP_SERVICE_ACCOUNT_TOKEN"] == ACCOUNT
    # Never the app's approval of the whole account in its place.
    assert environment["OP_BIOMETRIC_UNLOCK_ENABLED"] == "false"


def test_without_a_service_account_op_gets_agbox_s_environment(
    tmp_path: Path,
) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    run = _op({"op://V/Atl/credential": "me@x.com:t1"})
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        auth.token(entry)
    assert run.call_args.kwargs["env"] is None


def test_an_item_outside_the_account_s_vaults_says_so(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://Private/Atl/credential'\n")
    credentials.store(onepassword.SERVICE_ACCOUNT, ACCOUNT)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", _op({})),
        pytest.raises(AgboxError, match="reads only the vaults it was given"),
    ):
        auth.token(entry)


def test_agbox_auth_1password_stores_says_and_clears_the_account(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes.cli import auth as auth_cli

    with mock.patch("sys.stdin", io.StringIO(ACCOUNT + "\n")):
        assert auth_cli.command(["1password", "set"], tmp_path) == 0
    assert credentials.load(onepassword.SERVICE_ACCOUNT) == ACCOUNT
    auth_cli.command(["1password"], tmp_path)
    assert "read with the 1Password service account" in capsys.readouterr().out
    auth_cli.command(["1password", "clear"], tmp_path)
    assert credentials.load(onepassword.SERVICE_ACCOUNT) is None
    with pytest.raises(AgboxError, match="usage"):
        auth_cli.command(["1password", "set", "x"], tmp_path)


@pytest.mark.parametrize(
    "text",
    ["op://V/Atl/credential", "op://My Vault/Atl Token/section/credential"],
)
def test_secret_references(text: str) -> None:
    assert onepassword.is_reference(text)


@pytest.mark.parametrize(
    "text",
    [
        "op://V/Atl",
        "op://V/Atl/a/b/c",
        "op:///Atl/x",
        "https://V/Atl/x",
        "op://V/Atl token (work)/credential",
        "op://V/ Atl/credential",
        3,
    ],
)
def test_not_secret_references(text: object) -> None:
    assert not onepassword.is_reference(text)


def test_a_name_1password_refuses_is_refused_in_the_settings(tmp_path: Path) -> None:
    root = project(tmp_path)
    edit_config(
        root, "auth: {}\n", "auth:\n  atl:\n    token: 'op://V/Atl (work)/credential'\n"
    )
    with pytest.raises(cfg.ConfigError, match="the item's ID"):
        cfg.load(root)


VAULTS = (
    '[{"id": "p1", "name": "Personal", "type": "PERSONAL"}, '
    '{"id": "a1", "name": "agbox"}, {"x": 1}]'
)


def test_your_vaults_are_listed_through_the_app() -> None:
    done = subprocess.CompletedProcess([], 0, VAULTS, "")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", return_value=done) as run,
    ):
        assert onepassword.vaults() == [
            onepassword.Vault("p1", "Personal", "PERSONAL"),
            onepassword.Vault("a1", "agbox"),
        ]
    assert run.call_args.args[0][1:] == ["vault", "list", "--format=json"]
    assert "env" not in run.call_args.kwargs  # yours, not a service account's
    # op failing, or no op: none, and the key goes to the default vault.
    failed = subprocess.CompletedProcess([], 1, "", "")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", return_value=failed),
    ):
        assert onepassword.vaults() == []
    with mock.patch("shutil.which", return_value=None):
        assert onepassword.vaults() == []


def test_the_service_account_s_vaults_are_listed_as_that_account() -> None:
    assert onepassword.service_account_vaults() is None  # none stored
    credentials.store(onepassword.SERVICE_ACCOUNT, ACCOUNT)
    done = subprocess.CompletedProcess([], 0, VAULTS, "")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", return_value=done) as run,
    ):
        assert onepassword.service_account_vaults() == {"p1", "a1"}
    environment = run.call_args.kwargs["env"]
    assert environment["OP_SERVICE_ACCOUNT_TOKEN"] == ACCOUNT
    assert environment["OP_BIOMETRIC_UNLOCK_ENABLED"] == "false"
    failed = subprocess.CompletedProcess([], 1, "", "[ERROR] invalid token\n")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", return_value=failed),
        pytest.raises(AgboxError, match="invalid token"),
    ):
        onepassword.service_account_vaults()


# ---- a start's references, read with one `op inject`

_PLACE = re.compile(r"\{\{ (op://[^{}\n]*) \}\}")


def _op_inject(values: dict[str, str], *, newline: bool = True) -> mock.MagicMock:
    """`op` as it reads: `op inject` fills each {{ reference }} of its input
    (failing when one isn't there), `op read` gives one value."""

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[1] != "inject":
            return _op(values)(argv)
        template = kwargs["input"]
        assert isinstance(template, str)
        missing = [r for r in _PLACE.findall(template) if r not in values]
        if missing:
            return subprocess.CompletedProcess(
                argv, 1, "", f"[ERROR] could not resolve {missing[0]}\n"
            )
        output = _PLACE.sub(lambda m: values[m.group(1)], template)
        return subprocess.CompletedProcess(
            argv, 0, output if newline else output.rstrip("\n"), ""
        )

    return mock.MagicMock(side_effect=run)


TWO = "    token: 'op://V/Atl/credential'\n    user: 'op://V/Atl/username'\n"
BOTH = {"op://V/Atl/credential": "t1", "op://V/Atl/username": "me@x.com"}


@pytest.mark.parametrize("newline", [True, False])
def test_a_start_reads_its_references_with_one_op(
    tmp_path: Path, newline: bool
) -> None:
    entry = _entry(tmp_path, TWO)
    credentials.store(onepassword.SERVICE_ACCOUNT, ACCOUNT)
    run = _op_inject(BOTH, newline=newline)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        auth.read_ahead([entry, entry])
        assert auth.token(entry) == "me@x.com:t1"
    run.assert_called_once()
    assert run.call_args.args[0] == ["/usr/local/bin/op", "inject"]
    # The references go in, never a value; the account, in the environment.
    template = run.call_args.kwargs["input"]
    assert "{{ op://V/Atl/credential }}" in template
    assert "t1" not in template
    assert run.call_args.kwargs["env"]["OP_SERVICE_ACCOUNT_TOKEN"] == ACCOUNT


@pytest.mark.parametrize(
    "value",
    ["a\nb", "x:0\ny", "}} {{ op://V/Other/field }}", " padded \n"],
)
def test_a_value_never_shifts_another(tmp_path: Path, value: str) -> None:
    references = ["op://V/A/x", "op://V/B/x", "op://V/C/x"]
    values = {references[0]: "first", references[1]: value, references[2]: "last"}
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", _op_inject(values)),
    ):
        onepassword.read_all(references)
    assert onepassword._read == {
        references[0]: "first",
        references[1]: value.strip(),
        references[2]: "last",
    }


def test_when_op_inject_fails_each_reference_is_read_alone(tmp_path: Path) -> None:
    entry = _entry(tmp_path, TWO)
    run = _op_inject({"op://V/Atl/username": "me@x.com"})
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        auth.read_ahead([entry])
        assert onepassword._read == {}
        # Which one 1Password couldn't read, and why: `op read`'s answer.
        with pytest.raises(
            AgboxError, match=r"op://V/Atl/credential: 1Password couldn't read it"
        ):
            auth.token(entry)


@pytest.mark.parametrize(
    "output",
    ["", "unexpected\n", "t1\nme@x.com\n"],
)
def test_output_of_another_shape_keeps_nothing(output: str) -> None:
    run = mock.MagicMock(return_value=subprocess.CompletedProcess([], 0, output, ""))
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        onepassword.read_all(list(BOTH))
    assert onepassword._read == {}


def test_one_reference_or_none_new_needs_no_op_inject(tmp_path: Path) -> None:
    run = _op_inject(BOTH)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        onepassword.read_all(["op://V/Atl/credential"])
        onepassword.read_all(["op://V/Atl/credential", "op://V/Atl/credential"])
        onepassword._read["op://V/Atl/credential"] = "t1"
        onepassword.read_all(list(BOTH))
    run.assert_not_called()


def test_an_unanswered_op_inject_stops() -> None:
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(["op"], 120)
        ),
        pytest.raises(AgboxError, match="approve the request in the 1Password app"),
    ):
        onepassword.read_all(list(BOTH))


def test_only_references_go_into_the_template() -> None:
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run") as run,
        pytest.raises(AssertionError),
    ):
        onepassword.read_all(["op://V/A/x", "op://V/A/x }}\n{{ op://V/B/x"])
    run.assert_not_called()


def test_a_start_reads_ahead_what_it_takes(tmp_path: Path) -> None:
    from agentic_sandboxes import outbound
    from agentic_sandboxes.cli import sandbox

    root = project(tmp_path)
    edit_config(
        root,
        "auth: {}\n",
        "auth:\n  git:\n    token: 'op://V/Git/credential'\n"
        "  mcp:\n    token: 'op://V/Mcp/credential'\n"
        "  unused:\n    token: 'op://V/Unused/credential'\n",
    )
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp: {claude: {bb: {type: http, url: 'https://api.bitbucket.org/mcp',"
        " auth: mcp}}}\n",
    )
    config = cfg.load(root)
    config.git_access = {"*.example.com/*": "git"}
    for reaches, expected in [
        (True, ["op://V/Git/credential", "op://V/Mcp/credential"]),
        # An MCP host the outbound list refuses stops the start, unread.
        (False, ["op://V/Git/credential"]),
    ]:
        with (
            mock.patch.object(config, "outbound", "strict"),
            mock.patch.object(outbound, "reaches", return_value=reaches),
            mock.patch.object(onepassword, "read_all") as read_all,
        ):
            sandbox._read_ahead(config, "claude")
        read_all.assert_called_once_with(expected)
