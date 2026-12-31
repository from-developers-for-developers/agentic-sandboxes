# SPDX-License-Identifier: GPL-3.0-or-later
"""`token: "op://…"`: a token read from 1Password at each start."""

from __future__ import annotations

import contextlib
import io
import json
import re
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth, credentials, providers
from agentic_sandboxes import config as cfg
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers import Field, Item
from agentic_sandboxes.providers.keychain import Keychain
from agentic_sandboxes.providers.onepassword import SERVICE_ACCOUNT, OnePassword
from tests.helpers import edit_config, project

(onepassword,) = (m for m in providers.MANAGERS if isinstance(m, OnePassword))


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    onepassword._values.clear()
    # Stored credentials in the test's own folder, never the Keychain.
    with mock.patch.object(Keychain, "available", return_value=False):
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
    assert entry.reference == "op://V/Atl/credential"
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
    assert cfg.Auth("a", "s", tmp_path).written == {"token": "stored"}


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
    credentials.store(SERVICE_ACCOUNT.stored_as, ACCOUNT)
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


@pytest.mark.parametrize(
    "action",
    [
        lambda: onepassword.read("op://V/A/x"),
        lambda: onepassword.read_ahead(["op://V/A/x", "op://V/B/x"]),
        lambda: onepassword.items("Dev"),
        lambda: onepassword.create("Dev", "agbox", "made-up-secret"),
    ],
    ids=["read", "read_all", "items", "create"],
)
def test_a_refused_service_account_never_falls_back_to_the_app(
    action: Callable[[], object],
) -> None:
    ran: list[str] = []

    def run(argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        ran.append(argv[0])
        if argv[0] == "security":
            return subprocess.CompletedProcess(argv, 128, "", "User canceled\n")
        return subprocess.CompletedProcess(argv, 0, "[]", "")

    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", side_effect=run),
        pytest.raises(AgboxError, match="Keychain"),
    ):
        action()
    assert ran == ["security"]  # no `op`: the app would open your whole account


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
    credentials.store(SERVICE_ACCOUNT.stored_as, ACCOUNT)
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
    assert credentials.load(SERVICE_ACCOUNT.stored_as) == ACCOUNT
    auth_cli.command(["1password"], tmp_path)
    assert "read with the 1Password service account" in capsys.readouterr().out
    auth_cli.command(["1password", "clear"], tmp_path)
    assert credentials.load(SERVICE_ACCOUNT.stored_as) is None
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


def _reads(run: mock.MagicMock) -> list[str]:
    """What each `op` run was: "inject", or the reference `op read` read."""
    return [
        "inject" if c.args[0][1] == "inject" else c.args[0][-1]
        for c in run.call_args_list
    ]


@contextlib.contextmanager
def _with_op(run: mock.MagicMock) -> Iterator[None]:
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        yield


TWO = "    token: 'op://V/Atl/credential'\n    user: 'op://V/Atl/username'\n"
BOTH = {"op://V/Atl/credential": "t1", "op://V/Atl/username": "me@x.com"}


@pytest.mark.parametrize("newline", [True, False])
def test_a_start_reads_its_references_with_one_op(
    tmp_path: Path, newline: bool
) -> None:
    entry = _entry(tmp_path, TWO)
    credentials.store(SERVICE_ACCOUNT.stored_as, ACCOUNT)
    run = _op_inject(BOTH, newline=newline)
    with _with_op(run):
        auth.read_ahead([entry, entry])
        assert auth.token(entry) == "me@x.com:t1"
    assert _reads(run) == ["inject"]
    assert run.call_args.args[0] == ["/usr/local/bin/op", "inject"]
    # The references go in, never a value; the account, in the environment.
    template = run.call_args.kwargs["input"]
    assert "{{ op://V/Atl/credential }}" in template
    assert "t1" not in template
    assert run.call_args.kwargs["env"]["OP_SERVICE_ACCOUNT_TOKEN"] == ACCOUNT
    assert run.call_args.kwargs["env"]["OP_BIOMETRIC_UNLOCK_ENABLED"] == "false"


@pytest.mark.parametrize(
    "value",
    ["a\nb", "x:0\ny", "}} {{ op://V/Other/field }}", " padded \n"],
)
def test_a_value_never_shifts_another(value: str) -> None:
    references = ["op://V/A/x", "op://V/B/x", "op://V/C/x"]
    values = {references[0]: "first", references[1]: value, references[2]: "last"}
    run = _op_inject(values)
    with _with_op(run):
        onepassword.read_ahead(references)
        read = [onepassword.read(r) for r in references]
    assert read == ["first", value.strip(), "last"]
    assert _reads(run) == ["inject"]


def test_when_op_inject_fails_each_reference_is_read_alone(tmp_path: Path) -> None:
    entry = _entry(tmp_path, TWO)
    run = _op_inject({"op://V/Atl/username": "me@x.com"})
    with (
        _with_op(run),
        # Which one 1Password couldn't read, and why: `op read`'s answer.
        pytest.raises(
            AgboxError, match=r"op://V/Atl/credential: 1Password couldn't read it"
        ),
    ):
        auth.read_ahead([entry])
        auth.token(entry)
    assert _reads(run) == ["inject", "op://V/Atl/credential"]


@pytest.mark.parametrize(
    "output",
    ["", "unexpected\n", "t1\nme@x.com\n", None],  # None: empty values
)
def test_output_of_another_shape_keeps_nothing(output: str | None) -> None:
    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[1] != "inject":
            return _op(BOTH)(argv)
        if output is not None:
            return subprocess.CompletedProcess(argv, 0, output, "")
        template = kwargs["input"]
        assert isinstance(template, str)
        return subprocess.CompletedProcess(argv, 0, _PLACE.sub("", template), "")

    op = mock.MagicMock(side_effect=run)
    with _with_op(op):
        onepassword.read_ahead(list(BOTH))
        assert [onepassword.read(r) for r in BOTH] == list(BOTH.values())
    assert _reads(op) == ["inject", *BOTH]


def test_one_reference_or_none_new_needs_no_op_inject() -> None:
    run = _op_inject(BOTH)
    with _with_op(run):
        onepassword.read_ahead(["op://V/Atl/credential"])
        onepassword.read_ahead(["op://V/Atl/credential", "op://V/Atl/credential"])
        onepassword.read("op://V/Atl/credential")
        onepassword.read_ahead(list(BOTH))
    assert _reads(run) == ["op://V/Atl/credential"]


def test_without_the_1password_cli_reading_ahead_leaves_it_to_read(
    tmp_path: Path,
) -> None:
    entry = _entry(tmp_path, TWO)
    with (
        mock.patch("shutil.which", return_value=None),
        mock.patch("subprocess.run") as run,
    ):
        auth.read_ahead([entry])
        with pytest.raises(AgboxError, match="brew install 1password-cli"):
            auth.token(entry)
    run.assert_not_called()


@pytest.mark.parametrize("account", [None, ACCOUNT])
def test_an_unanswered_op_inject_stops(account: str | None) -> None:
    if account is not None:
        credentials.store(SERVICE_ACCOUNT.stored_as, account)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(["op"], 120)
        ),
        pytest.raises(AgboxError, match="didn't answer within 120s") as stopped,
    ):
        onepassword.read_ahead(list(BOTH))
    # Only the app has a request to approve.
    approve = "approve the request in the 1Password app" in str(stopped.value)
    assert approve == (account is None)


def test_only_references_go_into_the_template() -> None:
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run") as run,
        pytest.raises(AssertionError),
    ):
        onepassword.read_ahead(["op://V/A/x", "op://V/A/x }}\n{{ op://V/B/x"])
    run.assert_not_called()


def _start(tmp_path: Path) -> cfg.Config:
    """Settings whose git access and MCP server take 1Password tokens, and
    an entry nothing uses."""
    root = project(tmp_path)
    edit_config(
        root,
        "auth: {}\n",
        "auth:\n  git:\n    token: 'op://V/Git/credential'\n"
        "    user: 'op://V/Git/username'\n"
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
    return config


START = {
    "op://V/Git/credential": "t1",
    "op://V/Git/username": "me@x.com",
    "op://V/Mcp/credential": "u:t2",
}


def test_a_start_reads_ahead_just_what_it_takes(tmp_path: Path) -> None:
    from agentic_sandboxes import outbound
    from agentic_sandboxes.cli import sandbox

    config = _start(tmp_path)
    run = _op_inject(START)
    with _with_op(run), mock.patch.object(outbound, "reaches", return_value=True):
        sandbox._read_ahead(config, "claude")
        sandbox._git(config, [])
        assert sandbox._api_tokens(config, "claude") == ["u:t2"]
    # One `op`, for each token the start takes and none it doesn't.
    assert _reads(run) == ["inject"]
    template = run.call_args.kwargs["input"]
    assert set(_PLACE.findall(template)) == set(START)


def test_a_refused_mcp_host_s_tokens_are_not_read_ahead(tmp_path: Path) -> None:
    from agentic_sandboxes import outbound
    from agentic_sandboxes.cli import sandbox

    config = _start(tmp_path)
    config.outbound = "strict"
    run = _op_inject(START)
    with (
        _with_op(run),
        mock.patch.object(outbound, "reaches", return_value=False),
    ):
        sandbox._read_ahead(config, "claude")
        with pytest.raises(AgboxError, match="agbox allow api.bitbucket.org"):
            sandbox._api_tokens(config, "claude")
    assert set(_PLACE.findall(run.call_args.kwargs["input"])) == {
        "op://V/Git/credential",
        "op://V/Git/username",
    }


# ---- what `agbox init` finds and makes in 1Password

ITEM = {
    "id": "itemid",
    "title": "GitHub (work)",
    "vault": {"id": "vaultid", "name": "Dev"},
    "fields": [
        {"id": "username", "type": "STRING", "label": "username", "value": ""},
        {
            "id": "f1",
            "type": "CONCEALED",
            "label": "token",
            "value": "made-up-secret",
            "section": {"id": "s1"},
            "reference": "op://Dev/GitHub (work)/token",
        },
        {
            "id": "notesPlain",
            "type": "STRING",
            "label": "notes",
            "value": "made-up-note",
            "reference": "op://Dev/itemid/notesPlain",
        },
    ],
}


@contextlib.contextmanager
def _answering(answer: object, code: int = 0) -> Iterator[mock.MagicMock]:
    text = json.dumps(answer) if code == 0 else ""
    result = subprocess.CompletedProcess([], code, text, "[ERROR] no such vault\n")
    with (
        mock.patch("shutil.which", return_value="/bin/op"),
        mock.patch("subprocess.run", return_value=result) as run,
    ):
        yield run


def test_an_item_s_fields_come_as_references_without_values() -> None:
    with _answering([{"id": "b", "title": "b"}, {"id": "a", "title": "A"}]):
        assert [i.title for i in onepassword.items("Dev")] == ["A", "b"]
    with _answering(ITEM):
        found = onepassword.fields("Dev", Item("itemid", "GitHub (work)"))
    # Empty ones left out; by IDs when the name can't be in a reference.
    assert found == [
        Field("token", "op://vaultid/itemid/s1/f1", True),
        Field("notes", "op://Dev/itemid/notesPlain", False),
    ]
    assert "made-up" not in repr(found)


def test_a_new_item_is_an_api_credential_and_its_token_no_argument() -> None:
    made = {
        **ITEM,
        "fields": [
            {
                "id": "credential",
                "type": "CONCEALED",
                "label": "credential",
                "value": "made-up-secret",
                "reference": "op://Dev/agbox/credential",
            }
        ],
    }
    with _answering(made) as run:
        reference = onepassword.create("Dev", "agbox", "made-up-secret")
    assert reference == "op://Dev/agbox/credential"
    assert "made-up-secret" not in " ".join(run.call_args.args[0])
    assert "--vault=Dev" in run.call_args.args[0]
    sent = json.loads(run.call_args.kwargs["input"])
    assert sent["category"] == "API_CREDENTIAL"
    values = {field["id"]: field["value"] for field in sent["fields"]}
    assert values == {"username": "", "credential": "made-up-secret"}


def test_what_1password_refuses_is_said() -> None:
    with (
        _answering(None, 1),
        pytest.raises(AgboxError, match="no such vault"),
    ):
        onepassword.items("Nope")


def test_1password_is_offered_only_where_you_use_it() -> None:
    with mock.patch("shutil.which", return_value=None):
        assert not onepassword.available()
        with mock.patch.object(onepassword, "_app", return_value=True):
            assert onepassword.available()  # its CLI is yet to be installed
        credentials.store(SERVICE_ACCOUNT.stored_as, "ops_test")
        assert onepassword.available()
        credentials.clear(SERVICE_ACCOUNT.stored_as)
    for listed, used in (("", False), ("my.1password.com  me\n", True)):
        result = subprocess.CompletedProcess([], 0, listed, "")
        with (
            mock.patch("shutil.which", return_value="/bin/op"),
            mock.patch("subprocess.run", return_value=result),
        ):
            assert onepassword.available() is used
