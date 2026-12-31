# SPDX-License-Identifier: GPL-3.0-or-later
"""A ChatGPT login (Codex's), kept and renewed on this machine.

`agbox token setup codex` signs agbox in on its own: the login isn't the one
your own Codex uses, since each renewal replaces the refresh token, and two
programs renewing one login would sign each other out. It is stored whole, as
one line, where agbox keeps the agents' tokens (credentials.py).

Only this machine renews it, one agbox at a time, when its access token is
about to end by the date the token itself gives. The sandbox's proxy gets the
access token alone, and Codex a login file with no secret in it, whose own
date is far off so that it never tries to renew it.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace
from typing import Any

from . import credentials
from .agents import CredentialKind
from .config import cache_dir
from .errors import AgboxError

# Codex's own, public: login/src/auth/manager.rs in github.com/openai/codex.
REFRESH_URL = "https://auth.openai.com/oauth/token"
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
TIMEOUT = 45
ANSWER_LIMIT = 1 << 20
# Renewed when less than this is left: at a start, and during a session, which
# tries again until it is over.
MARGIN = 15 * 60
# Taken when an access token doesn't say when it ends.
UNKNOWN_LIFE = 3600
# The stand-in's own date: Codex renews within minutes of it.
STANDIN_LIFE = 10 * 365 * 24 * 3600
CLAIMS = "https://api.openai.com/auth"
SIGN_IN = "sign in again: `agbox token setup codex`"
# What goes into a header line and a file the sandbox reads.
_ID = re.compile(r"[A-Za-z0-9_-]{1,200}")
_PLAN = re.compile(r"[A-Za-z0-9_ -]{0,100}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{1,65536}")


@dataclass(frozen=True)
class Login:
    access: str
    refresh: str
    account: str  # the ChatGPT account (workspace) chosen at the sign-in
    user: str
    plan: str
    fedramp: bool
    expires: int  # when `access` ends, in seconds since 1970

    def text(self) -> str:
        """As stored: one line without spaces, starting with the `{` of its
        kind's prefix."""
        return json.dumps(
            {**asdict(self), "plan": self.plan.replace(" ", "_")},
            separators=(",", ":"),
        )

    def left(self) -> float:
        """Seconds until the access token ends."""
        return self.expires - time.time()

    def for_proxy(self) -> str:
        """What the proxy adds: the access token, and the account it is for."""
        return f"{self.access}\nChatGPT-Account-Id: {self.account}"


def parse(text: str) -> Login:
    """A login as stored."""
    try:
        data = json.loads(text)
        login = Login(
            access=data["access"],
            refresh=data["refresh"],
            account=data["account"],
            user=data["user"],
            plan=data["plan"],
            fedramp=data["fedramp"] is True,
            expires=int(data["expires"]),
        )
    except (ValueError, KeyError, TypeError):
        raise AgboxError(f"the stored ChatGPT login is damaged; {SIGN_IN}") from None
    return _checked(login)


def from_auth_file(text: str) -> Login:
    """The login in what `codex login` left (its auth.json)."""
    try:
        tokens = json.loads(text)["tokens"]
        access, refresh = tokens["access_token"], tokens["refresh_token"]
        claims = _claims(tokens["id_token"]).get(CLAIMS)
        claims = claims if isinstance(claims, dict) else {}
        login = Login(
            access=access,
            refresh=refresh,
            account=tokens.get("account_id") or claims["chatgpt_account_id"],
            user=claims.get("chatgpt_user_id") or claims.get("user_id") or "",
            plan=claims.get("chatgpt_plan_type") or "",
            fedramp=claims.get("chatgpt_account_is_fedramp") is True,
            expires=_expires(access),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AgboxError(
            "Codex's sign-in left no ChatGPT login agbox can read; nothing was stored"
        ) from None
    return _checked(login)


def _checked(login: Login) -> Login:
    fields = (
        (_TOKEN, login.access),
        (_TOKEN, login.refresh),
        (_ID, login.account),
        (re.compile(r"[^\s\x00-\x1f\x7f]{0,200}"), login.user),
        (_PLAN, login.plan),
    )
    if not all(isinstance(v, str) and p.fullmatch(v) for p, v in fields):
        raise AgboxError(f"the ChatGPT login holds something unexpected; {SIGN_IN}")
    return login


def _claims(token: str) -> dict[str, Any]:
    """What a JWT says, unverified: only to know its dates and account."""
    body = token.split(".")[1]
    try:
        found = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (binascii.Error, UnicodeDecodeError) as error:
        raise ValueError(str(error)) from None
    if not isinstance(found, dict):
        raise ValueError("not claims")
    return found


def _expires(access: str) -> int:
    with contextlib.suppress(ValueError, IndexError, KeyError, TypeError):
        return int(_claims(access)["exp"])
    return int(time.time()) + UNKNOWN_LIFE


def current(name: str, quiet: bool = False) -> str:
    """The login stored under `name`, as stored, renewed first when its
    access token is about to end. One agbox at a time: a refresh token is
    good once. When that can't be done yet, it is given as it was, saying so
    unless `quiet` (a session holds the terminal)."""
    with _locked(name):
        text = credentials.load(name)
        if text is None:
            raise AgboxError(f"the ChatGPT login is gone; {SIGN_IN}")
        login = parse(text)
        if login.left() > MARGIN:
            return text
        try:
            login = _renewed(login)
        except _LaterError as error:
            if login.left() <= 0:
                raise AgboxError(
                    f"the ChatGPT login could not be renewed ({error}); try again"
                ) from None
            if not quiet:
                print(
                    f"agbox: warning: the ChatGPT login was not renewed yet ({error})",
                    file=sys.stderr,
                )
            return text
        text = login.text()
        credentials.store(name, text)
        return text


class _LaterError(Exception):
    """Not renewed now, though it may be later."""


def _renewed(login: Login) -> Login:
    request = urllib.request.Request(
        REFRESH_URL,
        data=json.dumps(
            {
                "client_id": CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": login.refresh,
            }
        ).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "agbox"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as answer:
            data = json.loads(answer.read(ANSWER_LIMIT))
        access = data["access_token"]
        refresh = data.get("refresh_token") or login.refresh
    except urllib.error.HTTPError as error:
        # Its body may echo the token: only the status is told.
        if error.code in (400, 401):
            raise AgboxError(
                f"OpenAI no longer takes the stored ChatGPT login; {SIGN_IN}"
            ) from None
        raise _LaterError(f"OpenAI answered {error.code}") from None
    except (OSError, http.client.HTTPException) as error:
        raise _LaterError(str(error) or type(error).__name__) from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise _LaterError("OpenAI's answer was not understood") from None
    return _checked(
        replace(login, access=access, refresh=refresh, expires=_expires(str(access)))
    )


@contextlib.contextmanager
def _locked(name: str) -> Iterator[None]:
    folder = cache_dir() / "locks"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / f"login.{name}").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def standin(kind: CredentialKind, secret: str) -> str:
    """The auth.json Codex gets in the sandbox: no secret in it. The account,
    user and plan are the real ones, which Codex compares with what the
    service answers and shows; the tokens are made up."""
    if not kind.login:
        return _json({"auth_mode": "apikey", "OPENAI_API_KEY": kind.placeholder})
    login = parse(secret)
    expires = int(time.time()) + STANDIN_LIFE
    account = {
        "chatgpt_account_id": login.account,
        "chatgpt_user_id": login.user,
        "chatgpt_plan_type": login.plan,
        "chatgpt_account_is_fedramp": login.fedramp,
    }
    token = _made_up({"exp": expires, CLAIMS: account})
    return _json(
        {
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": None,
            "tokens": {
                "id_token": token,
                "access_token": token,
                "refresh_token": "agbox-placeholder-renewed-on-your-machine",
                "account_id": login.account,
            },
            "last_refresh": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    )


def _made_up(claims: dict[str, Any]) -> str:
    """A JWT with these claims and no signature."""

    def part(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part(claims)}.agbox-placeholder"


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2) + "\n"
