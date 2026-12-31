# SPDX-License-Identifier: GPL-3.0-or-later
"""While a session runs, or an SSH app is connected, the agent's login is
renewed before it ends.

Only for a login that must be (chatgptlogin.py). The agbox that waits for the
session, or serves the connection, renews it on this machine and hands the
sandbox's proxy the new access token; nothing in the sandbox can ask for it. A
session whose agbox is gone keeps the token it has until that ends.
"""

from __future__ import annotations

from collections.abc import Callable

from . import chatgptlogin, docker
from .errors import AgboxError
from .hostwatch import Looper

POLL = 30.0  # by the clock, so that a machine that slept notices at once


class Keeper(Looper):
    """`login`: as the start gave it, stored under `name`; `containers`: the
    sandboxes that run now and use it."""

    def __init__(
        self,
        name: str,
        login: str,
        containers: Callable[[], list[str]],
        poll: float = POLL,
    ) -> None:
        super().__init__(poll)
        self._name = name
        self._login = chatgptlogin.parse(login)
        self._containers = containers

    def look(self) -> None:
        if self._login.left() > chatgptlogin.MARGIN:
            return
        login = chatgptlogin.parse(chatgptlogin.current(self._name, quiet=True))
        if login.left() <= chatgptlogin.MARGIN:
            raise AgboxError("OpenAI could not be asked, or gave no newer login")
        for container in self._containers():
            if not docker.give_login(container, login.for_proxy()):
                raise AgboxError("the sandbox did not take the renewed login")
        self._login = login
