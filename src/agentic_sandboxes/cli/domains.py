# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox allow`, `deny`, `domains` and `blocked`: the outbound list."""

from __future__ import annotations

import datetime
import subprocess
import sys

from .. import approval, docker, generate, outbound
from .. import config as cfg


def change(config: cfg.Config, names: list[str], allow: bool, global_: bool) -> int:
    changed = outbound.change(config, names, allow, global_)
    scope = "every folder" if global_ else "this folder"
    print(
        f"agbox: {'allowed' if allow else 'denied'} {', '.join(changed)} for {scope}; "
        f"running sandboxes follow at once"
    )
    if config.outbound != "strict":
        print(
            f"agbox: note: outbound is `{config.outbound}` in {cfg.CONFIG_NAME}; the "
            "list applies when it is strict"
        )
    if allow:
        print(
            f"agbox: warning: {', '.join(changed)} can now receive anything the "
            "agent can read: agbox checks where a connection goes, not what is "
            "sent. `agbox egress-log` shows how much was",
            file=sys.stderr,
        )
    return 0


def show(config: cfg.Config) -> int:
    allowed, denied = outbound.effective(config)
    print(
        f"security.outbound: {config.outbound}"
        + ("" if config.outbound == "strict" else " (the list below is not used)")
    )
    print("allowed, with subdomains:")
    for domain in sorted(allowed):
        print(f"  {domain:32} {allowed[domain]}")
    if denied:
        print("denied:")
        for domain in sorted(denied):
            print(f"  {domain:32} {denied[domain]}")
    return 0


def blocked(config: cfg.Config) -> int:
    project = generate.project_name(config)
    seen: dict[str, tuple[int, int]] = {}
    running = 0
    for name in config.agents:
        for container_id, _ in docker.running_containers(project, name):
            running += 1
            result = subprocess.run(
                [
                    "docker",
                    "exec",
                    "-u",
                    "0",
                    container_id,
                    "cat",
                    "/run/agbox-proxy/blocked",
                ],
                capture_output=True,
                text=True,
            )
            for line in result.stdout.splitlines():
                stamp, _, host = line.partition(" ")
                if host and stamp.isdigit():
                    count, last = seen.get(host, (0, 0))
                    seen[host] = (count + 1, max(last, int(stamp)))
    if not running:
        print("agbox: no sandbox is running here; refusals are kept only while it runs")
        return 0
    if not seen:
        print("agbox: nothing was refused")
        return 0
    for host, (count, last) in sorted(seen.items(), key=lambda item: -item[1][1]):
        when = datetime.datetime.fromtimestamp(last).strftime("%H:%M")
        # Written by the sandbox: control characters could redraw the terminal.
        print(f"  {approval.shown(host):40} {count}x, last at {when}")
    print("\nTo allow one: agbox allow DOMAIN")
    return 0
