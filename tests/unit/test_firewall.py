# SPDX-License-Identifier: GPL-3.0-or-later
"""The entrypoint's firewall rules, run with stand-ins for iptables, ip and
getent: what security.host_ports opens of this machine, and nothing else."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from agentic_sandboxes import generate

HOST = "192.168.65.254"  # host.docker.internal
GATEWAY = "172.18.0.1"  # the default route's
OWN = "172.18.0.5/16"

FAKES = {
    # Each call's arguments, one line.
    "iptables": '#!/bin/sh\necho "iptables $*" >> "$RULES"\n',
    "ip6tables": '#!/bin/sh\necho "ip6tables $*" >> "$RULES"\n',
    "getent": f'#!/bin/sh\n[ "$1" = ahostsv4 ] && echo "{HOST} STREAM x"\nexit 0\n',
    "ip": (
        "#!/bin/sh\n"
        'case "$*" in\n'
        f'  "-4 route") echo "default via {GATEWAY} dev eth0" ;;\n'
        f'  *"-4 addr show scope global"*|"-o addr show scope global")'
        f' echo "2: eth0 inet {OWN} brd x scope global eth0" ;;\n'
        "esac\n"
    ),
}


def _run(tmp_path: Path, ports: str, calls: str) -> subprocess.CompletedProcess[str]:
    """The entrypoint's functions, then `calls`, with AGBOX_HOST_PORTS=ports."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, text in FAKES.items():
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    script = generate.ENTRYPOINT_SH
    functions = script[: script.index('\nif [ "$(id -u)" = 0 ]; then')]
    (tmp_path / "rules").write_text("")
    return subprocess.run(
        ["sh", "-c", f"{functions}\n{calls}"],
        capture_output=True,
        text=True,
        env={
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "RULES": str(tmp_path / "rules"),
            "AGBOX_HOST_PORTS": ports,
            "AGBOX_GATEWAYS": "",
        },
    )


def _rules(tmp_path: Path, chain: str) -> list[str]:
    lines = (tmp_path / "rules").read_text().splitlines()
    return [line for line in lines if f" -A {chain} " in line]


def test_without_host_ports_this_machine_is_refused(tmp_path: Path) -> None:
    assert _run(tmp_path, "", "block_local; only_through_proxy").returncode == 0
    local = _rules(tmp_path, "AGBOX")
    assert f"iptables -A AGBOX -d {HOST} -j REJECT" in local
    assert f"iptables -A AGBOX -d {GATEWAY} -j REJECT" in local
    assert not [line for line in local if "--dport" in line]
    strict = _rules(tmp_path, "AGBOX_OUT")
    assert not [line for line in strict if HOST in line or "192.168.0.0" in line]
    assert strict[-1] == "iptables -A AGBOX_OUT -j REJECT"


def test_host_ports_open_those_tcp_ports_of_this_machine_alone(
    tmp_path: Path,
) -> None:
    assert (
        _run(tmp_path, "5432 6379", "block_local; only_through_proxy").returncode == 0
    )
    local = _rules(tmp_path, "AGBOX")
    for ip in (HOST, GATEWAY):
        opened = [
            f"iptables -A AGBOX -d {ip} -p tcp --dport {port} -j RETURN"
            for port in (5432, 6379)
        ]
        refused = f"iptables -A AGBOX -d {ip} -j REJECT"
        # Each port before the address is refused: the rest of it stays shut.
        assert [line for line in local if f"-d {ip} " in line] == [*opened, refused]
    # The local network stays refused, whole.
    assert "iptables -A AGBOX -d 192.168.0.0/16 -j REJECT" in local
    assert not [line for line in local if "--dport" in line and "/" in line]
    strict = _rules(tmp_path, "AGBOX_OUT")
    assert f"iptables -A AGBOX_OUT -d {HOST} -p tcp --dport 5432 -j RETURN" in strict
    assert strict[-1] == "iptables -A AGBOX_OUT -j REJECT"
    assert not [line for line in strict if "192.168.0.0" in line]
    assert not [line for line in strict if "udp" in line and "RETURN" in line]


@pytest.mark.parametrize(
    ("ports", "valid"),
    [
        ("", True),
        ("22 5432 65535", True),
        ("0", False),
        ("65536", False),
        ("5432x", False),
        ("-1", False),
        ("1-100", False),
        ("99999999999999999999", False),
    ],
)
def test_the_entrypoint_checks_host_ports_are_port_numbers(
    tmp_path: Path, ports: str, valid: bool
) -> None:
    result = _run(tmp_path, ports, "host_ports_valid")
    assert (result.returncode == 0) is valid
