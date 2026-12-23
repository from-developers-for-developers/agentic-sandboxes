# SPDX-License-Identifier: GPL-3.0-or-later
"""The gateways of the networks a sandbox joins, as Docker records them."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import docker
from agentic_sandboxes.config import ConfigError


def inspected(*configs: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], 0, json.dumps(list(configs)), "")


def test_every_networks_gateway_and_a_default_when_none_is_recorded() -> None:
    answers = {
        "a": inspected({"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}),
        "b": inspected({"Subnet": "192.168.96.0/20"}),
        "c": inspected({"Subnet": "fd00:1::/64", "Gateway": "fd00:1::1"}),
    }

    def quiet(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        return answers[args[3]]

    with mock.patch.object(docker, "_quiet", side_effect=quiet):
        assert docker.network_gateways(["a", "b", "c"]) == [
            "172.30.0.1",
            "192.168.96.1",
            "fd00:1::1",
        ]


def test_a_network_that_cannot_be_inspected_stops_the_start() -> None:
    failed = subprocess.CompletedProcess([], 1, "", "no such network")
    with (
        mock.patch.object(docker, "_quiet", return_value=failed),
        pytest.raises(ConfigError, match="no such network"),
    ):
        docker.network_gateways(["gone"])


def test_a_service_that_mounts_the_folder_is_said_to_see_what_is_hidden() -> None:
    root = Path("/work/shop")
    containers = [
        {
            "Name": "/shop-app-1",
            "Mounts": [
                {"Type": "bind", "Source": "/work/shop", "Destination": "/app"},
                {"Type": "bind", "Source": "/work/conf", "Destination": "/conf"},
            ],
        }
    ]
    with (
        mock.patch.object(docker, "_network_containers", return_value=["c1"]),
        mock.patch.object(docker, "_inspect", return_value=containers),
    ):
        [warning] = docker.exposure_warnings(
            ["net"], "agbox-shop", root, [root / ".env", root]
        )
    assert warning == (
        "shop-app-1 can read what is hidden from the agent (.env, all of "
        "/work/shop) through its mount at /app"
    )
