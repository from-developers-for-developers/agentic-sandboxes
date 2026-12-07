# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import threading
from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import outbound
from tests.helpers import project


@pytest.fixture
def config(tmp_path: Path) -> cfg.Config:
    return cfg.load(project(tmp_path))


def published(config: cfg.Config) -> list[str]:
    return (outbound.publish(config) / "domains").read_text().splitlines()


def test_defaults_are_shipped(config: cfg.Config) -> None:
    lines = published(config)
    for domain in ("anthropic.com", "github.com", "packagist.org"):
        assert domain in lines


@pytest.mark.parametrize(
    ("text", "domain"),
    [
        ("https://API.Example.com:443/x?y", "api.example.com"),
        ("*.example.com", "example.com"),
        ("example.com.", "example.com"),
        ("example.com:22", "example.com"),
        ("https://example.com:8443/x", "example.com:8443"),
        ("example.com:08443", "example.com:8443"),
    ],
)
def test_normalize(text: str, domain: str) -> None:
    assert outbound.normalize(text) == domain


@pytest.mark.parametrize(
    "text", ["", "exa mple.com", "*", "-x.com", "x.com:0", "x.com:99999", "x.com:a"]
)
def test_normalize_refuses_what_is_not_a_domain(text: str) -> None:
    with pytest.raises(cfg.ConfigError):
        outbound.normalize(text)


def test_publishing_hosts_are_refused_until_allowed(config: cfg.Config) -> None:
    lines = published(config)
    for domain in ("upload.pypi.org", "test.pypi.org", "uploads.github.com"):
        assert f"-{domain}" in lines
    outbound.change(config, ["upload.pypi.org"], allow=True, global_=False)
    assert "upload.pypi.org" in published(config)
    assert "-upload.pypi.org" not in published(config)


def test_allow_deny_and_layers(config: cfg.Config) -> None:
    outbound.change(config, ["sentry.io"], allow=True, global_=True)
    outbound.change(config, ["laravel.com"], allow=True, global_=False)
    outbound.change(
        config, ["npmjs.org", "gist.github.com"], allow=False, global_=False
    )
    allowed, denied = outbound.effective(config)
    assert allowed["sentry.io"] == "global"
    assert allowed["laravel.com"] == "this folder"
    assert "npmjs.org" not in allowed
    assert denied["gist.github.com"] == "this folder"
    assert "-gist.github.com" in published(config)
    # Allowing again lifts the deny.
    outbound.change(config, ["npmjs.org"], allow=True, global_=False)
    assert "npmjs.org" in published(config)


def test_the_list_lives_outside_the_folder(config: cfg.Config) -> None:
    assert config.root not in outbound.publish(config).parents


def test_changes_at_the_same_time_keep_every_domain(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    names = [f"d{index}.example.com" for index in range(16)]
    threads = [
        threading.Thread(target=outbound.change, args=(config, [name], True, False))
        for name in names
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    allowed, _ = outbound.effective(config)
    assert set(names) <= set(allowed)


def test_reaches_follows_the_proxys_rules(config: cfg.Config) -> None:
    assert outbound.reaches(config, "bitbucket.org")
    assert outbound.reaches(config, "api.bitbucket.org")
    assert not outbound.reaches(config, "git.example.org")
    assert not outbound.reaches(config, "uploads.github.com")
    outbound.change(config, ["git.example.org"], allow=True, global_=False)
    assert outbound.reaches(config, "git.example.org")
    outbound.change(config, ["bitbucket.org"], allow=False, global_=False)
    assert not outbound.reaches(config, "bitbucket.org")
