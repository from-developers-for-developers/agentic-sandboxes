# SPDX-License-Identifier: GPL-3.0-or-later
"""The errors agbox reports to the user and stops on."""

from __future__ import annotations


class AgboxError(Exception):
    """A problem the user can fix; its message says how."""


class ConfigError(AgboxError):
    """Settings that cannot be used as they are."""
