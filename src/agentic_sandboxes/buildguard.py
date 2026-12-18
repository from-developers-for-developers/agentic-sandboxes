# SPDX-License-Identifier: GPL-3.0-or-later
"""What the sandbox image is built from must be what you approved.

The base image can come from a Dockerfile in the folder (`image: ./Dockerfile`)
or from a service of the folder's compose file (`image: service:app`). Both
are in the folder the agent writes, and both are built here on the host, with
the whole internet and the build context's files: an agent that changes them
could have the next build read a hidden file and send it anywhere. So the
build inputs are approved like the settings: the Dockerfile's text, and for a
compose service its `image` and `build` as compose resolves them, its
Dockerfile, and the compose project name (which also decides whose containers
`services:` reaches). A change asks you first; a Dockerfile is built from the
approved text. Build options that hand host secrets to a build (`ssh`,
`secrets`, `additional_contexts`) are refused.
"""

from __future__ import annotations

import difflib
import json
import sys
from pathlib import Path
from typing import Any

import yaml

from .config import Config, ConfigError, checked_source

APPROVED_NAME = "build.json"
REFUSED_BUILD_KEYS = ("ssh", "secrets", "additional_contexts")


def dockerfile_path(config: Config) -> Path | None:
    """The Dockerfile `image:` names, when it names one that exists."""
    image = config.image
    if not image or image.startswith("service:"):
        return None
    path = config.config_dir / Path(image).expanduser()
    if not path.is_file():
        return None
    # Not through a link in the folder: the agent could point it, and with it
    # the build context, at any folder of this machine.
    return checked_source(path, config.mounted, f"image: {image}")


def inputs(config: Config) -> dict[str, str]:
    """What the image is built from, by name, as text to show and compare."""
    from . import docker

    result: dict[str, str] = {}
    image = config.image or ""
    path = dockerfile_path(config)
    if path is not None:
        result[f"Dockerfile {path}"] = path.read_text(encoding="utf-8")
    if image.startswith("service:") or config.services:
        # The folder's own stack: its name decides whose containers
        # `services` reaches, and an image may come from it.
        project = docker.compose_config(config)
        result["compose project"] = str(project.get("name", ""))
        if image.startswith("service:"):
            service = image[len("service:") :].strip()
            spec = project.get("services", {}).get(service)
            if spec is not None:
                result.update(_service_inputs(service, spec))
    # An added project's stack decides whose containers its services are.
    stacks = {result["compose project"]: "this project"} if config.services else {}
    for added in config.projects:
        if added.services:
            stack = docker.compose_config(added.config)
            name = str(stack.get("name", ""))
            if name in stacks:
                # Folders of one name (two `api` folders) default to one
                # compose project: each would reach the other's containers.
                raise ConfigError(
                    f"added project `{added.name}`: its compose project is "
                    f"`{name}`, as {stacks[name]}'s is; give one a `name:` of "
                    "its own in its compose file"
                )
            stacks[name] = f"`{added.name}`"
            result[f"compose project {added.name}"] = name
    return result


def check(config: Config, store: Path, interactive: bool | None = None) -> None:
    """Return when the build inputs are the approved ones; show a change and
    ask; raise when it is refused."""
    from .approval import confirm, shown

    current = inputs(config)
    approved = load(store)
    if current == approved:
        return
    if approved is None:
        if not current:
            save(store, current)
            return
        print(
            "agbox: the sandbox image is built here, with the internet, from:",
            file=sys.stderr,
        )
        for name, text in current.items():
            sys.stderr.write(f"--- {name}\n")
            sys.stderr.writelines(f"  {shown(line)}\n" for line in text.splitlines())
    else:
        print(
            "agbox: what the sandbox image is built from changed since you "
            "approved it:",
            file=sys.stderr,
        )
        for name in sorted(set(current) | set(approved)):
            if current.get(name) != approved.get(name):
                sys.stderr.writelines(
                    f"{shown(line)}\n"
                    for line in difflib.unified_diff(
                        (approved.get(name) or "").splitlines(),
                        (current.get(name) or "").splitlines(),
                        f"{name} (approved)",
                        f"{name} (now)",
                        lineterm="",
                    )
                )
                sys.stderr.write("\n")
    confirm(interactive)
    save(store, current)


def approved_dockerfile(config: Config, store: Path) -> str:
    """The approved text of the Dockerfile `image:` names: what is built."""
    path = dockerfile_path(config)
    text = (load(store) or {}).get(f"Dockerfile {path}")
    if text is None:
        raise ConfigError(
            f"image: {config.image} is not approved yet; run `agbox` in a terminal "
            "or `agbox approve`"
        )
    return text


def approved_project(config: Config, store: Path, project: str | None = None) -> str:
    """The approved compose project name of the folder's stack, or of an
    added project's (by its name)."""
    key = f"compose project {project}" if project else "compose project"
    name = (load(store) or {}).get(key)
    if not name:
        raise ConfigError(
            "the compose project is not approved yet; run `agbox` in a terminal "
            "or `agbox approve`"
        )
    return name


def approved_service(store: Path, service: str) -> dict[str, Any] | None:
    """The approved `image` and `build` of a compose service, as compose
    resolved them; None when the service was not in the approved project."""
    text = (load(store) or {}).get(f"service {service}")
    if text is None:
        return None
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else None


def save(store: Path, values: dict[str, str]) -> None:
    store.mkdir(parents=True, exist_ok=True)
    (store / APPROVED_NAME).write_text(
        json.dumps(values, indent=1, sort_keys=True), encoding="utf-8"
    )


def load(store: Path) -> dict[str, str] | None:
    path = store / APPROVED_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def _service_inputs(service: str, spec: dict[str, Any]) -> dict[str, str]:
    build = spec.get("build")
    if isinstance(build, dict):
        refused = [key for key in REFUSED_BUILD_KEYS if build.get(key)]
        if refused:
            raise ConfigError(
                f"image: service:{service}: its build uses "
                f"{', '.join(refused)}, which hand secrets or files of this machine "
                "to a build the agent can change; agbox does not build it. Build "
                "the base image yourself and name it in `image:`"
            )
    shown = {"image": spec.get("image"), "build": build}
    result = {
        f"service {service}": yaml.safe_dump(
            shown, sort_keys=True, default_flow_style=False
        )
    }
    if isinstance(build, dict):
        if build.get("dockerfile_inline"):
            result[f"service {service} Dockerfile"] = str(build["dockerfile_inline"])
        else:
            context = Path(str(build.get("context", ".")))
            dockerfile = context / str(build.get("dockerfile") or "Dockerfile")
            if dockerfile.is_file():
                result[f"service {service} Dockerfile {dockerfile}"] = (
                    dockerfile.read_text(encoding="utf-8")
                )
    return result
