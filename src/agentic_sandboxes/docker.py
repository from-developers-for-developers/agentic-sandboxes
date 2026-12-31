# SPDX-License-Identifier: GPL-3.0-or-later
"""Thin helpers around the docker CLI."""

from __future__ import annotations

import io
import ipaddress
import json
import os
import shutil
import subprocess
import tarfile
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from . import progress
from .config import Config, ConfigError, cache_dir, config_home

DEFAULT_IMAGE = "debian:bookworm-slim"
# The approved Dockerfile's name inside the build context agbox sends.
CONTEXT_DOCKERFILE = ".agbox-approved.Dockerfile"
# How many exposed paths a mount warning names before "+N more".
PATHS_SHOWN = 4
# Compose fetches a remote `include:` (git or OCI) on the host, with the
# folder's `.env` values in its address: agbox's own compose calls load
# local files only. Set in the process environment, which wins over `.env`.
COMPOSE_LOCAL_ONLY = {
    "COMPOSE_EXPERIMENTAL_GIT_REMOTE": "false",
    "COMPOSE_EXPERIMENTAL_OCI_REMOTE": "false",
}


def require_docker() -> None:
    if not shutil.which("docker"):
        raise ConfigError("docker is not installed or not on PATH")


def compose_env() -> dict[str, str]:
    """The environment for running `docker compose`: agbox's own, with remote
    compose resources turned off."""
    return {**os.environ, **COMPOSE_LOCAL_ONLY}


def _quiet(
    args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    progress.command(args)
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)


def image_id(name: str) -> str | None:
    result = _quiet(["docker", "image", "inspect", name, "--format", "{{.Id}}"])
    return result.stdout.strip() or None if result.returncode == 0 else None


def image_labels(name: str) -> dict[str, str] | None:
    """The image's labels, or None when there is no such image."""
    result = _quiet(
        ["docker", "image", "inspect", name, "--format", "{{json .Config.Labels}}"]
    )
    if result.returncode != 0:
        return None
    return json.loads(result.stdout or "null") or {}


def remove_replaced(old: str | None, name: str) -> None:
    """Remove the image `name` was before a rebuild, unless something still
    uses it or it has a name of its own: each upgrade would leave one."""
    if old is None or old == image_id(name):
        return
    tags = _quiet(["docker", "image", "inspect", old, "--format", "{{.RepoTags}}"])
    if tags.returncode == 0 and tags.stdout.strip() == "[]":
        _quiet(["docker", "image", "rm", old])  # refused while a container runs it


def memory_total() -> int | None:
    """The memory Docker's containers share (its VM's on macOS), in bytes;
    None when Docker doesn't say."""
    try:
        result = _quiet(["docker", "info", "--format", "{{.MemTotal}}"])
    except OSError:
        return None
    text = result.stdout.strip() if result.returncode == 0 else ""
    return int(text) if text.isdigit() and int(text) > 0 else None


@dataclass(frozen=True)
class Check:
    ok: bool
    text: str  # what was found, or what is wrong and how to fix it


# Below this, building images and running an agent beside your app struggles.
MEMORY_ADVISED = 4 * 2**30
CHECK_TIMEOUT = 20


def checks() -> list[Check]:
    """Whether Docker is ready for agbox: installed, running, with Compose v2
    and memory enough; each problem says how to fix it. Stops at the first
    problem the later checks need solved."""
    if not shutil.which("docker"):
        return [
            Check(
                False,
                "Docker is not installed: install Docker Desktop "
                "(https://docs.docker.com/get-docker/), or Docker Engine on Linux",
            )
        ]
    server = _checked(["docker", "info", "--format", "{{.ServerVersion}}"])
    if not server:
        return [
            Check(
                False,
                "Docker is not running: start Docker Desktop (or the Docker "
                "service), then run agbox again",
            )
        ]
    found = [Check(True, f"Docker {server} is running")]
    compose = _checked(["docker", "compose", "version", "--short"])
    if not compose or compose.lstrip("v").startswith("1."):
        found.append(
            Check(
                False,
                "Docker Compose v2 is missing (`docker compose`): update Docker "
                "Desktop, or install the docker-compose-plugin package",
            )
        )
    else:
        found.append(Check(True, f"Docker Compose {compose.lstrip('v')}"))
    memory = memory_total()
    if memory is not None and memory < MEMORY_ADVISED:
        found.append(
            Check(
                False,
                f"Docker has {memory / 2**30:.1f} GiB of memory; give it at least "
                "4 GiB (Docker Desktop: Settings › Resources)",
            )
        )
    elif memory is not None:
        found.append(Check(True, f"{memory / 2**30:.0f} GiB of memory for containers"))
    found += [Check(False, text) for text in desktop_warnings()]
    return found


# Docker Desktop's settings, newest first, as (file in your home folder, key
# of the folders its VM shares). macOS, then Linux.
DESKTOP_SETTINGS = (
    (
        "Library/Group Containers/group.com.docker/settings-store.json",
        "FilesharingDirectories",
    ),
    (
        "Library/Group Containers/group.com.docker/settings.json",
        "filesharingDirectories",
    ),
    (".docker/desktop/settings-store.json", "FilesharingDirectories"),
    (".docker/desktop/settings.json", "filesharingDirectories"),
)
SETTINGS_MAX_BYTES = 2**20
# Docker Desktop's VM kernel gets its security fixes with Docker Desktop's
# updates: one built longer ago than this misses some.
DESKTOP_MAX_AGE = timedelta(days=183)


def desktop_warnings(today: date | None = None) -> list[str]:
    """What weakens the VM Docker Desktop puts between a container and your
    machine: sharing your whole home folder with it, and a Docker Desktop
    old enough for its kernel to miss security fixes. Empty for any other
    engine, and whatever Docker or its settings don't say."""
    line = _checked(
        [
            "docker",
            "version",
            "--format",
            "{{.Server.Platform.Name}}|{{.Server.BuildTime}}",
        ]
    )
    if not line or not line.startswith("Docker Desktop"):
        return []
    # Not a tab: docker turns it into spaces.
    name, _, built = line.rpartition("|")
    found = []
    home = Path.home()
    wide = [
        folder
        for folder in _desktop_shares(home)
        if Path(folder) == home or Path(folder) in home.parents
    ]
    if wide:
        keep = [
            "your projects' folders",
            _tilde(cache_dir(), home),
            _tilde(config_home() / "outbound", home),
        ]
        found.append(
            f"{name} shares {', '.join(wide)} with its VM: a container that "
            "breaks out of agbox's sandbox could read and change your whole "
            "home folder (~/.ssh, ~/.aws, every project). Share only "
            f"{', '.join(keep[:-1])} and {keep[-1]} "
            "(Settings › Resources › File sharing)"
        )
    try:
        day = date.fromisoformat(built.strip()[:10])
    except ValueError:
        return found
    if (today or date.today()) - day > DESKTOP_MAX_AGE:
        found.append(
            f"{name} was built on {day.isoformat()}, more than 6 months ago: "
            "update it, since its VM's Linux kernel gets security fixes with it"
        )
    return found


def _desktop_shares(home: Path) -> list[str]:
    """The folders Docker Desktop's VM shares, from its settings; empty when
    they can't be read."""
    for name, key in DESKTOP_SETTINGS:
        path = home / name
        try:
            with path.open("rb") as stream:
                data = json.loads(stream.read(SETTINGS_MAX_BYTES + 1))
        # RecursionError: nesting too deep for the parser; a warning never
        # stops a start.
        except (OSError, ValueError, RecursionError):
            continue
        shares = data.get(key) if isinstance(data, dict) else None
        if isinstance(shares, list):
            return [s for s in shares if isinstance(s, str) and s.startswith("/")]
    return []


def _tilde(path: Path, home: Path) -> str:
    return f"~/{path.relative_to(home)}" if home in path.parents else str(path)


def _checked(args: list[str]) -> str | None:
    """The command's first output line, or None when it fails or hangs."""
    progress.command(args)
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=CHECK_TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = result.stdout.strip().splitlines()
    return lines[0].strip() if result.returncode == 0 and lines else None


def image_exists(name: str) -> bool:
    return _quiet(["docker", "image", "inspect", name]).returncode == 0


def running_containers(project: str, service: str) -> list[tuple[str, str]]:
    """(id, name) of the running containers of a compose service, newest first."""
    result = _quiet(
        [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            "--format",
            "{{.ID}}\t{{.Names}}",
        ]
    )
    if result.returncode != 0:
        return []
    return [
        tuple(line.split("\t", 1))
        for line in result.stdout.splitlines()
        if "\t" in line
    ]


def network_exists(name: str) -> bool:
    return _quiet(["docker", "network", "inspect", name]).returncode == 0


def resolve_base(config: Config, build: bool) -> str:
    """The image to build the sandbox on. With build=True, build it first when
    it comes from a Dockerfile or a compose service and is not there yet."""
    image = config.image
    if not image:
        return DEFAULT_IMAGE
    if image.startswith("service:"):
        return _service_image(config, image[len("service:") :].strip(), build)
    from .buildguard import approved_dockerfile, dockerfile_path

    path = dockerfile_path(config)
    if path is not None:
        tag = f"agbox/{config.image_prefix}-base:latest"
        if build:
            from .approval import store

            text = approved_dockerfile(config, store(config))
            _build_dockerfile(config, tag, path, text)
        return tag
    path = config.config_dir / Path(image).expanduser()
    if "/" in image and image.startswith((".", "~")):
        raise ConfigError(f"image: no Dockerfile at {path}")
    return image


def compose_config(config: Config) -> dict[str, Any]:
    """The folder's compose project as `docker compose config` resolves it,
    with its own variables (its .env), here on the host."""
    result = _quiet(
        ["docker", "compose", "config", "--format", "json"],
        cwd=config.root,
        env=compose_env(),
    )
    if result.returncode != 0:
        raise ConfigError(
            f"`docker compose config` in {config.root} failed:\n{result.stderr.strip()}"
        )
    data = json.loads(result.stdout)
    return data if isinstance(data, dict) else {}


def _service_image(config: Config, service: str, build: bool) -> str:
    # From what was approved (buildguard.check ran before), not from the
    # folder's compose files and .env, which the agent may have changed since.
    from .approval import store
    from .buildguard import approved_project, approved_service

    spec = approved_service(store(config), service)
    if spec is None:
        raise ConfigError(
            f"image: no service `{service}` in this folder's compose file"
        )
    project = approved_project(config, store(config))
    name = str(spec.get("image") or f"{project}-{service}")
    if not image_exists(name):
        if not spec.get("build"):
            raise ConfigError(
                f"image: `{name}` (service {service}) is not pulled; run `docker "
                f"compose pull {service}`"
            )
        if not build:
            return name
        _build_service(config, project, service, spec)
    return name


def _build_service(
    config: Config, project: str, service: str, spec: dict[str, Any]
) -> None:
    """Build the approved spec alone: compose reads no file of the folder but
    the build's own context and Dockerfile."""
    state = config.state_dir
    state.mkdir(parents=True, exist_ok=True)
    empty = state / "empty"
    empty.write_text("", encoding="utf-8")
    compose = state / "base-service.json"
    compose.write_text(
        json.dumps(
            {"services": {service: {k: v for k, v in spec.items() if v is not None}}},
            indent=1,
        ),
        encoding="utf-8",
    )
    _run(
        [
            "docker",
            "compose",
            "--project-name",
            project,
            "--project-directory",
            str(state),
            "--env-file",
            str(empty),
            "-f",
            str(compose),
            "build",
            service,
        ],
        env=compose_env(),
    )


def network_gateways(networks: Iterable[str]) -> list[str]:
    """The gateway address of each network: on Docker Desktop a way to the
    host's published ports, on Linux the host itself. A subnet without a
    recorded gateway gets Docker's default, its first address."""
    gateways: set[str] = set()
    for network in networks:
        result = _quiet(
            [
                "docker",
                "network",
                "inspect",
                network,
                "--format",
                "{{json .IPAM.Config}}",
            ]
        )
        if result.returncode != 0:
            raise ConfigError(
                f"could not inspect network {network}: {result.stderr.strip()}"
            )
        for entry in json.loads(result.stdout or "null") or []:
            gateway = entry.get("Gateway")
            subnet = entry.get("Subnet")
            if gateway:
                gateways.add(str(ipaddress.ip_address(gateway)))
            elif subnet:
                net = ipaddress.ip_network(subnet, strict=False)
                gateways.add(str(net.network_address + 1))
    return sorted(gateways)


def services_network(config: Config) -> str:
    return f"agbox-{config.folder_id}-services"


def connect_services(config: Config, own_project: str) -> str | None:
    """Put exactly the listed services on the sandbox's private network: the
    folder's compose stack's under their service names, an added project's
    under the names it gives them. Returns its name."""
    if not config.service_names:
        return None
    network = services_network(config)
    if not network_exists(network):
        result = _quiet(["docker", "network", "create", "--label", "agbox=1", network])
        if result.returncode != 0:
            raise ConfigError(
                f"services: could not create network {network}: {result.stderr.strip()}"
            )
    from .approval import store
    from .buildguard import approved_project

    # By the approved project name, not `docker compose ps` in the folder,
    # whose .env could name another project's containers.
    approved = store(config)
    wanted = set()
    for name, (project, service) in config.service_names.items():
        stack = approved_project(config, approved, project)
        ids = [container for container, _ in running_containers(stack, service)]
        if not ids:
            whose = f"{project}'s " if project else ""
            raise ConfigError(
                f"services: {whose}`{service}` is not running; start "
                f"{'its' if project else 'your'} stack first"
            )
        for container in ids:
            wanted.add(container[:12])
            _connect(network, container, name)
    # Whatever is no longer listed leaves the network (the sandbox's own stay).
    for container in _network_containers(network):
        info = _inspect([container])
        project = (
            (info[0].get("Config", {}).get("Labels") or {}).get(
                "com.docker.compose.project"
            )
            if info
            else None
        )
        if container[:12] not in wanted and project != own_project:
            _quiet(["docker", "network", "disconnect", network, container])
    return network


def _connect(network: str, container: str, name: str) -> None:
    """`container` on `network`, reached by `name` alone: one connected
    before under another name (the settings renamed it) is connected anew."""
    args = ["docker", "network", "connect", "--alias", name, network, container]
    result = _quiet(args)
    if result.returncode != 0 and "already exists" in result.stderr:
        if name in _aliases(network, container):
            return
        _quiet(["docker", "network", "disconnect", network, container])
        result = _quiet(args)
    if result.returncode != 0:
        raise ConfigError(
            f"services: could not connect `{name}`: {result.stderr.strip()}"
        )


def _aliases(network: str, container: str) -> list[str]:
    info = _inspect([container])
    networks = (
        (info[0].get("NetworkSettings", {}).get("Networks") or {}) if info else {}
    )
    return list((networks.get(network) or {}).get("Aliases") or [])


def exposure_warnings(
    networks: Iterable[str], own_project: str, root: Path, covered: Iterable[Path]
) -> list[str]:
    """Containers the sandbox can reach that see files hidden from the agent.
    `covered` may hold the folders the sandbox clones: a container that
    mounts one sees it as it is on this machine, hidden files included."""
    covered = list(covered)
    if not covered:
        return []
    ids = sorted({c for network in networks for c in _network_containers(network)})
    warnings = []
    for info in _inspect(ids):
        labels = info.get("Config", {}).get("Labels") or {}
        if labels.get("com.docker.compose.project") == own_project:
            continue
        name = info.get("Name", "").lstrip("/")
        seen: dict[str, list[str]] = {}
        for mount in info.get("Mounts") or []:
            if mount.get("Type") != "bind":
                continue
            source = Path(_host_path(mount.get("Source", "")))
            for path in covered:
                if path == source or source in path.parents:
                    rel = (
                        path.relative_to(root).as_posix()
                        if root in path.parents
                        else f"all of {path}"
                        if path == root
                        else str(path)
                    )
                    seen.setdefault(mount.get("Destination", "?"), []).append(rel)
        for destination, paths in seen.items():
            shown = ", ".join(paths[:PATHS_SHOWN]) + (
                f" (+{len(paths) - PATHS_SHOWN} more)"
                if len(paths) > PATHS_SHOWN
                else ""
            )
            warnings.append(
                f"{name} can read what is hidden from the agent ({shown}) through its "
                f"mount at {destination}"
            )
    return warnings


def _host_path(source: str) -> str:
    # Docker Desktop reports some host paths under /host_mnt.
    return source[len("/host_mnt") :] if source.startswith("/host_mnt/") else source


def remove(kind: str, names: Iterable[str]) -> list[str]:
    """`docker <kind> rm` each one there; what could not be removed, with
    Docker's reason. kind: container, image, volume or network."""
    failed = []
    for name in names:
        if kind == "network":
            for container in _network_containers(name):
                _quiet(["docker", "network", "disconnect", "-f", name, container])
        args = ["docker", kind, "rm", *(["-f"] if kind == "container" else []), name]
        result = _quiet(args)
        if result.returncode != 0 and "no such" not in result.stderr.lower():
            failed.append(f"{name}: {result.stderr.strip()}")
    return failed


def _network_containers(network: str) -> list[str]:
    result = _quiet(
        ["docker", "network", "inspect", network, "--format", "{{json .Containers}}"]
    )
    if result.returncode != 0:
        return []
    return list((json.loads(result.stdout or "null") or {}).keys())


def _inspect(ids: list[str]) -> list[dict]:
    if not ids:
        return []
    result = _quiet(["docker", "inspect", *ids])
    return json.loads(result.stdout) if result.returncode == 0 and result.stdout else []


def _build_dockerfile(config: Config, tag: str, path: Path, text: str) -> None:
    """Build `text` (the approved Dockerfile) with the files of `path`'s folder
    as the context, less every hidden or replaced path: a build has the
    internet, so it must not get what the agent may not see."""
    from . import hidden
    from .config import replacements

    # Every mounted folder's: the Dockerfile may be an added project's.
    excluded: set[Path] = set()
    for folder in config.folders:
        files, dirs = hidden.resolve(folder.root, folder.hidden)
        excluded |= {*files, *dirs, *replacements(folder)}
    context = path.parent
    config.state_dir.mkdir(parents=True, exist_ok=True)
    archive = config.state_dir / "context.tar"
    try:
        # GNU, not the default PAX: buildx takes stdin for a Dockerfile when
        # the archive starts with a PAX header (as it does for any file).
        with tarfile.open(archive, "w", format=tarfile.GNU_FORMAT) as tar:
            for dirpath, dirnames, filenames in os.walk(context):
                base = Path(dirpath)
                dirnames[:] = [d for d in dirnames if base / d not in excluded]
                for name in sorted([*dirnames, *filenames]):
                    entry = base / name
                    arcname = entry.relative_to(context).as_posix()
                    # A file of the folder named like the approved one would
                    # stand in for it.
                    if entry not in excluded and arcname != CONTEXT_DOCKERFILE:
                        tar.add(entry, arcname=arcname, recursive=False)
            data = text.encode("utf-8")
            info = tarfile.TarInfo(CONTEXT_DOCKERFILE)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        build = ["docker", "build", "-t", tag, "-f", CONTEXT_DOCKERFILE, "-"]
        progress.command(build)
        with archive.open("rb") as stream:
            code = subprocess.run(build, stdin=stream).returncode
    except OSError as error:
        raise ConfigError(f"image: could not build {path}: {error}") from None
    finally:
        archive.unlink(missing_ok=True)
    if code != 0:
        raise ConfigError(f"image: building {path} failed; see the output above")


def build_context(tag: str, context: Path) -> bool:
    """`docker build` of `context`, a folder agbox wrote itself, as `tag`;
    whether it worked (Docker's output shown)."""
    args = ["docker", "build", "-t", tag, str(context)]
    progress.command(args)
    return subprocess.run(args).returncode == 0


def _run(
    args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None
) -> None:
    progress.command(args)
    if subprocess.run(args, cwd=cwd, env=env).returncode != 0:
        raise ConfigError(f"`{' '.join(args)}` failed")


# The capabilities the workspace helper starts with: root hands a new volume
# to the agent's user (CHOWN) and becomes that user (SETUID, SETGID).
HELPER_CAPABILITIES = ("CHOWN", "SETUID", "SETGID")


def helper_command(
    image: str,
    volume: str,
    target: str,
    mounts: list[tuple[str, str, bool]],
    script: str,
    action: str,
) -> list[str]:
    """`docker run` for the workspace helper (assets/workspace.sh): the
    sandbox's image with no network, every capability dropped but what
    handing over the volume takes, no new privileges, the volume at `target`
    and `mounts` (source, target, read-only)."""
    paths = [volume, target, *(p for m in mounts for p in m[:2])]
    odd = [p for p in paths if "," in p or "\n" in p]
    if odd:
        raise ConfigError(
            f"{odd[0]}: the sandbox's clone needs paths without commas or "
            "line breaks (Docker's --mount can't take them)"
        )
    args = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        *(a for c in HELPER_CAPABILITIES for a in ("--cap-add", c)),
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "256",
        "--user",
        "0:0",
        "--entrypoint",
        "/bin/sh",
        "-e",
        f"AGBOX_WORKSPACE={target}",
        "-e",
        f"AGBOX_UID={os.getuid()}",
        "-e",
        f"AGBOX_GID={os.getgid()}",
        "--mount",
        f"type=volume,source={volume},target={target}",
    ]
    for source, inside, read_only in mounts:
        args += [
            "--mount",
            f"type=bind,source={source},target={inside}"
            + (",readonly" if read_only else ""),
        ]
    return [*args, image, script, action]


# A fetch the sandbox asked for, while the session runs: never longer, so the
# session's own fetch at its end isn't kept waiting for the lock.
QUIET_HELPER_TIMEOUT = 600


def run_helper(args: list[str], quiet: bool = False) -> tuple[int, str]:
    """Run the workspace helper: (exit code, its output). Its output goes to
    the terminal, or, quiet, is returned instead."""
    progress.command(args)
    if not quiet:
        return subprocess.run(args).returncode, ""
    try:
        result = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=QUIET_HELPER_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return 124, f"the helper took over {QUIET_HELPER_TIMEOUT}s"
    return result.returncode, (result.stdout + result.stderr).strip()


# A checksum of the names, sizes and times of what is in some folders.
_LOOK = 'for d; do find "$d" -exec stat -c "%n %s %y %z" {} +; done 2>/dev/null | cksum'
_LOOK_BYTES = 200  # more than cksum ever says


def look_in(container: str, folders: list[str]) -> str | None:
    """What these folders look like in a running container, to compare with
    another answer and nothing else (the agent could make it anything); None
    when it can't be asked. No more is read of it than an answer takes."""
    args = ["docker", "exec", "-u", "agent", container, "sh", "-c", _LOOK, "sh"]
    progress.command([*args, *folders])
    with subprocess.Popen(
        [*args, *folders],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as asked:
        late = threading.Timer(30, asked.kill)
        late.start()
        try:
            assert asked.stdout is not None
            found = asked.stdout.read(_LOOK_BYTES + 1)
            if len(found) > _LOOK_BYTES:
                asked.kill()
            code = asked.wait()
        finally:
            late.cancel()
    return found.decode("utf-8", "replace") if code == 0 else None


def give_login(container: str, login: str) -> bool:
    """Hand the proxy of a running container the agent's renewed login, on
    stdin and as the proxy's user, whose folder no one else there may enter."""
    args = ["docker", "exec", "-i", "-u", "agbox-proxy", "-w", "/", container]
    args += ["python3", "/usr/local/bin/agbox-proxy", "credential"]
    progress.command(args)
    try:
        return (
            subprocess.run(
                args, input=login, text=True, capture_output=True, timeout=30
            ).returncode
            == 0
        )
    except subprocess.TimeoutExpired:
        return False


def volume_exists(name: str) -> bool:
    return _quiet(["docker", "volume", "inspect", name]).returncode == 0


def volumes_starting(prefix: str) -> list[str] | None:
    """The volumes whose names start with `prefix`; None when Docker can't
    list them."""
    result = _quiet(["docker", "volume", "ls", "--quiet", "--filter", f"name={prefix}"])
    if result.returncode != 0:
        return None
    # The filter matches anywhere in the name: keep those that start so.
    return [n for n in result.stdout.split() if n.startswith(prefix)]
