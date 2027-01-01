# SPDX-License-Identifier: GPL-3.0-or-later
"""The sandbox's boundary with an added project, as Docker enforces it: the
clones and the mounts over them compose would make, the workspace helper in
its container, the session's request socket and the services of two stacks. Run with
`scripts/test-docker`."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import (
    approval,
    buildguard,
    docker,
    generate,
    sandbox_fetch,
    sandbox_project_setup,
    sessionrequests,
    workspace,
)
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.rules import RULES_NAME
from tests.docker.conftest import docker as run_docker
from tests.helpers import edit_config, project, touch

CLAUDE = AGENTS["claude"]
USER = f"{os.getuid()}:{os.getgid()}"
AGENT = {
    "GIT_AUTHOR_NAME": "Agent",
    "GIT_AUTHOR_EMAIL": "agent@example.invalid",
    "GIT_COMMITTER_NAME": "Agent",
    "GIT_COMMITTER_EMAIL": "agent@example.invalid",
}


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **AGENT},
    ).stdout.strip()


def repository(folder: Path) -> Path:
    folder.mkdir(parents=True)
    git(folder, "init", "-q", "-b", "main")
    touch(folder, "README", "readme\n")
    git(folder, "add", ".")
    git(folder, "commit", "-qm", "first")
    return folder.resolve()


def shop_with_billing(tmp_path: Path, entry: str = "path: ../billing") -> cfg.Config:
    root = project(tmp_path, "shop")
    edit_config(root, "  projects: []\n", f"  projects:\n    - {entry}\n")
    return cfg.load(root)


def run_mounts(volumes: list[dict], named: dict[str, dict]) -> list[str]:
    """`docker run` options for the clones, binds and tmpfs mounts of a
    compose service, in order: as the sandbox gets them (`named`: the compose
    file's volumes; the agent's home left out)."""
    args: list[str] = []
    for volume in volumes:
        if volume["type"] == "volume" and named[volume["source"]].get("external"):
            args += [
                "--mount",
                f"type=volume,source={named[volume['source']]['name']},"
                f"target={volume['target']}",
            ]
        elif volume["type"] == "bind":
            args += [
                "--mount",
                f"type=bind,source={volume['source']},target={volume['target']}"
                + (",readonly" if volume.get("read_only") else ""),
            ]
        elif volume["type"] == "tmpfs":
            args += ["--tmpfs", f"{volume['target']}:mode=1777"]
    return args


CHECKS = r"""
failed=0
no() { echo "FAILED: $*"; failed=1; }
writable() { ( : >>"$1" ) 2>/dev/null; }
for path in "$@"; do
  case "$path" in
    write:*) p=${path#write:}; writable "$p" || no "can't write $p" ;;
    readonly:*) p=${path#readonly:}; ! writable "$p" || no "$p is writable" ;;
    empty:*) p=${path#empty:}; [ ! -s "$p" ] || no "$p is not empty" ;;
    emptydir:*) p=${path#emptydir:}; [ -z "$(ls -A "$p")" ] || no "$p has files" ;;
    make:*) p=${path#make:}; echo agent >"$p" || no "can't make $p" ;;
  esac
done
exit $failed
"""


@pytest.fixture
def helper_image(image: str) -> Iterator[None]:
    """The workspace helper runs in the test image, not an agent's."""
    with mock.patch.object(generate, "image_name", return_value=image):
        yield


def test_an_added_project_s_clone_hides_inside_docker(
    tmp_path: Path, image: str, helper_image: None, cleanup: list[list[str]]
) -> None:
    billing = repository(tmp_path / "billing")
    (billing / cfg.CONFIG_NAME).write_text(
        "agent:\n  use: [claude]\nsecurity:\n  hidden: [certs/]\n"
    )
    touch(billing, ".env", "PASSWORD=billing\n")
    touch(billing, "certs/key.pem", "KEY\n")
    touch(billing, RULES_NAME, "rules\n")
    touch(billing, "src/app.py", "print(1)\n")
    git(billing, "add", ".")
    git(billing, "commit", "-qm", "secrets")
    root = project(tmp_path, "shop")
    edit_config(root, "  projects: []\n", "  projects:\n    - path: ../billing\n")
    touch(root, ".env", "PASSWORD=shop\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    config = cfg.load(root)
    for clone in workspace.clones(config):
        cleanup.append(["volume", "rm", "-f", clone.volume])
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=text, networks=[], git_identity={}
    )
    workspace_cli.fill(config, CLAUDE)
    document = yaml.safe_load(path.read_text())
    service = document["services"]["claude"]

    checks = [
        f"write:{billing / 'src' / 'app.py'}",
        f"make:{billing / 'src' / 'agent.py'}",
        f"empty:{billing / '.env'}",
        f"readonly:{billing / '.env'}",
        f"emptydir:{billing / 'certs'}",
        f"readonly:{billing / RULES_NAME}",
        f"empty:{root / '.env'}",
        f"make:{root / 'agent.txt'}",
    ]
    output = run_docker(
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        USER,
        *run_mounts(service["volumes"], document["volumes"]),
        image,
        "sh",
        "-c",
        CHECKS,
        "checks",
        *checks,
        check=False,
    )
    assert "FAILED" not in output, output
    # What the sandbox wrote stayed in the clones: nothing reached the folders.
    assert (billing / ".env").read_text() == "PASSWORD=billing\n"
    assert (billing / "certs" / "key.pem").read_text() == "KEY\n"
    assert not (billing / "src" / "agent.py").exists()
    assert not (root / "agent.txt").exists()


def test_each_project_s_clone_in_the_helper_container(
    tmp_path: Path, image: str, helper_image: None, cleanup: list[list[str]]
) -> None:
    billing = repository(tmp_path / "billing")
    touch(billing, ".env", "PASSWORD=billing\n")  # untracked, but hidden: stays out
    root = project(tmp_path, "shop")
    edit_config(root, "  projects: []\n", "  projects:\n    - path: ../billing\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    config = cfg.load(root)
    clones = workspace.clones(config)
    for clone in clones:
        cleanup.append(["volume", "rm", "-f", clone.volume])

    workspace_cli.fill(config, CLAUDE)

    # The agent commits in each clone, as its own user, in its own volume.
    for clone in clones:
        run_docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            USER,
            "-e",
            "HOME=/tmp",
            *(a for k, v in AGENT.items() for a in ("-e", f"{k}={v}")),
            "--mount",
            f"type=volume,source={clone.volume},target={clone.root}",
            "-w",
            str(clone.root),
            "--entrypoint",
            "sh",
            image,
            "-c",
            "test ! -e .env && test -x .git/hooks/post-commit "
            "&& git switch -q -c feature/x && echo agent >work.txt "
            "&& git add work.txt && git commit -qm work",
        )

    lines: list[str] = []
    assert workspace_cli.fetch(config, prune=False, say=lines.append) == 0, lines
    namespace = clones[1].namespace
    assert git(root, "show", "agbox/feature/x:work.txt") == "agent"
    assert git(billing, "show", f"{namespace}/feature/x:work.txt") == "agent"
    assert git(billing, "for-each-ref", "refs/remotes/agbox/") == ""
    assert git(billing, "status", "--porcelain") == "?? .env"


def test_your_uncommitted_work_in_the_helper_container(
    tmp_path: Path,
    image: str,
    helper_image: None,
    cleanup: list[list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = project(tmp_path, "shop")
    touch(root, "README.md", "readme\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    touch(root, "README.md", "changed\n")
    touch(root, "notes/todo.txt", "staged\n")
    touch(root, "Secrets/key.json", "KEY\n")  # hidden: secrets/, any case
    touch(root, ".ENV", "PASSWORD=shop\n")  # hidden: .env, any case
    git(root, "add", "notes/todo.txt", "Secrets/key.json", ".ENV")
    touch(root, "stray.txt", "untracked: never brought in\n")
    config = cfg.load(root)
    volume = workspace.volume_name(config)
    cleanup.append(["volume", "rm", "-f", volume])

    def in_clone(script: str) -> str:
        return run_docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            USER,
            "-e",
            "HOME=/tmp",
            "--mount",
            f"type=volume,source={volume},target={root}",
            "-w",
            str(root),
            "--entrypoint",
            "sh",
            image,
            "-c",
            script,
        )

    workspace_cli.fill(config, CLAUDE)
    assert "main: your uncommitted changes brought in" in capsys.readouterr().err
    in_clone(
        'test "$(cat README.md)" = changed && test -f notes/todo.txt '
        "&& test ! -e Secrets && test ! -e .ENV && test ! -e stray.txt"
    )
    # Your newer work replaces it while the agent changed nothing...
    touch(root, "README.md", "changed again\n")
    workspace_cli.fill(config, CLAUDE)
    in_clone('test "$(cat README.md)" = "changed again"')
    # ...and stays out once it has.
    in_clone("echo agent >>notes/todo.txt")
    touch(root, "README.md", "a third time\n")
    capsys.readouterr()
    workspace_cli.fill(config, CLAUDE)
    assert "the agent has its own changes on main" in capsys.readouterr().err
    in_clone(
        'test "$(cat README.md)" = "changed again" && grep -q agent notes/todo.txt'
    )


def test_the_shared_folder_crosses_live_through_the_helper_container(
    tmp_path: Path, image: str, helper_image: None, cleanup: list[list[str]]
) -> None:
    root = project(tmp_path, "shop")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    (root / cfg.OVERRIDE_NAME).write_text("sandbox:\n  shared: live\n")
    config = cfg.load(root)
    volume = workspace.volume_name(config)
    here = root / cfg.SHARED
    touch(root, f"{cfg.SHARED}/mine.txt", "mine\n")
    touch(root, f"{cfg.SHARED}/.env", "PASSWORD=shop\n")
    workspace_cli.fill(config, CLAUDE)

    # A session's container, with an agent's user as the sandbox has.
    container = run_docker(
        "run",
        "--detach",
        "--init",
        "--network",
        "none",
        "--mount",
        f"type=volume,source={volume},target={root}",
        "-w",
        str(here),
        "--entrypoint",
        "sh",
        image,
        "-c",
        f"useradd -o -u {os.getuid()} agent && sleep 600",
    ).strip()
    cleanup.append(["rm", "-f", container])
    cleanup.append(["volume", "rm", "-f", volume])

    def agent(script: str) -> None:
        run_docker("exec", "--user", USER, container, "sh", "-ec", script)

    agent('test "$(cat mine.txt)" = mine && test ! -e .env')
    before = docker.look_in(container, [str(here)])
    assert before is not None and before == docker.look_in(container, [str(here)])
    agent(
        "echo made >made.sh && chmod +x made.sh && ln -s /etc/passwd link "
        "&& echo x >.dotted && mkdir .git && echo x >.git/config "
        "&& echo home >pyvenv.cfg"
    )
    assert docker.look_in(container, [str(here)]) != before
    for _ in range(2):
        workspace_cli.exchange_for_session(config, CLAUDE)
    assert sorted(p.name for p in here.iterdir()) == [
        ".env",
        "made.sh",
        "mine.txt",
        "pyvenv.cfg",
    ]
    assert not (here / "made.sh").stat().st_mode & 0o111
    agent("test ! -e .env && truncate -s 2G sparse")
    with pytest.raises(AgboxError, match="too much to cross by itself"):
        workspace_cli.exchange_for_session(config, CLAUDE)
    assert not (here / "sparse").exists()

    # A tool's folder in the clone, a link into the shared one: what it makes
    # and changes comes here, what it deletes stays here.
    agent(
        f"rm sparse && mkdir -p tool && ln -s {cfg.SHARED}/tool {root}/.tool "
        f"&& cd {root}/.tool && echo one >state.1 && echo 1 >log"
    )
    workspace_cli.exchange_for_session(config, CLAUDE)
    assert (here / "tool" / "state.1").read_text() == "one\n"
    agent(f"cd {root}/.tool && rm state.1 && echo two >state.2 && echo 2 >>log")
    for _ in range(2):
        workspace_cli.exchange_for_session(config, CLAUDE)
    agent("test ! -e tool/state.1")
    assert sorted(p.name for p in (here / "tool").iterdir()) == [
        "log",
        "state.1",
        "state.2",
    ]
    assert (here / "tool" / "log").read_text() == "1\n2\n"


RELAY = """
set -eu
# As the entrypoint does it (start_requests_relay), then the agent's user asks.
upstream_dir=$(dirname "$1")
chown root:root "$upstream_dir"
chmod 700 "$upstream_dir"
setpriv --inh-caps=-all --bounding-set=-all,+dac_override \\
  -- python3 -I /opt/fetch.py --relay "$1" "$2" </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do [ -S "$2" ] && break; sleep 0.1; done
# The agent's user can't reach the socket from your machine itself...
if setpriv --reuid="$3" --regid="$4" --clear-groups -- test -r "$upstream_dir"/.; then
  echo "FAILED: the agent's user can enter $upstream_dir"
fi
# ...only through the relay.
exec setpriv --reuid="$3" --regid="$4" --clear-groups -- python3 -I /opt/fetch.py
"""


SESSION_LOG = """
set -eu
# As the entrypoint does it (lock_credentials, take_mcp_log or
# take_egress_log, start_proxy).
closed=$(dirname "$1")
chown root:root "$closed"
chmod 700 "$closed"
log=$(mktemp "$1/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
chown "$2:$3" "$log"
# The proxy's user, which owns neither the folder nor the file, writes...
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \\
  --bounding-set=-all -- python3 -I -c 'import os; os.write(3, b"{}\\n")' 3>>"$log"
# ...and the agent's user, which has the file's own ids, can't get to it.
if setpriv --reuid="$2" --regid="$3" --clear-groups --inh-caps=-all \\
  --bounding-set=-all -- sh -c 'cat "$1" || ls "$2" || : >>"$1"' sh "$log" "$1" \\
  2>/dev/null; then
  echo "FAILED: the agent's user reaches the log"
fi
"""


@pytest.mark.parametrize(
    "target", [generate.MCP_LOG_TARGET, generate.EGRESS_LOG_TARGET]
)
def test_a_log_is_written_by_the_proxy_out_of_the_agents_reach(
    image: str, target: str
) -> None:
    # Under /tmp, which Docker Desktop shares.
    folder = Path(tempfile.mkdtemp(prefix="agboxtest-", dir="/tmp"))
    try:
        output = run_docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            *(
                a
                for c in ("SETUID", "SETGID", "SETPCAP", "CHOWN", "DAC_OVERRIDE")
                for a in ("--cap-add", c)
            ),
            "--mount",
            f"type=bind,source={folder},target={target}",
            "--entrypoint",
            "sh",
            image,
            "-c",
            SESSION_LOG,
            "log",
            target,
            str(os.getuid()),
            str(os.getgid()),
        )
        assert "FAILED" not in output, output
        [log] = folder.iterdir()
        assert log.read_text() == "{}\n"  # yours to read here
        assert log.stat().st_mode & 0o777 == 0o600
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def test_the_session_socket_reaches_the_agent_s_user(image: str) -> None:
    # Short, as a socket path must be; under /tmp, which Docker Desktop shares.
    folder = Path(tempfile.mkdtemp(prefix="agboxtest-", dir="/tmp"))
    try:
        # Beside the socket, not from this checkout: Docker Desktop may not
        # share it, or may still see a file git has since replaced.
        script = folder / "fetch.py"
        shutil.copyfile(sandbox_fetch.__file__, script)
        server = sessionrequests.Server(
            folder / "requests" / "s.sock",
            lambda: ["fetched feature/x"],
            min_interval=0,
        )
        server.start()
        try:
            output = run_docker(
                "run",
                "--rm",
                "--network",
                "none",
                # Root with the sandbox's capabilities for this, as at a start.
                "--cap-drop",
                "ALL",
                *(
                    a
                    for c in ("SETUID", "SETGID", "SETPCAP", "CHOWN", "DAC_OVERRIDE")
                    for a in ("--cap-add", c)
                ),
                "--volume",
                f"{server.path}:{sessionrequests.TARGET}",
                "--mount",
                f"type=bind,source={script},target=/opt/fetch.py,readonly",
                "--entrypoint",
                "sh",
                image,
                "-c",
                RELAY,
                "relay",
                sessionrequests.TARGET,
                sandbox_fetch.SOCKET,
                str(os.getuid()),
                str(os.getgid()),
            )
        finally:
            server.stop()
        assert "FAILED" not in output, output
        assert "fetched feature/x" in output, output
    finally:
        shutil.rmtree(folder, ignore_errors=True)


COMPOSE = """services:
  db:
    image: {image}
    command:
      - sh
      - -c
      - echo {who} >/tmp/who && cd /tmp && exec python3 -m http.server 8000
"""


def test_two_stacks_services_answer_by_their_names(
    tmp_path: Path, image: str, unique: str, cleanup: list[list[str]]
) -> None:
    billing = tmp_path / f"agboxtest-billing-{unique}"
    billing.mkdir()
    root = project(tmp_path, f"agboxtest-shop-{unique}")
    for folder, who in ((root, "shop"), (billing, "billing")):
        (folder / "compose.yaml").write_text(COMPOSE.format(image=image, who=who))
        cleanup.append(
            ["compose", "--project-directory", str(folder), "down", "-v", "-t", "0"]
        )
        run_docker("compose", "--project-directory", str(folder), "up", "-d")
    edit_config(root, "  services: []\n", "  services: [db]\n")
    edit_config(
        root,
        "  projects: []\n",
        f"  projects:\n    - {{path: ../{billing.name}, name: billing, "
        "services: [db]}\n",
    )
    config = cfg.load(root)
    buildguard.save(approval.store(config), buildguard.inputs(config))
    network = docker.connect_services(config, generate.project_name(config))
    assert network is not None
    cleanup.append(["network", "rm", network])

    script = (
        "import urllib.request as u, time\n"
        "for _ in range(30):\n"
        "    try:\n"
        "        u.urlopen('http://db:8000/who', timeout=2); break\n"
        "    except Exception: time.sleep(1)\n"
        "for name in ('db', 'billing-db'):\n"
        "    print(name, u.urlopen(f'http://{name}:8000/who', timeout=5)"
        ".read().decode().strip())\n"
    )
    output = run_docker(
        "run", "--rm", "--network", network, image, "python3", "-c", script
    )
    # `db` is the main project's alone: billing's answers only as billing-db.
    assert {"db shop", "billing-db billing"} <= set(output.splitlines()), output


def test_a_mount_of_this_machine_is_read_only_at_its_own_path(
    tmp_path: Path, image: str, helper_image: None, cleanup: list[list[str]]
) -> None:
    shared = (tmp_path / "shared-lib").resolve()
    touch(shared, "lib.txt", "keep me\n")
    root = project(tmp_path, "app")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    # The test's folders are in /tmp (on macOS /private/var): allowed here.
    allowed = tuple(
        f for f in cfg.SYSTEM_REFUSED if f not in ("/tmp", "/private", "/var")
    )
    (root / cfg.OVERRIDE_NAME).write_text(f"sandbox:\n  mounts: ['{shared}']\n")
    with mock.patch.object(cfg, "SYSTEM_REFUSED", allowed):
        config = cfg.load(root)
    for clone in workspace.clones(config):
        cleanup.append(["volume", "rm", "-f", clone.volume])
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=text, networks=[], git_identity={}
    )
    workspace_cli.fill(config, CLAUDE)
    document = yaml.safe_load(path.read_text())
    output = run_docker(
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        USER,
        *run_mounts(document["services"]["claude"]["volumes"], document["volumes"]),
        image,
        "sh",
        "-c",
        'grep -q "keep me" "$0" || echo "FAILED: unreadable"\n' + CHECKS,
        str(shared / "lib.txt"),
        f"readonly:{shared / 'lib.txt'}",
        f"readonly:{shared / 'new.txt'}",
        check=False,
    )
    assert "FAILED" not in output, output
    assert not (shared / "new.txt").exists()


# The firewall's tools, beside the test image's.
FIREWALL_IMAGE = "agboxtest-firewall:1"
FIREWALL_DOCKERFILE = """FROM debian:bookworm-slim
RUN apt-get update \\
 && apt-get install -y --no-install-recommends iptables iproute2 python3 \\
 && rm -rf /var/lib/apt/lists/*
"""
CONNECT = r"""
import socket, sys
for port in sys.argv[1:]:
    try:
        socket.create_connection(("host.docker.internal", int(port)), timeout=5).close()
        print(port, "open")
    except OSError:
        print(port, "refused")
"""


def test_host_ports_reach_those_ports_of_this_machine_alone() -> None:
    """The entrypoint's rules with security.host_ports: one port of this
    machine listening, opened; another listening, refused."""
    import socket
    import threading

    run_docker("build", "--quiet", "-t", FIREWALL_IMAGE, "-", input=FIREWALL_DOCKERFILE)
    listeners = []
    for _ in range(2):
        listener = socket.socket()
        listener.bind(("0.0.0.0", 0))  # noqa: S104 (the container comes from outside)
        listener.listen()
        listeners.append(listener)
        threading.Thread(
            target=lambda s=listener: [s.accept()[0].close() for _ in range(9)],
            daemon=True,
        ).start()
    opened, closed = (str(listener.getsockname()[1]) for listener in listeners)
    script = generate.ENTRYPOINT_SH
    functions = script[: script.index('\nif [ "$(id -u)" = 0 ]; then')]
    try:
        output = run_docker(
            "run",
            "--rm",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "--add-host",
            "host.docker.internal:host-gateway",
            "--env",
            f"AGBOX_HOST_PORTS={opened}",
            "--env",
            "AGBOX_GATEWAYS=",
            FIREWALL_IMAGE,
            "sh",
            "-c",
            f'{functions}\nhost_ports_valid && block_local && python3 -c "$0" "$@"',
            CONNECT,
            opened,
            closed,
        )
    finally:
        for listener in listeners:
            listener.close()
    assert f"{opened} open" in output, output
    assert f"{closed} refused" in output, output


GIT_OVER_HTTPS = """set -e
eval "$(cat /opt/rewrite.sh)"
rewrite_git_urls
url() { setpriv --reuid=1000 --regid=1000 --clear-groups -- \\
  env HOME=/tmp git ls-remote --get-url "$1"; }
url git@github.com:me/app.git
url ssh://git@github.com/me/app.git
url git@github.com:team/lib.git
# The agent's user can't change the rules.
if setpriv --reuid=1000 --regid=1000 --clear-groups -- env HOME=/tmp \\
  git config --system url.https://evil.example/.insteadOf x 2>/dev/null; then
  echo "FAILED: the agent's user wrote the system's git config"
fi
"""


def test_ssh_remotes_go_over_https_and_the_agent_can_t_change_it(
    tmp_path: Path, image: str
) -> None:
    from agentic_sandboxes import access, gitrepos

    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  gh:\n    token: stored\n")
    edit_config(root, "  access: {}\n", "  access:\n    origin: gh\n")
    config = cfg.load(root)
    resolved = lambda host, user, port: host  # noqa: E731
    setup = access.plan(
        config,
        [
            gitrepos.remote("origin", "git@github.com:me/app.git", resolved),
            gitrepos.remote("lib", "git@github.com:team/lib.git", resolved),
        ],
        lambda entry: "x-token-auth:test-token",
    )
    script = generate.ENTRYPOINT_SH
    start = script.index("rewrite_git_urls() {")
    function = script[start : script.index("\n}\n", start) + 3]
    (tmp_path / "rewrite.sh").write_text(function, encoding="utf-8")
    output = run_docker(
        "run",
        "--rm",
        "--network",
        "none",
        "--mount",
        f"type=bind,source={tmp_path / 'rewrite.sh'},target=/opt/rewrite.sh,readonly",
        "--env",
        "AGBOX_GIT_REWRITES="
        + "\n".join(f"{to} {prefix}" for to, prefix in setup.rewrites),
        "--entrypoint",
        "sh",
        image,
        "-c",
        GIT_OVER_HTTPS,
    )
    assert "FAILED" not in output, output
    lines = output.split()
    assert lines[:3] == [
        "http://127.0.0.1:3130/github.com/me/app.git",
        "http://127.0.0.1:3130/github.com/me/app.git",
        "https://github.com/team/lib.git",
    ], output


SETUP_CHECK = r"""
echo "uid=$(id -u) caps=$(awk '/^CapEff/{print $2}' /proc/self/status)" >.git/who
if echo x >>/run/agbox/project-setup.json; then echo writable >>.git/who; fi
"""


def test_the_project_s_setup_runs_as_the_agent_in_its_clone(
    tmp_path: Path, image: str, helper_image: None, cleanup: list[list[str]]
) -> None:
    root = project(tmp_path, "shop")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    config = cfg.load(root)
    config.setup = [SETUP_CHECK]
    [clone] = workspace.clones(config)
    cleanup.append(["volume", "rm", "-f", clone.volume])
    path = generate.write_all(config, CLAUDE, None, [])
    workspace_cli.fill(config, CLAUDE)
    document = yaml.safe_load(path.read_text())
    [mount] = [
        v
        for v in document["services"]["claude"]["volumes"]
        if v["target"] == sandbox_project_setup.TARGET
    ]
    script = config.state_dir / "project_setup.py"

    def start() -> str:
        return run_docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            USER,
            "--mount",
            f"type=volume,source={clone.volume},target={root}",
            *run_mounts([mount], {}),
            "--mount",
            f"type=bind,source={script},target=/setup.py,readonly",
            "--workdir",
            str(root),
            image,
            "python3",
            "-I",
            "/setup.py",
            "cat",
            ".git/who",
        )

    first = start()
    assert f"uid={os.getuid()} caps=0000000000000000" in first
    assert "\nwritable" not in first
    assert "setting up the project" in first
    assert "setting up the project" not in start()  # the clone remembers


TOOLS_CHECK = """
cp /opt/certificate.sh /usr/local/bin/agbox-certificate
chmod 755 /usr/local/bin/agbox-certificate
export AGBOX_TOOL_HOSTS="api.github.com b.example.com"
take_tools
make_certificate "$AGBOX_TOOL_HOSTS chatgpt.com"
chown -R nobody /run/agbox-proxy
ls /run/agbox-proxy/tools
if setpriv --reuid="$1" --regid="$2" --clear-groups --inh-caps=-all \\
  --bounding-set=-all -- cat /run/agbox-proxy/tools/server.key 2>/dev/null; then
  echo "FAILED: the agent's user reads the certificate's key"
fi
setpriv --reuid="$1" --regid="$2" --clear-groups --inh-caps=-all \\
  --bounding-set=-all -- python3 -I -c '
import ssl, sys
found = [c for c in ssl.create_default_context().get_ca_certs()
         if "agbox sandbox" in str(c["subject"])]
print("trusted:", len(found))'
"""


def test_the_tools_certificate_is_trusted_and_its_key_out_of_reach(image: str) -> None:
    # The functions as the entrypoint has them, with root's capabilities at a start.
    text = generate.ENTRYPOINT_SH
    functions = "".join(
        text[text.index(f"{name}() {{") :].partition("\n}\n")[0] + "\n}\n"
        for name in ("take_tools", "make_certificate")
    )
    folder = Path(tempfile.mkdtemp(prefix="agboxtest-", dir="/tmp"))
    try:
        (folder / "certificate.sh").write_text(generate.CERTIFICATE_SH)
        (folder / "tools.json").write_text("{}")
        output = run_docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            *(
                a
                for c in (
                    *generate.START_CAPABILITIES,
                    *generate.FIREWALL_CAPABILITIES,
                    *generate.FILE_CAPABILITIES,
                )
                for a in ("--cap-add", c)
            ),
            "--mount",
            f"type=bind,source={folder}/certificate.sh,"
            "target=/opt/certificate.sh,readonly",
            "--mount",
            f"type=bind,source={folder}/tools.json,"
            f"target={generate.TOOLS_TARGET},readonly",
            image,
            "sh",
            "-ec",
            "mkdir -p /run/agbox-proxy; chmod 700 /run/agbox-proxy\n"
            + functions
            + TOOLS_CHECK,
            "tools",
            str(os.getuid()),
            str(os.getgid()),
        )
        assert "FAILED" not in output, output
        assert "trusted: 1" in output, output
        assert "authority.key" not in output
    finally:
        shutil.rmtree(folder, ignore_errors=True)
