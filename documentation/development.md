# Development

For fresh-clone setup and the complete check list, see
[CONTRIBUTING.md](../CONTRIBUTING.md). The engineering rules the code is held
to are in [python-agent-rules.md](python-agent-rules.md).

## Running from a source checkout

To run unreleased changes from `dev`, or to work on agbox itself, install a
clone in editable mode instead of the PyPI package. Remove a PyPI install
first with `pipx uninstall agentic-sandboxes`:

```console
git clone https://github.com/from-developers-for-developers/agentic-sandboxes.git ~/tools/agentic-sandboxes
git -C ~/tools/agentic-sandboxes checkout dev
pipx install --editable ~/tools/agentic-sandboxes
```

To keep the PyPI `agbox` for your own work, install the clone beside it as
`agbox-dev` instead (`pipx install --editable --suffix=-dev …`): a separate
agbox with its own settings, tokens, sandboxes and images (see
[development-releases.md](development-releases.md#running-the-development-version)).

After a `git pull` in the checkout, the new code is live with no reinstall.
The sandbox image follows by itself: the next `agbox` rebuilds it when the
new version builds it differently.

## Checks

```console
scripts/test
.venv/bin/python scripts/check_release_gates.py
.venv/bin/python scripts/check_distribution.py
```

`scripts/test` creates or reuses `.venv` with a Python version supported by
`pyproject.toml`, then runs ruff, mypy and the test suite. Set `AGBOX_PYTHON`
to choose the interpreter for a new environment, and `AGBOX_VENV` to use an
environment elsewhere than `.venv`. The checks always import the checkout's
own `src`. A change to what the sandbox allows or refuses is also tried in a
real container.

Pushes to `dev` run the same checks in CI and publish nothing; releases are
published from `main`.

## Releases and branches

Every push to `main` that changes the package publishes the next release to
PyPI as `agentic-sandboxes`, after the automated checks pass, and tags it;
CI numbers it, so agbox is released as `0.1.0b1`, `0.1.0b2`, and so on while
in beta. `dev` is never published. See
[development-releases.md](development-releases.md) for the release process,
versioning and publishing setup.

| Branch | Use it for |
| --- | --- |
| `main` | The released code. A fix for a bug found in `main` branches from `main` and is merged back into `main`. |
| `dev` | The next release. New functionality, and fixes for bugs found in `dev`, branch from `dev` and are merged back into `dev`. `dev` is merged into `main` by hand when it is released. |

## Supported platforms

Python 3.10 and newer on macOS and Linux, with Docker Desktop, OrbStack,
Colima or Docker Engine, and Compose v2. Sandbox images must be based on
Debian/Ubuntu (apt) or Alpine (apk), with Python 3.7 or newer from their
packages. Native Windows is not supported; WSL may work but is not tested.

## The README's demo

`documentation/demo.gif` is recorded with [VHS](https://github.com/charmbracelet/vhs)
from `documentation/demo.tape`: it makes a throwaway project (a small app, a
`.env`, a git remote), runs `agbox init` there, and removes it again. Record
it on your machine, with Docker running and agbox installed:

```console
brew install vhs
vhs documentation/demo.tape
```
