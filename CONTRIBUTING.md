# Contributing

Thanks for wanting to help. agentic-sandboxes is in beta and moving quickly,
so the most useful contributions are small, focused, and accompanied by the
reasoning behind them.

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## How to propose a change

1. **Open an issue first** for anything beyond an obvious fix: a typo, a
   broken link, a one-line correction. A short discussion before the code
   saves the larger rewrites. Use the
   [bug report](https://github.com/from-developers-for-developers/agentic-sandboxes/issues/new?template=bug_report.yml)
   or [feature request](https://github.com/from-developers-for-developers/agentic-sandboxes/issues/new?template=feature_request.yml)
   template. Report a way out of the sandbox privately, through
   [SECURITY.md](SECURITY.md), never as a public issue.
2. **Branch from the branch the change belongs to, and open the pull request
   against it.** New functionality, and a fix for a bug found only in `dev`,
   branch from `dev` and target `dev`. A fix for a bug in the released code
   branches from `main` and targets `main`. The maintainers merge `dev` into
   `main` for each release. See the branch table in
   [documentation/development.md](documentation/development.md#releases-and-branches).
3. **Keep one change per pull request.** An unrelated refactor in the same
   branch makes the real change harder to review and harder to revert.
4. **Enable the repository's Git hook** so staged sources get their SPDX
   license identifier automatically:

   ```console
   git config core.hooksPath .githooks
   ```

5. **Run the checks** relevant to your change, and the complete set for
   anything release-facing. They are listed under
   [Run the checks](#run-the-checks).
6. **Record it.** If the change is user-visible, add an entry to
   `CHANGELOG.md` under a `## YYYY-MM-DD` heading for the day it lands,
   creating that heading if it is not there yet. Keep the entry to a line or
   two. Update the README, `documentation/` and the comments in the
   `agbox.yaml` template if behaviour or a setting changed. A change that
   needs users to act starts with "Breaking:".

The pull request template asks for the same things; filling it in is the
fastest way to a review.

Read [python-agent-rules.md](documentation/python-agent-rules.md) before a
substantial change: the engineering rules this codebase is held to, starting
with the sandbox invariants every change must keep.

## Set up a development environment

From the repository root, run:

```console
scripts/test
```

On the first run it creates a virtual environment in `.venv` with the first
of `python3.14`, `python3.13`, … `python3.10`, `python3` on your `PATH` that is
Python 3.10 or newer (the minimum is read from `pyproject.toml`), and installs the project with its development
dependencies; later runs reuse it. It then runs ruff, mypy and the test suite.
Arguments go to pytest alone, so `scripts/test tests/unit -k outbound` runs a
subset of the tests. `AGBOX_VENV` names an environment to use instead of
`.venv`, and `AGBOX_PYTHON` the interpreter for a new one. To set the
environment up by hand instead:

```console
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e '.[dev]'
```

To use your checkout as the `agbox` command, install it in editable mode with
pipx, as described in [documentation/development.md](documentation/development.md#running-from-a-source-checkout).

Development and CI support POSIX systems (Linux and macOS). Trying a change
in a real sandbox needs Docker with Compose v2.

## Run the checks

`scripts/test` runs the first four of these, checking the formatting rather
than applying it; each can also be run on its own. Run the test suite:

```console
.venv/bin/python -m pytest
```

The tests run in parallel by default (pytest-xdist with `-n auto`); add
`-n 0` to run them serially, for example under a debugger. None of them
needs Docker.

Run lint checks over the Python sources, tests, and scripts:

```console
.venv/bin/python -m ruff check src tests scripts
```

The code is formatted with `ruff format`; `scripts/test` and CI check that
the same paths are formatted. ruff is pinned to one exact version in
`pyproject.toml`, so a local run and CI agree. Raise the pin deliberately,
reformatting in the same commit:

```console
.venv/bin/python -m ruff format src tests scripts
```

The commit that applied it to the whole codebase is listed in
`.git-blame-ignore-revs`; `git config blame.ignoreRevsFile
.git-blame-ignore-revs` hides it from `git blame`.

Run the configured static type checks:

```console
.venv/bin/python -m mypy
```

Check that the shell scripts the image runs still parse, and that the
sandbox's protections hold in the generated files:

```console
.venv/bin/python scripts/check_release_gates.py
```

Build and validate the distributable artifacts. This checks that the sdist and
wheel contain the license and the files the sandbox image is built from, then
installs the wheel with its declared dependencies, as a user would, in a clean
virtual environment outside this checkout, so it needs access to the package
index:

```console
.venv/bin/python scripts/check_distribution.py
```

A change to what the sandbox allows or refuses also needs a run in a real
container: build one with `agbox install` in a scratch folder and try, from
`agbox bash`, what must be refused.

## Add an agent

An agent is one module in `src/agentic_sandboxes/agents/`, registered in its
`__init__.py`: how its CLI is installed in the image, the command that starts
it, the folder its login lives in, where its managed settings go, and the
files that tell `agbox init` a folder uses it. Add it to the tests that cover
Claude, and to the README.

## Licensing

By contributing to this project, you agree that your contributions
will be licensed under the GNU General Public License v3.0 or later
(GPL-3.0-or-later).
