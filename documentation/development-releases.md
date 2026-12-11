# Releases and development builds

Releases are built from `main`; `dev` is never published. Every push to
`main` runs `.github/workflows/release.yml`: it calls the release gates
(Python compatibility, formatting, lint, types, tests, packaging and
dependency audit), chooses the next version, builds it, publishes it to PyPI
as `agentic-sandboxes`, and tags the released commit `v<version>`. A push
whose `src/` and `pyproject.toml` are the same as at the last `v*` tag, such
as a documentation fix after a release, releases nothing: the run ends with
the notice "Nothing to release". Pushes to `dev` run the same gates through
`.github/workflows/dev-ci.yml` and publish nothing.

## Branches

- A bug found in `main`, the released code, is fixed on a branch from `main`
  and merged into `main`.
- A bug found in `dev` is fixed on a branch from `dev` and merged into `dev`.
- New functionality is built on a branch from `dev` and merged into `dev`.
- `dev` is merged into `main` by hand when its changes should be released.

## Versioning

Nobody edits the version for a release: CI numbers it.
`scripts/release_version.py` reads the version in `pyproject.toml` as the
release series. While PyPI lacks that exact version it is released as
written; otherwise the highest PyPI version of the series is incremented:

| Series in `pyproject.toml` | On PyPI | Released |
| --- | --- | --- |
| `0.1.0b1` | nothing yet | `0.1.0b1` |
| `0.1.0b1` | `0.1.0b1` … `0.1.0b4` | `0.1.0b5` |
| `0.1.0` | `0.1.0`, `0.1.1` | `0.1.2` |

The number is written only into the build's checkout and never committed, so
`main` and `dev` never disagree about it; the release tag records it. A yanked
version stays taken. Changing series is the one manual edit: set
`pyproject.toml`'s version to `0.1.0rc1` for release candidates, `0.1.0` for
the stable release, or `0.2.0b1` for the next line, on `dev`, and the next
release follows it.

The workflow checks metadata, bundled resources and license files, and
installs the final wheel in an isolated environment before uploading the exact
same wheel and source distribution. If a publish or tag job fails, rerun that
failed job: it reuses the built files and the chosen version.

## Making a release

Merge `dev` into `main` and push `main`.

The SSH gateway's libraries are pinned with their checksums in
`src/agentic_sandboxes/assets/ssh-requirements.txt`. To move a version, read
its changelog, change `PINS` in `scripts/update-ssh-requirements`, run it,
and keep the `paramiko` version in `pyproject.toml`'s `dev` extra alike.

## Running the development version

`dev` is used from a clone, installed in editable mode:

```console
git clone https://github.com/from-developers-for-developers/agentic-sandboxes.git ~/tools/agentic-sandboxes
git -C ~/tools/agentic-sandboxes checkout dev
pipx install --editable ~/tools/agentic-sandboxes
```

The package name is the PyPI one, so remove a PyPI install first with
`pipx uninstall agentic-sandboxes`, or keep both with
`pipx install --editable --suffix=-dev ~/tools/agentic-sandboxes`, which
installs the clone's commands as `agbox-dev` and `agentic-sandboxes-dev`.

`agbox-dev` is an agbox of its own (the instance `dev`, from its command's
name): it shares nothing with the plain `agbox`, so trying a development
version never touches the sandboxes you work in.

| | `agbox` | `agbox-dev` |
| --- | --- | --- |
| Settings, approvals, outbound list | `~/.config/agbox` | `~/.config/agbox-dev` |
| Generated files, locks | `~/.cache/agbox` | `~/.cache/agbox-dev` |
| Fetched libraries | `~/.local/share/agbox` | `~/.local/share/agbox-dev` |
| Keychain entries (tokens) | service `agbox` | service `agbox-dev` |
| Containers, networks, volumes | `agbox-<folder>-…` | `agbox-dev-<folder>-…` |
| Images | `agbox/<folder>-…` | `agbox/dev-<folder>-…` |
| SSH apps' hosts | `agbox-<folder>` | `agbox-dev-<folder>` |

So `agbox-dev` asks for its approvals, tokens (`agbox-dev token set`) and
outbound domains afresh, and builds its own images. `AGBOX_INSTANCE=NAME`
picks an instance by hand (up to 16 lower case letters or digits); it wins
over the command's name.

A folder's settings are shared, though: `agbox-dev` reads the same
`agbox.yaml`. When the development version understands a setting the plain
one doesn't (which refuses settings it doesn't know), put the folder's
settings for `agbox-dev` in `agbox-dev.yaml`: where a folder has it,
`agbox-dev` reads it instead of `agbox.yaml`, and the plain `agbox` never
reads it. `agbox-dev.local.yaml` does the same for `agbox.local.yaml`, each
file on its own (`agbox-dev.yaml` with `agbox.local.yaml` works). They are
approved, edited by proposals and `agbox-dev init`, and read-only in the
sandbox as the plain files are; every sandbox, whichever agbox starts it,
mounts any `agbox-NAME.yaml` and `agbox-NAME.local.yaml` read-only. A new
folder still gets `agbox.yaml`: start one with `cp agbox.yaml agbox-dev.yaml`.

## One-time publishing setup

1. In the GitHub repository, create the environment `pypi`. Restrict its
   deployment branches to `main`. Add yourself as a required reviewer if each
   release should wait for approval; leave it unset to publish automatically.
2. In PyPI, add a pending GitHub Trusted Publisher for the project
   `agentic-sandboxes` (Your account → Publishing; once the first release
   exists, the project's own Publishing page):
   - Owner: `from-developers-for-developers`
   - Repository: `agentic-sandboxes`
   - Workflow filename: `release.yml`
   - Environment: `pypi`
3. In the GitHub repository's Settings → Security, enable private
   vulnerability reporting, which SECURITY.md points reporters to.
4. Push `main`. If the setup was incomplete, finish it and rerun the failed
   job.

The tag job pushes `v<version>` tags with the workflow's own token, so a tag
protection rule or ruleset on `v*` must let GitHub Actions create them.

No PyPI password or API-token secret is required. Only the publish job has
`id-token: write`; it downloads the checked artifacts without checking out or
executing project code.

See PyPI's documentation for
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/using-a-publisher/).
