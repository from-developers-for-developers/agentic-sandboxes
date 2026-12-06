## What this changes

<!-- The behaviour that differs afterwards, in a sentence or two. -->

## Why

<!-- The problem it solves. Link the issue if there is one. -->

## How it was verified

<!-- The checks you ran, and anything you exercised by hand. -->

- [ ] `scripts/test` (ruff format and check, mypy, pytest)
- [ ] `.venv/bin/python scripts/check_release_gates.py` (release-facing changes)
- [ ] `.venv/bin/python scripts/check_distribution.py` (release-facing changes)
- [ ] In a real sandbox, if it changes what the sandbox allows or refuses: what was tried from inside, and the result.

## Checklist

- [ ] `CHANGELOG.md` updated under today's date, if the change is user-visible.
- [ ] README, `documentation/` and the `agbox.yaml` template comments updated, if behaviour or a setting changed.
- [ ] Every sandbox invariant in `documentation/python-agent-rules.md` still holds, or the weakening is called out in the changelog and `limitations.md`.
