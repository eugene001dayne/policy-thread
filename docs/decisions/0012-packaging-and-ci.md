# 0012: Packaging and continuous integration

Date: 2026-12-30
Status: Accepted

## Context
Running the code needs PYTHONPATH and hand-installed libraries.
Tests have only run on the machines we happen to use. The
project has no licence file.

## Decision
- pyproject.toml describes the package, built with hatchling.
  The version is read from policythread/__init__.py.
- Python 3.11 or newer.
- Each dependency has a lowest version that the tests have run
  with. waitress starts at 3.0.1, which fixes request handling
  flaws in earlier versions.
- pip installs a policythread command.
- LICENSE holds the MIT licence.
- The source archive holds only the code, tests, examples,
  decisions and licence.
- GitHub Actions runs the tests on Ubuntu, Windows and macOS
  with Python 3.11 to 3.14, and checks that the built package
  installs and works, on every pull request and push to main.
- Workflows may only read the repository, and each action is
  pinned to a commit.

## Intent
One command installs it, and no change is merged without being
tried everywhere we say it runs.

## Alternatives rejected
- Actions pinned by tag: a tag can be moved to other code.
- Upper limits on dependencies: they block fixes.
- Removing the 1.3.0 files now: that belongs to the release.

## Consequences
- The package has no description page until the READMEs are
  written, before release.
- Pinned actions must be updated by hand.

## Amendments
- 2026-12-31: on macOS only Python 3.11 and 3.14 are tested,
  because GitHub often has no free Mac machine.
