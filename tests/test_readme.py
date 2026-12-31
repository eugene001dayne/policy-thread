"""The documentation must match the code (decision 0014)."""

import ast
import json
import re
import shlex
import tomllib
from pathlib import Path

import pytest

from policythread import cli
from policythread.checks import _MEMBER
from policythread.rulebook import add_rule
from policythread.store import open_database

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def blocks(language):
    return re.findall(rf"```{language}\n(.*?)```", README, re.DOTALL)


def commands():
    return [
        line
        for block in blocks("bash")
        for line in block.splitlines()
        if line.startswith("policythread ")
    ]


def test_every_rule_shown_can_be_saved(tmp_path):
    database = open_database(tmp_path)
    examples = blocks("json")
    assert len(examples) >= 2
    for example in examples:
        add_rule(database, json.loads(example))
    database.close()


def test_every_command_shown_is_understood():
    assert commands()
    for line in commands():
        cli._parser().parse_args(
            [w.replace("HASH", "0" * 64) for w in shlex.split(line)[1:]]
        )


@pytest.mark.parametrize("name", ["check", "verify", "head", "serve", "rules"])
def test_every_command_is_shown(name):
    assert any(line.split()[1] == name for line in commands())


def test_every_python_example_is_valid():
    for block in blocks("python"):
        ast.parse(block)


@pytest.mark.parametrize("kind", sorted(_MEMBER))
def test_every_rule_type_is_listed(kind):
    assert f"| `{kind}` | `{_MEMBER[kind]}` |" in README


@pytest.mark.parametrize("module", ["judge", "paths"])
def test_every_setting_is_listed(module):
    source = (ROOT / "src" / "policythread" / f"{module}.py").read_text("utf-8")
    names = set(re.findall(r"POLICYTHREAD_[A-Z_]+[A-Z]", source))
    if module == "judge":
        names = {f"POLICYTHREAD_JUDGE_{n}" for n in ("PROVIDER", "MODEL", "API_KEY", "BASE_URL")}
    assert names and all(name in README for name in names)


@pytest.mark.parametrize(
    "route", ["/health", "/v1/check", "/v1/verify", "/v1/records", "/v1/rules"]
)
def test_every_route_is_listed(route):
    assert f" {route}` |" in README


def test_the_claims_are_careful():
    assert "tamper-evident" in README
    assert "tamper-proof" not in README.lower()


def test_links_work_outside_github():
    assert all(link.startswith("https://") for link in re.findall(r"\]\((.*?)\)", README))


def test_the_readme_is_the_package_description():
    settings = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    assert settings["project"]["readme"] == "README.md"


@pytest.mark.parametrize(
    "name", ["main.py", "render.yaml", "requirements.txt", ".env.example"]
)
def test_the_old_server_is_gone(name):
    assert not (ROOT / name).exists()


@pytest.mark.parametrize("name", ["SECURITY.md", "CHANGELOG.md"])
def test_the_other_documents_exist(name):
    assert (ROOT / name).is_file()
