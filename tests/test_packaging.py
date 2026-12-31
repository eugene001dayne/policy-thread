"""What gets installed and what CI runs (decision 0012)."""

import ast
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def imported():
    """The third-party packages the code imports."""
    names = set()
    for path in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names.add(node.module.split(".")[0])
    return names - set(sys.stdlib_module_names) - {"policythread"}


def test_the_dependencies_are_exactly_what_the_code_imports():
    declared = project()["project"]["dependencies"]
    assert {re.split(r"[<>=!~ ]", line)[0] for line in declared} == imported()
    assert all(">=" in line for line in declared)


def test_the_command_is_installed():
    assert project()["project"]["scripts"] == {"policythread": "policythread.cli:main"}


def test_the_version_has_one_home():
    settings = project()
    assert "version" in settings["project"]["dynamic"]
    assert settings["tool"]["hatch"]["version"]["path"] == (
        "src/policythread/__init__.py"
    )


def test_the_licence_is_there():
    assert "MIT License" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_workflows_only_read_and_pin_every_action():
    workflows = list((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        assert "permissions:\n  contents: read\n" in text
        used = re.findall(r"uses:\s*(\S+)", text)
        assert used
        assert all(
            action.startswith("./")  # a workflow of this repository
            or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action)
            for action in used
        )
