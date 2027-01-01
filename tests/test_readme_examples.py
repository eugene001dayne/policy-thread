"""The examples in both READMEs really run (decision 0014)."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from helpers_server import running_server

from policythread.cli import main

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
NPM_README = (ROOT / "sdk-js" / "README.md").read_text(encoding="utf-8")
NODE = shutil.which("node")


def blocks(text, language):
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


def test_the_quick_start_prints_what_the_readme_shows(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("POLICYTHREAD_HOME", str(tmp_path / "data"))
    for name in ("PROVIDER", "MODEL", "API_KEY", "BASE_URL"):
        monkeypatch.delenv(f"POLICYTHREAD_JUDGE_{name}", raising=False)
    (tmp_path / "no-refunds.json").write_text(blocks(README, "json")[0], "utf-8")
    quick_start = README.split("## Quick start")[1].split("## Rules")[0]
    printed = []
    for block in blocks(quick_start, "bash"):
        for line in block.splitlines():
            if line.startswith("policythread "):
                main(shlex.split(line)[1:])
                printed += capsys.readouterr().out.splitlines()
    shown = [
        line for block in blocks(quick_start, "console") for line in block.splitlines()
    ]
    assert shown
    assert [line for line in shown if line not in printed] == []


def test_the_python_example_runs(tmp_path):
    [example] = blocks(README, "python")
    with running_server(tmp_path) as url:
        code = example.replace("Client()", f"Client({url!r}, data={str(tmp_path)!r})")
        environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        environment.pop("POLICYTHREAD_TOKEN", None)
        done = subprocess.run(
            [sys.executable, "-c", code],
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "hold it back"


def node_is_new_enough():
    if not NODE:
        return False
    version = subprocess.run([NODE, "--version"], capture_output=True, text=True)
    return int(version.stdout.lstrip("v").split(".")[0]) >= 22


@pytest.mark.skipif(not node_is_new_enough(), reason="needs Node 22 or newer")
@pytest.mark.parametrize(
    "readme, number, suffix",
    [(README, 0, "mjs"), (NPM_README, 0, "mjs"), (NPM_README, 1, "cjs")],
)
def test_the_javascript_examples_run(tmp_path, readme, number, suffix):
    shutil.copytree(ROOT / "sdk-js", tmp_path / "node_modules" / "policythread")
    data = tmp_path / "data"
    with running_server(data) as url:
        example = blocks(readme, "js")[number]
        assert "new PolicyThread()" in example
        script = tmp_path / f"example.{suffix}"
        script.write_text(
            example.replace(
                "new PolicyThread()", f"new PolicyThread({{ url: {json.dumps(url)} }})"
            ),
            "utf-8",
        )
        environment = {**os.environ, "POLICYTHREAD_HOME": str(data)}
        environment.pop("POLICYTHREAD_TOKEN", None)
        done = subprocess.run(
            [NODE, str(script)],
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() in ("block", "allow", "hold it back")


def test_the_npm_readme_covers_the_whole_client():
    types = (ROOT / "sdk-js" / "index.d.ts").read_text("utf-8")
    client = types.split("class PolicyThread {")[1]
    methods = re.findall(r"^  (\w+)\(", client, re.MULTILINE)
    assert len(methods) >= 6  # the constructor and five methods
    for name in methods:
        if name != "constructor":
            assert f"| `{name}(" in NPM_README
    for option in ("url", "token", "dataDir", "timeoutMs"):
        assert f"| `{option}` |" in NPM_README


def test_the_npm_readme_is_careful_and_its_links_work():
    assert "tamper-evident" in NPM_README
    assert "tamper-proof" not in NPM_README.lower()
    assert all(
        link.startswith("https://")
        for link in re.findall(r"\]\((.*?)\)", NPM_README)
    )


def test_both_packages_point_people_to_the_project():
    package = json.loads((ROOT / "sdk-js" / "package.json").read_text("utf-8"))
    assert package["homepage"].startswith("https://")
    assert package["bugs"]["url"].endswith("/issues")
    settings = (ROOT / "pyproject.toml").read_text("utf-8")
    for label in ("Documentation", "Changelog", "Issues", "Security"):
        assert f"{label} = \"https://" in settings
