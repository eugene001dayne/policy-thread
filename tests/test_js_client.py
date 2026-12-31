"""The JavaScript client against a real server (decision 0013)."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from helpers_server import running_server

SDK = Path(__file__).resolve().parents[1] / "sdk-js"
NODE = shutil.which("node")

SCRIPT = """
const { PolicyThread } = require(process.env.SDK);
(async () => {
  const client = new PolicyThread({ url: process.env.URL_UNDER_TEST });
  const answer = await client.check("hi", "long answer");
  const report = await client.verify();
  console.log(JSON.stringify([answer.action, report.ok, report.records_total]));
})();
"""


def node_is_new_enough():
    if not NODE:
        return False
    version = subprocess.run([NODE, "--version"], capture_output=True, text=True)
    return int(version.stdout.lstrip("v").split(".")[0]) >= 22


@pytest.mark.skipif(not node_is_new_enough(), reason="needs Node 22 or newer")
def test_check_and_verify_from_javascript(tmp_path):
    environment = {**os.environ, "SDK": str(SDK), "POLICYTHREAD_HOME": str(tmp_path)}
    environment.pop("POLICYTHREAD_TOKEN", None)
    with running_server(tmp_path) as url:
        done = subprocess.run(
            [NODE, "-e", SCRIPT],
            env={**environment, "URL_UNDER_TEST": url},
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == ["block", True, 1]


def test_the_package_has_no_dependencies():
    package = json.loads((SDK / "package.json").read_text(encoding="utf-8"))
    assert package["name"] == "policythread"
    assert package["version"].startswith("2.0.0")
    assert "dependencies" not in package
