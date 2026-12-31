"""What a release must have (decision 0015)."""

import json
import re
from pathlib import Path

import policythread

ROOT = Path(__file__).resolve().parents[1]


def read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def release():
    return read(".github", "workflows", "release.yml")


def test_both_packages_have_the_same_final_version():
    package = json.loads(read("sdk-js", "package.json"))
    assert re.fullmatch(r"\d+\.\d+\.\d+", policythread.__version__)
    assert package["version"] == policythread.__version__


def test_the_changelog_and_readme_are_ready():
    assert f"## {policythread.__version__}\n" in read("CHANGELOG.md")
    assert "not published" not in read("README.md")
    assert "not released" not in read("CHANGELOG.md")


def test_only_a_version_tag_releases():
    header = release().split("jobs:")[0]
    assert 'tags: ["v*.*.*"]' in header
    assert "branches" not in header and "pull_request" not in header


def test_npm_is_only_ever_staged():
    text = release()
    assert "npm stage publish" in text
    assert not re.search(r"npm publish", text)


def test_only_the_two_publishing_jobs_can_publish():
    text = release()
    assert text.count("id-token: write") == 2
    assert "environment:\n      name: pypi\n" in text
    assert "environment:\n      name: npm\n" in text
    assert "secrets." not in text


def test_the_tests_run_before_anything_is_built():
    text = release()
    assert "uses: ./.github/workflows/tests.yml" in text
    assert "needs: tests" in text
    assert "workflow_call:" in read(".github", "workflows", "tests.yml")
