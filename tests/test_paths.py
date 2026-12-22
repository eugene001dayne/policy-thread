from pathlib import Path

import pytest

from policythread.paths import data_dir

HOME = Path("/home/dayne")


def test_an_explicit_folder_wins_on_every_system(tmp_path):
    chosen = {"POLICYTHREAD_HOME": str(tmp_path)}
    for platform in ("win32", "darwin", "linux"):
        assert data_dir(chosen, platform, HOME) == tmp_path


def test_a_relative_folder_is_refused():
    with pytest.raises(ValueError):
        data_dir({"POLICYTHREAD_HOME": "relative/dir"}, "linux", HOME)


def test_windows_uses_local_app_data():
    env = {"LOCALAPPDATA": r"C:\Users\dayne\AppData\Local"}
    assert data_dir(env, "win32", HOME) == (
        Path(r"C:\Users\dayne\AppData\Local") / "PolicyThread"
    )


def test_windows_without_local_app_data_falls_back_to_the_home_folder():
    assert data_dir({}, "win32", HOME) == (
        HOME / "AppData" / "Local" / "PolicyThread"
    )


def test_macos_uses_application_support():
    assert data_dir({}, "darwin", HOME) == (
        HOME / "Library" / "Application Support" / "PolicyThread"
    )


def test_linux_uses_xdg_data_home_when_set():
    assert data_dir({"XDG_DATA_HOME": "/data"}, "linux", HOME) == (
        Path("/data") / "policythread"
    )


def test_linux_without_xdg_data_home_uses_local_share():
    assert data_dir({}, "linux", HOME) == (
        HOME / ".local" / "share" / "policythread"
    )


def test_empty_variables_count_as_unset():
    env = {"POLICYTHREAD_HOME": "", "XDG_DATA_HOME": ""}
    assert data_dir(env, "linux", HOME) == (
        HOME / ".local" / "share" / "policythread"
    )
