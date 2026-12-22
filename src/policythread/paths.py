"""Where PolicyThread keeps its files (decision 0005)."""

import os
import sys
from pathlib import Path

HOME_VARIABLE = "POLICYTHREAD_HOME"


def data_dir(environ=None, platform=None, home=None):
    """Return the folder for this user's PolicyThread data.

    The arguments exist so every system can be tested from any
    system. Normally they are left out.
    """
    environ = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    home = Path.home() if home is None else Path(home)

    override = environ.get(HOME_VARIABLE)
    if override:
        path = Path(override)
        if not path.is_absolute():
            raise ValueError(f"{HOME_VARIABLE} must be an absolute path")
        return path
    if platform == "win32":
        base = environ.get("LOCALAPPDATA")
        return (Path(base) if base else home / "AppData" / "Local") / "PolicyThread"
    if platform == "darwin":
        return home / "Library" / "Application Support" / "PolicyThread"
    base = environ.get("XDG_DATA_HOME")
    return (Path(base) if base else home / ".local" / "share") / "policythread"
