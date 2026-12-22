#!/usr/bin/env python3
"""Keep the Git commands of a test fixture inside its own temporary folder.

Git takes its repository and its remotes from the environment and from user
configuration, ahead of the folder a command runs in. A fixture that inherits
them acts on a real repository: GIT_DIR sends its commits and tags there, and a
configured remote.origin.url becomes a second push destination next to the
fixture's own remote. That is how the test tags v1.2.3 and sdk/go/v1.2.3 became
public.

A test module that creates a repository sets `setUpModule = git_fixture.isolate`.
Shell fixtures source git_fixture.sh. A fixture that pushes also calls
require_inside before its first write, so it stops if the isolation is ever
lost; from a shell, run this file with the folder as argument.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock


def environment() -> dict[str, str]:
    """This process's environment without inherited Git settings or network transports."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env.update(
        GIT_ALLOW_PROTOCOL="file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
    )
    return env


def isolate() -> None:
    """Run the calling test module, and every process it starts, in environment()."""
    patcher = mock.patch.dict(os.environ, environment(), clear=True)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def require_inside(repo: Path, folder: Path) -> None:
    """Raise unless every path and remote Git uses in repo is below folder."""

    def git(*args: str) -> list[str]:
        return subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.splitlines()

    reached = git(
        "rev-parse", "--path-format=absolute", "--git-dir",
        "--git-path", "index", "--git-path", "objects", "--git-path", "hooks",
    )
    for remote in git("remote"):
        try:
            reached += git("remote", "get-url", "--all", remote)
            reached += git("remote", "get-url", "--all", "--push", remote)
        except subprocess.CalledProcessError:  # not set in this repository, so inherited
            reached.append(f"inherited remote {remote}")
    root = folder.resolve()
    outside = sorted(
        {path for path in reached if not (os.path.isabs(path) and Path(path).resolve().is_relative_to(root))}
    )
    if outside:
        raise RuntimeError(f"Git fixture in {folder} can reach outside it: {', '.join(outside)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: git_fixture.py FOLDER")
    try:
        require_inside(Path.cwd(), Path(sys.argv[1]))
    except (RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
