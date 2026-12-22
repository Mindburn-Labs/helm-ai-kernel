#!/usr/bin/env python3
"""A fixture must not reach a repository or a remote outside its temporary folder."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import git_fixture

setUpModule = git_fixture.isolate
ROOT = Path(__file__).resolve().parents[2]
# The two fixtures that push. Every other one only writes to its own repository.
PUSHING_FIXTURES = (
    [sys.executable, "-B", "scripts/release/publish_go_module_tags_test.py"],
    ["bash", "scripts/ci/test_contract_breaking.sh"],
)
SKIPPED_FOLDERS = {"node_modules", "target", "venv"}
CREATES_REPOSITORY = {
    ".py": re.compile(r"""["']git["'][^\])]*?["'](?:init|clone)["']|\bgit\((?:[\w.]+, )?["'](?:init|clone)["']"""),
    ".sh": re.compile(r"""\bgit (?:-\S+ (?:"[^"]*"[^\s"]*|[^\s"]\S*) )*(?:init|clone)\b"""),
    ".go": re.compile(r"""["']git["'][^)]*?["'](?:init|clone)["']|\bgit\(["'](?:init|clone)["']"""),
}
ISOLATED = {
    ".py": re.compile(r"^setUpModule = git_fixture\.isolate$", re.MULTILINE),
    ".sh": re.compile(r"""^source "\$root/scripts/ci/git_fixture\.sh"$""", re.MULTILINE),
}


def git(*args: object, cwd: Path) -> str:
    return subprocess.run(
        ["git", *map(str, args)], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


def hooks(folder: Path) -> dict[str, str]:
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": str(folder)}


class GitFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # Decoys for the developer's clone and the public repository behind it.
        self.public = self.root / "public.git"
        self.clone = self.root / "clone"
        git("init", "-q", "--bare", self.public, cwd=self.root)
        git("clone", "-q", self.public, self.clone, cwd=self.root)
        git("-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "commit", "-q", "--allow-empty", "-m", "real", cwd=self.clone)
        git("push", "-q", "origin", "HEAD:refs/heads/main", cwd=self.clone)

        # The setting that made the fixture tags public, with a local destination.
        self.second_origin = {
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "remote.origin.url", "GIT_CONFIG_VALUE_0": str(self.public),
        }
        self.repository = {"GIT_DIR": str(self.clone / ".git"), "GIT_INDEX_FILE": str(self.clone / ".git/index")}

    def state(self) -> list[str]:
        return [
            git("for-each-ref", cwd=self.public), git("for-each-ref", cwd=self.clone),
            git("ls-files", "-s", cwd=self.clone), (self.clone / ".git/config").read_text(),
        ]

    def test_pushing_fixtures_leave_inherited_repositories_alone(self) -> None:
        env = {**os.environ, **self.second_origin, **self.repository}
        before = self.state()
        for command in PUSHING_FIXTURES:
            with self.subTest(fixture=command[-1]):
                result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.state(), before)

    def test_pushing_fixtures_refuse_to_write_when_isolation_is_lost(self) -> None:
        tree = self.root / "tree"
        for name in ("scripts/ci", "scripts/release"):
            shutil.copytree(ROOT / name, tree / name)
        (tree / "scripts/ci/git_fixture.sh").write_text("")
        with (tree / "scripts/ci/git_fixture.py").open("a") as module:
            module.write("\n\ndef environment():\n    return dict(os.environ)\n")
        before = self.state()
        for command in PUSHING_FIXTURES:
            for inherited in (self.second_origin, self.repository, {"GIT_INDEX_FILE": self.repository["GIT_INDEX_FILE"]}):
                with self.subTest(fixture=command[-1], inherited=sorted(inherited)):
                    result = subprocess.run(
                        command, cwd=tree, env={**os.environ, **inherited}, capture_output=True, text=True
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("can reach outside", result.stderr)
                    self.assertEqual(self.state(), before)

    def test_shell_and_python_isolation_leave_only_the_safe_settings(self) -> None:
        safe = {
            "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        }
        inherited = {
            **self.second_origin, **self.repository, "GIT_ALLOW_PROTOCOL": "https",
            "GIT_CONFIG_GLOBAL": "/elsewhere", "GIT_CONFIG_NOSYSTEM": "0", "GIT_TERMINAL_PROMPT": "1",
        }
        with mock.patch.dict(os.environ, inherited):
            python = git_fixture.environment()
            shell = subprocess.run(
                ["bash", "-c", 'source scripts/ci/git_fixture.sh && env'],
                cwd=ROOT, check=True, capture_output=True, text=True,
            ).stdout
        self.assertEqual({k: v for k, v in python.items() if k.startswith("GIT_")}, safe)
        self.assertEqual(dict(line.split("=", 1) for line in shell.splitlines() if line.startswith("GIT_")), safe)

    def test_require_inside_refuses_every_way_out(self) -> None:
        folder = self.root / "fixture"
        repo = folder / "source"
        repo.mkdir(parents=True)
        git("init", "-q", cwd=repo)
        git("remote", "add", "origin", folder / "remote.git", cwd=repo)
        git_fixture.require_inside(repo, folder)
        bare = self.root / "no-remotes.git"
        git("init", "-q", "--bare", bare, cwd=self.root)
        global_config = self.root / "gitconfig"
        git("config", "-f", global_config, "remote.origin.pushurl", self.public, cwd=self.root)
        for name, inherited in {
            "second origin": self.second_origin,
            "another remote": {**self.second_origin, "GIT_CONFIG_KEY_0": "remote.other.url"},
            "repository alone": {
                "GIT_DIR": str(bare), "GIT_INDEX_FILE": str(repo / ".git/index"),
                "GIT_OBJECT_DIRECTORY": str(repo / ".git/objects"),
                **hooks(repo / ".git/hooks"),
            },
            "index": {"GIT_INDEX_FILE": self.repository["GIT_INDEX_FILE"]},
            "objects": {"GIT_OBJECT_DIRECTORY": str(self.public / "objects")},
            "hooks": hooks(self.root),
            "global push URL": {"GIT_CONFIG_GLOBAL": str(global_config)},
        }.items():
            with self.subTest(inherited=name), mock.patch.dict(os.environ, inherited):
                with self.assertRaisesRegex(RuntimeError, "can reach outside"):
                    git_fixture.require_inside(repo, folder)
        git("remote", "set-url", "--push", "origin", folder / "remote.git", cwd=repo)
        for url in ("https://example.invalid/repo.git", "git@example.invalid:repo.git", "../remote.git"):
            git("remote", "set-url", "origin", url, cwd=repo)
            with self.subTest(url=url), self.assertRaisesRegex(RuntimeError, "can reach outside"):
                git_fixture.require_inside(repo, folder)

    def test_every_test_that_creates_a_repository_is_isolated(self) -> None:
        found = {suffix: 0 for suffix in CREATES_REPOSITORY}
        for folder, subfolders, names in os.walk(ROOT):
            subfolders[:] = [name for name in subfolders if not name.startswith(".") and name not in SKIPPED_FOLDERS]
            for path in (Path(folder, name) for name in names if "test" in name):
                pattern = CREATES_REPOSITORY.get(path.suffix)
                if pattern is None or not pattern.search(text := path.read_text(encoding="utf-8")):
                    continue
                found[path.suffix] += 1
                if path.suffix == ".go":
                    isolated = (path.parent / "git_fixture_test.go").is_file()
                else:
                    isolated = ISOLATED[path.suffix].search(text) is not None
                self.assertTrue(isolated, f"{path.relative_to(ROOT)} runs Git with inherited settings")
        for suffix, count in found.items():
            self.assertTrue(count, f"no {suffix} fixture matched; the pattern is out of date")


if __name__ == "__main__":
    unittest.main()
