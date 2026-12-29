#!/usr/bin/env python3
"""Tests for check_model_names.py."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_model_names as check  # noqa: E402

PAGES = json.loads((check.ROOT / check.LIST).read_text())


def named(text: str, kept: set[str] | None = None) -> list[str]:
    return check.problems({"a.yaml": text}, PAGES, {"a.yaml": kept} if kept else {})


class ModelNames(unittest.TestCase):
    def test_a_model_that_ends_is_refused(self) -> None:
        for name in ("claude-sonnet-4-20250514", "gemini-2.0-flash", "gpt-4o", "codex-mini-latest",
                     "openai/gpt-4o", "GPT-4o", "gpt-4o-2024-08-06", "claude-3-7-sonnet-20250219", "o3"):
            with self.subTest(name):
                self.assertEqual(len(named(f"x: 1\nmodel: {name}\n")), 1, named(f"model: {name}"))
        self.assertIn("a.yaml:2: gpt-4o ends on 2027-01-14", named("x: 1\nmodel: gpt-4o\n")[0])

    def test_a_current_model_passes(self) -> None:
        for name in ("claude-sonnet-5-6", "claude-opus-4-9", "gemini-3.8-flash", "gpt-6.2-sol", "gpt-4o.example", "my-gpt-4o"):
            with self.subTest(name):
                self.assertEqual(named(f"model: {name}\n"), [])
        self.assertEqual(named("o3 := points[3]\n"), [])

    def test_a_kept_name_is_kept_only_while_it_is_there(self) -> None:
        self.assertEqual(named("model: gpt-4o\n", {"gpt-4o"}), [])
        self.assertEqual(len(named("model: gpt-4o-mini\n", {"gpt-4o"})), 2)

    def test_history_may_keep_its_names(self) -> None:
        for file in ("CHANGELOG.md", "core/a_test.go", "core/testdata/a.json", "reference_packs/a.json", check.LIST):
            self.assertTrue(check.HISTORY.search(file), file)
        for file in ("examples/starters/openai/helm.yaml", "docs/latest.md", "core/contest.go"):
            self.assertFalse(check.HISTORY.search(file), file)

    def test_every_page_and_day_is_whole(self) -> None:
        for page, one in PAGES.items():
            self.assertRegex(page, r"^https://")
            for day in (one["read"], *one["ends"]):
                self.assertRegex(day, r"^\d{4}-\d\d-\d\d$")


if __name__ == "__main__":
    unittest.main()
