#!/usr/bin/env python3
"""Refuse a model whose maker has named its last day.

retired_models.json holds those models by the page that says so. The check asks
no network and reads no clock: a listed name fails from the day it is listed.
Tests, the changelog and recorded evidence may keep the names they were made with.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LIST = "scripts/ci/retired_models.json"
HISTORY = re.compile(
    r"(^|/)(tests?|testdata|fixtures)/|_test\.\w+$|(^|/)test_[^/]+$|\.test\.\w+$"
    r"|(^|/)CHANGELOG\.md$|^reference_packs/"
    r"|^scripts/ci/(retired_models\.json|check_model_names\.py)$"
)
# Files outside those that name such a model for a reason, and the names they may keep.
KEPT = {
    # The recorded comparison that this guide tells of, and its configuration.
    "docs/guides/savings-evidencepack-walkthrough.md": {"gpt-4.1", "gpt-4.1-nano"},
    "examples/spend-proxy/dogfood.inference-net.config.json": {"gpt-4.1", "gpt-4.1-mini", "gpt-4.1-nano"},
    # The dearest image price a maker has documented bounds every image.
    "core/pkg/gateway/modelbound/bound.go": {"gpt-4o-mini"},
    "docs/architecture/model-gateway.md": {"gpt-4o-mini"},
}


def retired(pages: dict) -> dict[str, tuple[str, str]]:
    """Every listed model with its last day and the page that says so."""
    return {name.lower(): (day, page) for page, one in pages.items() for day, names in one["ends"].items() for name in names}


def pattern(names) -> re.Pattern[str]:
    """A listed name that stands alone, with a date, or as "-latest".

    Two letters such as "o3" are an id in many files, so they count only on a
    line that says "model" before them.
    """
    def either(some) -> str:
        return "|".join(re.escape(name) for name in sorted(some, key=len, reverse=True)) or r"(?!)"

    end = r"(?:-\d{8}|-\d{4}-\d\d-\d\d|-latest)?(?![\w-]|\.\w)"
    long, short = [n for n in names if len(n) > 2], [n for n in names if len(n) <= 2]
    return re.compile(rf"(?<![\w.-])({either(long)}){end}|model[^\n]*?(?<![\w.-])({either(short)}){end}", re.IGNORECASE)


def problems(texts: dict[str, str], pages: dict, kept: dict[str, set[str]]) -> list[str]:
    ends = retired(pages)
    names = pattern(ends)
    found: dict[str, dict[str, int]] = {}
    for file, text in texts.items():
        for match in names.finditer(text):
            name = (match[1] or match[2]).lower()
            found.setdefault(file, {}).setdefault(name, text.count("\n", 0, match.end()) + 1)
    lines = [
        f"{file}:{line}: {name} ends on {ends[name][0]}, says {ends[name][1]}. Name the maker's current model."
        for file, those in sorted(found.items())
        for name, line in those.items()
        if name not in kept.get(file, ())
    ]
    lines += [
        f"{file}: {name} is gone. Delete it from KEPT in scripts/ci/check_model_names.py."
        for file, those in sorted(kept.items())
        for name in sorted(those - set(found.get(file, ())))
    ]
    return lines


def main() -> int:
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    texts = {}
    for file in filter(None, listed.split("\0")):
        path = ROOT / file
        if HISTORY.search(file) or path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" not in data:
            texts[file] = data.decode("utf-8", "replace")
    failures = problems(texts, json.loads((ROOT / LIST).read_text()), KEPT)
    if failures:
        print("Models that end are still named:")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print(f"No model that ends is named in {len(texts)} files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
