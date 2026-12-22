#!/usr/bin/env python3
"""Guard the one branch that cannot prove itself: absent jsonschema must fail.

The gate previously caught the ImportError and reported a parse-only pass, so a
schema that stopped matching its own registry stayed green for as long as the
package was missing from CI — which was always (HELM-374). Reintroducing that
`except ImportError: return None` would look harmless in review and would be
invisible in a green run, so it is asserted here instead.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

CHECKER = pathlib.Path(__file__).resolve().parent / "check_json_schemas.py"


class JsonSchemaGateFailsClosedTest(unittest.TestCase):
    def run_with_broken_jsonschema(self, shadow: pathlib.Path) -> subprocess.CompletedProcess[str]:
        # Inherit the environment and override only PYTHONPATH: a stripped env
        # loses locale and cert vars and makes this flaky on some runners.
        return subprocess.run(
            [sys.executable, str(CHECKER)],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(shadow)},
        )

    def assert_controlled_failure(self, result: subprocess.CompletedProcess[str]) -> None:
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, f"expected failure, got:\n{output}")
        self.assertIn(".github/schema-requirements.txt", output, "the failure must say how to fix it")

    def test_absent_package_is_an_error_not_a_downgraded_pass(self) -> None:
        with tempfile.TemporaryDirectory() as shadow:
            # Shadowing the real package is the only faithful way to reproduce a
            # runner that never installed it.
            (pathlib.Path(shadow) / "jsonschema.py").write_text(
                'raise ImportError("simulated absent package")\n', encoding="utf-8"
            )
            self.assert_controlled_failure(self.run_with_broken_jsonschema(pathlib.Path(shadow)))

    def test_partial_install_fails_before_the_first_schema_is_compiled(self) -> None:
        # Package imports, submodule does not. Checking only the package would
        # let this through and crash mid-walk with a traceback instead.
        with tempfile.TemporaryDirectory() as shadow:
            package = pathlib.Path(shadow) / "jsonschema"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            (package / "validators.py").write_text(
                'raise ImportError("simulated partial install")\n', encoding="utf-8"
            )
            result = self.run_with_broken_jsonschema(pathlib.Path(shadow))

        self.assert_controlled_failure(result)
        self.assertNotIn("Traceback", result.stderr)


GITHUB_EFFECTS = CHECKER.parents[2] / "protocols" / "json-schemas" / "effects" / "github"


class GitHubEffectArgumentFixturesTest(unittest.TestCase):
    """Each GitHub effect schema accepts its known-good fixture and rejects every
    known-bad one (TA §13.1): a schema that accepted anything, or nothing, fails
    here rather than in the gateway (HELM-753)."""

    def test_fixtures(self) -> None:
        import json

        import jsonschema

        schemas = sorted(GITHUB_EFFECTS.glob("*.v1.json"))
        self.assertEqual(len(schemas), 6, "expected all six governed GitHub effect schemas")
        for schema_path in schemas:
            stem = schema_path.name.removesuffix(".json")
            schema = json.loads(schema_path.read_text())
            validator = jsonschema.Draft202012Validator(schema)
            valid = GITHUB_EFFECTS / "examples" / f"{stem}.valid.json"
            errors = list(validator.iter_errors(json.loads(valid.read_text())))
            self.assertEqual(errors, [], f"{valid.name} must validate")
            invalid = sorted((GITHUB_EFFECTS / "examples").glob(f"{stem}.invalid-*.json"))
            self.assertGreaterEqual(len(invalid), 4, f"{stem} needs known-bad fixtures")
            for path in invalid:
                with self.subTest(fixture=path.name):
                    self.assertFalse(validator.is_valid(json.loads(path.read_text())), f"{path.name} must be rejected")


GATEWAY_CONFORMANCE = CHECKER.parents[2] / "protocols" / "conformance" / "gateway" / "v1"
REASON_CODES = CHECKER.parents[2] / "protocols" / "json-schemas" / "reason-codes" / "reason-codes-v1.json"


class GatewayConformanceScenariosTest(unittest.TestCase):
    """Every gateway conformance scenario validates against the scenario schema
    and names only registered reason codes, and the schema rejects a malformed
    scenario (HELM-751). The Go runner in core/pkg/gateway/conformance proves
    the expectations against the real gateway; this gate proves the shape a fake
    gateway reads."""

    def test_scenarios(self) -> None:
        import json

        import jsonschema

        schema = json.loads((GATEWAY_CONFORMANCE / "scenario.schema.json").read_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        validator = jsonschema.Draft202012Validator(schema)
        registered = {c["code"] for c in json.loads(REASON_CODES.read_text())["codes"]}
        scenarios = sorted((GATEWAY_CONFORMANCE / "scenarios").glob("*.json"))
        self.assertGreaterEqual(len(scenarios), 18, "the HELM-751 minimum set is 18 scenarios")

        def reason_codes(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "reason_code" and value:
                        yield value
                    yield from reason_codes(value)
            elif isinstance(node, list):
                for item in node:
                    yield from reason_codes(item)

        for path in scenarios:
            with self.subTest(scenario=path.name):
                scenario = json.loads(path.read_text())
                errors = [f"{list(e.absolute_path)}: {e.message}" for e in validator.iter_errors(scenario)]
                self.assertEqual(errors, [], f"{path.name} must validate")
                unregistered = set(reason_codes(scenario)) - registered
                self.assertEqual(unregistered, set(), f"{path.name} names unregistered reason codes")

        # Known bad: each mutation of a valid scenario is rejected.
        good = json.loads(scenarios[0].read_text())
        self.assertTrue(validator.is_valid(good))

        def mutated(edit):
            copy = json.loads(json.dumps(good))
            edit(copy)
            return copy

        def set_error_and_attempt(s):
            s["steps"][0]["expect"]["error"] = {"code": "not_found", "reason_code": ""}

        def bad_state(s):
            s["steps"][0]["expect"]["attempt"]["state"] = "APPROVED_ISH"

        def signed_token(s):
            s["tokens"]["propose-a"]["signature"] = "eyJ..."

        def control_with_rpc(s):
            s["steps"].append({"rpc": "GetAttempt", "request": {}, "expect": {}, "control": {"kind": "set_adapter", "observe": {"status": "ABSENT"}}})

        def not_sent_without_reason(s):
            s["fixtures"]["adapter"]["dispatch"] = {"status": "NOT_SENT"}

        for edit in (
            lambda s: s.pop("rule"),
            lambda s: s.update(id="GW-1"),
            lambda s: s["steps"][0].pop("expect"),
            set_error_and_attempt,
            bad_state,
            signed_token,
            control_with_rpc,
            not_sent_without_reason,
        ):
            with self.subTest(mutation=getattr(edit, "__name__", "lambda")):
                self.assertFalse(validator.is_valid(mutated(edit)), "a malformed scenario must be rejected")


class OneHomePerSchemaTest(unittest.TestCase):
    """One schema name must not live in two roots: the copies in
    schemas/effects drifted from the published ones and no gate noticed."""

    def check(self, *files: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            checker = root / "scripts" / "ci" / CHECKER.name
            checker.parent.mkdir(parents=True)
            checker.write_text(CHECKER.read_text())
            for name in ("schemas", "protocols/json-schemas", "protocols/specs"):
                (root / name).mkdir(parents=True)
            for index, name in enumerate(files):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{"$id": "urn:test:%d", "type": "object"}' % index)
            return subprocess.run([sys.executable, str(checker)], capture_output=True, text=True)

    def test_same_name_in_two_roots_fails(self) -> None:
        for first, second in (
            ("schemas/effects/a.v1.json", "protocols/json-schemas/effects/a.v1.json"),
            ("schemas/a.v1.schema.json", "protocols/json-schemas/effects/a.v1.json"),
            ("schemas/a/v1.json", "protocols/json-schemas/a/v1.schema.json"),
        ):
            with self.subTest(first=first, second=second):
                result = self.check(first, second)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"same schema name in two roots: {first} and {second}", result.stdout)

    def test_different_schemas_pass(self) -> None:
        for first, second in (
            ("protocols/json-schemas/x/a.v1.json", "protocols/json-schemas/y/a.v1.json"),
            ("schemas/a/v1.json", "protocols/json-schemas/b/v1.json"),
        ):
            with self.subTest(first=first, second=second):
                result = self.check(first, second)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
