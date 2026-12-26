#!/usr/bin/env python3
"""Guard tag-release validation, provenance, and no-fanout invariants.

quantum_posture: this text-level contract test checks classical cosign and
checksum workflow wiring; it implements no cryptographic control or
post-quantum assurance.
"""
from __future__ import annotations

import importlib.util
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "release.yml"
REHEARSAL_WORKFLOW = WORKFLOWS / "release-rehearsal.yml"
DEV_IMAGE_WORKFLOW = WORKFLOWS / "dev-image.yml"
WORKFLOW_SCRIPTS = ROOT / "scripts" / "release" / "workflow"
WORKFLOW_SCRIPT_COMMAND = re.compile(
    r"bash (?:\.release-workflow/)?((?:\.\./)*scripts/release/workflow/[a-z0-9_]+\.sh)"
)
VERSION_SURFACES = ROOT / "release" / "version-surfaces.yaml"
MAKEFILE = ROOT / "Makefile"
STAGE_RELEASE_ASSETS = ROOT / "scripts" / "release" / "stage_release_assets.sh"
RELEASE_SMOKE = ROOT / "scripts" / "ci" / "release_smoke.sh"
DEADCODE_ROOTS = ROOT / "scripts" / "ci" / "deadcode-roots.txt"
RECEIPT_VERIFY_CHECKER = ROOT / "scripts" / "release" / "check_receipt_verify_assets.py"
MAVEN_RETRY = ROOT / "scripts" / "ci" / "maven_retry.sh"


def receipt_verify_assets() -> tuple[str, ...]:
    """The asset names the release gate checks; every release surface must agree."""
    spec = importlib.util.spec_from_file_location("check_receipt_verify_assets", RECEIPT_VERIFY_CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return tuple(module.ASSETS)


TAG_RELEASE_MUTATION_JOBS = frozenset(
    {
        "artifacthub-repo",
        "binaries",
        "chart",
        "container",
        "cosign-binaries",
        "cosign-container",
        "crates-sdk",
        "github-release",
        "go-sdk-tag",
        "homebrew",
        "maven-sdk",
        "npm-sdk",
        "post-release-version-drift",
        "python-sdk",
        "slsa-provenance",
    }
)

# HELM-733: release.yml has no non-release publisher. The dev-grade dev-sha
# lane lives in dev-image.yml, so its keyless signatures never carry the
# release.yml identity that the verification recipes accept.
NON_RELEASE_MUTATION_JOB_EXEMPTIONS: frozenset[str] = frozenset()

# These source markers classify every current externally mutating job. Keeping
# the classification here makes a new publisher fail closed until its
# validation dependency is deliberately reviewed (or it is documented as a
# non-release exemption above).
EXTERNAL_MUTATION_MARKERS = (
    "bash scripts/release/publish_go_module_tags.sh",
    "actions/attest-build-provenance@",
    "cosign sign",
    "gh release upload ",
    "gh workflow run ",
    "git push ",
    "helm push ",
    "mvn --batch-mode deploy",
    "npm publish ",
    "oras push ",
    "push: true",
    "pypa/gh-action-pypi-publish@",
    "run: cargo publish",
    "uses: slsa-framework/slsa-github-generator/",
    "softprops/action-gh-release@",
)

# Every tag-release mutation runs only after these jobs pass. No job waits for a
# person: automated validation is the only gate (owner policy 2026-09-24).
RELEASE_VALIDATION_JOBS = frozenset(
    {
        "benchmark-pin",
        "deployment-smoke",
        "kind-smoke",
        "release-preflight",
        "release-smoke",
        "reproducibility-check",
        "validate",
        "version-contract",
    }
)

# Human-approval and single-attempt gates that were removed and must not return.
REMOVED_GATE_MARKERS = (
    "release-authority",
    "HELM_RELEASE_AUTHORITY_ARMED",
    "github.actor ==",
    "github.triggering_actor ==",
    "github.run_attempt",
    "/approvals",
)

# npm, PyPI and crates.io publish through OIDC trusted publishing, so no
# workflow may read a long-lived registry token secret.
LONG_LIVED_REGISTRY_TOKEN_SECRETS = (
    "CARGO_REGISTRY_TOKEN",
    "CRATES_TOKEN",
    "NODE_AUTH_TOKEN",
    "NPM_TOKEN",
    "PYPI_API_TOKEN",
    "PYPI_TOKEN",
)

# Maven Central has no OIDC trusted publishing. Its credentials and the
# release evidence/Homebrew credentials belong to tag-only environments.
# A job reading one of these names must declare the environment that holds it.
PROTECTED_SECRET_ENVIRONMENTS = {
    "MAVEN_USERNAME": "maven-central",
    "MAVEN_PASSWORD": "maven-central",
    "MAVEN_GPG_PRIVATE_KEY": "maven-central",
    "MAVEN_GPG_PASSPHRASE": "maven-central",
    "HELM_EVIDENCE_KMS_KEY_ID": "release-production",
    "HELM_EVIDENCE_KMS_PUBLIC_KEY_HEX": "release-production",
    "HELM_EVIDENCE_KMS_SIGN_COMMAND": "release-production",
    "HELM_RELEASE_EVIDENCE_STORAGE_WITNESS_COMMAND": "release-production",
    "HOMEBREW_TAP_TOKEN": "release-production",
}

SECRET_REFERENCE = re.compile(
    r"\bsecrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\])",
    re.IGNORECASE,
)


def secret_names(body: str) -> set[str]:
    return {(match[1] or match[2]).upper() for match in SECRET_REFERENCE.finditer(body)}


class ReleaseWorkflowContractTest(unittest.TestCase):
    def test_complete_github_release_becomes_latest(self) -> None:
        job = self.job("github-release")
        self.assertIn("version-status", self.job_needs("github-release"))
        self.assertIn("draft: false", job)
        self.assertIn("prerelease: false", job)
        self.assertIn("make_latest: true", job)

    def test_pre_release_registry_receipt_waits_without_bypassing_failure(self) -> None:
        job = self.job("version-status")
        check = self.workflow_script(job, "Check published lockstep channels before GitHub Release")
        self.assertIn("timeout-minutes: 40", job)
        self.assertIn("--npm-propagation-timeout 900", check)
        self.assertIn("--pypi-propagation-timeout 900", check)
        self.assertNotIn("--report", job + check)
        self.assertNotIn("continue-on-error", job)
        self.assertNotIn("|| true", job + check)
        for surface in ("ghcr-image", "ghcr-chart", "npm-sdk", "pypi-sdk", "crates-sdk", "go-proxy-sdk"):
            self.assertIn(f"--only {surface}", check)

    def test_slsa_is_verified_before_github_publication(self) -> None:
        producer = self.job("slsa-provenance")
        self.assertIn("generator_generic_slsa3.yml@v2.1.0", producer)
        self.assertIn("upload-assets: false", producer)
        self.assertNotIn("github-release", self.job_needs("slsa-provenance"))
        self.assertIn("verify-slsa", self.job_needs("github-release"))
        self.assertIn("slsa-provenance", self.job_needs("verify-slsa"))
        for publisher in ("container", "go-sdk-tag", "npm-sdk", "python-sdk",
                          "crates-sdk", "maven-sdk"):
            self.assertIn("verify-slsa", self.job_needs(publisher))
        verifier = self.job("verify-slsa")
        verifier_job = yaml.load(verifier, Loader=yaml.BaseLoader)
        self.assertEqual(verifier_job["permissions"], {"actions": "read", "contents": "read"})
        self.assert_release_helper_checkout(verifier_job, "verify_slsa.sh")
        verify_step = "Verify standard SLSA policy and exact source binding"
        self.assertIn("run: bash .release-workflow/scripts/release/workflow/verify_slsa.sh",
                      self.step(verifier, verify_step))
        script = self.workflow_script(verifier, verify_step)
        for marker in ("slsa-verifier verify-artifact dist/SHA256SUMS.txt",
                       '--source-tag "$GITHUB_REF_NAME"',
                       "--source-uri github.com/Mindburn-Labs/helm-ai-kernel",
                       "--provenance-path slsa-provenance/multiple.intoto.jsonl",
                       "cosign verify-blob-attestation dist/SHA256SUMS.txt",
                       "--bundle slsa-provenance/multiple.intoto.jsonl",
                       '--certificate-github-workflow-sha "$GITHUB_SHA"',
                       '--certificate-github-workflow-ref "$GITHUB_REF"',
                       '--certificate-github-workflow-repository "$GITHUB_REPOSITORY"',
                       "--certificate-oidc-issuer https://token.actions.githubusercontent.com",
                       "generator_generic_slsa3.yml@refs/tags/v2.1.0",
                       "sha256sum --check SHA256SUMS.txt"):
            self.assertIn(marker, script)
        self.assertLess(verifier.index("path: slsa-provenance/"), verifier.index(f"name: {verify_step}"))
        self.assertLess(verifier.index(f"name: {verify_step}"), verifier.index("name: verified-slsa-provenance"))
        self.assertNotIn("continue-on-error", verifier + script)
        self.assertNotIn("|| true", verifier + script)
        self.assertIn("python3 scripts/release/check_docs_readiness.py",
                      self.job("release-preflight"))
        self.assertIn("commits/v2.1.0", self.job("release-preflight"))
        self.assertIn("f7dd8c54c2067bafc12ca7a55595d5ee9b75204a", self.job("release-preflight"))

    def test_container_signing_uses_the_build_digests(self) -> None:
        signing = self.job("cosign-container")
        signing_job = yaml.load(signing, Loader=yaml.BaseLoader)
        self.assertEqual(signing_job["permissions"],
                         {"contents": "read", "id-token": "write", "packages": "write"})
        self.assertEqual(self.job_needs("cosign-container"), {"container"})
        self.assert_release_helper_checkout(signing_job, "sign_container_image.sh")
        for variant, output in (("main", "image-digest"), ("slim", "slim-digest")):
            name = f"Sign {variant} image keyless"
            step = self.step(signing, name)
            self.assertIn("COSIGN_EXPERIMENTAL: \"1\"", step)
            self.assertIn(f"IMAGE_DIGEST: ${{{{ needs.container.outputs.{output} }}}}", step)
            self.assertIn("run: bash .release-workflow/scripts/release/workflow/sign_container_image.sh", step)
            script = self.workflow_script(signing, name)
            self.assertIn('cosign sign --yes "${REGISTRY}/${IMAGE_NAME}@${IMAGE_DIGEST:?', script)
            self.assertNotIn("|| true", script)
        self.assertNotIn("continue-on-error", signing)

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.job_blocks = cls.workflow_job_blocks(cls.workflow)

    @staticmethod
    def workflow_job_blocks(workflow: str) -> dict[str, str]:
        jobs = workflow.split("\njobs:\n", 1)[1]
        return {
            match.group("name"): match.group("body")
            for match in re.finditer(
                r"^  (?P<name>[A-Za-z0-9_-]+):\n"
                r"(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                jobs,
                re.MULTILINE | re.DOTALL,
            )
        }

    def job(self, name: str) -> str:
        self.assertIn(name, self.job_blocks, f"missing {name} job")
        return self.job_blocks[name]

    def job_needs(self, name: str) -> set[str]:
        lines = self.job(name).splitlines()
        for index, line in enumerate(lines):
            if not line.startswith("    needs:"):
                continue
            value = line.removeprefix("    needs:").strip()
            if value.startswith("[") and value.endswith("]"):
                return {item.strip() for item in value[1:-1].split(",") if item.strip()}
            if value:
                return {value}

            needs: set[str] = set()
            for child in lines[index + 1 :]:
                if child.startswith("      - "):
                    needs.add(child.removeprefix("      - ").strip())
                    continue
                break
            return needs
        return set()

    def job_if(self, name: str) -> str:
        match = re.search(
            r"^    if:\s*(?P<inline>[^\n]*)\n(?P<block>(?:      [^\n]*\n)*)",
            self.job(name),
            re.MULTILINE,
        )
        self.assertIsNotNone(match, f"missing job-level if for {name}")
        assert match is not None
        return "\n".join((match.group("inline"), match.group("block")))

    def workflow_script_sources(self, job: str, step_name: str | None = None) -> list[str]:
        sources = []
        for step in yaml.load(job, Loader=yaml.BaseLoader).get("steps", []):
            if step_name is not None and step.get("name") != step_name:
                continue
            for line in step.get("run", "").splitlines():
                match = WORKFLOW_SCRIPT_COMMAND.fullmatch(line)
                if match is None:
                    continue
                path = (ROOT / step.get("working-directory", ".") / match[1]).resolve()
                self.assertEqual(path.parent, WORKFLOW_SCRIPTS)
                self.assertTrue(path.is_file(), f"{step.get('name')} references missing script {path}")
                sources.append(path.read_text(encoding="utf-8"))
        return sources

    def workflow_script(self, job: str, step_name: str) -> str:
        sources = self.workflow_script_sources(job, step_name)
        self.assertEqual(len(sources), 1, f"{step_name} must call a checked-in release script")
        return sources[0]

    def assert_release_helper_checkout(self, job: dict, script: str) -> None:
        steps = job["steps"]
        checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(checkouts, [steps[0]])
        self.assertEqual(steps[0], {
            "name": "Checkout release helper",
            "uses": "actions/checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd",
            "with": {
                "ref": "${{ github.workflow_sha }}",
                "path": ".release-workflow",
                "sparse-checkout": f"/scripts/release/workflow/{script}",
                "sparse-checkout-cone-mode": "false",
                "persist-credentials": "false",
            },
        })

    def external_mutation_jobs(self) -> set[str]:
        return {
            name
            for name, body in self.job_blocks.items()
            if any(
                marker in source
                for source in (body, *self.workflow_script_sources(body))
                for marker in EXTERNAL_MUTATION_MARKERS
            )
        }

    def step(self, job: str, name: str) -> str:
        match = re.search(
            rf"^      - name: {re.escape(name)}\n"
            r"(?P<body>.*?)(?=^      - (?:name:|uses:)|\Z)",
            job,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, f"missing {name} step")
        assert match is not None
        return match.group("body")

    def assert_post_release_status_safety(self, post_release: str) -> None:
        for step_name in (
            "Wait for published version convergence",
            "Check full published version status",
        ):
            self.assertIn(
                "GITHUB_TOKEN: ${{ github.token }}",
                self.step(post_release, step_name),
                f"{step_name} must use authenticated GitHub API requests",
            )

        upload = self.step(
            post_release,
            "Replace release version status with full post-release status",
        )
        self.assertRegex(
            upload,
            r"(?m)^        if: success\(\)$",
            "failed convergence must not clobber the passing release receipt",
        )

    def transitive_needs(self, name: str) -> set[str]:
        seen: set[str] = set()
        pending = list(self.job_needs(name))
        while pending:
            need = pending.pop()
            if need not in seen:
                seen.add(need)
                pending.extend(self.job_needs(need))
        return seen

    def test_each_image_build_labels_its_exact_source(self) -> None:
        container = self.job("container")
        for name in ("Build and push main image", "Build and push slim image"):
            match = re.search(
                rf"^        name: {re.escape(name)}\n(?P<body>.*?)(?=^      -|\Z)",
                container, re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing {name} step")
            assert match is not None
            build = match.group("body")
            self.assertIn("org.opencontainers.image.source=${{ github.server_url }}/${{ github.repository }}", build)
            self.assertIn("org.opencontainers.image.revision=${{ github.sha }}", build)
            self.assertIn("org.opencontainers.image.version=${{ github.ref_name }}", build)

    def test_images_have_signed_exact_digest_provenance(self) -> None:
        container = self.job("container")
        self.assertIn("attestations: write", container)
        for variant, push_id in (("main", "push"), ("slim", "push-slim")):
            attestation = self.step(container, f"Attest {variant} image provenance")
            self.assertIn("actions/attest-build-provenance@", attestation)
            self.assertIn("subject-name: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}", attestation)
            self.assertIn("subject-digest: ${{ steps." + push_id + ".outputs.digest }}", attestation)
            self.assertIn("push-to-registry: true", attestation)
            self.assertNotIn("continue-on-error", attestation)
        verification = self.workflow_script(container, "Verify image provenance")
        for binding in (
            'oci://${REGISTRY}/${IMAGE_NAME}@${digest}',
            '--repo "${GITHUB_REPOSITORY}"',
            'release.yml@${GITHUB_REF}',
            '--source-digest "${GITHUB_SHA}"',
            '--source-ref "${GITHUB_REF}"',
            '--predicate-type https://slsa.dev/provenance/v1',
        ):
            self.assertIn(binding, verification)
        self.assertIn("container", self.transitive_needs("github-release"))

    def test_release_has_no_human_or_single_attempt_gate(self) -> None:
        self.assertNotIn("release-authority", self.job_blocks)
        scripts = [
            source
            for job in self.job_blocks.values()
            for source in self.workflow_script_sources(job)
        ]
        for marker in REMOVED_GATE_MARKERS:
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.workflow)
                for script in scripts:
                    self.assertNotIn(marker, script)

    def test_preflight_binds_the_live_annotated_tag_object(self) -> None:
        # A push payload's `after` value is the annotated tag OBJECT's SHA
        # (observed on v0.8.5 run 34246001234, 2026-09-08), while github.sha is
        # the commit. The preflight binds the pushed object to the live ref, and
        # the ref's target commit to the workflow commit.
        preflight = self.job("release-preflight")
        step_name = "Bind this run to the live annotated tag and pushed commit"
        step = self.step(preflight, step_name)
        binding = self.workflow_script(preflight, step_name)
        self.assertIn("PUSH_COMMIT: ${{ github.event.after }}", step)
        self.assertIn("WORKFLOW_COMMIT: ${{ github.sha }}", step)
        self.assertNotIn(
            'if [ "${PUSH_COMMIT}" != "${WORKFLOW_COMMIT}" ]; then',
            binding,
        )
        self.assertIn(
            'if [ "${PUSH_COMMIT}" != "${live_tag_object}" ]; then',
            binding,
        )
        self.assertIn(
            'gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${GITHUB_REF_NAME}"',
            binding,
        )
        self.assertIn('if [ "${ref_type}" != "tag" ]; then', binding)
        self.assertIn(
            'gh api "repos/${GITHUB_REPOSITORY}/git/tags/${live_tag_object}"',
            binding,
        )
        self.assertIn('if [ "${target_type}" != "commit" ]; then', binding)
        self.assertIn(
            'if [ "${target_commit}" != "${WORKFLOW_COMMIT}" ]; then',
            binding,
        )

    def test_every_tag_release_mutation_runs_after_all_release_validation(self) -> None:
        detected = self.external_mutation_jobs()
        self.assertEqual(
            detected,
            TAG_RELEASE_MUTATION_JOBS | NON_RELEASE_MUTATION_JOB_EXEMPTIONS,
            "external mutation classification changed; review the new job before publication",
        )

        for job_name in sorted(TAG_RELEASE_MUTATION_JOBS):
            with self.subTest(job=job_name):
                missing = RELEASE_VALIDATION_JOBS - self.transitive_needs(job_name)
                self.assertFalse(missing, f"{job_name} can publish before {sorted(missing)} pass")

    def test_registry_publishers_use_trusted_publishing(self) -> None:
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            text = path.read_text(encoding="utf-8")
            for secret in LONG_LIVED_REGISTRY_TOKEN_SECRETS:
                with self.subTest(workflow=path.name, secret=secret):
                    self.assertNotIn(secret, secret_names(text))
        self.assertNotIn("NODE_AUTH_TOKEN", self.workflow)

        npm = self.job("npm-sdk")
        self.assertIn("id-token: write", npm)
        self.assertIn("npm install --global npm@11.", npm)
        self.assertIn("npm publish --access public", npm)

        python = self.job("python-sdk")
        self.assertIn("id-token: write", python)
        self.assertIn("pypa/gh-action-pypi-publish@", python)
        self.assertNotIn("password:", python)

        crates = self.job("crates-sdk")
        self.assertIn("id-token: write", crates)
        self.assertIn("rust-lang/crates-io-auth-action@", crates)
        self.assertIn("CARGO_REGISTRY_TOKEN: ${{ steps.crates-auth.outputs.token }}", crates)

        # The single trusted-publisher workflow: no second publisher may exist.
        for duplicate in ("npm-publish.yml", "python-publish.yml", "crates-publish.yml", "maven-publish.yml"):
            with self.subTest(duplicate=duplicate):
                self.assertFalse((WORKFLOWS / duplicate).exists())

    def assert_python_gates_canonical_publishers(self) -> None:
        # Building and signing internal evidence may remain parallel. Public
        # SDK/image/chart/tag publishers must wait for a real Python publish.
        internal_evidence = {"binaries", "cosign-binaries", "slsa-provenance"}
        publishers = TAG_RELEASE_MUTATION_JOBS - internal_evidence - {"python-sdk"}
        self.assertTrue({"binaries", "verify-slsa"}.issubset(
            self.job_needs("python-sdk")))
        self.assertFalse(RELEASE_VALIDATION_JOBS - self.transitive_needs("python-sdk"))
        for name in self.job_blocks:
            self.assertNotIn(name, self.transitive_needs(name), f"dependency cycle at {name}")
        for name in sorted(publishers):
            self.assertIn("python-sdk", self.transitive_needs(name), name)
            if name == "post-release-version-drift":
                condition = self.job_if(name)
                self.assertIn("needs.github-release.result == 'success'", condition)
                self.assertNotIn("||", condition)
                self.assertNotIn("!", condition)
            else:
                self.assertNotRegex(self.job(name), r"(?m)^    if:",
                                    f"{name} must retain default failed/skipped dependency handling")
        python = self.job("python-sdk")
        self.assertNotIn("skip-existing", python)
        self.assertNotRegex(self.step(python, "Publish"), r"(?m)^        if:")
        self.assertIn(
            "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086",
            python,
        )

    def test_python_publish_gates_canonical_publishers(self) -> None:
        self.assert_python_gates_canonical_publishers()

    def test_python_publish_guard_rejects_dependency_bypasses(self) -> None:
        original = self.job_blocks
        mutations = {
            "missing Python prerequisite": (
                "container", original["container"].replace(
                    ", python-sdk]", "]", 1)),
            "failed dependency override": (
                "container", "    if: always()\n" + original["container"]),
            "skipped dependency override": (
                "npm-sdk", "    if: ${{ !cancelled() }}\n" + original["npm-sdk"]),
            "missing SLSA validation": (
                "python-sdk", original["python-sdk"].replace(
                    ", verify-slsa]", "]", 1)),
            "dependency cycle": (
                "python-sdk", original["python-sdk"].replace(
                    ", verify-slsa]", ", verify-slsa, container]", 1)),
            "skipped Python publish": (
                "python-sdk", original["python-sdk"].replace(
                    "      - name: Publish\n", "      - name: Publish\n        if: false\n", 1)),
            "skip existing Python upload": (
                "python-sdk", original["python-sdk"].replace(
                    "          packages-dir: sdk/python/dist/\n",
                    "          packages-dir: sdk/python/dist/\n          skip-existing: true\n", 1)),
        }
        try:
            for label, (name, body) in mutations.items():
                with self.subTest(mutation=label):
                    self.job_blocks = {**original, name: body}
                    with self.assertRaises(AssertionError):
                        self.assert_python_gates_canonical_publishers()
        finally:
            self.job_blocks = original

    def test_python_version_collision_cannot_skip_the_real_publisher(self) -> None:
        check = self.workflow_script(self.job("python-sdk"), "Check existing package version")
        match = re.search(
            r'python - "\$PACKAGE_VERSION" <<\'PY\'\n(?P<script>.*?)^PY$',
            check, re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        script = textwrap.dedent(match.group("script"))
        version = "0.11.3"
        with patch("sys.argv", ["version-check", version]):
            with patch("urllib.request.urlopen", return_value=io.BytesIO(
                    json.dumps({"info": {"version": version}}).encode())):
                with self.assertRaises(SystemExit) as collision:
                    exec(compile(script, "pypi-version-check", "exec"), {})
                self.assertNotEqual(collision.exception.code, 0)
            missing = urllib.error.HTTPError("https://pypi.org/", 404, "missing", None, None)
            with patch("urllib.request.urlopen", side_effect=missing):
                with self.assertRaises(SystemExit) as available:
                    exec(compile(script, "pypi-version-check", "exec"), {})
                self.assertEqual(available.exception.code, 0)
            unavailable = urllib.error.HTTPError("https://pypi.org/", 503, "unavailable", None, None)
            with patch("urllib.request.urlopen", side_effect=unavailable):
                with self.assertRaises(urllib.error.HTTPError):
                    exec(compile(script, "pypi-version-check", "exec"), {})

    def test_release_workflow_runs_only_on_version_tag_pushes(self) -> None:
        # Every keyless signature and SLSA attestation minted by release.yml
        # carries `release.yml@<triggering ref>`. With a tag-only trigger that
        # ref is always refs/tags/v*, which is what the recipes pin.
        trigger = re.search(r"^on:\n(?P<body>(?:[ #][^\n]*\n|\n)*)", self.workflow, re.MULTILINE)
        self.assertIsNotNone(trigger, "release.yml must declare its triggers")
        assert trigger is not None
        body = "\n".join(
            line for line in trigger.group("body").splitlines() if line.strip() and not line.lstrip().startswith("#")
        )
        self.assertEqual(body, '  push:\n    tags: ["v*"]')
        self.assertNotIn("workflow_dispatch:", self.workflow.split("\njobs:\n", 1)[0])
        self.assertNotIn("container-sha", self.job_blocks)
        self.assertNotIn("dev-sha-", self.workflow)

    def test_dev_sha_lane_signs_under_its_own_workflow_identity(self) -> None:
        dev = DEV_IMAGE_WORKFLOW.read_text(encoding="utf-8")
        triggers = dev.split("\njobs:\n", 1)[0]
        self.assertIn("on:\n  workflow_dispatch:\n", triggers)
        self.assertNotIn("push:", triggers)
        self.assertNotIn("pull_request", triggers)
        self.assertIn(
            "if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'",
            dev,
        )
        self.assertIn("No successful CI (ci.yml) run for ${SOURCE_SHA}", dev)
        self.assertIn("${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:dev-sha-${{ inputs.source_sha }}", dev)
        self.assertNotIn("${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:sha-", dev)
        self.assertNotIn("${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:v", dev)
        self.assertIn("dev.mindburn.build-grade=dev", dev)
        self.assertIn("cosign sign --yes", dev)
        self.assertNotIn("release-production", dev)

    def test_main_chart_catalog_matches_the_packaged_development_image(self) -> None:
        image = "ghcr.io/mindburn-labs/helm-ai-kernel:main-20000101000000-abcdef0"
        source = ROOT / "deploy/helm-chart"
        before = {p.relative_to(source): p.read_bytes() for p in source.rglob("*") if p.is_file()}
        dev = DEV_IMAGE_WORKFLOW.read_text(encoding="utf-8")
        step = dev.split("      - name: Package, push and sign the prerelease chart\n", 1)[1]
        commands = textwrap.dedent(step.split("        run: |\n", 1)[1])
        # Execute the real workflow's local packaging prefix. No registry or
        # signing command is needed to inspect the resulting chart archive.
        commands = commands.split("helm registry login", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp)
            shutil.copytree(source, fixture / "deploy/helm-chart")
            (fixture / "scripts/release").mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/release/prepare_dev_chart.py", fixture / "scripts/release")
            (fixture / "VERSION").write_text("0.11.1\n", encoding="utf-8")
            env = dict(os.environ, REGISTRY="ghcr.io", IMAGE_NAME="mindburn-labs/helm-ai-kernel",
                       MAIN_TAG=image.rsplit(":", 1)[1], TS="20000101000000")
            packaged = subprocess.run(["bash", "-c", commands], cwd=fixture, env=env,
                                      text=True, capture_output=True)
            self.assertEqual(packaged.returncode, 0, packaged.stdout + packaged.stderr)
            fixture_source = fixture / "deploy/helm-chart"
            self.assertEqual(before, {p.relative_to(fixture_source): p.read_bytes()
                                      for p in fixture_source.rglob("*") if p.is_file()})
            archive = fixture / "dist/chart/helm-ai-kernel-0.11.1-main.20000101000000.tgz"
            with tarfile.open(archive) as chart:
                metadata = yaml.safe_load(chart.extractfile("helm-ai-kernel/Chart.yaml"))
                packaged_values = yaml.safe_load(chart.extractfile("helm-ai-kernel/values.yaml"))
            # The development chart generates a per-install receipt seed, so an
            # install that follows charts-dev with no receipt values keeps
            # starting the gateway; the release chart does not.
            self.assertIs(packaged_values["gateway"]["receipts"]["autoSeed"], True)
            source_values = yaml.safe_load((source / "values.yaml").read_text(encoding="utf-8"))
            self.assertIs(source_values["gateway"]["receipts"]["autoSeed"], False)
            self.assertEqual(metadata["version"], "0.11.1-main.20000101000000")
            self.assertEqual(metadata["appVersion"], image.rsplit(":", 1)[1])
            annotations = metadata["annotations"]
            self.assertEqual(annotations["artifacthub.io/prerelease"], "true")
            self.assertEqual(yaml.safe_load(annotations["artifacthub.io/images"]), [
                {"name": "helm-ai-kernel", "image": image, "platforms": ["linux/arm64"]},
            ])
            self.assertIn(image, annotations["artifacthub.io/changes"])
            rendered = subprocess.run(["helm", "template", "dev", str(archive)],
                                      text=True, capture_output=True)
            self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
            deployments = [d for d in yaml.safe_load_all(rendered.stdout) if d and d.get("kind") == "Deployment"]
            self.assertTrue(any(c["image"] == image for d in deployments
                                for c in d["spec"]["template"]["spec"]["containers"]))
            gateway_values = [
                "gateway.enabled=true", "gateway.tls.existingSecret=gw-tls",
                "gateway.controlPlaneIdentity.jwksURL=https://cp.example.internal/jwks",
                "gateway.controlPlaneIdentity.issuer=https://cp.example.internal",
                "gateway.controlPlaneIdentity.audience=helm-gateway:dev",
                "gateway.controlPlaneIdentity.actor=spiffe://helm/control-plane",
                "gateway.database.existingSecret=gw-db",
                "gateway.networkPolicy.controlPlane.namespaceSelector.matchLabels.helm-cp=enabled",
                "gateway.networkPolicy.database.to[0].ipBlock.cidr=10.20.30.40/32",
            ]
            gateway_args = [arg for value in gateway_values for arg in ("--set", value)]
            dev_gateway = subprocess.run(["helm", "template", "dev", str(archive), *gateway_args],
                                         text=True, capture_output=True)
            self.assertEqual(dev_gateway.returncode, 0, dev_gateway.stdout + dev_gateway.stderr)
            self.assertIn("# Source: helm-ai-kernel/templates/gateway-receipts-secret.yaml", dev_gateway.stdout)
            release_gateway = subprocess.run(["helm", "template", "release", str(source), *gateway_args],
                                             text=True, capture_output=True)
            self.assertNotEqual(release_gateway.returncode, 0)
            self.assertIn("requires gateway.receipts.existingSecret", release_gateway.stderr)
        self.assertEqual(before, {p.relative_to(source): p.read_bytes() for p in source.rglob("*") if p.is_file()})

    def test_dev_chart_staging_refuses_release_images_and_missing_catalog_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "chart"
            shutil.copytree(ROOT / "deploy/helm-chart", source)
            destination = Path(tmp) / "staged"
            command = ["python3", str(ROOT / "scripts/release/prepare_dev_chart.py"),
                       "--source", str(source), "--destination", str(destination),
                       "--platform", "linux/arm64", "--image"]
            release = subprocess.run(command + ["ghcr.io/mindburn-labs/helm-ai-kernel:v0.11.1"],
                                     text=True, capture_output=True)
            self.assertNotEqual(release.returncode, 0)
            self.assertIn("expected the main development image tag", release.stderr)
            self.assertFalse(destination.exists())
            chart = source / "Chart.yaml"
            chart.write_text(chart.read_text().replace('  artifacthub.io/prerelease: "false"\n', ""))
            missing = subprocess.run(command + ["ghcr.io/mindburn-labs/helm-ai-kernel:main-20000101000000-abcdef0"],
                                     text=True, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("expected exactly one artifacthub.io/prerelease:", missing.stderr)
            self.assertFalse(destination.exists())
            shutil.copy2(ROOT / "deploy/helm-chart/Chart.yaml", chart)
            values = source / "values.yaml"
            values.write_text(values.read_text().replace("    autoSeed: false\n", ""))
            no_seed = subprocess.run(command + ["ghcr.io/mindburn-labs/helm-ai-kernel:main-20000101000000-abcdef0"],
                                     text=True, capture_output=True)
            self.assertNotEqual(no_seed.returncode, 0)
            self.assertIn("expected exactly one gateway.receipts.autoSeed: false", no_seed.stderr)
            self.assertFalse(destination.exists())

    def test_no_workflow_re_attests_already_published_release_assets(self) -> None:
        # The former slsa-provenance.yml repair lane minted SLSA L3 provenance
        # for whatever bytes were attached to a release at dispatch time.
        self.assertFalse((WORKFLOWS / "slsa-provenance.yml").exists())
        generator = "slsa-framework/slsa-github-generator/"
        users = sorted(
            path.name
            for path in WORKFLOWS.glob("*.y*ml")
            if generator in path.read_text(encoding="utf-8")
        )
        self.assertEqual(users, ["release.yml"])
        self.assertNotIn("gh release download", self.job("slsa-provenance"))

    def test_version_drift_monitor_never_passes_on_unread_evidence(self) -> None:
        workflow = yaml.safe_load((WORKFLOWS / "version-drift.yml").read_text(encoding="utf-8"))
        check, reconcile = (workflow["jobs"][name] for name in ("published-drift", "reconcile-issue"))
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(check["permissions"], {"contents": "read"})
        self.assertEqual(reconcile["permissions"], {"actions": "read", "issues": "write"})
        # The job that may write issues runs no repository code.
        self.assertFalse(any("checkout@" in step.get("uses", "") for step in reconcile["steps"]))
        checks = {step.get("name"): step for step in check["steps"]}
        self.assertIn("GITHUB_TOKEN", checks["Check published registry lockstep"]["env"])
        unread = checks["Mark unreadable evidence inconclusive, not passing"]
        self.assertEqual(unread["if"], "steps.verdict.outputs.unknown == 'true'")
        self.assertIn("exit 1", unread["run"])
        steps = {step.get("name"): step for step in reconcile["steps"]}
        self.assertEqual(
            steps["Close resolved drift issue"]["if"],
            "needs.published-drift.outputs.drift == 'false' && needs.published-drift.outputs.unknown == 'false'",
        )
        self.assertIn("exit 1", steps["Mark verified drift as non-passing after reporting"]["run"])

    def test_tag_release_is_main_only_and_catalog_is_presynced(self) -> None:
        preflight = self.job("release-preflight")
        ancestry = self.workflow_script(preflight, "Require tagged commit to be on origin/main")
        catalog = self.workflow_script(preflight, "Require contracts catalog OpenAPI to already match")
        self.assertIn("needs: version-contract", preflight)
        self.assertIn('tag_commit="$(git rev-parse "${GITHUB_REF}^{commit}")"', ancestry)
        # Ancestry, not equality: the tagged commit must be reachable from
        # main so nothing off-main ships, while a merge landing mid-release no
        # longer strands the tag (v0.8.1 was stranded exactly that way).
        self.assertIn("git merge-base --is-ancestor", ancestry)
        self.assertIn("origin/main", ancestry)
        self.assertNotIn('if [ "$tag_commit" != "$main_commit" ]', ancestry)
        self.assertIn('kernel_blob="$(git hash-object --no-filters api/openapi/helm.openapi.yaml)"', catalog)
        self.assertIn(
            "repos/Mindburn-Labs/contracts-catalog/contents/api/specs/helm.openapi.yaml?ref=main",
            catalog,
        )
        self.assertIn('if [ "$kernel_blob" != "$catalog_blob" ]; then', catalog)
        self.assertIn("needs: release-preflight", self.job("validate"))
        self.assertIn("release-preflight", self.job("github-release"))

    def test_release_validation_has_the_prior_release_contract_toolchain(self) -> None:
        validate = self.job("validate")
        installer = self.workflow_script(validate, "Install oasdiff (prior-release contract breaking-change gate)")
        rehearsal = REHEARSAL_WORKFLOW.read_text(encoding="utf-8")
        rehearsal_job = self.workflow_job_blocks(rehearsal)["rehearse"]
        self.assertEqual(
            self.workflow_script(rehearsal_job, "Install oasdiff (same pin as release.yml)"),
            installer,
        )
        self.assertIn("fetch-depth: 0", validate)
        self.assertIn("sha256sum --check --strict", installer)
        self.assertIn("make quality-release", validate)
        self.assertNotIn("Fetch main ref for proto compatibility checks", validate)

    def test_release_never_creates_a_catalog_pr_or_bypasses_tap_policy(self) -> None:
        self.assertNotIn("downstream-fanout:", self.workflow)
        homebrew = self.job("homebrew")
        publisher = self.workflow_script(homebrew, "Publish formula PR to Mindburn-Labs/homebrew-tap")
        self.assertNotIn("--admin", homebrew + publisher)
        self.assertIn("--auto", publisher)
        self.assertIn("--delete-branch", publisher)
        self.assertIn("for attempt in $(seq 1 120); do", publisher)
        self.assertIn('state="$(gh pr view "$pr"', publisher)
        self.assertIn("MERGED) exit 0 ;;", publisher)
        self.assertIn("CLOSED)", publisher)
        self.assertIn("Timed out waiting for Homebrew PR", publisher)

    def test_release_creation_requires_evidence_backed_assets(self) -> None:
        binaries = self.job("binaries")
        trust_step = "Require explicit external release EvidencePack trust"
        trust_check = self.workflow_script(binaries, trust_step)
        self.assertIn(
            "needs: [validate, deployment-smoke, kind-smoke, release-smoke, reproducibility-check, benchmark-pin]",
            binaries,
        )
        self.assertIn("HELM_RELEASE_EVIDENCE_PROFILE: ${{ vars.HELM_RELEASE_EVIDENCE_PROFILE }}", binaries)
        self.assertIn("HELM_RELEASE_EVIDENCE_ANCHOR_TYPE: ${{ vars.HELM_RELEASE_EVIDENCE_ANCHOR_TYPE }}", binaries)
        self.assertIn("HELM_RELEASE_EVIDENCE_ANCHOR_URI: ${{ vars.HELM_RELEASE_EVIDENCE_ANCHOR_URI }}", binaries)
        self.assertIn("HELM_RELEASE_EVIDENCE_STORAGE_URI: ${{ vars.HELM_RELEASE_EVIDENCE_STORAGE_URI }}", binaries)
        self.assertIn("HELM_RELEASE_EVIDENCE_STORAGE_RECEIPT_COMMAND: ${{ secrets.HELM_RELEASE_EVIDENCE_STORAGE_WITNESS_COMMAND }}", binaries)
        self.assertIn("HELM_EVIDENCE_KMS_KEY_ID: ${{ secrets.HELM_EVIDENCE_KMS_KEY_ID }}", binaries)
        self.assertIn("HELM_EVIDENCE_KMS_PUBLIC_KEY_HEX: ${{ secrets.HELM_EVIDENCE_KMS_PUBLIC_KEY_HEX }}", binaries)
        self.assertIn("HELM_EVIDENCE_KMS_SIGN_COMMAND: ${{ secrets.HELM_EVIDENCE_KMS_SIGN_COMMAND }}", binaries)
        self.assertIn("HOMEBREW_TAP_TOKEN_PRESENT: ${{ secrets.HOMEBREW_TAP_TOKEN != '' }}", binaries)
        self.assertIn("HELM_RELEASE_EVIDENCE_STORAGE_RECEIPT_COMMAND", trust_check)
        self.assertIn('if [ "$HOMEBREW_TAP_TOKEN_PRESENT" != "true" ]; then', trust_check)
        self.assertIn("HOMEBREW_TAP_TOKEN must be configured before publishing a release", trust_check)
        self.assertLess(
            binaries.index(f"- name: {trust_step}"),
            binaries.index("Build and stage release assets"),
        )

        # No public publication may begin before the EvidencePack-backed assets
        # have succeeded.
        for publisher in (
            "cosign-binaries",
            "container",
            "go-sdk-tag",
            "npm-sdk",
            "python-sdk",
            "crates-sdk",
            "maven-sdk",
        ):
            self.assertIn("binaries", self.job_needs(publisher), publisher)

        self.assertIn("needs: container", self.job("cosign-container"))
        self.assertIn("container", self.job("chart"))
        self.assertIn("cosign-container", self.job("chart"))
        self.assertIn("needs: chart", self.job("artifacthub-repo"))
        self.assertIn("needs: github-release", self.job("homebrew"))

        reproducibility = self.job("reproducibility-check")
        self.assertIn("needs: validate", reproducibility)

    def test_release_depends_on_no_private_repository_build(self) -> None:
        # v0.13.2 was stranded by a build it dispatched in another repository.
        sources = [self.workflow] + [
            script for job in self.job_blocks.values() for script in self.workflow_script_sources(job)
        ]
        for source in sources:
            self.assertNotIn("app-helm-console", source)
            self.assertNotIn("gh workflow run", source)
            self.assertNotIn("/dispatches", source)

    def run_maven_retry(self, failures: int, message: str) -> tuple[int, int]:
        """Run the wrapper with an mvn that fails first; return exit code and calls."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            calls.touch()
            mvn = root / "mvn"
            mvn.write_text(
                f'#!/bin/sh\necho "$*" >> "{calls}"\n'
                f'test "$(wc -l < "{calls}")" -gt {failures} || {{ echo "{message}"; exit 1; }}\n',
                encoding="utf-8",
            )
            mvn.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}", "MAVEN_RETRY_WAITS": "0 0", "HOME": directory}
            command = ["bash", str(MAVEN_RETRY), "-q", "test"]
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, check=False)
            seen = calls.read_text(encoding="utf-8").splitlines()
            mirror = MAVEN_RETRY.with_name("maven-mirror.xml")
            for number, line in enumerate(seen):
                self.assertTrue(line.startswith("--batch-mode ") and line.endswith(" -q test"), line)
                # Only the second source is another one, and it never fills the usual repository unchecked.
                for argument in (f"-gs {mirror}", "-Dmaven.repo.local=", "trustedChecksums.failIfMissing=true"):
                    self.assertEqual(number % 2 == 1, argument in line, line)
            return result.returncode, len(seen)

    def test_maven_downloads_are_retried_before_the_job_signs_or_uploads(self) -> None:
        # The Maven job runs after PyPI, so a refused download there strands the
        # release and costs the version number.
        refused = "[ERROR] Failed to read artifact descriptor for org.example:plugin:jar:1"
        self.assertEqual((0, 1), self.run_maven_retry(0, refused))
        self.assertEqual((0, 3), self.run_maven_retry(2, refused))
        self.assertEqual((1, 3), self.run_maven_retry(99, refused))
        prefix = "[ERROR] No plugin found for prefix 'dependency' in the current project"
        self.assertEqual((0, 3), self.run_maven_retry(2, prefix))
        self.assertEqual((1, 1), self.run_maven_retry(99, "[ERROR] There are test failures."))

        # The mirror is of no use once pom.xml names a version that the list does not hold.
        project = ElementTree.parse(ROOT / "sdk" / "java" / "pom.xml").getroot()
        names = {"m": "http://maven.apache.org/POM/4.0.0"}
        recorded = (ROOT / "sdk/java/.mvn/checksums/checksums.sha256").read_text(encoding="utf-8")
        found = [*project.iterfind(".//m:dependency", names), *project.iterfind(".//m:plugin", names)]
        self.assertGreater(len(found), 5)
        for item in found:
            group, artifact, version = (item.findtext(f"m:{key}", "", names) for key in ("groupId", "artifactId", "version"))
            if version.startswith("${"):
                version = project.findtext(f"m:properties/m:{version[2:-1]}", "", names)
            path = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
            self.assertIn(path, recorded, "run `make java-checksums`")

        job = self.job("maven-sdk")
        build = job.index("maven_retry.sh -q dependency:go-offline test package")
        self.assertLess(build, job.index("- name: Import GPG key"))
        # A repeated upload could publish twice, so only the build may use it.
        self.assertEqual(1, job.count("maven_retry.sh"))
        self.assertIn("mvn --batch-mode deploy", job)

    def test_attestation_step_runs_with_the_arguments_the_script_passes(self) -> None:
        # Staging needs the release trust inputs, so no other gate executes this
        # step, and a mistake in it is only seen after the tag is pushed.
        script = STAGE_RELEASE_ASSETS.read_text(encoding="utf-8")
        step = re.search(r'(?ms)^HELM_RELEASE_SOURCE_COMMIT="\$SOURCE_COMMIT".*?^PY$', script)
        self.assertIsNotNone(step, "attestation step not found")
        assert step is not None
        with tempfile.TemporaryDirectory() as directory:
            assets = Path(directory)
            (assets / "sbom.json").write_text("{}\n", encoding="utf-8")
            setup = (
                "set -euo pipefail\n"
                'SOURCE_COMMIT="$(git -C "$SNAPSHOT_ROOT" rev-parse HEAD)"\n'
                'SOURCE_TREE="$(git -C "$SNAPSHOT_ROOT" rev-parse "HEAD^{tree}")"\n'
            )
            result = subprocess.run(
                ["bash", "-c", setup + step.group(0) + "\n"], check=False, capture_output=True, text=True,
                env={**os.environ, "SNAPSHOT_ROOT": str(ROOT), "ASSETS_DIR": str(assets), "TAG": "v0.0.0"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            attestation = json.loads((assets / "release-attestation.json").read_text(encoding="utf-8"))
        self.assertEqual(attestation["release"], "v0.0.0")
        self.assertEqual([artifact["name"] for artifact in attestation["artifacts"]], ["sbom.json"])
        self.assertTrue(all(attestation["offline_checks"].values()))

    def test_receipt_verify_ships_as_a_release_asset(self) -> None:
        """The standalone offline verifier is built, staged, signed, attested and checked."""
        assets = receipt_verify_assets()
        self.assertEqual(len(assets), 5, assets)
        self.assertEqual(len(set(assets)), len(assets))

        # Build: the reproducible release build produces every asset with the
        # reproducible flags and without the kernel's version stamps.
        makefile = MAKEFILE.read_text(encoding="utf-8")
        recipe = re.search(r"^release-binaries-reproducible:\n((?:\t[^\n]*\n)+)", makefile, re.MULTILINE)
        self.assertIsNotNone(recipe, "release-binaries-reproducible recipe not found")
        recipe_text = recipe.group(1)
        build_lines = [line for line in recipe_text.splitlines() if "./cmd/receipt_verify/" in line]
        self.assertEqual(len(build_lines), len(assets), build_lines)
        for name in assets:
            line = next((line for line in build_lines if f"-o ../bin/{name} " in line), None)
            self.assertIsNotNone(line, f"{name} is not built by release-binaries-reproducible")
            self.assertIn("CGO_ENABLED=0", line)
            self.assertIn("$(REPRO_GOFLAGS)", line)
            self.assertIn('-ldflags="$(RECEIPT_VERIFY_REPRO_LDFLAGS)"', line)
        self.assertRegex(makefile, r"(?m)^RECEIPT_VERIFY_REPRO_LDFLAGS := -s -w -buildid=$")
        # Each build line's target must be the platform its output name states;
        # a swapped GOARCH would ship an amd64 binary named arm64.
        for line in build_lines:
            target = re.search(r"\bGOOS=(\w+)\s+GOARCH=(\w+)\b", line)
            output = re.search(r"-o \.\./bin/receipt_verify-(\w+)-(\w+?)(\.exe)? ", line)
            self.assertIsNotNone(target, line)
            self.assertIsNotNone(output, line)
            self.assertEqual(target.groups(), output.groups()[:2], line)
            self.assertEqual(output.group(3) == ".exe", target.group(1) == "windows", line)

        # Stage: required inputs, copied into the asset directory, checked
        # before the checksum set and attestation are written.
        stage = STAGE_RELEASE_ASSETS.read_text(encoding="utf-8")
        for name in assets:
            self.assertIn(f"    bin/{name} \\\n", stage, f"{name} is not a required staging input")
            self.assertIn(f'cp "$SNAPSHOT_ROOT"/bin/{name} "$ASSETS_DIR/"', stage)
        stage_check = 'python3 "$SNAPSHOT_ROOT/scripts/release/check_receipt_verify_assets.py" "$ASSETS_DIR"'
        self.assertIn(stage_check, stage)
        last_copy = max(stage.index(f'cp "$SNAPSHOT_ROOT"/bin/{name} "$ASSETS_DIR/"') for name in assets)
        self.assertGreater(stage.index(stage_check), last_copy)
        self.assertLess(stage.index(stage_check), stage.index("release-attestation.json"))
        self.assertLess(stage.index(stage_check), stage.index("> SHA256SUMS.txt"))

        # Workflow: checked after staging and before provenance is attested, so
        # the attested, signed and SLSA-subject set is the checked set.
        binaries = self.job("binaries")
        check_step = "name: Check receipt_verify release assets"
        self.assertIn(check_step, binaries)
        self.assertIn("run: python3 scripts/release/check_receipt_verify_assets.py dist/release-assets", binaries)
        self.assertLess(binaries.index("Build and stage release assets"), binaries.index(check_step))
        self.assertLess(binaries.index(check_step), binaries.index("Attest release artifacts"))
        self.assertLess(binaries.index(check_step), binaries.index("Aggregate digest set"))
        self.assertIn("subject-path: dist/release-assets/*", binaries)
        self.assertIn("find dist/release-assets -maxdepth 1 -type f", binaries)

        # Signing and publication take every staged file, so nothing excludes
        # the verifier from its keyless signature or from the GitHub Release.
        cosign = self.job("cosign-binaries")
        self.assertIn("for f in *; do", cosign)
        self.assertNotIn("receipt_verify", cosign)
        github_release = self.job("github-release")
        self.assertIn("            dist/*\n", github_release)
        self.assertIn("            cosign/**/*.cosign.bundle\n", github_release)
        self.assertNotIn("receipt_verify", github_release)

        # Reproducibility: both reproducible builds compare the verifier too.
        reproducibility = self.job("reproducibility-check")
        self.assertIn("cp -R bin/helm-ai-kernel-* bin/receipt_verify-* bin/SHA256SUMS.txt /tmp/build1/", reproducibility)
        self.assertIn(
            "shasum -a 256 /tmp/build1/helm-* /tmp/build1/receipt_verify-* | sed 's#  .*/#  #' > /tmp/build1.sha256",
            reproducibility,
        )
        self.assertIn("rm -f bin/helm-ai-kernel-* bin/receipt_verify-* bin/SHA256SUMS.txt", reproducibility)
        self.assertIn(
            "shasum -a 256 bin/helm-ai-kernel-* bin/receipt_verify-* | sed 's#  .*/#  #' > /tmp/build2.sha256",
            reproducibility,
        )

        # Smoke: `make release-smoke` checks the build output and runs the
        # checker's own self-test. Staged trees are checked by staging itself
        # and by the binaries job, so the smoke has no unset knob for them.
        smoke = RELEASE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("python3 scripts/release/check_receipt_verify_assets.py bin", smoke)
        self.assertNotIn("REQUIRE_STAGED_RELEASE_ASSETS", smoke)
        self.assertIn("python3 scripts/release/check_receipt_verify_assets_test.py", makefile)
        self.assertIn(
            'shasum -a 256 "$TMP_DIR"/build1/helm-* "$TMP_DIR"/build1/receipt_verify-* '
            "| sed 's#  .*/#  #' >\"$TMP_DIR/build1.sha256\"",
            smoke,
        )
        self.assertIn(
            "shasum -a 256 bin/helm-ai-kernel-* bin/receipt_verify-* | sed 's#  .*/#  #' >\"$TMP_DIR/build2.sha256\"",
            smoke,
        )

        # Reachability: the verifier is a declared shipped binary.
        roots = [
            line.split("#", 1)[0].strip()
            for line in DEADCODE_ROOTS.read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn("core/cmd/receipt_verify", roots)

        # Post-release: the published release must carry each asset and its
        # keyless signature bundle.
        surfaces = yaml.safe_load(VERSION_SURFACES.read_text(encoding="utf-8"))["published_surfaces"]
        surface = next((item for item in surfaces if item["id"] == "github-release-receipt-verify"), None)
        self.assertIsNotNone(surface, "published surface github-release-receipt-verify is missing")
        self.assertEqual(surface["kind"], "github_release_assets")
        self.assertEqual(
            sorted(surface["required_assets"]),
            sorted([*assets, *(f"{name}.cosign.bundle" for name in assets)]),
        )

    def test_release_builds_start_from_an_empty_build_cache(self) -> None:
        # A restored cache could put foreign object code into signed binaries,
        # and a second build that reuses the first one's cache compiles nothing.
        # The rule covers each job that can write or sign, now and later.
        names = re.findall(r"^  ([a-z0-9-]+):$", self.workflow[self.workflow.index("\njobs:\n"):], re.MULTILINE)
        guarded = [name for name in names if re.search(r"^      [a-z-]+: write$", self.job(name), re.MULTILINE)]
        for name in ("binaries", "go-sdk-tag"):
            self.assertIn(name, guarded)
        for name in [*guarded, "reproducibility-check"]:
            with self.subTest(job=name):
                job = self.job(name)
                self.assertEqual(job.count("uses: actions/setup-go@"), job.count("          cache: false\n"))
                self.assertNotIn("uses: actions/cache", job)
        builds = re.findall(r"^\s*(.*)make release-binaries-reproducible$", self.job("reproducibility-check"), re.MULTILINE)
        self.assertEqual(builds, ['GOCACHE="$(mktemp -d)" '] * 2)

    def test_binaries_carry_a_commit_stamp_of_fixed_length(self) -> None:
        # Git shortens a hash to a length that depends on the checkout, so a
        # rebuild of the same commit in a fuller clone had other bytes.
        stamps = set()
        for length in ("7", "40"):
            result = subprocess.run(
                ["make", "-s", "-f", "-", "print-commit"],
                cwd=ROOT,
                input="include Makefile\nprint-commit:\n\t@echo $(GIT_COMMIT)\n",
                env={**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.abbrev", "GIT_CONFIG_VALUE_0": length},
                capture_output=True,
                text=True,
                check=True,
            )
            stamps.add(result.stdout.strip())
        self.assertEqual(len(stamps), 1, stamps)
        self.assertRegex(stamps.pop(), r"^[0-9a-f]{12}$")

    def test_reproducibility_hash_lists_compare_contents(self) -> None:
        """The hash lists keep each hash, so two builds that differ fail the diff.

        `sed 's#.*/##'` once stripped the hash together with the path, which left
        only file names to compare and made the check unable to fail.
        """
        sources = {
            "release.yml reproducibility-check": self.job("reproducibility-check"),
            "scripts/ci/release_smoke.sh": RELEASE_SMOKE.read_text(encoding="utf-8"),
        }
        for label, text in sources.items():
            scripts = re.findall(r"shasum -a 256 [^|\n]+\| sed '([^']+)'", text)
            self.assertEqual(len(scripts), 2, f"{label}: expected two hashed builds, got {scripts}")
            for script in scripts:
                with self.subTest(source=label, sed=script):
                    with tempfile.TemporaryDirectory() as tmp:
                        base = Path(tmp)
                        builds = {}
                        for build, payload in (("build1", b"one"), ("build2", b"one"), ("build3", b"two")):
                            directory = base / build / "nested"
                            directory.mkdir(parents=True)
                            (directory / "receipt_verify-linux-amd64").write_bytes(payload)
                            digest = hashlib.sha256(payload).hexdigest()
                            listing = f"{digest}  {directory / 'receipt_verify-linux-amd64'}\n"
                            builds[build] = subprocess.run(
                                ["sed", script], input=listing, capture_output=True, text=True, check=True
                            ).stdout
                        # Same bytes under different directories: equal lists.
                        self.assertEqual(builds["build1"], builds["build2"])
                        self.assertEqual(
                            builds["build1"],
                            f"{hashlib.sha256(b'one').hexdigest()}  receipt_verify-linux-amd64\n",
                        )
                        # Different bytes under the same name: the lists differ.
                        self.assertNotEqual(builds["build1"], builds["build3"])

    def test_release_trust_init_gets_only_public_signer_inputs(self) -> None:
        helper = ROOT / "scripts/release/release_evidence_trust.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "kernel"
            cli.write_text(
                "#!/bin/sh\n"
                "test -z \"${HELM_EVIDENCE_KMS_SIGN_COMMAND+x}\" || exit 3\n"
                "test -z \"${HELM_RELEASE_EVIDENCE_STORAGE_RECEIPT_COMMAND+x}\" || exit 4\n"
                "test \"$HELM_EVIDENCE_KMS_KEY_ID\" = release-key || exit 5\n"
                "test \"$HELM_EVIDENCE_KMS_PUBLIC_KEY_HEX\" = public || exit 6\n"
                "printf '%s\\n' '{\"path\":\"/public/test-config\"}'\n"
            )
            cli.chmod(0o700)
            env = {
                "PATH": os.environ["PATH"],
                "HELM_RELEASE_EVIDENCE_PROFILE": "customer",
                "HELM_RELEASE_EVIDENCE_ANCHOR_TYPE": "rfc3161",
                "HELM_RELEASE_EVIDENCE_ANCHOR_URI": "https://timestamp.example",
                "HELM_RELEASE_EVIDENCE_TSA_CA_FILE": str(ROOT / "release/trust/sigstore-tsa-root.pem"),
                "HELM_RELEASE_EVIDENCE_STORAGE_URI": "s3://release/kernel/",
                "HELM_RELEASE_EVIDENCE_STORAGE_WITNESS_PUBLIC_KEY": "public",
                "HELM_RELEASE_EVIDENCE_STORAGE_WITNESS_ENDPOINT": "https://storage.example",
                "HELM_RELEASE_EVIDENCE_STORAGE_RECEIPT_COMMAND": "exit 17",
                "HELM_EVIDENCE_KMS_KEY_ID": "release-key",
                "HELM_EVIDENCE_KMS_PUBLIC_KEY_HEX": "public",
                "HELM_EVIDENCE_KMS_SIGN_COMMAND": "private-sentinel",
            }
            script = """
                source "$1"
                helm_release_evidence_prepare "$2" "$3" test || exit 1
                [[ "$HELM_RELEASE_EVIDENCE_PREPARED_CONFIG_PATH" == /public/test-config ]] || exit 2
                if helm_release_evidence_write_storage_receipt "$2" root "$3/receipt" test; then
                    exit 3
                fi
                [[ -z "$HELM_RELEASE_EVIDENCE_PREPARED_STORAGE_RECEIPT_PATH" ]]
            """
            subprocess.run(["bash", "-c", script, "--", helper, cli, tmp], env=env, check=True)

    def test_release_workflow_never_exposes_raw_evidence_private_pem(self) -> None:
        self.assertNotIn("HELM_EVIDENCE_KMS_PRIVATE_PEM", self.workflow)
        for job in self.job_blocks.values():
            for script in self.workflow_script_sources(job):
                self.assertNotIn("HELM_EVIDENCE_KMS_PRIVATE_PEM", script)

    def test_post_release_drift_waits_for_every_blocking_surface(self) -> None:
        post_release = self.job("post-release-version-drift")
        wait = self.workflow_script(post_release, "Wait for published version convergence")
        eventual = self.workflow_script(post_release, "Wait for eventually consistent surfaces")
        status = self.workflow_script(post_release, "Check full published version status")
        self.assertIn(
            "needs: [github-release, slsa-provenance, homebrew, go-sdk-tag]",
            post_release,
        )
        self.assertIn("always()", post_release)
        self.assertIn("needs.go-sdk-tag.result == 'success'", post_release)
        self.assertIn("for attempt in $(seq 1 40); do", wait)
        self.assertRegex(
            wait,
            r'--expected-version "\$VERSION" \\\n\s+published \\\n\s+--surface-timeout 10',
        )
        self.assertIn("Published version surfaces did not converge within the bounded retry budget.", wait)
        self.assertRegex(post_release, r"(?m)^    timeout-minutes: \d+$")
        self.assertLess(
            post_release.index("- name: Wait for published version convergence"),
            post_release.index("- name: Wait for eventually consistent surfaces"),
        )
        self.assertLess(
            post_release.index("- name: Wait for eventually consistent surfaces"),
            post_release.index("- name: Check full published version status"),
        )

        eventual_match = re.search(
            r"(?m)^      EVENTUALLY_CONSISTENT_SURFACES: >-\n(?P<ids>(?:        \S+\n)+)",
            post_release,
        )
        self.assertIsNotNone(eventual_match, "eventually consistent surfaces must be listed at job level")
        assert eventual_match is not None
        eventual_ids = eventual_match.group("ids").split()
        self.assertEqual(
            eventual_ids,
            ["pkg-go-dev-sdk", "docs-site-developer-journey", "docs-site-sdk-index", "docs-site-examples"],
            "only slow indexing/deploy surfaces may lag the release; registries stay blocking",
        )
        published_ids = {surface["id"] for surface in json.loads(VERSION_SURFACES.read_text())["published_surfaces"]}
        self.assertLessEqual(set(eventual_ids), published_ids)

        self.assertIn('skip_args+=(--skip "$surface")', wait)
        self.assertIn('"${skip_args[@]}"', wait)
        self.assertIn("exit 1", wait)

        eventual_step = self.step(post_release, "Wait for eventually consistent surfaces")
        self.assertIn("id: eventual", eventual_step)
        self.assertIn('only_args+=(--only "$surface")', eventual)
        self.assertIn('"${only_args[@]}"', eventual)
        self.assertIn('echo "converged=true" >> "$GITHUB_OUTPUT"', eventual)
        self.assertIn('echo "converged=false" >> "$GITHUB_OUTPUT"', eventual)
        self.assertIn("::warning::Eventually consistent surfaces", eventual)
        self.assertNotIn("::error::", eventual_step + eventual)

        status_step = self.step(post_release, "Check full published version status")
        self.assertIn("EVENTUAL_CONVERGED: ${{ steps.eventual.outputs.converged }}", status_step)
        self.assertIn('if [ "$EVENTUAL_CONVERGED" = "false" ]; then', status)
        self.assertRegex(post_release, r"- name: Check full published version status\n\s+if: always\(\)")
        self.assert_post_release_status_safety(post_release)

    def test_post_release_status_safety_rejects_unsafe_mutations(self) -> None:
        post_release = self.job("post-release-version-drift")
        token = "GITHUB_TOKEN: ${{ github.token }}"
        wait_step = self.step(post_release, "Wait for published version convergence")
        status_step = self.step(post_release, "Check full published version status")

        mutations = {
            "unauthenticated convergence polling": post_release.replace(
                wait_step,
                wait_step.replace(token, "", 1),
                1,
            ),
            "unauthenticated final status check": post_release.replace(
                status_step,
                status_step.replace(token, "", 1),
                1,
            ),
            "failed status clobbers passing receipt": post_release.replace(
                "- name: Replace release version status with full post-release status\n        if: success()",
                "- name: Replace release version status with full post-release status\n        if: always()",
                1,
            ),
        }
        for mutation, workflow in mutations.items():
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                self.assert_post_release_status_safety(workflow)

    def assert_protected_secret_environments(self, workflows: dict[str, str]) -> None:
        checked: dict[str, str] = {}
        for filename, text in sorted(workflows.items()):
            self.assertNotRegex(text, r"(?i)\btojson\s*\(\s*secrets\s*\)", filename)
            self.assertNotRegex(text, r"(?i)\$\{\{\s*secrets\s*\}\}", filename)
            self.assertNotRegex(text, r"(?im)^\s*secrets:\s*inherit\s*(?:#.*)?$", filename)
            self.assertNotRegex(SECRET_REFERENCE.sub("", text), r"(?i)\bsecrets\s*\[", filename)
            if "\njobs:\n" not in text:
                continue
            jobs = re.finditer(
                r"^  (?P<name>[A-Za-z0-9_-]+):\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text.split("\njobs:\n", 1)[1],
                re.MULTILINE | re.DOTALL,
            )
            for job in jobs:
                body = job.group("body")
                required = {
                    PROTECTED_SECRET_ENVIRONMENTS[name]
                    for name in secret_names(body)
                    if name in PROTECTED_SECRET_ENVIRONMENTS
                }
                if not required:
                    continue
                label = f"{filename}:{job.group('name')}"
                self.assertEqual(len(required), 1, f"{label} mixes secrets from {sorted(required)}")
                environment = re.search(
                    r"^    environment:(?: (?P<inline>[A-Za-z0-9_-]+)|\n      name: (?P<named>[A-Za-z0-9_-]+))$",
                    body,
                    re.MULTILINE,
                )
                self.assertIsNotNone(environment, f"{label} reads {sorted(required)} secrets without an environment")
                assert environment is not None
                declared = environment.group("inline") or environment.group("named")
                self.assertEqual(declared, required.pop(), label)
                checked[label] = declared
        # Guard against a vacuous pass: the known publishers must be seen.
        self.assertEqual(checked, {
            "release.yml:binaries": "release-production",
            "release.yml:homebrew": "release-production",
            "release.yml:maven-sdk": "maven-central",
        })

    def test_every_publish_job_declares_the_environment_that_holds_its_secrets(self) -> None:
        self.assert_protected_secret_environments({
            path.name: path.read_text(encoding="utf-8")
            for path in WORKFLOWS.glob("*.y*ml")
        })

    def test_secret_scope_rejects_an_unprotected_release_environment(self) -> None:
        binaries = self.job("binaries")
        protected = "    environment: release-production\n"
        self.assertIn(protected, binaries)
        mutated = self.workflow.replace(
            binaries,
            binaries.replace(protected, "    environment: unprotected\n", 1),
            1,
        )
        with self.assertRaises(AssertionError):
            self.assert_protected_secret_environments({"release.yml": mutated})

    def test_secret_scope_rejects_indirect_and_unbound_readers(self) -> None:
        protected = next(iter(PROTECTED_SECRET_ENVIRONMENTS))
        indexed = "secrets[" + repr(protected) + "]"
        prefix = "  unbound-reader:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ "
        injections = {
            "indexed protected secret": prefix + indexed + " }}\n",
            "uppercase protected secret": prefix + "SECRETS." + protected + " }}\n",
            "spaced protected secret": prefix + "secrets . " + protected + " }}\n",
            "dynamic secret key": prefix + "secrets[vars.SECRET_NAME] }}\n",
            "spaced dynamic secret key": prefix + "SECRETS [ vars.SECRET_NAME ] }}\n",
            "all secrets serialized": prefix + "toJSON(secrets) }}\n",
            "all secrets passed directly": prefix + "secrets }}\n",
            "uppercase whole context": prefix + "SECRETS }}\n",
            "inherited secrets": "  reusable:\n    uses: org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n",
        }
        for label, injection in injections.items():
            with self.subTest(mutation=label), self.assertRaises(AssertionError):
                mutated = self.workflow.replace("\njobs:\n", "\njobs:\n" + injection, 1)
                self.assert_protected_secret_environments({"release.yml": mutated})


if __name__ == "__main__":
    unittest.main()
