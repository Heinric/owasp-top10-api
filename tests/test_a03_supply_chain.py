"""A03 Software Supply Chain Failures.

Most controls for this category live outside the code (see README): locked
dependencies with hashes, pip-audit and an SBOM in CI, Dependabot, and GitHub
Actions pinned to commit SHAs. These tests keep those controls from being
removed by accident.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def workflows() -> str:
    return "".join(p.read_text() for p in sorted((ROOT / ".github/workflows").glob("*.yml")))


def test_lock_file_pins_every_package_with_a_hash():
    lock = (ROOT / "requirements.lock").read_text()
    packages = [line for line in lock.splitlines() if re.match(r"^[a-zA-Z0-9]", line)]
    assert packages, "lock file is empty"
    assert all("==" in p for p in packages), "every dependency must be pinned to an exact version"
    assert lock.count("--hash=sha256:") >= len(packages), "every dependency must have a hash"


def test_ci_installs_with_hashes_audits_and_builds_an_sbom():
    ci = workflows()
    assert "--require-hashes" in ci
    assert "pip-audit" in ci
    assert "cyclonedx" in ci


def test_github_actions_are_pinned_to_a_commit_sha():
    uses = re.findall(r"uses:\s*(\S+)", workflows())
    assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses), uses


def test_dependabot_watches_pip_and_actions():
    config = (ROOT / ".github/dependabot.yml").read_text()
    assert "package-ecosystem: pip" in config and "package-ecosystem: github-actions" in config
    assert "package-ecosystem: docker" in config


def test_secret_scanning_and_sast_run_in_ci():
    security = (ROOT / ".github/workflows/security.yml").read_text()
    assert "gitleaks" in security and "codeql" in security and "semgrep" in security
    assert "fetch-depth: 0" in security  # the whole history is scanned for secrets
