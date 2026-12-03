#!/usr/bin/env python3
"""Check the Kyverno policies against the fixtures.

Kyverno policies cannot be unit tested with `opa test`, so this runs the CLI on the
same manifests the Rego rules use and compares which policies fail.

    python3 tests/kyverno/run.py        # needs the `kyverno` CLI on PATH
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ROOT / "shared" / "policy" / "kubernetes" / "kyverno"
FIXTURES = ROOT / "tests" / "fixtures" / "kubernetes"

# Policies that must fail on plain-bad. K8S-014 passes there because the fixture sets no namespace.
EXPECTED_BAD = {
    "k8s-001-disallow-privileged",
    "k8s-002-disallow-host-namespaces",
    "k8s-003-disallow-host-path",
    "k8s-004-require-run-as-non-root",
    "k8s-005-disallow-privilege-escalation",
    "k8s-006-drop-all-capabilities",
    "k8s-007-require-seccomp-profile",
    "k8s-008-require-resources",
    "k8s-009-pin-image-versions",
    "k8s-010-read-only-root-filesystem",
    "k8s-011-require-probes",
    "k8s-012-disallow-wildcard-rbac",
    "k8s-013-restrict-cluster-admin-binding",
}


def apply(fixture: str) -> dict:
    """Run `kyverno apply` over every YAML file of a fixture, combined into one file."""
    documents = [p.read_text().strip() for p in sorted((FIXTURES / fixture).glob("*.y*ml"))]
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
        handle.write("\n---\n".join(documents) + "\n")
    result = subprocess.run(
        ["kyverno", "apply", str(POLICIES), "--resource", handle.name,
         "--policy-report", "--output-format", "json", "--remove-color"],
        capture_output=True, text=True,
    )
    match = re.search(r"^\{", result.stdout, re.MULTILINE)
    if not match:
        sys.exit(f"kyverno produced no report for {fixture}:\n{result.stdout}{result.stderr}")
    return json.JSONDecoder().raw_decode(result.stdout[match.start():])[0]


def failed_policies(report: dict) -> set:
    return {r["policy"] for r in report.get("results", []) if r["result"] in ("fail", "error")}


def main() -> int:
    errors = []

    good = failed_policies(apply("plain-good"))
    if good:
        errors.append(f"plain-good must pass every policy, but these failed: {sorted(good)}")

    bad = failed_policies(apply("plain-bad"))
    if bad != EXPECTED_BAD:
        errors.append(
            f"plain-bad failures differ. Missing: {sorted(EXPECTED_BAD - bad)}. "
            f"Unexpected: {sorted(bad - EXPECTED_BAD)}"
        )

    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        print(f"OK: plain-good passes; plain-bad fails {len(bad)} policies as expected")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
