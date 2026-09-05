# Release checklist

Record the exact commit, tool versions and CI links. Require all Python 3.10–3.14 jobs on Windows, Linux and macOS, lint/format, typing, deterministic tests, at least 90% coverage with branch measurement, Bandit, dependency audit, CodeQL, history secret scan, distribution checks and installation outside the checkout. Review missed security branches explicitly.

Verify package archives exclude personal data, models, caches and environments. Run the live Quicknet smoke separately and record outages accurately. Tests failing to create temporary files are blocked validation, not successes.

Commit reviewed changes directly to main as requested and push without force. Wait for green GitHub checks before tagging v0.1.0 and publishing an alpha prerelease. Artifacts: wheel, source archive, SHA256 checksums, dependency SBOM and provenance. No PyPI publication is included.

Enable private vulnerability reporting before release. Future main changes should require reviewed PRs and successful checks; never bypass existing protections.

Freeze the release commit for professional cryptographic/application review. Provide format documentation, fixtures, dependencies and historical remediation context. Fix findings and obtain retesting before claiming production security.

Back up the entire vault directory with no writers running. Test synthetic recovery on the same machine. Source files remain untouched. Recover old NIST vaults with trusted historical code before upgrading; incompatible tlock-v1 data is not repaired by retries. Unsupported vaults are never auto-converted or deleted.
