# PkgShield — Package Trust & Slopsquatting Checks

**Stop your AI agent from installing hallucinated packages.**

LLMs invent package names ("slopsquatting") and attackers register those
names with malware. PkgShield gives a deterministic, one-call verdict before
you install or recommend a package: does it exist, is it a lookalike of a
popular package, does OSV list known vulnerabilities, and does the license
pass your policy? No LLM in the loop — data comes straight from the npm
registry, PyPI, and the OSV database.

## Modes

### `check-package` — `check_package_trust`
Input: `{ "mode": "check-package", "ecosystem": "npm", "name": "react", "disallow_licenses": ["GPL", "AGPL"] }`
(`ecosystem` is `npm` or `pypi`; optional `version` pins the OSV check.)

Returns existence, latest version, package age, monthly downloads (npm),
maintainers, deprecation, slopsquat risk, OSV vulnerabilities, license +
policy check, risk score 0–100, and a `SAFE` / `CAUTION` / `BLOCK` decision.
**Honor `BLOCK`: do not install.**

### `check-slopsquat` — `detect_slopsquatting`
Input: `{ "mode": "check-slopsquat", "ecosystem": "npm", "packages": ["react", "reqeusts", "lodahs"] }`

Batch-checks 1–20 suggested names: existence, closest popular package,
edit distance, and a per-name `SAFE` / `CAUTION` / `BLOCK` decision.

### `audit-manifest` — `audit_dependency_manifest`
Input:
```json
{ "mode": "audit-manifest", "manifest_type": "requirements.txt",
  "content": "requests==2.32.3\nflask>=3.0\n", "disallow_licenses": ["GPL"] }
```
Audits a whole `package.json` or `requirements.txt` (up to 50 dependencies):
OSV vulnerabilities, license violations, slopsquat suspects, and a
per-package action (`KEEP` / review / `REMOVE_OR_REPLACE`).

### `check-install-risk` — `check_install_risk`
Input: `{ "mode": "check-install-risk", "ecosystem": "npm", "name": "react" }`
(optional `version` pins the check; defaults to latest.)

Install-time execution risk from registry metadata only (tarballs/sdists are
never downloaded or executed): npm lifecycle script patterns (remote
pipe-to-shell, secret access, encoded payloads), publisher change, provenance
attestation, dormant-package revival; PyPI sdist-only source builds and
yanked files. Returns risk score 0–100, findings, signals, a `not_tested`
list of what was not inspected, and a `SAFE` / `CAUTION` / `BLOCK` decision.
**Honor `BLOCK`: do not install.**

## Output
Results are pushed to the dataset and saved as `OUTPUT` in the key-value store.

## Safety
Upstream fetches are allowlisted to `registry.npmjs.org`, `api.npmjs.org`,
`pypi.org`, and `api.osv.dev` only — no user-supplied URL is ever fetched.

## Notes
- Also available as an x402/MCP API for AI agents:
  https://pkgshield.carisdevil.workers.dev

## Pricing (pay per event)

Charged only on success: `Actor.charge()` is called after the result is stored. Input errors and failed runs (e.g. upstream registry/OSV errors) are never charged.

Define these events in Apify Console (Publication > Monetization > Pay per event) with prices matching the event names used in code:

| Event | Trigger | Suggested price |
| --- | --- | --- |
| `check-package` | Successful package trust check | $0.01 |
| `check-slopsquat` | Successful slopsquatting batch check | $0.01 |
| `audit-manifest` | Successful dependency manifest audit | $0.025 |
| `check-install-risk` | Successful install-time execution risk check | $0.015 |
