# Security Model

## Threat Model

SCG defends against supply chain attacks targeting CI/CD pipelines. The primary threats are:

### T1: Tag Hijacking
**Attack:** Attacker gains write access to a dependency repository and force-pushes malicious code to existing tags.
**Example:** TeamPCP (March 2025) — compromised `tj-actions/changed-files` by rewriting tags.
**Defense:** `scg check` detects when a mutable reference resolves to a different digest than when it was locked.

### T2: Secret Exfiltration via Compromised Dependencies
**Attack:** A compromised CI tool reads environment secrets it doesn't need (e.g., a scanner reading publish tokens).
**Defense:** `scg scope` enforces least-privilege by stripping secrets the tool's profile marks as forbidden.

### T3: Dependency Confusion / Typosquatting
**Attack:** Attacker publishes a package with a name similar to a legitimate internal dependency.
**Defense:** `scg check` validates the exact digest of every dependency. A different package = different digest = drift detected. Names the repository declares private (`private` in `.scg.yaml`) are compared with the declared registry only: a public package under such a name is refused by `scg add` and is a finding in `scg check`.

### T4: Compromised Registry
**Attack:** A package registry is compromised and serves altered binaries for existing versions.
**Defense:** `scg check` compares content digests, not version numbers. Altered binaries have different hashes.

### T5: Credentials for a Private Registry
**Attack:** A pull request changes the registry in `.scg.yaml`, so that a developer's or a CI job's credentials are sent to the attacker, or the CLI contacts a service in the internal network.
**Defense:** The CLI is the only part that holds these credentials; the platform never gets them, nor the names of private packages. The CLI:
- sends credentials only if the user's own configuration of npm, pip, uv or Docker, outside of the repository, has them for exactly the declared host (and path, where the configuration states one)
- uses https only, follows no redirect, and starts no credential helper
- connects to an address that is not public only if the user's configuration names the host; the address is checked after the name was looked up
- asks nobody about a recorded package whose declared registry changed, until `scg update` records it anew
- refuses such declarations in the policy of an organization
- treats the answers as untrusted: 16 MB and 30 seconds each, 2,000 packages in a run, names checked before they become part of an address

## Trust Boundaries

```
Untrusted                          Trusted
────────────────────────────────── ────────────────────
Package registries (npm, PyPI)     scg.lock (signed, committed)
GitHub Actions marketplace         SCG Platform (pre-verified data)
Docker Hub                         SCG binary
CI environment variables           Platform signature (pinned key)
```

### What SCG Trusts
- The `scg.lock` file (after signature verification)
- The SCG Platform API
- For packages declared private, the declared registry: what it answers is the published file
- The initial resolution performed during `scg init` (human-reviewed before commit)

### What SCG Does NOT Trust
- Mutable references (tags, branches, version strings)
- Package registry responses (verified against locked digests)
- CI environment variables (scanned and filtered)
- Unknown tools (warned, not automatically blocked)

## Signing Security

### Platform signature
- The platform signs every lockfile with its persistent ed25519 key (`POST /v1/sign`); the CLI holds no signing key
- The CLI verifies against the platform public key compiled into the binary, in constant time; the key inside the lockfile is informational
- The signature covers the entire lockfile content (excluding the signature field itself)
- Private packages are in `scg.private.lock`, of which the signed `scg.lock` states the digest; the platform sees no names of them, see [private-registries.md](private-registries.md)
- An unsigned lockfile, or one signed by any other key, is an error; there is no bypass flag

### Records of checks
- A record (`scg check --record`) is signed with a key of its own; `scg` verifies it against `record.PublicKey`, compiled in, and refuses to ask for records without one
- The report counts private packages and names them only with `--record-private`; without a readable `.scg.yaml` none is sent
- The signature vouches for who reported what and when, not for the truth of the report; what the platform knew itself stands apart ([records.md](records.md))
- The name of the repository is sent without credentials, and declarations as they stand in `scg.lock`, without user names, passwords and queries

### Policies
- Whoever can change `.scg.yaml` can loosen it; the policy of the organization is out of a pull request's reach and is judged separately, so nothing in the repository lifts its rules
- It applies only where a key is configured: a run without the key does not know it

## Input Validation

- YAML parsing uses `gopkg.in/yaml.v3` with no custom unsafe options
- HTTP responses from registries are decoded with bounded readers
- Regex patterns in DSM profiles are compiled and validated before use
- File paths are validated to prevent directory traversal

## Fail-Open vs. Fail-Closed

**Default: Fail-open for adoption, fail-closed for security.**

- Unknown tools (no DSM profile): **warn** but allow (fail-open)
- Unsigned lockfile: **error** on `scg check` (fail-closed)
- Digest mismatch: **halt** the build (fail-closed)
- Policy that cannot be fetched or read: **incomplete**, exit code 2; `scg add` installs nothing, the hook asks (fail-closed)
- Record asked for but not made: exit code 2 if the check passed (fail-closed)
- GitHub API failure: **error** with clear message (fail-closed)
- `--strict` flag: treats all warnings as errors (full fail-closed)

## Vulnerability Reporting

Report security vulnerabilities to: **security@data-insights.ai**

Please include:
- Description of the vulnerability
- Steps to reproduce
- Impact assessment
- Suggested fix (if any)

We aim to acknowledge reports within 48 hours and provide a fix within 7 days for critical issues.
