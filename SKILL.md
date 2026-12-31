# SKILL.md — Supply Chain Guardian (SCG)

## Identity

- **Name:** Supply Chain Guardian
- **Short name:** scg
- **Description:** Shows which dependencies of a project can change or have changed, which releases look unusual, and which secrets a CI step can read without needing them.
- **License:** Apache-2.0
- **Repository:** https://github.com/data-insights-ai/rho-scg

## Capabilities

SCG provides two independent defense layers for CI/CD pipelines:

### Layer 1: Dependency Integrity
- Resolves mutable references (tags, branches, version strings) to immutable content digests
- Detects drift: when a tag points to a different commit than when it was locked
- Supports: GitHub Actions, Docker, PyPI, npm, Go modules, Rust crates, PHP packages

### Layer 2: Secret Scoping
- Evaluates which secrets each CI step should have access to
- Uses embedded security profiles (Dependency Security Model) with forbidden patterns
- Fails the job when a step could read a secret its tool must not see

## CLI Interface

```
scg init [--workflows DIR] [--lockfile PATH]
  Scan CI/CD workflow files, resolve all dependency references to immutable
  digests, and write a signed lockfile (scg.lock).
  Exit: 0 = success, 2 = operational

scg check [--lockfile PATH] [--record] [--record-file PATH] [--record-private]
  Validate the lockfile against live resolution. Detects tag hijacking,
  dependency confusion, and unauthorized changes.
  Applies .scg.yaml and, with a key, the policy of the organization.
  --record has the platform sign a record of the result (needs a key).
  It counts private packages; --record-private names them, only if the user wants that.
  Exit: 0 = clean, 1 = drift, a dependency outside the baseline or a
  version a policy refuses, 2 = operational

scg record verify FILE
  Verify and show such a record, offline.
  Exit: 0 = signed by the platform, 1 = not, 2 = not readable

scg update [--lockfile PATH]
  Re-resolve all dependencies and update the lockfile. Use after
  intentionally updating a dependency version.
  Exit: 0 = success, 2 = operational

scg add [--dry-run] [--json] [npm:|pypi:|cargo:|composer:]PACKAGE[@VERSION]...
  Check packages before they are installed and install the checked versions.
  Use it instead of npm install, pnpm add, uv add, cargo add, composer require and the like.
  Exit: 0 = allowed, 1 = refused or a person has to decide, 2 = not checked

scg scope --step NAME [--job JOB]
  Audit the current environment against the security profile for the
  named step's tool. Reports which forbidden secrets the step can see.
  --sanitize clears them inside the scg process only; the next command is
  a separate process and still sees them, so gate on the exit code.
  Exit: 0 = clean, 1 = violations found, 2 = operational

scg audit [--workflows DIR]
  Full security report combining dependency integrity check and secret
  exposure analysis across all pipeline steps.
  Exit: 0 = clean, 1 = issues found, 2 = operational

scg version
  Print version string.
```

## Integration

SCG is designed to be consumed in multiple ways — not just as a CLI for humans.

### As a CLI subprocess
Any tool, script, or agent can invoke `scg` as a subprocess and interpret exit codes + stdout. This is the simplest integration path. Exit code 0 = clean, 1 = finding, 2 = SCG could not complete (not a finding; retry).

### As a CI step
GitHub Action (`data-insights-ai/rho-scg@v0.11.0`), GitLab CI template (planned), or raw `curl | sh` in any CI system.

### Via the SCG Platform API
`GET /v1/resolve/{ecosystem}/{ref}`, `GET /v1/profile/{ecosystem}/{tool}`, `POST /v1/check` (server-side batch check; the CLI verifies locally against `/v1/resolve` and does not use it). REST API with JSON responses. Requires `SCG_API_KEY`.

### When to invoke SCG

An agent or automation should invoke SCG when:
- A user asks to verify or audit their CI/CD supply chain
- A user asks to lock or pin their dependencies
- A user asks about secret exposure in their CI pipeline
- A pull request modifies `.github/workflows/`, `Dockerfile`, `requirements.txt`, `package.json`, or similar CI config files
- Before deploying or merging code that changes CI/CD configuration
- As a pre-merge gate in any automated pipeline
- Before installing a package: `scg add`. Show the user the reasons of an "ask"

### Machine-readable output

`init`, `check`, `scope` and `audit` support `--json` for structured output:

```json
{
  "schema_version": 1,
  "command": "check",
  "status": "drift_detected",
  "exit_code": 1,
  "summary": { "total": 14, "verified": 13, "drifted": 1, "unverified": 0 },
  "drift": [
    {
      "ecosystem": "github_action",
      "reference": "aquasecurity/trivy-action@v1",
      "locked_hash": "57a97c7e...",
      "live_hash": "ff00bad1...",
      "severity": "critical",
      "detail": "..."
    }
  ],
  "not_covered": [
    { "declaration": "yarn.lock", "reason": "a lock file scg does not read" }
  ]
}
```

### Environment requirements

| Variable | Required | Purpose |
|---|---|---|
| `SCG_API_KEY` | Recommended | Raises the request budget from 15 dependencies an hour (anonymous) to your plan's limit |
| `SCG_ORGANIZATION` | In GitHub Actions | Instead of a key: the organization that has allowed the repository; the job needs `id-token: write` |
| `SCG_PLATFORM_URL` | Optional | Platform endpoint; defaults to `https://scg.data-insights.ai` |

`GITHUB_TOKEN` is **not** used and not needed. For public
packages the CLI never calls GitHub, Docker Hub, npm or PyPI: the SCG platform
resolves them. npm packages and images that `.scg.yaml` declares `private` are read at the
declared registry with the credentials of the user's own npm or Docker configuration; commit
`scg.private.lock` together with `scg.lock` (docs/private-registries.md).

### Exit codes

| Code | Meaning | Agent action |
|---|---|---|
| 0 | Clean — everything verified | Proceed normally |
| 1 | Finding — drift or a secret violation | Report findings, halt pipeline |
| 2 | Operational — SCG could not complete the check | Retry; do **not** report as a finding |
| 64 | Wrong usage | Correct the command |

Exit code 2 means the platform was unreachable, the request budget was spent, or
its data was too old to trust. Nothing was detected about the dependencies, so
treating it as a detection turns an SCG outage into a false alarm.

## Supported Ecosystems

| Ecosystem | Config files | Status |
|---|---|---|
| GitHub Actions | `.github/workflows/*.yml` with reusable workflows, job containers and services, and the repository's own actions they use | Implemented |
| Docker | `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.dockerfile` | Implemented |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` | Implemented |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock` (the resolved tree), `requirements*.txt` (only the pinned lines) | Implemented |
| Go | `go.sum`, `go.work.sum` (without modules only looked at to choose versions) | Implemented |
| Rust | `Cargo.lock`; crates that `.cargo/config.toml` takes from elsewhere, such as a vendor directory, are listed as not covered | Implemented |
| PHP | `composer.lock`: Packagist names a commit and no checksum, so an entry counts only if its address fixes the commit (GitHub, GitLab.com, Bitbucket) | Implemented |
| Helm | `Chart.yaml` | Planned |

## Data Model

SCG models dependencies as a temporal knowledge graph:

- **Nodes:** Tool, Digest, Step, Secret, Pipeline, Profile, SecretPattern
- **Key relationship:** `RESOLVES_TO` (Tool -> Digest) is temporal — carries ValidFrom/ValidTo timestamps enabling drift detection over time

## Limitations

- Helm not yet implemented
- Lockfiles are signed by the platform and verified against the platform key compiled into the CLI; a signature by any other key is rejected
