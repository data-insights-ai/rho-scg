# Architecture

## Overview

SCG is a Go CLI that records a project's dependencies as resolved fingerprints and reports when what the project uses stops matching that record, together with the credentials each step can reach. It runs locally and in pipelines. The CLI asks the SCG Platform API about every public package and for signatures; it needs no registry tokens and no configuration. Only packages a repository declares private are read at their own registry.

```
User Interface        scg init | check | scope | audit
                           |
Logic Layer           project -> baseline / selection / drift / audit -> report
                           |
SCG Platform          scg.data-insights.ai
                           |
Data Engine           temporal knowledge graph
```

## Core Design Decisions

### 1. Platform-Only Resolution of Public Packages

For public packages the CLI never calls GitHub, Docker Hub, PyPI, or npm directly. Their resolution goes through the SCG Platform, which continuously crawls and indexes CI/CD tools. This means:

- Zero configuration for users (no `GITHUB_TOKEN`, no registry accounts)
- Centralized drift detection across all users
- Rate tiers scale with subscription, not registry limits

The one exception are the packages `.scg.yaml` declares private: `internal/private` reads npm and Python packages and images at the declared registry with the credentials of the user's own configuration of npm, pip, uv or Docker, and the platform is not asked about them. Its resolver wraps the platform's, so that `init`, `check` and `audit` treat both alike; `platform.Client.Private` refuses such a name wherever else one would be sent. See [private-registries.md](private-registries.md).

### 2. Two Independent Defense Layers

```
Layer 1: Manifest Enforcement
  "Is this dependency the same binary we approved?"
  Detects: tag hijacking, typosquatting, dependency confusion

Layer 2: Secret Scoping
  "Does this tool need access to this secret?"
  Prevents: credential theft, lateral movement, privilege escalation
```

Either layer alone breaks a supply chain attack. Together, they make it structurally impossible.

### 3. Temporal Drift Detection

The platform stores resolution history using temporal edges in a knowledge graph. When `actions/checkout@v4` resolves to a different commit SHA than yesterday, that's drift — possibly a tag hijack.

The CLI doesn't run graph queries — it calls `GET /v1/resolve` and compares the result to what's locked in `scg.lock`.

### 4. Lockfile Is the Portable Artifact

Users interact with:
- `scg.lock` — a human-readable JSON lockfile (committed to git)
- `scg.private.lock` — the entries of private packages, if there are any (committed too; `scg.lock` has its digest)
- CLI commands — `scg init`, `scg check`, `scg scope`
- Exit codes — 0 (clean), 1 (drift/violations), 2 (SCG could not complete; not a finding), 64 (wrong usage)

## Data Flow

### `scg init`

```
1. Read the project files (internal/project, parser)
2. Parse each file -> ToolRef[], SecretRef[], StepDef[]
3. For each ToolRef:
   a. Resolve reference -> digest via platform /v1/resolve, or at the declared private registry
   b. Record in lockfile structure
4. Move private packages to scg.private.lock and put its digest into the lockfile
5. Sign lockfile via platform /v1/sign (ed25519-platform)
   Without the platform there is no lockfile: init fails
6. Write scg.lock
```

### `scg check`

```
1. Read scg.lock
2. Verify the platform signature against the key compiled into the CLI, then the digest of scg.private.lock
3. Read .scg.yaml, which declares the private packages. If it cannot be read: exit 2, before any request
4. Read the project again; report what the baseline does not have, and what it no longer needs
5. For each ToolEntry in lockfile:
   a. Re-resolve reference via platform /v1/resolve, or at the private registry it was recorded from
   b. Compare live digest vs. locked digest
   c. If different: CRITICAL drift (possible tag hijack)
6. A tool the platform cannot answer for, or whose digest is past its freshness budget, is reported unverified
7. Judge what is known about each version by the policy of the organization (GET /v1/policy, only with a key)
   and by .scg.yaml, each by itself (internal/rules); if that of the organization cannot be read, the check is incomplete
8. Report results
9. With --record: send record.Report, without the names of private packages unless --record-private, to POST /v1/records, verify the signed answer against record.PublicKey,
   compare it with what was sent (cmd/scg/record.go). It never improves the exit code
10. Exit 0 (clean), 1 (finding, also when other entries could not be verified) or 2 (something could not be verified: an SCG failure, not a finding)
```

### `scg scope`

```
1. Parse workflows to find the named step and its tool
2. Fetch security profile from platform /v1/profile
3. Scan local environment for secret-like variables
4. Match secrets against profile's forbidden regex patterns
5. Report violations
6. Optionally: clear forbidden env vars inside the scg process (--sanitize;
   later commands are separate processes and are unaffected)
```

## Signing Model

### Platform Signing (default)

The platform signs lockfiles with a persistent ed25519 key. Verification via `GET /v1/pubkey`.

There is no local fallback: if the platform cannot sign, `scg init` fails. The
key inside the lockfile is informational; verification uses the platform key
compiled into the CLI (`manifest.PlatformPublicKey`), so a lockfile signed by
any other key is rejected.

### Records of checks

`scg check --record` gets a record signed with another key, `record.PublicKey`, also
compiled in. `/v1/sign` signs any bytes for anybody, so the lockfile key could not vouch
for a record. See [records.md](records.md).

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
