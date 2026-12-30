# Getting Started

## Installation

### Binary Release

```bash
curl -sSfL https://scg.data-insights.ai/install.sh | sh    # Linux and macOS
```

### From Source

```bash
git clone https://github.com/data-insights-ai/rho-scg.git
cd rho-scg
make build
./scg version
```

Requirements: Go 1.27.5+

## First Run

### 1. Initialize your lockfile

Navigate to your project root. Workflows are optional: `scg init` also
reads npm and Python lock files and Dockerfiles, so a local project with no `.github` directory works. Pass
`-root` to scan somewhere other than the working directory.

```bash
cd your-project
scg init
```

SCG scans your workflow files, resolves every dependency to an immutable digest, and writes `scg.lock`.

### 2. Review and commit

```bash
# Review what was found
cat scg.lock

# Commit the lockfile
git add scg.lock
git commit -m "Add supply chain lockfile"
```

The `scg.lock` file should be committed to your repository. It's the source of truth for what your CI pipeline should be running.

### 3. Add to CI

Check when a dependency file changes, and once a day. A pull request that changes no
dependency brings in nothing new, and the daily run finds what moved upstream. Checking
in every run finds no more and uses up your allowance, which counts every dependency
each time it is checked.

```yaml
# .github/workflows/scg.yml
on:
  pull_request:
    paths: [scg.lock, package-lock.json, go.sum, Cargo.lock, composer.lock, requirements*.txt, '**/Dockerfile', '.github/workflows/**']
  schedule:
    - cron: '17 5 * * *'

jobs:
  scg:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    env:
      SCG_API_KEY: ${{ secrets.SCG_API_KEY }}
    steps:
      - uses: actions/checkout@v4
      - name: Verify supply chain
        run: |
          curl -sSfL https://scg.data-insights.ai/install.sh | sh
          scg check
```

List under `paths` the files your project has. The key is a CI key: an owner of your
organization creates it on the [account page](https://scg.data-insights.ai/account),
on a paid plan. It needs no seat and keeps working when people leave. Pull requests from
forks get no secrets.

#### Without a stored key

On GitHub a run can prove itself, so there is no key to store, rotate or leak. An owner of your
organization allows the repository, or all of your GitHub account, once on the
[account page](https://scg.data-insights.ai/account) under "API keys", and the workflow
names the organization by the id shown there:

```yaml
    permissions:
      contents: read
      id-token: write            # lets the run ask GitHub for its token
    env:
      SCG_ORGANIZATION: 00000000-0000-0000-0000-000000000000
```

With the action, use its input `organization` instead of the variable. Everything else is as
with a CI key: a paid plan, no seat, the same allowance. The token is made for SCG alone and
holds for a few minutes. Pull requests from forks never get one: nobody then knows
the policy of your organization, so the check ends as incomplete (exit code 2). To check them
without an account and without that policy, name the organization only for your own branches:

```yaml
      SCG_ORGANIZATION: ${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && '00000000-0000-0000-0000-000000000000' || '' }}
```

`SCG_API_KEY` goes first if both are set.

If any dependency has drifted since you locked it, `scg check` exits with code 1 and your build halts. Exit code 2 means SCG could not complete the check (platform unreachable or its data too old to trust): retry, it says nothing about your dependencies.

Lines under "Worth a look" name dependencies that were published in an unusual way, such as by a new publisher or with a new install script. They do not fail the check: the digest is the one you locked. Look at the release before you rely on it.

### 4. Scope secrets (optional but recommended)

`scg scope` fails the job when a step could read a secret its tool must not see.
It cannot take the secret away from a later step, so remove it from that step:

```yaml
      - name: Check the secrets Trivy would see
        run: scg scope --step trivy-scan

      - uses: aquasecurity/trivy-action@v1
```

## Updating Dependencies

When you intentionally update a dependency:

```bash
# Re-resolve all dependencies and update the lockfile
scg update

# Review the changes
git diff scg.lock

# Commit
git add scg.lock
git commit -m "Update dependency digests"
```

## Full Audit

Run a comprehensive audit of your CI pipeline:

```bash
scg audit
```

This combines dependency verification and secret exposure analysis into a single report. Run it in CI where secrets are injected for accurate results.

## Troubleshooting

### "tool not found"
The registry has no such version, tag or image, or it is private. Check the name. Your own
packages are declared in `.scg.yaml`: [Private registries](private-registries.md).

### "Lockfile is not signed"
Run `scg init` to regenerate and sign the lockfile.

### Rate limiting
Without a key: 15 dependencies an hour per address. Run `scg login` on your computer, or
use a CI key or [no key at all](#without-a-stored-key) in CI. Then the monthly allowance of
[your plan](https://scg.data-insights.ai/#pricing) counts, one for each person and one for
all CI keys together. When it is used up twice over, `scg check` says so and exits with 2:
nothing was checked, and nothing is said about your dependencies.

## Watching a repository

`scg check` verifies on demand. To be told about drift between runs, register
the signed lockfile with the platform:

```bash
scg init --watch            # or: scg watch, after init
scg watches                 # what your organization watches
scg intel --watched         # drift events for those tools only
```

Drift on a watched tool reaches the webhook configured on the account page
(Pro) and the organization's private feed (Enterprise, `scg intel --private`).
Your plan says how many repositories it watches; one more exits 2 and names the plan
that allows it.
