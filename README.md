# Supply Chain Guardian (SCG)

**What is your code trusting right now?**

Most projects run on hundreds of packages written by people you have never met. SCG shows
which of them can change under you, and which updates look unusual. It does so from the
moment of a release: a scanner can only warn about what somebody has already reported.

**[Check a public repository](https://scg.data-insights.ai/#try)** in the browser, without
installing anything or signing in, or [look up a single package](https://scg.data-insights.ai/#lookup). The
[documentation](https://scg.data-insights.ai/docs) starts with the [first steps](https://scg.data-insights.ai/docs/getting-started).

- **What changed:** `scg init` records what every dependency resolves to in a signed
  `scg.lock`. `scg check` reports a tag that moved, a version that was published
  again, and a dependency the record does not have.
- **What is unusual:** for npm and PyPI, SCG looks at how a version was published:
  three days old or less, a new publisher, by hand where earlier versions came from
  CI, a new install script, no signature, a file added later, withdrawn.
- **What a step can read:** `scg audit` reports the credentials a workflow step hands
  to a tool that does not need them.
- **Before it is installed:** `scg add` checks a package first, and a hook does the same
  for an AI agent that installs packages for you.

Keep your lock file and your scanner. SCG does not intercept installs,
inspect processes or search code for malware. A matching fingerprint says that the
content is the recorded one, not that it is safe, and a first record takes what was there
when you made it.

## Quick start

```bash
curl -sSfL https://scg.data-insights.ai/install.sh | sh    # Linux and macOS

scg init                                                   # writes scg.lock
git add scg.lock && git commit -m "Record dependencies"
scg check                                                  # when dependencies change, and once a day
```

From source: `make build`.

What a check reports, shortened, for a package released by a new publisher and a
tag that was moved:

```
  Worth a look (1); this does not fail a check:
      left-pad@1.3.1    published by somebody new

  CRITICAL DRIFT DETECTED

      acme/deploy@v1
      Locked: 11bd71901bbe5b1630ceea73d27597364c9af683
      Live:   8f4b7f84864484a7bf31766abe9204da3cbe65b3
```

### In GitHub Actions

```yaml
- uses: actions/checkout@v4        # pin this one too
- uses: data-insights-ai/rho-scg@v0.18.0
  with:
    mode: check
```

Put it before the steps it should guard. GitHub has already fetched the actions of
the job by then: to run only recorded commits, pin them or use GitHub's own
[lock file for actions](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available),
`.github/workflows/actions.lock`. SCG reads that file and compares
the actions in it, including those that other actions use.

### Before a package is installed

```bash
scg add express     # checks the newest version, then installs exactly that one
scg add serde       # the same with cargo, composer, uv, poetry, pnpm, yarn or bun
```

The answer is allow, ask or block, with the reason: a version only hours old, another
publisher than before, a new install script, a name that does not exist. Claude Code
gets the same check with `scg hook`, other AI agents with `scg mcp`, and
`.scg.yaml` says what your repository refuses. With a key, the policy of your organization
applies beside it: [docs/before-install.md](docs/before-install.md).

### A signed record of a check

```bash
scg check --record-file scg-record.json    # needs a key and a plan with records
                                           # --record-private names private packages in it
scg record verify scg-record.json          # offline
```

The platform signs what the check reported, and apart from that what it knew itself. What
this proves and what not: [docs/records.md](docs/records.md).

## Which attacks this is about

| What happened | What SCG says |
|---|---|
| **tj-actions/changed-files** (March 2025): existing tags were moved to a malicious commit that read CI secrets | The tag resolves to another commit than recorded; the commit is on no branch; `scg audit` names the secrets a step did not need |
| **chalk** and **debug** (September 2025): a phished maintainer's account replaced 19 packages | One account published for many projects at once |
| **axios** (March 2026): a stolen token, and a dependency made for the attack | Not from the project's usual build; brings in a days-old package |
| **ultralytics** 8.3.41 (December 2024): the project's own build was manipulated | Only that the version is new |

[scg.data-insights.ai/attacks](https://scg.data-insights.ai/attacks) has all 24
harmful releases we replayed, with the 7 that showed no sign besides being new, and how
often a sign turned out to mean nothing. A comparison with your
record does not warn a project that accepted the malicious version into it.

## Commands

| Command | Purpose | Exit Code |
|---|---|---|
| `scg init` | Read the project, resolve all dependencies, write `scg.lock` | 0 = success, 2 = operational |
| `scg add PACKAGE...` | Check packages before they are installed, then install the versions that were checked (`--dry-run` only checks) | 0 = allowed, 1 = refused or left to a person, 2 = operational |
| `scg check` | Verify the baseline signature, compare the project's current dependencies with the baseline, and compare the recorded entries with live state (`--record` has the result signed) | 0 = clean, 1 = drift, a dependency outside the baseline or a version a policy refuses, 2 = operational |
| `scg record verify FILE` | Verify and show a signed record of a check, offline | 0 = signed by the platform, 1 = not, 2 = not readable |
| `scg update` | Re-resolve all dependencies, update `scg.lock` | 0 = success, 2 = operational |
| `scg scope --step NAME` | Report which forbidden secrets a step can see (`--sanitize` clears them inside scg only) | 0 = clean, 1 = violations, 2 = operational |
| `scg audit` | Full security report (drift + secret exposure) | 0 = clean, 1 = issues, 2 = operational |
| `scg watch [--repo NAME]` | Upload the signed `scg.lock` so the platform watches its tools for this repository (needs a key) | 0 = watching, 2 = operational |
| `scg unwatch [--repo NAME \| --all]` | Stop watching a repository, or every repository | 0 |
| `scg watches [--json]` | List watched repositories and tools | 0 |
| `scg intel [--watched\|--private] [--stix]` | Drift and burst events: the public feed, only your watched tools, or your organization's private feed | 0 |
| `scg login` / `scg logout` | Sign this machine in to your organization by browser; `--no-browser` prints a link to open on another machine (stores a key, owner-only), or forget it | 0 |
| `scg hook` / `scg mcp` | The check of `scg add` for Claude Code and for other AI agents | 0 |
| `scg version` | Print version | 0 |

`--json` on `init`, `check`, `scope`, `audit` and `watches` prints a structured
result with the same exit code the terminal run would have. `check` and
`audit` include the findings: `summary` (total, verified, drifted, unverified),
`drift[]` (ecosystem, reference, both hashes, severity, detail),
`unverified[]`, `notices[]` (unusual about how a dependency was published; does
not fail the run), `refused[]` and `accepted[]` (what a policy blocks, and what an
exception lets pass, with `policy`: `organization` or `repository`), `record` (of
`--record`: `id`, or `error`), `changes[]` (what differs from the baseline) and
`not_covered[]` (what cannot be checked, with the reason); `scope` includes `violations[]`, the tool and where its profile
came from (`seed` for a hand-written profile, `derived` for one read from the action's own manifest, plus `+override` when your organization's override applied).

`init --watch` and `update --watch` upload the lockfile right after writing it.
The repository name comes from `--repo`, `SCG_REPO`, `GITHUB_REPOSITORY`,
`CI_PROJECT_URL` or the git remote, in that order. Watching more repositories
than the plan allows, or reading the private feed on a plan without it, exits
2 with the plan that would allow it; that is never reported as a finding.

What SCG cannot check is named, never skipped in silence: an unpinned
requirement, an image built from a build argument without a default, a
dependency from a git URL, a lock file it has no parser for (`yarn.lock`,
`Gemfile.lock`). `scg init` records these in the baseline and `scg check` lists
them; one that is not in the baseline is a change like any other, exit 1.

## Configuration

Zero-config by default. Optional environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `SCG_API_KEY` | (none) | API key of your organization; without it `scg login` credentials are used, else anonymous |
| `SCG_ORGANIZATION` | (none) | In GitHub Actions instead of a key: the organization that has [allowed the repository](docs/getting-started.md#without-a-stored-key) |
| `SCG_REPO` | (detected) | Repository name for `watch` and `check --record`, e.g. `github.com/acme/app` |
| `SCG_PLATFORM_URL` | `https://scg.data-insights.ai` | Platform API endpoint |
| `SCG_LOCKFILE` | `scg.lock` | Lockfile path |
| `SCG_WORKFLOW_DIR` | `.github/workflows` | Workflow directory |

`GITHUB_TOKEN` is not read by the CLI. Public packages are resolved by the platform,
which holds the registry credentials server-side; you need no GitHub token,
Docker Hub account or registry credentials for them.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean — everything verified |
| 1 | Finding — drift, a dependency the baseline does not have, a secret violation, or no valid baseline to compare with |
| 2 | Operational — SCG could not complete the check (platform unreachable, budget spent, or its data too old to trust), could not read a project file or a policy, or got no record where `--record` asked for one |
| 64 | Wrong usage — an unknown flag, command or step |

Fail your build on 1. Retry on 2: it says nothing about your dependencies, only
about SCG's availability.

## Supported Ecosystems

| Ecosystem | Config files | Status |
|---|---|---|
| GitHub Actions | `.github/workflows/*.yml` with reusable workflows, job containers and services, and the repository's own actions they use | Implemented |
| Docker | `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.dockerfile` | Implemented |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` | Implemented |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock` (the resolved tree), `requirements*.txt` (only the pinned lines) | Implemented |
| Go | `go.sum`, `go.work.sum`: the modules a build takes code from, not those only looked at to choose versions. Copies in `vendor` are listed as not covered | Implemented |
| Rust | `Cargo.lock`; crates that `.cargo/config.toml` takes from elsewhere, such as a vendor directory, are listed as not covered | Implemented |
| PHP | `composer.lock`: Packagist names a commit and no checksum, so an entry counts only if its address fixes the commit (GitHub, GitLab.com, Bitbucket) | Implemented |
| Helm | `Chart.yaml` | Planned |

These files are read in the root of the project (`-root`). Lock files and
Dockerfiles in subdirectories, and formats SCG does not read, are listed as not
covered. An npm or pnpm lock file must demand the file npm published: another
`sha512` is a finding, whatever address the package comes from.

Packages from your own registry are declared in `.scg.yaml`. SCG then reads npm packages
there, with the credentials npm has, and never names them to the platform; a public
package of the same name is a finding:
[docs/private-registries.md](docs/private-registries.md). One that is not declared is
listed as not covered if its lock file entry names another address; without an address,
as pnpm writes it, `scg init` stops at it.

A version 1 `scg.lock` lacks that record, so a changed address can go unnoticed.
Renew it with `scg update`.

What is not covered is written to `scg.lock` as the file declares it, without
user names, passwords and queries. A token in the path of an address, as some
private registries use, cannot be recognised: do not commit those.

A lock file is the whole resolved tree; `requirements.txt` is not. It names
what somebody asked for, not what pip installed, so a baseline built from it
covers the pinned lines and not the packages underneath them. Run `uv lock`,
`poetry lock`, `pipenv lock` or `pip-compile` and rerun `scg init`; the CLI
says so when it finds no lock file.

## The platform

The CLI asks the platform at `scg.data-insights.ai` about every dependency and has
no fallback: without an answer the check is incomplete (exit 2). Without a key
it answers for 15 dependencies an hour, with one for the
[allowance of your plan](https://scg.data-insights.ai/#pricing). Each package has a public page, for example
[express](https://scg.data-insights.ai/package/npm/express).

## Documentation

Everything a user needs is at **[scg.data-insights.ai/docs](https://scg.data-insights.ai/docs)**:

| Document | Contents |
|---|---|
| [First steps](https://scg.data-insights.ai/docs/getting-started) | Installation, first run, CI |
| [Commands and settings](https://scg.data-insights.ai/docs/commands) | Every command, exit code and setting |
| [Before an install](https://scg.data-insights.ai/docs/before-install) | `scg add`, the hook, the MCP server and the policies |
| [Private packages](https://scg.data-insights.ai/docs/private-registries) | Declaring your own packages, and what the platform sees |
| [Signed records](https://scg.data-insights.ai/docs/records) | Proof of a check, and what it proves |
| [Security model](https://scg.data-insights.ai/docs/security-model) | Which attacks SCG is about, and what it has to trust |
| [Signatures](https://scg.data-insights.ai/docs/signing) | What the platform signs |
| [The lock file](https://scg.data-insights.ai/docs/lockfile-spec) | The format of `scg.lock` |

For work on the CLI itself: [architecture](docs/architecture.md). For agents and tools that
call it: [SKILL.md](SKILL.md).

## Development

```bash
make build    # compile binary
make test     # unit tests
make ci       # full: fmt + vet + build + race tests
make cover    # coverage report
```

Requirements: Go 1.27.5+

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Priority areas: ecosystem parsers, CI platform integrations.

## Security

- **Vulnerabilities:** security@data-insights.ai
- **Dependencies:** minimal tree, audited with `govulncheck`

See [docs/security-model.md](docs/security-model.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
