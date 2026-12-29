# AGENTS.md: Supply Chain Guardian (SCG), the command line

A Go CLI that records a project's dependencies with their digests in a signed
`scg.lock`, reports what changed since, and names secrets a tool must not see.
The CLI is open source; the platform behind it (`sigma-scg-platform`, live at
scg.data-insights.ai) is the paid product.

## Commands

```bash
make check      # before every commit: format, vet, build, tests
make ci         # the same with lint and the race detector
make vulncheck  # govulncheck, pinned in tools/go.mod
make cover-gate # total coverage of 75 % or more; raise it, never lower it
```

## Layout

`internal/checks` tests who may import whom; enter a new package there first.

| Package | What it holds |
|---|---|
| `api` | the contract with the platform: ecosystem names and wire types |
| `resolver` | what resolves a reference to a digest |
| `parser` | one parser per file format; the platform's public audit uses it too |
| `policy` | the rules of a repository or an organization, and what they say about a version |
| `record` | the signed record of a check |
| `manifest` | the lockfile, its canonical bytes, the pinned platform key |
| `cmd/scg` | flags, order of steps, exit codes |
| `internal/project` | which files are read; `init` and `check` read the same |
| `internal/baseline` | creating, signing and reading `scg.lock` and `scg.private.lock` |
| `internal/selection` | declared dependencies against recorded ones |
| `internal/drift`, `internal/lookup` | recorded digests against current ones |
| `internal/rules` | the policies that apply together: the repository's and the organization's |
| `internal/private` | packages the repository declares private, read at their own registry |
| `internal/scope`, `internal/audit` | secrets against profiles; the whole report |
| `internal/report` | output for people, JSON, SARIF |
| `internal/platform`, `internal/login`, `internal/config` | the API client, signing in, settings |
| `internal/fault` | failures of SCG and wrong usage, as opposed to findings |

`api`, `resolver`, `parser`, `policy`, `record` and `manifest` are public: `sigma-scg-platform`
imports them. `parser/dockerlex.go` and `dockerlines.go` read Dockerfiles as
BuildKit does; compare a change with its parser on random files, because a
difference can hide an image.

More: `docs/architecture.md`, `docs/security-model.md`, `docs/lessons.md`.

## Rules

- **The platform is the only resolver of public packages.** For these the CLI never
  calls GitHub, Docker Hub, PyPI or npm, needs no token of theirs, and has no
  fallback. What the platform does not know is "not found".
- **Private packages are the one exception.** What `.scg.yaml` of the repository
  declares private is read at the declared registry (`internal/private`), and no
  request to the platform may name it: a new command that sends names first reads the
  policy (`rules.Repository`), ends if that fails, and sets `platform.Client.Private`. Credentials come from the user's own configuration for
  exactly the declared address, never from the repository, and go nowhere else
  (`docs/private-registries.md`).
- **The trust anchor is compiled in.** Signatures verify against
  `manifest.PlatformPublicKey`, never against the key in the file; only
  `ed25519-platform` counts; only `manifest.CanonicalJSON` makes the signed
  bytes. Another key is set at build time (`-ldflags -X`), never by environment.
- **Fail closed.** A finding is exit 1; what SCG could not check is exit 2; wrong
  usage is 64. Stale platform data is not verified data. A dependency that
  cannot be pinned is named (`Unsupported`, `not_covered`), never skipped. A
  secret pattern that does not compile is an error.
- **Every input is untrusted.** Files come from whoever opens a pull request.
  Bound size, nesting, repetition and time before decoding.
- Semver: in 0.x a breaking change needs a new minor, a patch never breaks. The
  version is in `action.yml` (`SCG_DEFAULT_VERSION`) too; the release fails when
  it differs from the tag.
- Files under 500 lines, `log/slog`, no emojis, no new dependency without asking.
- Tests never touch the network: use `internal/testutil`. A bug fix starts with
  a test that fails.
