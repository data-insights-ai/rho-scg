# Packages from a private registry

SCG asks its platform about packages, and the platform knows the public registries
only. A company's own package is unknown there, or worse: somebody else has published
one of the same name (dependency confusion). Declare your own packages in `.scg.yaml` at
the root of the repository:

```yaml
version: 1
private:
  - package: npm:@acme/*                  # a scope
    registry: https://npm.pkg.github.com/
  - package: npm:acme-*                   # all names that begin so
    registry: https://npm.acme.example/repository/npm/
  - package: pypi:acme-*
    registry: https://pypi.acme.example/simple/   # the index as in your lock file
  - package: docker:registry.acme.example/*
    registry: https://registry.acme.example/   # the registry in the name of the image
  - package: go_module:github.com/acme    # and all below it, as in GOPRIVATE
  - package: cargo:acme-*
  - package: composer:acme/*
```

The first entry that matches a name counts. If `.scg.yaml` cannot be read, SCG names no
package to the platform and ends with exit code 2. What is declared here has two effects:

- **The platform is not asked about it, in no command.** Neither names nor credentials
  leave your machine, except to the registry you declared.
- **npm, Python and images:** `scg init`, `scg update`, `scg check`, `scg audit` and, for npm, `scg add`
  read the digest at the declared registry and compare it like that of a public package. Python
  packages and images without a `registry` are listed as not covered.
  **Go, Rust and PHP:** SCG does not read private registries of these yet. The packages are
  listed as not covered, and are never counted as verified.

GitHub Actions cannot be declared.

## What is a finding

| What happened | What SCG says |
|---|---|
| The lock file demands another file than your registry has, for example one from npmjs under the same name | exit code 1, in `check`, `audit`, `init` and `update`; `scg add` refuses it (rule `other_file`) |
| The lock file takes a package declared private from the public npm registry, whatever its digest and also if your registry states none | exit code 1 in `check`, `audit`, `init` and `update`; `scg add` refuses it. Not if you declare the public registry itself as `registry` |
| `poetry.lock`, `uv.lock` or `Pipfile.lock` takes a package declared private from another index than the declared one, or demands a file (`sha256`) that index does not have. So too a `--hash` in `requirements.txt` | exit code 1 in `check`, `audit`, `init` and `update` |
| A Python lock file, `Cargo.lock` or `composer.lock` takes a package declared private from PyPI, crates.io or Packagist, also without a `registry` | exit code 1 in `check`, `audit`, `init` and `update` |
| The lock file has no `sha512` for a package declared private and takes it from another host than the declared registry, or does not say from where. Files and directories of the project are listed as not covered | exit code 1 in `check`, `audit`, `init` and `update`; `scg add` does not install it |
| An entry of `package-lock.json` or `pnpm-lock.yaml`, also of a public package, is in a form SCG does not know exactly (see below) | exit code 1 in `check`, `audit`, `init` and `update`; `scg add` does not install it |
| The lock file has a version that your registry does not have | exit code 1: `check` reports it as not in the baseline, `update` does not record it, `scg add` asks (rule `not_found`) |
| Your registry has another file under a recorded version | exit code 1, like every drift |
| `.scg.yaml` names another registry than the one the package was recorded from | exit code 1; nobody is asked before `scg update` |
| Your registry does not answer or refuses you | exit code 2, not verified |

The rules about how a version was published (`recent`, `new_publisher` and so on) do not
apply: nobody knows this of private packages.

`scg add` compares private files with npm and pnpm. With other package managers it cannot know
where the file would come from, and asks. So do `scg hook` and `scg mcp`, for every private
package and without contacting your registry.

SCG reads at most 16 MB about a package and 512 MB in a run from private registries; what is
beyond is not verified.

SCG takes the word of the declared registry. One that also passes on packages of npmjs
answers for these too; SCG notices only if the answer still points to npmjs. Reserve
your scope or names in such a registry.

A registry that states no `sha512` (GitLab states a SHA-1 only) gives SCG nothing to
compare with. The same holds if the lock file has none. `scg init` and `scg update` then compare
the address in the lock file with the one the registry states for this version
(`dist.tarball`): the same host is not enough, since others may have packages there. If they
are the same, the package is listed as not covered. If they differ, the exit code is 1. If
one is missing or can be read in two ways (`..`, `%2F`, a query), the package is not verified: the
exit code is 2 and nothing is recorded. pnpm often leaves the address out; set
`lockfile-include-tarball-url=true` in its configuration for such a registry.

`scg hook` applies the `.scg.yaml` of the directory a command installs into
(`cd ../shop && npm i @acme/ui`, `--prefix`). Where it cannot tell the directory for sure, as
after `cd "$DIR"`, it asks you and sends no name to the platform.

## Lock files SCG reads with private packages

Whoever opens a pull request writes the lock file, and could have SCG read another name or
address than npm or pnpm. If you declare private npm packages, SCG therefore accepts only entries
that have known keys, one name, an exact version and one address. Among others it refuses:

- a digest beside an address npm does not compare it for: a git repository, a directory, or a
  file on `github.com`, `bitbucket.org` or, without `/-/` in its path, `gitlab.com`
- git addresses of the form `git@host:user/project`
- lock files of pnpm 5 and older
- a private package installed under another name, another package installed under a private
  name, and a private package that comes inside another one (`bundleDependencies`)

Without private npm packages nothing of this applies.

## Credentials

**For npm** SCG uses those npm has, and only from your own configuration: the file `~/.npmrc`, the
one that `NPM_CONFIG_USERCONFIG` names (`actions/setup-node` sets it), or variables such as
`npm_config_//npm.acme.example/:_authToken`. It reads `_authToken`, `_auth`, and `username`
with `_password`, and puts in `${VARIABLES}`.

**For images** it uses those `docker login` wrote as name and password into `~/.docker/config.json`, or into
the directory that `DOCKER_CONFIG` names. This is so on most CI runners (`docker/login-action`). Docker
Desktop keeps passwords in another program (`credsStore`, `credHelpers`), which SCG does not start; the
message then says so. As with Docker, the password goes to the address where the registry
says its tokens are to be had. For private images on Docker Hub declare
`docker:acme/*` with `registry: https://docker.io/`.

**For Python** it uses the login your `~/.netrc` (or `NETRC`) has for exactly the host and port, or an
address with name and password for exactly the declared index in `pip.conf`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`,
`UV_DEFAULT_INDEX`, `UV_INDEX` and their older names. It does not read `UV_INDEX_…_PASSWORD` and `POETRY_HTTP_BASIC_…`,
because only the repository says which address those are for, and no keyring.

The index has to answer as PyPI's `/simple/` does and state the `sha256` of its files; GitLab, Artifactory,
Nexus and devpi do. SCG records the digest of the source archive, or else of the first wheel. A private package
in `requirements.txt` without `--hash` is listed as not covered: nothing says where pip takes it from. So is
one a lock file takes from a direct address, a path or version control: `check` reports it (exit code 1) until
`scg update` has recorded that it is not covered.

The declared address comes from a file that everybody who opens a pull request can
change. Therefore:

- Credentials are sent only if your configuration has them for **exactly** the declared
  host and path. npm also uses those of `//gitlab.example/` for an address below it; SCG
  does not. If they are missing, the message says for which address.
- An `.npmrc` or Docker configuration inside the repository is never read, not even by a link from your home
  directory.
- The address must begin with `https://`. Redirects are not followed.
- A host at a private address, on this machine or in the internal network is contacted
  only if your configuration names it (credentials, `registry=`, `@scope:registry=`, or for images
  a login).
  Other hosts are contacted directly, without a proxy.
- The policy of an organization cannot declare private packages; one that does is refused.

Not supported: client certificates, a `tokenHelper` of pnpm, the credentials of yarn and bun, and
credential helpers and identity tokens of Docker. SCG starts no program to get a password.

## The record

The platform signs `scg.lock` and therefore sees what is in it. Private packages are
recorded in `scg.private.lock` beside it; `scg.lock` contains only the SHA-256 digest of
its content, which includes a random value, so that names cannot be guessed from the digest.
The signature thus covers both. **Commit both files.**

Everything that is not covered is recorded in `scg.private.lock` too, also of public
packages: an address or an option can contain a private name in any form.

`scg watch` uploads `scg.lock` only: private packages are not watched.

A [record](records.md) of a check says how many private packages it leaves out, and names
them only with `--record-private`. It also contains the SHA-256 of `.scg.yaml`; who guesses
the whole text of that file can confirm the guess with it.

What the platform still sees when it signs: the paths of the files, the names of
jobs, steps and secrets, the name of the repository, and every package that is not
declared private. Do not put a confidential name into these. It does not store what
it signs.

After you take a declaration away, `scg check` and `scg audit` still name none of the
packages that `scg.private.lock` records, in any version. `scg update` then records them as
public ones and asks the platform about them.

After you declare packages that `scg.lock` already contains, run `scg update`. Until then
`scg check` fails and `scg watch` refuses to upload the file. Older versions of `scg`
refuse a `.scg.yaml` with `private`.

If you no longer declare a recorded package, `scg check` and `scg audit` fail and the
platform is still not asked about it. `scg update` then treats it as public and asks the
platform: remove the declaration only if its name may be known.

Protect `.scg.yaml`, `scg.lock` and `scg.private.lock` with a code owner: who changes all
three together changes what is compared with what.
