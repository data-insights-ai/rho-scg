# Check a package before it is installed

`scg add`, the hook for Claude Code and the MCP server give the same answer, from
the same rules:

| Answer | Meaning |
|---|---|
| allow | nothing unusual is known |
| ask | a person should look at the reasons, or SCG could not check it |
| block | a policy refuses it, the repository's or the organization's |

"Allow" does not say that the code is harmless: SCG does not read it. It says that
nothing about the way the version was published is unusual.

## On the command line

```bash
scg add express                  # checks the newest version, then installs exactly that one
scg add pypi:flask==3.1.2        # a Python package in a project that also has npm
scg add serde                    # a crate, in a project with a Cargo.toml
scg add monolog/monolog          # a PHP package, in one with a composer.json
scg add --dry-run express        # only checks
```

It uses the package manager the project's lock file belongs to (npm, pnpm, yarn, bun,
uv, poetry, cargo, composer). Of several it takes the one the name belongs to, if that is
clear: only PHP packages are called `vendor/name`. Otherwise it asks for `--ecosystem`.

A name proves nothing about the file: a dependency from any address may call itself
`lodash@4.17.21`. With npm, pnpm, cargo and composer, SCG therefore has the package manager write its lock
file in a temporary copy of the project first, and compares the digests in it with
those the public registry published (of a PHP package the commit: Packagist has no digest of
the files). It then installs from that lock file, so the
package manager refuses a file that changed in the meantime. As with every `npm install`
without a name, the scripts of your own project run (`prepare` for example). The packages the install brings along are checked
the same way with a key; without one, SCG only names those that do not come from the
public registry.

To Cargo a version is the lowest that will do: `cargo add serde@1.0.100` locks the newest 1.x.
`scg add` locks the one that was checked. The copy of a Rust project has its sources only as
empty files, and nothing is built. A PHP package is written into `composer.json` with its exact
version.

The others, workspaces of npm and pnpm, and Rust or PHP projects with parts outside their own
directory or crates from another source cannot say beforehand what they would install. There SCG
asks if a setting names another registry, and says that the dependencies were not
checked. `scg check` compares them with your record afterwards.

Exit codes: 0 allowed (and installed), 1 refused or left to a person, 2 not checked,
64 wrong usage. `--json` prints the answer and installs nothing; its field
`dependencies` says whether what the packages bring along was checked.

## In Claude Code

In `.claude/settings.json` of the repository:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "scg hook" }] }
    ]
  }
}
```

Before a command such as `npm install`, `pnpm add`, `npx`, `pip install`, `uv add`, `uvx`,
`cargo add`, `cargo install` or `composer require` runs, the packages it names are checked. If there is nothing to say, Claude Code
goes on as it would have; otherwise it asks you, or refuses, with the reason. If SCG
cannot be reached, it asks.

The policy is that of the directory the command installs into. `scg hook` follows
`cd DIR &&` or `cd DIR;` with a directory written out, and one directory flag of the program
that installs (`npm --prefix ../shop`); after anything else that may change the directory, such
as `cd "$DIR"`, `eval`, `sudo -D` or a loop with `cd`, it asks you and looks nothing up.

It also asks where it cannot tell which file or version would be installed: a name from a variable, another registry in the command, `--pre`, a package
that `package.json` already holds to a range, or `cargo add serde@1.0.100` (write `serde@=1.0.100`). So too where `Cargo.toml` has the crate or a
`rust-version` already, or `composer.json` a `minimum-stability` or a platform. It checks the named packages by name and version,
not their dependencies or the project's registry settings; `scg add` does.
Updates (`npm update`) and installs from the lock file name no version and pass; `scg check`
is for those. The hook does not know which PHP or Rust is installed: with an old one, Composer
or Cargo may take an older version than the newest, which is the one that was checked.

It reads commands as people and agents usually write them. An agent that wants to
get around it can, and it can edit the policy as well: protect `.scg.yaml` with a
code owner, or use a policy of the organization. `scg check` in CI looks at what was really installed.

## For other agents

`scg mcp` serves the tool `check_packages` over the Model Context Protocol on standard
input and output:

```json
{ "mcpServers": { "scg": { "command": "scg", "args": ["mcp"] } } }
```

## The policy

`.scg.yaml` at the root of the repository. Without it, versions younger than three days
and everything unusual are a question, and only `other_file` is refused.

```yaml
version: 1
minimum_age: 7d            # h, d or w
rules:                     # allow, ask or block; what is not named stays at ask
  recent: block            # younger than minimum_age
  provenance_lost: block   # published by hand, where earlier versions came from CI
  provenance_invalid: block # its proof of where it was built does not hold for this file
  other_source: ask        # built from another repository than the version before it
  new_publisher: ask       # by somebody who published no earlier version
  install_script: ask      # runs a script at install, no earlier version did
  new_dependency: ask      # brings in a package that is itself only days old
  publisher_burst: ask     # the same account published for several projects at the same time
  off_branch: ask          # an action whose commit is on no branch, unlike earlier versions
  unsigned: ask            # without the registry's signature
  file_added: block        # a file was added after the release
  yanked: block            # withdrawn by its maintainers
  not_found: block         # its registry does not have it
  other_file: block        # the install would take another file than the published one
  unknown_history: ask     # how it was published is not known
exceptions:
  - package: npm:left-pad@1.3.0   # or npm:left-pad for every version
    rule: install_script
    reason: builds a native module, read the script
    by: security team             # who accepted it; may be left out
    until: 2027-03-31             # the last day; leave it out for no end
```

Packages from your own registry are declared in the same file, under `private`:
[private-registries.md](private-registries.md).

An exception names an ecosystem (`npm`, `pypi`, `cargo`, `composer`, `go_module`, `github_action`
or `docker`) and an exact version or none; ranges are refused. The file is looked for from the current directory up to the
root of the repository; without a repository, in the current directory only.

The answers show an exception with its reason and with `by`. `by` is text like the
reason: SCG does not check who wrote it. The history of the file in git does.
A team is enough; a person need not be named. `scg check --record` puts both texts into the
signed record, which nobody can change afterwards.

### The policy of the organization

An organization can keep one policy of the same form on the platform. With a key
configured (`scg login` or `SCG_API_KEY`), `scg add`, `scg hook`, `scg mcp` and `scg check`
read it once per run (the MCP server again after five minutes) and judge by it as well:

- Each policy is judged by itself, and the stricter answer counts. An exception in
  `.scg.yaml` lifts no rule of the organization, and the other way round.
- Each reason names the policy it comes from.
- In a repository without `.scg.yaml` only the organization's policy applies. The defaults
  are for where there is neither; a rule the organization does not name has its default there too.
- If it cannot be fetched or read, nothing is allowed on that basis: `scg add` installs
  nothing and `scg check` is incomplete, both with exit code 2, and the hook asks.

Without a key it is not fetched and does not apply, so give CI a key.

`scg check` applies the policies as well: a recorded version that a rule blocks fails the check
with exit code 1, one that asks is listed. One the registry does not have was not
verified: exit code 2, whatever the policy says. If the policy of the
organization cannot be read, or names a rule that does not exist, the check is incomplete:
exit code 2, unless it found something else. If `.scg.yaml` cannot be read, the check ends
with exit code 2 before it asks about any package, because that file can declare private ones. What passes only because of an exception is listed.

SCG knows most about npm. PyPI does not say who published a version, so of these only
`recent`, `provenance_lost`, `provenance_invalid`, `other_source`, `file_added` and `yanked` occur there; for GitHub Actions
only `off_branch`, for Rust `recent` and `yanked`, for PHP `recent`.
