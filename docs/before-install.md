# Check a package before it is installed

`scg add`, the hook for Claude Code and the MCP server give the same answer, from
the same rules:

| Answer | Meaning |
|---|---|
| allow | nothing unusual is known |
| ask | a person should look at the reasons, or SCG could not check it |
| block | the policy of the repository refuses it |

"Allow" does not say that the code is harmless: SCG does not read it. It says that
nothing about the way the version was published is unusual.

## On the command line

```bash
scg add express                  # checks the newest version, then installs exactly that one
scg add pypi:flask==3.1.2        # a Python package in a project that also has npm
scg add --dry-run express        # only checks
```

It uses the package manager the project's lock file belongs to (npm, pnpm, yarn, bun,
uv, poetry).

A name proves nothing about the file: a dependency from any address may call itself
`lodash@4.17.21`. With npm and pnpm, SCG therefore has the package manager write its lock
file in a temporary copy of the project first, and compares the digests in it with
those the public registry published. It then installs from that lock file, so the
package manager refuses a file that changed in the meantime. As with every `npm install`
without a name, the scripts of your own project run (`prepare` for example). The packages the install brings along are checked
the same way with a key; without one, SCG only names those that do not come from the
public registry.

The others, and workspaces, cannot say beforehand what they would install. There SCG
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

Before a command such as `npm install`, `pnpm add`, `npx`, `pip install`, `uv add` or
`uvx` runs, the packages it names are checked. If there is nothing to say, Claude Code
goes on as it would have; otherwise it asks you, or refuses, with the reason. If SCG
cannot be reached, it asks.

The policy is that of the directory the command installs into. `scg hook` follows
`cd DIR &&` or `cd DIR;` with a directory written out, and one directory flag of the program
that installs (`npm --prefix ../shop`); after anything else that may change the directory, such
as `cd "$DIR"`, `eval`, `sudo -D` or a loop with `cd`, it asks you and looks nothing up.

It also asks where it cannot tell which file or version would be installed: a name
from a variable, another registry in the command, `--pre`, or a package that
`package.json` already holds to a range. It checks the named packages by name and
version, not their dependencies or the project's registry settings; `scg add` does.
Updates (`npm update`) and installs from the lock file name nothing and pass; `scg check`
is for those.

It reads commands as people and agents usually write them. An agent that wants to
get around it can, and it can edit the policy as well: protect `.scg.yaml` with a
code owner. `scg check` in CI looks at what was really installed.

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
  new_publisher: ask       # by somebody who published no earlier version
  install_script: ask      # runs a script at install, no earlier version did
  new_dependency: ask      # brings in a package that is itself only days old
  publisher_burst: ask     # the same account published for several projects at the same time
  off_branch: ask          # an action whose commit is on no branch, unlike earlier versions
  unsigned: ask            # without the registry's signature
  file_added: block        # a file was added after the release
  yanked: block            # withdrawn by its maintainers
  not_found: block         # the public registry does not have it
  other_file: block        # the install would take another file than the published one
  unknown_history: ask     # how it was published is not known
exceptions:
  - package: npm:left-pad@1.3.0   # or npm:left-pad for every version
    rule: install_script
    reason: read by the security team, builds a native module
    until: 2027-03-31             # the last day; leave it out for no end
```

An exception names `npm`, `pypi`, `github_action` or `docker` and an exact version or
none; ranges are refused. The file is looked for from the current directory up to the
root of the repository; without a repository, in the current directory only.

`scg check` applies it as well: a recorded version that a rule blocks fails the check
with exit code 1, one that asks is listed. One the registry does not have was not
verified: exit code 2, whatever the policy says. A policy that cannot be read, or names a
rule that does not exist, stops the check with exit code 2.

SCG knows most about npm. PyPI does not say who published a version, so of these only
`recent`, `provenance_lost`, `file_added` and `yanked` occur there; for GitHub Actions
only `off_branch`.
