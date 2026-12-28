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
uv, poetry). With a key and npm, the packages an install would bring along are
checked too. Without a key, or with another manager, it says that they were not.

Exit codes: 0 allowed (and installed), 1 refused or left to a person, 2 not checked,
64 wrong usage. `--json` prints the answer and installs nothing.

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
and everything unusual are a question, and nothing is refused.

```yaml
version: 1
minimum_age: 7d            # h, d or w
rules:                     # allow, ask or block; what is not named stays at ask
  recent: block            # younger than minimum_age
  provenance_lost: block   # published by hand, where earlier versions came from CI
  new_publisher: ask       # by somebody who published no earlier version
  install_script: ask      # runs a script at install, no earlier version did
  unsigned: ask            # without the registry's signature
  file_added: block        # a file was added after the release
  yanked: block            # withdrawn by its maintainers
  not_found: block         # the public registry does not have it
  unknown_history: ask     # how it was published is not known
exceptions:
  - package: npm:left-pad@1.3.0   # or npm:left-pad for every version
    rule: install_script
    reason: read by Dana, builds a native module
    until: 2027-03-31             # the last day; leave it out for no end
```

`scg check` applies it as well: a recorded version that a rule blocks fails the check
with exit code 1, one that asks is listed. A policy that cannot be read, or names a
rule that does not exist, stops the check with exit code 2.

SCG knows how a version was published for npm and PyPI. npm tells more: PyPI does not
say who published a version, so `new_publisher`, `provenance_lost`, `install_script`
and `unsigned` do not occur there.
