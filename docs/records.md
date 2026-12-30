# Signed records of a check

`scg check --record` has the platform sign what the check found: a dated document you
can keep, hand to a customer or an auditor, and verify without asking anybody. It needs
a key of your organization, and a plan that includes records.

```bash
scg check --record                         # sign it; the platform keeps it
scg check --record-file scg-record.json    # the same, and write the signed record to a file
scg check --record --record-private        # name private packages in it too
scg record verify scg-record.json          # verify and read it, offline
```

In GitHub Actions:

```yaml
- uses: data-insights-ai/rho-scg@<version>
  with:
    mode: check
    record-file: scg-record.json           # or record: 'true' without the file
  env:
    SCG_API_KEY: ${{ secrets.SCG_API_KEY }}    # or without a stored key, see the first steps
```

Pull requests from forks get no secrets, so record on pushes to your own branches or
before a release.

## What it proves

The signature proves that the SCG platform received this report, from which
organization, with which of its keys and when, and that nobody has changed the record
since. It holds two things that `scg record verify` shows apart:

| Part | Whose word | Contents |
|---|---|---|
| What the organization reported | the organization's | repository, commit, the digest of the lockfile, the policies by their digest, every entry with its status, the reasons of the policies, exceptions and who accepted them, what kept the check from being complete, what is not covered |
| What the platform itself knew | the platform's | for each entry the digest the platform had on file when it signed, and when that was last confirmed |

### The timestamp

Within minutes a record also gets a timestamp from somebody else: the public service of
[Sigstore](https://www.sigstore.dev) signs that it saw the signature of the record then
(RFC 3161). So the time does not rest on the word of the platform alone. Sigstore gets a
SHA-256 and nothing else. Download it on the account page beside the record, or from
`/v1/records/{id}/timestamp`; the export has it as `.tsr` beside each record. To check it with OpenSSL (the `openssl` that
macOS brings is LibreSSL, which refuses these timestamps; `brew install openssl`):

```bash
jq -r '.signatures[0].sig' scg-record.json | base64 -d > signature
curl -s https://timestamp.sigstore.dev/api/v1/timestamp/certchain -o tsa.pem
openssl ts -verify -data signature -in record.tsr -CAfile tsa.pem
openssl ts -reply -in record.tsr -text | grep 'Time stamp'
```

The downloaded record from the account page and the file of `--record-file` are the same.
A record that was made before there were timestamps has a later one: the time says when
Sigstore saw it, not when the check ran.

### What it does not prove

- that the report is true. Whoever has the key can report what they like, from any
  machine. The platform compares nothing and corrects nothing; it only adds what it
  knows, so that a reader can compare;
- that the commit was what ran: files may have been changed after the checkout;
- that the person named in `by` accepted the exception: that is text from the policy;
- that the dependencies are harmless, or that the product complies with a law or a standard.

## What is in it

- A check that failed or could not be completed is recorded too, with the result
  `failed` or `incomplete`. `passed` means exit code 0.
- `problems` says in short sentences what kept the check from being complete: a policy
  that was not applied, project files that could not be read, a time limit that ran out,
  entries nobody could confirm. A failed check can have them too. They do not quote the
  error, which can hold contents of a file or paths of your machine; the output of the
  check does.
- Every entry of the lockfile has a status: `verified` (the reference still resolves to
  the recorded digest), `changed`, or `unchecked` (nobody could confirm it).
- Without a valid lockfile nothing is checked, so there is no record.
- The repository is named as for `scg watch`: `--repo`, `SCG_REPO`, the variables of
  GitHub Actions and GitLab, or the git remote, always without credentials. The commit
  comes from `.git`, else from `GITHUB_SHA` or `CI_COMMIT_SHA`.
- Packages that `.scg.yaml` declares private are not named. `unnamed` says how many the
  record leaves out, how many of them were verified, changed or not verified, and how
  many differences between project and lockfile concern them. If there are private packages,
  no declaration that is not covered is named, only their number: it can contain a private
  name in an address or an option. If you need them by name, for
  an SBOM made from the record, add `--record-private` (`record-private: 'true'` in the
  action): their names, versions and digests are then sent to the platform and stored in
  the record. A lockfile with private packages only gets a record only that way.
- Everything else is sent as it is declared: the names of public packages, without private
  packages also the declarations that are not covered, with their addresses but without
  credentials, and the paths of files.
- The digest of the lockfile is that of `scg.lock` as it lies in the repository. That file
  contains the digest of `scg.private.lock`, but no name from it.
- If `.scg.yaml` cannot be read, nobody knows which names are private: there is no record.

## When there is no record

`scg` verifies the signature with the key compiled into it and compares the record with
what it sent. If there is no record, or one that says something else, a check that
passed ends with exit code 2; a check that found something keeps exit code 1. With
`--json`, `record` holds the `id` or the `error`.

A report has a limit in size (6 MB in this command line; the platform may allow less).
`scg` then says how many entries and kilobytes it had, and never sends only a part.

`--timeout` covers both: the check gets the limit less a quarter, at most 30 seconds,
which stay for the record.

## The format

The file is a [DSSE](https://github.com/secure-systems-lab/dsse) envelope with the
payload type `application/vnd.scg.check-record.v1+json`, signed with ed25519. The Go
package `record` holds the types. The records key is not the key of the lockfiles: that
one signs whatever anybody sends to be signed, so it proves nothing about a check.

`scg record verify` ends with 0 if the signature is valid, whatever the result of the
recorded check; 1 if it is not a record signed by the platform; 2 if the file cannot be
read. To read the whole content:

```bash
jq -r .payload scg-record.json | base64 -d | jq .
```
