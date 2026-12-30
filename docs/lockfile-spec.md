# Lockfile Specification (`scg.lock`)

## Overview

The `scg.lock` file records the immutable content digests of all CI/CD dependencies. It is:
- **JSON** — human-readable, git-diffable
- **Signed** — by the SCG platform with ed25519; the CLI verifies against the platform key compiled into it
- **Committed** — checked into version control as the source of truth

## Format

```json
{
  "version": 2,
  "generated_at": "2026-03-28T10:00:00Z",
  "pipelines": [
    {
      "path": ".github/workflows/ci.yml",
      "type": "github_actions",
      "steps": [
        {
          "name": "checkout",
          "job": "build",
          "order": 0,
          "tools": [
            {
              "ecosystem": "github_action",
              "reference": "actions/checkout@v4",
              "hash": "b4ffde65f46336ab88eb53be808477a3936bae11",
              "algorithm": "sha256",
              "source": "api.github.com"
            }
          ],
          "secrets": []
        },
        {
          "name": "trivy-scan",
          "job": "build",
          "order": 1,
          "tools": [
            {
              "ecosystem": "github_action",
              "reference": "aquasecurity/trivy-action@v1",
              "hash": "57a97c7e7821a5776cebc9bb87c984fa69cba8f1",
              "algorithm": "sha256",
              "source": "api.github.com"
            }
          ],
          "secrets": [
            {
              "name": "GITHUB_TOKEN",
              "source": "secrets"
            }
          ]
        }
      ]
    }
  ],
  "signature": {
    "algorithm": "ed25519-platform",
    "value": "base64-encoded-signature",
    "public_key": "base64-encoded-public-key"
  }
}
```

## Fields

### Top Level

| Field | Type | Required | Description |
|---|---|---|---|
| `version` | integer | Yes | Lockfile format version, `2`; `scg check` also reads `1`, which has no `not_covered` |
| `generated_at` | string (RFC 3339) | Yes | When this lockfile was created/updated |
| `pipelines` | array | Yes | All scanned CI/CD pipelines |
| `signature` | object | No | Cryptographic signature |

### Pipeline Entry

| Field | Type | Required | Description |
|---|---|---|---|
| `path` | string | Yes | File path relative to repo root |
| `type` | string | Yes | CI system: `github_actions`, `gitlab_ci`, etc. |
| `repo` | string | No | Repository identifier |
| `steps` | array | Yes | Steps with resolved dependencies |
| `not_covered` | array | No | Declared dependencies without a digest to check |

### Not-Covered Entry

| Field | Type | Required | Description |
|---|---|---|---|
| `ecosystem` | string | No | As in a tool entry; absent for a lock file SCG does not read |
| `declaration` | string | Yes | The dependency as the file states it |
| `reason` | string | Yes | Why there is nothing to compare |

### Private Packages

If the repository declares private packages, the last pipeline has the type `private`, the
path `scg.private.lock` and one not-covered entry, whose declaration is `sha256:` and the
digest of that file's content as compact JSON. The file has `version` (1), a random `nonce`, and
`pipelines` as above; the `source` of its tools is `private:` and the address of the
registry. The file also has every not-covered entry, of public packages too; the `reason` of
a private one begins with `private: `. `scg check` fails if the file is missing or has
another digest.

### Step Entry

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Step name (from workflow or auto-generated) |
| `job` | string | Yes | Job containing this step |
| `order` | integer | Yes | Position within the job |
| `tools` | array | Yes | Resolved tool references |
| `secrets` | array | No | Secret references found in this step |

### Tool Entry

| Field | Type | Required | Description |
|---|---|---|---|
| `ecosystem` | string | Yes | `github_action`, `docker`, `pypi`, `npm`, `go_module`, `cargo`, `composer` |
| `reference` | string | Yes | Original mutable reference (e.g., `actions/checkout@v4`) |
| `hash` | string | Yes | Immutable content digest |
| `algorithm` | string | Yes | Hash algorithm (e.g., `sha256`) |
| `source` | string | No | Where the resolution was performed |

### Secret Entry

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Secret name (e.g., `GITHUB_TOKEN`) |
| `source` | string | Yes | Where it comes from: `secrets`, `env`, `vars` |

### Signature

| Field | Type | Required | Description |
|---|---|---|---|
| `algorithm` | string | Yes | `ed25519-platform` (the only algorithm `scg check` accepts) |
| `value` | string | Yes | Base64-encoded signature |
| `public_key` | string | Yes | Base64-encoded platform public key, informational: verification does not use it |
| `issuer`, `subject` | string | No | Reserved; not set by the platform today |

## Signing

The signature covers the entire lockfile content with the `signature` field set to `null`. This ensures any modification to any field invalidates the signature.

### Verification Steps

1. Parse the lockfile
2. Remove the `signature` field
3. Marshal the remaining content to JSON (canonical form)
4. Verify the signature against the platform public key compiled into the CLI (`manifest.PlatformPublicKey`); the key inside the file is never the trust anchor, so a lockfile signed by any other key fails

## Version History

| Version | Changes |
|---|---|
| 1 | Initial format |
| 2 | `not_covered` on a pipeline: what the file declares without a digest to compare with |
