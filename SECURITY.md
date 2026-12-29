# Security

**Read-only by design. Verifiable before execution. No credentials collected.**

Read-only does not mean risk-free. Probes appear in server logs.
They can trigger security alerts. Reports expose infrastructure details.

## Guarantees

| Guarantee | Enforced by |
|---|---|
| No process execution | `internal/policy` test |
| Only the report writer touches disk | `internal/policy` test |
| No registry writes | `internal/policy` test |
| No HTTP, mail or listening sockets | `internal/policy` test |
| LDAPLens code reads no environment variables | `internal/policy` test |
| No third party Go modules | `internal/policy` test |
| Only LDAP search and StartTLS sent | `internal/ldapwire` test |
| Nothing is tested without consent | `cmd/ldaplens` test |

These tests guard against mistakes. They cannot stop a malicious maintainer.
The LDAP client has no bind, add, modify or delete code.
The program starts no services, tasks or updates.
`--yes` skips the consent prompt.

## Files and resources read

| Platform | Read |
|---|---|
| Linux | `/etc/os-release` or `/usr/lib/os-release` |
| Linux | `/proc/sys/kernel/osrelease`, `/proc/PID/comm` |
| Linux | Existence only of `slapd`, `ns-slapd` and config paths |
| Windows | `CurrentVersion`: ProductName, CurrentBuildNumber |
| Windows | `ProductOptions`: ProductType |
| Windows | `Session Manager\Environment`: PROCESSOR_ARCHITECTURE |
| Windows | Own process token, for elevation |
| Both | Hostname, system trust store, `--ca-file` if given |

The Go runtime also reads system files, such as resolver settings.
LDAPLens never opens private key files on its own.
A `--ca-file` is parsed for certificates only.

## Network operations

- DNS forward and reverse lookups.
- Targets: `--target`, otherwise 127.0.0.1.
- Ports: 389, 636, 3268, 3269, unless stated.
- TCP connect, StartTLS, TLS handshakes, anonymous RootDSE.
- TLS 1.0 to 1.3 attempts and weak cipher attempts.
- `--deep` adds one connection per TLS 1.2 cipher.
- No range scanning. No authentication.

TLS probes do not verify certificates. No secrets are ever sent.
Certificates are validated separately.

On Windows, trust checks may contact certificate URLs.
Use `--ca-file` to avoid the Windows verifier.

## Permissions

No elevation is needed today.

## Certificate trust

Without `--ca-file`, a valid private CA chain is `INFO`.
An unverifiable chain is a warning. Clients may still reject it.

## Data in reports

Included: hostname, OS, IP addresses, DNS names, RootDSE values,
certificate details, error text.

Excluded: passwords, private keys, configuration files, logs.

There is no redaction yet. Treat reports as confidential.
Unix reports are owner only. Windows reports inherit folder permissions.
Nothing is uploaded.

## Verify a release

Download first. Verify. Then run. Set your repository and version:

```sh
REPO=OWNER/REPO V=v0.3.1
base=https://github.com/$REPO/releases/download/$V
curl -fsSLO $base/ldaplens-linux-amd64
curl -fsSLO $base/SHA256SUMS
curl -fsSLO $base/SHA256SUMS.sigstore.json

cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Provenance: `gh attestation verify ldaplens-linux-amd64 -R OWNER/REPO`.

Rebuild from the same tag with Go 1.27.5. Hashes should match:
`bash scripts/release.sh v0.3.1 OWNER/REPO`.

The `curl | bash` shortcut checks hashes, not signatures.
Do not use it where you need proof first.

Windows binaries are not Authenticode signed. SmartScreen may warn.

## Threat model

| Threat | Defence | Gap |
|---|---|---|
| Swapped binary | Pinned hashes, signature | Shortcut skips signature |
| Compromised repository | Provenance, pinned actions | Signed malicious code stays possible |
| Hostile LDAP server | Size limits, timeouts, fuzzing | No sandbox |
| Terminal escape injection | Control characters stripped | None known |
| Report leakage | Owner only files | No redaction |
| Root execution | Read-only code paths | Elevation is unnecessary, avoid it |
| Symlink on report path | Temp file then rename | Choose a trusted folder |

No independent security review has happened.

## Supported platforms

Linux amd64 is tested on Ubuntu 24.04.
Linux arm64 and Windows compile but are untested.

## Known limitations

- Server configuration, firewall and logs are not inspected.
- Revocation is not checked.
- Cipher coverage is limited to Go's suites.
- LDAP signing and channel binding are not tested.

## Report a vulnerability

Use **Security**, then **Report a vulnerability**, on GitHub.
Do not open a public issue.
