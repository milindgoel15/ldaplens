# Security

**Read-only by design. Verifiable before execution. No credentials collected.**

Read-only does not mean risk-free. Probes appear in server logs.
They can trigger security alerts. Reports expose infrastructure details.

## Guarantees

| Guarantee | Enforced by |
|---|---|
| Processes start only from `internal/sysexec` | `internal/policy` test |
| Commands and arguments are constants | `internal/sysexec` design |
| PowerShell script uses read verbs only | `internal/policy` test |
| Only the report writer creates files | `internal/policy` test |
| No registry writes from Go | `internal/policy` test |
| No HTTP, mail or listening sockets in Go | `internal/policy` test |
| LDAPLens code reads no environment variables | `internal/policy` test |
| No third party Go modules | `internal/policy` test |
| Only LDAP search and StartTLS sent | `internal/ldapwire` test |
| Nothing is tested without consent | `cmd/ldaplens` test |

These tests guard against mistakes. They cannot stop a malicious maintainer.
The PowerShell test is a text check, not a sandbox.
The LDAP client has no bind, add, modify or delete code.
`--yes` skips the consent prompt.

**Changed in 0.4.0:** earlier versions ran no other programs.
Local inspection now runs the commands below.
Those programs may write their own logs or load kernel modules.
PowerShell activity may be logged and flagged by EDR tools.

## When local inspection runs

Only without `--target`, or with `--local`.
Only on an OpenLDAP server or a domain controller.

## Commands run

Linux, from fixed paths:

- `slapd -VV`
- `systemctl is-active slapd.service`
- `systemctl is-enabled slapd.service`
- `journalctl -u slapd.service`, 24 hours, or 7 days with `--deep`
- `firewall-cmd --state` and `--list-all`
- `nft list ruleset`
- `iptables -S`

Windows: one `powershell.exe` run, script on stdin.
Read [inspect.ps1](internal/collectors/windows/inspect.ps1) first.

## Files and resources read

| Platform | Read |
|---|---|
| Linux | OS release, kernel version, `/proc` process and socket data |
| Linux | `cn=config.ldif` or `slapd.conf`. Only TLS settings are kept |
| Linux | Configured certificate and CA files |
| Linux | Private key: status only. Content only with `--check-key` |
| Linux | `/etc/ufw/ufw.conf`, `user.rules`, `/etc/default/ufw` |
| Windows | OS, domain, DNS suffix and NTDS service details |
| Windows | NTDS LDAP policy and Schannel registry values |
| Windows | LocalMachine and NTDS certificate stores, public data |
| Windows | Listeners, firewall profiles and LDAP port rules |
| Windows | Schannel and Directory Service events |
| Both | Hostname, system trust store, `--ca-file` if given |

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

Network checks need no elevation.
Local inspection usually needs root or Administrator.
Without it, unreadable items are skipped or reported.

## Data in reports

Included: hostname, OS, IP addresses, DNS names, RootDSE values,
certificates, TLS settings, file paths, firewall rules, log lines.

Excluded: passwords, private keys, other configuration values.

Account names in log lines are masked. Masking is best effort.
IP addresses are not masked. Treat reports as confidential.
Use `--no-logs` to leave logs out.
Unix reports are owner only. Windows reports inherit folder permissions.
Nothing is uploaded.

## Verify a release

Download first. Verify. Then run. Set your repository and version:

```sh
REPO=OWNER/REPO V=v0.4.1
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
`bash scripts/release.sh v0.4.1 OWNER/REPO`.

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
| Root execution | Fixed commands, read-only paths | Trusts system binaries |
| Symlink on report path | Temp file then rename | Choose a trusted folder |

No independent security review has happened.

## Supported platforms

Linux amd64 is tested on Ubuntu 24.04.
Linux arm64 and Windows compile but are untested.

## Known limitations

- Windows inspection is only partly validated.
- Firewall rule order is not evaluated.
- Included `slapd.conf` files are not followed.
- Revocation is not checked.
- Cipher coverage is limited to Go's suites.
- LDAP signing and channel binding are not tested.

## Report a vulnerability

Use **Security**, then **Report a vulnerability**, on GitHub.
Do not open a public issue.
