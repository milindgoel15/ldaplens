# LDAPLens

- **Read-only by design.**
- **Verifiable before execution.** See [SECURITY.md](SECURITY.md).
- **No credential or private key collection.**

It prints a security notice and asks before testing.
Unattended runs need `--yes`.

Read-only diagnostic agent for Active Directory and OpenLDAP.

**Status: all phases built. Windows inspection is untested on real Windows.**

## Run on a server

Replace `OWNER/REPO` with your public repository.

Linux:

```sh
curl -fsSL https://github.com/OWNER/REPO/releases/latest/download/run.sh | bash
curl -fsSL https://github.com/OWNER/REPO/releases/latest/download/run.sh | bash -s -- --target dc01
```

Windows PowerShell:

```powershell
irm https://github.com/OWNER/REPO/releases/latest/download/run.ps1 | iex
& ([scriptblock]::Create((irm https://github.com/OWNER/REPO/releases/latest/download/run.ps1))) --target dc01
```

Reports are saved as `ldaplens-reports/report-<time>.json` and `.html`. Linux uses the current folder. Windows uses your home folder.

## Publish a release

```sh
git tag v0.3.1
git push origin main v0.3.1
```

## Trust model

- Each launcher pins one version and its hashes.
- The hashes catch corrupt or swapped binaries.
- They do not protect against a compromised repository.
- Verify origin with `gh attestation verify FILE -R OWNER/REPO`.

## Build and test

Requires Go 1.27 on the build machine. No third-party modules.

```sh
go vet ./... && go test ./...
CGO_ENABLED=0 go build -trimpath -o ldaplens ./cmd/ldaplens
```

## Test a server

```sh
./ldaplens --target dc01.example.com
./ldaplens --target ldaps://dc01:636 --ca-file root.pem
```

Without `--target`, local ports 389, 636, 3268, 3269 are tried.
A bare host name tries the same four.

For Windows, set `GOOS=windows` and add `.exe`.

## Run

```sh
./ldaplens --output ./reports
```

| Flag | Meaning |
|---|---|
| `--target T` | Host, host:port or URL. Repeatable. |
| `--server-name N` | Name the certificate must cover. |
| `--ca-file F` | Trust these roots instead. |
| `--timeout D` | Per operation. Default 5s. |
| `--output DIR` | Report directory. Default `ldaplens-reports`. |
| `--format F` | `all` (default), `json` or `html`. |
| `--deep` | More ciphers. 7 days of logs. |
| `--plan` | Show operations, then exit. |
| `--yes` | Skip the consent prompt. |
| `--local` | Inspect this server even with `--target`. |
| `--no-logs` | Do not read logs or events. |
| `--check-key` | Linux: match private key to certificate. |
| `--version` | Print version. |

| Exit code | Meaning |
|---|---|
| 0 | No failed checks |
| 1 | Failed checks |
| 2 | Usage, collection or report error |
| 3 | Consent not given |
| 130 | Cancelled |

Use `sudo` or an Administrator shell for local inspection.
No credentials are ever sent.

## Layout

| Path | Role |
|---|---|
| `cmd/ldaplens` | CLI and security notice |
| `internal/models` | Report schema 1.1 |
| `internal/platform` | Host detection |
| `internal/checks` | DNS, TCP, TLS, certificate, LDAP |
| `internal/collectors/linux` | OpenLDAP inspection |
| `internal/collectors/windows` | AD inspection and PowerShell |
| `internal/sysexec` | The only process runner |
| `internal/analysis` | Root causes and recommendations |
| `internal/reporting` | JSON and HTML |

## Design decisions

- Standard library only.
- TLS probes skip verification. Certificates are judged separately.
- Commands are fixed constants in one package.
- Missing data is `SKIPPED`, never a pass or fail.

## Known limitations

- Windows inspection and launcher never ran on real Windows.
- `linux/arm64` is untested.
- The release workflow is untested.
- Cipher tests cover only suites Go offers.
- Revocation is not checked.
- LDAP binds are not tested.
- Firewall rule order is not evaluated.
- Samba AD and 389 DS are not inspected.
- SUSE, RHEL and Rocky are untested.
