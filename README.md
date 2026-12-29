# LDAPLens

- **Read-only by design.**
- **Verifiable before execution.** See [SECURITY.md](SECURITY.md).
- **No credential or private key collection.**

It prints a security notice and asks before testing.
Unattended runs need `--yes`.

Read-only diagnostic agent for Active Directory and OpenLDAP.

**Status: Phase 2. Active network checks work. Server configuration is not inspected.**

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

Reports are saved as `ldaplens-reports/report-<time>.json`. Linux uses the current folder. Windows uses your home folder.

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
| `--format json` | Only JSON exists today. |
| `--deep` | Also test each TLS 1.2 cipher. |
| `--plan` | Show operations, then exit. |
| `--yes` | Skip the consent prompt. |
| `--version` | Print version. |

| Exit code | Meaning |
|---|---|
| 0 | No failed checks |
| 1 | Failed checks |
| 2 | Usage, collection or report error |
| 3 | Consent not given |
| 130 | Cancelled |

Elevation is not needed. No credentials are ever sent.

## Layout

| Path | Role |
|---|---|
| `cmd/ldaplens` | CLI |
| `internal/models` | Report schema 1.1 |
| `internal/platform` | Host detection |
| `internal/collectors` | Collector interface |
| `internal/engine` | Runner and environment checks |
| `internal/checks` | DNS, TCP, TLS, certificate, LDAP |
| `internal/ldapwire` | Anonymous RootDSE and StartTLS |
| `internal/analysis` | Finding order and recommendations |
| `internal/reporting` | JSON output |

## Design decisions

- Standard library only. A tiny LDAP client replaces go-ldap.
- TLS probes skip verification. Certificates are judged separately.
- Registry reads replace PowerShell for Windows detection.
- Detection logic is pure, so it tests anywhere.
- Unimplemented areas appear as `SKIPPED`.

## Known limitations

- Windows code compiles but has never run.
- Windows reports keep the folder's ACL.
- Windows 11 may report itself as Windows 10.
- Cipher tests cover only suites Go offers.
- SSL 2 and SSL 3 are not tested.
- Revocation is not checked.
- Signing and channel binding are untested.
- Local listeners are not enumerated.
- Windows chain checks may use the network.
- AD service state is unknown until Phase 4.
- Samba AD detection is not implemented.
- Containerized directory services may be missed or misattributed.
- The release workflow has not run yet.
- Windows launcher has never run.

## Roadmap

1. Foundation. Done.
2. Network, TLS, certificate and LDAP checks. Done.
3. Linux OpenLDAP collector.
4. Windows AD collector.
5. Analysis and HTML. Distribution is done.
