# LDAPLens read-only inspection. Embedded in the binary and passed on stdin.
# Uses Get cmdlets and registry reads only. Emits one JSON object.
# $EventDays and $ReadEvents are set by the lines the program adds above.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

$result = @{ errors = @() }
function Section($name, [scriptblock]$body) {
    try {
        # A block with no output must be left out. PowerShell 5.1 would write {}.
        $value = & $body
        if ($null -ne $value) { $result[$name] = $value }
    }
    catch { $result.errors += "${name}: $($_.Exception.Message)" }
}
function RegValue($path, $name) {
    $item = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
    $value = $null
    if ($null -ne $item) { $value = $item.$name }
    return $value
}
$ldapPorts = 389, 636, 3268, 3269

Section 'computer' {
    $c = Get-CimInstance Win32_ComputerSystem
    @{ domain = $c.Domain; domainRole = [int]$c.DomainRole; name = $c.DNSHostName }
}
Section 'ntds' {
    $s = Get-Service -Name NTDS -ErrorAction SilentlyContinue
    if ($s) { @{ status = "$($s.Status)" } }
}
Section 'ldapPolicy' {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    @{
        signing        = RegValue $p 'LDAPServerIntegrity'
        channelBinding = RegValue $p 'LdapEnforceChannelBinding'
    }
}
Section 'listeners' {
    , @(Get-NetTCPConnection -State Listen | Where-Object { $ldapPorts -contains $_.LocalPort } |
        ForEach-Object { @{ address = "$($_.LocalAddress)"; port = [int]$_.LocalPort } })
}
Section 'protocols' {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    , @(foreach ($v in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        @{
            name              = $v
            enabled           = RegValue "$base\$v\Server" 'Enabled'
            disabledByDefault = RegValue "$base\$v\Server" 'DisabledByDefault'
        }
    })
}
# 5.1 can pipe the whole list as one object, so loop over it instead.
Section 'ciphers' { , @(foreach ($suite in (Get-TlsCipherSuite)) { "$($suite.Name)" }) }
Section 'certificates' {
    $found = @()
    foreach ($c in Get-ChildItem -Path Cert:\LocalMachine\My) {
        $found += @{ store = 'LocalMachine\My'; hasPrivateKey = [bool]$c.HasPrivateKey
            der = [Convert]::ToBase64String($c.RawData) }
    }
    # The AD DS service store is kept in the registry. Public data only.
    $ntds = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Services\NTDS\SystemCertificates\My\Certificates'
    if (Test-Path -LiteralPath $ntds) {
        foreach ($k in Get-ChildItem -LiteralPath $ntds) {
            $blob = $k.GetValue('Blob')
            $i = 0
            # Records are: property id, reserved, length, data. Id 32 is the certificate.
            while ($blob -and $i + 12 -le $blob.Length) {
                $id = [BitConverter]::ToInt32($blob, $i)
                $len = [BitConverter]::ToInt32($blob, $i + 8)
                if ($len -lt 0 -or $i + 12 + $len -gt $blob.Length) { break }
                if ($id -eq 32) {
                    $der = New-Object byte[] $len
                    [Array]::Copy($blob, $i + 12, $der, 0, $len)
                    $found += @{ store = 'NTDS\My'; hasPrivateKey = $null
                        der = [Convert]::ToBase64String($der) }
                }
                $i += 12 + $len
            }
        }
    }
    , $found
}
Section 'firewallProfiles' {
    , @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        @{ name = "$($_.Name)"; enabled = "$($_.Enabled)"; defaultInbound = "$($_.DefaultInboundAction)" }
    })
}
Section 'firewallRules' {
    $filters = Get-NetFirewallPortFilter -PolicyStore ActiveStore | Where-Object {
        $_.Protocol -eq 'TCP' -and @($_.LocalPort | Where-Object { $ldapPorts -contains $_ }).Count -gt 0
    }
    , @(foreach ($f in $filters) {
        foreach ($r in ($f | Get-NetFirewallRule)) {
            if ("$($r.Direction)" -eq 'Inbound') {
                @{ name = "$($r.DisplayName)"; enabled = "$($r.Enabled)"; action = "$($r.Action)"
                    profile = "$($r.Profile)"
                    remote = @(($r | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { "$_" }); ports = @($f.LocalPort | ForEach-Object { "$_" }) }
            }
        }
    })
}
if ($ReadEvents) {
    $since = (Get-Date).AddDays(-$EventDays)
    function Events($filter) {
        try {
            Get-WinEvent -FilterHashtable $filter -MaxEvents 40 | ForEach-Object {
                $m = "$($_.Message)" -replace '\s+', ' '
                if ($m.Length -gt 400) { $m = $m.Substring(0, 400) }
                @{ time = $_.TimeCreated.ToUniversalTime().ToString('o'); id = [int]$_.Id
                    level = [int]$_.Level; message = $m }
            }
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
    }
    Section 'schannelEvents' { , @(Events @{ LogName = 'System'; ProviderName = 'Schannel'; StartTime = $since; Level = 1, 2, 3 }) }
    Section 'directoryEvents' {
        $bad = @(Events @{ LogName = 'Directory Service'; StartTime = $since; Level = 1, 2, 3 })
        # Signing and channel binding audit events.
        $audit = @(Events @{ LogName = 'Directory Service'; StartTime = $since; Id = 2887, 2889, 3039, 3040, 3041 })
        , @($bad + $audit)
    }
}
$result | ConvertTo-Json -Depth 6 -Compress
