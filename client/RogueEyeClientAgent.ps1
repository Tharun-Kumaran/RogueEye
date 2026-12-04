param(
    [Parameter(Position = 0)]
    [string]$ControllerUrl = "http://10.117.120.184:8080"
)

$ErrorActionPreference = "SilentlyContinue"
$ControllerUrl = $ControllerUrl.Trim().TrimEnd('/')
$CacheDir = if ([string]::IsNullOrWhiteSpace($PSScriptRoot)) { $env:TEMP } else { $PSScriptRoot }
$CacheFile = Join-Path $CacheDir "rogueeye_cached_policy.json"

$HostName = $env:COMPUTERNAME
if ([string]::IsNullOrWhiteSpace($HostName)) { $HostName = [System.Net.Dns]::GetHostName() }
$OsName = "Windows " + [System.Environment]::OSVersion.Version.ToString()

$script:SyncedPolicyVersion = 0
$script:ActiveGuardEnabled = $true
$script:Rules = @()
$script:LastDisconnectMs = 0
$script:LastAction = "Synced with RogueEye Controller"
$script:PendingPreventionReport = $false
$script:PendingRogueSsid = ""
$script:PendingRogueBssid = ""
$script:PendingRogueChannel = 0
$script:PendingRogueRssi = 0

function Normalize-Bssid([string]$bssid) {
    if ([string]::IsNullOrWhiteSpace($bssid)) { return "" }
    return $bssid.Trim().ToUpperInvariant().Replace('-', ':')
}

function Extract-Oui([string]$bssid) {
    $parts = (Normalize-Bssid $bssid).Split(':')
    if ($parts.Length -ge 3) { return "$($parts[0]):$($parts[1]):$($parts[2])" }
    return ""
}

function Test-LocallyAdministeredMac([string]$bssid) {
    $clean = Normalize-Bssid $bssid
    $parts = $clean.Split(':')
    if ($parts.Length -lt 1 -or $parts[0].Length -ne 2) { return $false }
    try {
        return (([Convert]::ToInt32($parts[0], 16) -band 0x02) -ne 0)
    } catch {
        return $false
    }
}

function Test-SameDeviceDualBand([string]$a, [string]$b) {
    $pa = (Normalize-Bssid $a).Split(':')
    $pb = (Normalize-Bssid $b).Split(':')
    if ($pa.Length -ne 6 -or $pb.Length -ne 6) { return $false }
    for ($i = 0; $i -lt 5; $i++) {
        if ($pa[$i] -ne $pb[$i]) { return $false }
    }
    return $true
}

function Test-EncryptionMismatched([string]$expected, [string]$observed) {
    if ([string]::IsNullOrWhiteSpace($expected) -or $expected -eq "ANY" -or [string]::IsNullOrWhiteSpace($observed)) {
        return $false
    }
    $expectsOpen = ($expected -ieq "OPEN")
    $observedOpen = $observed.ToUpperInvariant().Contains("OPEN")
    return ($expectsOpen -ne $observedOpen)
}

function Apply-PolicyJson([string]$json, [bool]$saveCache) {
    try {
        $data = $json | ConvertFrom-Json
        if ($null -eq $data) { return }

        $ver = if ($null -ne $data.policyVersion) { [long]$data.policyVersion } else { $script:SyncedPolicyVersion }
        $guard = if ($null -ne $data.activeGuardEnabled) { [bool]$data.activeGuardEnabled } else { $script:ActiveGuardEnabled }

        $parsedRules = @()
        if ($null -ne $data.trustedProfiles) {
            foreach ($p in $data.trustedProfiles) {
                $ssid = if ($null -ne $p.ssid) { [string]$p.ssid } else { "" }
                $bssid = Normalize-Bssid ([string]$p.bssid)
                $enc = if ([string]::IsNullOrWhiteSpace([string]$p.expectedEncryption)) { "ANY" } else { [string]$p.expectedEncryption }
                $mesh = if ($null -ne $p.allowMeshSiblings) { [bool]$p.allowMeshSiblings } else { $false }
                $ouis = @()
                if ($null -ne $p.trustedOuis) {
                    foreach ($o in $p.trustedOuis) {
                        if (-not [string]::IsNullOrWhiteSpace([string]$o)) {
                            $ouis += ([string]$o).Trim().ToUpperInvariant()
                        }
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($ssid) -and -not [string]::IsNullOrWhiteSpace($bssid)) {
                    $parsedRules += [pscustomobject]@{
                        Ssid               = $ssid
                        Bssid              = $bssid
                        ExpectedEncryption = $enc
                        AllowMeshSiblings  = $mesh
                        TrustedOuis        = $ouis
                    }
                }
            }
        }

        if ($ver -ne $script:SyncedPolicyVersion -or $parsedRules.Count -ne $script:Rules.Count) {
            $ts = Get-Date -Format "HH:mm:ss"
            $guardStr = if ($guard) { "ON" } else { "OFF" }
            Write-Host "[$ts] [POLICY SYNC] Updated to v$ver | Guard=$guardStr | Trusted rules=$($parsedRules.Count)"
        }

        $script:SyncedPolicyVersion = $ver
        $script:ActiveGuardEnabled = $guard
        $script:Rules = $parsedRules

        if ($saveCache) {
            Set-Content -Path $CacheFile -Value $json -Encoding UTF8
        }
    } catch {
        # Ignore malformed policy
    }
}

function Load-CachedPolicy {
    if (Test-Path $CacheFile) {
        try {
            $json = Get-Content -Path $CacheFile -Raw -Encoding UTF8
            Apply-PolicyJson $json $false
            Write-Host "[CACHE] Loaded $($script:Rules.Count) cached policy rule(s) (v$($script:SyncedPolicyVersion))."
        } catch {}
    }
}

function Sync-PolicyFromController {
    try {
        $resp = Invoke-WebRequest -Uri "$ControllerUrl/api/policy" -Method GET -TimeoutSec 3 -UseBasicParsing
        if ($resp.StatusCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($resp.Content)) {
            Apply-PolicyJson $resp.Content $true
        }
    } catch {
        # Continue enforcing locally cached rules if controller is temporarily unreachable
    }
}

function Get-WindowsWifiState {
    $lines = & netsh wlan show interfaces 2>&1
    $iface = "Wi-Fi"
    $connected = $false
    $ssid = ""
    $bssid = ""
    $channel = 0
    $signalPct = 0
    $explicitRssi = $null
    $auth = ""

    foreach ($raw in $lines) {
        $line = ([string]$raw).Trim()
        $colon = $line.IndexOf(':')
        if ($colon -lt 0) { continue }
        $key = $line.Substring(0, $colon).Trim()
        $val = $line.Substring($colon + 1).Trim()

        switch ($key) {
            "Name"           { $iface = $val }
            "State"          { $connected = ($val -ieq "connected") }
            "SSID"           { $ssid = $val }
            "AP BSSID"       { $bssid = Normalize-Bssid $val }
            "BSSID"          { $bssid = Normalize-Bssid $val }
            "Channel"        { [int]::TryParse($val, [ref]$channel) | Out-Null }
            "Signal"         { [int]::TryParse($val.Replace('%', '').Trim(), [ref]$signalPct) | Out-Null }
            "Rssi"           { $tmp = -60; if ([int]::TryParse($val, [ref]$tmp)) { $explicitRssi = $tmp } }
            "RSSI"           { $tmp = -60; if ([int]::TryParse($val, [ref]$tmp)) { $explicitRssi = $tmp } }
            "Authentication" { $auth = $val }
        }
    }

    $rssi = if ($null -ne $explicitRssi) { $explicitRssi } else { [int]([math]::Floor($signalPct / 2) - 100) }

    return [pscustomobject]@{
        InterfaceName  = $iface
        Connected      = $connected
        Ssid           = $ssid
        Bssid          = $bssid
        Channel        = $channel
        RssiDbm        = $rssi
        Authentication = $auth
    }
}

function Test-Authorized($ssidRules, [string]$candidateBssid, [string]$auth) {
    $bssid = Normalize-Bssid $candidateBssid
    foreach ($r in $ssidRules) {
        $encConflict = Test-EncryptionMismatched $r.ExpectedEncryption $auth
        if ($r.Bssid -ieq $bssid) {
            return (-not $encConflict)
        }
        if ((Test-SameDeviceDualBand $r.Bssid $bssid) -and (-not $encConflict)) {
            return $true
        }
        if ($r.AllowMeshSiblings -and (-not $encConflict) -and (-not (Test-LocallyAdministeredMac $bssid))) {
            $oui = Extract-Oui $bssid
            if (-not [string]::IsNullOrWhiteSpace($oui) -and ($r.TrustedOuis -contains $oui)) {
                return $true
            }
        }
    }
    return $false
}

function Invoke-EvaluateAndEnforce($wifi) {
    if (-not $wifi.Connected) {
        if ($script:PendingPreventionReport) { return "THREAT_PREVENTED" }
        return "DISCONNECTED"
    }

    $ssidRules = @($script:Rules | Where-Object { $_.Ssid -ceq $wifi.Ssid })
    if ($ssidRules.Count -eq 0) {
        return "UNPROTECTED_NORMAL"
    }

    if (Test-Authorized $ssidRules $wifi.Bssid $wifi.Authentication) {
        return "VERIFIED_SAFE"
    }

    if (-not $script:ActiveGuardEnabled) {
        $script:LastAction = "Untrusted BSSID $($wifi.Bssid) on $($wifi.Ssid) (Guard paused by controller)"
        return "ROGUE_DETECTED"
    }

    $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    if (($nowMs - $script:LastDisconnectMs) -ge 10000) {
        $script:LastDisconnectMs = $nowMs
        & netsh wlan disconnect "interface=$($wifi.InterfaceName)" | Out-Null
        & netsh wlan set profileparameter "name=$($wifi.Ssid)" "connectionmode=manual" | Out-Null
        try { [console]::Beep(1000, 350) } catch {}

        $script:LastAction = "AUTO-DISCONNECTED from Evil Twin '$($wifi.Ssid)' [Rogue BSSID $($wifi.Bssid)]"
        $script:PendingPreventionReport = $true
        $script:PendingRogueSsid = $wifi.Ssid
        $script:PendingRogueBssid = $wifi.Bssid
        $script:PendingRogueChannel = $wifi.Channel
        $script:PendingRogueRssi = $wifi.RssiDbm

        Write-Host ""
        Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Red
        Write-Host "  [ROGUEEYE] EVIL TWIN BLOCKED LIVE!" -ForegroundColor Red
        Write-Host "  $($script:LastAction)" -ForegroundColor Yellow
        Write-Host "  Windows Wi-Fi disconnected & profile locked manual." -ForegroundColor Yellow
        Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Red
        Write-Host ""
    }
    return "THREAT_PREVENTED"
}

function Send-Heartbeat($wifi, [string]$verdict) {
    try {
        $reportPrev = $script:PendingPreventionReport
        $payload = [ordered]@{
            deviceId           = $HostName
            deviceName         = $HostName
            osName             = $OsName
            connected          = [bool]$wifi.Connected
            ssid               = if ($reportPrev) { $script:PendingRogueSsid } else { $wifi.Ssid }
            bssid              = if ($reportPrev) { $script:PendingRogueBssid } else { $wifi.Bssid }
            channel            = if ($reportPrev) { [int]$script:PendingRogueChannel } else { [int]$wifi.Channel }
            rssiDbm            = if ($reportPrev) { [int]$script:PendingRogueRssi } else { [int]$wifi.RssiDbm }
            verdict            = $verdict
            lastAction         = $script:LastAction
            policyVersion      = [long]$script:SyncedPolicyVersion
            newPreventionEvent = [bool]$reportPrev
        }
        $json = $payload | ConvertTo-Json -Compress
        $resp = Invoke-WebRequest -Uri "$ControllerUrl/api/agent/heartbeat" -Method POST -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -ContentType "application/json; charset=UTF-8" -TimeoutSec 3 -UseBasicParsing
        if ($resp.StatusCode -eq 200) {
            if ($reportPrev) {
                $script:PendingPreventionReport = $false
            }
            if (-not [string]::IsNullOrWhiteSpace($resp.Content)) {
                try {
                    $ack = $resp.Content | ConvertFrom-Json
                    if ($null -ne $ack.command -and ([string]$ack.command).Trim().ToUpperInvariant() -eq "DISCONNECT_WIFI") {
                        & netsh wlan disconnect "interface=$($wifi.InterfaceName)" | Out-Null
                        if (-not [string]::IsNullOrWhiteSpace($wifi.Ssid)) {
                            & netsh wlan set profileparameter "name=$($wifi.Ssid)" "connectionmode=manual" | Out-Null
                        }
                        try { [console]::Beep(900, 350) } catch {}
                        $script:LastAction = "Remotely disconnected from '$($wifi.Ssid)' by RogueEye Controller"
                        Write-Host ""
                        Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Magenta
                        Write-Host "  [ROGUEEYE] REMOTE DISCONNECT COMMAND EXECUTED!" -ForegroundColor Magenta
                        Write-Host "  $($script:LastAction)" -ForegroundColor Yellow
                        Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Magenta
                        Write-Host ""
                    }
                } catch {}
            }
        }
    } catch {
        # Will retry automatically on reconnect
    }
}

Write-Host "==================================================="
Write-Host "  ROGUEEYE ENDPOINT GUARD AGENT (PowerShell)"
Write-Host "==================================================="
Write-Host "Device Name : $HostName"
Write-Host "Controller  : $ControllerUrl"
Write-Host "Press Ctrl+C to stop."
Write-Host "---------------------------------------------------"

Load-CachedPolicy

$loopCount = 0
while ($true) {
    try {
        if ($loopCount % 2 -eq 0) {
            Sync-PolicyFromController
        }

        $wifi = Get-WindowsWifiState
        $verdict = Invoke-EvaluateAndEnforce $wifi
        Send-Heartbeat $wifi $verdict

        if ($loopCount % 4 -eq 0) {
            $ts = Get-Date -Format "HH:mm:ss"
            $ssidDisplay = if ($wifi.Connected) { $wifi.Ssid } else { "DISCONNECTED" }
            $bssidDisplay = if ($wifi.Connected) { $wifi.Bssid } else { "-" }
            Write-Host ("[{0}] Wi-Fi: {1,-16} | BSSID: {2,-17} | Verdict: {3} | Policy v{4} ({5} rules)" -f $ts, $ssidDisplay, $bssidDisplay, $verdict, $script:SyncedPolicyVersion, $script:Rules.Count)
        }
    } catch {
        $ts = Get-Date -Format "HH:mm:ss"
        Write-Host "[$ts] Loop notice: $($_.Exception.Message)"
    }

    $loopCount++
    Start-Sleep -Milliseconds 1500
}
