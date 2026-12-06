<#
.SYNOPSIS
  RogueEye Consent-Based Real Over-the-Air (OTA) 2.4 GHz Evil Twin Demo
.DESCRIPTION
  Uses standard Windows Mobile Hotspot (WinRT NetworkOperatorTetheringManager)
  to broadcast REAL over-the-air 2.4 GHz Wi-Fi access points from this laptop's
  Wi-Fi adapter so the ESP32-S3 genuinely detects them via WiFi.scanNetworks(),
  scores them with its 6-Signal Edge AI + Rule Book, alerts the 16x2 I2C LCD,
  and proves connected clients stay safely dodged on RogueEye-Gateway (NAPT ON).

  Zero offensive frames, zero deauth, zero packet injection.
  Always restores your original Windows Mobile Hotspot settings on exit.
#>
param(
    [ValidateSet("Cycle", "EvilTwin", "Lookalike", "RoguePublic")]
    [string]$Mode = "Cycle",
    [string]$TargetBaseSsid = "Tharun's F16",
    [string]$GatewayUrl = "http://192.168.4.1",
    [int]$DurationSeconds = 18,
    [switch]$AutoExit
)

$ErrorActionPreference = "Stop"

[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.TetheringWiFiBand, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime] | Out-Null
[Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime] | Out-Null

Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null

$script:AsTaskOp = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
$script:AsTaskAct = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'
})[0]

function Wait-WinRtOp($op, [Type]$resultType = $null) {
    if ($null -ne $resultType) {
        $netTask = $script:AsTaskOp.MakeGenericMethod($resultType).Invoke($null, @($op))
        return $netTask.GetAwaiter().GetResult()
    } else {
        $netTask = $script:AsTaskAct.Invoke($null, @($op))
        $netTask.GetAwaiter().GetResult()
        return $null
    }
}

$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if (-not $profile) {
    throw "No active network connection profile found. Connect to RogueEye-Gateway (or internet) first."
}

$tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
$origCfg = $tm.GetCurrentAccessPointConfiguration()
$origSsid = $origCfg.Ssid
$origPass = $origCfg.Passphrase
$origBand = $origCfg.Band
$wasOn = ($tm.TetheringOperationalState -eq [Windows.Networking.NetworkOperators.TetheringOperationalState]::On)

Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "  ROGUEEYE REAL OVER-THE-AIR (OTA) 2.4 GHz EVIL TWIN DEMO" -ForegroundColor Cyan
Write-Host "  Original Hotspot Saved: '$origSsid' (Band=$origBand)" -ForegroundColor DarkGray
Write-Host "====================================================================" -ForegroundColor Cyan

$baseClean = ($TargetBaseSsid -replace "'s", "" -replace "[^A-Za-z0-9]", "_") -replace "_+", "_"
$waves = switch ($Mode) {
    "EvilTwin"    { @(@{ Label = "REAL OTA EVIL TWIN";       Ssid = $TargetBaseSsid;            Pass = "FakeTwin9999" }) }
    "Lookalike"   { @(@{ Label = "REAL OTA LOOKALIKE PHISH"; Ssid = "${baseClean}_Free";       Pass = "FakeTwin9999" }) }
    "RoguePublic" { @(@{ Label = "REAL OTA ROGUE HOTSPOT";   Ssid = "Campus_Free_5G";          Pass = "FakeTwin9999" }) }
    "Cycle"       { @(
        @{ Label = "WAVE 1/3: REAL OTA EVIL TWIN";       Ssid = $TargetBaseSsid;      Pass = "FakeTwin9999" },
        @{ Label = "WAVE 2/3: REAL OTA LOOKALIKE PHISH"; Ssid = "${baseClean}_Free"; Pass = "FakeTwin9999" },
        @{ Label = "WAVE 3/3: REAL OTA ROGUE HOTSPOT";   Ssid = "Campus_Free_5G";    Pass = "FakeTwin9999" }
    ) }
}

$gw = $GatewayUrl.TrimEnd("/")

try {
    foreach ($w in $waves) {
        if ($tm.TetheringOperationalState -eq [Windows.Networking.NetworkOperators.TetheringOperationalState]::On) {
            Wait-WinRtOp ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]) | Out-Null
            Start-Sleep -Seconds 1
        }

        $cfg = $tm.GetCurrentAccessPointConfiguration()
        $cfg.Ssid = $w.Ssid
        $cfg.Passphrase = $w.Pass
        $cfg.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::TwoPointFourGigahertz
        Wait-WinRtOp ($tm.ConfigureAccessPointAsync($cfg)) | Out-Null

        Write-Host "`n[$($w.Label)] Starting REAL 2.4 GHz Hotspot SSID='$($w.Ssid)'..." -ForegroundColor Yellow
        $startRes = Wait-WinRtOp ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        if ($startRes.Status -ne [Windows.Networking.NetworkOperators.TetheringOperationStatus]::Success) {
            throw "Failed to start Windows Mobile Hotspot: $($startRes.Status) - $($startRes.AdditionalErrorMessage)"
        }
        Write-Host "[RADIO ACTIVE] Broadcasting real 2.4 GHz beacons for '$($w.Ssid)'!" -ForegroundColor Green

        # Give Windows SoftAP 2s to advertise beacons, then trigger ESP32 OTA scan
        Start-Sleep -Seconds 2
        try {
            Invoke-RestMethod -Uri "$gw/api/action?cmd=scan" -Method POST -TimeoutSec 3 | Out-Null
        } catch {}

        $deadline = (Get-Date).AddSeconds($DurationSeconds)
        $seenThreats = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 3
            try {
                $st = Invoke-RestMethod -Uri "$gw/api/status" -Method GET -TimeoutSec 3
                $sc = Invoke-RestMethod -Uri "$gw/api/scan" -Method GET -TimeoutSec 3
                Write-Host ("  [ESP32] Uplink={0} ({1}) | NAPT={2} | LCD=[{3} | {4}] | MaxAI={5}" -f `
                    $st.uplinkState, $st.upstreamSsid, ($(if ($st.naptActive) { "ON" } else { "OFF" })), `
                    $st.lcdLine1, $st.lcdLine2, $st.maxAiRisk) -ForegroundColor Cyan
                foreach ($ap in $sc) {
                    $col = if ($ap.classification -eq "SAFE_TRUSTED") { "Green" } elseif ($ap.aiRisk -ge 45) { "Red" } else { "Gray" }
                    if ($ap.ssid -eq $w.Ssid -and $ap.classification -ne "SAFE_TRUSTED") {
                        $seenThreats = $true
                    }
                    Write-Host ("     OTA: {0,-22} {1}  {2,4} dBm  Ch{3,-2}  AI={4,3}/100  {5}" -f `
                        $ap.ssid, $ap.bssid, $ap.rssi, $ap.channel, $ap.aiRisk, $ap.classification) -ForegroundColor $col
                }
                if ($seenThreats -and $AutoExit) {
                    break
                }
            } catch {
                Write-Host "  (Waiting for $gw telemetry...)" -ForegroundColor DarkGray
            }
        }
    }

    if (-not $AutoExit) {
        Write-Host "`nTip: To show MULTIPLE simultaneous real OTA APs at once, also turn on a friend's phone hotspot." -ForegroundColor DarkGray
        Read-Host "Press Enter to stop the Real OTA Demo hotspot and restore your original settings"
    }
} finally {
    Write-Host "`n[CLEANUP] Stopping demo hotspot and restoring original configuration..." -ForegroundColor Yellow
    try {
        if ($tm.TetheringOperationalState -eq [Windows.Networking.NetworkOperators.TetheringOperationalState]::On) {
            Wait-WinRtOp ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]) | Out-Null
            Start-Sleep -Seconds 1
        }
        $restore = $tm.GetCurrentAccessPointConfiguration()
        $restore.Ssid = $origSsid
        $restore.Passphrase = $origPass
        $restore.Band = $origBand
        Wait-WinRtOp ($tm.ConfigureAccessPointAsync($restore)) | Out-Null
        if ($wasOn) {
            Wait-WinRtOp ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]) | Out-Null
        }
        Write-Host "[CLEANUP] Restored Windows Hotspot '$origSsid' (Band=$origBand)." -ForegroundColor Green
    } catch {
        Write-Warning "Cleanup warning: $($_.Exception.Message)"
    }
}
