<#
.SYNOPSIS
    Uninstalls Walkabout VPN daemon and Windows Service (preserves config.toml by default).

.DESCRIPTION
    Stops and removes the WalkaboutVPN Windows Service, removes WalkaboutVPN firewall rules,
    removes %ProgramFiles%\WalkaboutVPN\, and cleans Machine PATH.
    Preserves %ProgramData%\walkabout-vpn\ (including config.toml and TLS certs) unless -Purge
    is explicitly passed. Never touches WireGuard tunnels or WireGuard configuration files.

.EXAMPLE
    .\uninstall-windows.ps1
    .\uninstall-windows.ps1 -Purge
#>
[CmdletBinding()]
param(
    [switch]$Purge,
    [string]$InstallDir = "",
    [string]$DataDir = ""
)

$ErrorActionPreference = "Stop"
$ServiceName = "WalkaboutVPN"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Uninstalling WalkaboutVPN requires an elevated (Administrator) PowerShell session."
    }
}

Assert-Admin

if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles "WalkaboutVPN" }
if (-not $DataDir)    { $DataDir    = Join-Path $env:ProgramData  "walkabout-vpn" }

# 1. Stop and delete Windows Service cleanly
$Svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($Svc) {
    if ($Svc.Status -ne "Stopped") {
        Write-Host "Stopping $ServiceName service..."
        Stop-Service -Name $ServiceName -Force
        $Svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }
    & sc.exe delete $ServiceName | Out-Null
    Write-Host "Removed Windows Service $ServiceName."
}

# 2. Remove firewall rules created by installer
$Rules = Get-NetFirewallRule -DisplayName "WalkaboutVPN Remote HTTPS*" -ErrorAction SilentlyContinue
if ($Rules) {
    $Rules | Remove-NetFirewallRule
    Write-Host "Removed WalkaboutVPN Windows Firewall rules."
}

# 3. Remove install directory and Machine PATH entry
if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir."
}

$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($CurrentPath) {
    $Filtered = ($CurrentPath.Split(";") | Where-Object { $_ -ne "" -and $_ -ne $InstallDir }) -join ";"
    if ($Filtered -ne $CurrentPath) {
        [Environment]::SetEnvironmentVariable("Path", $Filtered, "Machine")
    }
}

# 4. Preserve config.toml and TLS certs unless -Purge is explicitly passed
if ($Purge -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force $DataDir
    Write-Host "Purged data directory $DataDir."
} else {
    Write-Host "Preserved data directory $DataDir (pass -Purge to delete config.toml and certs)."
}
