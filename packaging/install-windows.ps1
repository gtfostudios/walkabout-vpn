<#
.SYNOPSIS
    Installs Walkabout VPN companion daemon and registers the WalkaboutVPN Windows Service.

.DESCRIPTION
    Installs walkabout-vpn.exe into %ProgramFiles%\WalkaboutVPN\, creates %ProgramData%\walkabout-vpn\
    with administrator-only ACLs, registers the WalkaboutVPN Windows Service, and optionally opens a
    TCP port in Windows Firewall for authenticated Remote HTTPS control (-RemotePort).
    Never modifies existing WireGuard tunnels or starts an unconfigured daemon before `init`.

.EXAMPLE
    .\install-windows.ps1
    .\install-windows.ps1 -RemotePort 8443
    .\install-windows.ps1 -Version 0.1.0 -RemotePort 8443
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "",
    [string]$DataDir = "",
    [string]$FromLocalDir = "",
    [ValidateRange(0, 65535)]
    [int]$RemotePort = 0,
    [string[]]$AllowRemoteAddress = @()
)

$ErrorActionPreference = "Stop"
$Repo = "gtfostudios/walkabout-vpn"
$ServiceName = "WalkaboutVPN"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Installing WalkaboutVPN requires an elevated (Administrator) PowerShell session."
    }
}

Assert-Admin

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "Walkabout VPN prebuilt Windows binaries require 64-bit Windows (x86_64)."
}

if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles "WalkaboutVPN" }
if (-not $DataDir)    { $DataDir    = Join-Path $env:ProgramData  "walkabout-vpn" }

$ExePath    = Join-Path $InstallDir "walkabout-vpn.exe"
$ConfigPath = Join-Path $DataDir "config.toml"

# Auto-detect local bundle when run from an extracted release archive
if (-not $FromLocalDir -and (Test-Path (Join-Path $PSScriptRoot "walkabout-vpn.exe"))) {
    $FromLocalDir = $PSScriptRoot
}

# 1. Stop existing service if upgrading so the binary can be replaced cleanly
$ExistingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$WasRunning = $false
if ($ExistingSvc -and $ExistingSvc.Status -eq "Running") {
    $WasRunning = $true
    Write-Host "Stopping existing $ServiceName service for upgrade..."
    Stop-Service -Name $ServiceName -Force
    $ExistingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

# 2. Create install and hardened data directories (preserves any existing config.toml)
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
$acl = Get-Acl -Path $DataDir
$acl.SetAccessRuleProtection($true, $false)
$acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
$sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
)
$admRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
)
$acl.AddAccessRule($sysRule)
$acl.AddAccessRule($admRule)
Set-Acl -Path $DataDir -AclObject $acl

# 3. Stage walkabout-vpn.exe (local bundle or SHA-256 verified GitHub Release)
if ($FromLocalDir) {
    $SrcExe = Join-Path $FromLocalDir "walkabout-vpn.exe"
    if (-not (Test-Path $SrcExe)) {
        throw "Could not find walkabout-vpn.exe in $FromLocalDir."
    }
    Copy-Item -Path $SrcExe -Destination $ExePath -Force
} else {
    $Headers = @{ "User-Agent" = "walkabout-vpn-windows-installer" }
    if ($Version -eq "latest") {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
        $Tag = $rel.tag_name
        if (-not $Tag) { throw "Could not determine latest walkabout-vpn release tag." }
    } else {
        $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    }
    $VerClean = $Tag.TrimStart("v")
    $ZipName  = "walkabout-vpn_${VerClean}_windows_x86_64.zip"
    $BaseUrl  = "https://github.com/$Repo/releases/download/$Tag"
    $TempDir  = Join-Path ([System.IO.Path]::GetTempPath()) ("walkabout-vpn-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
    try {
        $ZipPath  = Join-Path $TempDir $ZipName
        $SumsPath = Join-Path $TempDir "SHA256SUMS"
        Write-Host "Downloading $ZipName ($Tag)..."
        Invoke-WebRequest -Uri "$BaseUrl/$ZipName" -OutFile $ZipPath -Headers $Headers
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath -Headers $Headers

        $expectedLine = Get-Content -Path $SumsPath | Where-Object { $_ -match ("\s+\*?" + [Regex]::Escape($ZipName) + "$") } | Select-Object -First 1
        if (-not $expectedLine) { throw "SHA256SUMS missing entry for $ZipName." }
        $expectedHash = ($expectedLine.Trim() -split "\s+")[0].ToLowerInvariant()
        $actualHash   = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for $ZipName! Expected $expectedHash, got $actualHash."
        }
        Write-Host "SHA-256 verified: $actualHash"

        $ExtractDir = Join-Path $TempDir "extracted"
        Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
        Copy-Item -Path (Join-Path $ExtractDir "walkabout-vpn.exe") -Destination $ExePath -Force
    } finally {
        Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
    }
}

# 4. Add InstallDir to Machine PATH idempotently
$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$PathEntries = @()
if ($CurrentPath) {
    $PathEntries = $CurrentPath.Split(";") | Where-Object { $_ -ne "" }
}
if ($PathEntries -notcontains $InstallDir) {
    $NewPath = if ($CurrentPath) { "$CurrentPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "Machine")
}

# 5. Register or update WalkaboutVPN Windows Service
$BinPathArg = "`"$ExePath`" serve --config `"$ConfigPath`""
if ($ExistingSvc) {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -Value $BinPathArg
    Set-Service -Name $ServiceName `
        -DisplayName "Walkabout VPN Companion Daemon" `
        -Description "Standalone WireGuard gateway companion daemon for Walkabout" `
        -StartupType Automatic
} else {
    New-Service -Name $ServiceName `
        -BinaryPathName $BinPathArg `
        -DisplayName "Walkabout VPN Companion Daemon" `
        -Description "Standalone WireGuard gateway companion daemon for Walkabout" `
        -StartupType Automatic | Out-Null
}
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# 6. Optionally open TCP Remote HTTPS port in Windows Firewall
if ($RemotePort -gt 0) {
    $RuleName = "WalkaboutVPN Remote HTTPS (TCP $RemotePort)"
    $ExistingRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if ($ExistingRule) {
        Remove-NetFirewallRule -DisplayName $RuleName
    }
    $RuleParams = @{
        DisplayName = $RuleName
        Direction   = "Inbound"
        Action      = "Allow"
        Protocol    = "TCP"
        LocalPort   = $RemotePort
        Profile     = "Any"
        Program     = $ExePath
    }
    if ($AllowRemoteAddress.Count -gt 0) {
        $RuleParams["RemoteAddress"] = $AllowRemoteAddress
    }
    New-NetFirewallRule @RuleParams | Out-Null
    Write-Host "Opened Windows Firewall inbound TCP port $RemotePort for $ServiceName."
}

# 7. Restart only if already running and configured; otherwise print setup steps
if ($WasRunning -and (Test-Path $ConfigPath)) {
    Start-Service -Name $ServiceName
    Write-Host "Restarted $ServiceName service."
} else {
    Write-Host ""
    Write-Host "Walkabout VPN installed to $InstallDir (data directory: $DataDir)."
    if (-not (Test-Path $ConfigPath)) {
        Write-Host "Next steps:"
        Write-Host "  1. Initialize configuration (adopts an existing WireGuard tunnel safely):"
        Write-Host "       walkabout-vpn.exe init --adopt --interface wg0"
        Write-Host "     (Add --enable-remote --listen 0.0.0.0:8443 to enable HTTPS control.)"
        Write-Host "  2. Start the Windows Service:"
        Write-Host "       Start-Service $ServiceName"
        Write-Host "  3. Verify health:"
        Write-Host "       walkabout-vpn.exe doctor"
    }
}
