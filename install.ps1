<#
.SYNOPSIS
    DiskX installer for Windows.

.DESCRIPTION
    Installs the DiskX CLI to %USERPROFILE%\.local\bin (by default) from the
    local checkout build or from GitHub Releases, verifies the SHA-256 checksum
    when available, and ensures the install directory is on your user PATH.

.PARAMETER Uninstall
    Remove the installed diskx.exe.

.PARAMETER Purge
    With -Uninstall, also remove the metadata cache (%LOCALAPPDATA%\DiskX).

.PARAMETER Repo
    GitHub repository (owner/repo). Defaults to $env:DISKX_REPO or "hariharen9/Diskx".

.PARAMETER Version
    Release tag to install (e.g. v0.3.0). Defaults to "latest" ($env:DISKX_VERSION).

.PARAMETER InstallDir
    Install directory. Defaults to $env:DISKX_INSTALL_DIR or %USERPROFILE%\.local\bin.

.PARAMETER FromRelease
    Always download from GitHub Releases, even when a local release build exists.

.EXAMPLE
    irm https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -Version v0.3.0

.EXAMPLE
    .\install.ps1 -Uninstall -Purge
#>
param(
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$FromRelease,
    [string]$Repo = $(if ($env:DISKX_REPO) { $env:DISKX_REPO } else { "hariharen9/Diskx" }),
    [string]$Version = $(if ($env:DISKX_VERSION) { $env:DISKX_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:DISKX_INSTALL_DIR) { $env:DISKX_INSTALL_DIR } else { Join-Path $env:USERPROFILE ".local\bin" })
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$exeName = "diskx.exe"
$target = Join-Path $InstallDir $exeName

function Say-Info([string]$msg) { Write-Host "  -> $msg" }
function Say-Ok([string]$msg) { Write-Host "  OK  $msg" -ForegroundColor Green }
function Say-Note([string]$msg) { Write-Host "  !   $msg" -ForegroundColor Yellow }

# PowerShell 5.1 on older Windows 10 builds may not enable TLS 1.2 by default.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

if ($Uninstall) {
    if (Test-Path -LiteralPath $target) {
        try {
            Remove-Item -LiteralPath $target -Force -ErrorAction Stop
            Say-Ok "Removed $target"
        } catch {
            throw "Could not remove $target (is DiskX currently running?): $($_.Exception.Message)"
        }
    } else {
        Say-Note "DiskX is not installed at $target"
    }
    if ($Purge) {
        $cacheDir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "DiskX" } else { $null }
        if ($cacheDir -and (Test-Path -LiteralPath $cacheDir)) {
            Remove-Item -LiteralPath $cacheDir -Recurse -Force
            Say-Ok "Removed cache $cacheDir"
        }
    }
    exit 0
}

# Architecture check: release binaries target Windows x64 (runs on x64 and ARM64 via emulation).
$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
if ($arch -eq "ARM64") {
    Say-Note "ARM64 Windows detected; installing the x64 build (runs via Windows emulation)."
} elseif ($arch -ne "AMD64") {
    throw "Unsupported architecture '$arch'. DiskX release binaries target Windows x64."
}

function Get-File([string]$uri, [string]$outFile, [int]$retries = 3) {
    for ($attempt = 1; $attempt -le $retries; $attempt++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $outFile -TimeoutSec 120 -ErrorAction Stop
            return
        } catch {
            $status = $null
            try {
                if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                    $status = [int]$_.Exception.Response.StatusCode
                }
            } catch { }
            if ($status -eq 404) { throw "Not found (404): $uri" }
            if ($attempt -eq $retries) {
                throw "Download failed after $retries attempts: $uri ($($_.Exception.Message))"
            }
            Start-Sleep -Seconds (2 * $attempt)
        }
    }
}

$repoSlug = ($Repo.Trim() -replace '^https?://github\.com/', '').TrimEnd('/')

$useLocal = $false
$localSource = $null
if (-not $FromRelease -and $Version -eq "latest" -and $PSScriptRoot) {
    $candidate = Join-Path $PSScriptRoot "target\release\diskx.exe"
    if (Test-Path -LiteralPath $candidate) {
        $useLocal = $true
        $localSource = $candidate
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("diskx-" + [Guid]::NewGuid().ToString("N") + ".exe")
$sumsFile = $null

try {
    if ($useLocal) {
        Say-Info "Using local release build: $localSource"
        Copy-Item -LiteralPath $localSource -Destination $tmp -Force
    } else {
        if ($Version -eq "latest") {
            $baseUrl = "https://github.com/$repoSlug/releases/latest/download"
        } else {
            $baseUrl = "https://github.com/$repoSlug/releases/download/$Version"
        }
        $url = "$baseUrl/$exeName"
        Say-Info "Downloading $url"
        Get-File -uri $url -outFile $tmp

        # Verify SHA-256 against the release's SHA256SUMS file when published.
        $sumsFile = Join-Path ([IO.Path]::GetTempPath()) ("diskx-sums-" + [Guid]::NewGuid().ToString("N") + ".txt")
        $haveSums = $true
        try {
            Get-File -uri "$baseUrl/SHA256SUMS" -outFile $sumsFile -retries 1
        } catch {
            $haveSums = $false
        }
        if ($haveSums -and (Test-Path -LiteralPath $sumsFile)) {
            $expected = $null
            foreach ($line in (Get-Content -LiteralPath $sumsFile)) {
                $trimmed = $line.Trim()
                if (-not $trimmed) { continue }
                $parts = $trimmed -split '\s+', 2
                if ($parts.Count -eq 2) {
                    $name = $parts[1].Trim().TrimStart('*')
                    if ($name -eq $exeName) {
                        $expected = $parts[0].Trim().ToLowerInvariant()
                        break
                    }
                }
            }
            if (-not $expected) {
                throw "SHA256SUMS does not contain an entry for $exeName"
            }
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "Checksum verification failed for $exeName (expected $expected, got $actual)"
            }
            Say-Ok "SHA-256 checksum verified"
        } else {
            Say-Note "SHA256SUMS not published for this release; skipping checksum verification"
        }
    }

    # Basic PE executable sanity check.
    $stream = [IO.File]::OpenRead($tmp)
    try {
        $header = New-Object byte[] 2
        [void]$stream.Read($header, 0, 2)
    } finally {
        $stream.Close()
    }
    if ($header[0] -ne 0x4D -or $header[1] -ne 0x5A) {
        throw "Downloaded file is not a valid Windows executable."
    }

    # Stage next to the target, then replace atomically.
    $staged = Join-Path $InstallDir ("diskx.new-" + [Guid]::NewGuid().ToString("N") + ".exe")
    try {
        Copy-Item -LiteralPath $tmp -Destination $staged -Force
        try {
            Move-Item -LiteralPath $staged -Destination $target -Force -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            throw "Could not replace $target (is DiskX currently running?): $($_.Exception.Message)"
        }
    } catch {
        throw
    }
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    if ($sumsFile -and (Test-Path -LiteralPath $sumsFile)) { Remove-Item -LiteralPath $sumsFile -Force -ErrorAction SilentlyContinue }
}

# Smoke test the installed binary.
$installedVersion = $null
try {
    $installedVersion = & $target --version 2>$null
} catch { }
if ($LASTEXITCODE -eq 0 -and $installedVersion) {
    Say-Ok "Installed $installedVersion -> $target"
} else {
    Say-Note "Installed to $target, but '$target --version' did not run correctly."
}

# Ensure the install directory is on the user PATH.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$dirNorm = $InstallDir.TrimEnd('\')
$onUserPath = $false
foreach ($entry in ($userPath -split ';')) {
    if ($entry -and ($entry.TrimEnd('\') -ieq $dirNorm)) { $onUserPath = $true; break }
}
if (-not $onUserPath) {
    if ($userPath.Trim()) {
        $newPath = $userPath.TrimEnd(';') + ";" + $InstallDir
    } else {
        $newPath = $InstallDir
    }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Say-Ok "Added $InstallDir to your user PATH"
    $onSessionPath = $false
    foreach ($entry in ($env:Path -split ';')) {
        if ($entry -and ($entry.TrimEnd('\') -ieq $dirNorm)) { $onSessionPath = $true; break }
    }
    if (-not $onSessionPath) { $env:Path = "$InstallDir;$env:Path" }
    Say-Note "Restart your terminal (or open a new one) to use 'diskx' from anywhere."
} else {
    Say-Ok "$InstallDir is already on your PATH"
}

Write-Host ""
Write-Host "  DiskX is ready. Try:" -ForegroundColor Cyan
Write-Host "    diskx              # analyse current directory"
Write-Host "    diskx explore      # interactive TUI"
Write-Host "    diskx --help       # all commands"
Write-Host ""
