param(
    [switch]$Uninstall,
    [string]$Repo = $(if ($env:DISKX_REPO) { $env:DISKX_REPO } else { "hariharen9/Diskx" }),
    [string]$Version = $(if ($env:DISKX_VERSION) { $env:DISKX_VERSION } else { "latest" })
)

$ErrorActionPreference = "Stop"
$name = "diskx.exe"
$targetDir = Join-Path $env:USERPROFILE ".local\bin"
$target = Join-Path $targetDir $name

if ($Uninstall) {
    if (Test-Path $target) {
        Remove-Item $target -Force
        Write-Host "Removed $target"
    } else {
        Write-Host "DiskX is not installed in $targetDir"
    }
    exit 0
}

$installed = $false

# 1) Local checkout: use the built release binary if present.
$localSource = $null
if ($PSScriptRoot) {
    $localSource = Join-Path $PSScriptRoot "target\release\diskx.exe"
}
if ($localSource -and (Test-Path $localSource)) {
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    Copy-Item $localSource $target -Force
    Write-Host "Installed DiskX from local build: $localSource"
    $installed = $true
}

# 2) Remote install (curl / irm | iex): download diskx.exe from GitHub Releases.
if (-not $installed) {
    if (-not $Repo) {
        throw "No local build found and no repository configured. Set `$env:DISKX_REPO='owner/repo' (or pass -Repo owner/repo)."
    }
    $Repo = ($Repo.Trim() -replace '^https?://github\.com/', '').TrimEnd('/')
    $url = if ($Version -eq "latest") {
        "https://github.com/$Repo/releases/latest/download/$name"
    } else {
        "https://github.com/$Repo/releases/download/$Version/$name"
    }
    Write-Host "Downloading $url ..."
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    $tmp = "$target.download"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp
    } catch {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
        throw "Download failed from $url : $($_.Exception.Message)"
    }
    # Sanity check: a Windows executable must start with "MZ".
    $fs = [IO.File]::OpenRead($tmp)
    $sig = New-Object byte[] 2
    [void]$fs.Read($sig, 0, 2)
    $fs.Close()
    if ($sig[0] -ne 0x4D -or $sig[1] -ne 0x5A) {
        Remove-Item $tmp -Force
        throw "Downloaded file is not a valid Windows executable."
    }
    Move-Item -Force $tmp $target
    Write-Host "Installed DiskX to $target"
}

# Ensure the install directory is on the user PATH.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ';') -notcontains $targetDir) {
    [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(';') + ";" + $targetDir), "User")
    Write-Host "Added $targetDir to your user PATH. Restart your terminal to pick it up."
}

Write-Host "Done. Try: diskx --version"
