# hush installer for Windows (PowerShell)
# Usage:
#   irm https://raw.githubusercontent.com/murtazabaanihali/hush/main/install.ps1 | iex
# Optional env vars:
#   $env:HUSH_VERSION = "v1.0.0"           Install a specific release tag (default: latest)
#   $env:HUSH_INSTALL_DIR = "C:\path"      Override install directory

$ErrorActionPreference = "Stop"

$Repo = "murtazabaanihali/hush"
$BinName = "hush.exe"
$Target = "x86_64-pc-windows-msvc"
$ArchiveName = "hush-$Target.zip"

if ($env:HUSH_VERSION) {
    $BaseUrl = "https://github.com/$Repo/releases/download/$($env:HUSH_VERSION)"
    Write-Host "Installing hush $($env:HUSH_VERSION) ($Target)..."
} else {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    Write-Host "Installing latest hush ($Target)..."
}

$InstallDir = if ($env:HUSH_INSTALL_DIR) {
    $env:HUSH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA "Programs\hush"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hush-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $ArchiveName
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Invoke-WebRequest -Uri "$BaseUrl/$ArchiveName" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    # Verify SHA-256 checksum
    $Line = Get-Content $SumsPath | Where-Object { $_ -match [regex]::Escape($ArchiveName) + "$" } | Select-Object -First 1
    if (-not $Line) {
        throw "Could not find checksum for $ArchiveName in SHA256SUMS.txt"
    }
    $Expected = ($Line -split "\s+")[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        throw "Checksum mismatch for $ArchiveName (expected $Expected, got $Actual)"
    }
    Write-Host "✓ SHA-256 verified"

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $Dest = Join-Path $InstallDir $BinName
    Move-Item -Path (Join-Path $TmpDir $BinName) -Destination $Dest -Force

    # Add to user PATH if not already present
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath -split ";" } else { @() }
    if ($PathParts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "✓ Added $InstallDir to your user PATH (restart terminal if needed)"
    }

    Write-Host "✓ Installed hush to $Dest"
    Write-Host ""
    Write-Host "Run 'hush' to launch setup!"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
