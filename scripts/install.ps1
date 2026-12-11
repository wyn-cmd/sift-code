<#
.SYNOPSIS
  Install sift-code (unsigned Windows CLI build) with SHA256 verification.
.EXAMPLE
  irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1 | iex
.EXAMPLE
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1))) -Version v0.1.0
#>
param(
  [string]$Version = "latest",
  [string]$InstallDir = "$env:LOCALAPPDATA\sift-code"
)

$ErrorActionPreference = "Stop"
$Repo = "wyn-cmd/sift-code"

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$asset = "sift-code-windows-$arch.zip"
$baseUrl = if ($Version -eq "latest") {
  "https://github.com/$Repo/releases/latest/download"
} else {
  "https://github.com/$Repo/releases/download/$Version"
}

$tmp = Join-Path $env:TEMP ("sift-code-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
  $zipPath = Join-Path $tmp $asset
  $sumsPath = Join-Path $tmp "SHA256SUMS"

  Write-Host "Downloading $asset ($Version)..."
  Invoke-WebRequest "$baseUrl/$asset" -OutFile $zipPath
  Invoke-WebRequest "$baseUrl/SHA256SUMS" -OutFile $sumsPath

  $line = Get-Content $sumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($asset))$" } | Select-Object -First 1
  if (-not $line) { throw "$asset not found in SHA256SUMS" }
  $expected = ($line -split '\s+')[0].ToLowerInvariant()
  $actual = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "SHA256 mismatch for $asset (expected $expected, got $actual)"
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  Expand-Archive $zipPath -DestinationPath $InstallDir -Force

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath -or ($userPath -split ';' -notcontains $InstallDir)) {
    $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "Added $InstallDir to your User PATH (open a new terminal to use 'sift-code' directly)."
  }

  $exe = Join-Path $InstallDir "sift-code.exe"
  Write-Host "Installed sift-code to $exe"
  & $exe --version
} finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
