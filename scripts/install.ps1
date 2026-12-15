param(
  [string]$Version = "",
  [string]$InstallDir = "$env:LOCALAPPDATA\Programs\preflight"
)

$ErrorActionPreference = "Stop"
$repo = "Amirhosseing/preflight"
$bin = "preflight"

if (-not $Version) {
  $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ 'User-Agent' = 'preflight-installer' }
  $Version = $release.tag_name
}
$ver = $Version.TrimStart("v")
$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()) {
  "Arm64" { "arm64" }
  default { "amd64" }
}
$asset = "${bin}_${ver}_windows_${arch}.exe"
$base = "https://github.com/$repo/releases/download/$Version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("preflight-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $tmp | Out-Null

try {
  Write-Host "Downloading $asset ($Version)..."
  $exePath = Join-Path $tmp $asset
  $sumsPath = Join-Path $tmp "SHA256SUMS"
  Invoke-WebRequest -Uri "$base/$asset" -OutFile $exePath -UseBasicParsing
  Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing

  $expected = $null
  foreach ($line in Get-Content $sumsPath) {
    $parts = $line -split '\s+', 2
    if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $asset) { $expected = $parts[0].Trim().ToLowerInvariant() }
  }
  if (-not $expected) { throw "checksum entry not found for $asset" }
  $actual = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($expected -ne $actual) { throw "checksum verification failed for $asset" }

  New-Item -ItemType Directory -Force $InstallDir | Out-Null
  $dest = Join-Path $InstallDir "${bin}.exe"
  Copy-Item -Force $exePath $dest
  Write-Host "Installed $bin $Version to $dest"
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($userPath -notlike "*$InstallDir*") {
    Write-Host "Add $InstallDir to your PATH to run preflight from any shell."
  }
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
