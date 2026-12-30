# Builds the signed installer and latest.json into dist.
# Publishing them is a separate, deliberate step; see README.md.
param([string]$Key = "$env:USERPROFILE\.tauri\oxide.key", [string]$Notes = "")
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location $root
if (-not (Test-Path $Key)) { throw "Signing key not found: $Key" }

$version = (Get-Content app\tauri.conf.json -Raw -Encoding UTF8 | ConvertFrom-Json).version
$name = "Oxide_${version}_x64-setup.exe"

# Keep local folder names out of the program.
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE\.cargo=cargo --remap-path-prefix=$root=oxide --remap-path-prefix=$env:USERPROFILE\.rustup=rustup"
$env:TAURI_SIGNING_PRIVATE_KEY = $Key
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ""
$config = Join-Path $env:TEMP 'oxide-release.json'
[IO.File]::WriteAllText($config, '{"bundle":{"createUpdaterArtifacts":true}}')
npx --yes '@tauri-apps/cli@2.13.1' build --ci --config $config
$code = $LASTEXITCODE
Remove-Item $config
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY
if ($code) { throw "The build failed" }

New-Item -ItemType Directory -Force dist | Out-Null
$made = "target\release\bundle\nsis\$name"
Copy-Item $made, target\release\oxide.exe dist -Force
$latest = [ordered]@{
  version   = $version
  notes     = $Notes
  pub_date  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  platforms = @{ 'windows-x86_64' = [ordered]@{
    signature = (Get-Content "$made.sig" -Raw).Trim()
    url       = "https://github.com/outtee15/Oxide/releases/download/v$version/$name"
  } }
}
[IO.File]::WriteAllText("$root\dist\latest.json", ($latest | ConvertTo-Json -Depth 5))
"Ready in dist: $name and latest.json"
