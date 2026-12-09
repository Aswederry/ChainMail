# Builds the single self-contained ChainMail.exe (NativeAOT) into dist\.
#   .\publish.ps1             release build; asks for administrator rights when started
#   .\publish.ps1 -AsInvoker  dev build that starts without a UAC prompt (no virtual adapter)
param([switch]$AsInvoker)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$staging = Join-Path $root 'artifacts\publish'
$dist = Join-Path $root 'dist'

$wintunPath = Join-Path $root 'native\wintun\amd64\wintun.dll'
$expectedWintunSha256 = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
if (-not (Test-Path $wintunPath)) {
    throw "Missing wintun.dll at $wintunPath."
}
$actualWintunSha256 = (Get-FileHash -Path $wintunPath -Algorithm SHA256).Hash
if ($actualWintunSha256 -ne $expectedWintunSha256) {
    throw "wintun.dll SHA-256 mismatch: expected $expectedWintunSha256, got $actualWintunSha256."
}

if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }

$publishArgs = @('publish', (Join-Path $root 'src\ChainMail.App'), '-c', 'Release', '-o', $staging, '-nologo')
if ($AsInvoker) { $publishArgs += '-p:ChainMailAsInvoker=true' }
dotnet @publishArgs
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE." }

# Everything the app needs is inside the exe, so it's the only file that ships.
New-Item -ItemType Directory -Force $dist | Out-Null
$name = if ($AsInvoker) { 'ChainMail-dev.exe' } else { 'ChainMail.exe' }
$target = Join-Path $dist $name
Copy-Item (Join-Path $staging 'ChainMail.exe') $target -Force

$size = [math]::Round((Get-Item $target).Length / 1MB, 1)
Write-Host "Published $target ($size MB)"
