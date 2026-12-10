# Builds the single self-contained ChainMail-<version>.exe (NativeAOT) into dist\.
#   .\publish.ps1             release build; asks for administrator rights when started
#   .\publish.ps1 -AsInvoker  dev build, ChainMail-<version>-dev.exe, that starts without a UAC prompt (no virtual adapter)
#   .\publish.ps1 -Sign       release build plus release.json and its two signatures in dist\release, ready to attach
#                             to a GitHub release (needs the release key; see tools\ChainMail.ReleaseTool)
param([switch]$AsInvoker, [switch]$Sign)

if ($Sign -and $AsInvoker) { throw 'Only release builds are signed.' }

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$staging = Join-Path $root 'artifacts\publish'
$dist = Join-Path $root 'dist'
$version = (Select-Xml -Path (Join-Path $root 'Directory.Build.props') -XPath '//Version').Node.InnerText.Trim()
if (-not $version) { throw 'No <Version> in Directory.Build.props.' }
$exeName = "ChainMail-$version.exe"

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
$name = if ($AsInvoker) { "ChainMail-$version-dev.exe" } else { $exeName }
$target = Join-Path $dist $name
Copy-Item (Join-Path $staging 'ChainMail.exe') $target -Force

$size = [math]::Round((Get-Item $target).Length / 1MB, 1)
Write-Host "Published $target ($size MB)"

if ($Sign) {
    $release = Join-Path $dist 'release'
    if (Test-Path $release) { Remove-Item -Recurse -Force $release }
    New-Item -ItemType Directory -Force $release | Out-Null
    # release.json names this file, so installed copies find it whatever it's called.
    Copy-Item (Join-Path $staging 'ChainMail.exe') (Join-Path $release $exeName)

    # Signing with any key but the one built into the app would make every install reject the update.
    $tool = Join-Path $root 'tools\ChainMail.ReleaseTool'
    $publicKey = dotnet run --project $tool -c Release -- public-key | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0 -or -not $publicKey) { throw 'Could not read the release key.' }
    $embedded = Get-Content (Join-Path $root 'src\ChainMail.App\Services\Updates\ReleaseKey.cs') -Raw
    if (-not $embedded.Contains("`"$($publicKey.Trim())`"")) {
        throw "The release key on this PC doesn't match the public key in ReleaseKey.cs."
    }

    dotnet run --project $tool -c Release -- sign (Join-Path $release $exeName) $release
    if ($LASTEXITCODE -ne 0) { throw "Signing failed with exit code $LASTEXITCODE." }
    Write-Host ""
    Write-Host "Attach the three files in $release to a GitHub release tagged v$version, for example:"
    Write-Host "  gh release create v$version `"$release\$exeName`" `"$release\release.json`" `"$release\release.json.sig`" `"$release\release.json.v2.sig`" --title `"ChainMail $version`""
}
