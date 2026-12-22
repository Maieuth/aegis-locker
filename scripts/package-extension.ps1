<#
.SYNOPSIS
  Empaquette l'extension navigateur Aegis (Manifest V3) dans dist/aegis-extension-mv3.zip
  pour publication sur Chrome Web Store, Microsoft Edge Add-ons ou Firefox AMO.

.EXAMPLE
  .\scripts\package-extension.ps1
  .\scripts\package-extension.ps1 -ProductionUrl "https://aegis.artemis-security.fr/"
#>
param(
  [string]$ProductionUrl = ""
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
$extSrc = Join-Path $root 'extension'
$distDir = Join-Path $root 'dist'
$staging = Join-Path $env:TEMP ("aegis-ext-stage-" + [Guid]::NewGuid().ToString('N'))

New-Item -ItemType Directory -Path $distDir -Force | Out-Null
Copy-Item -Path $extSrc -Destination $staging -Recurse -Force

if ($ProductionUrl -ne "") {
  $cleanUrl = $ProductionUrl.TrimEnd('/') + '/'
  $storageFile = Join-Path $staging 'storage.js'
  $content = Get-Content $storageFile -Raw
  $content = $content -replace "http://localhost/aegis-locker/public/", $cleanUrl
  Set-Content -Path $storageFile -Value $content -Encoding UTF8 -NoNewline
  Write-Host "URL par défaut configurée dans le package : $cleanUrl"
}

$zipPath = Join-Path $distDir 'aegis-extension-mv3.zip'
if (Test-Path $zipPath) {
  Remove-Item $zipPath -Force
}

[System.IO.Compression.ZipFile]::CreateFromDirectory($staging, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item $staging -Recurse -Force

$size = (Get-Item $zipPath).Length
Write-Host "Archive prête pour les stores : $zipPath ($size octets)"
