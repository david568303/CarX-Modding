param([switch]$ArchiveOnly)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$downloadRoot = Join-Path $projectRoot '.work/downloads'
$runtimeRoot = Join-Path $projectRoot '.work/vendor/BepInEx'
$archive = Join-Path $downloadRoot 'BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793+dbc82f0.zip'
$expectedHash = '5b63d7d0e92a2448ccd13b738ff95ff1cc1026c6d718555d4df8e6c824953ac4'
New-Item -ItemType Directory -Path $downloadRoot -Force | Out-Null
if (-not (Test-Path -LiteralPath $archive)) {
    Invoke-WebRequest -Uri 'https://builds.bepinex.dev/projects/bepinex_be/793/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793%2Bdbc82f0.zip' -OutFile $archive
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedHash) {
    throw 'The pinned official BepInEx archive checksum does not match.'
}
if ($ArchiveOnly) {
    Write-Output $archive
    return
}
New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null
Expand-Archive -LiteralPath $archive -DestinationPath $runtimeRoot -Force
if (-not (Test-Path -LiteralPath (Join-Path $runtimeRoot 'BepInEx/core/BepInEx.Unity.IL2CPP.dll')) -or
    -not (Test-Path -LiteralPath (Join-Path $runtimeRoot 'dotnet/coreclr.dll'))) {
    throw 'The pinned BepInEx archive is missing its IL2CPP loader or portable runtime.'
}
Write-Output $runtimeRoot
