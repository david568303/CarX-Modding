param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+(\.[0-9]+){2,3}$')][string]$Version,
    [string]$Destination,
    [string]$ReviewedRuntimeZip,
    [string]$CapstoneIncludeDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent

if ([bool]$ReviewedRuntimeZip -ne [bool]$CapstoneIncludeDir) {
    throw 'Pass both the reviewed runtime ZIP and its matching Capstone 5.0.9 headers, or neither to build dependencies from source.'
}
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('carx-' + [Guid]::NewGuid().ToString('N').Substring(0,12))
New-Item -ItemType Directory -Path $scratch | Out-Null

if ($ReviewedRuntimeZip) {
    $runtime = (Resolve-Path -LiteralPath $ReviewedRuntimeZip).Path
    $expected = '6a308327941689f6899a73dc2592ffa8738298582e0a4ea445a723f9c671da59'
    if ((Get-FileHash -LiteralPath $runtime).Hash -ine $expected) {
        throw 'ReviewedRuntimeZip is not the immutable 2026.11.07.2 dependency source.'
    }
    Add-Type -AssemblyName System.IO.Compression
    $archive = [IO.Compression.ZipFile]::OpenRead($runtime)
    try {
        $dependencies = [ordered]@{
            'capstone.dll' = 'BepInEx/compatibility/python/Lib/site-packages/capstone/lib/capstone.dll'
            'dobby.dll' = 'BepInEx/core/dobby.dll'
        }
        foreach ($name in $dependencies.Keys) {
            $entry = $archive.GetEntry($dependencies[$name])
            if (-not $entry) { throw "Reviewed runtime is missing $name." }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $scratch $name))
        }
    } finally { $archive.Dispose() }
    $capstoneDll = Join-Path $scratch 'capstone.dll'
    $dobbyDll = Join-Path $scratch 'dobby.dll'
} else {
    $capstoneRoot = Join-Path $scratch 'capstone'
    $dobbyRoot = Join-Path $scratch 'dobby'
    & (Join-Path $PSScriptRoot 'build-capstone.ps1') -BuildRoot $capstoneRoot | Out-Host
    & (Join-Path $PSScriptRoot 'build-dobby.ps1') -BuildRoot $dobbyRoot | Out-Host
    $capstone = Get-Content -LiteralPath (Join-Path $capstoneRoot 'build-provenance.json') -Raw | ConvertFrom-Json
    $dobby = Get-Content -LiteralPath (Join-Path $dobbyRoot 'build-provenance.json') -Raw | ConvertFrom-Json
    $CapstoneIncludeDir = Join-Path $capstone.sourceRoot 'include'
    $capstoneDll = $capstone.dll
    $dobbyDll = $dobby.dll
}

# Il2CppInterop Runtime and Common are always built from src/Il2CppInterop: the
# reviewed runtime holds the 1.5.3 files that src/Il2CppInterop replaces.
$interopRoot = Join-Path $scratch 'il2cppinterop'
& (Join-Path $PSScriptRoot 'build-il2cppinterop.ps1') -BuildRoot $interopRoot | Out-Host
$interop = Get-Content -LiteralPath (Join-Path $interopRoot 'build-record.json') -Raw | ConvertFrom-Json
$runtimeDll = @($interop.outputs | Where-Object file -eq 'Il2CppInterop.Runtime.dll')[0].candidate
$commonDll = @($interop.outputs | Where-Object file -eq 'Il2CppInterop.Common.dll')[0].candidate

# BepInEx.Core is always built from src/BepInEx: it replaces the official
# be.793 file with the CarX change.
$bepInExCoreRoot = Join-Path $scratch 'bepinex-core'
& (Join-Path $PSScriptRoot 'build-bepinex-core.ps1') -BuildRoot $bepInExCoreRoot | Out-Host
$bepInExCore = Get-Content -LiteralPath (Join-Path $bepInExCoreRoot 'build-record.json') -Raw | ConvertFrom-Json
$coreDll = @($bepInExCore.outputs | Where-Object file -eq 'BepInEx.Core.dll')[0].candidate

& (Join-Path $PSScriptRoot 'build.ps1') -CapstoneIncludeDir $CapstoneIncludeDir | Out-Host
& (Join-Path $PSScriptRoot 'package.ps1') -Version $Version -Destination $Destination -CapstoneDll $capstoneDll -DobbyDll $dobbyDll -Il2CppRuntimeDll $runtimeDll -Il2CppCommonDll $commonDll -BepInExCoreDll $coreDll
& (Join-Path $PSScriptRoot 'export-source.ps1') -Version $Version
