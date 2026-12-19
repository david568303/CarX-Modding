param(
    [Parameter(Mandatory)][string]$BepInExCoreDll,
    [Parameter(Mandatory)][string]$BuildRoot
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$BepInExCoreDll = (Resolve-Path -LiteralPath $BepInExCoreDll).Path
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $BuildRoot) { throw 'BuildRoot must be a new directory.' }

# HarmonyX 2.10.2 and MonoMod 22.7 need .NET 6, so the checks run on the
# portable .NET 6.0.7 runtime of the official BepInEx archive (its dotnet/
# folder, the runtime the game loads), used as the test's app-local runtime.
$runtime = & (Join-Path $projectRoot 'tools/prepare-bepinex.ps1')
$core = Join-Path $runtime 'BepInEx/core'
$runtimeDotnet = Join-Path $runtime 'dotnet'
$buildOutput = Join-Path $BuildRoot 'build'
$runRoot = Join-Path $BuildRoot 'run'
& dotnet build (Join-Path $PSScriptRoot 'BepInExCore.Tests.csproj') -c Release --nologo `
    "-p:BepInExCoreDll=$BepInExCoreDll" "-p:BepInExCoreDirectory=$core" -o $buildOutput
if ($LASTEXITCODE) { throw 'The BepInEx.Core test did not build.' }
New-Item -ItemType Directory -Path $runRoot | Out-Null
Copy-Item -Path (Join-Path $runtimeDotnet '*') -Destination $runRoot
Copy-Item -Path (Join-Path $buildOutput '*.dll') -Destination $runRoot -Force
if ((Get-FileHash -LiteralPath (Join-Path $runRoot 'BepInEx.Core.dll')).Hash -ne (Get-FileHash -LiteralPath $BepInExCoreDll).Hash) {
    throw 'The test did not pick up the BepInEx.Core.dll under test.'
}
@'
{
  "runtimeOptions": {
    "tfm": "net6.0",
    "includedFrameworks": [ { "name": "Microsoft.NETCore.App", "version": "6.0.7" } ]
  }
}
'@ | Set-Content -LiteralPath (Join-Path $runRoot 'BepInExCore.Tests.runtimeconfig.json') -Encoding ascii
& dotnet (Join-Path $runRoot 'BepInExCore.Tests.dll')
if ($LASTEXITCODE) { throw 'BepInEx.Core checks failed.' }
