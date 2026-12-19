param([string]$BuildRoot)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'source-tree.ps1')
if (-not $BuildRoot) { $BuildRoot = Join-Path $projectRoot '.work/build/Il2CppInterop-source' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $BuildRoot) { throw 'BuildRoot must be a new directory; existing inputs and outputs are never overwritten.' }

# src/Il2CppInterop is upstream v1.6.0 with two later upstream fixes and the
# CarX changes listed in its CARX-CHANGES.md. The runtime ships the Runtime and
# Common DLLs built here. Generator and HarmonySupport are not built: the
# runtime keeps the official BepInEx 6.0.0-be.793 (Il2CppInterop 1.5.3) files.
$upstreamTag = 'v1.6.0'
$upstreamCommit = 'd4535df0840963916a6bd2df2d935453e035b9eb'
$cherryPicks = @('06f1b3efdc5d0928727813ade594e60911404f5e', '0d422e3339dc68af78ed8c34361f551bf91717b7')
# The informational version marks the build as modified: 1.6.0+<upstream>.carx
$sourceRevisionId = $upstreamCommit + '.carx'
$sourceRelative = 'src/Il2CppInterop'
$sourceRoot = Join-Path $BuildRoot 'Il2CppInterop'
$source = Copy-CommittedSource $projectRoot $sourceRelative $sourceRoot
$props = Get-Content -LiteralPath (Join-Path $sourceRoot 'Directory.Build.props') -Raw
if ($props -notmatch '<VersionPrefix>1\.6\.0</VersionPrefix>') { throw 'src/Il2CppInterop is not the Il2CppInterop 1.6.0 source this script builds.' }
$globalConfig = Get-Content -LiteralPath (Join-Path $sourceRoot 'global.json') -Raw | ConvertFrom-Json
if ($globalConfig.sdk.version -ne '8.0.0' -or $globalConfig.sdk.rollForward -ne 'latestMajor') { throw 'Unexpected SDK selection in src/Il2CppInterop/global.json.' }
$sourceRecords = [Collections.Generic.List[object]]::new()
foreach ($file in Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -Force | Sort-Object FullName) {
    $sourceRecords.Add([ordered]@{path=$file.FullName.Substring($sourceRoot.Length + 1).Replace('\','/')
        sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
}
$inputRoot = Join-Path $BuildRoot 'inputs'
New-Item -ItemType Directory -Path $inputRoot -Force | Out-Null

# Building Runtime also builds Common through its project reference.
$project = Join-Path $sourceRoot 'Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj'
$arguments = @('build', $project, '-c', 'Release', '--nologo',
    '-p:ContinuousIntegrationBuild=true', '-p:EnableSourceControlManagerQueries=false',
    ('-p:SourceRevisionId=' + $sourceRevisionId), ('-p:RepositoryCommit=' + $upstreamCommit),
    '-p:RepositoryUrl=https://github.com/BepInEx/Il2CppInterop',
    ('-p:PathMap=' + $sourceRoot + '=/_/Il2CppInterop'))
Push-Location $sourceRoot
try {
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0) { throw 'An existing dotnet SDK could not be selected. No compiler will be installed.' }
    & dotnet @arguments 2>&1 | Tee-Object -FilePath (Join-Path $BuildRoot 'build.log')
    if ($LASTEXITCODE -ne 0) { throw 'The Il2CppInterop Runtime project did not build successfully.' }
} finally { Pop-Location }

# Guard against accidental source changes during the build.
foreach ($record in $sourceRecords) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $sourceRoot $record.path) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $record.sha256) { throw "A source file changed during the build: $($record.path)" }
}
$sourceRecords | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $inputRoot 'source-files.json') -Encoding utf8
$candidateRoot = Join-Path $BuildRoot 'candidate'
New-Item -ItemType Directory -Path $candidateRoot -Force | Out-Null
$outputs = @(
    foreach ($output in @(
        @{file='Il2CppInterop.Runtime.dll'; targetFramework='net6.0'; built='bin/Il2CppInterop.Runtime/net6.0/Il2CppInterop.Runtime.dll'},
        @{file='Il2CppInterop.Common.dll'; targetFramework='netstandard2.0'; built='bin/Il2CppInterop.Common/netstandard2.0/Il2CppInterop.Common.dll'})) {
        $builtDll = Join-Path $sourceRoot $output.built
        if (-not (Test-Path -LiteralPath $builtDll -PathType Leaf)) { throw "Expected build output was not found: $($output.built)" }
        $candidatePath = Join-Path $candidateRoot $output.file
        Copy-Item -LiteralPath $builtDll -Destination $candidatePath
        [ordered]@{
            file=$output.file; packagePath=('BepInEx/core/' + $output.file); targetFramework=$output.targetFramework
            candidate=$candidatePath; bytes=(Get-Item -LiteralPath $candidatePath).Length
            sha256=(Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
)
$record = [ordered]@{
    component='Il2CppInterop'; version='1.6.0'
    upstreamTag=$upstreamTag; upstreamCommit=$upstreamCommit
    upstreamUrl=('https://github.com/BepInEx/Il2CppInterop/tree/' + $upstreamCommit)
    cherryPicks=$cherryPicks; sourceRevisionId=$sourceRevisionId
    sourcePath=$sourceRelative; sourceRevision=$source.commit; sourceTree=$source.tree
    sourceChanges=($sourceRelative + '/CARX-CHANGES.md')
    sdk=[string]$sdk; configuration='Release'; debugType='embedded'
    sourceFilesVerified=$sourceRecords.Count
    command=@('dotnet') + $arguments; outputs=$outputs
    note='Generator and HarmonySupport are not built; the runtime keeps the official BepInEx 6.0.0-be.793 files.'
}
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BuildRoot 'build-record.json') -Encoding utf8
$record | ConvertTo-Json -Depth 6
