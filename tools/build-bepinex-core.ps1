param([string]$BuildRoot)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'source-tree.ps1')
if (-not $BuildRoot) { $BuildRoot = Join-Path $projectRoot '.work/build/BepInEx-Core-source' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $BuildRoot) { throw 'BuildRoot must be a new directory; existing inputs and outputs are never overwritten.' }

# src/BepInEx is upstream BepInEx 6.0.0-be.793 (commit dbc82f0) with the CarX
# change listed in its CARX-CHANGES.md. The runtime ships the BepInEx.Core.dll
# built here; every other BepInEx file is the official be.793 file.
$buildNumber = '793'
$upstreamCommit = 'dbc82f05b8ea34833de5b6a723eb60dd8398e0b1'
# The official bleeding-edge build sets VersionSuffix be.<build> and
# SourceRevisionId <commit>; the informational version marks this build as
# modified: 6.0.0-be.793+<upstream>.carx
$versionSuffix = 'be.' + $buildNumber
$sourceRevisionId = $upstreamCommit + '.carx'
$assemblyVersion = '6.0.0.0'
$informationalVersion = '6.0.0-' + $versionSuffix + '+' + $sourceRevisionId
$sourceRelative = 'src/BepInEx'
$sourceRoot = Join-Path $BuildRoot 'BepInEx'
$source = Copy-CommittedSource $projectRoot $sourceRelative $sourceRoot
$props = Get-Content -LiteralPath (Join-Path $sourceRoot 'Directory.Build.props') -Raw
if ($props -notmatch '<VersionPrefix>6\.0\.0</VersionPrefix>') { throw 'src/BepInEx is not the BepInEx 6.0.0 source this script builds.' }
$coreProject = Get-Content -LiteralPath (Join-Path $sourceRoot 'BepInEx.Core/BepInEx.Core.csproj') -Raw
if ($coreProject -notmatch '<TargetFrameworks>net35;netstandard2\.0</TargetFrameworks>' -or
    $coreProject -notmatch '<PackageReference Include="HarmonyX" Version="2\.10\.2" />') {
    throw 'src/BepInEx/BepInEx.Core is not the BepInEx.Core project this script builds.'
}
if (-not (Test-Path -LiteralPath (Join-Path $sourceRoot 'CARX-CHANGES.md') -PathType Leaf)) { throw 'src/BepInEx/CARX-CHANGES.md is missing.' }
if (Test-Path -LiteralPath (Join-Path $sourceRoot 'global.json')) { throw 'Unexpected SDK selection file in src/BepInEx.' }
$sourceRecords = [Collections.Generic.List[object]]::new()
foreach ($file in Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -Force | Sort-Object FullName) {
    $sourceRecords.Add([ordered]@{path=$file.FullName.Substring($sourceRoot.Length + 1).Replace('\','/')
        sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
}
$inputRoot = Join-Path $BuildRoot 'inputs'
New-Item -ItemType Directory -Path $inputRoot -Force | Out-Null

# Only the netstandard2.0 BepInEx.Core that BepInEx.Unity.IL2CPP loads is built.
# The NuGet package that upstream Release builds also produce is not needed.
$project = Join-Path $sourceRoot 'BepInEx.Core/BepInEx.Core.csproj'
$arguments = @('build', $project, '-c', 'Release', '-f', 'netstandard2.0', '--nologo',
    '-p:ContinuousIntegrationBuild=true', '-p:EnableSourceControlManagerQueries=false',
    '-p:GeneratePackageOnBuild=false', ('-p:VersionSuffix=' + $versionSuffix),
    ('-p:SourceRevisionId=' + $sourceRevisionId), ('-p:RepositoryCommit=' + $upstreamCommit),
    '-p:RepositoryUrl=https://github.com/BepInEx/BepInEx',
    ('-p:PathMap=' + $sourceRoot + '=/_/BepInEx'))
Push-Location $sourceRoot
try {
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0) { throw 'An existing dotnet SDK could not be selected. No compiler will be installed.' }
    & dotnet @arguments 2>&1 | Tee-Object -FilePath (Join-Path $BuildRoot 'build.log')
    if ($LASTEXITCODE -ne 0) { throw 'The BepInEx.Core project did not build successfully.' }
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
        @{file='BepInEx.Core.dll'; targetFramework='netstandard2.0'; built='BepInEx.Core/bin/Release/netstandard2.0/BepInEx.Core.dll'})) {
        $builtDll = Join-Path $sourceRoot $output.built
        if (-not (Test-Path -LiteralPath $builtDll -PathType Leaf)) { throw "Expected build output was not found: $($output.built)" }
        $candidatePath = Join-Path $candidateRoot $output.file
        Copy-Item -LiteralPath $builtDll -Destination $candidatePath
        # The official be.793 BepInEx.Core has assembly version 6.0.0.0;
        # plugins and the other BepInEx assemblies bind to it.
        $name = [Reflection.AssemblyName]::GetAssemblyName($candidatePath)
        $product = [Diagnostics.FileVersionInfo]::GetVersionInfo($candidatePath).ProductVersion
        if ($name.Name -cne 'BepInEx.Core' -or $name.Version.ToString() -ne $assemblyVersion -or $product -cne $informationalVersion) {
            throw "Unexpected identity of the built $($output.file): $($name.FullName), $product"
        }
        [ordered]@{
            file=$output.file; packagePath=('BepInEx/core/' + $output.file); targetFramework=$output.targetFramework
            candidate=$candidatePath; bytes=(Get-Item -LiteralPath $candidatePath).Length
            sha256=(Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
            assemblyVersion=$assemblyVersion; informationalVersion=$informationalVersion
        }
    }
)
$record = [ordered]@{
    component='BepInEx.Core'; version=('6.0.0-' + $versionSuffix)
    upstreamCommit=$upstreamCommit
    upstreamUrl=('https://github.com/BepInEx/BepInEx/tree/' + $upstreamCommit)
    sourceRevisionId=$sourceRevisionId
    sourcePath=$sourceRelative; sourceRevision=$source.commit; sourceTree=$source.tree
    sourceChanges=($sourceRelative + '/CARX-CHANGES.md')
    sdk=[string]$sdk; configuration='Release'; debugType='embedded'
    sourceFilesVerified=$sourceRecords.Count
    command=@('dotnet') + $arguments; outputs=$outputs
    note='Only BepInEx.Core is built; every other BepInEx file is the official 6.0.0-be.793 file.'
}
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BuildRoot 'build-record.json') -Encoding utf8
$record | ConvertTo-Json -Depth 6
