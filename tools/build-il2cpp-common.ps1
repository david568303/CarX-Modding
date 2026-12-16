param([string]$BuildRoot)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'source-tree.ps1')
if (-not $BuildRoot) { $BuildRoot = Join-Path $projectRoot '.work/build/Il2CppInterop.Common-source' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $BuildRoot) { throw 'BuildRoot must be a new directory; existing inputs and outputs are never overwritten.' }

# src/Il2CppInterop is upstream 1.5.3. Its only change is global.json rolling
# forward to an installed later SDK; C# and project files are unchanged.
$sourceCommit = 'dbda1cb353b0f4253345dc45136d170b9e50a5a0'
$sourceRelative = 'src/Il2CppInterop'
$originalCommonSha256 = '070e04f2276a8963a6d2a7eb52d43b644f3ae9aa3816c34541124d3862f1b37f'
$sourceRoot = Join-Path $BuildRoot 'Il2CppInterop'
$source = Copy-CommittedSource $projectRoot $sourceRelative $sourceRoot
$globalConfig = Get-Content -LiteralPath (Join-Path $sourceRoot 'global.json') -Raw | ConvertFrom-Json
if ($globalConfig.sdk.version -ne '8.0.0' -or $globalConfig.sdk.rollForward -ne 'latestMajor') { throw 'Unexpected SDK selection in src/Il2CppInterop/global.json.' }
$sourceRecords = [Collections.Generic.List[object]]::new()
foreach ($file in Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -Force | Sort-Object FullName) {
    $sourceRecords.Add([ordered]@{path=$file.FullName.Substring($sourceRoot.Length + 1).Replace('\','/')
        sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
}
$inputRoot = Join-Path $BuildRoot 'inputs'
New-Item -ItemType Directory -Path $inputRoot -Force | Out-Null

$project = Join-Path $sourceRoot 'Il2CppInterop.Common/Il2CppInterop.Common.csproj'
$arguments = @('build', $project, '-c', 'Release', '--nologo',
    '-p:ContinuousIntegrationBuild=true', '-p:EnableSourceControlManagerQueries=false',
    ('-p:SourceRevisionId=' + $sourceCommit), ('-p:RepositoryCommit=' + $sourceCommit),
    '-p:RepositoryUrl=https://github.com/BepInEx/Il2CppInterop',
    ('-p:PathMap=' + $sourceRoot + '=/_/Il2CppInterop'))
Push-Location $sourceRoot
try {
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0) { throw 'An existing dotnet SDK could not be selected. No compiler will be installed.' }
    & dotnet @arguments 2>&1 | Tee-Object -FilePath (Join-Path $BuildRoot 'build.log')
    if ($LASTEXITCODE -ne 0) { throw 'The unchanged upstream Common project did not build successfully.' }
} finally { Pop-Location }

# Guard against accidental source changes during the build.
foreach ($record in $sourceRecords) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $sourceRoot $record.path) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $record.sha256) { throw "An upstream source file changed: $($record.path)" }
}
$sourceRecords | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $inputRoot 'source-files.json') -Encoding utf8
$builtDll = Join-Path $sourceRoot 'bin/Il2CppInterop.Common/netstandard2.0/Il2CppInterop.Common.dll'
if (-not (Test-Path -LiteralPath $builtDll -PathType Leaf)) { throw 'Expected upstream Common output was not found.' }
$candidateRoot = Join-Path $BuildRoot 'candidate'
New-Item -ItemType Directory -Path $candidateRoot -Force | Out-Null
$candidatePath = Join-Path $candidateRoot 'Il2CppInterop.Common.dll'
Copy-Item -LiteralPath $builtDll -Destination $candidatePath
$record = [ordered]@{
    upstreamCommit=$sourceCommit; upstreamUrl=('https://github.com/BepInEx/Il2CppInterop/tree/' + $sourceCommit)
    sourcePath=$sourceRelative; sourceRevision=$source.commit; sourceTree=$source.tree
    originalCommonSha256=$originalCommonSha256
    sdk=[string]$sdk; configuration='Release'; targetFramework='netstandard2.0'; debugType='embedded'
    sourceFilesVerified=$sourceRecords.Count
    sourceChanges=@('global.json: sdk.rollForward latestFeature -> latestMajor; SDK selection only')
    command=@('dotnet') + $arguments; candidate=$candidatePath
    bytes=(Get-Item -LiteralPath $candidatePath).Length
    sha256=(Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
    note='The DLL is a compatible source-build candidate; a scanner result must be verified separately.'
}
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BuildRoot 'build-record.json') -Encoding utf8
$record | ConvertTo-Json -Depth 6
