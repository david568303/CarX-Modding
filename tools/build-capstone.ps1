param(
    [Parameter(Mandatory = $true)]
    [string]$BuildRoot,
    [string]$CMakePath
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'source-tree.ps1')
$upstreamCommit = '022575848782a4801fd150fdbc927effcbca0864'
$sourceRelative = 'src/Capstone'

# Capstone and its LLVM-derived source retain their upstream BSD/LLVM notices.
# src/Capstone is upstream 5.0.9 with an output-initialization correctness fix,
# truthful Windows version/provenance resources and ordinary compiler security
# protections committed in place. No architecture, instruction metadata, syntax
# or allocator feature is removed.
$outputRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $outputRoot) {
    $existing = Get-Item -LiteralPath $outputRoot -Force
    if (-not $existing.PSIsContainer -or
        ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        @(Get-ChildItem -LiteralPath $outputRoot -Force).Count -ne 0) {
        throw 'BuildRoot must be a new or empty ordinary directory; existing files are never overwritten.'
    }
}
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
$sourceRoot = Join-Path $outputRoot 'source/capstone'
$source = Copy-CommittedSource $projectRoot $sourceRelative $sourceRoot
foreach ($license in @('LICENSE.TXT', 'LICENSE_LLVM.TXT', 'bindings/python/LICENSE.TXT')) {
    if (-not (Test-Path -LiteralPath (Join-Path $sourceRoot $license) -PathType Leaf)) {
        throw "The Capstone source is missing its license notice: $license"
    }
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
    throw 'Existing Visual Studio C++ build tools are required. No compiler will be installed.'
}
$vsRoot = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsRoot) { throw 'Existing Visual Studio C++ x64 tools were not found. No compiler will be installed.' }
$vsVersion = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion
Import-Module (Join-Path $vsRoot 'Common7/Tools/Microsoft.VisualStudio.DevShell.dll')
Enter-VsDevShell -VsInstallPath $vsRoot -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
if (-not $CMakePath) { $CMakePath = (Get-Command cmake.exe -ErrorAction Stop).Source }
$cmake = (Get-Command $CMakePath -ErrorAction Stop).Source
$cmakeVersion = (& $cmake --version | Select-Object -First 1)
$nativeRoot = Join-Path $outputRoot 'native'

# Match the upstream Windows wheel recipe using the installed MSVC toolchain.
# The integration applies exactly the release's /GS, CFG, ASLR, DEP, high-entropy
# ASLR and CET-compatible flags. Ordinary PE link timestamps are retained;
# byte-identical output across build times/toolchains is not promised.
$configure = @('-S', $sourceRoot, '-B', $nativeRoot, '-G', 'NMake Makefiles',
    '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_SHARED_LIBS=ON', '-DBUILD_STATIC_LIBS=OFF',
    '-DBUILD_STATIC_RUNTIME=ON', '-DCAPSTONE_BUILD_TESTS=OFF', '-DCAPSTONE_BUILD_CSTOOL=OFF',
    '-DCAPSTONE_BUILD_CSTEST=OFF', '-DCAPSTONE_ARCHITECTURE_DEFAULT=ON',
    '-DCAPSTONE_BUILD_DIET=OFF', '-DCAPSTONE_X86_REDUCE=OFF', '-DCAPSTONE_X86_ATT_DISABLE=OFF',
    '-DCAPSTONE_USE_DEFAULT_ALLOC=ON', '-DCAPSTONE_DEBUG=OFF')
& $cmake @configure
if ($LASTEXITCODE -ne 0) { throw 'Capstone CMake configuration failed.' }
& $cmake --build $nativeRoot --target capstone_shared
if ($LASTEXITCODE -ne 0) { throw 'Capstone compilation failed.' }
$dll = Join-Path $nativeRoot 'capstone.dll'
if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'Compiled Capstone DLL was not produced.' }
$compilerFile = Get-ChildItem -LiteralPath (Join-Path $nativeRoot 'CMakeFiles') -Recurse -File -Filter 'CMakeCCompiler.cmake' | Select-Object -First 1
$compilerText = Get-Content -LiteralPath $compilerFile.FullName -Raw
$compilerId = [regex]::Match($compilerText, 'set\(CMAKE_C_COMPILER_ID "([^"]+)"\)').Groups[1].Value
$compilerVersion = [regex]::Match($compilerText, 'set\(CMAKE_C_COMPILER_VERSION "([^"]+)"\)').Groups[1].Value
if ($compilerId -ne 'MSVC') { throw 'The requested MSVC compiler was not selected.' }
$report = [ordered]@{
    format = 1
    component = 'Capstone'
    version = '5.0.9 + encoding-size initialization fix and Windows provenance/security integration'
    upstreamCommit = $upstreamCommit
    upstreamUrl = "https://github.com/capstone-engine/capstone/tree/$upstreamCommit"
    sourcePath = $sourceRelative
    sourceCommit = $source.commit
    sourceTree = $source.tree
    sourceFileCount = $source.files
    buildHelperSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    modifiedSourceSha256 = (Get-FileHash -LiteralPath (Join-Path $sourceRoot 'arch/X86/X86Mapping.c') -Algorithm SHA256).Hash.ToLowerInvariant()
    modifiedCMakeListsSha256 = (Get-FileHash -LiteralPath (Join-Path $sourceRoot 'CMakeLists.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
    sourceRoot = $sourceRoot
    buildRoot = $nativeRoot
    dll = $dll
    dllBytes = (Get-Item -LiteralPath $dll).Length
    dllSha256 = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    compiler = $compilerId
    compilerVersion = $compilerVersion
    visualStudioVersion = [string]$vsVersion
    cmakeVersion = [string]$cmakeVersion
    configureArguments = $configure
    compilerMitigations = @('/GS', '/guard:cf')
    linkerMitigations = @('/guard:cf', '/DYNAMICBASE', '/NXCOMPAT', '/HIGHENTROPYVA', '/CETCOMPAT')
    recipeMatchesUpstreamWheelFeatures = $true
    byteIdenticalBuildsPromised = $false
}
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $outputRoot 'build-provenance.json') -Encoding utf8
$report | ConvertTo-Json -Depth 5
