#requires -Version 7.0
<#
.SYNOPSIS
    Build and export verification for the carx-rs workspace on Windows.

.DESCRIPTION
    Checks what this script can check on its own:
      1. Prerequisites: cargo, rustup, the x86_64-pc-windows-msvc target, and
         MSVC link.exe (located through vswhere).
      2. cargo test --workspace
      3. cargo build -p carx-loader --release --target x86_64-pc-windows-msvc
      4. The produced DLL is x64 PE and its named exports are exactly the
         entries of PROXY_NAMES in crates/loader/src/proxy_names.rs, plus
         the documented allowed extras in $AllowedExtraExports (DllMain).
         Any other extra export, any missing name, or any unnamed or
         duplicate export FAILS.
         Uses dumpbin /exports when available, otherwise reads the PE export
         directory directly.

      5. Optional (-PackageZip): the release ZIP built by `cargo xtask package`
         has the Rust-loader layout: `xtask verify-zip` passes (manifest,
         hashes, sidecar), winhttp.dll is present, BepInEx.MetadataBootstrap.dll
         and CarX.Capstone.dll are absent, and doorstop_config.ini targets
         BepInEx\core\BepInEx.Unity.IL2CPP.dll.

    The packaged winhttp.dll is this crate's carx_loader.dll, copied by
    `cargo xtask build-doorstop` to .work\build\doorstop-x64\winhttp.dll.

    It does NOT test runtime behaviour: it does not load the DLL into a
    process, does not run the game, and does not run any mod
    (`cargo xtask test-release` does that against a local game copy).

    It downloads nothing (no rustup target add, cargo runs --locked --offline)
    and writes only under target\ (logs in target\verify-windows\).

.PARAMETER Target
    Rust target triple. Default: x86_64-pc-windows-msvc.

.PARAMETER SkipTests
    Skip step 2 (cargo test --workspace). Build and export checks still run.

.PARAMETER PackageZip
    Optional release ZIP to check (step 5).

.OUTPUTS
    Exit code 0: all checks PASS.
    Exit code 1: at least one check FAILED.
    Exit code 2: a prerequisite is missing (cargo, rustup target, or link.exe).
#>
[CmdletBinding()]
param(
    [string]$Target = 'x86_64-pc-windows-msvc',
    [switch]$SkipTests,
    [string]$PackageZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Non-zero native exit codes are checked explicitly; stderr text must not abort the run.
$PSNativeCommandUseErrorActionPreference = $false

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = Split-Path -Parent $ScriptDir
$LogDir    = Join-Path $RepoRoot 'target\verify-windows'
$DllDir    = Join-Path $RepoRoot "target\$Target\release"
$ProxyNamesPath = Join-Path $RepoRoot 'crates\loader\src\proxy_names.rs'

# Exports that are allowed to be present without being in PROXY_NAMES. Each
# entry must be documented in tools\README.md ("Expected extra export: DllMain").
# DllMain is the Rust entry point (crates\loader\src\ffi\entry.rs). It is not
# a proxy, so it is not in dll.def or PROXY_NAMES. Nothing else is allowed here.
$AllowedExtraExports = @('DllMain')

$Results = [System.Collections.Generic.List[object]]::new()
$PrereqFailed = $false

function Add-Result {
    param([string]$Name, [ValidateSet('PASS', 'FAIL', 'SKIP', 'WARN')][string]$Status, [string]$Detail)
    $Results.Add([pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail })
    $color = switch ($Status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } 'WARN' { 'Yellow' } default { 'Gray' } }
    Write-Host ("[{0}] {1}: {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
}

function Invoke-Logged {
    # Runs a native command, mirrors output to a log file, returns the exit code.
    param([string]$Exe, [string[]]$Arguments, [string]$LogFile)
    # Write-Host (not the pipeline) so the function returns only the exit code.
    & $Exe @Arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $LogFile | Write-Host
    return [int]$LASTEXITCODE
}

function Find-VsTool {
    # Returns the newest VS installation path that has the C++ x64 tools, or $null.
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { return $null }
    $vsPath = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ([string]::IsNullOrWhiteSpace($vsPath)) { return $null }
    return $vsPath.Trim()
}

function Find-MsvcBinary {
    param([string]$VsPath, [string]$Exe)
    $pattern = Join-Path $VsPath "VC\Tools\MSVC\*\bin\Hostx64\x64\$Exe"
    $hit = Get-ChildItem -Path $pattern -File -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($hit) { return $hit.FullName }
    return $null
}

function Get-ProxyNames {
    # Parses the PROXY_NAMES array and PROXY_COUNT from proxy_names.rs.
    if (-not (Test-Path -LiteralPath $ProxyNamesPath)) { throw "missing $ProxyNamesPath" }
    $text = Get-Content -LiteralPath $ProxyNamesPath -Raw
    $countMatch = [regex]::Match($text, 'pub const PROXY_COUNT: usize = (\d+);')
    if (-not $countMatch.Success) { throw 'PROXY_COUNT not found' }
    $start = $text.IndexOf('pub const PROXY_NAMES')
    if ($start -lt 0) { throw 'PROXY_NAMES not found' }
    $end = $text.IndexOf('];', $start)
    if ($end -lt 0) { throw 'end of PROXY_NAMES not found' }
    $block = $text.Substring($start, $end - $start)
    $names = [regex]::Matches($block, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
    return [pscustomobject]@{
        Count = [int]$countMatch.Groups[1].Value
        Names = @($names)
    }
}

function Read-PeExports {
    # Minimal PE32+ export-directory reader. Returns named exports and a count
    # of exports that have no name (ordinal-only).
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    function U16([int]$o) { [BitConverter]::ToUInt16($bytes, $o) }
    function U32([int]$o) { [BitConverter]::ToUInt32($bytes, $o) }

    if ((U16 0) -ne 0x5A4D) { throw 'not a PE file (no MZ header)' }
    $pe = [int](U32 0x3C)
    if ((U32 $pe) -ne 0x00004550) { throw 'bad PE signature' }
    $coff = $pe + 4
    $machine = U16 $coff
    $numSections = [int](U16 ($coff + 2))
    $optSize = [int](U16 ($coff + 16))
    $opt = $coff + 20
    $magic = U16 $opt
    if ($magic -ne 0x20B) { throw ('not PE32+ (optional header magic 0x{0:X})' -f $magic) }
    $exportRva = U32 ($opt + 112)
    $sectionTable = $opt + $optSize

    $sections = for ($i = 0; $i -lt $numSections; $i++) {
        $o = $sectionTable + ($i * 40)
        [pscustomobject]@{
            VirtualSize    = [uint32](U32 ($o + 8))
            VirtualAddress = [uint32](U32 ($o + 12))
            RawSize        = [uint32](U32 ($o + 16))
            RawPointer     = [uint32](U32 ($o + 20))
        }
    }

    function RvaToOffset([uint32]$rva) {
        foreach ($s in $sections) {
            $size = [Math]::Max([uint64]$s.VirtualSize, [uint64]$s.RawSize)
            if ($rva -ge $s.VirtualAddress -and [uint64]$rva -lt ([uint64]$s.VirtualAddress + $size)) {
                return [int]($rva - $s.VirtualAddress + $s.RawPointer)
            }
        }
        throw ('RVA 0x{0:X} is not inside any section' -f $rva)
    }

    $result = [pscustomobject]@{ Machine = $machine; Named = @(); UnnamedCount = 0; HasExportDirectory = ($exportRva -ne 0) }
    if ($exportRva -eq 0) { return $result }

    $dir = RvaToOffset $exportRva
    $numFunctions = [int](U32 ($dir + 20))
    $numNames     = [int](U32 ($dir + 24))
    $namesOff     = RvaToOffset (U32 ($dir + 32))

    $names = for ($i = 0; $i -lt $numNames; $i++) {
        $nameOff = RvaToOffset (U32 ($namesOff + 4 * $i))
        $end = $nameOff
        while ($bytes[$end] -ne 0) { $end++ }
        [Text.Encoding]::ASCII.GetString($bytes, $nameOff, $end - $nameOff)
    }
    $result.Named = @($names)
    $result.UnnamedCount = [Math]::Max(0, $numFunctions - $numNames)
    return $result
}

function Read-DumpbinExports {
    param([string]$DumpbinExe, [string]$Path)
    $lines = & $DumpbinExe /nologo /exports $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "dumpbin exited with $LASTEXITCODE" }
    $names = @()
    $unnamed = 0
    $inTable = $false
    foreach ($line in $lines) {
        $text = "$line"
        if ($text -match '^\s*ordinal\s+hint') { $inTable = $true; continue }
        if (-not $inTable) { continue }
        if ($text -match '^\s*Summary') { break }
        if ($text -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)') {
            if ($Matches[1] -eq '[NONAME]') { $unnamed++ } else { $names += $Matches[1] }
        }
    }
    return [pscustomobject]@{ Named = @($names); UnnamedCount = $unnamed }
}

# ---------------------------------------------------------------------------
# 1. Prerequisites
# ---------------------------------------------------------------------------
Write-Host "== carx-rs Windows verification ==" -ForegroundColor Cyan
Write-Host "repo:   $RepoRoot"
Write-Host "target: $Target"
Write-Host ""

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

Write-Host "-- Prerequisites" -ForegroundColor Cyan

$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if ($cargo) {
    $cargoVer = (& cargo --version 2>&1 | Select-Object -First 1)
    Add-Result 'cargo' 'PASS' "$cargoVer"
} else {
    Add-Result 'cargo' 'FAIL' 'cargo not on PATH. Install Rust with rustup (see tools\README.md).'
    $PrereqFailed = $true
}

$rustup = Get-Command rustup -ErrorAction SilentlyContinue
if ($rustup) {
    $installed = & rustup target list --installed 2>&1
    if ($LASTEXITCODE -eq 0 -and ($installed -contains $Target)) {
        Add-Result "rustup target $Target" 'PASS' 'installed'
    } else {
        Add-Result "rustup target $Target" 'FAIL' "not installed. Run: rustup target add $Target (this script does not download it)."
        $PrereqFailed = $true
    }
} else {
    Add-Result 'rustup' 'FAIL' 'rustup not on PATH. Install it from https://rustup.rs (see tools\README.md).'
    $PrereqFailed = $true
}

$vsPath = Find-VsTool
$link = $null
$dumpbin = $null
if (-not $vsPath) {
    Add-Result 'Visual Studio C++ tools' 'FAIL' 'vswhere found no install with the C++ x64/x86 tools. Install Build Tools with "Desktop development with C++".'
    $PrereqFailed = $true
} else {
    $link = Find-MsvcBinary -VsPath $vsPath -Exe 'link.exe'
    if ($link) {
        Add-Result 'MSVC link.exe' 'PASS' $link
    } else {
        Add-Result 'MSVC link.exe' 'FAIL' "link.exe not found under $vsPath\VC\Tools\MSVC."
        $PrereqFailed = $true
    }
    $dumpbin = Find-MsvcBinary -VsPath $vsPath -Exe 'dumpbin.exe'
}

# Rust locates link.exe itself on MSVC targets, but a different link.exe earlier
# on PATH (for example Git for Windows' link.exe) is a common cause of failures.
$pathLink = Get-Command link.exe -ErrorAction SilentlyContinue
if ($pathLink -and $link -and ($pathLink.Source -ne $link)) {
    Add-Result 'link.exe on PATH' 'WARN' "PATH resolves link.exe to $($pathLink.Source); MSVC is at $link. Open a 'x64 Native Tools' prompt if the build fails at link time."
}

if ($PrereqFailed) {
    Write-Host ""
    Write-Host "Prerequisites missing: build and tests were not run." -ForegroundColor Red
}

# ---------------------------------------------------------------------------
# 2. Tests
# ---------------------------------------------------------------------------
Push-Location $RepoRoot
try {
    if ($PrereqFailed) {
        Add-Result 'cargo test --workspace' 'SKIP' 'prerequisites missing'
        Add-Result "cargo build carx-loader ($Target)" 'SKIP' 'prerequisites missing'
    } else {
        Write-Host ""
        Write-Host "-- Tests" -ForegroundColor Cyan
        if ($SkipTests) {
            Add-Result 'cargo test --workspace' 'SKIP' '-SkipTests given'
        } else {
            $log = Join-Path $LogDir 'test.log'
            $code = Invoke-Logged -Exe 'cargo' -Arguments @('test', '--workspace', '--locked', '--offline') -LogFile $log
            if ($code -eq 0) {
                Add-Result 'cargo test --workspace' 'PASS' "exit 0 (log: $log)"
            } else {
                Add-Result 'cargo test --workspace' 'FAIL' "exit $code (log: $log)"
            }
        }

        # -----------------------------------------------------------------
        # 3. Build
        # -----------------------------------------------------------------
        Write-Host ""
        Write-Host "-- Build" -ForegroundColor Cyan
        $log = Join-Path $LogDir 'build.log'
        $code = Invoke-Logged -Exe 'cargo' -Arguments @('build', '-p', 'carx-loader', '--release', '--target', $Target, '--locked', '--offline') -LogFile $log
        if ($code -eq 0) {
            Add-Result "cargo build carx-loader ($Target)" 'PASS' "exit 0 (log: $log)"
        } else {
            Add-Result "cargo build carx-loader ($Target)" 'FAIL' "exit $code (log: $log)"
        }
    }
}
finally {
    Pop-Location
}

# ---------------------------------------------------------------------------
# 4. Export verification
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "-- Exports" -ForegroundColor Cyan

if ($PrereqFailed -or ($Results | Where-Object { $_.Check -like 'cargo build*' -and $_.Status -eq 'FAIL' })) {
    Add-Result 'DLL exports' 'SKIP' 'build did not succeed'
} else {
    # The crate has no [lib] name, so the cdylib is carx_loader.dll.
    # winhttp.dll is the packaged name; accept it if someone renamed the output.
    $dll = $null
    foreach ($candidate in @('carx_loader.dll', 'winhttp.dll')) {
        $p = Join-Path $DllDir $candidate
        if (Test-Path -LiteralPath $p) { $dll = $p; break }
    }

    if (-not $dll) {
        Add-Result 'DLL produced' 'FAIL' "neither carx_loader.dll nor winhttp.dll found in $DllDir"
        Add-Result 'DLL exports' 'SKIP' 'no DLL to inspect'
    } else {
        Add-Result 'DLL produced' 'PASS' $dll

        try {
            $expected = Get-ProxyNames
            $expectedNames = $expected.Names
            $dupes = @($expectedNames | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name)
            if ($expectedNames.Count -eq $expected.Count -and $dupes.Count -eq 0) {
                Add-Result 'PROXY_NAMES source' 'PASS' "$($expectedNames.Count) names, matches PROXY_COUNT, no duplicates"
            } else {
                Add-Result 'PROXY_NAMES source' 'FAIL' "parsed $($expectedNames.Count), PROXY_COUNT $($expected.Count), duplicates: $($dupes -join ', ')"
            }

            $pe = Read-PeExports -Path $dll
            if ($pe.Machine -eq 0x8664) {
                Add-Result 'DLL machine' 'PASS' 'x86-64 (0x8664)'
            } else {
                Add-Result 'DLL machine' 'FAIL' ('machine 0x{0:X}, expected x86-64 0x8664' -f $pe.Machine)
            }

            $method = 'built-in PE reader'
            $actualNamed = $pe.Named
            $unnamed = $pe.UnnamedCount
            if ($dumpbin) {
                $method = 'dumpbin /exports'
                $db = Read-DumpbinExports -DumpbinExe $dumpbin -Path $dll
                $actualNamed = $db.Named
                $unnamed = $db.UnnamedCount
                # Cross-check: the built-in reader must agree with dumpbin.
                $diffCross = Compare-Object @($pe.Named | Sort-Object) @($db.Named | Sort-Object)
                if ($diffCross) {
                    Add-Result 'export reader cross-check' 'WARN' 'dumpbin and built-in reader disagree; using dumpbin'
                }
            }

            $actual = @($actualNamed)
            $missing = @($expectedNames | Where-Object { $_ -notin $actual })
            $extra   = @($actual | Where-Object { $_ -notin $expectedNames })
            # Extras pass only if they are in $AllowedExtraExports. Anything else is unexpected.
            $allowedHit = @($extra | Where-Object { $_ -in $AllowedExtraExports })
            $extra      = @($extra | Where-Object { $_ -notin $AllowedExtraExports })
            $actualDupes = @($actual | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name)

            Write-Host "exports read via: $method; named=$($actual.Count) unnamed=$unnamed"

            if ($missing.Count -eq 0 -and $extra.Count -eq 0 -and $unnamed -eq 0 -and $actualDupes.Count -eq 0) {
                $allowedNote = if ($allowedHit.Count) { "; allowed extra: $($allowedHit -join ', ')" } else { '' }
                Add-Result 'DLL exports == PROXY_NAMES' 'PASS' "all $($expectedNames.Count) names present, no unexpected extras ($method)$allowedNote"
            } else {
                $detail = "missing=$($missing.Count) extra=$($extra.Count) unnamed=$unnamed duplicates=$($actualDupes.Count)"
                Add-Result 'DLL exports == PROXY_NAMES' 'FAIL' $detail
                if ($missing.Count) { Write-Host ("  missing: " + ($missing -join ', ')) -ForegroundColor Red }
                if ($extra.Count)   { Write-Host ("  extra:   " + ($extra -join ', ')) -ForegroundColor Red }
                if ($actualDupes.Count) { Write-Host ("  duplicates: " + ($actualDupes -join ', ')) -ForegroundColor Red }
            }
        }
        catch {
            Add-Result 'DLL exports' 'FAIL' $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------------------
# 5. Package layout (optional)
# ---------------------------------------------------------------------------
if ($PackageZip) {
    Write-Host ""
    Write-Host "-- Package" -ForegroundColor Cyan
    if ($PrereqFailed) {
        Add-Result 'package layout' 'SKIP' 'prerequisites missing'
    } elseif (-not (Test-Path -LiteralPath $PackageZip -PathType Leaf)) {
        Add-Result 'package layout' 'FAIL' "no such file: $PackageZip"
    } else {
        $zipFull = (Resolve-Path -LiteralPath $PackageZip).Path
        $log = Join-Path $LogDir 'verify-zip.log'
        Push-Location $RepoRoot
        try {
            $code = Invoke-Logged -Exe 'cargo' -Arguments @('run', '-q', '-p', 'xtask', '--locked', '--offline', '--', 'verify-zip', '--zip', $zipFull) -LogFile $log
        } finally { Pop-Location }
        if ($code -eq 0) { Add-Result 'xtask verify-zip' 'PASS' "exit 0 (log: $log)" } else { Add-Result 'xtask verify-zip' 'FAIL' "exit $code (log: $log)" }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zipFull)
        try {
            $names = @($archive.Entries | ForEach-Object FullName)
            $problems = @()
            if ('winhttp.dll' -cnotin $names) { $problems += 'winhttp.dll missing' }
            foreach ($dropped in @('BepInEx/core/BepInEx.MetadataBootstrap.dll', 'BepInEx/core/CarX.Capstone.dll')) {
                if ($dropped -in $names) { $problems += "$dropped must not ship with the Rust loader" }
            }
            $config = $archive.GetEntry('doorstop_config.ini')
            if (-not $config) {
                $problems += 'doorstop_config.ini missing'
            } else {
                $reader = [IO.StreamReader]::new($config.Open())
                try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
                if ($text -notmatch '(?m)^target_assembly=BepInEx\\core\\BepInEx\.Unity\.IL2CPP\.dll\r?$') {
                    $problems += 'doorstop_config.ini does not target BepInEx\core\BepInEx.Unity.IL2CPP.dll'
                }
            }
            if ($problems.Count) { Add-Result 'package layout' 'FAIL' ($problems -join '; ') }
            else { Add-Result 'package layout' 'PASS' 'Rust loader layout (winhttp.dll, no MetadataBootstrap/Capstone, IL2CPP target)' }
        } finally { $archive.Dispose() }
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "== Summary ==" -ForegroundColor Cyan
$Results | Format-Table -AutoSize -Wrap Check, Status, Detail | Out-String -Width 200 | Write-Host

$fails = @($Results | Where-Object Status -eq 'FAIL').Count
$warns = @($Results | Where-Object Status -eq 'WARN').Count
$skips = @($Results | Where-Object Status -eq 'SKIP').Count

if ($PrereqFailed) {
    $exit = 2
    Write-Host "RESULT: FAIL (prerequisite missing; exit 2)" -ForegroundColor Red
} elseif ($fails -gt 0) {
    $exit = 1
    Write-Host "RESULT: FAIL ($fails check(s) failed, $warns warning(s), $skips skipped; exit 1)" -ForegroundColor Red
} else {
    $exit = 0
    Write-Host "RESULT: PASS (build and export checks only; runtime behaviour is NOT verified; exit 0)" -ForegroundColor Green
    if ($skips) { Write-Host "Note: $skips check(s) skipped." -ForegroundColor Yellow }
}
Write-Host "Logs: $LogDir"
exit $exit
