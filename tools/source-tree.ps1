# Shared by the dependency builders. Copies one committed source directory
# of this repository (for example src/Capstone) into a new build directory,
# so builds never write into the checkout. Returns the source's Git identity.
function Copy-CommittedSource([string]$ProjectRoot, [string]$RelativePath, [string]$Destination) {
    $RelativePath = $RelativePath.Replace('\', '/').TrimEnd('/')
    $changes = @(& git -C $ProjectRoot status --porcelain --untracked-files=all -- $RelativePath)
    if ($LASTEXITCODE -or $changes.Count) { throw "Commit the source changes in $RelativePath before building." }
    $commit = & git -C $ProjectRoot rev-parse HEAD
    $tree = & git -C $ProjectRoot rev-parse "HEAD:$RelativePath"
    if ($LASTEXITCODE -or $tree -notmatch '^[0-9a-f]{40}$') { throw "$RelativePath is not committed in this repository." }
    $paths = @(& git -C $ProjectRoot -c core.quotepath=false ls-files -- $RelativePath)
    if ($LASTEXITCODE -or $paths.Count -eq 0) { throw "Cannot enumerate the tracked files in $RelativePath." }
    if (Test-Path -LiteralPath $Destination) { throw "The source copy destination already exists: $Destination" }
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $prefix = $RelativePath + '/'
    foreach ($path in $paths) {
        if (-not $path.StartsWith($prefix, [StringComparison]::Ordinal)) { throw "Unexpected tracked path: $path" }
        $file = Join-Path $ProjectRoot $path
        $item = Get-Item -LiteralPath $file -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Tracked sources must be ordinary files: $path"
        }
        $target = Join-Path $Destination $path.Substring($prefix.Length)
        New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $file -Destination $target
    }
    [ordered]@{ path=$RelativePath; commit=$commit; tree=$tree; files=$paths.Count }
}
