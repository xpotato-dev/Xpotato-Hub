# Emit the stable Windows installer version from the repository package manifest.
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot '../../../package.json'
$version = (Get-Content -Raw -LiteralPath $manifest -Encoding utf8 | ConvertFrom-Json).version
# Windows VERSIONINFO components are unsigned 16-bit values. Never silently
# coerce a prerelease label, missing value or oversized component into a stable release.
if ($version -isnot [string] -or $version -cnotmatch '\A(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\z') {
    throw 'Expected a stable package.json version in X.Y.Z form.'
}
foreach ($part in $version.Split('.')) {
    if ([int]$part -gt 65535) { throw 'Windows version components may not exceed 65535.' }
}
$version
