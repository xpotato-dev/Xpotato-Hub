# Check installer versions without compiling, installing, or modifying a user profile.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('hub-version-' + [Guid]::NewGuid().ToString('N'))
$sub = Join-Path $root 'scripts/distribution/windows'
[void][IO.Directory]::CreateDirectory($sub)
try {
    $source = Join-Path $PSScriptRoot 'installer-version.ps1'
    $helper = Join-Path $sub 'installer-version.ps1'
    Copy-Item -LiteralPath $source -Destination $helper
    $manifest = Join-Path $root 'package.json'
    $actual = & $source
    $package = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $PSScriptRoot '../../../package.json') | ConvertFrom-Json
    if ($actual -cne $package.version) { throw 'The project version was changed.' }
    foreach ($case in @('0.0.0', '1.0.0', '1.0.1', '65535.1.65535')) {
        Set-Content -LiteralPath $manifest -Encoding UTF8 -Value (@{version=$case} | ConvertTo-Json)
        if ((& $helper) -cne $case) { throw "Wrong Windows version for $case" }
    }
    foreach ($case in @('1.0', '01.0.0', '65536.0.0', '1.0.0-rc.1', '1.0.0+custom', "1.0.0`n", '', 1, $null)) {
        Set-Content -LiteralPath $manifest -Encoding UTF8 -Value (@{version=$case} | ConvertTo-Json)
        $rejected = $false
        try { & $helper | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid installer version accepted.' }
    }
    Write-Output 'Repository version, four stable versions and nine rejected forms passed.'
}
finally {
    # Remove only files and nested empty directories created by this test.
    foreach ($p in @((Join-Path $root 'package.json'), (Join-Path $sub 'installer-version.ps1'))) {
        if ([IO.File]::Exists($p)) { [IO.File]::Delete($p) }
    }
    foreach ($p in @($sub, (Join-Path $root 'scripts/distribution'), (Join-Path $root 'scripts'), $root)) {
        if ([IO.Directory]::Exists($p)) { [IO.Directory]::Delete($p, $false) }
    }
}
