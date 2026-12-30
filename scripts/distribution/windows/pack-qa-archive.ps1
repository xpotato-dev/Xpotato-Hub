# Assemble exactly the public QA payload. Never include the whole build output.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$BuildDir, [Parameter(Mandatory)][string]$ArchivePath)
$ErrorActionPreference = 'Stop'
$files = @('xpotato-hub-setup-x64.exe', 'install.ps1', 'LICENSE', 'NOTICE',
    'passkey-notices/passkey-verifier-licenses.json', 'passkey-notices/passkey-verifier-NOTICES.txt') |
    ForEach-Object { Join-Path $BuildDir $_ }
$destination = [IO.Path]::GetFullPath($ArchivePath)
$temp = Join-Path ([IO.Path]::GetDirectoryName($destination)) ([guid]::NewGuid().ToString() + '.zip')
try {
    Compress-Archive -LiteralPath $files -DestinationPath $temp
    $archive = [IO.Compression.ZipFile]::OpenRead($temp)
    try {
        if ($archive.Entries.Count -ne $files.Count) { throw 'Unexpected QA archive contents.' }
        foreach ($file in $files) {
            $entry = $archive.GetEntry([IO.Path]::GetFileName($file))
            if ($null -eq $entry) { throw 'Missing QA archive entry.' }
            $stream = $entry.Open()
            try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) } finally { $stream.Dispose() }
            if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $hash) { throw 'QA archive content mismatch.' }
        }
    } finally { $archive.Dispose() }
    [IO.File]::Move($temp, $destination) # Does not overwrite an existing artifact.
} finally {
    if (Test-Path -LiteralPath $temp -PathType Leaf) { Remove-Item -LiteralPath $temp }
}
