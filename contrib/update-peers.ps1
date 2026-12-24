#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$out = 'crates/yggdrasil/src/default_peers.txt'
$sources = @(
    'https://publicpeers.neilalexander.dev/',
    'https://asciimoth.github.io/yggpeers/peers.json'
)

$raw = New-Object System.Text.StringBuilder
foreach ($url in $sources) {
    try {
        $resp = Invoke-WebRequest -Uri $url -TimeoutSec 20 -UseBasicParsing
        [void]$raw.AppendLine($resp.Content)
    } catch {
        Write-Warning "Failed to fetch ${url}: $_"
    }
}

$pattern = '(?:tls|tcp|quic|wss|ws)://[A-Za-z0-9._:\[\]-]+(?::[0-9]+)?(?:/[^"'' <>`)]*)?'
$peers = @(
    [regex]::Matches($raw.ToString(), $pattern) |
        ForEach-Object { $_.Value.TrimEnd('.', ',', ';') } |
        Sort-Object -Unique
)

if ($peers.Count -lt 5) {
    Write-Error "Only $($peers.Count) peers extracted, keeping existing $out"
    exit 1
}

$date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$lines = @(
    '# Fallback public Yggdrasil peers (bundled at build time).',
    "# Updated: $date",
    '# Refresh before release with: contrib/update-peers.sh or contrib/update-peers.ps1'
) + $peers

$tmp = [System.IO.Path]::GetTempFileName()
try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($tmp, ($lines -join "`n") + "`n", $utf8NoBom)
    Move-Item -LiteralPath $tmp -Destination $out -Force
} finally {
    if (Test-Path -LiteralPath $tmp) {
        Remove-Item -LiteralPath $tmp -Force
    }
}

Write-Host "Updated $out with $($peers.Count) peers."