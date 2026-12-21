#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$ExpectedTag
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root

try {
    $metadata = cargo +stable metadata --locked --offline --no-deps --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Cargo metadata' }
    $workspace = $metadata | ConvertFrom-Json
    $members = $workspace.packages | Where-Object { $_.id -in $workspace.workspace_members }
    $cli = $members | Where-Object { $_.name -eq 'lvault' }
    if (-not $cli) { throw 'lvault workspace package is missing' }
    $version = $cli.version
    if ($ExpectedTag) {
        foreach ($member in $members) {
            if ($ExpectedTag -cne "v$($member.version)") {
                throw "Tag '$ExpectedTag' does not match $($member.name) version '$($member.version)'"
            }
        }
    }

    $compiler = rustc +stable --version --verbose
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Rust compiler version' }
    $platform = $compiler | Where-Object { $_ -match '^host: [a-z0-9_-]+$' }
    if (-not $platform) { throw 'Could not determine the Rust host target' }
    $triple = $platform.Substring('host: '.Length)

    cargo +stable test --workspace --locked
    if ($LASTEXITCODE -ne 0) { throw 'Workspace tests failed' }
    cargo +stable build --release --package lvault --target $triple --locked
    if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }

    $output = Join-Path $workspace.target_directory "release-dry-run/$([Guid]::NewGuid())"
    $payload = Join-Path $output 'payload'
    $extracted = Join-Path $output 'extracted'
    [IO.Directory]::CreateDirectory($payload) | Out-Null
    [IO.Directory]::CreateDirectory($extracted) | Out-Null
    $binary = if ($IsWindows) { 'lvault.exe' } else { 'lvault' }
    Copy-Item -LiteralPath @(
        (Join-Path $workspace.target_directory "$triple/release/$binary")
        'LICENSE'
    ) -Destination $payload
    Copy-Item -LiteralPath 'docs/CLI_DOWNLOAD.md' -Destination (Join-Path $payload 'README.md')

    $name = "lvault-$version-$triple"
    if ($IsWindows) {
        $archive = Join-Path $output "$name.zip"
        Compress-Archive -LiteralPath @(
            (Join-Path $payload $binary)
            (Join-Path $payload 'LICENSE')
            (Join-Path $payload 'README.md')
        ) -DestinationPath $archive
        Expand-Archive -LiteralPath $archive -DestinationPath $extracted
    } else {
        $archive = Join-Path $output "$name.tar.gz"
        tar -C $payload -czf $archive $binary LICENSE README.md
        if ($LASTEXITCODE -ne 0) { throw 'Archive creation failed' }
        tar -C $extracted -xzf $archive
        if ($LASTEXITCODE -ne 0) { throw 'Archive extraction failed' }
    }

    foreach ($file in @($binary, 'LICENSE', 'README.md')) {
        $original = Get-FileHash -LiteralPath (Join-Path $payload $file)
        $unpacked = Get-FileHash -LiteralPath (Join-Path $extracted $file)
        if ($original.Hash -cne $unpacked.Hash) { throw "Extracted file differs: $file" }
    }

    $executable = Join-Path $extracted $binary
    $reportedVersion = & $executable --version
    if ($LASTEXITCODE -ne 0 -or $reportedVersion -cne "lvault $version") {
        throw 'Extracted CLI reported an unexpected version'
    }
    $help = & $executable --help
    if ($LASTEXITCODE -ne 0 -or -not ($help -match '^Usage: lvault')) {
        throw 'Extracted CLI help check failed'
    }

    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "$digest  $([IO.Path]::GetFileName($archive))"
    Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS') -Value $manifest -Encoding utf8NoBOM
    Write-Output $manifest
    Write-Output "Verified dry-run archive: $archive"
} finally {
    Pop-Location
}
