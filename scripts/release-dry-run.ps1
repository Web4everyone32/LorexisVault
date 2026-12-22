#Requires -Version 5.1
# Runs under Windows PowerShell 5.1 and PowerShell 7 or later. Avoid syntax
# and parameters that only exist in PowerShell 6+ (ternaries, `??`, `&&`,
# `$IsWindows` without a fallback, `-Encoding utf8NoBOM`, multi-child Join-Path).
[CmdletBinding()]
param(
    [string]$ExpectedTag,
    [string]$Toolchain = 'stable',
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root

# Windows PowerShell 5.1 only runs on Windows and does not define $IsWindows.
$onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
$cargoFlags = @('--locked')
if ($Offline) { $cargoFlags += '--offline' }

try {
    $metadata = cargo "+$Toolchain" metadata --locked --offline --no-deps --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Cargo metadata' }
    $workspace = ($metadata -join "`n") | ConvertFrom-Json
    $members = @($workspace.packages | Where-Object { $workspace.workspace_members -contains $_.id })
    $cli = $members | Where-Object { $_.name -eq 'lvault' }
    if (-not $cli) { throw 'lvault workspace package is missing' }
    $version = $cli.version
    if ($ExpectedTag) {
        foreach ($member in $members) {
            if ($ExpectedTag -cne "v$($member.version)") {
                throw "Tag '$ExpectedTag' does not match $($member.name) version '$($member.version)'"
            }
        }
        Write-Output "Tag '$ExpectedTag' matches all $($members.Count) workspace package versions"
    }

    $compiler = rustc "+$Toolchain" --version --verbose
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Rust compiler version' }
    $platform = $compiler | Where-Object { $_ -match '^host: [a-z0-9_-]+$' }
    if (-not $platform) { throw 'Could not determine the Rust host target' }
    $triple = $platform.Substring('host: '.Length)
    Write-Output "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)); $($compiler[0]); host $triple"

    # The workspace tests compile bundled SQLite C sources (vault-storage), which
    # require a C compiler: MSVC Build Tools on Windows, cc on Linux and macOS.
    cargo "+$Toolchain" test --workspace @cargoFlags
    if ($LASTEXITCODE -ne 0) { throw 'Workspace tests failed' }
    cargo "+$Toolchain" build --release --package lvault --target $triple @cargoFlags
    if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }

    $output = Join-Path $workspace.target_directory "release-dry-run/$([Guid]::NewGuid())"
    $payload = Join-Path $output 'payload'
    $extracted = Join-Path $output 'extracted'
    [IO.Directory]::CreateDirectory($payload) | Out-Null
    [IO.Directory]::CreateDirectory($extracted) | Out-Null
    if ($onWindows) { $binary = 'lvault.exe' } else { $binary = 'lvault' }
    $built = Join-Path (Join-Path $workspace.target_directory "$triple/release") $binary
    Copy-Item -LiteralPath @($built, 'LICENSE') -Destination $payload
    Copy-Item -LiteralPath 'docs/CLI_DOWNLOAD.md' -Destination (Join-Path $payload 'README.md')

    $name = "lvault-$version-$triple"
    if ($onWindows) {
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

    $unpackedFiles = @(Get-ChildItem -LiteralPath $extracted -Force | ForEach-Object { $_.Name } | Sort-Object)
    $expectedFiles = @($binary, 'LICENSE', 'README.md' | Sort-Object)
    if (($unpackedFiles -join '|') -cne ($expectedFiles -join '|')) {
        throw "Archive contains unexpected entries: $($unpackedFiles -join ', ')"
    }
    foreach ($file in $expectedFiles) {
        $original = Get-FileHash -LiteralPath (Join-Path $payload $file) -Algorithm SHA256
        $unpacked = Get-FileHash -LiteralPath (Join-Path $extracted $file) -Algorithm SHA256
        if ($original.Hash -cne $unpacked.Hash) { throw "Extracted file differs: $file" }
    }

    $executable = Join-Path $extracted $binary
    $reportedVersion = & $executable --version
    if ($LASTEXITCODE -ne 0 -or $reportedVersion -cne "lvault $version") {
        throw 'Extracted CLI reported an unexpected version'
    }
    Write-Output "Version check passed: $reportedVersion"
    $help = & $executable --help
    if ($LASTEXITCODE -ne 0 -or -not ($help -match '^Usage: lvault')) {
        throw 'Extracted CLI help check failed'
    }
    Write-Output 'Help check passed: output starts with a lvault usage line'

    $archiveName = [IO.Path]::GetFileName($archive)
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "$digest  $archiveName"
    $manifestPath = Join-Path $output 'SHA256SUMS'
    # UTF-8 without a byte order mark and with a LF line ending on every edition.
    [IO.File]::WriteAllText($manifestPath, "$manifest`n", (New-Object System.Text.UTF8Encoding($false)))

    # Re-read the manifest and verify the archive against it, as a downloader would.
    $lines = @([IO.File]::ReadAllLines($manifestPath) | Where-Object { $_ -ne '' })
    if ($lines.Count -ne 1 -or $lines[0] -notmatch '^([0-9a-f]{64})  (\S+)$') {
        throw 'SHA256SUMS is malformed'
    }
    $listedDigest = $Matches[1]
    $listedName = $Matches[2]
    if ($listedName -cne $archiveName) { throw "SHA256SUMS names '$listedName', expected '$archiveName'" }
    $actual = (Get-FileHash -LiteralPath (Join-Path $output $listedName) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $listedDigest) { throw 'Archive does not match SHA256SUMS' }
    Write-Output 'Checksum check passed: archive matches SHA256SUMS'

    Write-Output $manifest
    Write-Output "Verified dry-run archive: $archive"
} finally {
    Pop-Location
}
