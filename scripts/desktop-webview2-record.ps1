#Requires -Version 5.1
# Tauri downloads the offline WebView2 installer while it bundles and embeds it in
# the EXE and MSI. This checks that the file carries Microsoft's valid signature
# and records its version and digest for the SBOM. It fails if there is no single
# downloaded file, because then the embedded one is unknown.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = 'Stop'
$cache = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'tauri'
$files = @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'MicrosoftEdgeWebView2RuntimeInstaller*.exe')
if ($files.Count -ne 1) { throw "Expected one WebView2 installer in $cache, found $($files.Count)" }
$file = $files[0]

$signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
if ($signature.Status -ne 'Valid') { throw "The WebView2 installer signature is $($signature.Status)" }
$subject = $signature.SignerCertificate.Subject
if ($subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') { throw "The WebView2 installer is signed by $subject" }

$record = [ordered]@{
    name    = $file.Name
    version = $file.VersionInfo.ProductVersion.Trim()
    sha256  = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
$json = $record | ConvertTo-Json
# UTF-8 without a byte order mark on every edition.
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
[IO.File]::WriteAllText($target, "$json`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Signed by $subject"
Write-Output $json
