#Requires -Version 5.1
# Installs one LorexisVault installer, starts the application, uninstalls it and
# checks what remains. For disposable machines such as hosted CI runners.
#
#   scripts/desktop-verify-windows.ps1 -Installer <setup.exe or .msi> -ExpectedVersion <version>
#
# With -EndToEnd it also drives the installed application through its interface,
# which needs Node.js and `npm ci` in apps/desktop.
#
# It stops before changing anything if it finds a trace of LorexisVault, and it
# deletes only files it created. Runs under Windows PowerShell 5.1 and PowerShell 7.
# Keep this file ASCII: 5.1 reads files without a byte order mark as ANSI.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$ExpectedVersion,
    [switch]$EndToEnd,
    # Needed outside CI, because the script really installs and uninstalls.
    [switch]$AllowOutsideCI
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$product = 'LorexisVault'
$publisher = 'LorexisVault contributors'
$identifier = 'io.github.web4everyone32.lorexisvault'
$binary = 'lorexis-vault.exe'
$processName = 'lorexis-vault'

if ($env:CI -ne 'true' -and -not $AllowOutsideCI) {
    throw 'This script installs software. Run it in CI, or pass -AllowOutsideCI on a disposable machine.'
}

$root = Split-Path -Parent $PSScriptRoot
$installerPath = (Resolve-Path -LiteralPath $Installer).ProviderPath
$kind = [IO.Path]::GetExtension($installerPath).ToLowerInvariant()
if ($kind -ne '.exe' -and $kind -ne '.msi') { throw "Not an EXE or MSI: $installerPath" }

$uninstallRoots = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
function Get-Registration {
    foreach ($root in $uninstallRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            if ($key.GetValue('DisplayName') -eq $product) { $key }
        }
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAILED: $Message" }
    Write-Output "ok: $Message"
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds 500
    } while ($clock.Elapsed.TotalSeconds -lt $Seconds)
    return $false
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace LorexisVerify {
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }
    public static class Window {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetClassName(IntPtr window, StringBuilder name, int length);
        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr window, out Rect rect);
    }
}
'@

$programs = [Environment]::GetFolderPath('Programs')
$commonPrograms = [Environment]::GetFolderPath('CommonPrograms')
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
$commonDesktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
$settingsDir = Join-Path ([Environment]::GetFolderPath('ApplicationData')) $identifier
$cacheDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $identifier
$shortcuts = @(
    (Join-Path $programs "$product.lnk")
    (Join-Path $programs "$product\$product.lnk")
    (Join-Path $commonPrograms "$product.lnk")
    (Join-Path $commonPrograms "$product\$product.lnk")
    (Join-Path $desktop "$product.lnk")
    (Join-Path $commonDesktop "$product.lnk")
)
$traces = @(
    (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $product)
    (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $product)
    "HKCU:\Software\$publisher"
    "HKLM:\Software\$publisher"
    $settingsDir
    $cacheDir
) + $shortcuts

# Refuse to touch a machine that has, or had, LorexisVault.
$found = @($traces | Where-Object { Test-Path -LiteralPath $_ })
$found += @(Get-Registration | ForEach-Object { $_.Name })
$found += @(Get-Process -Name $processName -ErrorAction SilentlyContinue | ForEach-Object { "process $($_.Id)" })
if ($found.Count -gt 0) {
    throw "LorexisVault is or was installed here. Nothing was changed. Found: $($found -join '; ')"
}

$id = [Guid]::NewGuid().ToString('N')
# Not under TEMP, whose path can hold short 8.3 names that never compare equal.
# The space checks that both installers accept one.
$work = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) "lorexis-verify-$id"
$installDir = Join-Path $work 'install folder'
$log = Join-Path $work 'msi.log'
[IO.Directory]::CreateDirectory($work) | Out-Null

# Synthetic files that stand for a vault and for saved settings. The uninstaller
# must leave both alone.
$vault = Join-Path ([Environment]::GetFolderPath('MyDocuments')) "lorexis-verify-$id.lvault"
$marker = Join-Path $settingsDir "lorexis-verify-$id.txt"
$vaultText = "synthetic vault stand-in $id"
$app = $null
$installed = $false

function Invoke-Msi([string]$Arguments) {
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $Arguments -Wait -PassThru
    # 3010 means success with a restart pending.
    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 60 | Write-Output }
        throw "msiexec $Arguments failed with exit code $($process.ExitCode)"
    }
}

function Invoke-Uninstall {
    if ($kind -eq '.msi') {
        Invoke-Msi "/x `"$installerPath`" /qn /norestart /l*v `"$log`""
    } else {
        # The uninstaller copies itself to a temporary folder and returns at once,
        # so the caller waits for the files to go.
        $process = Start-Process -FilePath (Join-Path $installDir 'uninstall.exe') -ArgumentList '/S' -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "uninstall.exe failed with exit code $($process.ExitCode)" }
    }
}

try {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($vault)) | Out-Null
    [IO.File]::WriteAllText($vault, $vaultText)

    $signature = Get-AuthenticodeSignature -LiteralPath $installerPath
    Write-Output "Installer signature: $($signature.Status)"

    Write-Output "Installing $([IO.Path]::GetFileName($installerPath)) into $installDir"
    $installed = $true
    if ($kind -eq '.msi') {
        Invoke-Msi "/i `"$installerPath`" /qn /norestart INSTALLDIR=`"$installDir`" /l*v `"$log`""
    } else {
        # NSIS needs /D last and without quotes, even when the path has spaces.
        $process = Start-Process -FilePath $installerPath -ArgumentList "/S /D=$installDir" -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "The installer failed with exit code $($process.ExitCode)" }
    }

    $executable = Join-Path $installDir $binary
    Assert-True (Test-Path -LiteralPath $executable) 'the application file is installed'
    $notices = [IO.File]::ReadAllText((Join-Path $root 'apps\desktop\src\generated\third-party-notices.txt'))
    $installedNotices = Join-Path $installDir 'third-party-notices.txt'
    Assert-True ((Test-Path -LiteralPath $installedNotices) -and [IO.File]::ReadAllText($installedNotices) -ceq $notices) `
        'the third-party notices are installed'
    $fileVersion = (Get-Item -LiteralPath $executable).VersionInfo.ProductVersion
    Assert-True ($fileVersion -eq $ExpectedVersion) "the application reports version $ExpectedVersion (found '$fileVersion')"

    # Runners have the Visual C++ runtime, which would hide a missing dependency.
    $bytes = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($executable))
    Assert-True ($bytes -notmatch '(?i)(vcruntime|msvcp)\d+[_\d]*\.dll') 'the application does not import the Visual C++ runtime DLLs'

    $registration = @(Get-Registration)
    Assert-True ($registration.Count -eq 1) 'there is exactly one uninstall registration'
    $entry = $registration[0]
    Assert-True ($entry.GetValue('Publisher') -eq $publisher) "the publisher is '$publisher'"
    $displayVersion = $entry.GetValue('DisplayVersion')
    if ($kind -eq '.msi') {
        Assert-True ($entry.Name -like 'HKEY_LOCAL_MACHINE*') 'the MSI registers for all users'
        # desktop-version.mjs checks that this value matches the application version.
        $config = Get-Content -Raw -LiteralPath (Join-Path $root 'apps\desktop\src-tauri\tauri.conf.json') | ConvertFrom-Json
        $msiVersion = $config.bundle.windows.wix.version
        Assert-True ($msiVersion -match '^\d+\.\d+\.\d+\.\d+$') "the MSI version '$msiVersion' has four fields"
        Assert-True ($displayVersion -ceq $msiVersion) "the registered version is $msiVersion (found '$displayVersion')"
        $startMenu = Join-Path $commonPrograms "$product\$product.lnk"
    } else {
        Assert-True ($entry.Name -like 'HKEY_CURRENT_USER*') 'the EXE registers for the current user only'
        Assert-True ($displayVersion -eq $ExpectedVersion) "the registered version is $ExpectedVersion"
        Assert-True (Test-Path -LiteralPath (Join-Path $installDir 'uninstall.exe')) 'the uninstaller is installed'
        $startMenu = Join-Path $programs "$product.lnk"
    }
    Assert-True (Test-Path -LiteralPath $startMenu) 'the start menu entry exists'
    $target = (New-Object -ComObject WScript.Shell).CreateShortcut($startMenu).TargetPath
    if ($kind -eq '.exe') {
        Assert-True ($target -eq $executable) 'the start menu entry opens the installed application'
    }

    if ($EndToEnd) {
        # Before the settings stand-in exists: the test refuses a machine with
        # settings, and removes the ones it made.
        & node (Join-Path $root 'apps\desktop\e2e\run.mjs') $executable
        Assert-True ($LASTEXITCODE -eq 0) 'the installed application passes the end-to-end test'
        Assert-True (-not (Test-Path -LiteralPath $settingsDir)) 'the end-to-end test removed its settings'
        if ($env:GITHUB_ACTIONS -eq 'true') {
            # The test opened a debugging port through this policy on the runner.
            Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments' -Name $binary
        }
    }
    [IO.Directory]::CreateDirectory($settingsDir) | Out-Null
    [IO.File]::WriteAllText($marker, $vaultText)

    # Not from the installation folder: a WebView2 process that ends late would hold it.
    $app = Start-Process -FilePath $executable -WorkingDirectory $env:SystemRoot -PassThru
    $null = $app.Handle # without this, Windows PowerShell loses the exit code
    $hasWindow = Wait-Until { $app.Refresh(); $app.HasExited -or $app.MainWindowHandle -ne [IntPtr]::Zero } 60
    Assert-True ($hasWindow -and -not $app.HasExited) 'the application opens a window'
    Assert-True ($app.MainWindowTitle -eq $product) "the window title is '$product'"
    # A failed start shows a small message box with the same title. The main window
    # is at least 720 by 520 before display scaling, and a dialog has class #32770.
    $class = New-Object System.Text.StringBuilder 64
    [LorexisVerify.Window]::GetClassName($app.MainWindowHandle, $class, 64) | Out-Null
    $rect = New-Object LorexisVerify.Rect
    [LorexisVerify.Window]::GetWindowRect($app.MainWindowHandle, [ref]$rect) | Out-Null
    $size = "$($rect.Right - $rect.Left)x$($rect.Bottom - $rect.Top)"
    Assert-True ($class.ToString() -ne '#32770') "the window is not a message box (class '$class', $size)"
    Assert-True (($rect.Right - $rect.Left) -ge 720 -and ($rect.Bottom - $rect.Top) -ge 520) 'the window has the size of the main window'
    Start-Sleep -Seconds 8
    $app.Refresh()
    Assert-True (-not $app.HasExited -and $app.MainWindowHandle -ne [IntPtr]::Zero) 'the window is still open after 8 seconds'
    Assert-True ($app.Responding) 'the window responds'
    $app.CloseMainWindow() | Out-Null
    Assert-True ($app.WaitForExit(20000)) 'the application exits when its window closes'
    Assert-True ($app.ExitCode -eq 0) "the exit code is 0 (found '$($app.ExitCode)')"
    $app = $null

    Write-Output 'Uninstalling'
    Invoke-Uninstall
    $gone = Wait-Until { -not (Test-Path -LiteralPath $installDir) -and @(Get-Registration).Count -eq 0 } 60
    $installed = -not $gone
    Assert-True $gone 'the installation folder and the uninstall registration are gone'
    $leftShortcuts = @($shortcuts | Where-Object { Test-Path -LiteralPath $_ })
    Assert-True ($leftShortcuts.Count -eq 0) "no shortcut remains $($leftShortcuts -join '; ')"
    Assert-True ([IO.File]::ReadAllText($vault) -ceq $vaultText) 'the file in Documents is unchanged'
    Assert-True ([IO.File]::ReadAllText($marker) -ceq $vaultText) 'the file in the settings folder is unchanged'

    foreach ($path in @("HKCU:\Software\$publisher", "HKLM:\Software\$publisher", $settingsDir, $cacheDir)) {
        if (Test-Path -LiteralPath $path) { Write-Output "note: left after uninstalling: $path" }
    }
    Write-Output "PASSED: $([IO.Path]::GetFileName($installerPath))"
} finally {
    if ($null -ne $app -and -not $app.HasExited) { Stop-Process -Id $app.Id -Force }
    if ($installed) {
        # Only reached after a failure. This script started the installation.
        try { Invoke-Uninstall } catch { Write-Warning "Cleanup: $($_.Exception.Message)" }
    }
    foreach ($file in @($vault, $marker, $log)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    # Not recursive: a folder that holds anything else stays.
    foreach ($folder in @($settingsDir, $work)) {
        if ((Test-Path -LiteralPath $folder) -and @(Get-ChildItem -LiteralPath $folder -Force).Count -eq 0) {
            Remove-Item -LiteralPath $folder
        }
    }
}
