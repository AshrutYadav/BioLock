[CmdletBinding()]
param(
    [string]$SourceAppDir = (Join-Path $PSScriptRoot "app"),
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\BioLock"),
    [string]$StartMenuDir = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\BioLock"),
    [string]$UninstallRegistryKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BioLock",
    [string]$RunRegistryKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    [string]$RunValueName = "BioLockAgent",
    [string]$Version = "1.0.0",
    [switch]$NoStartupRegistration,
    [switch]$NoUninstallRegistry,
    [switch]$NoShortcut,
    [switch]$LaunchAfterInstall
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $SourceAppDir)) {
    throw "Staged application directory not found: $SourceAppDir"
}

$resolvedSource = (Resolve-Path $SourceAppDir).Path
$desktopSource = Join-Path $resolvedSource "BioLock.Desktop.exe"
$agentSource = Join-Path $resolvedSource "BioLock.Agent.exe"

if (-not (Test-Path $desktopSource)) {
    throw "BioLock.Desktop.exe not found in staged directory: $resolvedSource"
}
if (-not (Test-Path $agentSource)) {
    throw "BioLock.Agent.exe not found in staged directory: $resolvedSource"
}

Write-Host "Installing BioLock v$Version to '$InstallDir'..."

# Stop existing instances running from InstallDir before overwriting binaries
if (Test-Path $InstallDir) {
    $resolvedInstallPrefix = ([System.IO.Path]::GetFullPath($InstallDir)).TrimEnd('\') + '\'
    foreach ($procName in @("BioLock.Desktop", "BioLock.Agent")) {
        Get-Process -Name $procName -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                if ($_.Path -and $_.Path.StartsWith($resolvedInstallPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
                }
            } catch {
                # Ignore processes whose path cannot be queried
            }
        }
    }
    Start-Sleep -Milliseconds 300
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $resolvedSource "*") -Destination $InstallDir -Recurse -Force

$uninstallScriptSource = Join-Path $PSScriptRoot "Uninstall-BioLock.ps1"
if (Test-Path $uninstallScriptSource) {
    Copy-Item -Path $uninstallScriptSource -Destination (Join-Path $InstallDir "Uninstall-BioLock.ps1") -Force
}

$installedDesktopExe = Join-Path $InstallDir "BioLock.Desktop.exe"
$installedAgentExe = Join-Path $InstallDir "BioLock.Agent.exe"
$installedUninstaller = Join-Path $InstallDir "Uninstall-BioLock.ps1"

# Create Start Menu shortcut
if (-not $NoShortcut) {
    New-Item -ItemType Directory -Path $StartMenuDir -Force | Out-Null
    $shortcutPath = Join-Path $StartMenuDir "BioLock.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $installedDesktopExe
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.Description = "BioLock Application Locker"
    $shortcut.IconLocation = "$installedDesktopExe,0"
    $shortcut.Save()
}

# Register per-user Apps & Features entry
if (-not $NoUninstallRegistry) {
    $uninstallParent = Split-Path $UninstallRegistryKey -Parent
    if (-not (Test-Path $uninstallParent)) {
        New-Item -Path $uninstallParent -Force | Out-Null
    }
    New-Item -Path $UninstallRegistryKey -Force | Out-Null
    Set-ItemProperty -Path $UninstallRegistryKey -Name "DisplayName" -Value "BioLock"
    Set-ItemProperty -Path $UninstallRegistryKey -Name "DisplayVersion" -Value $Version
    Set-ItemProperty -Path $UninstallRegistryKey -Name "Publisher" -Value "BioLock Contributors"
    Set-ItemProperty -Path $UninstallRegistryKey -Name "InstallLocation" -Value $InstallDir
    Set-ItemProperty -Path $UninstallRegistryKey -Name "DisplayIcon" -Value "$installedDesktopExe,0"
    Set-ItemProperty -Path $UninstallRegistryKey -Name "UninstallString" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$installedUninstaller`""
    Set-ItemProperty -Path $UninstallRegistryKey -Name "NoModify" -Value 1 -Type DWord
    Set-ItemProperty -Path $UninstallRegistryKey -Name "NoRepair" -Value 1 -Type DWord
}

# Register BioLock.Agent at Windows sign-in unless suppressed
if (-not $NoStartupRegistration) {
    $runParent = Split-Path $RunRegistryKey -Parent
    if (-not (Test-Path $runParent)) {
        New-Item -Path $runParent -Force | Out-Null
    }
    if (-not (Test-Path $RunRegistryKey)) {
        New-Item -Path $RunRegistryKey -Force | Out-Null
    }
    Set-ItemProperty -Path $RunRegistryKey -Name $RunValueName -Value "`"$installedAgentExe`""
}

if ($LaunchAfterInstall) {
    Start-Process -FilePath $installedAgentExe -WorkingDirectory $InstallDir
    Start-Process -FilePath $installedDesktopExe -WorkingDirectory $InstallDir
}

Write-Host "BioLock v$Version installation complete."
