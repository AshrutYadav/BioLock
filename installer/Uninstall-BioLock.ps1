[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\BioLock"),
    [string]$StartMenuDir = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\BioLock"),
    [string]$UninstallRegistryKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BioLock",
    [string]$RunRegistryKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    [string]$RunValueName = "BioLockAgent",
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA "BioLock"),
    [switch]$NoRegistry,
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

Write-Host "Uninstalling BioLock from '$InstallDir'..."

# Remove Windows sign-in Run entry
if ((-not $NoRegistry) -and (Test-Path $RunRegistryKey)) {
    $existingRun = Get-ItemProperty -Path $RunRegistryKey -Name $RunValueName -ErrorAction SilentlyContinue
    if ($null -ne $existingRun) {
        Remove-ItemProperty -Path $RunRegistryKey -Name $RunValueName -ErrorAction SilentlyContinue
    }
}

# Stop running processes from InstallDir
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

# Remove Start Menu shortcut
$shortcutPath = Join-Path $StartMenuDir "BioLock.lnk"
if (Test-Path $shortcutPath) {
    Remove-Item -Path $shortcutPath -Force
}
if ((Test-Path $StartMenuDir) -and ((Get-ChildItem -Path $StartMenuDir -Force | Measure-Object).Count -eq 0)) {
    Remove-Item -Path $StartMenuDir -Force
}

# Remove Uninstall registry key
if ((-not $NoRegistry) -and (Test-Path $UninstallRegistryKey)) {
    Remove-Item -Path $UninstallRegistryKey -Recurse -Force
}

# Remove installed application files
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}

# Optionally purge user database and logs
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Path $DataDir -Recurse -Force
}

Write-Host "BioLock uninstallation complete."
