@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-BioLock.ps1" -LaunchAfterInstall
if errorlevel 1 (
    echo BioLock installation failed. Review the error above.
    pause
    exit /b 1
)
exit /b 0
