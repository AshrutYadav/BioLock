[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Version = "1.0.0",
    [string]$RuntimeIdentifier = "win-x64",
    [switch]$SelfContained,
    [switch]$SkipTests,
    [switch]$NoRestore,
    [switch]$DisableBuildServers
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$solutionPath = Join-Path $repoRoot "BioLock.sln"
$desktopProj = Join-Path $repoRoot "src\windows\BioLock.Desktop\BioLock.Desktop.csproj"
$agentProj = Join-Path $repoRoot "src\windows\BioLock.Agent\BioLock.Agent.csproj"

$releaseRoot = Join-Path $repoRoot "artifacts\release\BioLock-$Version-$RuntimeIdentifier"
$stagedAppDir = Join-Path $releaseRoot "app"
$zipPath = Join-Path $repoRoot "artifacts\release\BioLock-$Version-$RuntimeIdentifier-portable.zip"
$innoOutputDir = Join-Path $repoRoot "artifacts\release"

if (Test-Path $releaseRoot) {
    Remove-Item -Path $releaseRoot -Recurse -Force
}
if (Test-Path $zipPath) {
    Remove-Item -Path $zipPath -Force
}
New-Item -ItemType Directory -Path $stagedAppDir -Force | Out-Null

$commonFlags = @("-c", $Configuration, "-m:1")
if ($NoRestore) { $commonFlags += "--no-restore" }
if ($DisableBuildServers) { $commonFlags += "--disable-build-servers" }

Write-Host "Building BioLock.sln ($Configuration)..."
& dotnet build $solutionPath @commonFlags
if ($LASTEXITCODE -ne 0) {
    throw "dotnet build failed with exit code $LASTEXITCODE."
}

if (-not $SkipTests) {
    Write-Host "Running solution test suite ($Configuration)..."
    $testFlags = @("-c", $Configuration, "--no-build", "-m:1")
    if ($DisableBuildServers) { $testFlags += "--disable-build-servers" }
    & dotnet test $solutionPath @testFlags
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet test failed with exit code $LASTEXITCODE."
    }
}

$publishAgentTemp = Join-Path $releaseRoot "_tmp_agent"
$publishDesktopTemp = Join-Path $releaseRoot "_tmp_desktop"

$publishArgs = @("-c", $Configuration, "-m:1", "-p:DebugType=None", "-p:DebugSymbols=false")
if ($NoRestore) { $publishArgs += "--no-restore" }
if ($DisableBuildServers) { $publishArgs += "--disable-build-servers" }
if ($SelfContained) {
    $publishArgs += @("-r", $RuntimeIdentifier, "--self-contained", "true", "-p:PublishReadyToRun=true")
}

Write-Host "Publishing BioLock.Agent..."
& dotnet publish $agentProj @publishArgs -o $publishAgentTemp
if ($LASTEXITCODE -ne 0) {
    throw "Publishing BioLock.Agent failed with exit code $LASTEXITCODE."
}

Write-Host "Publishing BioLock.Desktop..."
& dotnet publish $desktopProj @publishArgs -o $publishDesktopTemp
if ($LASTEXITCODE -ne 0) {
    throw "Publishing BioLock.Desktop failed with exit code $LASTEXITCODE."
}

# Merge both published outputs into one sibling directory so BioLock.Desktop and BioLock.Agent discover each other cleanly
Copy-Item -Path (Join-Path $publishAgentTemp "*") -Destination $stagedAppDir -Recurse -Force
Copy-Item -Path (Join-Path $publishDesktopTemp "*") -Destination $stagedAppDir -Recurse -Force
Remove-Item -Path $publishAgentTemp, $publishDesktopTemp -Recurse -Force

# Stage per-user installer assets & documentation
Copy-Item -Path (Join-Path $PSScriptRoot "Install-BioLock.ps1") -Destination $releaseRoot -Force
Copy-Item -Path (Join-Path $PSScriptRoot "Uninstall-BioLock.ps1") -Destination $releaseRoot -Force
Copy-Item -Path (Join-Path $PSScriptRoot "Install.cmd") -Destination $releaseRoot -Force
foreach ($doc in @("LICENSE", "README.md", "CHANGELOG.md")) {
    $docPath = Join-Path $repoRoot $doc
    if (Test-Path $docPath) {
        Copy-Item -Path $docPath -Destination $releaseRoot -Force
    }
}

# Emit SHA-256 checksum manifest
$checksumLines = Get-ChildItem -Path $stagedAppDir -Recurse -File |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $rel = $_.FullName.Substring($releaseRoot.Length).TrimStart('\')
        "$hash  $rel"
    }
Set-Content -Path (Join-Path $releaseRoot "SHA256SUMS.txt") -Value $checksumLines -Encoding UTF8

# Create portable zip archive without Write-Progress console buffer dependency
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $releaseRoot,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false)
Write-Host "Created portable release archive: $zipPath"

# Build Inno Setup installer automatically if ISCC.exe is installed
$iscc = Get-Command "iscc" -ErrorAction SilentlyContinue
if ($null -ne $iscc) {
    $issPath = Join-Path $PSScriptRoot "BioLock.iss"
    Write-Host "Compiling Inno Setup installer using $($iscc.Source)..."
    & $iscc.Source "/DMyAppVersion=$Version" "/DStagedAppDir=$stagedAppDir" "/DOutputDir=$innoOutputDir" $issPath
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compiler failed with exit code $LASTEXITCODE."
    }
} else {
    Write-Host "Inno Setup (iscc) not found on PATH; skipping Setup EXE compilation. Scripted per-user installer and portable ZIP are ready."
}

Write-Host "Release staging complete: $releaseRoot"
