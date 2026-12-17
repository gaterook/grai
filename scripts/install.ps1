<#
.SYNOPSIS
    Install GRAI (GateRook AI Development Kit) on Windows.

.DESCRIPTION
    Downloads the GRAI Windows binary zip and portable JVM connector runtime zip
    from GitHub Releases, verifies SHA-256 checksums against checksums.txt,
    installs grai.exe into %LOCALAPPDATA%\grai\bin (added to User PATH) and
    runtime JARs into %USERPROFILE%\.grai\runtime\.

.EXAMPLE
    irm https://raw.githubusercontent.com/gaterook/grai/v0.6.0/scripts/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -Version v0.6.0
#>
[CmdletBinding()]
param(
    [string]$Version = $env:GRAI_VERSION,
    [string]$Repo = $(if ($env:GRAI_REPO) { $env:GRAI_REPO } else { "gaterook/grai" }),
    [string]$BinDir = $env:GRAI_BIN_DIR,
    [string]$GraiHome = $env:GRAI_HOME,
    [string]$BaseUrl = $env:GRAI_BASE_URL,
    [switch]$NoRuntime,
    [switch]$NoPathUpdate
)

$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ manages TLS automatically
}

if (-not $BinDir) {
    if ($env:LOCALAPPDATA) {
        $BinDir = Join-Path $env:LOCALAPPDATA "grai\bin"
    } else {
        $BinDir = Join-Path $HOME ".local\bin"
    }
}

if (-not $GraiHome) {
    $GraiHome = Join-Path $HOME ".grai"
}

if ($env:GRAI_SKIP_RUNTIME -eq "1") {
    $NoRuntime = $true
}

function Get-WindowsArch {
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($arch) {
            "x64"   { return "amd64" }
            "amd64" { return "amd64" }
            "arm64" { return "arm64" }
        }
    } catch {
        # Fallback for older .NET runtimes
    }
    switch (($env:PROCESSOR_ARCHITECTURE + "").ToLowerInvariant()) {
        "amd64" { return "amd64" }
        "arm64" { return "arm64" }
        default { throw "Unsupported Windows architecture: $env:PROCESSOR_ARCHITECTURE (supported: amd64, arm64)." }
    }
}

function Resolve-LatestVersion([string]$RepoSlug) {
    $headers = @{ "User-Agent" = "grai-installer" }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers $headers
    if (-not $release -or -not $release.tag_name) {
        throw "Could not resolve latest release tag for $RepoSlug. Pass -Version v0.6.0 explicitly."
    }
    return [string]$release.tag_name
}

function Assert-Checksum([string]$ChecksumsPath, [string]$ArchivePath, [string]$ArchiveName) {
    $expected = $null
    foreach ($line in Get-Content -Path $ChecksumsPath) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Length -lt 2) { continue }
        $file = $parts[1].TrimStart('*')
        if ($file -eq $ArchiveName) {
            $expected = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $expected) {
        throw "Missing SHA-256 entry for $ArchiveName in checksums.txt."
    }
    $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${ArchiveName}: got $actual, expected $expected."
    }
    Write-Host "  [ok] Verified SHA-256 for $ArchiveName"
}

$Arch = Get-WindowsArch
if (-not $Version) {
    $Version = Resolve-LatestVersion -RepoSlug $Repo
}
$Ver = $Version.TrimStart("v", "V")
$Tag = "v$Ver"
if (-not $BaseUrl) {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$BinArchive = "grai-$Ver-windows-$Arch.zip"
$RuntimeArchive = "grai-runtime-$Ver.zip"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("grai-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    Write-Host "==> Installing GRAI $Tag (windows/$Arch) from $Repo"

    $ChecksumsFile = Join-Path $TmpDir "checksums.txt"
    Write-Host "  -> Downloading checksums.txt..."
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsFile -UseBasicParsing

    $BinZipPath = Join-Path $TmpDir $BinArchive
    Write-Host "  -> Downloading $BinArchive..."
    Invoke-WebRequest -Uri "$BaseUrl/$BinArchive" -OutFile $BinZipPath -UseBasicParsing
    Assert-Checksum -ChecksumsPath $ChecksumsFile -ArchivePath $BinZipPath -ArchiveName $BinArchive

    $BinExtract = Join-Path $TmpDir "bin"
    Expand-Archive -Path $BinZipPath -DestinationPath $BinExtract -Force
    $ExtractedExe = Join-Path $BinExtract "grai.exe"
    if (-not (Test-Path $ExtractedExe)) {
        throw "Archive $BinArchive did not contain expected grai.exe."
    }

    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    $TargetExe = Join-Path $BinDir "grai.exe"
    $OldExe = "$TargetExe.old"
    if (Test-Path $OldExe) {
        Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $TargetExe) {
        try {
            Move-Item -Path $TargetExe -Destination $OldExe -Force
        } catch {
            throw "Failed to replace running $TargetExe. Run 'grai stop' and re-run this installer."
        }
    }
    Copy-Item -Path $ExtractedExe -Destination $TargetExe -Force
    Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    Write-Host "  [ok] Installed binary: $TargetExe"

    if (-not $NoRuntime) {
        $RuntimeZipPath = Join-Path $TmpDir $RuntimeArchive
        Write-Host "  -> Downloading $RuntimeArchive..."
        Invoke-WebRequest -Uri "$BaseUrl/$RuntimeArchive" -OutFile $RuntimeZipPath -UseBasicParsing
        Assert-Checksum -ChecksumsPath $ChecksumsFile -ArchivePath $RuntimeZipPath -ArchiveName $RuntimeArchive

        $RtExtract = Join-Path $TmpDir "rt"
        Expand-Archive -Path $RuntimeZipPath -DestinationPath $RtExtract -Force
        $SrcHostJar = Join-Path $RtExtract "runtime\plugin-host.jar"
        if (-not (Test-Path $SrcHostJar)) {
            throw "Runtime archive missing runtime\plugin-host.jar."
        }

        $DstRuntime = Join-Path $GraiHome "runtime"
        $DstModules = Join-Path $DstRuntime "modules"
        New-Item -ItemType Directory -Path $DstModules -Force | Out-Null

        Copy-Item -Path $SrcHostJar -Destination (Join-Path $DstRuntime "plugin-host.jar") -Force
        Get-ChildItem -Path $DstModules -Filter "*.jar" -ErrorAction SilentlyContinue | Remove-Item -Force

        $SrcModules = Join-Path $RtExtract "runtime\modules"
        $ModCount = 0
        if (Test-Path $SrcModules) {
            foreach ($jar in Get-ChildItem -Path $SrcModules -Filter "*.jar") {
                Copy-Item -Path $jar.FullName -Destination (Join-Path $DstModules $jar.Name) -Force
                $ModCount++
            }
        }
        Write-Host "  [ok] Installed JVM connector runtime: $DstRuntime (plugin-host.jar + $ModCount modules)"
    }

    if (-not $NoPathUpdate) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) {
            $entries = $userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne "" }
        }
        $alreadyPresent = $entries | Where-Object { $_.TrimEnd('\') -ieq $BinDir.TrimEnd('\') }
        if (-not $alreadyPresent) {
            $newUserPath = if ($userPath) { "$userPath;$BinDir" } else { $BinDir }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "  [ok] Added $BinDir to User PATH"
        }
        if (($env:Path -split ';') -notcontains $BinDir) {
            $env:Path = "$BinDir;$env:Path"
        }
    }

    Write-Host ""
    & $TargetExe version

    if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
        Write-Host ""
        Write-Host "NOTE: Java 25+ was not detected on PATH. Native Go / MCP features work immediately;"
        Write-Host "      install Java 25 (e.g. Amazon Corretto 25 or Temurin 25) to run JVM connectors."
    }

    Write-Host ""
    Write-Host "Next steps - connect your AI client(s):"
    Write-Host "  grai clients connect codex            # Codex plugin marketplace (or add --mode toml)"
    Write-Host "  grai clients connect claude-desktop   # Builds & opens grai.mcpb (or add --config-json)"
    Write-Host "  grai clients connect claude-code      # Claude Code local plugin marketplace"
    Write-Host "  grai clients connect cursor           # Merges into ~/.cursor/mcp.json"
    Write-Host "  grai doctor                           # Verify vault, permissions, Java 25+, and runtime JARs"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
