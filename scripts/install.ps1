<#
.SYNOPSIS
    Install GRAI (GateRook AI Development Kit) on Windows.

.DESCRIPTION
    Installs the verified CLI into %LOCALAPPDATA%\grai\bin (added to User PATH).
    Package-aware builds download connector archives and any required JRE in
    the background. Older builds use the full runtime. Use -NoRuntime to skip
    install-time connector downloads and Java setup.

.EXAMPLE
    irm https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.ps1 | iex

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

# >>> release-keys
# The keys GRAI trusts to sign checksums.txt: the same list as
# internal/updater/keys.go and install.sh (TestKeyListsMatch). Each key is its
# ID with its RSA modulus and exponent in base64, because .NET Framework
# cannot import a PEM public key. While the list is empty, releases are
# checked against checksums.txt from the same source only.
$GraiReleaseKeys = @(
)
# <<< release-keys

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
    Assert-ArchiveHash $ArchivePath $ArchiveName $expected
}

function Assert-ArchiveHash([string]$ArchivePath, [string]$ArchiveName, [string]$Expected) {
    $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Expected) {
        throw "SHA-256 mismatch for ${ArchiveName}: got $actual, expected $Expected."
    }
    Write-Host "  [ok] Verified SHA-256 for $ArchiveName"
}

# A running grai.exe can be renamed but not replaced or deleted. Each
# replacement moves it to a name of its own, so a copy still running from an
# earlier update never blocks this one; copies no longer running are removed.
# The names match the updater's (grai.exe.old and grai.exe.old-<12 base32>).
function Remove-GraiOldBinaries([string]$Exe) {
    $dir = Split-Path -Parent $Exe
    $pattern = "^" + [Regex]::Escape((Split-Path -Leaf $Exe)) + "\.old(-[a-z2-7]{12})?$"
    Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -imatch $pattern -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        ForEach-Object {
            try { [IO.File]::Delete($_.FullName) } catch { }
        }
}

function New-GraiOldName([string]$Exe) {
    $alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    $bytes = New-Object byte[] 12
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return "$Exe.old-" + (-join ($bytes | ForEach-Object { $alphabet[$_ % 32] }))
}

function Test-GraiPackages([string]$Exe) {
    # Older releases reject this command. Suppress their usage text even on
    # PowerShell versions that promote native stderr to an error record.
    $ErrorActionPreference = "Continue"
    $PSNativeCommandUseErrorActionPreference = $false
    $capability = & $Exe packages supported 2>$null
    return ($LASTEXITCODE -eq 0 -and $capability -is [string] -and $capability -ceq "packages-v1")
}

function Test-GraiJava([string]$Java) {
    if (-not [IO.File]::Exists($Java)) { return $false }
    # java -version writes to stderr. Capture both streams without PowerShell 5.1
    # treating the version as an error, and bound probes of broken launchers.
    $process = New-Object System.Diagnostics.Process
    try {
        $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo($Java, "-version")
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardError = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $null = $process.Start()
        $stderr = $process.StandardError.ReadToEndAsync()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        if (-not $process.WaitForExit(5000)) {
            $process.Kill()
            return $false
        }
        if ($process.ExitCode -ne 0) { return $false }
        return ($stderr.Result + $stdout.Result) -match 'version "(\d+)' -and [int]$Matches[1] -ge 25
    } catch {
        return $false
    } finally {
        $process.Dispose()
    }
}

function Find-GraiJava([string]$RuntimeDir) {
    # Match the Windows search order in gpp.LocateJava.
    $gateRookJava = Join-Path $HOME ".gaterook\runtimes\java"
    $homes = @($RuntimeDir, (Join-Path $RuntimeDir "jre"), $gateRookJava)
    $homes += Get-ChildItem -LiteralPath $gateRookJava -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
    if ($env:JAVA_HOME) { $homes += $env:JAVA_HOME }
    foreach ($dir in $homes) {
        if (-not $dir) { continue }
        foreach ($suffix in @("bin\java.exe", "Contents\Home\bin\java.exe")) {
            $java = Join-Path $dir $suffix -ErrorAction SilentlyContinue
            if (Test-GraiJava $java) { return $java }
        }
    }
    $command = Get-Command java.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($command -and (Test-GraiJava $command.Source)) { return $command.Source }
}

# The release file of the pinned Azul build below. Installers before the
# .grai-managed-jre marker existed left this runtime unmarked.
$ZuluImplementorVersion = "Zulu25.38+201-CA"
$ZuluJavaVersion = "25.0.5.1"

function Test-ReparsePoint([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return (-not $item) -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

# True when GRAI installed the runtime in $Dir: it carries GRAI's empty marker
# file, or it is the pinned Azul build. Links and junctions are not followed.
function Test-GraiInstalledJava([string]$Dir) {
    if (-not [IO.Directory]::Exists($Dir) -or (Test-ReparsePoint $Dir)) { return $false }
    $marker = Join-Path $Dir ".grai-managed-jre"
    if ([IO.File]::Exists($marker) -and -not (Test-ReparsePoint $marker) -and (Get-Item -LiteralPath $marker -Force).Length -eq 0) {
        return $true
    }
    $release = Join-Path $Dir "release"
    if (-not [IO.File]::Exists($release) -or (Test-ReparsePoint $release)) { return $false }
    $lines = [IO.File]::ReadAllLines($release)
    return ($lines -ccontains 'IMPLEMENTOR="Azul Systems, Inc."') -and
        ($lines -ccontains "IMPLEMENTOR_VERSION=""$ZuluImplementorVersion""") -and
        ($lines -ccontains "JAVA_VERSION=""$ZuluJavaVersion""")
}

function Install-GraiJava([string]$RuntimeDir, [string]$Arch, [string]$TmpDir) {
    $java = Find-GraiJava $RuntimeDir
    if ($java) {
        Write-Host "  [ok] Using Java 25+ at $java"
        return
    }

    # Pin the Azul Zulu Community Availability JRE and its vendor SHA-256 together.
    if ($Arch -eq "arm64") {
        $package = "zulu25.38.201-ca-jre25.0.5.1-win_aarch64"
        $sha256 = "deab7c8838b0d50b82b5cafebcc53e41f55c2efea200c26f508a6c21a3c422d1"
    } else {
        $package = "zulu25.38.201-ca-jre25.0.5.1-win_x64"
        $sha256 = "6c2c84c1541ea2db58bf15387454b21911505ede8d02cfcb7afba2de680ae379"
    }
    $url = if ($env:GRAI_JAVA_BASE_URL) { $env:GRAI_JAVA_BASE_URL.TrimEnd('/') } else { "https://cdn.azul.com/zulu/bin" }
    $zip = Join-Path $TmpDir "$package.zip"
    Write-Host "  -> Java 25+ not found. Downloading $package.zip..."
    Invoke-WebRequest -Uri "$url/$package.zip" -OutFile $zip -UseBasicParsing
    Assert-ArchiveHash $zip "$package.zip" $sha256

    # Stage on the same volume for an atomic directory rename. An earlier
    # runtime that GRAI installed is removed afterwards; one it cannot
    # attribute to itself may be the user's and is kept.
    $id = [Guid]::NewGuid().ToString("N")
    $stage = Join-Path $RuntimeDir ".jre-$id"
    $dest = Join-Path $RuntimeDir "jre"
    $backup = Join-Path $RuntimeDir "jre.backup-$id"
    try {
        Expand-Archive -LiteralPath $zip -DestinationPath $stage
        $source = Join-Path $stage $package
        if (-not (Test-GraiJava (Join-Path $source "bin\java.exe"))) {
            throw "Downloaded Java runtime failed its Java 25+ version check."
        }
        [IO.File]::WriteAllBytes((Join-Path $source ".grai-managed-jre"), [byte[]]@())
        if (Test-Path -LiteralPath $dest) {
            [IO.Directory]::Move($dest, $backup)
        }
        try {
            [IO.Directory]::Move($source, $dest)
        } catch {
            if (Test-Path -LiteralPath $backup) { [IO.Directory]::Move($backup, $dest) }
            throw
        }
        if (Test-Path -LiteralPath $backup) {
            if (Test-GraiInstalledJava $backup) {
                # .NET removes links and junctions inside without following them.
                [IO.Directory]::Delete($backup, $true)
                Write-Host "  -> Removed the earlier Java runtime that GRAI had installed"
            } else {
                Write-Host "  -> GRAI cannot tell whether it installed the Java runtime kept at $backup. Delete it when you no longer need it."
            }
        }
        Write-Host "  [ok] Installed private Java 25 runtime: $dest"
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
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

$previousGraiHome = $env:GRAI_HOME
try {
    $env:GRAI_HOME = $GraiHome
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

    $packageCli = Test-GraiPackages $ExtractedExe
    if (-not $NoRuntime -and -not $packageCli) {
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

        $DstRuntime = (New-Item -ItemType Directory -Path (Join-Path $GraiHome "runtime") -Force).FullName
        Install-GraiJava $DstRuntime $Arch $TmpDir
    }

    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    $TargetExe = Join-Path $BinDir "grai.exe"
    Remove-GraiOldBinaries $TargetExe
    $OldExe = $null
    if (Test-Path -LiteralPath $TargetExe) {
        $OldExe = New-GraiOldName $TargetExe
        try {
            # File.Move never replaces an existing file.
            [IO.File]::Move($TargetExe, $OldExe)
        } catch {
            throw "Failed to replace running $TargetExe. Run 'grai stop' and re-run this installer."
        }
    }
    try {
        Copy-Item -LiteralPath $ExtractedExe -Destination $TargetExe
    } catch {
        if ($OldExe) {
            Remove-Item -LiteralPath $TargetExe -Force -ErrorAction SilentlyContinue
            [IO.File]::Move($OldExe, $TargetExe)
        }
        throw
    }
    if ($OldExe) {
        # Still running: the next update or install removes it.
        try { [IO.File]::Delete($OldExe) } catch { }
    }
    Write-Host "  [ok] Installed binary: $TargetExe"

    if ($packageCli -and $NoRuntime) {
        & $TargetExe packages configure --base-url $BaseUrl
        if ($LASTEXITCODE -ne 0) { throw "Failed to configure the connector package source." }
    } elseif ($packageCli) {
        try {
            & $TargetExe packages prefetch --background --base-url $BaseUrl
            if ($LASTEXITCODE -ne 0) { throw "Background download did not start." }
        } catch {
            Write-Warning "Could not start the background download. Retry with grai packages prefetch."
        }
    } elseif (-not $NoRuntime) {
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

    Write-Host ""
    Write-Host "Next steps - connect your AI client(s):"
    Write-Host "  grai clients connect codex            # Codex plugin marketplace (or add --mode toml)"
    Write-Host "  grai clients connect claude-desktop   # Builds & opens grai.mcpb (or add --config-json)"
    Write-Host "  grai clients connect claude-code      # Claude Code local plugin marketplace"
    Write-Host "  grai clients connect cursor           # Merges into ~/.cursor/mcp.json"
    Write-Host "  grai doctor                           # Check this installation"
} finally {
    $env:GRAI_HOME = $previousGraiHome
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
