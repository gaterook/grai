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
    .\install.ps1 -Version v0.7.7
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
# cannot import a PEM public key.
$GraiReleaseKeys = @(
    @{ Id = "grai-2026"; Modulus = "nxxgZzAR6vfpXAsjZOt9aOARlFZufQI+9bHE23B35c2+ZtmdI4p05pu/QWwpzhGGz95ufCJLXCxxUwZOTS/Q1r2FnCPJTb+QAiVX6LF1oxylijF+8yLxpHMmoPno//gXW+MOLMzxPnXTD5CVkuOBh6q1ejQx9kUBnZwRyFV8eKDnV0q6DLOpfytF7HXzuGEtlVrzeEehYPCLHiHW1yL2jVDMI71dj+p92wY/84xyxI16zNBVjjjp4knJtVAvmfzQ/hJR2HL5Ws09JG4syzMuGhuNkAOl15F3V6M4YcM0dfqyy2NKIh2vAqasKNwLrwxFStpV2JseJKtdtOjA3r+zdyYKqbtnjJHhCr1qhy+4Wwwe2VxH/i5OHvK51gc/Ix5lOufV8k3ozmeGiZtU6dCXu1x5hrzXN4b8gon7iy0PnXvQhoAA3m6NAgx8uJsvgD6Po5o2fQuhi8eSPBhZjh8ZI56nm6lAQqFvwfI4kdl9g5NskOlalAp2/KaS9jPn+lSpOAWEL2MMWW3Gu3UjJ9/EWOjjwpDxKA9wFIMpomUsnKXrTLTZ/liorLqb0aK6d5COKQ1aUeHy39J8IQbw4VAHl6dgo+8HToUAQA1hEdR2FU8nCknDFCd+I/hBTaANKmlZ+SweFUcBMPhduAf2dsA//5sJYnUB4uCQvstl4XTXWIU="; Exponent = "AQAB" }
)
# <<< release-keys

# The file on GRAI's site that names the newest release, and the release this
# installer came with. The site may not name an older one.
$GraiSiteManifest = "https://grai.gaterook.com/update/manifest.json"
$GraiLeastVersion = "0.7.7"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ manages TLS automatically
}
Add-Type -AssemblyName System.Net.Http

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

function Test-GraiLoopbackHost([Uri]$Uri) {
    return @("127.0.0.1", "localhost", "[::1]") -contains $Uri.Host
}

# A URL GRAI downloads from uses https, or http to 127.0.0.1, localhost or
# [::1], and carries no user name, password or fragment.
function Assert-GraiUrl([string]$Name, [string]$Value) {
    $rule = "$Name must use https:// (plain http is allowed only for 127.0.0.1, localhost or [::1])."
    $uri = $null
    if (-not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri)) { throw $rule }
    if ($uri.Scheme -ne "https" -and $uri.Scheme -ne "http") { throw $rule }
    if ($Value -match '\s' -or $Value.Contains("#")) { throw "$Name must be a URL without spaces or a #fragment." }
    if ($uri.UserInfo) { throw "$Name must not include a user name or password." }
    if ($uri.Scheme -eq "http" -and -not (Test-GraiLoopbackHost $uri)) { throw $rule }
    return $uri
}

# Every download goes through one HttpClient that follows at most 8
# redirects itself, checks each with Assert-GraiUrl and refuses one from
# https to http. Invoke-WebRequest in Windows PowerShell 5.1 cannot refuse it.
function Invoke-GraiDownload([string]$Url, [string]$OutFile, [int]$Seconds = 1800) {
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds($Seconds)
    $null = $client.DefaultRequestHeaders.UserAgent.TryParseAdd("grai-installer")
    try {
        $uri = Assert-GraiUrl "Download URL" $Url
        for ($hop = 0; ; $hop++) {
            $shown = $uri.GetLeftPart([UriPartial]::Path)
            $response = $client.GetAsync($uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                $status = [int]$response.StatusCode
                if ($status -ge 300 -and $status -lt 400 -and $response.Headers.Location) {
                    if ($hop -ge 8) { throw "Download of $shown stopped after 8 redirects." }
                    $next = $response.Headers.Location
                    if (-not $next.IsAbsoluteUri) { $next = New-Object Uri($uri, $next) }
                    if ($uri.Scheme -eq "https" -and $next.Scheme -ne "https") {
                        throw "Download of ${shown}: refused a redirect to plain http."
                    }
                    $uri = Assert-GraiUrl "A redirect of $shown" $next.AbsoluteUri
                    continue
                }
                if (-not $response.IsSuccessStatusCode) {
                    throw "Download of $shown failed: HTTP $status."
                }
                $source = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $target = [IO.File]::Create($OutFile)
                try { $source.CopyTo($target) } finally { $target.Dispose(); $source.Dispose() }
                return
            } finally {
                $response.Dispose()
            }
        }
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

function Assert-GraiFileSize([string]$Path, [long]$Limit) {
    if ((Get-Item -LiteralPath $Path).Length -gt $Limit) {
        throw "$(Split-Path -Leaf $Path) is larger than $Limit bytes."
    }
}

# Get-GraiSigner returns the ID of the key whose line in checksums.txt.sig
# verifies the exact bytes of checksums.txt, or $null. Lines of other keys
# or algorithms are skipped; a malformed file verifies nothing.
function Get-GraiSigner([string]$ChecksumsPath, [string]$SignaturePath, $Keys) {
    $data = [IO.File]::ReadAllBytes($ChecksumsPath)
    $lines = ([IO.File]::ReadAllText($SignaturePath) -replace "`r`n", "`n").TrimEnd("`n") -split "`n"
    if ($lines[0] -cne "grai-signature v1") { return $null }
    for ($i = 1; $i -lt $lines.Length; $i++) {
        $fields = $lines[$i].Split(" ")
        if ($fields.Length -ne 3 -or $fields[0] -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z' -or -not $fields[1] -or -not $fields[2]) {
            return $null
        }
        if ($fields[1] -cne "rsa-pkcs1v15-sha256") { continue }
        try { $signature = [Convert]::FromBase64String($fields[2]) } catch { continue }
        foreach ($key in $Keys) {
            if ($key.Id -cne $fields[0]) { continue }
            $parameters = New-Object Security.Cryptography.RSAParameters
            $parameters.Modulus = [Convert]::FromBase64String($key.Modulus)
            $parameters.Exponent = [Convert]::FromBase64String($key.Exponent)
            $rsa = New-Object Security.Cryptography.RSACng
            try {
                $rsa.ImportParameters($parameters)
                if ($rsa.VerifyData($data, $signature, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
                    return $key.Id
                }
            } catch {
                continue
            } finally {
                $rsa.Dispose()
            }
        }
    }
    return $null
}

# Get-GraiSiteVersion returns the version that GRAI's site names as the newest,
# or $null. It is only a hint: a published release X.Y.Z, not older than this
# installer or the installed GRAI. Its files come from GitHub, and the
# signature decides.
function Get-GraiSiteVersion([string]$InstalledHome, [string]$TmpDir) {
    try {
        $file = Join-Path $TmpDir "site.json"
        Invoke-GraiDownload $GraiSiteManifest $file 30
        Assert-GraiFileSize $file 4194304
        $found = [string](Get-Content -LiteralPath $file -Raw | ConvertFrom-Json).version
        if ($found -cnotmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z') { return $null }
        if ([Version]$found -lt [Version]$GraiLeastVersion) { return $null }
        $record = Join-Path $InstalledHome "run\installed.json"
        if (Test-Path -LiteralPath $record) {
            $installed = [string](Get-Content -LiteralPath $record -Raw | ConvertFrom-Json).version
            if ($installed -cmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}' -and [Version]$found -lt [Version]$Matches[0]) { return $null }
        }
        Invoke-GraiDownload "https://github.com/gaterook/grai/releases/download/v$found/checksums.txt" (Join-Path $TmpDir "site-checksums.txt") 30
        return "v$found"
    } catch {
        return $null
    }
}

# The site answers without a limit. GitHub's API allows 60 requests per hour
# and address, so it is only the fallback.
function Resolve-LatestVersion([string]$RepoSlug, [string]$TmpDir, [string]$InstalledHome, [bool]$AskSite) {
    if ($AskSite) {
        $named = Get-GraiSiteVersion $InstalledHome $TmpDir
        if ($named) { return $named }
    }
    $file = Join-Path $TmpDir "latest.json"
    Invoke-GraiDownload "https://api.github.com/repos/$RepoSlug/releases/latest" $file
    $release = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    if (-not $release -or -not $release.tag_name) {
        throw "Could not resolve latest release tag for $RepoSlug. Pass -Version v0.7.7 explicitly."
    }
    return [string]$release.tag_name
}

function Assert-Checksum([string]$ChecksumsPath, [string]$ArchivePath, [string]$ArchiveName) {
    $expected = $null
    foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Length -lt 2) { continue }
        $file = $parts[1].TrimStart('*')
        if ($file -ceq $ArchiveName) {
            if ($expected) { throw "checksums.txt lists $ArchiveName twice." }
            $expected = $parts[0].ToLowerInvariant()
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

function Invoke-GraiRefresh([string]$Exe) {
    # Native stderr must not become a terminating error record.
    $ErrorActionPreference = "Continue"
    $PSNativeCommandUseErrorActionPreference = $false
    $output = (& $Exe clients refresh --from-installer 2>&1 | ForEach-Object { "$_" }) -join "`n"
    if ($LASTEXITCODE -eq 0) { return @{ Ok = $true; Output = $output } }
    if ($output -match 'unknown clients subcommand "refresh"|unknown command "clients"') {
        return @{ Ok = $true; Output = "" }
    }
    return @{ Ok = $false; Output = $output }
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
    $command = Get-Command java.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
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
    # GRAI_JAVA_BASE_URL was checked with Assert-GraiUrl before any download.
    $url = if ($env:GRAI_JAVA_BASE_URL) { $env:GRAI_JAVA_BASE_URL.TrimEnd('/') } else { "https://cdn.azul.com/zulu/bin" }
    $zip = Join-Path $TmpDir "$package.zip"
    Write-Host "  -> Java 25+ not found. Downloading $package.zip..."
    Invoke-GraiDownload "$url/$package.zip" $zip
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
            # Windows can keep the probed JVM mapped briefly after java -version exits.
            # Retry access denied and sharing violations only for our original stage.
            $created = [IO.Directory]::GetCreationTimeUtc($source)
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while ($true) {
                try {
                    [IO.Directory]::Move($source, $dest)
                    break
                } catch {
                    $hr = $_.Exception.GetBaseException().HResult
                    if ($hr -notin 0x80070005, 0x80070020 -or $timer.ElapsedMilliseconds -ge 2000) { throw }
                    Start-Sleep -Milliseconds 50
                    if ((Test-Path -LiteralPath $dest) -or (Test-ReparsePoint $stage) -or
                        -not (Test-GraiInstalledJava $source) -or
                        [IO.Directory]::GetCreationTimeUtc($source) -ne $created) { throw }
                }
            }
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

# Every URL and name is checked before the first download.
if ($Repo -cnotmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z' -or "/$Repo/" -match '/\.\.?/') {
    throw "GRAI_REPO and -Repo must be OWNER/NAME (letters, digits, '_', '.' and '-')."
}
if ($BaseUrl) { $null = Assert-GraiUrl "GRAI_BASE_URL" $BaseUrl }
if ($env:GRAI_JAVA_BASE_URL) { $null = Assert-GraiUrl "GRAI_JAVA_BASE_URL" $env:GRAI_JAVA_BASE_URL }

if ($GraiReleaseKeys.Count -eq 0) {
    throw "This installer has no trusted GRAI release key."
}

$Arch = Get-WindowsArch

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("grai-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

$previousGraiHome = $env:GRAI_HOME
try {
    if (-not $Version) {
        # A custom source keeps its own newest release.
        $askSite = -not ($env:GRAI_REPO -or $PSBoundParameters.ContainsKey("Repo") -or $BaseUrl)
        $Version = Resolve-LatestVersion -RepoSlug $Repo -TmpDir $TmpDir -InstalledHome $GraiHome -AskSite $askSite
    }
    $Ver = $Version.TrimStart("v", "V")
    if ($Ver -cnotmatch '^[0-9][0-9A-Za-z.+-]*\z') {
        throw "Invalid GRAI version '$Version' (expected e.g. v0.7.7)."
    }
    $Tag = "v$Ver"
    if (-not $BaseUrl) {
        $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
    }
    $BaseUrl = $BaseUrl.TrimEnd("/")

    $BinArchive = "grai-$Ver-windows-$Arch.zip"
    $RuntimeArchive = "grai-runtime-$Ver.zip"

    $env:GRAI_HOME = $GraiHome
    $Source = if ($env:GRAI_BASE_URL -or $PSBoundParameters.ContainsKey("BaseUrl")) { ([Uri]$BaseUrl).GetLeftPart([UriPartial]::Path) } else { $Repo }
    Write-Host "==> Installing GRAI $Tag (windows/$Arch) from $Source"

    $ChecksumsFile = Join-Path $TmpDir "checksums.txt"
    Write-Host "  -> Downloading checksums.txt..."
    Invoke-GraiDownload "$BaseUrl/checksums.txt" $ChecksumsFile
    Assert-GraiFileSize $ChecksumsFile 1048576
    # Verified before the archive is downloaded or anything runs.
    $SignatureFile = Join-Path $TmpDir "checksums.txt.sig"
    Write-Host "  -> Downloading checksums.txt.sig..."
    try {
        Invoke-GraiDownload "$BaseUrl/checksums.txt.sig" $SignatureFile
    } catch {
        throw "GRAI did not install ${Tag}: checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing). Nothing was changed."
    }
    Assert-GraiFileSize $SignatureFile 65536
    $signer = Get-GraiSigner $ChecksumsFile $SignatureFile $GraiReleaseKeys
    if (-not $signer) {
        throw "GRAI did not install ${Tag}: the signature of checksums.txt does not verify with any GRAI release key. Nothing was changed."
    }
    Write-Host "  [ok] checksums.txt is signed by GRAI release key $signer"

    $BinZipPath = Join-Path $TmpDir $BinArchive
    Write-Host "  -> Downloading $BinArchive..."
    Invoke-GraiDownload "$BaseUrl/$BinArchive" $BinZipPath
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
        Invoke-GraiDownload "$BaseUrl/$RuntimeArchive" $RuntimeZipPath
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

    # Record this installation and point GRAI's AI client setups at it.
    # Releases before clients refresh reject the command and have nothing
    # to refresh.
    $refresh = Invoke-GraiRefresh $TargetExe
    if ($refresh.Output) { Write-Host $refresh.Output }
    if (-not $refresh.Ok) {
        Write-Warning "Could not refresh GRAI's AI client setups. Run grai clients refresh."
    }

    Write-Host ""
    & $TargetExe version

    Write-Host ""
    Write-Host "Next steps - connect your AI client(s):"
    Write-Host "  grai clients connect codex            # Codex plugin marketplace (or add --mode toml)"
    Write-Host "  grai clients connect claude-desktop   # Builds & opens grai.mcpb (or add --config-json)"
    Write-Host "  grai clients connect claude-code      # Claude Code local plugin marketplace"
    Write-Host "  grai clients connect antigravity      # Merges into ~/.gemini/config/mcp_config.json"
    Write-Host "  grai clients connect cursor           # Merges into ~/.cursor/mcp.json"
    Write-Host "  grai doctor                           # Check this installation"
} finally {
    $env:GRAI_HOME = $previousGraiHome
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
