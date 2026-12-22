# Installs Smokescreen (smk) for the current user. No admin rights needed.
#   irm https://raw.githubusercontent.com/arpatell/smokescreen/main/install.ps1 | iex
# Options (environment variables):
#   SMK_VERSION      a release to install, like v0.1.0 (default: the latest)
#   SMK_INSTALL_DIR  where to put smk.exe (default: %LOCALAPPDATA%\Programs\smokescreen)
#   SMK_FROM         install this local smk.exe instead of downloading one
#   SMK_REQUIRE_ATTESTATION  set to 1 to refuse to install unless the GitHub CLI
#                    (gh, signed in) confirms the file's signed build provenance
# Running it again updates smk and keeps your vault.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo = 'arpatell/smokescreen'
$dir = if ($env:SMK_INSTALL_DIR) { $env:SMK_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\smokescreen' }
$target = Join-Path $dir 'smk.exe'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("smk-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if ($env:SMK_FROM) {
        if (-not (Test-Path $env:SMK_FROM)) { throw "smk install: $($env:SMK_FROM) not found" }
        $file = $env:SMK_FROM
    } else {
        $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
            'AMD64' { 'x86_64' }
            'ARM64' { 'aarch64' }
            default { throw "smk install: unsupported CPU $($env:PROCESSOR_ARCHITECTURE)" }
        }
        $asset = "smk-windows-$arch.exe"
        $base = if ($env:SMK_VERSION) { "https://github.com/$repo/releases/download/$($env:SMK_VERSION)" } else { "https://github.com/$repo/releases/latest/download" }
        Write-Host "Downloading $asset ..."
        $file = Join-Path $tmp $asset
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $file
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
        $line = Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { ($_ -split '\s+')[1] -in @($asset, "*$asset") } | Select-Object -First 1
        if (-not $line) { throw "smk install: $asset is not listed in SHA256SUMS" }
        if (($line -split '\s+')[0].ToLower() -ne (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()) {
            throw "smk install: checksum mismatch for $asset; not installing"
        }
        # Signed build provenance: the file was built by this repository's
        # release workflow on GitHub's own runners, not uploaded by hand.
        $gh = Get-Command gh -ErrorAction SilentlyContinue
        $signedIn = $false
        if ($gh) { & gh auth status *> $null; $signedIn = ($LASTEXITCODE -eq 0) }
        if ($signedIn) {
            & gh attestation verify $file --repo $repo --signer-workflow "$repo/.github/workflows/release.yml" --deny-self-hosted-runners *> $null
            if ($LASTEXITCODE -ne 0) { throw "smk install: $asset has no valid build attestation from $repo; not installing" }
            Write-Host "Verified: built by $repo's release workflow."
        } elseif ($env:SMK_REQUIRE_ATTESTATION) {
            throw "smk install: SMK_REQUIRE_ATTESTATION is set, but the GitHub CLI (gh) is missing or not signed in"
        } else {
            Write-Host "Checksum OK. To also check its signed build provenance, install the GitHub CLI (gh) and sign in."
        }
    }

    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    # A running safe keeps smk.exe in use: stop it so the file can be replaced.
    if (Test-Path $target) { & $target stop *> $null }
    Copy-Item -Force $file $target
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host "Installed $(& $target --version) to $target"
# Start at login, put smk on PATH, set the global settings, start the safe and
# open the Smokescreen window.
& $target __setup
if ($LASTEXITCODE -ne 0) { throw "smk install: setup failed" }
# Let this window find smk straight away too.
if (-not (($env:Path -split ';') -contains $dir)) { $env:Path = "$env:Path;$dir" }
