# xenseal installer for Windows (PowerShell 5.1 or 7+).
#
#   powershell -ExecutionPolicy Bypass -c "irm https://xenlook-inc.github.io/xenseal/install.ps1 | iex"
#
# Downloads the prebuilt xenseal.exe from the GitHub release, checks it
# against the release's SHA256SUMS, installs it to
# %LOCALAPPDATA%\Programs\xenseal and adds that folder to your user PATH.
# No administrator rights are needed.
#
# Options (environment variables):
#   XENSEAL_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   XENSEAL_INSTALL_DIR  where to put xenseal.exe

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'XenLook-Inc/xenseal'
$InstallDir = if ($env:XENSEAL_INSTALL_DIR) { $env:XENSEAL_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\xenseal' }

function Say($msg) { Write-Host "xenseal-install: $msg" }
function Fail($msg) { Write-Host "xenseal-install: error: $msg" -ForegroundColor Red; throw $msg }

# Windows on ARM runs the x64 build through built-in emulation.
$Target = 'x86_64-pc-windows-msvc'

$Tag = $env:XENSEAL_VERSION
if (-not $Tag) {
    try {
        $Tag = (Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$Repo/releases/latest").tag_name
    } catch {
        # API rate-limited: follow the /releases/latest redirect instead.
        try {
            $r = Invoke-WebRequest -UseBasicParsing "https://github.com/$Repo/releases/latest"
            $u = if ($r.BaseResponse.ResponseUri) { $r.BaseResponse.ResponseUri } else { $r.BaseResponse.RequestMessage.RequestUri }
            $Tag = ($u.AbsoluteUri -split '/tag/')[1]
        } catch { $Tag = $null }
        if (-not $Tag) { Fail "could not find the latest release. Set `$env:XENSEAL_VERSION='v0.1.0' and retry" }
    }
}
if (-not $Tag.StartsWith('v')) { $Tag = "v$Tag" }

$Name = "xenseal-$Tag-$Target"
$Base = "https://github.com/$Repo/releases/download/$Tag"
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("xenseal-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    Say "installing xenseal $Tag for $Target"
    $Zip = Join-Path $Tmp "$Name.zip"
    $Sums = Join-Path $Tmp 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Name.zip" -OutFile $Zip
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/SHA256SUMS" -OutFile $Sums

    $Expected = $null
    foreach ($line in Get-Content $Sums) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq "$Name.zip") { $Expected = $parts[0].ToLower() }
    }
    if (-not $Expected) { Fail "$Name.zip is not listed in SHA256SUMS" }
    $Actual = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLower()
    if ($Expected -ne $Actual) { Fail "checksum mismatch for $Name.zip (expected $Expected, got $Actual)" }
    Say 'checksum OK'

    Expand-Archive -Path $Zip -DestinationPath $Tmp -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $Exe = Join-Path $InstallDir 'xenseal.exe'
    Copy-Item -Force (Join-Path $Tmp "$Name\xenseal.exe") $Exe
    Say "installed: $Exe"
    & $Exe --version
    if ($LASTEXITCODE -ne 0) { Fail 'the installed binary did not run' }
} finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$Parts = @()
if ($UserPath) { $Parts = $UserPath -split ';' | Where-Object { $_ } }
if ($Parts -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', (($Parts + $InstallDir) -join ';'), 'User')
    Say "added $InstallDir to your user PATH"
}
if (($env:Path -split ';') -notcontains $InstallDir) { $env:Path = "$env:Path;$InstallDir" }
Say 'done. Open a new terminal and try: xenseal keygen'
