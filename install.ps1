# Installs minivault on Windows:
#   irm https://raw.githubusercontent.com/jeroenflvr/minivault/main/install.ps1 | iex
#
# $env:MINIVAULT_VERSION      version to install, e.g. 0.2.0 (default: latest)
# $env:MINIVAULT_INSTALL_DIR  where to put the binary (default: %LOCALAPPDATA%\Programs\minivault)

# The script block keeps these settings out of the caller's session when run through iex.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'minivault requires 64-bit Windows'
    }

    $releases = 'https://github.com/jeroenflvr/minivault/releases'
    $version = if ($env:MINIVAULT_VERSION) { $env:MINIVAULT_VERSION } else { 'latest' }
    $url = if ($version -eq 'latest') {
        "$releases/latest/download"
    } else {
        "$releases/download/v$($version -replace '^v', '')"
    }
    $dir = if ($env:MINIVAULT_INSTALL_DIR) {
        $env:MINIVAULT_INSTALL_DIR
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs\minivault'
    }
    $archive = 'minivault-windows-amd64.zip'

    $tmp = Join-Path ([IO.Path]::GetTempPath()) "minivault-$([Guid]::NewGuid())"
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Downloading minivault ($version, windows-amd64)"
        $zip = Join-Path $tmp $archive
        $sums = Join-Path $tmp 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri "$url/$archive" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri "$url/SHA256SUMS" -OutFile $sums

        $expected = Get-Content $sums |
            ForEach-Object { , ($_ -split '\s+') } |
            Where-Object { $_[1] -eq $archive } |
            ForEach-Object { $_[0] }
        if (-not $expected) { throw "no checksum published for $archive" }
        if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $expected) {
            throw "checksum mismatch for $archive"
        }

        Expand-Archive -Path $zip -DestinationPath $tmp
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $dir = (Resolve-Path -LiteralPath $dir).ProviderPath
        $exe = Join-Path $dir 'minivault.exe'
        Copy-Item -Force (Join-Path $tmp 'minivault.exe') $exe
    } finally {
        Remove-Item -Recurse -Force $tmp
    }

    $installed = & $exe version
    if ($LASTEXITCODE -ne 0) { throw "$exe does not run on this system" }
    Write-Host "Installed $installed to $exe"

    # Read the raw value: expanding it would hard-code entries such as %USERPROFILE%\bin.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $entries = @($path -split ';' | Where-Object { $_ })
        $known = $entries | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }
        if ($known -notcontains $dir.TrimEnd('\')) {
            $key.SetValue('Path', (($entries + $dir) -join ';'), 'ExpandString')
            # Changing any variable through this API tells running programs to reload PATH.
            [Environment]::SetEnvironmentVariable('MINIVAULT_PATH_REFRESH', '1', 'User')
            [Environment]::SetEnvironmentVariable('MINIVAULT_PATH_REFRESH', $null, 'User')
            Write-Host "Added $dir to your PATH"
        }
    } finally {
        $key.Close()
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }
    Write-Host "Run 'minivault init' to get started."
}
