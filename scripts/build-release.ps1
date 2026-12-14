# Test, then cross-compile every release binary into dist/ with checksums.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
$saved = @{ CGO_ENABLED = $env:CGO_ENABLED; GOOS = $env:GOOS; GOARCH = $env:GOARCH }

function Invoke-Go {
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $args failed" }
}

try {
    # The race detector needs cgo (and a C compiler); the release binaries do not.
    $env:GOOS = $null; $env:GOARCH = $null; $env:CGO_ENABLED = '1'
    Invoke-Go test -race ./...

    New-Item -ItemType Directory -Force dist | Out-Null
    Remove-Item dist/netpulse-*, dist/SHA256SUMS.txt -ErrorAction SilentlyContinue
    $env:CGO_ENABLED = '0'
    foreach ($target in 'linux/amd64', 'linux/arm64', 'windows/amd64', 'darwin/arm64', 'darwin/amd64') {
        $env:GOOS, $env:GOARCH = $target.Split('/')
        $name = "netpulse-$($env:GOOS -replace 'darwin', 'macos')-$env:GOARCH"
        if ($env:GOOS -eq 'windows') { $name += '.exe' }
        Write-Host "Building $name"
        Invoke-Go build -trimpath '-ldflags=-s -w' -o "dist/$name" ./cmd/netpulse
    }

    # Same format as sha256sum, with LF line ends so it verifies anywhere.
    $lines = Get-ChildItem dist/netpulse-* | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
    }
    [IO.File]::WriteAllText((Join-Path $PWD 'dist/SHA256SUMS.txt'), ($lines -join "`n") + "`n")
    $lines
}
finally {
    $env:CGO_ENABLED = $saved.CGO_ENABLED; $env:GOOS = $saved.GOOS; $env:GOARCH = $saved.GOARCH
    Pop-Location
}
