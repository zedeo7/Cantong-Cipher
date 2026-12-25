param(
    [string]$Go = "go",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $PSScriptRoot
Push-Location $project
try {
    if (-not $SkipTests) {
        # The repository vendors its dependencies. Run `go mod download` once
        # manually if you intentionally remove vendor/ or add a dependency.
        & $Go test -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed" }
        & $Go vet ./...
        if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    }

    New-Item -ItemType Directory -Force -Path (Join-Path $project "dist") | Out-Null
    $ldflags = "-s -w"
    & $Go build -trimpath -buildvcs=false -ldflags $ldflags -o (Join-Path $project "dist\argoseal.exe") ./cmd/argoseal
    if ($LASTEXITCODE -ne 0) { throw "Windows build failed" }

    $oldOS = $env:GOOS; $oldArch = $env:GOARCH; $oldCGO = $env:CGO_ENABLED
    try {
        $env:GOOS = "linux"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
        & $Go build -trimpath -buildvcs=false -ldflags $ldflags -o (Join-Path $project "dist\argoseal-linux-amd64") ./cmd/argoseal
        if ($LASTEXITCODE -ne 0) { throw "Linux build failed" }
    } finally {
        $env:GOOS = $oldOS; $env:GOARCH = $oldArch; $env:CGO_ENABLED = $oldCGO
    }

    & (Join-Path $project "dist\argoseal.exe") selftest
    if ($LASTEXITCODE -ne 0) { throw "selftest failed" }

    $sums = foreach ($name in @("argoseal.exe", "argoseal-linux-amd64")) {
        $file = Join-Path $project ("dist\" + $name)
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
        "$hash  $name"
    }
    $sums | Set-Content -Encoding ascii -LiteralPath (Join-Path $project "dist\SHA256SUMS.txt")
    $sums
} finally {
    Pop-Location
}
