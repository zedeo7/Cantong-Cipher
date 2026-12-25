# Rebuilds the review fixture and reproduces the error-classification finding.
# It only writes below this review-scripts directory.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $here '..\..\..')).Path
$argoseal = Join-Path $root 'argoseal'
$go = Join-Path $root '_go-toolchain\go\bin\go.exe'
$env:GOPATH = Join-Path $root '_gopath-prototype'
$env:GOMODCACHE = Join-Path $root '_gomodcache-prototype'
$env:GOCACHE = Join-Path $root '_gocache-prototype'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOFLAGS = '-mod=vendor'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
Push-Location $argoseal
try {
    & $go build -o (Join-Path $here 'probe.exe') (Join-Path $here 'probe.go')
    if ($LASTEXITCODE -ne 0) { throw 'probe build failed' }
} finally { Pop-Location }
$probe = Join-Path $here 'probe.exe'
$work = Join-Path $here 'work'
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
& $probe -cmd setup -dir $work
& $probe -cmd make-bad -dir $work
$cli = Join-Path $root 'cantong-cipher\bin\cantong-windows-amd64.exe'
$ErrorActionPreference = 'SilentlyContinue' # Windows PowerShell 5.1 treats native stderr as an error record.
foreach ($name in @('unsafe-good-footer', 'unsafe-bad-footer')) {
    $out = Join-Path $work ($name + '.out')
    & $cli unpack -i (Join-Path $work ($name + '.ctar')) -o $out `
        --vault (Join-Path $work 'alice.avlt') --passphrase-file (Join-Path $work 'alice.pass') 2>$null
    Write-Output ("{0}: exit={1} outExists={2}" -f $name, $LASTEXITCODE, (Test-Path -LiteralPath $out))
}
Remove-Item -LiteralPath $work -Recurse -Force
