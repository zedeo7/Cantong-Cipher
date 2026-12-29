# Run with PowerShell 7. Use a new WorkDir for each run.
param(
    [Parameter(Mandatory)][string]$CTZIP,
    [Parameter(Mandatory)][string]$WorkDir,
    [ValidateRange(1, 20)][int]$Runs = 3
)

$ErrorActionPreference = 'Stop'
$exe = (Get-Item -LiteralPath $CTZIP).FullName
if (Test-Path -LiteralPath $WorkDir) {
    throw 'WorkDir must be a new directory'
}
$root = (New-Item -ItemType Directory -Path $WorkDir).FullName
$module = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../../..')).Path
Push-Location -LiteralPath $module
try {
    go run -mod=vendor ./cmd/ctzip/testdata/lensbench -out $root -mb 1
    if ($LASTEXITCODE) { throw 'Fixture generation failed' }
} finally {
    Pop-Location
}

$cases = @(
    @{ Name = 'small-files'; Files = 2048; Lines = 1; Width = 256 }
    @{ Name = 'large-files'; Files = 2; Lines = 8192; Width = 1024 }
    @{ Name = 'long-hits'; Files = 1; Lines = 34; Width = 524288 }
)
$rows = foreach ($case in $cases) {
    $source = (New-Item -ItemType Directory -Path (Join-Path $root $case.Name)).FullName
    $line = 'alpha ' + ('a' * ($case.Width - 7)) + "`n"
    $contents = $line * $case.Lines
    for ($i = 0; $i -lt $case.Files; $i++) {
        [IO.File]::WriteAllText((Join-Path $source ('member-{0:D4}.txt' -f $i)), $contents)
    }
    $archive = Join-Path $root ($case.Name + '.ctar')
    & $exe pack --to (Join-Path $root 'me.recipient.json') -o $archive --profile fast $source | Out-Host
    if ($LASTEXITCODE) { throw "Pack failed for $($case.Name)" }
    $archiveBytes = (Get-Item -LiteralPath $archive).Length
    $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    for ($i = 1; $i -le $Runs; $i++) {
        $start = [Diagnostics.ProcessStartInfo]::new($exe)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($arg in @('lens', $archive, '--vault', (Join-Path $root 'me.avlt'), '--passphrase-file', (Join-Path $root 'pass.txt'), '--query', 'alpha', '--max-hits', '0', '--json')) {
            $start.ArgumentList.Add($arg)
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $process = [Diagnostics.Process]::Start($start)
        try {
            $stdout = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
            $stderr = $process.StandardError.ReadToEndAsync()
            $peak = 0L
            while (-not $process.WaitForExit(10)) {
                $process.Refresh()
                try {
                    $peak = [Math]::Max($peak, $process.PeakWorkingSet64)
                } catch {
                    if (-not $process.HasExited) { throw }
                }
            }
            $clock.Stop()
            $null = $stdout.GetAwaiter().GetResult()
            $message = $stderr.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0) { Write-Warning $message }
            [pscustomobject]@{
                scenario = $case.Name
                run = $i
                files = $case.Files
                input_bytes = $case.Files * $case.Lines * $case.Width
                archive_bytes = $archiveBytes
                archive_sha256 = $archiveHash
                elapsed_ms = [Math]::Round($clock.Elapsed.TotalMilliseconds, 2)
                peak_working_set_bytes = $peak
                exit_code = $process.ExitCode
            }
        } finally {
            $process.Dispose()
        }
    }
}
$rows | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $root 'results.json') -Encoding utf8
$rows | Format-Table scenario, run, elapsed_ms, peak_working_set_bytes, exit_code
if ($rows | Where-Object { $_.exit_code -ne 0 -or $_.peak_working_set_bytes -eq 0 }) {
    throw 'One or more runs failed or did not produce a memory sample'
}
