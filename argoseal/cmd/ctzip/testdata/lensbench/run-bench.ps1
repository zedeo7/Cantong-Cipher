#requires -Version 5.1
<#
.SYNOPSIS
  Reproducible end-to-end benchmark for `ctzip lens` (baseline vs candidate).

.DESCRIPTION
  Generates a deterministic synthetic corpus with `go run ./cmd/ctzip/testdata/lensbench`,
  packs it once, then times full CLI invocations (Vault unlock + A2 decrypt + xz + tar +
  decode + match + full authentication). It compares:
    * a baseline ctzip binary (built from the pre-optimization lens.go) single query,
    * the candidate binary single query,
    * candidate --queries-file 10/50/100 (one decrypt/decompress for all terms),
    * baseline N separate calls for N in -BaselineNs (default 10),
    * both binaries' --list (the fixed decrypt/decompress/decode cost),
    * baseline with a wrong passphrase (Argon2id/Vault cost only, exit 3).
  Wall clock on a shared Windows desktop can alternate between slow and fast modes;
  use -Runs 3 or more and compare medians, not single runs.

.EXAMPLE
  powershell -File run-bench.ps1 -Baseline C:\tmp\ctzip-0.5.0-lens.exe -Candidate C:\tmp\ctzip-0.6.0-lens.exe -Runs 3
#>
param(
    [Parameter(Mandatory = $true)][string]$Baseline,
    [Parameter(Mandatory = $true)][string]$Candidate,
    [string]$WorkDir = (Join-Path ([System.IO.Path]::GetTempPath()) 'ctzip-lensbench'),
    [string]$Go = 'go',
    [int]$Runs = 3,
    [int]$CorpusMiB = 16,
    [int]$BaselineN = 10,
    [switch]$Reuse
)

$ErrorActionPreference = 'Stop'
$moduleRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
$Baseline = (Resolve-Path $Baseline).Path
$Candidate = (Resolve-Path $Candidate).Path
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path

$manifestPath = Join-Path $WorkDir 'manifest.json'
$archive = Join-Path $WorkDir 'corpus.ctar'
$vault = Join-Path $WorkDir 'me.avlt'
$recipient = Join-Path $WorkDir 'me.recipient.json'
$passFile = Join-Path $WorkDir 'pass.txt'
$wrongPass = Join-Path $WorkDir 'wrong-pass.txt'
if (-not (Test-Path $wrongPass)) { Set-Content -Path $wrongPass -Value 'definitely wrong benchmark passphrase' -Encoding ascii }

if (-not ($Reuse -and (Test-Path $manifestPath) -and (Test-Path $archive))) {
    Push-Location $moduleRoot
    try {
        & $Go run ./cmd/ctzip/testdata/lensbench -out $WorkDir -mb $CorpusMiB
        if ($LASTEXITCODE -ne 0) { throw 'corpus generation failed' }
        # pack never overwrites; the archive is a regenerated benchmark input.
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
        & $Candidate pack --to $recipient -o $archive --profile fast (Join-Path $WorkDir 'corpus')
        if ($LASTEXITCODE -ne 0) { throw 'pack failed' }
    } finally { Pop-Location }
    $m = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $m | Add-Member -NotePropertyName sha256_archive -NotePropertyValue (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower() -Force
    $m | Add-Member -NotePropertyName archive_bytes -NotePropertyValue (Get-Item $archive).Length -Force
    $m | ConvertTo-Json -Depth 6 | Set-Content -Path $manifestPath -Encoding utf8
}
$manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

function ConvertTo-CommandLineArg([string]$a) {
    if ($a -eq '') { return '""' }
    if ($a -notmatch '[\s"]') { return $a }
    $escaped = $a -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Invoke-Sample {
    param([string]$Exe, [string[]]$Arguments, [string]$Pass)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Exe
    $psi.Arguments = (($Arguments | ForEach-Object { ConvertTo-CommandLineArg $_ }) -join ' ')
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $peakBytes = 0
    while (-not $p.HasExited) {
        try { if ($p.PeakWorkingSet64 -gt $peakBytes) { $peakBytes = $p.PeakWorkingSet64 } } catch { }
        Start-Sleep -Milliseconds 20
    }
    $p.WaitForExit()
    $sw.Stop()
    $r = [pscustomobject]@{
        ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        exit = $p.ExitCode
        peak_mb = [math]::Round(($peakBytes) / 1MB, 1)
        out = $outTask.GetAwaiter().GetResult()
        err = $errTask.GetAwaiter().GetResult()
    }
    $p.Dispose()
    return $r
}

function Get-Median([double[]]$Values) {
    $s = $Values | Sort-Object
    $n = $s.Count
    if ($n -eq 0) { return $null }
    if ($n % 2 -eq 1) { return [math]::Round($s[[int](($n - 1) / 2)], 1) }
    return [math]::Round(($s[$n / 2 - 1] + $s[$n / 2]) / 2, 1)
}

$lensArgs = @('lens', $archive, '--vault', $vault, '--passphrase-file', $passFile)
$cases = [ordered]@{
    'baseline-query-performance' = @{ exe = $Baseline; args = $lensArgs + @('--query', 'performance'); expectExit = 0 }
    'candidate-query-performance' = @{ exe = $Candidate; args = $lensArgs + @('--query', 'performance'); expectExit = 0 }
    'candidate-queries-10' = @{ exe = $Candidate; args = $lensArgs + @('--queries-file', (Join-Path $WorkDir 'queries-10.txt')); expectExit = 0 }
    'candidate-queries-50' = @{ exe = $Candidate; args = $lensArgs + @('--queries-file', (Join-Path $WorkDir 'queries-50.txt')); expectExit = 0 }
    'candidate-queries-100' = @{ exe = $Candidate; args = $lensArgs + @('--queries-file', (Join-Path $WorkDir 'queries-100.txt')); expectExit = 0 }
    'candidate-list-fixed' = @{ exe = $Candidate; args = $lensArgs + @('--list'); expectExit = 0 }
    'baseline-list-fixed' = @{ exe = $Baseline; args = $lensArgs + @('--list'); expectExit = 0 }
    'baseline-kdf-only-wrong-pass' = @{ exe = $Baseline; args = @('lens', $archive, '--vault', $vault, '--passphrase-file', $wrongPass, '--query', 'performance'); expectExit = 3 }
}

$results = [ordered]@{}
$samples = @{}
foreach ($name in $cases.Keys) {
    $c = $cases[$name]
    $times = @()
    $peak = 0
    $outBytes = 0
    $lastOut = ''
    for ($i = 0; $i -lt $Runs; $i++) {
        $r = Invoke-Sample -Exe $c.exe -Arguments $c.args
        if ($r.exit -ne $c.expectExit) { throw "${name}: exit $($r.exit), expected $($c.expectExit): $($r.err)" }
        $times += $r.ms
        if ($r.peak_mb -gt $peak) { $peak = $r.peak_mb }
        $lastOut = $r.out
        $outBytes = [System.Text.Encoding]::UTF8.GetByteCount($r.out)
    }
    $samples[$name] = $lastOut
    $med = Get-Median $times
    $results[$name] = [ordered]@{
        median_ms = $med; min_ms = ($times | Measure-Object -Minimum).Minimum
        max_ms = ($times | Measure-Object -Maximum).Maximum; samples_ms = $times
        peak_working_set_mb = $peak; stdout_bytes = $outBytes
    }
    Write-Host ("{0,-34} median {1,8:N1} ms  samples [{2}]  peak {3} MB" -f $name, $med, ($times -join ', '), $peak)
}

# Baseline N separate calls: each invocation repeats Vault/A2/xz/tar work.
$sep = [ordered]@{}
foreach ($n in ($BaselineN -split ',' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })) {
    if ($n -le 0) { continue }
    $queries = @(Get-Content (Join-Path $WorkDir 'queries-100.txt') -Encoding utf8)[0..($n - 1)]
    $times = @()
    for ($i = 0; $i -lt $Runs; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($q in $queries) {
            $r = Invoke-Sample -Exe $Baseline -Arguments ($lensArgs + @('--query', $q))
            if ($r.exit -ne 0) { throw "baseline separate N=$n query '$q': exit $($r.exit)" }
        }
        $sw.Stop()
        $times += [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    }
    $sep["baseline-separate-$n"] = [ordered]@{ median_ms = (Get-Median $times); samples_ms = $times }
    Write-Host ("baseline-separate-{0,-15} median {1,8:N1} ms  samples [{2}]" -f $n, (Get-Median $times), ($times -join ', '))
}

# Correctness cross-checks on the recorded outputs.
$baseQuery = $samples['baseline-query-performance']
$candQuery = $samples['candidate-query-performance']
$checks = [ordered]@{}
$checks['single_query_output_identical'] = ($baseQuery -ceq $candQuery)
$hits10 = @($samples['candidate-queries-10'] -split "`n" | Where-Object { $_ -ne '' })
$checks['queries10_retained_hits'] = $hits10.Count
$checks['queries10_has_truncation_hint'] = ($samples['candidate-queries-10'] -match 'max-hits')
# Correctness cross-check without the total hit cap: the baseline single-query
# lines for "performance" must equal the candidate's "performance<TAB>" lines.
$baseFull = (Invoke-Sample -Exe $Baseline -Arguments ($lensArgs + @('--query', 'performance', '--max-hits', '0'))).out
$multiFull = (Invoke-Sample -Exe $Candidate -Arguments ($lensArgs + @('--queries-file', (Join-Path $WorkDir 'queries-10.txt'), '--max-hits', '0'))).out
$perfFull = @($multiFull -split "`n" | Where-Object { $_.StartsWith("performance`t") } | ForEach-Object { $_.Substring("performance`t".Length) })
$baseFullLines = @($baseFull -split "`n" | Where-Object { $_ -ne '' })
$checks['uncapped_queries10_performance_matches_single'] = (($perfFull -join "`n") -ceq ($baseFullLines -join "`n"))
$checks['uncapped_performance_hits'] = $perfFull.Count
foreach ($k in $checks.Keys) { Write-Host ("check {0,-48} {1}" -f $k, $checks[$k]) }
if (-not $checks['single_query_output_identical'] -or -not $checks['uncapped_queries10_performance_matches_single']) {
    throw 'output equivalence check failed'
}

$summary = [ordered]@{
    machine = [System.Environment]::GetEnvironmentVariable('PROCESSOR_IDENTIFIER')
    os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    logical_cpus = [System.Environment]::ProcessorCount
    powershell = $PSVersionTable.PSVersion.ToString()
    go = (& $Go version)
    runs = $Runs
    baseline = $Baseline
    candidate = $Candidate
    manifest = $manifest
    results = $results
    separate_calls = $sep
    checks = $checks
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $WorkDir 'results.json') -Encoding utf8

$md = [System.Text.StringBuilder]::new()
[void]$md.AppendLine('| Case | Median ms | Samples ms | Peak WS MB |')
[void]$md.AppendLine('|---|---:|---|---:|')
foreach ($name in $results.Keys) {
    $r = $results[$name]
    [void]$md.AppendLine("| $name | $($r.median_ms) | $($r.samples_ms -join ', ') | $($r.peak_working_set_mb) |")
}
foreach ($name in $sep.Keys) {
    [void]$md.AppendLine("| $name | $($sep[$name].median_ms) | $($sep[$name].samples_ms -join ', ') | n/a |")
}
$md.ToString() | Set-Content -Path (Join-Path $WorkDir 'results.md') -Encoding utf8
Write-Host "results: $(Join-Path $WorkDir 'results.json') / results.md"
