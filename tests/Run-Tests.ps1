#Requires -Version 7.4
<#
.SYNOPSIS
    Unified offline test runner for Intune Lens.
.DESCRIPTION
    Runs PowerShell AST syntax checks across all .ps1 files, all offline PowerShell
    test suites, and the headless Node.js HTML viewer test suite. Exits non-zero if
    any check fails.
#>
[CmdletBinding()]
param(
    [string]$Filter = ''
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$pwshExe  = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
$summary  = [System.Collections.Generic.List[object]]::new()

function Invoke-Check {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    if ($Filter -and $Name -notlike "*$Filter*") { return }
    Write-Host "`n========================================" -ForegroundColor DarkCyan
    Write-Host "CHECK: $Name" -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $exitCode = 0
    try {
        $exitCode = [int](& $Action)
    }
    catch {
        Write-Host ("ERROR: {0}" -f $_.Exception.Message) -ForegroundColor Red
        $exitCode = 1
    }
    $sw.Stop()
    $status = if ($exitCode -eq 0) { 'PASS' } else { 'FAIL' }
    [void]$summary.Add([pscustomobject]@{
        Check      = $Name
        Status     = $status
        ExitCode   = $exitCode
        DurationMs = $sw.ElapsedMilliseconds
    })
    $color = if ($exitCode -eq 0) { 'Green' } else { 'Red' }
    Write-Host ("RESULT: {0} (exit {1}, {2}ms)" -f $status, $exitCode, $sw.ElapsedMilliseconds) -ForegroundColor $color
}

# 1. PowerShell AST syntax check across IntuneLens.ps1 and all tests/*.ps1
Invoke-Check -Name 'AST Parse Check (*.ps1)' -Action {
    $psFiles = @(Join-Path $repoRoot 'IntuneLens.ps1') + @(
        Get-ChildItem -LiteralPath (Join-Path $repoRoot 'tests') -Filter '*.ps1' -File |
            Sort-Object Name |
            Select-Object -ExpandProperty FullName
    )
    $errCount = 0
    foreach ($file in $psFiles) {
        $tokens = $null
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        $rel = [IO.Path]::GetRelativePath($repoRoot, $file)
        if (@($errors).Count -gt 0) {
            $errCount += @($errors).Count
            Write-Host ("  [FAIL] {0}: {1} AST error(s)" -f $rel, @($errors).Count) -ForegroundColor Red
            foreach ($e in $errors) {
                Write-Host ("         L{0}: {1}" -f $e.Extent.StartLineNumber, $e.Message) -ForegroundColor Red
            }
        }
        else {
            Write-Host ("  [PASS] {0} ({1} tokens)" -f $rel, @($tokens).Count) -ForegroundColor Green
        }
    }
    return $(if ($errCount -eq 0) { 0 } else { 1 })
}

# 2. Offline PowerShell suites (isolated child processes with closed stdin)
$psSuites = @(
    'tests/IntuneLens.Tests.ps1',
    'tests/MarkdownExport.ps1',
    'tests/ScriptExclusion.ps1',
    'tests/Reliability.ps1',
    'tests/CoreRegressions.ps1'
)

foreach ($relPath in $psSuites) {
    $fullPath = Join-Path $repoRoot $relPath
    Invoke-Check -Name $relPath -Action {
        & $pwshExe -NoProfile -NonInteractive -InputFormat None -File $fullPath | Out-Host
        return $LASTEXITCODE
    }
}

# 3. Headless Node.js HTML viewer suite
$htmlTestPath = Join-Path $repoRoot 'tests/HtmlViewer.Tests.mjs'
Invoke-Check -Name 'tests/HtmlViewer.Tests.mjs' -Action {
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if ($null -eq $nodeCmd) {
        Write-Host '  [FAIL] node runtime not found on PATH.' -ForegroundColor Red
        return 1
    }
    & node --check $htmlTestPath | Out-Host
    if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    & node $htmlTestPath | Out-Host
    return $LASTEXITCODE
}

Write-Host "`n================ SUMMARY ================" -ForegroundColor Cyan
if ($summary.Count -eq 0) {
    Write-Host ("FAILED: Filter '{0}' matched 0 test checks." -f $Filter) -ForegroundColor Red
    exit 1
}
$summary | Format-Table -AutoSize | Out-String | Write-Host

$failed = @($summary | Where-Object { $_.Status -ne 'PASS' })
$totalMs = ($summary | Measure-Object -Property DurationMs -Sum).Sum
if ($failed.Count -gt 0) {
    Write-Host ("FAILED: {0}/{1} check(s) failed in {2}ms." -f $failed.Count, $summary.Count, $totalMs) -ForegroundColor Red
    exit 1
}

Write-Host ("ALL PASSED: {0}/{0} checks passed in {1}ms." -f $summary.Count, $totalMs) -ForegroundColor Green
exit 0
