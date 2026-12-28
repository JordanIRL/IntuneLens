#Requires -Version 7.4
# Local, synthetic reports only. Run with pwsh -NoProfile -File ./tests/Reliability.ps1.
$ErrorActionPreference = 'Stop'
$lens = Join-Path $PSScriptRoot '..' 'IntuneLens.ps1'
$work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-reliability-').FullName

function Assert-Rejected([scriptblock]$Action, [string]$Expected) {
    try { & $Action | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch $Expected) { throw }
        return
    }
    throw "Expected rejection matching '$Expected'."
}

function Save-Fixture($Name, $Reported, $Stamp, $Cloud, $FastMode) {
    $snapshot = @{
        schema = 9; tenantName = $Name; generatedIso = $Stamp; environment = $Cloud
        portalBase = 'https://unrelated.invalid'; fastMode = $FastMode
        warnings = @("$Name diagnostic", 'Shared diagnostic')
        devices = @(@{
            Device = @{ DeviceName = 'PC-100'; Scope = 'device' }
            Policies = @(
                @{ PolicyId = 'p'; Name = "$Name baseline"; Reported = $Reported }
                @{ PolicyId = 'q'; Name = 'Healthy'; Reported = '0 errors · value: PRIVATE_VALUE' }
            )
            Settings = @(@{
                Key='test'; Setting='Encryption'; Category='Security'; Info=''; InfoUrl=''; Via=''
                PolicyId='p'; PolicyName="$Name baseline"; FamilyLabel=''; Value='On'; Conflict=''; ConflictKeys=@('test')
            })
        })
    }
    $path = Join-Path $work "$Name.json"
    $snapshot | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path
    return $path
}

try {
    $a = Save-Fixture 'Northwind' '10 errors · output: PRIVATE_TEXT' '2026-02-14T09:00:00Z' 'Global' $false
    $b = Save-Fixture 'Contoso' 'Succeeded · output: error PRIVATE_RESULT' '2026-03-15T10:00:00Z' 'USGov' $true
    $digest = (Get-FileHash -LiteralPath $a).Hash
    $json = Join-Path $work 'merged.json'
    $html = Join-Path $work 'merged.html'
    $md = Join-Path $work 'merged.md'
    $audit = Join-Path $work 'audit.jsonl'

    # Reject output collisions before even the first requested export is written.
    Assert-Rejected { & $lens -FromJson $a -ExportHtml $html -ExportJson "$work/./Northwind.json" } 'same file'
    Assert-Rejected { & $lens -Compare "$a,$b" -NoHtml -ExportDiffJson $a } 'same file'
    Assert-Rejected { & $lens -FromJson $b -Baseline $a -NoHtml -AuditLog $a } 'same file'
    Assert-Rejected { & $lens -FromJson $a -NoHtml -ExportCsv $json -ExportJson $json } 'same file'
    Assert-Rejected { & $lens -FromJson $a -NoHtml -ExportJson $json -AuditLog $json } 'same file'
    Assert-Rejected { & $lens -FromJson $a -ExportHtml $html -ExportLLM $md -LLMMode Changes } 'two or more scopes'
    if ((Test-Path $html) -or (Test-Path $json) -or (Get-FileHash $a).Hash -ne $digest) { throw 'Preflight changed a file.' }

    & $lens -Compare @($a,$b) -ExportHtml $html -ExportJson $json -AuditLog $audit
    $outputs = (Get-Content -Raw $audit | ConvertFrom-Json).outputs
    if ($outputs.Count -ne 2) { throw 'Expected two audited files.' }
    foreach ($o in $outputs) {
        if ($o.bytes -ne (Get-Item $o.path).Length -or $o.sha256 -ne (Get-FileHash $o.path).Hash) { throw 'Audit file metadata mismatch.' }
    }
    $saved = Get-Content -Raw $json | ConvertFrom-Json
    if ([datetime]$saved.devices[0].Device.SnapshotTime -ne [datetime]'2026-02-14T09:00:00Z' -or
        [datetime]$saved.devices[1].Device.SnapshotTime -ne [datetime]'2026-03-15T10:00:00Z') { throw 'Capture times changed.' }
    if ((Get-Content -Raw $json) -match 'unrelated\.invalid') { throw 'Arbitrary portal destination retained.' }
    & $lens -FromJson $html -NoHtml -ExportJson $json -ExportLLM $md -LLMAnonymize
    $review = Get-Content -Raw $md
    if ($review -match 'PRIVATE_|Contoso|Northwind' -or $review -notmatch 'Reported=10 errors') { throw 'Incorrect review projection.' }
    $again = Get-Content -Raw $json | ConvertFrom-Json
    if ($again.devices[0].Settings[0].Key -ne 'test' -or $again.sourceReports.Count -ne 2 -or
        $again.sourceReports[0].fastMode -or !$again.sourceReports[1].fastMode -or
        $again.sourceReports[1].environment -ne 'USGov' -or $again.sourceReports[1].scopeIndexes[0] -ne 1 -or
        ($again.sourceReports[1].warningIndexes -join ',') -ne '2,1') { throw 'Source metadata lost in HTML round trip.' }
    & $lens -FromJson @($a,$b) -NoHtml -ExportLLM $md -LLMMode Troubleshooting
    $review = Get-Content -Raw $md
    if ($review -match 'PRIVATE_|Healthy|Contoso baseline' -or $review -notmatch 'Northwind baseline') { throw 'False troubleshooting result.' }

    # Keep the repository's device matching and conflict normalization when source metadata is present.
    $other = Join-Path $work 'other.json'
    $fleet = Join-Path $work 'fleet.json'
    $alt = Get-Content -Raw $b | ConvertFrom-Json
    $alt.devices[0].Device.DeviceName = 'PC-200'
    $alt.tenantName = 'Unrelated'
    $alt | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $other
    $target = Get-Content -Raw $b | ConvertFrom-Json
    $target.devices[0] | Add-Member Conflicts @(@{Key='test'; Kind='DefenderMerge'; Sources=@()})
    $target | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $b
    & $lens -FromJson @($other,$b) -NoHtml -ExportJson $fleet
    & $lens -Compare @($a,$fleet) -NoHtml -ExportJson $json
    $pair = Get-Content -Raw $json | ConvertFrom-Json
    if ($pair.devices[1].Device.DeviceName -notlike 'PC-100*' -or
        $pair.devices[1].Conflicts[0].Kind -cne 'additive-merge' -or
        $pair.sourceReports[1].tenantName -ne 'Contoso' -or !$pair.sourceReports[1].fastMode) {
        throw 'Matching a non-first device lost its source or changed the conflict classification.'
    }

    $bad = Join-Path $work 'invalid.json'
    foreach ($text in '{', '{}', '{"devices":[{}]}', '{"devices":[{"Device":{},"Settings":[[0,0,"PRIVATE_DATA"]]}]}') {
        Set-Content -LiteralPath $bad -Value $text
        Assert-Rejected { & $lens -FromJson $bad -NoHtml -ExportLLM $md } 'Cannot parse|Invalid'
    }
    if ((Get-Content -Raw $md) -cne $review) { throw 'Invalid import overwrote a good file.' }
    Set-Content -LiteralPath $bad -Value '{"schema":9,"devices":[]}'
    Assert-Rejected { & $lens -FromJson $bad -NoHtml -FailOnConflict } 'Cannot evaluate CI gates'

    $reserved = Join-Path $work 'merged.part002.md'
    & $lens -FromJson $a -NoHtml -ExportLLM $md -LLMMaxTokens 1 -AuditLog $reserved
    $split = Get-Content -Raw $reserved | ConvertFrom-Json
    if ($split.outputs.Count -lt 2 -or $split.outputs.path -contains $reserved) { throw 'Markdown parts collided with the audit log.' }
    $review = Get-Content -Raw $md

    # Check actual process exit codes, including the direction of a comparison.
    $pwsh = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    & $pwsh -NoProfile -NonInteractive -InputFormat None -File $lens -FromJson $a -NoHtml -FailOnReportedError | Out-Null
    if ($LASTEXITCODE -ne 2) { throw 'A positive error count did not trip the gate.' }
    & $pwsh -NoProfile -NonInteractive -InputFormat None -File $lens -Compare "$a,$b" -NoHtml -FailOnReportedError | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Baseline errors or script output tripped the target gate.' }

    # Regression: `pwsh -File IntuneLens.ps1` must not hang when stdin is an open redirected pipe.
    $openPsi = [System.Diagnostics.ProcessStartInfo]::new()
    $openPsi.FileName = $pwsh
    $openPsi.UseShellExecute = $false
    $openPsi.RedirectStandardInput = $true
    $openPsi.RedirectStandardOutput = $true
    $openPsi.RedirectStandardError = $true
    foreach ($arg in @('-NoProfile', '-NonInteractive', '-File', $lens, '-FromJson', $a, '-NoHtml')) {
        [void]$openPsi.ArgumentList.Add($arg)
    }
    $openProc = [System.Diagnostics.Process]::Start($openPsi)
    try {
        $openOutTask = $openProc.StandardOutput.ReadToEndAsync()
        $openErrTask = $openProc.StandardError.ReadToEndAsync()
        $exitedCleanly = $openProc.WaitForExit(15000)
        if (-not $exitedCleanly) {
            try { $openProc.Kill($true) } catch { }
            throw 'IntuneLens.ps1 -File hung for >15s when stdin remained an open redirected pipe.'
        }
        $openErr = $openErrTask.GetAwaiter().GetResult()
        $null = $openOutTask.GetAwaiter().GetResult()
        if ($openProc.ExitCode -ne 0) {
            throw ("IntuneLens.ps1 -File failed under open stdin (exit {0}): {1}" -f $openProc.ExitCode, $openErr)
        }
    }
    finally {
        try { $openProc.StandardInput.Close() } catch { }
        $openProc.Dispose()
    }

    . $lens
    foreach ($value in 'Failed · 0 errors', '2 errors', 'Non-compliant', 'NotCompliant', '1,000 errors', 'scriptError', 'uninstallFailed') {
        if (!(Test-LensReportedFailure $value)) { throw "Missed failure '$value'." }
    }
    foreach ($value in '0 errors', 'No errors', 'Succeeded · output: Error', 'not in device report', 'Compliant') {
        if (Test-LensReportedFailure $value) { throw "False positive '$value'." }
    }
    $rows = @{ Policies = @(@{ SettingStatus = @(@{ Status='Error' }, @{ Status='Failed' }) })
               Apps = @(@{ Reported = @{ InstallState='Installed'; Mismatch=$true } }) }
    $gate = Test-LensCiGates -Results @($rows) -FailOnReportedError $true
    if ($gate.ReportedErrors -ne 2 -or $gate.ExitCode -ne 2) { throw 'Count each affected policy or app once.' }
    if ($IsWindows) {
        $lock = [IO.File]::OpenRead($md)
        try { Assert-Rejected { Write-LensPrivateFile -Path $md -Content 'incomplete' } 'access|process|sharing|used|Move' }
        finally { $lock.Dispose() }
        if ((Get-Content -Raw $md) -cne $review -or !(Get-Acl $md).AreAccessRulesProtected) { throw 'Locked report changed or lost its ACL.' }
    }
    if (Get-ChildItem -LiteralPath $work -Filter '.intunelens-*.tmp' -Force) { throw 'Leftover staged file.' }
    Write-Host 'Reliability tests passed.'
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
