#Requires -Version 7.4
# Standalone regression test. Uses synthetic snapshots only.
$ErrorActionPreference = 'Stop'
$lens = Join-Path $PSScriptRoot '..' 'IntuneLens.ps1'
$work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-test-').FullName

function New-TestSnapshot([string]$Name) {
    $path = Join-Path $work "$Name.json"
    $body = "Write-Output 'PRIVATE_BODY_$Name'"
    @{
        schema = 9
        query = 'Test'
        devices = @(@{
            Device = @{ DeviceName = 'PC'; SerialNumber = 'TEST'; Scope = 'device' }
            Policies = @(@{ PolicyId = 'p'; Name = 'Setup'; FamilyLabel = 'Platform Script'; Via = 'All devices' })
            Settings = @(
                @{ PolicyId = 'p'; PolicyName = 'Setup'; Key = 'script:p:scriptContent'; Setting = 'Script content (Setup.ps1)'
                   Value = $body; CompareValue = "PRIVATE_BODY_compare"; Category = 'Script body'; ConflictKeys = @('shared') }
                @{ PolicyId = 'p'; Key = 'compliance:p:scriptBody'; Value = $body }
                @{ PolicyId = 'p'; Key = 'script:p:detectionScriptContent'; Value = $body }
                @{ PolicyId = 'p'; Key = 'normal'; Setting = 'Ordinary setting'; Value = 'Keep this setting' }
            )
            Shadow = @(@{ PolicyId = 'r'; Key = 'remediation:r:remediationScriptContent'; Status = 'ManagedByConfigMgr'; Value = $body })
            Conflicts = @(@{ Key = 'shared'; Kind = 'conflict'; Sources = @(
                @{ PolicyId = 'p'; Value = $body }, @{ PolicyId = 'other'; Value = 'Keep this source' }
            ) })
            Apps = @(@{ Id = 'app'; Name = 'Test app'; Info = @(
                @{ Label = 'Install script (PowerShell)'; Value = $body }
                @{ Label = 'Uninstall script (PowerShell)'; Value = $body }
                @{ Label = 'Detection rules'; Value = "File: test.exe - exists`nPowerShell script (runs as system)`n$body" }
                @{ Label = 'Requirement rules'; Value = "Registry: Test - exists" }
            ) })
        })
    } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path
    return $path
}

function Assert-Excluded($Value, $Source) {
    if ($Value -match 'PRIVATE_BODY') { throw "$Source contains script content" }
}

try {
    $a = New-TestSnapshot 'A'
    $b = New-TestSnapshot 'B'
    $out = @{
        ExportJson = Join-Path $work 'result.json'
        ExportCsv = Join-Path $work 'result.csv'
        ExportHtml = Join-Path $work 'result.html'
    }
    $rows = & $lens -FromJson $a -ExcludeScriptBodies -PassThru @out
    foreach ($file in $out.Values) { Assert-Excluded (Get-Content -LiteralPath $file -Raw) $file }
    Assert-Excluded ($rows | ConvertTo-Json -Depth 30) 'PassThru'
    $saved = Get-Content -LiteralPath $out.ExportJson -Raw | ConvertFrom-Json
    $d = $saved.devices[0]
    if (!$saved.excludedScriptBodies -or $d.Settings[0].Value -notmatch 'SHA-256: [0-9a-f]{12}') { throw 'Missing exclusion metadata' }
    if ($d.Settings[3].Value -ne 'Keep this setting' -or $d.Conflicts[0].Sources[1].Value -ne 'Keep this source' -or
        $d.Apps[0].Info[3].Value -ne 'Registry: Test - exists') { throw 'Unrelated data changed' }

    $diff = Join-Path $work 'diff.json'
    foreach ($mode in @(@{ Compare = @($a, $b) }, @{ FromJson = $b; Baseline = $a })) {
        $rows = & $lens @mode -ExcludeScriptBodies -RedactSecrets -PassThru -NoHtml -ExportDiffJson $diff
        Assert-Excluded ($rows | ConvertTo-Json -Depth 30) 'Comparison'
        $text = Get-Content -LiteralPath $diff -Raw
        Assert-Excluded $text 'Diff JSON'
        if (!(ConvertFrom-Json $text).Summary.hasDrift) { throw 'Changed script went undetected' }
        Remove-Item -LiteralPath $diff
    }

    $again = & $lens -FromJson $out.ExportJson -NoHtml -PassThru -ExcludeScriptBodies
    if ($again.Settings[0].Value -cne $d.Settings[0].Value) { throw 'Repeated exclusion changed a stub' }
    $mixed = Join-Path $work 'mixed.json'
    & $lens -FromJson @($out.ExportJson, $a) -NoHtml -ExportJson $mixed
    $merged = Get-Content -LiteralPath $mixed -Raw | ConvertFrom-Json
    if ($merged.excludedScriptBodies -or $merged.devices[1].Settings[0].Value -notmatch 'PRIVATE_BODY_A') { throw 'Incorrect mixed snapshot handling' }
    $legacy = Get-Content -LiteralPath $a -Raw | ConvertFrom-Json
    $legacy | Add-Member excludedScriptBodies $true
    $legacy | Add-Member settingDefs @(, @('script:p:scriptContent', 'Script content', 'Script body', '', ''))
    $legacy.devices[0].Settings = @(, @(0, 0, 'PRIVATE_BODY_compressed', @{ ConflictKeys = @('shared') }))
    $legacyFile = Join-Path $work 'legacy.json'
    $legacy | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $legacyFile
    $repaired = & $lens -FromJson $legacyFile -NoHtml -PassThru
    Assert-Excluded ($repaired | ConvertTo-Json -Depth 30) 'Previously flagged snapshot'
    if ($repaired.Settings[0].Value -notmatch 'SHA-256:') { throw 'Compressed row lost' }

    $label = 'Setup: Test (./Vendor/Test)'
    $legacy.devices[0].Conflicts = @()
    $legacy | Add-Member decryptedOmaSettings @($label)
    $legacy | Add-Member omaSecretKeys @('p|oma:./vendor/test')
    $legacy.devices[0].Settings = @(@{
        PolicyId = 'p'; PolicyName = 'Setup'; Key = 'oma:./Vendor/Test'
        Setting = 'Custom OMA-URI: Test (./Vendor/Test)'; Value = 'PRIVATE_OMA'
    })
    $legacy | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $legacyFile
    $log = & $lens -FromJson $a -Baseline $legacyFile -NoHtml -ExportJson $mixed 6>&1 | Out-String
    $combined = Get-Content -LiteralPath $mixed -Raw | ConvertFrom-Json
    if ($combined.decryptedOmaSettings[0] -ne $label -or $log -notmatch 'contains decrypted OMA-URI' -or
        $log -match 'PRIVATE_OMA') { throw 'Baseline warning missing or unsafe' }
    $log = & $lens -FromJson $a -Baseline $legacyFile -RedactSecrets -NoHtml -ExportJson $mixed 6>&1 | Out-String
    if ($log -match 'contains decrypted OMA-URI' -or (Get-Content -LiteralPath $mixed -Raw) -match 'PRIVATE_OMA') {
        throw 'Redacted baseline still marked sensitive or contains plaintext'
    }

    Write-Host 'Script exclusion and OMA-URI warning tests passed.'
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
