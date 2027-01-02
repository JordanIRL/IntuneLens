#Requires -Version 7.4
# Synthetic snapshots only. No Graph connection, external modules or tenant files.
$ErrorActionPreference = 'Stop'
$lens = Join-Path $PSScriptRoot '..' 'IntuneLens.ps1'
$work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-markdown-').FullName
function Read-Review([string]$Name) {
    $text = Get-Content -Raw -LiteralPath (Join-Path $work "$Name.md")
    if ($text -match 'PRIVATE_|<script|__DATA__') { throw "Unexpected sensitive or template data in $Name" }
    return $text
}
try {
    $device = @{
        Device = @{ DeviceName = 'DEV-TEST'; SerialNumber = 'SN987'; Scope = 'device'; PrimaryUser = 'test@sample.invalid' }
        Policies = @(
            @{ PolicyId = 'p'; Name = 'SampleCo baseline'; Area = 'security'; FamilyLabel = 'Endpoint Security'
               Status = 'Applies'; Reported = 'Failed'; Via = 'DEV-TEST SN987 test@sample.invalid'
               Applicability = @('Windows 11'); SettingStatus = @(@{ Setting='Real time'; Status='Error'; Detail='code 42' })
               AssignmentDetail = @(
                   @{ Mode='Include'; Target='Group: Pilot'; GroupId='g'; FilterMode='exclude'; Filter='Old OS'; Hit='Yes' }
                   @{ Mode='Exclude'; Target='Group: Lab'; GroupId='g2' }
               ) }
            @{ PolicyId = 'p2'; Name = 'Wallpaper'; FamilyLabel = 'Settings Catalog'; Status='Applies'
               AssignmentDetail = @(@{ Mode='Include'; Target='Group: Pilot'; GroupId='g' }) }
        )
        Settings = @(
            @{ PolicyId='p'; Setting='Real time'; Key='real'; Category='Defender'; Value='On' }
            @{ PolicyId='p'; Setting='Script'; Key='script:p:scriptContent'; Value='PRIVATE_SCRIPT'; ConflictKeys=@('alias') }
            @{ PolicyId='p2'; Setting='Background'; Key='bg'; Value='Blue' }
            @{ PolicyId='p3'; PolicyName='Third'; Setting='Other source'; Key='alias'; Value='Allowed' }
            @{ PolicyId='p2'; Setting='Other'; Key='oma:test'; Value='PRIVATE_OMA'; ConflictKeys=@('alias') }
        )
        Shadow = @(
            @{ PolicyId='p'; Key='compliance:p:scriptBody'; Value='PRIVATE_SHADOW' }
            @{ PolicyId='p2'; Setting='Theme'; Key='theme'; Value='Light'; Status='ManagedByConfigMgr' }
        )
        Conflicts = @(@{ Key='alias'; Kind='conflict'; Setting='Conflicting setting'; Sources=@(
            @{ PolicyId='p'; Value='PRIVATE_SCRIPT' }, @{ PolicyId='p2'; Value='PRIVATE_OMA' }, @{ PolicyId='p3'; Policy='Third'; Value='Allowed' }
            @{ PolicyId='missing'; Policy='Removed'; Value='PRIVATE_ORPHAN' }
        ) })
        Apps = @(
            @{ AppId='a'; Name='Broken app'; Status='Applies'; Reported=@{ InstallState='Failed' }
               Info=@(@{ Label='Detection rules'; Value='PRIVATE_RULE' })
               Relationships=@(@{ Relation='Depends on'; TargetId='b'; TargetName='Helper'; Type='autoInstall' }) }
            @{ AppId='b'; Name='Helper'; Relationships=@(@{ Relation='Depends on'; TargetId='a'; TargetName='Broken app' }) }
            @{ AppId='c'; Name='Healthy app'; Reported=@{ InstallState='Installed' } }
        )
        DefaultCompliance = @{ SecureByDefault=$false }
        ConditionalAccess = @(@{ Name='Require compliance'; State='Enabled'; Outcome='Not satisfied'; GrantControls=@('compliantDevice') })
    }
    $snap = @{ schema=9; tenantName='SampleCo'; query='PRIVATE_QUERY'; devices=@($device); telemetry=@{ sample='PRIVATE_DEBUG' } }
    $a = Join-Path $work 'a.json'
    $b = Join-Path $work 'b.json'
    $html = Join-Path $work 'a.html'
    $snap | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $a
    $device.Settings[0].Value = 'Off'
    $snap | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $b
    $rows = & $lens -FromJson $a -ExportHtml $html -ExportLLM "$work/full.md" -LLMAnonymize -PassThru
    if ($rows.Settings[1].Value -ne 'PRIVATE_SCRIPT' -or $rows.Device.DeviceName -ne 'DEV-TEST') { throw 'Export mutated original data' }
    $full = Read-Review full
    if ($full -match 'DEV-TEST|SampleCo|SN987|test@sample.invalid' -or [regex]::Matches($full,'Group: Pilot').Count -ne 1) { throw 'Masking or group reuse failed' }
    foreach ($s in 'Include G1','Exclude G2','FilterMode=exclude','Old OS','Reported=Failed','code 42','Windows 11','P3 = Allowed','Removed = [withheld]',
        'Real time = On','[shadow] Theme = Light','Healthy app','SecureByDefault=False','Require compliance','compliantDevice') {
        if (!$full.Contains($s)) { throw "Full export missing $s" }
    }
    & $lens -FromJson $html -NoHtml -ExportLLM "$work/security.md" -LLMMode Security
    $security = Read-Review security
    if ($security -match 'Background = Blue|Healthy app' -or $security -notmatch 'Real time = On' -or $security -notmatch 'SampleCo baseline') { throw 'Security scope or HTML import failed' }
    & $lens -FromJson $a -NoHtml -ExportLLM "$work/triage.md" -LLMMode Troubleshooting
    $triage = Read-Review triage
    if ($triage -match 'Healthy app' -or $triage -notmatch 'Broken app' -or $triage -notmatch '## A2 Helper') { throw 'Triage or dependency traversal failed' }
    & $lens -Compare @($html,$b) -NoHtml -ExportLLM "$work/diff.md" -LLMMode Changes -LLMAnonymize
    $diff = Read-Review diff
    if ($diff -notmatch 'Before .*Real time = On' -or $diff -notmatch 'After .*Real time = Off' -or $diff -match 'Background|DEV-TEST|Healthy app') { throw 'Incorrect changes' }
    & $lens -FromJson @($a,$a) -NoHtml -ExportLLM "$work/same.md" -LLMMode Changes
    if ((Read-Review same) -notmatch 'No differences') { throw 'Incorrect unchanged result' }
    & $lens -FromJson @($a,$b) -NoHtml -ExportLLM "$work/split.md" -LLMMaxTokens 200 -AuditLog "$work/log.jsonl"
    $outputs = (Get-Content -Raw "$work/log.jsonl" | ConvertFrom-Json).outputs
    if ($outputs.Count -lt 2 -or !(Test-Path "$work/split.part002.md")) { throw 'Missing split output' }
    $all = foreach ($file in $outputs) {
        if ((Get-FileHash -LiteralPath $file.path).Hash -ne $file.sha256) { throw 'Audit digest mismatch' }
        Read-Review ([IO.Path]::GetFileNameWithoutExtension($file.path))
    }
    if ([regex]::Matches(($all -join ' '),'Healthy app').Count -ne 1) { throw 'Lost or duplicated shared app across parts' }
    # Shared Contoso data: identities are masked, and defaults or missing values never read as configured.
    # HtmlViewer.Tests.mjs checks the browser export against the same file.
    $fixture = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixtures' 'contoso-ai-export.json') -Encoding utf8 | ConvertFrom-Json
    $contoso = Join-Path $work 'contoso.json'
    $fixture.snapshot | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $contoso
    & $lens -FromJson $contoso -NoHtml -ExportLLM "$work/contoso-full.md" -LLMAnonymize -LLMMaxTokens 0
    & $lens -FromJson $contoso -NoHtml -ExportLLM "$work/contoso-security.md" -LLMAnonymize -LLMMode Security -LLMMaxTokens 0
    & $lens -FromJson $contoso -NoHtml -ExportLLM "$work/contoso-raw.md" -LLMMaxTokens 0
    $masked = Read-Review contoso-full
    $lines = @($masked -split '\r?\n' -creplace '^SecureByDefault=False', 'SecureByDefault=false')
    foreach ($line in $fixture.expected) { if ($lines -cnotcontains $line) { throw "Contoso export missing: $line" } }
    foreach ($text in $masked, (Read-Review contoso-security)) {
        foreach ($s in $fixture.hidden) { if ($text.Contains($s, [StringComparison]::OrdinalIgnoreCase)) { throw "Contoso export must not contain: $s" } }
    }
    if (@($lines | Where-Object { $_.StartsWith('- No included group') }).Count -ne 1) { throw 'A policy whose assignments were only partly read must not be called exclusion-only' }
    $raw = Read-Review contoso-raw
    if ($raw.Contains('eyJ') -or !$raw.Contains('Megan Bowen') -or !$raw.Contains('lmAndNltm (template default')) { throw 'Without masking only tokens stay withheld, and defaults are still marked' }
    Write-Host 'Markdown export tests passed.'
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
