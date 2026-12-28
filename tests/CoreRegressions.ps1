#Requires -Version 7.4
<#
.SYNOPSIS
    Offline PowerShell regression test suite for Intune Lens core engine, CLI, caching,
    simulation, filter evaluation, ADMX conflicts, CI gates, redaction, and Graph resilience.
.DESCRIPTION
    100% offline using synthetic data and in-process mocks only. No Microsoft Graph sign-in
    or external modules required.
#>
[CmdletBinding()]
param()

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

$script:RepoRoot       = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$script:LensScriptPath = Join-Path $script:RepoRoot 'IntuneLens.ps1'
$script:PwshExe        = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })

$script:Results = [System.Collections.Generic.List[object]]::new()

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & $Body
        $sw.Stop()
        [void]$script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $true; Ms = $sw.ElapsedMilliseconds; Error = '' })
        Write-Host ("  [PASS] {0} ({1}ms)" -f $Name, $sw.ElapsedMilliseconds) -ForegroundColor Green
    }
    catch {
        $sw.Stop()
        $msg = $_.Exception.Message
        [void]$script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $false; Ms = $sw.ElapsedMilliseconds; Error = $msg })
        Write-Host ("  [FAIL] {0} ({1}ms)`n         -> {2}" -f $Name, $sw.ElapsedMilliseconds, $msg) -ForegroundColor Red
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Message = 'Expected condition to be true.')
    if (-not $Condition) { throw $Message }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Message = '')
    $ok = ($null -eq $Actual -and $null -eq $Expected) -or
          ($null -ne $Actual -and $null -ne $Expected -and $Actual -ceq $Expected)
    if (-not $ok -and $Actual -isnot [string] -and $Expected -isnot [string]) {
        $ok = ($null -ne $Actual -and $null -ne $Expected -and $Actual -eq $Expected)
    }
    if (-not $ok) {
        $prefix = if ($Message) { "$Message -- " } else { '' }
        throw ("{0}Expected '{1}', got '{2}'" -f $prefix, $Expected, $Actual)
    }
}

function Assert-Match {
    param([AllowEmptyString()][string]$Text, [string]$Pattern, [string]$Message = '')
    if ($Text -notmatch $Pattern) {
        $prefix = if ($Message) { "$Message -- " } else { '' }
        throw ("{0}Text did not match /{1}/. Actual: '{2}'" -f $prefix, $Pattern, $Text)
    }
}

function Assert-NotMatch {
    param([AllowEmptyString()][string]$Text, [string]$Pattern, [string]$Message = '')
    if ($Text -match $Pattern) {
        $prefix = if ($Message) { "$Message -- " } else { '' }
        throw ("{0}Text unexpectedly matched /{1}/." -f $prefix, $Pattern)
    }
}

function Invoke-LensCli {
    param([string[]]$Arguments)
    $out = & $script:PwshExe -NoProfile -NonInteractive -InputFormat None -File $script:LensScriptPath @Arguments 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output   = ($out | Out-String)
    }
}

function New-HttpErrorRecord {
    param([int]$StatusCode, [string]$Message = '')
    $text = if ($Message) { "HTTP/1.1 $StatusCode $Message" } else { "HTTP/1.1 $StatusCode Error" }
    $ex = [System.Net.Http.HttpRequestException]::new($text)
    return [System.Management.Automation.ErrorRecord]::new($ex, "Http$StatusCode", [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
}

# Dot-source IntuneLens.ps1 once for in-process unit tests
. $script:LensScriptPath

Write-Host "`n[CoreRegressions.ps1: Offline Core, CLI, Cache, Simulation & Graph Resilience]" -ForegroundColor Cyan

#region ---------- 1. Schema v7 & v8 Snapshot Loading ---------------------------------------

Test-Case 'Schema v7, Schema v8 (compressed), and raw single-device JSON load via Import-LensJsonSnapshot' {
    $work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-schema-').FullName
    try {
        # Schema v7: SettingRows, legacy conflict kinds, string warnings, no sourceReports
        $v7Path = Join-Path $work 'v7.json'
        @{
            schema = 7; tenantName = 'LegacyCo'; warnings = @('Old warning')
            devices = @(@{
                Device = @{
                    DeviceName = 'V7-PC'; SerialNumber = 'SN-V7'; Scope = 'device'
                    DefaultCompliance = @{ SecureByDefault = $true; CheckinThresholdDays = 30 }
                    ConditionalAccess = @(@{ Id = 'ca-1'; Name = 'Require Compliant'; State = 'Enabled'; Outcome = 'Satisfied' })
                }
                Policies = @(@{ PolicyId = 'p7'; Name = 'Legacy Baseline'; Family = 'legacy'; Status = 'Applies' })
                SettingRows = @(@{ PolicyId = 'p7'; Key = 'k7'; Setting = 'Firewall'; Value = 'On'; Conflict = 'defenderMerge' })
                Conflicts = @(
                    @{ Key = 'k7'; Kind = 'defenderMerge'; Setting = 'Firewall'; Sources = @() },
                    @{ Key = 'k8'; Kind = 'complianceUnion'; Setting = 'MinLen'; Sources = @() }
                )
            })
        } | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $v7Path

        $imp7 = Import-LensJsonSnapshot -Path $v7Path
        Assert-Equal ([int]$imp7.Schema) 7 'Schema v7 number should be preserved'
        Assert-Equal @($imp7.Devices).Count 1
        Assert-Equal $imp7.Devices[0].Settings[0].Key 'k7' 'Schema v7 SettingRows must normalize to Settings'
        Assert-Equal $imp7.Devices[0].Conflicts[0].Kind 'additive-merge'
        Assert-Equal $imp7.Devices[0].Conflicts[1].Kind 'compliance-union'

        # Schema v8: compressed settingDefs + USGov environment
        $v8Path = Join-Path $work 'v8.json'
        @{
            schema = 8; environment = 'USGov'; tenantName = 'GovCo'
            settingDefs = @(, @('k_v8', 'BitLocker', 'Security', '', ''))
            devices = @(@{
                Device = @{ DeviceName = 'V8-GOV'; Scope = 'device' }
                Policies = @(@{ PolicyId = 'p8'; Name = 'Gov Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Via = 'All devices' })
                Settings = @(, @(0, 0, 'Enabled', @{ Conflict = 'CONFLICT' }))
            })
        } | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $v8Path

        $imp8 = Import-LensJsonSnapshot -Path $v8Path
        Assert-Equal ([int]$imp8.Schema) 8
        Assert-Equal $imp8.Environment 'USGov'
        Assert-Equal $imp8.Devices[0].Settings[0].Key 'k_v8'
        Assert-Equal $imp8.Devices[0].Settings[0].PolicyId 'p8'
        Assert-Equal $imp8.Devices[0].Settings[0].Value 'Enabled'

        # Raw single-device JSON (no outer envelope)
        $rawPath = Join-Path $work 'raw.json'
        @{
            Device = @{ DeviceName = 'RAW-PC'; Scope = 'device' }
            Policies = @(@{ PolicyId = 'pr'; Name = 'Raw Pol'; Status = 'Applies' })
            Settings = @(@{ PolicyId = 'pr'; Key = 'kr'; Setting = 'Raw Setting'; Value = 'Yes' })
        } | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $rawPath

        $impRaw = Import-LensJsonSnapshot -Path $rawPath
        Assert-Equal @($impRaw.Devices).Count 1
        Assert-Equal $impRaw.Devices[0].Device.DeviceName 'RAW-PC'
        Assert-Equal $impRaw.Devices[0].Settings[0].Value 'Yes'
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

#endregion

#region ---------- 2. Group & User Simulations ----------------------------------------------

Test-Case 'Group & User What-If simulations (-SimulateAddGroup/-SimulateRemoveGroup/Device vs User/-User)' {
    try {
        Reset-LensCorpusCaches
        $gDevOld = '00000000-0000-0000-0000-000000001001'
        $gDevNew = '00000000-0000-0000-0000-000000001002'
        $gUsrAdd = '00000000-0000-0000-0000-000000001003'
        $script:GroupNameCache[$gDevOld] = 'Legacy Device Group'
        $script:GroupNameCache[$gDevNew] = 'Pilot Device Group'
        $script:GroupNameCache[$gUsrAdd] = 'Finance Users'

        $md = @{
            id = '00000000-0000-0000-0000-000000000051'; deviceName = 'SIM-PC01'; serialNumber = 'SN-SIM'
            operatingSystem = 'Windows'; osVersion = '10.0.22631.4317'; complianceState = 'compliant'
        }
        $baseCtx = [pscustomobject]@{
            ManagedDevice = $md; DirectoryId = '00000000-0000-0000-0000-000000000061'
            DeviceGroupIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($gDevOld), [StringComparer]::OrdinalIgnoreCase)
            UserGroupIds   = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            DeviceGroupsResolved = $true; UserGroupsResolved = $true; HasPrimaryUser = $true
            EvaluatedUserId = '00000000-0000-0000-0000-000000000091'; EvaluatedUser = 'alex@contoso.com'; EvaluatedUserIsOverride = $false
        }

        # Verify New-SimulatedDeviceContext does not mutate BaseContext
        $devSimCtx = New-SimulatedDeviceContext -BaseContext $baseCtx -AddGroupIds @($gDevNew) -RemoveGroupIds @($gDevOld) -Target 'Device'
        Assert-True ($baseCtx.DeviceGroupIds.Contains($gDevOld) -and -not $baseCtx.DeviceGroupIds.Contains($gDevNew)) 'BaseContext DeviceGroupIds must not be mutated'
        Assert-True ($devSimCtx.DeviceGroupIds.Contains($gDevNew) -and -not $devSimCtx.DeviceGroupIds.Contains($gDevOld)) 'Simulated DeviceGroupIds mismatch'

        $usrSimCtx = New-SimulatedDeviceContext -BaseContext $baseCtx -AddGroupIds @($gUsrAdd) -Target 'User'
        Assert-True ($usrSimCtx.UserGroupIds.Contains($gUsrAdd) -and -not $baseCtx.UserGroupIds.Contains($gUsrAdd)) 'Simulated UserGroupIds mismatch'

        $corpus = [pscustomobject]@{
            policies = @(
                [pscustomobject]@{
                    Id = 'pol-old'; Name = 'Legacy Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0')
                    Assignments = @([pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = $gDevOld; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                    Settings = @([pscustomobject]@{ Key = 'k_old'; Setting = 'Old Setting'; Value = '1'; Category = 'General' }); TargetApps = @()
                },
                [pscustomobject]@{
                    Id = 'pol-new'; Name = 'Pilot BitLocker'; Family = 'catalog'; FamilyLabel = 'Endpoint Security - Disk Encryption'; Platform = 'windows'; ScopeTags = @('0')
                    Assignments = @([pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = $gDevNew; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                    Settings = @([pscustomobject]@{ Key = 'k_new'; Setting = 'Require Encryption'; Value = '1'; Category = 'BitLocker' }); TargetApps = @()
                },
                [pscustomobject]@{
                    Id = 'pol-usr'; Name = 'Finance User Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0')
                    Assignments = @([pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = $gUsrAdd; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                    Settings = @([pscustomobject]@{ Key = 'k_usr'; Setting = 'User Banner'; Value = 'Finance'; Category = 'General' }); TargetApps = @()
                }
            )
            apps = @(); assignedItems = @(); filters = @()
        }

        & {
            function Resolve-GroupNames { param([string[]]$Ids) }
            $pre = @{ $md.id = $baseCtx }
            $simSpecDev = [pscustomobject]@{
                Active = $true
                AddGroups = @(@{ id = $gDevNew; name = 'Pilot Device Group' })
                RemoveGroups = @(@{ id = $gDevOld; name = 'Legacy Device Group' })
                AddIds = @($gDevNew); RemoveIds = @($gDevOld)
            }
            $origFast = $script:FastMode
            $script:FastMode = $true
            try {
                $devRun = Invoke-GroupWhatIfSimulation -Targets @($md) -Corpus $corpus -SimSpec $simSpecDev -SimTarget 'Device' -PreResolvedContexts $pre
                Assert-Equal @($devRun.Results).Count 2
                Assert-Equal $devRun.Results[0].Device.DeviceName 'SIM-PC01 (Live)'
                Assert-Equal $devRun.Results[1].Device.DeviceName 'SIM-PC01 (Simulated)'
                Assert-Equal ([bool]$devRun.DiffReport.Summary.hasDrift) $true
                Assert-Equal ($devRun.Results[0].Policies | Where-Object { $_.PolicyId -eq 'pol-old' }).Status 'Applies'
                Assert-Equal ($devRun.Results[1].Policies | Where-Object { $_.PolicyId -eq 'pol-new' }).Status 'Applies'
                Assert-True ($null -eq ($devRun.Results[1].Policies | Where-Object { $_.PolicyId -eq 'pol-old' })) 'Removed device group policy must drop out of simulated result'

                # User-target simulation + user override metadata
                $simSpecUsr = [pscustomobject]@{
                    Active = $true
                    AddGroups = @(@{ id = $gUsrAdd; name = 'Finance Users' })
                    RemoveGroups = @()
                    AddIds = @($gUsrAdd); RemoveIds = @()
                }
                $overrideUser = [pscustomobject]@{ id = '00000000-0000-0000-0000-000000000099'; userPrincipalName = 'jordan@contoso.com' }
                $usrRun = Invoke-GroupWhatIfSimulation -Targets @($md) -Corpus $corpus -OverrideUser $overrideUser -SimSpec $simSpecUsr -SimTarget 'User' -PreResolvedContexts $pre
                Assert-Equal $usrRun.Simulation.target 'User'
                Assert-Equal $usrRun.Simulation.userOverride 'jordan@contoso.com'
                Assert-Equal ($usrRun.Results[1].Policies | Where-Object { $_.PolicyId -eq 'pol-usr' }).Status 'Applies'
                Assert-Equal ($usrRun.Results[1].Policies | Where-Object { $_.PolicyId -eq 'pol-old' }).Status 'Applies'
            }
            finally {
                $script:FastMode = $origFast
            }
        }
    }
    finally {
        Reset-LensCorpusCaches
    }
}

#endregion

#region ---------- 3. InputFile & Multi-Column Pipeline Binding -----------------------------

Test-Case 'Read-LensInputFile handles CSV column precedence and TXT blank/# comment lines' {
    $work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-input-').FullName
    try {
        $csvPath = Join-Path $work 'targets.csv'
        @"
DeviceId,IntuneDeviceId,EntraDeviceId,AzureADDeviceId,SerialNumber,DeviceName
00000000-0000-0000-0000-000000000001,,00000000-0000-0000-0000-000000000099,,SN-1,PC-1
,00000000-0000-0000-0000-000000000002,,,SN-2,PC-2
,,00000000-0000-0000-0000-000000000003,,SN-3,PC-3
,,,00000000-0000-0000-0000-000000000004,SN-4,PC-4
,,,,SN-5,PC-5
,,,,,PC-6
,,,,,PC-6
"@ | Set-Content -LiteralPath $csvPath

        $csvItems = @(Read-LensInputFile -Path $csvPath)
        Assert-Equal $csvItems.Count 6 'Duplicate PC-6 should be deduplicated'
        Assert-Equal $csvItems[0].By 'id'; Assert-Equal $csvItems[0].Value '00000000-0000-0000-0000-000000000001'
        Assert-Equal $csvItems[1].By 'id'; Assert-Equal $csvItems[1].Value '00000000-0000-0000-0000-000000000002'
        Assert-Equal $csvItems[2].By 'id'; Assert-Equal $csvItems[2].Value '00000000-0000-0000-0000-000000000003'
        Assert-Equal $csvItems[3].By 'id'; Assert-Equal $csvItems[3].Value '00000000-0000-0000-0000-000000000004'
        Assert-Equal $csvItems[4].By 'serialNumber'; Assert-Equal $csvItems[4].Value 'SN-5'
        Assert-Equal $csvItems[5].By 'deviceName'; Assert-Equal $csvItems[5].Value 'PC-6'

        $txtPath = Join-Path $work 'targets.txt'
        @"
# Leading comment
   
00000000-0000-0000-0000-000000000010
# Another comment
SN-ABC123
LAPTOP-01
SN-ABC123
"@ | Set-Content -LiteralPath $txtPath

        $txtItems = @(Read-LensInputFile -Path $txtPath)
        Assert-Equal $txtItems.Count 3
        Assert-Equal $txtItems[0].By 'id'; Assert-Equal $txtItems[0].Value '00000000-0000-0000-0000-000000000010'
        Assert-Equal $txtItems[1].By 'auto'; Assert-Equal $txtItems[1].Value 'SN-ABC123'
        Assert-Equal $txtItems[2].By 'auto'; Assert-Equal $txtItems[2].Value 'LAPTOP-01'
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'Multi-column pipeline objects (DeviceId+SerialNumber+DeviceName, EntraDeviceId, AzureADDeviceId) bind without parameter-set collisions [Track A]' {
    $escapedLens = $script:LensScriptPath -replace "'", "''"
    foreach ($case in @(
        @{ Label = 'Multi-column CSV object'; Expr = "[pscustomobject]@{ DeviceId='00000000-0000-0000-0000-000000000051'; SerialNumber='SN-1'; DeviceName='PC-1' }" },
        @{ Label = 'EntraDeviceId pipeline object'; Expr = "[pscustomobject]@{ EntraDeviceId='00000000-0000-0000-0000-000000000061' }" },
        @{ Label = 'AzureADDeviceId pipeline object'; Expr = "[pscustomobject]@{ AzureADDeviceId='00000000-0000-0000-0000-000000000062' }" }
    )) {
        # Use -ExportLLM bad.txt so script fails fast at .md validation ONLY if target bound to a non-Interactive set
        $cmd = "$($case.Expr) | & '$escapedLens' -ExportLLM 'bad.txt'"
        $out = (& $script:PwshExe -NoProfile -NonInteractive -Command $cmd 2>&1) | Out-String
        Assert-NotMatch $out 'Parameter set cannot be resolved' "$($case.Label) hit ambiguous parameter-set binding error"
        Assert-Match $out 'Use a \.md filename for -ExportLLM' "$($case.Label) fell into Interactive mode instead of binding target (got: $out)"
    }
}

#endregion

#region ---------- 4. Assignment Filter Evaluation Engine -----------------------------------

Test-Case 'Test-FilterRuleLocal & Compare-FilterValue cover -eq/-ne/-in/-notIn/-startsWith/-contains/-not and null/unknown properties' {
    $md = @{
        deviceName = 'FIN-LAPTOP-01'
        manufacturer = 'Contoso'
        model = 'Contoso Book 14 Pro'
        osVersion = '10.0.22631.4317'
        skuNumber = 4
        cpuArchitecture = 'amd64'
        joinType = 'azureADJoined'
        managedDeviceOwnerType = 'company'
        enrollmentProfileName = ''
    }

    Assert-Equal (Test-FilterRuleLocal -Rule '(device.manufacturer -eq "contoso")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.manufacturer -ne "Fabrikam")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.deviceName -startsWith "FIN-")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.deviceName -notStartsWith "HR-")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.model -contains "Book 14")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.model -notContains "Surface")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.operatingSystemSKU -in ["Enterprise","Education"])' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.operatingSystemSKU -notIn ["Home","Pro"])' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule 'not (device.deviceOwnership -eq "Personal")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.deviceTrustType -eq "Microsoft Entra joined")' -Md $md) $true
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.enrollmentProfileName -eq $null)' -Md $md) $true 'Known-empty enrollmentProfileName should match -eq $null'
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.enrollmentProfileName -ne $null)' -Md $md) $false

    # Unknown / missing property -> $null (triggers server-side fallback) with 3-valued logic
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.deviceCategory -eq "Finance")' -Md $md) $null 'Missing deviceCategory must return $null (undecidable)'
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.manufacturer -eq "Contoso") or (device.deviceCategory -eq "Finance")' -Md $md) $true 'True OR null must evaluate to True'
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.manufacturer -eq "Fabrikam") and (device.deviceCategory -eq "Finance")' -Md $md) $false 'False AND null must evaluate to False'
    Assert-Equal (Test-FilterRuleLocal -Rule 'not (device.deviceCategory -eq "Finance")' -Md $md) $null 'NOT null must stay null'
}

#endregion

#region ---------- 5. Cache Integrity & Conditional Access Gating ---------------------------

Test-Case 'Cache integrity: -CacheMinutes 0 bypasses cache, SettingsUnreadable refuses reuse, reusable setting changes & cloudPcCaptured [Track A]' {
    $work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-cache-').FullName
    $origCacheMin = $CacheMinutes
    $origRefresh = $Refresh
    $origIncludeCloudPc = $script:IncludeCloudPc
    $origIncludeCa = $script:IncludeConditionalAccess
    try {
        $cachePath = Join-Path $work 'test-cache.json'
        $tenantId = '00000000-0000-0000-0000-000000000001'
        $polMod = '2026-12-01T10:00:00Z'
        $nowIso = (Get-Date).ToUniversalTime().ToString('o')

        $rsOldMod = Format-GraphDate $polMod
        # Seed a valid-looking cache file with SettingsUnreadable policy, reusableSettingsMeta & cloudPcCaptured=$false
        $seedCache = [ordered]@{
            cacheVersion = $script:CorpusCacheVersion
            tenant = $tenantId
            generated = $nowIso
            isPartial = $false
            excludedScriptBodies = $false
            cloudPcCaptured = $false
            scopeTags = @{ '0' = 'Default' }
            policySetNames = @{}
            appNameById = @{}
            filters = @()
            apps = @()
            assignedItems = @()
            omaSecrets = @()
            conditionalAccessPolicies = @()
            reusableSettingsMeta = [ordered]@{
                'rs-1' = "$rsOldMod|1"
                'rs-2' = "$rsOldMod|1"
            }
            policies = @(
                [ordered]@{
                    Id = 'pol-broken'; Name = 'Broken Settings Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'
                    Platform = 'windows'; Platforms = @('windows'); Modified = '2026-12-01'; ModifiedAt = $polMod
                    ScopeTags = @('0'); Assignments = @(); Settings = @(); AssignmentsUnreadable = $false; SettingsUnreadable = $true
                },
                [ordered]@{
                    Id = 'pol-reusable'; Name = 'Reusable Ref Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'
                    Platform = 'windows'; Platforms = @('windows'); Modified = '2026-12-01'; ModifiedAt = $polMod
                    ScopeTags = @('0'); Assignments = @(); Settings = @([ordered]@{ Key = 'k1'; Setting = 'Rule'; Value = 'OldReusableVal'; Category = 'General' })
                    ReusableSettingIds = @('rs-1'); AssignmentsUnreadable = $false; SettingsUnreadable = $false
                },
                [ordered]@{
                    Id = 'pol-clean-reusable'; Name = 'Unchanged Reusable Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'
                    Platform = 'windows'; Platforms = @('windows'); Modified = '2026-12-01'; ModifiedAt = $polMod
                    ScopeTags = @('0'); Assignments = @(); Settings = @([ordered]@{ Key = 'k2'; Setting = 'Rule2'; Value = 'StableReusableVal'; Category = 'General' })
                    ReusableSettingIds = @('rs-2'); AssignmentsUnreadable = $false; SettingsUnreadable = $false
                }
            )
        }
        [System.IO.File]::WriteAllText($cachePath, ($seedCache | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))

        # 5a) Verify -CacheMinutes 0 does NOT reuse cached policies and does NOT return full-hit cache
        $script:CacheCalls = 0
        & {
            function Get-CorpusCachePath { param([string]$TenantKey) return $cachePath }
            function Import-LensStaticDefsCache { return [pscustomobject]@{ Generated = $nowIso; Templates = @{}; CategoryNames = @{ 'c1' = 'General' }; CategoryParents = @{}; Definitions = @{} } }
            function Save-LensStaticDefsCache { param($Templates, $CategoryNames, $CategoryParents, $Definitions, $Generated) }
            function Save-CorpusCache { param($TenantKey, $Corpus) $script:CacheSavedCount++ }
            function Get-LensTenantLicenseEntitlements { return [pscustomobject]@{ Checked = $true; HasWindows365 = $false } }
            function Invoke-Lens { param([string]$Uri) return @{} }
            function Get-LensPaged {
                param([string]$Uri, [string]$Activity, [switch]$IncludeCompletion)
                if ($Uri -like '*configurationPolicies*') {
                    $cfg = @(
                        @{ id = 'pol-broken'; name = 'Broken Settings Policy'; platforms = 'windows10'; lastModifiedDateTime = $polMod; roleScopeTagIds = @('0'); assignments = @() },
                        @{ id = 'pol-reusable'; name = 'Reusable Ref Policy'; platforms = 'windows10'; lastModifiedDateTime = $polMod; roleScopeTagIds = @('0'); assignments = @() },
                        @{ id = 'pol-clean-reusable'; name = 'Unchanged Reusable Policy'; platforms = 'windows10'; lastModifiedDateTime = $polMod; roleScopeTagIds = @('0'); assignments = @() }
                    )
                    return $(if ($IncludeCompletion) { [pscustomobject]@{ Items = $cfg; Complete = $true; Error = $null } } else { $cfg })
                }
                if ($Uri -like '*reusablePolicySettings*') {
                    $res = @(
                        @{ id = 'rs-1'; displayName = 'Reusable 1 (Edited)'; lastModifiedDateTime = '2026-12-20T12:00:00Z'; version = 2; settingInstance = @{} },
                        @{ id = 'rs-2'; displayName = 'Reusable 2 (Unchanged)'; lastModifiedDateTime = $polMod; version = 1; settingInstance = @{} },
                        @{ id = 'rs-unreferenced'; displayName = 'Unreferenced Tenant Reusable'; lastModifiedDateTime = '2026-12-22T00:00:00Z'; version = 1; settingInstance = @{} }
                    )
                    return $(if ($IncludeCompletion) { [pscustomobject]@{ Items = $res; Complete = $true; Error = $null } } else { $res })
                }
                return $(if ($IncludeCompletion) { [pscustomobject]@{ Items = @(); Complete = $true; Error = $null } } else { @() })
            }
            function Get-LensItemsWithAssignments {
                param([string]$Uri, [string[]]$Navigations = @('assignments'), [string]$Activity)
                return @()
            }
            function Get-LensBatchedCollections {
                param([string[]]$Urls, [string]$Activity, [int]$ChunkSize = 20)
                $map = @{}
                foreach ($u in @($Urls)) {
                    $script:FetchedUrls.Add($u) | Out-Null
                    $map[$u] = @()
                }
                return $map
            }

            $script:CacheSavedCount = 0
            $script:FetchedUrls = [System.Collections.Generic.List[string]]::new()
            $CacheMinutes = 0
            $Refresh = $false
            $null = Get-PolicyCorpus -TenantKey $tenantId
            Assert-True ($script:FetchedUrls.Count -ge 3) 'With -CacheMinutes 0, cached policies must NOT be incrementally reused (must re-fetch settings)'
            Assert-Equal $script:CacheSavedCount 0 'With -CacheMinutes 0, Save-CorpusCache must not be called'

            # 5b) With -Refresh and CacheMinutes=60:
            #     - SettingsUnreadable policy MUST be re-fetched
            #     - Edited reusable setting (rs-1) MUST invalidate pol-reusable
            #     - Unreferenced tenant reusable setting (rs-unreferenced) MUST NOT invalidate unchanged pol-clean-reusable (rs-2)
            $script:FetchedUrls.Clear()
            $CacheMinutes = 60
            $Refresh = $true
            $null = Get-PolicyCorpus -TenantKey $tenantId
            Assert-True (@($script:FetchedUrls | Where-Object { $_ -like '*pol-broken/settings*' }).Count -ge 1) 'Policy with SettingsUnreadable=$true must NOT be reused from cache'
            Assert-True (@($script:FetchedUrls | Where-Object { $_ -like '*pol-reusable/settings*' }).Count -ge 1) 'Edited reusablePolicySettings (rs-1) must invalidate referencing configurationPolicy'
            Assert-Equal (@($script:FetchedUrls | Where-Object { $_ -like '*pol-clean-reusable/settings*' }).Count) 0 'Unreferenced tenant reusable setting must NOT invalidate unchanged cached catalog policy (rs-2)'

            # 5c) Full-hit cache check must miss when -IncludeCloudPc is enabled but cache had cloudPcCaptured=$false
            $script:FetchedUrls.Clear()
            $script:IncludeCloudPc = $true
            $CacheMinutes = 60
            $Refresh = $false
            $null = Get-PolicyCorpus -TenantKey $tenantId
            Assert-True ($script:FetchedUrls.Count -ge 1) 'Cache with cloudPcCaptured=$false must NOT full-hit when -IncludeCloudPc is enabled'
        }
    }
    finally {
        $CacheMinutes = $origCacheMin
        $Refresh = $origRefresh
        $script:IncludeCloudPc = $origIncludeCloudPc
        $script:IncludeConditionalAccess = $origIncludeCa
        Reset-LensCorpusCaches
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'Resolve-DeviceResultant gates cached Conditional Access policies on $script:IncludeConditionalAccess [Track A]' {
    $origCa = $script:IncludeConditionalAccess
    try {
        Reset-LensCorpusCaches
        $md = @{
            id = '00000000-0000-0000-0000-000000000051'; deviceName = 'CA-PC01'; serialNumber = 'SN-CA'
            operatingSystem = 'Windows'; osVersion = '10.0.22631.4317'; complianceState = 'compliant'
        }
        $ctx = [pscustomobject]@{
            ManagedDevice = $md; DirectoryId = '00000000-0000-0000-0000-000000000061'
            DeviceGroupIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            UserGroupIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            DeviceGroupsResolved = $true; UserGroupsResolved = $true; HasPrimaryUser = $true
            EvaluatedUserId = '00000000-0000-0000-0000-000000000091'; EvaluatedUser = 'alex@contoso.com'; EvaluatedUserIsOverride = $false
        }
        $corpus = [pscustomobject]@{
            policies = @(); apps = @(); assignedItems = @(); filters = @()
            conditionalAccessPolicies = @(
                @{
                    id = 'ca-1'; displayName = 'Require Compliant'; state = 'enabled'
                    conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
                    grantControls = @{ operator = 'OR'; builtInControls = @('compliantDevice') }
                }
            )
        }
        & {
            function Resolve-GroupNames { param([string[]]$Ids) }
            $script:IncludeConditionalAccess = $false
            $resOff = Resolve-DeviceResultant -ManagedDevice $md -Corpus $corpus -DeviceContext $ctx -SkipReported
            Assert-Equal @($resOff.ConditionalAccess).Count 0 'Cached CA policies must NOT be evaluated when $script:IncludeConditionalAccess is $false'

            $script:IncludeConditionalAccess = $true
            $resOn = Resolve-DeviceResultant -ManagedDevice $md -Corpus $corpus -DeviceContext $ctx -SkipReported
            Assert-True (@($resOn.ConditionalAccess).Count -ge 1) 'CA policies must be evaluated when $script:IncludeConditionalAccess is $true'
        }
    }
    finally {
        $script:IncludeConditionalAccess = $origCa
        Reset-LensCorpusCaches
    }
}

#endregion

#region ---------- 6. ADMX-vs-ADMX Presentation Value Conflicts -----------------------------

Test-Case 'Convert-AdmxValues & Find-LensSettingConflicts detect ADMX-vs-ADMX presentation value conflicts [Track A]' {
    $dv1 = @{
        id = 'dv-instance-1'; enabled = $true
        definition = @{ id = 'def-homepage'; displayName = 'Configure Home Page'; classType = 'machine'; categoryPath = '\Microsoft Edge\Startup' }
        presentationValues = @(
            @{ id = 'pv-instance-guid-AAA'; value = 'https://contoso.com'; presentation = @{ id = 'pres-url'; label = 'Home page URL' } }
        )
    }
    $dv2 = @{
        id = 'dv-instance-2'; enabled = $true
        definition = @{ id = 'def-homepage'; displayName = 'Configure Home Page'; classType = 'machine'; categoryPath = '\Microsoft Edge\Startup' }
        presentationValues = @(
            @{ id = 'pv-instance-guid-BBB'; value = 'https://fabrikam.com'; presentation = @{ id = 'pres-url'; label = 'Home page URL' } }
        )
    }

    $raw1 = @(Convert-AdmxValues -DefinitionValues @($dv1))
    $raw2 = @(Convert-AdmxValues -DefinitionValues @($dv2))
    Assert-Equal $raw1.Count 2
    Assert-Equal $raw2.Count 2
    Assert-Equal $raw1[1].Key $raw2[1].Key 'ADMX presentation row keys must match across policies (keyed by presentation def ID, not instance GUID)'
    Assert-NotMatch $raw1[1].Key 'pv-instance-guid-AAA' 'ADMX presentation key must not embed per-policy instance GUID'

    $p1 = [pscustomobject]@{ Id = 'pol-admx-1'; FamilyLabel = 'Administrative Templates' }
    $p2 = [pscustomobject]@{ Id = 'pol-admx-2'; FamilyLabel = 'Administrative Templates' }
    $settingRows = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $raw1) { [void]$settingRows.Add((New-SettingRow -Setting $s -Policy $p1 -PolicyName 'ADMX Policy A' -Via 'All devices')) }
    foreach ($s in $raw2) { [void]$settingRows.Add((New-SettingRow -Setting $s -Policy $p2 -PolicyName 'ADMX Policy B' -Via 'All devices')) }

    $definite = [System.Collections.Generic.HashSet[string]]::new([string[]]@('pol-admx-1', 'pol-admx-2'), [StringComparer]::OrdinalIgnoreCase)
    $famById = @{ 'pol-admx-1' = 'admx'; 'pol-admx-2' = 'admx' }
    $confs = @(Find-LensSettingConflicts -SettingRows $settingRows -SettingSources $null -DefinitePolicyIds $definite -PolicyFamilyById $famById)
    $hard = @($confs | Where-Object { $_.Kind -eq 'conflict' })
    Assert-Equal $hard.Count 1 'Expected hard conflict for differing ADMX presentation values'
}

#endregion

#region ---------- 7. Linux Shell Script Run States Mapping ---------------------------------

Test-Case 'Linux shell script deviceRunStates mapping exists in $script:ScriptCollections [Track A]' {
    Assert-True ($script:ScriptCollections.ContainsKey('Platform Script (Linux shell)')) 'Missing "Platform Script (Linux shell)" key in $script:ScriptCollections'
    Assert-Equal $script:ScriptCollections['Platform Script (Linux shell)'] 'deviceShellScripts'
}

#endregion

#region ---------- 8. CI Exit-Code Matrix & Fail-Fast Flag Validation -----------------------

Test-Case 'CI exit-code matrix: -FailOnConflict + AuditLog exitCode=2 and -Baseline -FailOnDrift exit 0 vs exit 2' {
    $work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-ci-').FullName
    try {
        $baseSnap = @{
            schema = 9; tenantName = 'Contoso'
            devices = @(@{
                Device = @{ DeviceName = 'CI-PC01'; SerialNumber = 'SN-CI'; Scope = 'device' }
                Policies = @(@{ PolicyId = 'p1'; Name = 'Baseline Pol'; Status = 'Applies'; Reported = 'Succeeded' })
                Settings = @(@{ PolicyId = 'p1'; Key = 'k1'; Setting = 'Encrypt'; Value = '1'; Conflict = '' })
                Conflicts = @()
                Apps = @()
            })
        }
        $cleanPath = Join-Path $work 'clean.json'
        $baseSnap | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $cleanPath

        $drifted = $baseSnap | ConvertTo-Json -Depth 15 | ConvertFrom-Json
        $drifted.devices[0].Settings[0].Value = '0'
        $driftPath = Join-Path $work 'drifted.json'
        $drifted | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $driftPath

        $conf = $baseSnap | ConvertTo-Json -Depth 15 | ConvertFrom-Json
        $conf.devices[0].Settings[0].Conflict = 'CONFLICT'
        $conf.devices[0].Conflicts = @(@{ Key = 'k1'; Kind = 'conflict'; Setting = 'Encrypt'; Sources = @() })
        $confPath = Join-Path $work 'conflict.json'
        $conf | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $confPath

        $audit1 = Join-Path $work 'audit-conflict.jsonl'
        $rConf = Invoke-LensCli @('-FromJson', $confPath, '-NoHtml', '-FailOnConflict', '-AuditLog', $audit1)
        Assert-Equal $rConf.ExitCode 2 "-FailOnConflict must exit 2 (output: $($rConf.Output))"
        $auditObj = (Get-Content -Raw -LiteralPath $audit1) | ConvertFrom-Json
        Assert-Equal ([int]$auditObj.exitCode) 2 'AuditLog must record exitCode = 2 when CI gate trips'

        $rBaseOk = Invoke-LensCli @('-FromJson', $cleanPath, '-Baseline', $cleanPath, '-NoHtml', '-FailOnDrift')
        Assert-Equal $rBaseOk.ExitCode 0 "-Baseline -FailOnDrift must exit 0 when clean (output: $($rBaseOk.Output))"

        $audit2 = Join-Path $work 'audit-drift.jsonl'
        $rBaseDrift = Invoke-LensCli @('-FromJson', $driftPath, '-Baseline', $cleanPath, '-NoHtml', '-FailOnDrift', '-AuditLog', $audit2)
        Assert-Equal $rBaseDrift.ExitCode 2 "-Baseline -FailOnDrift must exit 2 when drifted (output: $($rBaseDrift.Output))"
        Assert-Equal ([int]((Get-Content -Raw -LiteralPath $audit2) | ConvertFrom-Json).exitCode) 2

        # Combined reasons in Test-LensCiGates
        $comboDev = [pscustomobject]@{
            Device = [pscustomobject]@{ DeviceName = 'CI-PC01' }
            Policies = @([pscustomobject]@{ Reported = 'Error (3)' })
            Settings = @([pscustomobject]@{ Conflict = 'CONFLICT' })
            Conflicts = @([pscustomobject]@{ Key = 'k1'; Kind = 'conflict' })
            Apps = @()
        }
        $gate = Test-LensCiGates -Results @($comboDev) -DriftSummary ([pscustomobject]@{ driftedDevices = 1 }) -FailOnDrift $true -FailOnConflict $true -FailOnReportedError $true
        Assert-Equal $gate.ExitCode 2
        Assert-Equal @($gate.Reasons).Count 3 'Combined gate check must report all 3 failure reasons'
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'Fail-fast validation rejects silent no-op CI flag combinations [Track A]' {
    $work = [IO.Directory]::CreateTempSubdirectory('IntuneLens-flags-').FullName
    try {
        $snapPath = Join-Path $work 'a.json'
        $snapPath2 = Join-Path $work 'b.json'
        $minimal = '{"schema":9,"devices":[{"Device":{"DeviceName":"PC-1","Scope":"device"},"Policies":[],"Settings":[]}]}'
        Set-Content -LiteralPath $snapPath -Value $minimal
        Set-Content -LiteralPath $snapPath2 -Value $minimal

        $rAllBase = Invoke-LensCli @('-All', '-Baseline', $snapPath, '-FailOnDrift', '-NoHtml')
        Assert-True ($rAllBase.ExitCode -ne 0) '-All -Baseline -FailOnDrift must fail fast instead of silently ignoring -Baseline'

        $rCmpBase = Invoke-LensCli @('-Compare', "$snapPath,$snapPath2", '-Baseline', $snapPath, '-NoHtml')
        Assert-True ($rCmpBase.ExitCode -ne 0) '-Compare with -Baseline must fail fast'

        $rNoDiff = Invoke-LensCli @('-FromJson', $snapPath, '-FailOnDrift', '-NoHtml')
        Assert-True ($rNoDiff.ExitCode -ne 0) '-FailOnDrift without -Compare/-Baseline/-Simulate* must fail fast'

        $rUserDrift = Invoke-LensCli @('-DeviceName', 'PC-1', '-User', 'alex@contoso.com', '-FailOnDrift', '-NoHtml')
        Assert-True ($rUserDrift.ExitCode -ne 0) '-User alone with -FailOnDrift (no -Baseline/-Simulate*Group) must fail fast'

        $rFastErr = Invoke-LensCli @('-FromJson', $snapPath, '-Fast', '-FailOnReportedError', '-NoHtml')
        Assert-True ($rFastErr.ExitCode -ne 0) '-Fast combined with -FailOnReportedError must fail fast'
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

#endregion

#region ---------- 9. Redaction, Parity & LLMPrivateNames Hardening -------------------------

Test-Case 'Redaction hardening: SettingStatus[].Detail, Redact-LensSnapshotDevices Conflicts/Reported, Format-LensReportedStatus & LLMPrivateNames [Track A]' {
    # 9a) Format-LensReportedStatus stops camelCase splitting at · value: as well as · output:
    Assert-Equal (Format-LensReportedStatus 'Succeeded · value: customCamelPayload') 'Succeeded · value: customCamelPayload'

    # 9b) Redact-LensSnapshotDevices scrubs script secrets in Settings, 2-source Conflicts, and SettingStatus[].Detail
    $dev = [pscustomobject]@{
        Device = [pscustomobject]@{ DeviceName = 'RED-PC'; Scope = 'device' }
        Policies = @(
            [pscustomobject]@{
                PolicyId = 'p-scr'; Name = 'Setup Script'; FamilyLabel = 'Platform Script (PowerShell)'
                Status = 'Applies'; Reported = 'Succeeded · output: $apiSecret = "LEAK_OUT_99"'
                SettingStatus = @(
                    [pscustomobject]@{ Setting = 'Space Detail'; Status = 'Error'; Detail = 'current value: LEAK_DETAIL_SPACE' },
                    [pscustomobject]@{ Setting = 'Camel Detail'; Status = 'Error'; Detail = "currentValue: LEAK_DETAIL_CAMEL`nLEAK_DETAIL_LINE2" }
                )
            },
            [pscustomobject]@{
                PolicyId = 'p-oma'; Name = 'Custom OMA Secret'; FamilyLabel = 'Template - Custom OMA-URI'
                Status = 'Applies'; Reported = 'Error'
                SettingStatus = @(
                    [pscustomobject]@{ Setting = 'Custom OMA-URI: Secret'; Status = 'Error'; Detail = 'LEAK_OMA_NO_PREFIX' }
                )
            }
        )
        Settings = @(
            [pscustomobject]@{
                PolicyId = 'p-scr'; PolicyName = 'Setup Script'; Category = 'Script body'
                Key = 'script:p-scr:scriptContent'; Setting = 'Script content'; Value = '$apiSecret = "LEAK_SCRIPT_77"'
                ConflictKeys = @('shared_k')
            },
            [pscustomobject]@{
                PolicyId = 'p-other'; PolicyName = 'Other Script'; Category = 'Script body'
                Key = 'script:p-other:scriptContent'; Setting = 'Script content'; Value = 'Write-Output "BenignOther"'
                ConflictKeys = @('shared_k')
            }
        )
        Shadow = @()
        Conflicts = @(
            [pscustomobject]@{
                Key = 'shared_k'; Kind = 'conflict'; Setting = 'Script content'
                Sources = @(
                    [pscustomobject]@{ PolicyId = 'p-scr'; Policy = 'Setup Script'; Value = '$apiSecret = "LEAK_SCRIPT_77"' },
                    [pscustomobject]@{ PolicyId = 'p-other'; Policy = 'Other Script'; Value = 'Write-Output "BenignOther"' }
                )
            }
        )
        Apps = @(
            [pscustomobject]@{
                AppId = 'app-conf-1'; Name = 'Conflicted App'; Status = 'Applies'; IntentConflict = $false
                Reported = [pscustomobject]@{ InstallState = 'Installed'; Mismatch = $false }
            }
        )
    }

    $null = Redact-LensSnapshotDevices -Devices @($dev) -OmaSecretKeys @() -DecryptedOmaSettings @()
    Assert-NotMatch ([string]$dev.Settings[0].Value) 'LEAK_SCRIPT_77' 'Script body secret must be scrubbed in Settings'
    Assert-True (@($dev.Conflicts).Count -ge 1) 'Valid 2-source conflict must be preserved after script redaction'
    Assert-NotMatch ([string]$dev.Conflicts[0].Sources[0].Value) 'LEAK_SCRIPT_77' 'Script body secret must be scrubbed in Conflicts[].Sources[].Value'
    Assert-NotMatch ([string]$dev.Policies[0].SettingStatus[0].Detail) 'LEAK_DETAIL_SPACE' 'current value: SettingStatus[].Detail must be redacted'
    Assert-NotMatch ([string]$dev.Policies[0].SettingStatus[1].Detail) 'LEAK_DETAIL_CAMEL|LEAK_DETAIL_LINE2' 'Multiline currentValue: SettingStatus[].Detail must be redacted'
    Assert-NotMatch ([string]$dev.Policies[1].SettingStatus[0].Detail) 'LEAK_OMA_NO_PREFIX' 'OMA-URI SettingStatus[].Detail without current value: prefix must be redacted'

    # 9c) New-LensMarkdown: resets stale LLMPrivateNames, harvests sourceReports names, hides SettingStatus[].Detail secret, and includes app:<id> conflict in Troubleshooting
    [void]$script:LLMPrivateNames.Add('StaleTenantFromPriorRun')
    $mdData = [pscustomobject]@{
        schema = 9; tenantName = 'CurrentTenant'; omaSecretKeys = @('p-oma|oma:./vendor/secret')
        sourceReports = @([pscustomobject]@{ tenantName = 'SourceReportTenant'; tenantDomain = 'srctenant.example'; account = 'ops@srctenant.example'; scopeIndexes = @(0); warningIndexes = @() })
        devices = @(
            [pscustomobject]@{
                Device = [pscustomobject]@{ DeviceName = 'MD-PC'; Scope = 'device' }
                Policies = @(
                    [pscustomobject]@{
                        PolicyId = 'p-oma'; Name = 'SourceReportTenant Secret Policy'; FamilyLabel = 'Template - Custom OMA-URI'
                        Status = 'Applies'; Reported = 'Error'
                        SettingStatus = @([pscustomobject]@{ Setting = 'Custom OMA-URI: Escrow'; Status = 'Error'; Detail = 'LEAK_MD_DETAIL_55' })
                    }
                )
                Settings = @([pscustomobject]@{ PolicyId = 'p-oma'; Key = 'oma:./vendor/secret'; Setting = 'Custom OMA-URI: Escrow'; Value = 'PLAIN_OMA'; IsSecret = $true })
                Shadow = @()
                Conflicts = @(
                    [pscustomobject]@{
                        Key = 'app:app-conf-1'; Kind = 'app'; Setting = 'Conflicted App'
                        Sources = @([pscustomobject]@{ PolicyId = 'app:app-conf-1'; Policy = 'Conflicted App'; Value = 'Required vs Uninstall' })
                    }
                )
                Apps = @(
                    [pscustomobject]@{
                        AppId = 'app-conf-1'; Name = 'Conflicted App'; Status = 'Applies'; IntentConflict = $false
                        Reported = [pscustomobject]@{ InstallState = 'Installed'; Mismatch = $false }
                    }
                )
            }
        )
    }

    $trbParts = @(New-LensMarkdown -Data $mdData -Mode 'Troubleshooting' -Anonymous $true -MaxTokens 32000)
    $trbText = $trbParts -join "`n"
    Assert-NotMatch $trbText 'SourceReportTenant|srctenant\.example' 'New-LensMarkdown must harvest tenantName/domain from $Data.sourceReports for anonymization'
    Assert-NotMatch $trbText 'LEAK_MD_DETAIL_55' 'New-LensMarkdown must not leak secret SettingStatus[].Detail'
    Assert-Match $trbText 'Conflicted App' 'New-LensMarkdown Troubleshooting mode must include apps referenced by app:<id> conflict'
}

#endregion

#region ---------- 10. Mocked Graph Batch Resilience ----------------------------------------

Test-Case 'Mocked Graph batch resilience: 429/503/401/truncated batch markers prevent Get-LensPaged retry storms, and Get-LensItemsWithAssignments only retries expand on 400/501 [Track A]' {
    & {
        $script:MockPagedCalls = 0
        function Get-LensPaged {
            param([string]$Uri, [string]$Activity, [switch]$IncludeCompletion)
            $script:MockPagedCalls++
            if ($IncludeCompletion) { return [pscustomobject]@{ Items = @(); Complete = $true; Error = $null } }
            return @()
        }

        foreach ($case in @(
            @{ Status = 429; Transient = $true; Err = 'HTTP/1.1 429 Too Many Requests' },
            @{ Status = 503; Transient = $true; Err = 'HTTP/1.1 503 Service Unavailable' },
            @{ Status = 401; Transient = $false; Err = 'HTTP/1.1 401 Unauthorized' }
        )) {
            $u = "/deviceManagement/configurationPolicies/pol-$($case.Status)/settings"
            function Invoke-LensBatch {
                param([string[]]$Urls, [string]$Activity, [int]$ChunkSize = 20)
                $script:LastBatchMeta = @{ $Urls[0] = [pscustomobject]@{ Status = $case.Status; Transient = $case.Transient; Error = $case.Err } }
                return @{ $Urls[0] = $null }
            }
            $pref = Get-LensBatchedCollections -Urls @($u)
            $script:MockPagedCalls = 0
            $threw = $false
            try { $null = Get-LensCollection -Prefetched $pref -Url $u } catch { $threw = $true }
            Assert-True $threw "Get-LensCollection must throw batch failure for HTTP $($case.Status)"
            Assert-Equal $script:MockPagedCalls 0 "HTTP $($case.Status) batch failure must NOT fall back to sequential Get-LensPaged retry storm"
        }

        # Truncated batch response must also not silently drop out of prefetched map into a full sequential retry storm
        $uTrunc = '/deviceManagement/configurationPolicies/pol-trunc/settings'
        function Invoke-LensBatch {
            param([string[]]$Urls, [string]$Activity, [int]$ChunkSize = 20)
            $script:LastBatchMeta = @{ $Urls[0] = [pscustomobject]@{ Status = 200; Transient = $false; Error = '' } }
            return @{ $Urls[0] = @{ value = @(@{ id = 's1' }); '@intuneLens.truncated' = $true } }
        }
        $prefTrunc = Get-LensBatchedCollections -Urls @($uTrunc)
        Assert-True ($prefTrunc.ContainsKey($uTrunc)) 'Truncated batch response should record a marker in Get-LensBatchedCollections rather than being silently omitted'
    }

    # Get-LensItemsWithAssignments: 401/403/429/503 must NOT retry without $expand; 400/501 MUST retry once without $expand
    & {
        foreach ($noRetryCode in @(401, 403, 429, 503)) {
            $script:ExpandCalls = 0
            function Get-LensPaged {
                param([string]$Uri, [string]$Activity, [switch]$IncludeCompletion)
                $script:ExpandCalls++
                return [pscustomobject]@{ Items = @(); Complete = $false; Error = (New-HttpErrorRecord -StatusCode $noRetryCode) }
            }
            $threw = $false
            try { $null = Get-LensItemsWithAssignments -Uri 'beta/deviceManagement/configurationPolicies' } catch { $threw = $true }
            Assert-True $threw "Get-LensItemsWithAssignments must throw on HTTP $noRetryCode"
            Assert-Equal $script:ExpandCalls 1 "HTTP $noRetryCode must NOT trigger a second plain Get-LensPaged retry (got $($script:ExpandCalls) calls)"
        }

        foreach ($retryCode in @(400, 501)) {
            $script:ExpandCalls = 0
            function Get-LensPaged {
                param([string]$Uri, [string]$Activity, [switch]$IncludeCompletion)
                $script:ExpandCalls++
                if ($Uri -like '*$expand=*') {
                    return [pscustomobject]@{ Items = @(); Complete = $false; Error = (New-HttpErrorRecord -StatusCode $retryCode) }
                }
                return [pscustomobject]@{ Items = @(@{ id = 'pol-1'; displayName = 'OK'; assignments = @() }); Complete = $true; Error = $null }
            }
            $items = @(Get-LensItemsWithAssignments -Uri 'beta/deviceManagement/configurationPolicies')
            Assert-Equal $script:ExpandCalls 2 "HTTP $retryCode should retry once without `$expand"
            Assert-Equal $items.Count 1
        }
    }
}

#endregion

$passed = @($script:Results | Where-Object { $_.Passed }).Count
$failed = @($script:Results | Where-Object { -not $_.Passed }).Count
$totalMs = ($script:Results | Measure-Object -Property Ms -Sum).Sum
Write-Host ''
$color = if ($failed -eq 0) { 'Green' } else { 'Red' }
Write-Host ("CoreRegressions.ps1 completed in {0}ms -- Passed: {1}, Failed: {2}, Total: {3}" -f $totalMs, $passed, $failed, $script:Results.Count) -ForegroundColor $color
if ($failed -gt 0) { exit 1 }
