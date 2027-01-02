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

#region ---------- 11. Production Hardening, Locale, Diff & Parity Regressions ---------------

Test-Case 'Production hardening: Format-SettingValue array preservation, ConvertFrom-ReportGrid arrays/BOM, ConvertTo-GraphDateTime UTC/sentinels, Retry-After & bidi scrubbing' {
    # 1-element & 0-element array serialization must never unroll to scalar/null
    Assert-Equal (Format-SettingValue -Value @('C:\Program Files\Contoso')) '["C:\\Program Files\\Contoso"]' 'Single-element array must serialize as a JSON array'
    Assert-Equal (Format-SettingValue -Value @()) '[]' 'Empty array must serialize as []'

    # ConvertFrom-ReportGrid: top-level JSON array + leading UTF-8 BOM + Base64 BOM array
    $bomJson = "$([char]0xFEFF)[{`"PolicyId`":`"pol-bom-1`",`"PolicyStatus`":2}]"
    $gridDirect = @(ConvertFrom-ReportGrid -Response $bomJson)
    Assert-Equal $gridDirect.Count 1 'Top-level JSON array with UTF-8 BOM must parse 1 row'
    Assert-Equal ([string]$gridDirect[0].PolicyId) 'pol-bom-1'

    $b64Bom = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($bomJson))
    $gridB64 = @(ConvertFrom-ReportGrid -Response $b64Bom)
    Assert-Equal $gridB64.Count 1 'Base64-encoded UTF-8 BOM JSON array must parse 1 row'
    Assert-Equal ([string]$gridB64[0].PolicyId) 'pol-bom-1'

    # ConvertTo-GraphDateTime: Year <= 1 sentinel -> MaxValue; Unspecified Kind -> UTC without local offset shift
    Assert-Equal (ConvertTo-GraphDateTime ([datetime]::MinValue)) ([datetime]::MaxValue) 'DateTime::MinValue must map to MaxValue sentinel'
    Assert-Equal (ConvertTo-GraphDateTime '0001-01-01T00:00:00Z') ([datetime]::MaxValue) 'ISO 0001-01-01 sentinel must map to MaxValue'
    $unspec = [datetime]::new(2026, 12, 5, 14, 30, 0, [System.DateTimeKind]::Unspecified)
    $parsedUtc = ConvertTo-GraphDateTime $unspec
    Assert-Equal $parsedUtc.Kind ([System.DateTimeKind]::Utc) 'Unspecified DateTime must become Utc'
    Assert-Equal $parsedUtc.Hour 14 'Unspecified Graph DateTime must not shift hour by local timezone'

    # Retry-After header dictionary extraction & non-negative server Retry-After jitter
    $errNum = New-HttpErrorRecord -StatusCode 429 -Message 'TooManyRequests Headers: {Retry-After=12, client-request-id=1111}'
    Assert-Equal ([string](Get-LensErrorRetryAfter $errNum)) '12' 'Numeric Retry-After before comma must parse cleanly'
    $errDate = New-HttpErrorRecord -StatusCode 429 -Message 'TooManyRequests Headers: {Retry-After=Wed, 30 Dec 2026 12:00:00 GMT, client-request-id=2222}'
    Assert-Equal ([string](Get-LensErrorRetryAfter $errDate)) 'Wed, 30 Dec 2026 12:00:00 GMT' 'RFC1123 Retry-After with weekday comma must remain intact'
    for ($i = 0; $i -lt 10; $i++) {
        $delay = Get-LensRetryDelay -RetryAfter 10 -Attempt 1
        Assert-True ($delay -ge 10.0) "Explicit server Retry-After=10s must never jitter below 10s (got $delay)"
    }

    # Unicode bidi control stripping in console output
    $cleanCon = ConvertTo-LensConsoleText ("Safe" + [char]0x202E + "Spoof")
    Assert-Equal $cleanCon 'SafeSpoof' 'Unicode RLO (U+202E) must be stripped from console output'
}

Test-Case 'Locale & filter hardening: Turkish tr-TR Convert-LegacyProperties, single-quoted/-equals filter rules, cpuArchitecture aliases & bare fail parity' {
    $origCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('tr-TR')
        $legacyPol = [ordered]@{
            '@odata.type'          = '#microsoft.graph.windows10GeneralConfiguration'
            id                     = 'pol-tr-1'
            displayName            = 'Turkish Locale Policy'
            roleScopeTagIds        = @('0')
            deviceStatusOverview   = @{ id = 'ov1' }
            isAssigned             = $true
            passwordBlockSimple    = $true
        }
        $rows = @(Convert-LegacyProperties -Policy $legacyPol)
        Assert-Equal $rows.Count 1 'Metadata properties with capital I (id, roleScopeTagIds, isAssigned) must not leak as settings under tr-TR'
        Assert-Match ([string]$rows[0].Key) 'passwordBlockSimple'
    }
    finally {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $origCulture
    }

    # Filter rule single quotes, -equals/-notEquals, cpuArchitecture alias normalization, and Windows path backslashes
    $md = [pscustomobject]@{
        manufacturer          = 'Contoso'
        cpuArchitecture       = 'x86_64'
        enrollmentProfileName = 'C:\Temp\Pilot'
    }
    Assert-Equal (Test-FilterRuleLocal -Rule "(device.manufacturer -equals 'Contoso') and (device.cpuArchitecture -eq 'AMD64')" -Md $md) $true 'Single quotes, -equals, and AMD64==x64 alias must evaluate true'
    Assert-Equal (Test-FilterRuleLocal -Rule '(device.cpuArchitecture -in ["ARM64", "AMD64"]) and (device.enrollmentProfileName -eq "C:\Temp\Pilot")' -Md $md) $true 'Double-quoted backslashes and -in cpuArchitecture aliases must evaluate true'

    # Bare "fail" parity with HTML reportedIssue (without matching "failover") and Add-EntryReported NotInDeviceReport reset
    Assert-Equal ([bool](Test-LensReportedFailure 'detection: fail · remediation: skipped')) $true 'Remediation detection: fail must count as a reported failure'
    Assert-Equal ([bool](Test-LensReportedFailure 'Cluster failover mode: enabled')) $false 'Benign word failover must not match failure check'
    $entry = [pscustomobject]@{ Reported = 'Not in device report'; NotInDeviceReport = $true }
    Add-EntryReported -Entry $entry -Text 'Succeeded' -Detail @()
    Assert-Equal $entry.Reported 'Succeeded'
    Assert-Equal ([bool]$entry.NotInDeviceReport) $false 'Add-EntryReported must clear NotInDeviceReport when attaching real device report status'
}

Test-Case 'Parity & redaction hardening: Hashtable redaction, app: conflict kind inference, duplicate policy name diff isolation, -IgnoreReported apps & New-LensMarkdown parity' {
    Assert-Equal (ConvertTo-LensConflictKind -Kind '' -Key 'app:contoso-1') 'app' 'Empty Kind with app: Key must canonicalize to app'
    Assert-Equal (ConvertTo-LensConflictKind -Kind 'defender-merge') 'additive-merge' 'Hyphenated defender-merge must canonicalize to additive-merge'
    Assert-Equal (ConvertTo-LensNormalizedSettingDiffKey 'compliance:sub:id:scriptBody') 'body:scriptbody' 'Compliance scriptBody diff key must normalize to body:scriptbody'

    # Raw Hashtable rows passed to Redact-LensSnapshotDevices & Hide-LensScriptBodies must mutate underlying dictionary keys and preserve legacy app: conflicts
    $htDevice = @{
        Device    = @{ DeviceName = 'HT-PC'; Scope = 'device' }
        Policies  = @(
            @{
                PolicyId       = 'p-oma'
                Name           = 'HT Secret Policy'
                FamilyLabel    = 'Platform Script'
                Reported       = 'Succeeded · output: PRIVATE_HT_OUTPUT_99'
                ReportedDetail = @(@{ Label = 'Result message'; Value = 'PRIVATE_HT_RESULT_99' })
                SettingStatus  = @(@{ Setting = 'wifiPassword'; Status = 'Error'; Detail = 'RAW_WIFI_DETAIL_99' })
            }
        )
        Settings  = @(
            @{ PolicyId = 'p-oma'; PolicyName = 'HT Secret Policy'; FamilyLabel = 'Template - Custom OMA-URI'; Key = 'oma:./vendor/secret'; Setting = 'Secret'; Value = 'RAW_HT_OMA_99'; IsSecret = $true }
        )
        Shadow    = @()
        Conflicts = @(
            @{ Key = 'app:app-ht-1'; Kind = ''; Setting = 'App intent'; Sources = @(@{ PolicyId = 'app:app-ht-1'; Policy = 'Required via Pilot'; Value = 'Required' }) }
        )
        Apps      = @()
    }
    Hide-LensScriptBodies -Devices @($htDevice)
    $htJsonAfterHide = $htDevice | ConvertTo-Json -Depth 15
    Assert-NotMatch $htJsonAfterHide 'PRIVATE_HT_OUTPUT_99|PRIVATE_HT_RESULT_99' 'Hide-LensScriptBodies must strip script output from Policies[].Reported and ReportedDetail'

    $null = Redact-LensSnapshotDevices -Devices @($htDevice) -OmaSecretKeys @() -DecryptedOmaSettings @()
    $htJsonAfterRedact = $htDevice | ConvertTo-Json -Depth 15
    Assert-NotMatch $htJsonAfterRedact 'RAW_HT_OMA_99|RAW_WIFI_DETAIL_99' 'Redact-LensSnapshotDevices must overwrite Hashtable keys so ConvertTo-Json never leaks raw secrets'
    Assert-Equal @($htDevice['Conflicts']).Count 1 'Legacy app: conflict with empty Kind must survive Redact-LensSnapshotDevices'
    Assert-Equal ([string]$htDevice['Conflicts'][0]['Kind']) 'app'

    # Duplicate policy name isolation & -IgnoreReported untargeted reported app exclusion in Get-LensStructuredDiff
    $baseDev = [pscustomobject]@{
        Device   = [pscustomobject]@{ DeviceName = 'PC (Live)'; Scope = 'device' }
        Policies = @(
            [pscustomobject]@{ PolicyId = 'pol-1'; Name = 'Shared Policy Name'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; SettingCount = 1 },
            [pscustomobject]@{ PolicyId = 'pol-2'; Name = 'Shared Policy Name'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; SettingCount = 1 }
        )
        Settings = @(
            [pscustomobject]@{ PolicyId = 'pol-1'; PolicyName = 'Shared Policy Name'; Key = 'k1'; Setting = 'S1'; Value = '1' },
            [pscustomobject]@{ PolicyId = 'pol-2'; PolicyName = 'Shared Policy Name'; Key = 'k2'; Setting = 'S2'; Value = 'keep' }
        )
        Conflicts = @()
        Apps     = @(
            [pscustomobject]@{
                AppId = 'untargeted-rep-app'; Name = 'Untargeted Reported App'; Status = 'NotTargeted'
                Intents = @([pscustomobject]@{ Intent = 'required'; Status = 'NotTargeted'; Targets = @() })
                Reported = [pscustomobject]@{ InstallState = 'NotInstalled'; Intent = 'notAvailable'; Version = ''; Mismatch = $false }
            }
        )
    }
    $simDev = [pscustomobject]@{
        Device   = [pscustomobject]@{ DeviceName = 'PC (Simulated)'; Scope = 'device' }
        Policies = @(
            [pscustomobject]@{ PolicyId = 'pol-1'; Name = 'Shared Policy Name'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; SettingCount = 1 },
            [pscustomobject]@{ PolicyId = 'pol-2'; Name = 'Shared Policy Name'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; SettingCount = 1 }
        )
        Settings = @(
            [pscustomobject]@{ PolicyId = 'pol-1'; PolicyName = 'Shared Policy Name'; Key = 'k1'; Setting = 'S1'; Value = '2' },
            [pscustomobject]@{ PolicyId = 'pol-2'; PolicyName = 'Shared Policy Name'; Key = 'k2'; Setting = 'S2'; Value = 'keep' }
        )
        Conflicts = @()
        Apps     = @()
    }
    $diffRes = Get-LensStructuredDiff -BaselineDevice $baseDev -TargetDevice $simDev -IgnoreReported
    Assert-Equal $diffRes.Summary.policies.changed 1 'Unchanged policy sharing Name with a changed policy must NOT be marked changed'
    Assert-Equal ([string]$diffRes.Policies.changed[0].policyId) 'pol-1'
    Assert-Equal $diffRes.Summary.apps.removed 0 '-IgnoreReported must ignore untargeted apps present only due to device-reported state'

    # New-LensMarkdown: non-secret currentValue withholding + PolicyId CA keying
    $mdInput = [pscustomobject]@{
        schema = 9; tenantName = 'Contoso'
        devices = @(
            [pscustomobject]@{
                Device = [pscustomobject]@{ DeviceName = 'PC-1'; Scope = 'device' }
                Policies = @(
                    [pscustomobject]@{
                        PolicyId = 'p-gen'; Name = 'General Config'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; Reported = 'Error'
                        SettingStatus = @([pscustomobject]@{ Setting = ' Benign Setting '; Status = 'Error'; Detail = '0x87D1FDE8 (currentValue: LEAK_CURVAL_88)' })
                    }
                )
                Settings = @(); Shadow = @(); Conflicts = @(); Apps = @()
                ConditionalAccess = @(
                    [pscustomobject]@{ PolicyId = 'ca-id-1'; Name = 'Require MFA'; State = 'Enabled'; GrantControls = 'mfa (AND)'; Outcome = 'Satisfied'; Reason = 'Met' },
                    [pscustomobject]@{ PolicyId = 'ca-id-2'; Name = 'Require MFA'; State = 'Report-only'; GrantControls = 'compliantDevice (AND)'; Outcome = 'Verify'; Reason = 'Check' }
                )
            }
        )
    }
    $mdOut = (@(New-LensMarkdown -Data $mdInput -Mode 'Full' -Anonymous $false -MaxTokens 32000) -join "`n")
    Assert-NotMatch $mdOut 'LEAK_CURVAL_88' 'New-LensMarkdown must withhold currentValue: on non-secret SettingStatus rows'
    Assert-Match $mdOut 'currentValue:\s*\[withheld\]'
    Assert-Equal ([regex]::Matches($mdOut, 'Conditional Access · Require MFA')).Count 2 'Both CA policies sharing a display name must be preserved via PolicyId key'
}

#endregion

#region ---------- 12. Audit Quality, Accuracy & Formatting Regressions ---------------

Test-Case 'Remediation detection-only, Win32 PS detection formatting & script BOM stripping' {
    # Active remediation & Exclude target must never be labeled detection only from Graph runRemediationScript=false
    $remInc = @{
        target               = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = '00000000-0000-0000-0000-000000000101' }
        runRemediationScript = $false
        runSchedule          = @{ '@odata.type' = '#microsoft.graph.deviceHealthScriptHourlySchedule'; interval = 4 }
    }
    $remExc = @{
        target               = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '00000000-0000-0000-0000-000000000102' }
        runRemediationScript = $false
    }
    Assert-Equal (Format-AssignmentOptions -Assignment $remInc) 'runs every 4 hours' 'Active remediation must not get detection only from Graph runRemediationScript=false'
    Assert-Equal (Format-AssignmentOptions -Assignment $remExc) '' 'Exclude target must never get detection only'
    Assert-Equal (Format-AssignmentOptions -Assignment $remInc -DetectionOnly) 'runs every 4 hours; detection only' 'Genuinely detection-only remediation Include target gets detection only'
    Assert-Equal (Format-AssignmentOptions -Assignment $remExc -DetectionOnly) '' 'Genuinely detection-only remediation Exclude target must still never get detection only'

    # Win32 PowerShellScriptDetection without runAsAccount must not emit "(runs as )"
    $b64Script = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$([char]0xFEFF)Write-Output 'ok'"))
    $detRule = @{
        '@odata.type'         = '#microsoft.graph.win32LobAppPowerShellScriptDetection'
        scriptContent         = $b64Script
        runAs32Bit            = $true
        enforceSignatureCheck = $true
    }
    $detFmt = Format-Win32Rule -Rule $detRule
    Assert-NotMatch $detFmt 'runs as\s*\)' 'Detection rule without runAsAccount must not emit blank runs as'
    Assert-Match $detFmt '^PowerShell script \(32-bit, signature check\)' 'Detection rule should format 32-bit and signature check cleanly'
    Assert-NotMatch $detFmt ([string][char]0xFEFF) 'Decoded script body must strip UTF-8 BOM'

    $detPlain = @{
        '@odata.type' = '#microsoft.graph.win32LobAppPowerShellScriptDetection'
        scriptContent = $b64Script
    }
    Assert-Match (Format-Win32Rule -Rule $detPlain) '^PowerShell script\r?\nWrite-Output' 'Plain detection rule without flags must omit empty parens'

    $reqRule = @{
        '@odata.type' = '#microsoft.graph.win32LobAppPowerShellScriptRule'
        displayName   = 'CheckContoso'
        runAsAccount  = 'system'
        scriptContent = $b64Script
    }
    Assert-Match (Format-Win32Rule -Rule $reqRule) "^PowerShell script 'CheckContoso' \(runs as system\)" 'Rule with runAsAccount keeps runs as context'
}

Test-Case 'Device RSOP: overridden Enrollment WHfB becomes Superseded (Shadow) & Device.EnrollmentProfile falls back to Autopilot profile' {
    $md = [pscustomobject]@{
        id                    = '00000000-0000-0000-0000-000000000901'
        deviceName            = 'CONTOSO-PC01'
        serialNumber          = 'SN-CONTOSO-01'
        operatingSystem       = 'Windows'
        osVersion             = '10.0.22631.4000'
        enrollmentProfileName = ''
        userPrincipalName     = 'alex@contoso.com'
        userId                = '00000000-0000-0000-0000-000000000801'
    }
    $devCtx = [pscustomobject]@{
        DeviceGroupIds          = [HashSet[string]]::new([string[]]@('00000000-0000-0000-0000-000000000101'), [StringComparer]::OrdinalIgnoreCase)
        UserGroupIds            = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        EvaluatedUser           = 'alex@contoso.com'
        EvaluatedUserId         = '00000000-0000-0000-0000-000000000801'
        EvaluatedUserIsOverride = $false
        Md                      = $md
        FilterCache             = @{}
        MembershipUnknown       = $false
    }
    $corpus = [pscustomobject]@{
        policies = @(
            [pscustomobject]@{
                Id = 'pol-enr-whfb'; Name = 'All users and all devices'; Family = 'enrollment'; FamilyLabel = 'Windows Hello for Business (enrollment)'
                Platform = 'windows'; PriorityClass = 'whfb'; Priority = 'Default'; IsDefault = $true; ScopeTags = @('0'); TargetApps = @()
                Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = ''; Options = 'default configuration' })
                Settings = @([pscustomobject]@{ Key = 'legacy:whfb/pinMinimumLength'; Setting = 'Pin Minimum Length'; Value = '6'; Category = 'Windows Hello for Business (enrollment)' })
            },
            [pscustomobject]@{
                Id = 'pol-dev-whfb'; Name = 'Contoso Device WHfB'; Family = 'legacy'; FamilyLabel = 'Template - Windows Identity Protection'
                ODataType = 'windowsIdentityProtectionConfiguration'; Platform = 'windows'; ScopeTags = @('0'); TargetApps = @()
                Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                Settings = @([pscustomobject]@{ Key = 'legacy:windowsIdentityProtectionConfiguration/pinMinimumLength'; Setting = 'Pin Minimum Length'; Value = '8'; Category = 'Windows Identity Protection' })
            },
            [pscustomobject]@{
                Id = 'pol-ap-1'; Name = 'Contoso Autopilot Standard'; Family = 'autopilot'; FamilyLabel = 'Autopilot deployment profile'
                Platform = 'windows'; PriorityClass = 'autopilot'; TargetKinds = 'device'; ScopeTags = @('0'); TargetApps = @()
                Assignments = @([pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = '00000000-0000-0000-0000-000000000101'; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                Settings = @([pscustomobject]@{ Key = 'legacy:autopilot/deviceNameTemplate'; Setting = 'Device Name Template'; Value = 'CONTOSO-%SERIAL%'; Category = 'Autopilot profile' })
            }
        )
        assignedItems = @()
        apps          = @()
        filters       = @()
    }
    & {
        function Resolve-GroupNames { param([string[]]$Ids) }
        $res = Resolve-DeviceResultant -ManagedDevice $md -Corpus $corpus -DeviceContext $devCtx -SkipReported
        $enrPol = $res.Policies | Where-Object { $_.PolicyId -eq 'pol-enr-whfb' }
        Assert-Equal $enrPol.Status 'Superseded' 'Overridden enrollment WHfB policy must have Status = Superseded'
        Assert-Equal (@($res.Settings | Where-Object { $_.PolicyId -eq 'pol-enr-whfb' }).Count) 0 'Superseded enrollment WHfB settings must not remain in Settings'
        Assert-Equal (@($res.Shadow | Where-Object { $_.PolicyId -eq 'pol-enr-whfb' }).Count) 1 'Superseded enrollment WHfB settings must move to Shadow'
        Assert-Equal $res.Device.EnrollmentProfile 'Contoso Autopilot Standard' 'Blank managedDevice.enrollmentProfileName must fall back to matched Autopilot profile name'
    }
}

Test-Case 'Reported status: clean Get-ReportedPolicyStatus enums, suppressed Not applicable WU alerts & Get-ReportedScriptRun pagination' {
    & {
        $script:DeviceReportShape = 0
        function Invoke-LensStream {
            param([string]$Uri, $Body)
            return @{
                Schema = @(@{ Column = 'PolicyId' }, @{ Column = 'PolicyName' }, @{ Column = 'PolicyStatus' }, @{ Column = 'UPN' })
                Values = @(
                    @('pol-ok', 'Policy OK', 2, 'alex@contoso.com'),
                    @('pol-na', 'Policy NA', 1, 'alex@contoso.com'),
                    @('pol-unk', 'Policy Unk', 99, 'alex@contoso.com')
                )
            }
        }
        $rep = Get-ReportedPolicyStatus -IntuneDeviceId 'dev-1'
        Assert-Equal $rep['pol-ok'].Status 'Succeeded' 'Mapped status code 2 must emit Succeeded without (2)'
        Assert-Equal $rep['pol-na'].Status 'Not applicable' 'Mapped status code 1 must emit Not applicable without (1)'
        Assert-Equal $rep['pol-unk'].Status 'Unknown (99)' 'Unmapped numeric status code must retain code'
    }

    # Get-ReportedUpdateState suppresses 'Not applicable' alert noise while preserving real alerts
    $script:ExportJobCache = @{
        'featureupdatedevicestate|pol-fu|dev-1' = [pscustomobject]@{
            Error = ''
            Rows  = @(
                [pscustomobject]@{
                    DeviceId = 'dev-1'; AADDeviceId = 'aad-1'; AggregateState = 'Success'
                    CurrentDeviceUpdateStatus = 'Installed'; CurrentDeviceUpdateSubstatus = ''
                    LatestAlertMessage = 'Not applicable'; FeatureUpdateVersion = 'Windows 11 24H2'
                    LastWUScanTimeUTC = '2026-12-20T10:00:00Z'; EventDateTimeUTC = '2026-12-20T09:00:00Z'
                }
            )
        }
        'qualityupdatedevicestatusbypolicy|pol-qu|dev-1' = [pscustomobject]@{
            Error = ''
            Rows  = @(
                [pscustomobject]@{
                    DeviceId = 'dev-1'; AADDeviceId = 'aad-1'; AggregateState = 'Offering'
                    CurrentDeviceUpdateStatus = 'Pending'; CurrentDeviceUpdateSubstatus = ''
                    LatestAlertMessage = 'Restart required'; LastWUScanTimeUTC = ''; EventDateTimeUTC = ''
                }
            )
        }
    }
    $fuRes = Get-ReportedUpdateState -FamilyLabel 'Windows Update - Feature' -PolicyId 'pol-fu' -IntuneDeviceId 'dev-1' -EntraDeviceId 'aad-1'
    Assert-NotMatch $fuRes.Text '(?i)alert:' 'Not applicable alert must be suppressed from Windows Update Reported text'
    $quRes = Get-ReportedUpdateState -FamilyLabel 'Windows Update - Quality (expedite)' -PolicyId 'pol-qu' -IntuneDeviceId 'dev-1' -EntraDeviceId 'aad-1'
    Assert-Match $quRes.Text 'alert: Restart required' 'Actionable Windows Update alerts must still be displayed'

    # Get-ReportedScriptRun: direct 400 fallback scans >2 pages of plain deviceRunStates and finds device on page 4
    & {
        $script:DeviceListCache = @{}
        $script:CapturedScriptUris = [List[string]]::new()
        function Invoke-Lens {
            param([string]$Uri)
            [void]$script:CapturedScriptUris.Add($Uri)
            if ($Uri -like '*%3A*') {
                throw (New-HttpErrorRecord -StatusCode 400 -Message 'No method match route template')
            }
            if ($Uri -match 'page=4') {
                return @{ value = @(@{ id = 'scr-1:dev-target'; runState = 'success'; lastStateUpdateDateTime = '2026-12-20T12:00:00Z' }) }
            }
            if ($Uri -match 'page=(\d+)') {
                $nextP = ([int]$Matches[1]) + 1
                return @{ value = @(@{ id = "scr-1:other-$nextP"; runState = 'success' }); '@odata.nextLink' = "beta/deviceManagement/deviceManagementScripts/scr-1/deviceRunStates?page=$nextP" }
            }
            return @{ value = @(@{ id = 'scr-1:other-1'; runState = 'success' }); '@odata.nextLink' = 'beta/deviceManagement/deviceManagementScripts/scr-1/deviceRunStates?page=2' }
        }
        $runRes = Get-ReportedScriptRun -Collection 'deviceManagementScripts' -ScriptId 'scr-1' -IntuneDeviceId 'dev-target' -DeviceName 'CONTOSO-PC01'
        Assert-Match $runRes.Text '(?i)^success' 'Get-ReportedScriptRun must find device beyond page 2 when direct composite-key lookup returns 400'
        Assert-True (@($script:CapturedScriptUris | Where-Object { $_ -like '*scr-1%3Adev-target*' }).Count -ge 1) 'Direct lookup must percent-encode colon in composite key'
    }
}

Test-Case 'Cross-platform MAM isolation, Edge intent-to-Catalog bridge & blank-categoryPath ADMX-to-Catalog bridge' {
    # 1) MAM Android vs iOS on same bundle ID must NOT collide; Android vs Android MUST conflict
    $rowAnd1 = [pscustomobject]@{ Key = 'mam:com.microsoft.office.excel:legacy:protectionsettings/pinRequired'; Setting = 'Pin Required'; Value = 'True'; Category = 'Protection settings' }
    $rowIos1 = [pscustomobject]@{ Key = 'mam:com.microsoft.office.excel:legacy:protectionsettings/pinRequired'; Setting = 'Pin Required'; Value = 'False'; Category = 'Protection settings' }
    $rowAnd2 = [pscustomobject]@{ Key = 'mam:com.microsoft.office.excel:legacy:protectionsettings/pinRequired'; Setting = 'Pin Required'; Value = 'False'; Category = 'Protection settings' }
    Set-AppSettingConflictKeys -Rows @($rowAnd1) -Scopes @('com.microsoft.office.excel') -Prefix 'mam' -PolicyId 'p-and-1' -CombinedScope 'com.microsoft.office.excel' -Platform 'android'
    Set-AppSettingConflictKeys -Rows @($rowIos1) -Scopes @('com.microsoft.office.excel') -Prefix 'mam' -PolicyId 'p-ios-1' -CombinedScope 'com.microsoft.office.excel' -Platform 'ios'
    Set-AppSettingConflictKeys -Rows @($rowAnd2) -Scopes @('com.microsoft.office.excel') -Prefix 'mam' -PolicyId 'p-and-2' -CombinedScope 'com.microsoft.office.excel' -Platform 'android'
    Assert-Equal $rowAnd1.ConflictKeys[0] 'mam:android:com.microsoft.office.excel:legacy:protectionsettings/pinRequired'
    Assert-Equal $rowIos1.ConflictKeys[0] 'mam:ios:com.microsoft.office.excel:legacy:protectionsettings/pinRequired'

    $defPolsCross = [HashSet[string]]::new([string[]]@('p-and-1', 'p-ios-1'), [StringComparer]::OrdinalIgnoreCase)
    $rowsCross = [List[object]]::new()
    [void]$rowsCross.Add([pscustomobject]@{ PolicyId = 'p-and-1'; PolicyName = 'Android MAM'; FamilyLabel = 'App Protection - Android'; Key = $rowAnd1.Key; Setting = $rowAnd1.Setting; Value = 'True'; ConflictKeys = $rowAnd1.ConflictKeys; Conflict = '' })
    [void]$rowsCross.Add([pscustomobject]@{ PolicyId = 'p-ios-1'; PolicyName = 'iOS MAM'; FamilyLabel = 'App Protection - iOS/iPadOS'; Key = $rowIos1.Key; Setting = $rowIos1.Setting; Value = 'False'; ConflictKeys = $rowIos1.ConflictKeys; Conflict = '' })
    $confCross = @(Find-LensSettingConflicts -SettingRows $rowsCross -SettingSources @($rowAnd1, $rowIos1) -DefinitePolicyIds $defPolsCross -PolicyFamilyById @{ 'p-and-1' = 'mam'; 'p-ios-1' = 'mam' })
    Assert-Equal $confCross.Count 0 'Android and iOS MAM policies sharing Microsoft app ID must never collide'

    $defPolsSame = [HashSet[string]]::new([string[]]@('p-and-1', 'p-and-2'), [StringComparer]::OrdinalIgnoreCase)
    $rowsSame = [List[object]]::new()
    [void]$rowsSame.Add([pscustomobject]@{ PolicyId = 'p-and-1'; PolicyName = 'Android MAM A'; FamilyLabel = 'App Protection - Android'; Key = $rowAnd1.Key; Setting = $rowAnd1.Setting; Value = 'True'; ConflictKeys = $rowAnd1.ConflictKeys; Conflict = '' })
    [void]$rowsSame.Add([pscustomobject]@{ PolicyId = 'p-and-2'; PolicyName = 'Android MAM B'; FamilyLabel = 'App Protection - Android'; Key = $rowAnd2.Key; Setting = $rowAnd2.Setting; Value = 'False'; ConflictKeys = $rowAnd2.ConflictKeys; Conflict = '' })
    $confSame = @(Find-LensSettingConflicts -SettingRows $rowsSame -SettingSources @($rowAnd1, $rowAnd2) -DefinitePolicyIds $defPolsSame -PolicyFamilyById @{ 'p-and-1' = 'mam'; 'p-and-2' = 'mam' })
    Assert-Equal $confSame.Count 1 'Two Android MAM policies on same app with differing values must conflict'
    Assert-Equal $confSame[0].TargetApp 'com.microsoft.office.excel' 'TargetApp must extract bundle ID cleanly past platform prefix'

    # 2) Edge legacy intent <-> Settings Catalog bridge + Defender Network Protection mapping
    $edgeIntentRows = @(Convert-IntentSettings -Settings @(@{ definitionId = 'admx--microsoftedge_PasswordManagerEnabled'; value = 'disabled' }) -DefMap @{ 'admx--microsoftedge_PasswordManagerEnabled' = @{ Name = 'Enable saving passwords to the password manager'; Category = 'Password manager' } })
    $edgeDefId = 'device_vendor_msft_policy_config_microsoft_edge~policy~microsoft_edge~passwordmanager_passwordmanagerenabled'
    $edgeCatDefs = @{
        $edgeDefId = @{
            id = $edgeDefId; displayName = 'Enable saving passwords to the password manager'; categoryId = 'cat-edge'
            baseUri = './Device/Vendor/MSFT/Policy/Config'; offsetUri = '/microsoft_edge~Policy~microsoft_edge~PasswordManager/PasswordManagerEnabled'
            options = @(@{ itemId = "${edgeDefId}_1"; displayName = 'Enabled'; optionValue = @{ value = 1 } })
        }
    }
    $edgeCatItems = @(@{ settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $edgeDefId; choiceSettingValue = @{ value = "${edgeDefId}_1"; children = @() } } })
    $edgeCatRows = @(Convert-CatalogSettings -SettingItems $edgeCatItems -CategoryMap @{ 'cat-edge' = 'Password manager' } -Definitions $edgeCatDefs)
    $edgeDefPols = [HashSet[string]]::new([string[]]@('p-edge-int', 'p-edge-cat'), [StringComparer]::OrdinalIgnoreCase)
    $edgeRows = [List[object]]::new()
    [void]$edgeRows.Add((New-SettingRow -Setting $edgeIntentRows[0] -Policy ([pscustomobject]@{ Id = 'p-edge-int'; Name = 'Edge Baseline'; FamilyLabel = 'Edge baseline (legacy intent)' }) -PolicyName 'Edge Baseline' -Via ''))
    [void]$edgeRows.Add((New-SettingRow -Setting $edgeCatRows[0] -Policy ([pscustomobject]@{ Id = 'p-edge-cat'; Name = 'Edge Catalog'; FamilyLabel = 'Settings Catalog' }) -PolicyName 'Edge Catalog' -Via ''))
    $edgeConfs = @(Find-LensSettingConflicts -SettingRows $edgeRows -SettingSources @($edgeIntentRows[0], $edgeCatRows[0]) -DefinitePolicyIds $edgeDefPols -PolicyFamilyById @{ 'p-edge-int' = 'intent'; 'p-edge-cat' = 'catalog' })
    Assert-Equal $edgeConfs.Count 1 'Edge legacy intent vs Settings Catalog with opposing values must detect cross-family CONFLICT'

    $npBridge = Resolve-LegacyCspBridge -BridgeKey 'windows10EndpointProtectionConfiguration/defenderEnableNetworkProtection' -Value 'auditMode'
    Assert-Equal $npBridge.CspKey 'x:csp:./device/vendor/msft/policy/config/defender/enablenetworkprotection'
    Assert-Equal $npBridge.XValue '2'

    # 3) Blank categoryPath ADMX <-> Settings Catalog cross-family bridge
    $admxBlank = @(Convert-AdmxValues -DefinitionValues @(
        @{
            id = 'dv-sitzone'; enabled = $true
            definition = @{ id = 'def-sitzone'; displayName = 'Site to Zone Assignment List'; classType = 'machine'; categoryPath = '' }
            presentationValues = @()
        }
    ))
    Assert-Equal $admxBlank[0].Category 'Administrative Templates (ADMX)' 'ADMX setting with empty categoryPath must get non-empty fallback Category'
    $catSzId = 'device_vendor_msft_policy_config_internetexplorer~policy~internetexplorer_sitetozoneassignmentlist'
    $catSzDefs = @{
        $catSzId = @{
            id = $catSzId; displayName = 'Site to Zone Assignment List'; categoryId = '00000000-0000-0000-0000-000000000777'
            baseUri = './Device/Vendor/MSFT/Policy/Config'; offsetUri = '/InternetExplorer/SiteToZoneAssignmentList'
            options = @(@{ itemId = "${catSzId}_0"; displayName = 'Disabled'; optionValue = @{ value = 0 } })
        }
    }
    $catSzRows = @(Convert-CatalogSettings -SettingItems @(@{ settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $catSzId; choiceSettingValue = @{ value = "${catSzId}_0"; children = @() } } }) -CategoryMap @{} -Definitions $catSzDefs -FallbackCategory 'Settings Catalog')
    Assert-Equal $catSzRows[0].Category 'Settings Catalog' 'Unmapped GUID categoryId must fall back to FallbackCategory'
    $szPols = [HashSet[string]]::new([string[]]@('p-admx-sz', 'p-cat-sz'), [StringComparer]::OrdinalIgnoreCase)
    $szRows = [List[object]]::new()
    [void]$szRows.Add((New-SettingRow -Setting $admxBlank[0] -Policy ([pscustomobject]@{ Id = 'p-admx-sz'; Name = 'ADMX IE'; FamilyLabel = 'Administrative Templates (ADMX)' }) -PolicyName 'ADMX IE' -Via ''))
    [void]$szRows.Add((New-SettingRow -Setting $catSzRows[0] -Policy ([pscustomobject]@{ Id = 'p-cat-sz'; Name = 'Catalog IE'; FamilyLabel = 'Settings Catalog' }) -PolicyName 'Catalog IE' -Via ''))
    $szConfs = @(Find-LensSettingConflicts -SettingRows $szRows -SettingSources @($admxBlank[0], $catSzRows[0]) -DefinitePolicyIds $szPols -PolicyFamilyById @{ 'p-admx-sz' = 'admx'; 'p-cat-sz' = 'catalog' })
    Assert-Equal $szConfs.Count 1 'ADMX with blank categoryPath must bridge to Settings Catalog Policy CSP setting on matching name'
}

Test-Case 'Tenant mode: ExcludeOnly status, App EffectiveIntent & DuplicatePolicyNames scoping' {
    $corpus = [pscustomobject]@{
        tenantName = 'Contoso'
        filters    = @()
        policies   = @(
            [pscustomobject]@{
                Id = 'p-excl-only'; Name = 'Exclude Only Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @([pscustomobject]@{ Type = 'exclusionGroupAssignmentTarget'; GroupId = 'g-1'; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                Settings = @([pscustomobject]@{ Key = 'k1'; Setting = 'S1'; Value = 'Enabled'; Category = 'General' })
            },
            # Two built-in defaults named "All users and all devices" across families -> must NOT be flagged as duplicate
            [pscustomobject]@{
                Id = 'p-def-1'; Name = 'All users and all devices'; Family = 'enrollment'; FamilyLabel = 'Enrollment Status Page'; Platform = 'windows'; IsDefault = $true; PriorityClass = 'esp'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = ''; Options = 'default configuration' }); Settings = @()
            },
            [pscustomobject]@{
                Id = 'p-def-2'; Name = 'All users and all devices'; Family = 'enrollment'; FamilyLabel = 'Enrollment restriction (device limit)'; Platform = 'other'; IsDefault = $true; PriorityClass = 'limit'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = ''; Options = 'default configuration' }); Settings = @()
            },
            # Android device admin vs Android Enterprise platform restrictions sharing name -> distinct PriorityClass -> NOT duplicate
            [pscustomobject]@{
                Id = 'p-andr-da'; Name = 'Contoso Android Restrictions'; Family = 'enrollment'; FamilyLabel = 'Enrollment restriction (platform)'; Platform = 'android'; PriorityClass = 'restriction:android'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            },
            [pscustomobject]@{
                Id = 'p-andr-ae'; Name = 'Contoso Android Restrictions'; Family = 'enrollment'; FamilyLabel = 'Enrollment restriction (platform)'; Platform = 'android'; PriorityClass = 'restriction:androidForWork'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            },
            # Same name across iOS vs Android MAM -> different FamilyLabel/Platform -> NOT duplicate
            [pscustomobject]@{
                Id = 'p-mam-ios'; Name = 'Contoso MAM Default'; Family = 'mam'; FamilyLabel = 'App Protection - iOS/iPadOS'; Platform = 'ios'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            },
            [pscustomobject]@{
                Id = 'p-mam-and'; Name = 'Contoso MAM Default'; Family = 'mam'; FamilyLabel = 'App Protection - Android'; Platform = 'android'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            },
            # Genuine duplicate: same Name, same FamilyLabel, same Platform
            [pscustomobject]@{
                Id = 'p-dup-a'; Name = 'Contoso Real Duplicate'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            },
            [pscustomobject]@{
                Id = 'p-dup-b'; Name = 'Contoso Real Duplicate'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0'); TargetApps = @(); Modified = '2026-12-01'
                Assignments = @(); Settings = @()
            }
        )
        assignedItems = @()
        apps = @(
            [pscustomobject]@{
                Id = 'app-req-avail'; Name = 'Contoso Editor'; Type = 'Win32 app'; OdataType = 'win32LobApp'; Platform = 'windows'; ScopeTags = @('0'); Info = @(); Relationships = @(); Modified = '2026-12-01'
                Assignments = @(
                    [pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = 'g-1'; FilterId = ''; FilterType = ''; Intent = 'required'; Options = '' },
                    [pscustomobject]@{ Type = 'allLicensedUsersAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = 'available'; Options = '' }
                )
            },
            [pscustomobject]@{
                Id = 'app-uninst'; Name = 'Legacy Tool'; Type = 'Win32 app'; OdataType = 'win32LobApp'; Platform = 'windows'; ScopeTags = @('0'); Info = @(); Relationships = @(); Modified = '2026-12-01'
                Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = 'uninstall'; Options = '' })
            },
            [pscustomobject]@{
                Id = 'app-excl-only'; Name = 'Exclude Only App'; Type = 'Win32 app'; OdataType = 'win32LobApp'; Platform = 'windows'; ScopeTags = @('0'); Info = @(); Relationships = @(); Modified = '2026-12-01'
                Assignments = @([pscustomobject]@{ Type = 'exclusionGroupAssignmentTarget'; GroupId = 'g-1'; FilterId = ''; FilterType = ''; Intent = 'required'; Options = '' })
            }
        )
    }
    & {
        function Resolve-GroupNames { param([string[]]$Ids) }
        $inv = Get-TenantInventoryResultant -Corpus $corpus
        $pExcl = $inv.Policies | Where-Object { $_.PolicyId -eq 'p-excl-only' }
        Assert-Equal $pExcl.Status 'ExcludeOnly' 'Exclude-only policy in Tenant mode must have Status = ExcludeOnly'
        Assert-Equal (Format-LensFriendlyStatus 'ExcludeOnly') 'Exclude only'
        Assert-Equal (@($inv.Hygiene.ExcludeOnlyPolicies | Where-Object { $_.Id -eq 'p-excl-only' }).Count) 1
        Assert-Equal (@($inv.Hygiene.UnassignedPolicies | Where-Object { $_.Id -eq 'p-excl-only' }).Count) 0

        $aReqAvail = $inv.Apps | Where-Object { $_.AppId -eq 'app-req-avail' }
        $aUninst = $inv.Apps | Where-Object { $_.AppId -eq 'app-uninst' }
        $aExcl = $inv.Apps | Where-Object { $_.AppId -eq 'app-excl-only' }
        Assert-Equal $aReqAvail.EffectiveIntent 'requiredAndAvailable' 'Tenant-mode app with Required+Available must populate EffectiveIntent=requiredAndAvailable'
        Assert-Equal $aUninst.EffectiveIntent 'uninstall' 'Tenant-mode app with Uninstall must populate EffectiveIntent=uninstall'
        Assert-Equal $aExcl.Status 'ExcludeOnly' 'Exclude-only app must have Status = ExcludeOnly'
        Assert-Equal $aExcl.EffectiveIntent '' 'Exclude-only app must have empty EffectiveIntent'

        Assert-Equal @($inv.Hygiene.DuplicatePolicyNames).Count 1 'Only the genuine same-family/same-platform duplicate should be flagged'
        Assert-Equal $inv.Hygiene.DuplicatePolicyNames[0].Name 'Contoso Real Duplicate'
    }
}

Test-Case 'Legacy cleanup, $implementationId stripping, readable objects, X.509 cert parsing & formatting polish' {
    # Monolithic template: strip sentinels, telemetry counters, default-false bools, empty {}, and format nested objects + X.509 cert
    $genPol = [ordered]@{
        '@odata.type'            = '#microsoft.graph.windows10GeneralConfiguration'
        id                       = 'pol-gen-1'
        displayName              = 'Contoso PAC Only'
        enrolledDeviceCount      = 0
        deviceReporting          = 0
        cortanaBlocked           = $false
        usbBlocked               = $false
        edgeCookiePolicy         = 'userDefined'
        smartScreenAppInstallControl = 'notConfigured'
        defenderMonitorFileActivity  = 'deviceDefault'
        minimumPatchVersion      = '0000-00-00'
        rolloutSettings          = @{}
        networkProxyAutomaticConfigurationUrl = 'http://proxy.contoso.com/wpad.dat'
    }
    $genRows = @(Convert-LegacyProperties -Policy $genPol)
    Assert-Equal $genRows.Count 1 'Monolithic windows10GeneralConfiguration with 1 real setting must drop false defaults, sentinels, empty {} and telemetry counters'
    Assert-Equal $genRows[0].Value 'http://proxy.contoso.com/wpad.dat'

    # Non-monolithic policy retains explicit false booleans and formats nested objects cleanly
    $apPol = [ordered]@{
        '@odata.type'             = '#microsoft.graph.windowsAutopilotDeploymentProfile'
        id                        = 'pol-ap-1'
        displayName               = 'Contoso Autopilot'
        outOfBoxExperienceSetting = [ordered]@{ '@odata.type' = '#microsoft.graph.outOfBoxExperienceSetting'; hidePrivacySettings = $true; skipKeyboardSelectionPage = $false }
        themeColor                = [ordered]@{ r = 0; g = 120; b = 212 }
        extendedKeyUsages         = @([ordered]@{ name = 'Client Authentication'; objectIdentifier = '1.3.6.1.5.5.7.3.2' })
        customSubjectAlternativeNames = @([ordered]@{ sanType = 'userPrincipalName'; name = '{{UserPrincipalName}}' })
        scepServerUrls            = @('https://scep.contoso.com/mscep')
    }
    $apRows = @(Convert-LegacyProperties -Policy $apPol)
    $oobeVal = ($apRows | Where-Object { $_.Setting -eq 'Out Of Box Experience Setting' }).Value
    Assert-Match $oobeVal 'Hide Privacy Settings: True'
    Assert-Match $oobeVal 'Skip Keyboard Selection Page: False'
    Assert-NotMatch $oobeVal '^\{' 'Nested OOBE setting must be human-readable, not raw JSON'
    Assert-Equal ($apRows | Where-Object { $_.Setting -eq 'Theme Color' }).Value 'rgb(0, 120, 212) (#0078D4)'
    Assert-Equal ($apRows | Where-Object { $_.Setting -eq 'Extended Key Usages' }).Value 'Client Authentication (1.3.6.1.5.5.7.3.2)'
    Assert-Equal ($apRows | Where-Object { $_.Setting -eq 'Custom Subject Alternative Names' }).Value 'User Principal Name: {{UserPrincipalName}}'
    Assert-Equal ($apRows | Where-Object { $_.Setting -eq 'SCEP Server Urls' }).Value 'https://scep.contoso.com/mscep'

    # Remove-JsonNoise strips $implementationId
    $cleanedObj = Remove-JsonNoise -Value ([ordered]@{ '$implementationId' = 'deviceConfiguration--foo'; path = '\\files.contoso.com\share' })
    Assert-Equal ($cleanedObj.Contains('$implementationId')) $false 'Remove-JsonNoise must strip $implementationId'

    # Synthetic self-signed X.509 certificate (DER and PEM Base64)
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Contoso Synthetic Root CA', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $nowUtc = [datetimeoffset]::UtcNow
        $certObj = $req.CreateSelfSigned($nowUtc.AddDays(-1), $nowUtc.AddDays(365))
        try {
            $derB64 = [Convert]::ToBase64String($certObj.RawData)
            $pemText = "-----BEGIN CERTIFICATE-----`n$derB64`n-----END CERTIFICATE-----"
            $pemB64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pemText))
            $certPolDer = [ordered]@{ '@odata.type' = '#microsoft.graph.windows81TrustedRootCertificate'; id = 'c1'; displayName = 'Contoso Root DER'; trustedRootCertificate = $derB64 }
            $certPolPem = [ordered]@{ '@odata.type' = '#microsoft.graph.androidDeviceOwnerTrustedRootCertificate'; id = 'c2'; displayName = 'Contoso Root PEM'; trustedRootCertificate = $pemB64 }
            $derRow = @(Convert-LegacyProperties -Policy $certPolDer)[0]
            $pemRow = @(Convert-LegacyProperties -Policy $certPolPem)[0]
            Assert-Match $derRow.Value 'Subject: CN=Contoso Synthetic Root CA.*Self-signed.*Thumbprint:.*Expires: \d{4}-\d{2}-\d{2}' 'DER cert must render readable X.509 metadata'
            Assert-Match $pemRow.Value 'Subject: CN=Contoso Synthetic Root CA.*Self-signed.*Thumbprint:.*Expires: \d{4}-\d{2}-\d{2}' 'PEM cert must render readable X.509 metadata'
        }
        finally { $certObj.Dispose() }
    }
    finally { $rsa.Dispose() }

    # Expand-CatalogInstance: collapse A > A and humanize Apple DDM com.apple.configuration.*
    $ddmDefs = @{
        'ddm_root' = @{ id = 'ddm_root'; displayName = 'com.apple.configuration.softwareupdate.settings'; categoryId = '' }
        'ddm_dup'  = @{ id = 'ddm_dup'; displayName = 'Configure favorites (User)'; categoryId = '' }
        'ddm_dup_child' = @{ id = 'ddm_dup_child'; displayName = 'Configure favorites (User)'; categoryId = '' }
    }
    $ddmItems = @(
        @{ settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = 'ddm_root'; simpleSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = 'Auto' } } },
        @{ settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = 'ddm_dup'; choiceSettingValue = @{ value = 'ddm_dup_1'; children = @(@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = 'ddm_dup_child'; simpleSettingValue = @{ value = 'Contoso' } }) } } }
    )
    $ddmRows = @(Convert-CatalogSettings -SettingItems $ddmItems -CategoryMap @{} -Definitions $ddmDefs -FallbackCategory 'iOS Updates')
    Assert-Equal $ddmRows[0].Setting 'Software update settings' 'Apple DDM prefix must be humanized'
    Assert-Equal $ddmRows[2].Setting 'Configure favorites (User)' 'Redundant A > A parent/child display name must collapse'

    # Convert-AdmxValues: dropdown label resolution & stripping trailing " =" on empty list values
    $admxPolRows = @(Convert-AdmxValues -DefinitionValues @(
        @{
            id = 'dv-dd'; enabled = $true
            definition = @{ id = 'def-dd'; displayName = 'Junk E-mail protection level'; classType = 'user'; categoryPath = '\Outlook\Junk E-mail' }
            presentationValues = @(
                @{
                    id = 'pv-1'; value = '4294967295'
                    presentation = @{ id = 'pr-1'; label = 'Protection level'; items = @(@{ displayName = 'No Automatic Filtering'; value = '4294967295' }) }
                },
                @{
                    id = 'pv-2'; values = @(@{ name = 'Application Store  '; value = '' }, @{ name = 'contoso.com'; value = '1' })
                    presentation = @{ id = 'pr-2'; label = 'Entries' }
                }
            )
        }
    ))
    Assert-Equal ($admxPolRows | Where-Object { $_.Setting -like '*:: Protection level' }).Value 'No Automatic Filtering' 'ADMX dropdown value must resolve presentation item displayName'
    Assert-Equal ($admxPolRows | Where-Object { $_.Setting -like '*:: Entries' }).Value 'Application Store; contoso.com=1' 'ADMX empty list value must not emit trailing " ="'

    # ConvertTo-FriendlyName acronym & digit fixes
    Assert-Equal (ConvertTo-FriendlyName 'runAs32Bit') 'Run As 32 Bit'
    Assert-Equal (ConvertTo-FriendlyName 'enforce8021X') 'Enforce 802.1X'
    Assert-Equal (ConvertTo-FriendlyName 'windows10GeneralConfiguration') 'Windows 10 General Configuration'
    Assert-Equal (ConvertTo-FriendlyName 'allowWindows11Upgrade') 'Allow Windows 11 Upgrade'
    Assert-Equal (ConvertTo-FriendlyName 'windows81SCEPCertificateProfile') 'Windows 8.1 SCEP Certificate Profile'
    Assert-Equal (ConvertTo-FriendlyName 'bitLockerEnabled') 'BitLocker Enabled'
    Assert-Equal (ConvertTo-FriendlyName 'antiSpywareRequired') 'Antispyware Required'
    Assert-Equal (ConvertTo-FriendlyName 'wiFiBlocked') 'Wi-Fi Blocked'
    Assert-Equal (ConvertTo-FriendlyName 'iosGeneralDeviceConfiguration') 'iOS General Device Configuration'
    Assert-Equal (ConvertTo-FriendlyName 'ssid') 'SSID'
    Assert-Equal (ConvertTo-FriendlyName 'eapType') 'EAP Type'
    Assert-Equal (ConvertTo-FriendlyName 'scepServerUrls') 'SCEP Server Urls'
    Assert-Equal (ConvertTo-FriendlyName 'maxSmb2Dialect') 'Max SMB2 Dialect'
}

Test-Case 'Not-configured template and intent values never conflict; explicit values, Settings Catalog and same-release expedite policies still do' {
    $general = 'windows10GeneralConfiguration'; $endpoint = 'windows10EndpointProtectionConfiguration'
    function New-SampleTemplate([string]$Type, [hashtable]$Values) {
        $pol = @{ '@odata.type' = "#microsoft.graph.$Type"; id = 'pol-sample'; displayName = 'Contoso sample' } + $Values
        return , @(Convert-LegacyProperties -Policy $pol)
    }
    function New-SampleIntent([string]$Property, $Value, [string]$Type = 'windows10GeneralConfiguration') {
        return , @(Convert-IntentSettings -Settings @(@{ definitionId = "deviceConfiguration--${Type}_$Property"; value = $Value }))
    }
    function New-SampleCatalog([string]$Option) {
        $defs = @{ rtm = @{
            id = 'rtm'; displayName = 'Allow Realtime Monitoring'; categoryId = 'cat-av'
            baseUri = './Device/Vendor/MSFT/Policy/Config'; offsetUri = '/Defender/AllowRealtimeMonitoring'
            options = @(
                @{ itemId = 'rtm_1'; displayName = 'Allowed'; optionValue = @{ value = 1 } }
                @{ itemId = 'rtm_0'; displayName = 'Not allowed'; optionValue = @{ value = 0 } }
                @{ itemId = 'rtm_2'; displayName = 'Not configured'; optionValue = @{ value = 2 } }
            )
        } }
        $items = @(@{ settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = 'rtm'; choiceSettingValue = @{ value = $Option; children = @() } } })
        return , @(Convert-CatalogSettings -SettingItems $items -CategoryMap @{ 'cat-av' = 'Defender' } -Definitions $defs)
    }
    function Get-SampleResult([object[]]$Policies) {
        $rows = [List[object]]::new(); $sources = [List[object]]::new(); $families = @{}
        $ids = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        for ($i = 0; $i -lt $Policies.Count; $i++) {
            $id = "p-$i"; [void]$ids.Add($id); $families[$id] = 'legacy'
            foreach ($s in @($Policies[$i])) {
                [void]$sources.Add($s)
                [void]$rows.Add((New-SettingRow -Setting $s -Policy ([pscustomobject]@{ Id = $id; Name = $id; FamilyLabel = 'Sample' }) -PolicyName "Contoso $id" -Via 'All devices'))
            }
        }
        $conflicts = @(Find-LensSettingConflicts -SettingRows $rows -SettingSources $sources -DefinitePolicyIds $ids -PolicyFamilyById $families)
        return [pscustomobject]@{ Rows = $rows; Conflicts = $conflicts; Flags = (@($rows | ForEach-Object { [string]$_.Conflict } | Where-Object { $_ } | Sort-Object -Unique) -join ',') }
    }

    # A legacy intent that leaves a setting alone against a template that sets it: labelled, no conflict, no duplicate
    $r = Get-SampleResult @((New-SampleTemplate $general @{ defenderRequireRealTimeMonitoring = $true }), (New-SampleIntent 'defenderRequireRealTimeMonitoring' $false))
    Assert-Equal $r.Conflicts.Count 0 'False in a legacy intent means not configured'
    Assert-Equal $r.Flags '' 'A not-configured value must not be flagged'
    Assert-Equal $r.Rows[1].Value 'Not configured'
    Assert-True ($null -eq $r.Rows[1].PSObject.Properties['NotConfigured']) 'The engine marker must stay out of the report contract'
    foreach ($token in 'notConfigured', 'userDefined', 'deviceDefault') {
        $r = Get-SampleResult @((New-SampleIntent 'defenderCloudBlockLevel' 'high'), (New-SampleIntent 'defenderCloudBlockLevel' $token))
        Assert-Equal $r.Conflicts.Count 0 "$token means not configured"
        Assert-Equal $r.Rows[1].Value 'Not configured'
    }
    $r = Get-SampleResult @((New-SampleIntent 'smartScreenEnableInShell' $false $endpoint), (New-SampleIntent 'smartScreenEnableInShell' $false $endpoint))
    Assert-Equal $r.Flags '' 'Two policies that both leave a setting alone are not duplicates'
    Assert-Equal (New-SampleTemplate $endpoint @{ smartScreenEnableInShell = $false }).Count 0 'Templates omit not-configured properties'

    # Two explicit values, including false where the admin center offers Yes or No
    foreach ($case in @(
            @($general, 'defenderCloudBlockLevel', 'high', 'zeroTolerance'), @($general, 'edgeBlockPopups', $false, $true),
            @($general, 'dataProtectionBlockDirectMemoryAccess', $false, $true), @('windowsUpdateForBusinessConfiguration', 'driversExcluded', $false, $true))) {
        $r = Get-SampleResult @((New-SampleTemplate $case[0] @{ $case[1] = $case[2] }), (New-SampleTemplate $case[0] @{ $case[1] = $case[3] }))
        Assert-Equal $r.Conflicts.Count 1 "$($case[1]) must still conflict"
        Assert-Equal $r.Flags 'CONFLICT'
    }

    # A policy that leaves the setting alone does not join a real conflict
    $r = Get-SampleResult @((New-SampleIntent 'defenderCloudBlockLevel' 'high'), (New-SampleIntent 'defenderCloudBlockLevel' 'zeroTolerance'), (New-SampleIntent 'defenderCloudBlockLevel' 'notConfigured'))
    Assert-Equal $r.Conflicts.Count 1
    Assert-Equal $r.Conflicts[0].Sources.Count 2

    # Settings Catalog values are explicit, even an option that is named "Not configured"
    foreach ($option in 'rtm_0', 'rtm_2') {
        $r = Get-SampleResult @((New-SampleCatalog 'rtm_1'), (New-SampleCatalog $option))
        Assert-Equal $r.Conflicts.Count 1 'Settings Catalog values must keep raising conflicts'
    }
    $r = Get-SampleResult @((New-SampleCatalog 'rtm_0'), (New-SampleTemplate $general @{ defenderRequireRealTimeMonitoring = $true }))
    Assert-Equal $r.Conflicts.Count 1 'Off in the catalog against on in a template is a real conflict'
    $r = Get-SampleResult @((New-SampleCatalog 'rtm_0'), (New-SampleIntent 'defenderRequireRealTimeMonitoring' $false))
    Assert-Equal $r.Conflicts.Count 0

    # Choices that Windows receives as one value: false counts once another one in the group is on
    Assert-True (Test-LensNotConfiguredValue -TemplateType $endpoint -PropertyPath 'applicationGuardAllowPrintToXPS' -Value $false)
    Assert-True (-not (Test-LensNotConfiguredValue -TemplateType $endpoint -PropertyPath 'applicationGuardAllowPrintToXPS' -Value $false -PathValues @{ applicationGuardAllowPrintToPDF = $true }))
    $recovery = 'bitLockerFixedDrivePolicy.recoveryOptions'
    Assert-True (-not (Test-LensNotConfiguredValue -TemplateType $endpoint -PropertyPath "$recovery.hideRecoveryOptions" -Value $false -PathValues @{ "$recovery.recoveryKeyUsage" = 'allowed' }))

    # Intent objects compare only their configured parts
    $allowed = New-SampleIntent 'firewallProfilePublic' @{ firewallEnabled = 'allowed'; stealthModeBlocked = $false } $endpoint
    $r = Get-SampleResult @($allowed, (New-SampleIntent 'firewallProfilePublic' @{ firewallEnabled = 'notConfigured'; stealthModeBlocked = $false } $endpoint))
    Assert-Equal $r.Conflicts.Count 0
    Assert-Equal $r.Rows[1].Value 'Not configured'
    $r = Get-SampleResult @($allowed, (New-SampleIntent 'firewallProfilePublic' @{ firewallEnabled = 'allowed'; inboundNotificationsBlocked = $false } $endpoint))
    Assert-Equal $r.Flags 'Duplicate'
    $r = Get-SampleResult @($allowed, (New-SampleIntent 'firewallProfilePublic' @{ firewallEnabled = 'blocked' } $endpoint))
    Assert-Equal $r.Conflicts.Count 1

    # Expedite policies: different releases are leftovers, the same release is still compared
    $expedite = {
        param([string]$Release, [int]$Days)
        $pol = @{ id = "exp-$Release-$Days"; displayName = 'Contoso expedite'; expeditedUpdateSettings = @{ qualityUpdateRelease = $Release; daysUntilForcedReboot = $Days } }
        $rows = @(Convert-LegacyProperties -Policy $pol -FallbackCategory 'Windows Update - Quality (expedite)')
        Set-LensExpediteConflictKeys -Rows $rows -Policy $pol
        return , $rows
    }
    $r = Get-SampleResult @((& $expedite '2026-11-10T00:00:00Z' 1), (& $expedite '2026-12-08T00:00:00Z' 2))
    Assert-Equal $r.Conflicts.Count 0 'Expedite policies for different releases do not conflict'
    Assert-Equal $r.Flags ''
    $r = Get-SampleResult @((& $expedite '2026-11-10T00:00:00Z' 1), (& $expedite '2026-11-10T00:00:00Z' 2))
    Assert-Equal $r.Conflicts.Count 1 'The same release with another restart deadline is a real conflict'

    # Removable storage writes System/AllowStorageCard; older snapshots with the raw value are not drift
    Assert-Equal (Resolve-LegacyCspBridge -BridgeKey "$general/storageBlockRemovableStorage" -Value $true).CspKey 'x:csp:./device/vendor/msft/policy/config/system/allowstoragecard'
    Assert-True (Test-LensSameUnsetValue -Key 'intent:x' -A 'False' -B 'Not configured')
    Assert-True (-not (Test-LensSameUnsetValue -Key 'intent:x' -A 'True' -B 'Not configured'))
    Assert-True (-not (Test-LensSameUnsetValue -Key 'cat:x' -A 'False' -B 'Not configured'))
}

Test-Case 'Default compliance: a check-in threshold outside 1 to 120 days is a missing value, never "0 days"' {
    $convert = { param($Settings) Convert-TenantDefaultCompliance -Corpus ([pscustomobject]@{ tenantSettings = [pscustomobject]$Settings }) }
    $missing = & $convert @{ secureByDefault = $false; deviceComplianceCheckinThresholdDays = 0 }
    Assert-True ($null -eq $missing.CheckinThresholdDays)
    Assert-Match $missing.Summary 'validity period: not returned'
    Assert-NotMatch $missing.Summary '0 days'
    $set = & $convert @{ secureByDefault = $true; deviceComplianceCheckinThresholdDays = 120; enableEnhancedJailBreakDetection = $false }
    Assert-Equal $set.CheckinThresholdDays 120
    Assert-Match $set.Summary 'validity period: 120 days'
    Assert-Equal (Get-LensDefaultComplianceFacts ([pscustomobject]$set)) 'SecureByDefault=True · CheckinThresholdDays=120 · EnhancedJailbreakDetection=False'
}

#endregion

$passed = @($script:Results | Where-Object { $_.Passed }).Count
$failed = @($script:Results | Where-Object { -not $_.Passed }).Count
$totalMs = ($script:Results | Measure-Object -Property Ms -Sum).Sum
Write-Host ''
$color = if ($failed -eq 0) { 'Green' } else { 'Red' }
Write-Host ("CoreRegressions.ps1 completed in {0}ms -- Passed: {1}, Failed: {2}, Total: {3}" -f $totalMs, $passed, $failed, $script:Results.Count) -ForegroundColor $color
if ($failed -gt 0) { exit 1 }
