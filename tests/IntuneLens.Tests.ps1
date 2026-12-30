#Requires -Version 7.4
<#
.SYNOPSIS
    Fast, deterministic offline test suite for Intune Lens (IntuneLens.ps1 + IntuneLens.html).
.DESCRIPTION
    Zero Microsoft Graph sign-in or external modules required. Uses synthetic Contoso test data only.
    Compatible with both direct execution (`pwsh -NoProfile -File .\tests\IntuneLens.Tests.ps1`)
    and Pester (`pwsh -NoProfile -Command "Invoke-Pester .\tests\IntuneLens.Tests.ps1"`).
#>
[CmdletBinding()]
param()

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8   # node writes UTF-8; Windows consoles default to an OEM code page

$script:RepoRoot         = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$script:LensScriptPath   = Join-Path $script:RepoRoot 'IntuneLens.ps1'
$script:LensTemplatePath = Join-Path $script:RepoRoot 'IntuneLens.html'

#region ---------- Dual-mode test harness (Direct pwsh OR Pester 3.x / 5.x) -------------------

$script:IsUnderPester = [bool](Get-PSCallStack | Where-Object {
    $_.Command -eq 'Invoke-Pester' -or
    ($_.InvocationInfo -and $_.InvocationInfo.MyCommand -and $_.InvocationInfo.MyCommand.ModuleName -eq 'Pester')
})

if (-not $script:IsUnderPester) {
    $script:TestResults  = [System.Collections.Generic.List[object]]::new()
    $script:CurrentSuite = ''

    function Describe {
        param([string]$Name, [scriptblock]$Body)
        $script:CurrentSuite = $Name
        Write-Host "`n[$Name]" -ForegroundColor Cyan
        & $Body
    }

    function It {
        param([string]$Name, [scriptblock]$Body)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            & $Body
            $sw.Stop()
            [void]$script:TestResults.Add([pscustomobject]@{
                Suite      = $script:CurrentSuite
                Test       = $Name
                Passed     = $true
                DurationMs = $sw.ElapsedMilliseconds
                Error      = ''
            })
            Write-Host ("  [PASS] {0} ({1}ms)" -f $Name, $sw.ElapsedMilliseconds) -ForegroundColor Green
        }
        catch {
            $sw.Stop()
            $errText = $_.Exception.Message
            [void]$script:TestResults.Add([pscustomobject]@{
                Suite      = $script:CurrentSuite
                Test       = $Name
                Passed     = $false
                DurationMs = $sw.ElapsedMilliseconds
                Error      = $errText
            })
            Write-Host ("  [FAIL] {0} ({1}ms)`n         -> {2}" -f $Name, $sw.ElapsedMilliseconds, $errText) -ForegroundColor Red
        }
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
        $expType = if ($null -eq $Expected) { 'null' } else { $Expected.GetType().Name }
        $actType = if ($null -eq $Actual) { 'null' } else { $Actual.GetType().Name }
        throw ("{0}Expected '{1}' ({2}), got '{3}' ({4})" -f $prefix, $Expected, $expType, $Actual, $actType)
    }
}

function Assert-Null {
    param($Actual, [string]$Message = '')
    if ($null -ne $Actual) {
        $prefix = if ($Message) { "$Message -- " } else { '' }
        throw ("{0}Expected null, got '{1}'" -f $prefix, $Actual)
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

function Get-HtmlDataIsland {
    param([Parameter(Mandatory = $true)][string]$Html)
    $m = [regex]::Match($Html, '<script\s+id="reportData"\s+type="application/json">([\s\S]*?)</script>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    Assert-True $m.Success 'Could not locate <script id="reportData" type="application/json">...</script>'
    return $m.Groups[1].Value
}

function Get-HtmlExecutableScripts {
    param([Parameter(Mandatory = $true)][string]$Html)
    $blocks = [System.Collections.Generic.List[string]]::new()
    $matchesList = [regex]::Matches($Html, '<script(?<attrs>[^>]*)>(?<body>[\s\S]*?)</script>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    foreach ($m in $matchesList) {
        if ($m.Groups['attrs'].Value -match 'type\s*=\s*["'']application/json["'']') { continue }
        $body = $m.Groups['body'].Value.Trim()
        if ($body) { [void]$blocks.Add($body) }
    }
    return $blocks.ToArray()
}

function Test-JsSyntaxWithNode {
    param([Parameter(Mandatory = $true)][string]$Code, [string]$Label = 'inline script')
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    Assert-True ($null -ne $nodeCmd) 'node runtime is required to validate IntuneLens.html JavaScript syntax.'
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("intunelens-js-{0}.js" -f [guid]::NewGuid().ToString('n'))
    try {
        [System.IO.File]::WriteAllText($tmp, $Code, [System.Text.UTF8Encoding]::new($false))
        $out = & node --check $tmp 2>&1
        Assert-Equal $LASTEXITCODE 0 ("node --check failed in ${Label}: " + ($out -join "`n"))
    }
    finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-LensHtmlJs {
    param(
        [Parameter(Mandatory = $true)][string]$DataJson,
        [Parameter(Mandatory = $true)][string]$Expression,
        [switch]$Async
    )
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    Assert-True ($null -ne $nodeCmd) 'node runtime is required to run headless IntuneLens.html UI tests.'

    $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
    $execBlocks = @(Get-HtmlExecutableScripts -Html $html)
    Assert-True ($execBlocks.Count -ge 1) 'Expected executable <script> blocks in IntuneLens.html'
    # Combine body app scripts (skipping tiny head theme IIFE if multiple blocks exist) and strip trailing auto-init()
    $appScripts = if ($execBlocks.Count -gt 1) { ($execBlocks[1..($execBlocks.Count - 1)] -join "`n") } else { $execBlocks[0] }
    $jsMain = [regex]::Replace($appScripts, '\binit\(\);\s*$', '')

    $domPrelude = @'
var __mkEl = function(tag) {
  var el = {
    tagName: String(tag || "DIV").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    innerHTML: "",
    outerHTML: "",
    value: "",
    checked: true,
    hidden: false,
    disabled: false,
    inert: false,
    open: false,
    tabIndex: -1,
    scrollTop: 0,
    offsetParent: {},
    isConnected: true,
    dataset: {},
    options: [],
    selectedOptions: [{ textContent: "Category", value: "Category" }],
    children: [],
    childNodes: [],
    style: { setProperty: function(){}, display: "", flex: "", cssText: "" },
    classList: {
      _s: new Set(),
      add: function() { for (var i = 0; i < arguments.length; i++) this._s.add(arguments[i]); },
      remove: function() { for (var i = 0; i < arguments.length; i++) this._s.delete(arguments[i]); },
      toggle: function(c, f) { var on = f === undefined ? !this._s.has(c) : Boolean(f); if (on) this._s.add(c); else this._s.delete(c); return on; },
      contains: function(c) { return this._s.has(c); }
    },
    setAttribute: function(k, v) { this[k] = String(v); },
    removeAttribute: function(k) { delete this[k]; },
    getAttribute: function(k) { return k in this ? String(this[k]) : ""; },
    hasAttribute: function(k) { return k in this; },
    appendChild: function(ch) {
      if (ch && ch.tagName === "FRAGMENT") {
        for (var i = 0; i < ch.children.length; i++) { this.children.push(ch.children[i]); this.childNodes.push(ch.children[i]); }
      } else if (ch) {
        this.children.push(ch); this.childNodes.push(ch);
        if (this.tagName === "SELECT" && ch.tagName === "OPTION") this.options.push(ch);
      }
      return ch;
    },
    add: function(opt) {
      if (opt) { this.options.push(opt); this.children.push(opt); this.childNodes.push(opt); }
    },
    replaceChildren: function() { this.children = []; this.childNodes = []; this.options = []; this.innerHTML = ""; },
    insertAdjacentHTML: function(pos, h) { this.innerHTML += String(h || ""); },
    prepend: function(ch) { if (ch) { this.children.unshift(ch); this.childNodes.unshift(ch); } },
    _qs: {},
    _listeners: {},
    querySelector: function(sel) {
      if (!this._qs[sel]) this._qs[sel] = __mkEl(sel);
      return this._qs[sel];
    },
    querySelectorAll: function() { return []; },
    closest: function() { return null; },
    contains: function() { return false; },
    addEventListener: function(ev, fn) {
      if (!this._listeners[ev]) this._listeners[ev] = [];
      this._listeners[ev].push(fn);
    },
    click: function() {
      var ls = this._listeners["click"] || [];
      for (var i = 0; i < ls.length; i++) ls[i]({ preventDefault: function(){}, stopPropagation: function(){}, target: this });
    },
    getBoundingClientRect: function() { return { height: 48, width: 1200, left: 0, right: 1200, top: 0, bottom: 48 }; },
    getClientRects: function() { return [{ width: 100, height: 20 }]; },
    getAnimations: function() { return []; },
    focus: function() {},
    select: function() {},
    setSelectionRange: function() {},
    scrollIntoView: function() {},
    showModal: function() { this.open = true; },
    close: function() { this.open = false; },
    remove: function() {}
  };
  return el;
};
var Option = function(text, value) {
  var o = __mkEl("OPTION");
  o.textContent = String(text == null ? "" : text);
  o.value = String(value === undefined ? o.textContent : value);
  return o;
};
var __els = {};
var __getEl = function(id) {
  if (id === "reportData") return { textContent: __RAW_JSON__ };
  if (!__els[id]) {
    var tag = (id === "devSel" || id === "groupBy" || id === "cmpA" || id === "cmpB" || id === "aiMode" || id === "aiScope" || id === "aiLimit" || id === "aiPart" || id === "aiStart" || id === "aiEnd" || id === "mobileSort") ? "SELECT" : "DIV";
    __els[id] = __mkEl(tag);
    __els[id].id = id;
    if (id === "aiMode") { ["Full","Troubleshooting","Security","Changes"].forEach(function(m){ __els[id].add(new Option(m, m)); }); __els[id].value = "Full"; }
    if (id === "aiScope") { __els[id].add(new Option("Current filtered view","filtered")); __els[id].add(new Option("Current scope","current")); __els[id].add(new Option("All scopes","all")); __els[id].value = "current"; }
    if (id === "aiLimit") { __els[id].value = "32000"; }
    if (id === "aiMask") { __els[id].checked = true; }
  }
  return __els[id];
};
var __qsMap = {};
var document = {
  title: "",
  getElementById: __getEl,
  documentElement: __mkEl("HTML"),
  body: __mkEl("BODY"),
  activeElement: __mkEl("BODY"),
  createElement: function(t) { return __mkEl(t); },
  createDocumentFragment: function() { return __mkEl("FRAGMENT"); },
  querySelector: function(sel) {
    if (sel === "#tblSettings tbody") return __getEl("__tblSettingsTbody");
    if (sel === "#tblPolicies tbody") return __getEl("__tblPoliciesTbody");
    if (sel === "#tblApps tbody") return __getEl("__tblAppsTbody");
    if (sel === "#tblAppConfigs tbody") return __getEl("__tblAppConfigsTbody");
    if (sel === "#tblConflicts tbody") return __getEl("__tblConflictsTbody");
    if (sel === "#tblCompare tbody") return __getEl("__tblCompareTbody");
    if (!__qsMap[sel]) __qsMap[sel] = __mkEl("DIV");
    return __qsMap[sel];
  },
  querySelectorAll: function() { return []; },
  addEventListener: function() {},
  contains: function() { return true; },
  execCommand: function() { return true; }
};
var __lsMap = new Map();
var localStorage = {
  getItem: function(k) { return __lsMap.has(String(k)) ? __lsMap.get(String(k)) : null; },
  setItem: function(k, v) { __lsMap.set(String(k), String(v)); },
  removeItem: function(k) { __lsMap.delete(String(k)); },
  clear: function() { __lsMap.clear(); }
};
var ResizeObserver = function() { this.observe = function(){}; this.disconnect = function(){}; };
var MutationObserver = function() { this.observe = function(){}; this.disconnect = function(){}; };
var IntersectionObserver = function() { this.observe = function(){}; this.disconnect = function(){}; };
var window = {
  matchMedia: function() { return { matches: false, addEventListener: function(){} }; },
  addEventListener: function() {},
  dispatchEvent: function() {},
  getSelection: function() { return { toString: function(){ return ""; } }; },
  getComputedStyle: function() { return { display: "block" }; },
  print: function() { window.__printCalls = (window.__printCalls || 0) + 1; },
  __printCalls: 0,
  scrollY: 0,
  scrollTo: function() {},
  localStorage: localStorage,
  ResizeObserver: ResizeObserver
};
var DOMParser = function() {};
DOMParser.prototype.parseFromString = function(html) {
  var m = /<script[^>]*\bid=["']reportData["'][^>]*>([\s\S]*?)<\/script>/i.exec(String(html || ""));
  if (!m) m = /<script[^>]*type=["']application\/json["'][^>]*>([\s\S]*?)<\/script>/i.exec(String(html || ""));
  var txt = m ? m[1] : "";
  return {
    getElementById: function(id) { return (id === "reportData" && txt) ? { textContent: txt } : null; },
    querySelector: function() { return txt ? { textContent: txt } : null; }
  };
};
var requestAnimationFrame = function() { return 1; };
var cancelAnimationFrame = function() {};
var requestIdleCallback = function() { return 1; };
var cancelIdleCallback = function() {};
var getComputedStyle = window.getComputedStyle;
var location = { href: "file:///report.html", hash: "" };
var history = { pushState: function(){}, replaceState: function(){} };
var navigator = { clipboard: null };
var setTimeout = function() { return 1; };
var clearTimeout = function() {};
'@

    $tmpSrc  = Join-Path ([System.IO.Path]::GetTempPath()) ("il-src-{0}.js" -f [guid]::NewGuid().ToString('n'))
    $tmpData = Join-Path ([System.IO.Path]::GetTempPath()) ("il-dat-{0}.json" -f [guid]::NewGuid().ToString('n'))
    $tmpExpr = Join-Path ([System.IO.Path]::GetTempPath()) ("il-exp-{0}.js" -f [guid]::NewGuid().ToString('n'))
    $tmpRun  = Join-Path ([System.IO.Path]::GetTempPath()) ("il-run-{0}.js" -f [guid]::NewGuid().ToString('n'))
    try {
        [System.IO.File]::WriteAllText($tmpSrc, ($domPrelude + "`n" + $jsMain), [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText($tmpData, $DataJson, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText($tmpExpr, $Expression, [System.Text.UTF8Encoding]::new($false))

        if ($Async) {
            $driver = @'
const fs = require('fs');
const [srcPath, datPath, expPath] = process.argv.slice(2);
const fn = new Function('__RAW_JSON__', fs.readFileSync(srcPath, 'utf8') + '\nreturn (async function(){\n' + fs.readFileSync(expPath, 'utf8') + '\n})();');
Promise.resolve(fn(fs.readFileSync(datPath, 'utf8'))).then(
  v => { process.stdout.write(JSON.stringify(v)); },
  e => { console.error(e && e.stack ? e.stack : String(e)); process.exit(1); }
);
'@
            [System.IO.File]::WriteAllText($tmpRun, $driver, [System.Text.UTF8Encoding]::new($false))
            $out = & node $tmpRun $tmpSrc $tmpData $tmpExpr 2>&1
            Assert-Equal $LASTEXITCODE 0 ("Node async runtime error: " + ($out -join "`n"))
            return (($out -join "`n") | ConvertFrom-Json)
        }

        $syncDriver = @'
const fs = require('fs');
const [srcPath, datPath, expPath] = process.argv.slice(2);
const fn = new Function('__RAW_JSON__', fs.readFileSync(srcPath, 'utf8') + '\n' + fs.readFileSync(expPath, 'utf8'));
process.stdout.write(JSON.stringify(fn(fs.readFileSync(datPath, 'utf8'))));
'@
        [System.IO.File]::WriteAllText($tmpRun, $syncDriver, [System.Text.UTF8Encoding]::new($false))
        $out = & node $tmpRun $tmpSrc $tmpData $tmpExpr 2>&1
        Assert-Equal $LASTEXITCODE 0 ("Node sync runtime error: " + ($out -join "`n"))
        return (($out -join "`n") | ConvertFrom-Json)
    }
    finally {
        Remove-Item -LiteralPath $tmpSrc, $tmpData, $tmpExpr, $tmpRun -Force -ErrorAction SilentlyContinue
    }
}

function Assert-PrivatePermissions {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-True (Test-Path -LiteralPath $Path) "Expected output file to exist: $Path"
    if ($IsLinux -or $IsMacOS) {
        $mode = [System.IO.File]::GetUnixFileMode($Path)
        $forbidden = [System.IO.UnixFileMode]'GroupRead, GroupWrite, GroupExecute, OtherRead, OtherWrite, OtherExecute'
        Assert-Equal ([int]($mode -band $forbidden)) 0 ("File '{0}' has overly permissive Unix mode '{1}'" -f $Path, $mode)
    }
    elseif ($IsWindows) {
        $acl = Get-Acl -LiteralPath $Path
        Assert-True ([bool]$acl.AreAccessRulesProtected) ("File '{0}' does not have NTFS ACL inheritance disabled" -f $Path)
        $meSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $allowedSids = @($meSid, 'S-1-5-18', 'S-1-5-32-544')
        foreach ($rule in @($acl.Access)) {
            $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            Assert-True ($allowedSids -contains $sid) ("File '{0}' has unexpected NTFS ACE for SID '{1}'" -f $Path, $sid)
        }
    }
}

function New-SyntheticContosoSnapshot {
    param(
        [string]$DeviceName = 'WIN-PC01',
        [string]$SerialNumber = 'SN-001',
        [string]$BitLockerVal = '1',
        [string]$Generated = '2026-12-05 14:30',
        [string]$GeneratedIso = '2026-12-05T14:30:00Z'
    )
    return [ordered]@{
        schema               = 9
        version              = '0.1.0-alpha'
        query                = "Device: $DeviceName"
        mode                 = 'name'
        scope                = 'device'
        generated            = $Generated
        generatedIso         = $GeneratedIso
        utcOffset            = '+00:00'
        tenant               = '00000000-0000-0000-0000-000000000001'
        tenantName           = 'Contoso'
        tenantDomain         = 'contoso.com'
        account              = 'alex.rivera@contoso.com'
        environment          = 'Global'
        portalBase           = 'https://intune.microsoft.com'
        redactedSecrets      = $false
        excludedScriptBodies = $false
        fastMode             = $false
        diffDefault          = $false
        omaSecretKeys        = @('00000000-0000-0000-0000-000000000202|oma:./device/vendor/msft/bitlocker/escrowsecret')
        decryptedOmaSettings = @('Contoso Custom OMA: Escrow Secret (./Device/Vendor/MSFT/BitLocker/EscrowSecret)')
        warnings             = @()
        devices              = @(
            [ordered]@{
                Device = [ordered]@{
                    Scope          = 'device'
                    DeviceName     = $DeviceName
                    SerialNumber   = $SerialNumber
                    IntuneDeviceId = '00000000-0000-0000-0000-000000000051'
                    EntraDeviceId  = '00000000-0000-0000-0000-000000000061'
                    PrimaryUser    = 'alex.rivera@contoso.com'
                    EvaluatedUser  = 'alex.rivera@contoso.com'
                    OS             = 'Windows 10.0.22631.4317'
                    Model          = 'Contoso Book 14'
                    Compliance     = 'Compliant'
                    JoinType       = 'Microsoft Entra joined'
                    LastSync       = '2026-12-05 14:00'
                    DeviceGroups   = @('Contoso Pilot')
                    UserGroups     = @('Contoso Workforce')
                }
                Policies = @(
                    [ordered]@{
                        PolicyId         = '00000000-0000-0000-0000-000000000201'
                        Name             = 'Contoso BitLocker Baseline'
                        Family           = 'catalog'
                        FamilyLabel      = 'Endpoint Security - Disk Encryption'
                        Area             = 'diskencryption'
                        Platform         = 'windows'
                        Status           = 'Applies'
                        Reported         = 'Succeeded (2)'
                        Via              = 'Include: Contoso Pilot'
                        SettingCount     = 2
                        Modified         = '2026-12-01'
                        Desc             = 'XSS probe </script><img src=x onerror=alert(1)>'
                        AssignmentDetail = @(
                            [ordered]@{ Mode = 'Include'; Target = 'Group: Contoso Pilot'; GroupId = '00000000-0000-0000-0000-000000000101'; Filter = ''; FilterMode = ''; Hit = 'Yes' }
                        )
                    },
                    [ordered]@{
                        PolicyId         = '00000000-0000-0000-0000-000000000202'
                        Name             = 'Contoso Custom OMA'
                        Family           = 'legacy'
                        FamilyLabel      = 'Template - Custom OMA-URI'
                        Area             = 'configuration'
                        Platform         = 'windows'
                        Status           = 'Applies'
                        Reported         = 'Error (5)'
                        Via              = 'Include: All devices'
                        SettingCount     = 2
                        Modified         = '2026-12-01'
                        AssignmentDetail = @(
                            [ordered]@{ Mode = 'Include'; Target = 'All devices'; GroupId = ''; Filter = ''; FilterMode = ''; Hit = 'Yes' }
                        )
                    },
                    [ordered]@{
                        PolicyId         = '00000000-0000-0000-0000-000000000203'
                        Name             = 'Contoso Compliance A'
                        Family           = 'compliance'
                        FamilyLabel      = 'Compliance - Windows'
                        Area             = 'compliance'
                        Platform         = 'windows'
                        Status           = 'Applies'
                        Reported         = 'Compliant'
                        Via              = 'Include: All devices'
                        SettingCount     = 1
                        Modified         = '2026-12-01'
                        AssignmentDetail = @(
                            [ordered]@{ Mode = 'Include'; Target = 'All devices'; GroupId = ''; Filter = ''; FilterMode = ''; Hit = 'Yes' }
                        )
                    }
                )
                Settings = @(
                    [ordered]@{
                        PolicyId     = '00000000-0000-0000-0000-000000000201'
                        PolicyName   = 'Contoso BitLocker Baseline'
                        FamilyLabel  = 'Endpoint Security - Disk Encryption'
                        Category     = 'BitLocker'
                        Key          = 'device_vendor_msft_bitlocker_requiredeviceencryption'
                        Setting      = 'Require Device Encryption'
                        Value        = $BitLockerVal
                        Via          = 'Include: Contoso Pilot'
                        Conflict     = 'CONFLICT'
                        ConflictKeys = @('x:csp:./device/vendor/msft/bitlocker/requiredeviceencryption')
                    },
                    [ordered]@{
                        PolicyId     = '00000000-0000-0000-0000-000000000201'
                        PolicyName   = 'Contoso BitLocker Baseline'
                        FamilyLabel  = 'Endpoint Security - Disk Encryption'
                        Category     = 'BitLocker'
                        Key          = 'csv_formula_probe'
                        Setting      = 'Formula Probe'
                        Value        = "=CMD|' /C calc'!A0"
                        Via          = 'Include: Contoso Pilot'
                        Conflict     = ''
                        ConflictKeys = @('csv_formula_probe')
                    },
                    [ordered]@{
                        PolicyId     = '00000000-0000-0000-0000-000000000202'
                        PolicyName   = 'Contoso Custom OMA'
                        FamilyLabel  = 'Template - Custom OMA-URI'
                        Category     = 'Custom OMA-URI'
                        Key          = 'oma:./device/vendor/msft/bitlocker/escrowsecret'
                        Setting      = 'Custom OMA-URI: Escrow Secret (./Device/Vendor/MSFT/BitLocker/EscrowSecret)'
                        Value        = 'SyntheticPlaintextOmaSecret-001'
                        IsSecret     = $true
                        Via          = 'Include: All devices'
                        Conflict     = ''
                        ConflictKeys = @('oma:./device/vendor/msft/bitlocker/escrowsecret')
                    },
                    [ordered]@{
                        PolicyId     = '00000000-0000-0000-0000-000000000202'
                        PolicyName   = 'Contoso Custom OMA'
                        FamilyLabel  = 'Template - Custom OMA-URI'
                        Category     = 'Script body'
                        Key          = 'script:00000000-0000-0000-0000-000000000202:scriptContent'
                        Setting      = 'Script content (setup.ps1)'
                        Value        = "Write-Output 'SyntheticScriptBody-001'"
                        Via          = 'Include: All devices'
                        Conflict     = ''
                        ConflictKeys = @('script:00000000-0000-0000-0000-000000000202:scriptContent')
                    },
                    [ordered]@{
                        PolicyId     = '00000000-0000-0000-0000-000000000203'
                        PolicyName   = 'Contoso Compliance A'
                        FamilyLabel  = 'Compliance - Windows'
                        Category     = 'System Security'
                        Key          = 'compliance:passwordMinimumLength'
                        Setting      = 'Minimum Password Length'
                        Value        = '12'
                        Via          = 'Include: All devices'
                        Conflict     = 'ComplianceUnion'
                        ConflictKeys = @('compliance:passwordMinimumLength')
                    }
                )
                Shadow = @(
                    [ordered]@{
                        PolicyId    = '00000000-0000-0000-0000-000000000204'
                        PolicyName  = 'Contoso Update Ring'
                        FamilyLabel = 'Windows Update'
                        Category    = 'Windows Update'
                        Key         = 'wufb:deferral'
                        Setting     = 'Quality Update Deferral'
                        Value       = '7'
                        Status      = 'ManagedByConfigMgr'
                    }
                )
                Conflicts = @(
                    [ordered]@{
                        Key     = 'x:csp:./device/vendor/msft/bitlocker/requiredeviceencryption'
                        Kind    = 'conflict'
                        Setting = 'Require Device Encryption'
                        Sources = @(
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000201'; Policy = 'Contoso BitLocker Baseline'; Value = $BitLockerVal },
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000202'; Policy = 'Contoso Custom OMA'; Value = '0' }
                        )
                    },
                    [ordered]@{
                        Key     = 'compliance:passwordMinimumLength'
                        Kind    = 'compliance-union'
                        Setting = 'Minimum Password Length'
                        Sources = @(
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000203'; Policy = 'Contoso Compliance A'; Value = '12' },
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000205'; Policy = 'Contoso Compliance B'; Value = '14' }
                        )
                    },
                    [ordered]@{
                        Key     = 'device_vendor_msft_policy_config_defender_excludedpaths'
                        Kind    = 'additive-merge'
                        Setting = 'Excluded Paths'
                        Sources = @(
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000201'; Policy = 'Contoso BitLocker Baseline'; Value = 'C:\ContosoA' },
                            [ordered]@{ PolicyId = '00000000-0000-0000-0000-000000000202'; Policy = 'Contoso Custom OMA'; Value = 'C:\ContosoB' }
                        )
                    }
                )
                Apps = @(
                    [ordered]@{
                        AppId           = '00000000-0000-0000-0000-000000000301'
                        Name            = 'Contoso Agent'
                        Type            = 'Win32 app'
                        Platform        = 'windows'
                        Publisher       = 'Contoso'
                        Version         = '2.1.0'
                        Status          = 'Applies'
                        EffectiveIntent = 'required'
                        EffectiveLabel  = 'Required'
                        IntentConflict  = $false
                        Reported        = [ordered]@{ Intent = 'Required'; InstallState = 'Failed'; Version = '2.0.0'; Mismatch = $false }
                        Intents         = @()
                        Info            = @([ordered]@{ Label = 'Detection rules'; Value = 'SyntheticAppRule-001' })
                        Relationships   = @(
                            [ordered]@{ Relation = 'Depends on'; Type = 'autoInstall'; TargetId = '00000000-0000-0000-0000-000000000302'; TargetName = 'Contoso Runtime'; TargetVersion = '1.0.0' }
                        )
                    },
                    [ordered]@{
                        AppId           = '00000000-0000-0000-0000-000000000302'
                        Name            = 'Contoso Runtime'
                        Type            = 'Win32 app'
                        Platform        = 'windows'
                        Publisher       = 'Contoso'
                        Version         = '1.0.0'
                        Status          = 'Applies'
                        EffectiveIntent = 'required'
                        EffectiveLabel  = 'Required'
                        IntentConflict  = $false
                        Reported        = [ordered]@{ Intent = 'Required'; InstallState = 'Installed'; Version = '1.0.0'; Mismatch = $false }
                        Intents         = @()
                        Info            = @()
                        Relationships   = @()
                    }
                )
                DefaultCompliance = [ordered]@{ SecureByDefault = $true; CheckinThresholdDays = 30; EnhancedJailbreakDetection = $false; Summary = 'Compliant by default' }
                ConditionalAccess = @(
                    [ordered]@{ Id = '00000000-0000-0000-0000-000000000401'; Name = 'Require Compliant Device'; State = 'Enabled'; GrantControls = @('compliantDevice'); Outcome = 'Satisfied'; Reason = 'Device is compliant' }
                )
            }
        )
    }
}

#endregion

# Dot-source IntuneLens.ps1 once for in-process unit and contract tests (dot-source guard prevents main execution)
. $script:LensScriptPath

#region ---------- Suite 1: AST Syntax, Encoding/CRLF & Parameter Contract --------------------

Describe 'Suite 1: IntuneLens.ps1 AST Syntax, Encoding/CRLF & Parameter Contract' {
    It 'IntuneLens.ps1 and all tests\*.ps1 parse with zero PowerShell 7.4+ AST errors' {
        $targets = @($script:LensScriptPath) + @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File | Select-Object -ExpandProperty FullName)
        foreach ($file in $targets) {
            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
            Assert-Equal @($errors).Count 0 ("AST parse errors in $([IO.Path]::GetFileName($file)): " + (@($errors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; '))
            if ($file -eq $script:LensScriptPath) {
                Assert-True ($null -ne $ast.ScriptRequirements -and $ast.ScriptRequirements.RequiredPSVersion -ge [version]'7.4') 'IntuneLens.ps1 must declare #Requires -Version 7.4'
            }
        }
    }

    It 'Repository files preserve UTF-8 (no BOM) encoding and CRLF line endings' {
        $repoFiles = @(
            $script:LensScriptPath,
            $script:LensTemplatePath,
            (Join-Path $script:RepoRoot 'README.md'),
            (Join-Path $script:RepoRoot 'docs' 'reference.md')
        ) + @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File | Select-Object -ExpandProperty FullName)

        foreach ($file in $repoFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($file)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            Assert-Equal $hasBom $false ("File '$([IO.Path]::GetFileName($file))' unexpectedly has a UTF-8 BOM")
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            $bareLf = ([regex]::Matches($text, "(?<!`r)`n")).Count
            Assert-Equal $bareLf 0 ("File '$([IO.Path]::GetFileName($file))' contains $bareLf bare LF line ending(s); expected CRLF")
        }
    }

    It 'Comment-based help and parameter contract document all CLI switches and aliases' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:LensScriptPath, [ref]$tokens, [ref]$errors)
        $hc = $ast.GetHelpContent()
        Assert-True ($null -ne $hc) 'AST GetHelpContent() returned $null'
        Assert-True ([bool]($hc.Synopsis -and $hc.Synopsis.Trim())) '.SYNOPSIS must not be empty'

        $help = Get-Help $script:LensScriptPath -Full
        $helpParams = @($help.parameters.parameter)
        $astParamNames = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } | Sort-Object)
        $helpParamNames = @($helpParams | ForEach-Object { $_.name } | Sort-Object)
        Assert-Equal ($helpParamNames -join ',') ($astParamNames -join ',') 'Get-Help parameter list does not match AST param() block'

        $undocumented = @($helpParams | Where-Object { -not (($_.description | Out-String).Trim()) } | ForEach-Object { $_.name })
        Assert-Equal $undocumented.Count 0 ("Parameters missing Get-Help descriptions: $($undocumented -join ', ')")

        foreach ($requiredParam in @(
            'SerialNumber', 'DeviceName', 'DeviceId', 'Group', 'AssignmentFilter', 'InputFile', 'All',
            'ScopeGroup', 'ScopeFilter', 'ScopeTag', 'FromJson', 'Compare', 'Baseline',
            'User', 'SimulateAddGroup', 'SimulateRemoveGroup', 'SimulateGroupTarget',
            'Fast', 'ExcludeWorkloads', 'ExcludeScriptBodies', 'IncludeConditionalAccess', 'IncludeCloudPc',
            'ExportHtml', 'ExportCsv', 'ExportJson', 'ExportDiffJson', 'ExportLLM', 'LLMMode', 'LLMAnonymize', 'LLMMaxTokens',
            'NoHtml', 'Open', 'RedactSecrets', 'AllowOmaReadWriteScope', 'AuditLog',
            'FailOnDrift', 'FailOnConflict', 'FailOnReportedError',
            'MaxDevices', 'CacheMinutes', 'ThrottleLimit', 'Refresh', 'PassThru',
            'TenantId', 'ClientId', 'CertificateThumbprint', 'AccessToken', 'Identity', 'Environment', 'UseDeviceCode'
        )) {
            Assert-True ($astParamNames -contains $requiredParam) "Expected CLI parameter -$requiredParam in IntuneLens.ps1"
        }

        $badConsoleCalls = @($ast.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and
            $n.GetCommandName() -eq 'Write-LensConsole' -and
            @($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -ieq 'f' }).Count -gt 0
        }, $true))
        Assert-Equal $badConsoleCalls.Count 0 'Found unparenthesized Write-LensConsole -f call(s)'
    }

    It 'Test-ShouldRunLensMain guards dot-sourcing for tests while allowing normal and VS Code Run invocations' {
        $origNoMain = $env:INTUNELENS_NO_MAIN
        try {
            $env:INTUNELENS_NO_MAIN = ''
            Assert-Equal (Test-ShouldRunLensMain -InvocationName '.\IntuneLens.ps1' -HostName 'ConsoleHost' -ScriptPath 'D:\Repo\IntuneLens.ps1' -CallStack @()) $true
            Assert-Equal (Test-ShouldRunLensMain -InvocationName '.' -HostName 'ConsoleHost' -ScriptPath 'D:\Repo\IntuneLens.ps1' -CallStack @()) $false
            Assert-Equal (Test-ShouldRunLensMain -InvocationName '.' -HostName 'Visual Studio Code Host' -ScriptPath 'D:\Repo\IntuneLens.ps1' -CallStack @([pscustomobject]@{ ScriptName = 'D:\Repo\IntuneLens.ps1' })) $true
            Assert-Equal (Test-ShouldRunLensMain -InvocationName '.' -HostName 'Visual Studio Code Host' -ScriptPath 'D:\Repo\IntuneLens.ps1' -CallStack @([pscustomobject]@{ ScriptName = 'D:\Repo\IntuneLens.ps1' }, [pscustomobject]@{ ScriptName = 'D:\Repo\tests\IntuneLens.Tests.ps1' })) $false
            $env:INTUNELENS_NO_MAIN = '1'
            Assert-Equal (Test-ShouldRunLensMain -InvocationName '.\IntuneLens.ps1' -HostName 'ConsoleHost' -ScriptPath 'D:\Repo\IntuneLens.ps1' -CallStack @()) $false
        }
        finally {
            $env:INTUNELENS_NO_MAIN = $origNoMain
        }
    }
}

#endregion

#region ---------- Suite 2: Secret Scrubbing, -RedactSecrets & CSV Safety ---------------------

Describe 'Suite 2: Secret Scrubbing, -RedactSecrets Helpers & CSV Injection Neutralization' {
    It 'Protect-LensCommandLine scrubs secret options, -EncodedCommand secrets, and nested ConvertTo-SecureString safely' {
        $cmd = 'setup.exe /qn --password=TopSecret99 --api-key "my-secret-key" /token:abc123 --mode=silent'
        $safe = Protect-LensCommandLine -Text $cmd
        Assert-NotMatch $safe 'TopSecret99' 'Password leaked in command line'
        Assert-NotMatch $safe 'my-secret-key' 'API key leaked in command line'
        Assert-NotMatch $safe 'abc123' 'Token leaked in command line'
        Assert-Match $safe '/qn' 'Benign /qn flag was removed'
        Assert-Match $safe '--mode=silent' 'Benign --mode=silent flag was removed'

        $nested = 'powershell.exe -NoProfile -Command "& ''Uninstall-Vpn.ps1'' -Password (ConvertTo-SecureString ''TopSecret123'' -AsPlainText -Force) -Silent"'
        $safeNested = Protect-LensCommandLine -Text $nested
        Assert-NotMatch $safeNested 'TopSecret123' 'Nested ConvertTo-SecureString literal leaked'
        Assert-Match $safeNested '\(secret - not shown\)' 'Expected (secret - not shown) placeholder'
        Assert-Match $safeNested 'Uninstall-Vpn\.ps1' 'Script name should remain intact'
        Assert-Match $safeNested '-Silent' 'Benign flag inside nested -Command should remain intact'

        $secretPayload = '$apiSecret = "EncodedSecret77!"'
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($secretPayload))
        $safeEnc = Protect-LensCommandLine -Text ("powershell.exe -EncodedCommand $b64")
        Assert-NotMatch $safeEnc ([regex]::Escape($b64)) 'Secret-bearing -EncodedCommand payload was not scrubbed'

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = Protect-LensCommandLine -Text ('--password="' + ('a\"' * 1500))
        $sw.Stop()
        Assert-True ($sw.ElapsedMilliseconds -lt 2000) ("Protect-LensCommandLine ReDoS guard exceeded 2000ms: $($sw.ElapsedMilliseconds)ms")
    }

    It 'Protect-LensScriptBody, Protect-LensPlistText & Remove-JsonNoise scrub secrets while preserving variables and benign keys' {
        $scriptBody = @'
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0000000000000000
-----END RSA PRIVATE KEY-----
Set-Item -Path DellSmbios:\Security\AdminPassword "BiosPass99!" -Password "OldBios88!"
net user admin MyPass123 /add
net user $dynUser $pass /add
$secLiteral = ConvertTo-SecureString 'PlainPass55!' -AsPlainText -Force
$secVar = ConvertTo-SecureString $rawVar -AsPlainText -Force
$apiSecret = "LiveApiSecret77!"
$headers = @{ Authorization = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" }
$logPath = "C:\Logs\contoso.log"
'@
        $clean = Protect-LensScriptBody -Text $scriptBody
        foreach ($secret in @('MIIEowIBAAKCAQEA0000000000000000', 'BiosPass99!', 'OldBios88!', 'MyPass123', 'PlainPass55!', 'LiveApiSecret77!', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9')) {
            Assert-NotMatch $clean ([regex]::Escape($secret)) "Script literal secret '$secret' leaked"
        }
        Assert-Match $clean 'net user \$dynUser \$pass /add' 'Variable references in net user must stay intact'
        Assert-Match $clean 'ConvertTo-SecureString \$rawVar -AsPlainText' 'Variable reference in ConvertTo-SecureString must stay intact'
        Assert-Match $clean 'C:\\Logs\\contoso\.log' 'Benign file path must stay intact'

        $plist = '<plist><dict><key>WiFiPassword</key><string>Hunter2!</string><key>SSID</key><string>ContosoCorp</string></dict></plist>'
        $safePlist = Protect-LensPlistText -Text $plist
        Assert-NotMatch $safePlist 'Hunter2!' 'Plist WiFiPassword leaked'
        Assert-Match $safePlist 'ContosoCorp' 'Benign plist SSID was dropped'

        $pairs = '[{"Name":"ApiPassword","Value":"Secret123"},{"Key":"ClientSecret","StringValue":"Token456"},{"Name":"DisplayTitle","Value":"Contoso Portal"}]' | ConvertFrom-Json -AsHashtable
        $formatted = Format-SettingValue -Value $pairs -FreeFormKeys
        Assert-NotMatch $formatted 'Secret123|Token456' 'PascalCase free-form secret pair leaked'
        Assert-Match $formatted 'Contoso Portal' 'Benign free-form pair value was dropped'
    }

    It 'Redact-LensSnapshotDevices & Get-ScopedOmaSecretMetadata scrub OMA-URI/script secrets and guard bare oma: prefix' {
        $dev = [pscustomobject]@{
            Device   = [pscustomobject]@{ DeviceName = 'WIN-PC01'; SerialNumber = 'SN-001' }
            Policies = @()
            Settings = @(
                [pscustomobject]@{ PolicyId = '00000000-0000-0000-0000-000000000202'; PolicyName = 'Contoso Custom OMA'; Key = 'oma:'; Setting = 'Other Setting'; Value = 'KeepVisible'; FamilyLabel = 'Template - Custom OMA-URI'; ConflictKeys = @('oma:') },
                [pscustomobject]@{ PolicyId = '00000000-0000-0000-0000-000000000202'; PolicyName = 'Contoso Custom OMA'; Key = 'oma:./device/vendor/msft/secret'; Setting = 'Secret Setting'; Value = 'SyntheticSecret-999'; FamilyLabel = 'Template - Custom OMA-URI'; IsSecret = $true; ConflictKeys = @('oma:./device/vendor/msft/secret') },
                [pscustomobject]@{ PolicyId = '00000000-0000-0000-0000-000000000203'; PolicyName = 'Contoso Remediation'; Key = 'remediation:r1:remediationScriptContent'; Setting = 'Remediation script'; Category = 'Script body'; Value = "`$pw = ConvertTo-SecureString 'SyntheticPass-001' -AsPlainText -Force"; FamilyLabel = 'Remediation' }
            )
            Shadow    = @()
            Conflicts = @()
            Apps      = @()
        }

        $presentKey = '00000000-0000-0000-0000-000000000202|oma:./device/vendor/msft/secret'
        $absentKey  = '00000000-0000-0000-0000-000000000299|oma:./device/vendor/msft/other'
        $presentLbl = 'Contoso Custom OMA: Secret Setting'
        $absentLbl  = 'Unrelated Policy: Other'

        $unredactedMeta = Get-ScopedOmaSecretMetadata -Results @($dev) -CandidateKeys @($presentKey, $absentKey) -CandidateLabels @($presentLbl, $absentLbl) -RedactedSecrets $false
        Assert-Equal @($unredactedMeta.OmaSecretKeys).Count 1 'Out-of-scope OMA secret key must be excluded'
        Assert-Equal @($unredactedMeta.DecryptedOmaSettings).Count 1 'Out-of-scope decryptedOmaSettings label must be excluded'

        $redactedMeta = Get-ScopedOmaSecretMetadata -Results @($dev) -CandidateKeys @($presentKey, $absentKey) -CandidateLabels @($presentLbl, $absentLbl) -RedactedSecrets $true
        Assert-Equal @($redactedMeta.DecryptedOmaSettings).Count 0 'Redacted metadata must clear DecryptedOmaSettings'

        $null = Redact-LensSnapshotDevices -Devices @($dev) -OmaSecretKeys @($presentKey) -DecryptedOmaSettings @($presentLbl)
        Assert-Equal $dev.Settings[0].Value 'KeepVisible' "Bare 'oma:' key must not falsely redact non-secret row"
        Assert-Equal $dev.Settings[1].Value '[Redacted by -RedactSecrets]' 'Secret OMA-URI row must be replaced with [Redacted by -RedactSecrets]'
        Assert-NotMatch ([string]$dev.Settings[2].Value) 'SyntheticPass-001' 'Remediation script body secret must be scrubbed'
    }

    It 'Protect-LensCsvRow neutralizes formula triggers while preserving negative numbers' {
        $row = [pscustomobject]@{
            Equals   = "=SUM(A1)"
            Plus     = "  +1+1"
            TabEq    = "`t=HYPERLINK(`"https://contoso.com`")"
            Pipe     = "|whoami"
            AtSign   = "@cmd"
            MinusCmd = "-cmd"
            NegInt   = "-42"
            NegFloat = "-3.14"
            Normal   = "Normal value"
        }
        $safe = $row | Protect-LensCsvRow
        foreach ($prop in @('Equals', 'Plus', 'TabEq', 'Pipe', 'AtSign', 'MinusCmd')) {
            Assert-True ($safe.$prop.StartsWith("'")) "Expected leading apostrophe on CSV formula cell '$prop' (got '$($safe.$prop)')"
        }
        Assert-Equal $safe.NegInt '-42'
        Assert-Equal $safe.NegFloat '-3.14'
        Assert-Equal $safe.Normal 'Normal value'
    }
}

#endregion

#region ---------- Suite 3: Conflicts, Labels, iOS/iPadOS, Tenant Naming & RSOP Engine --------

Describe 'Suite 3: Conflict Rules, Sentence-Case Labels, iOS/iPadOS, Tenant Scope Naming & RSOP' {
    It 'Find-LensSettingConflicts & Test-LensCiGates classify CONFLICT vs ComplianceUnion / AdditiveMerge / Duplicate and count only CONFLICT' {
        # Verify Legacy-to-CSP bridge maps classic BitLocker & Defender settings to x:csp:
        $bridgeBl = Resolve-LegacyCspBridge -BridgeKey 'windows10EndpointProtectionConfiguration/bitLockerEncryptDevice' -Value $true
        Assert-True ($null -ne $bridgeBl) 'Expected LegacyToCspBridge entry for bitLockerEncryptDevice'
        Assert-Equal $bridgeBl.CspKey 'x:csp:./device/vendor/msft/bitlocker/requiredeviceencryption'
        Assert-Equal $bridgeBl.XValue '1'

        $rows = [System.Collections.Generic.List[object]]::new()
        # 1) Hard CSP conflict -> Kind='conflict', Conflict='CONFLICT' (with duplicate row from pol-cat-1 to test source deduplication by PolicyId)
        [void]$rows.Add([pscustomobject]@{ Key = 'cat:bitlocker_enc'; Setting = 'Require Device Encryption'; Value = 'Enabled'; PolicyId = 'pol-cat-1'; PolicyName = 'Catalog BitLocker'; FamilyLabel = 'Settings Catalog'; ConflictKeys = @('cat:bitlocker_enc'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'cat:bitlocker_enc'; Setting = 'Require Device Encryption'; Value = 'Enabled'; PolicyId = 'pol-cat-1'; PolicyName = 'Catalog BitLocker'; FamilyLabel = 'Settings Catalog'; ConflictKeys = @('cat:bitlocker_enc'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'cat:bitlocker_enc'; Setting = 'Require Device Encryption'; Value = 'Disabled'; PolicyId = 'pol-cat-2'; PolicyName = 'Legacy BitLocker'; FamilyLabel = 'Settings Catalog'; ConflictKeys = @('cat:bitlocker_enc'); Conflict = '' })
        # 2) Compliance overlap -> Kind='compliance-union', Conflict='ComplianceUnion'
        [void]$rows.Add([pscustomobject]@{ Key = 'comp:minPwd'; Setting = 'Minimum Password Length'; Value = '8'; PolicyId = 'pol-comp-1'; PolicyName = 'Compliance 1'; FamilyLabel = 'Compliance'; ConflictKeys = @('comp:minPwd'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'comp:minPwd'; Setting = 'Minimum Password Length'; Value = '12'; PolicyId = 'pol-comp-2'; PolicyName = 'Compliance 2'; FamilyLabel = 'Compliance'; ConflictKeys = @('comp:minPwd'); Conflict = '' })
        # 3) Defender exclusions -> Kind='additive-merge', Conflict='AdditiveMerge'
        [void]$rows.Add([pscustomobject]@{ Key = 'device_vendor_msft_policy_config_defender_excludedpaths'; Setting = 'Excluded Paths'; Value = 'C:\Tools'; PolicyId = 'pol-cat-1'; PolicyName = 'Catalog BitLocker'; FamilyLabel = 'Endpoint Security - Antivirus'; ConflictKeys = @('device_vendor_msft_policy_config_defender_excludedpaths'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'device_vendor_msft_policy_config_defender_excludedpaths'; Setting = 'Excluded Paths'; Value = 'C:\Build'; PolicyId = 'pol-cat-2'; PolicyName = 'Legacy BitLocker'; FamilyLabel = 'Endpoint Security - Antivirus'; ConflictKeys = @('device_vendor_msft_policy_config_defender_excludedpaths'); Conflict = '' })
        # 4) Agreeing policies -> Conflict='Duplicate', zero conflict entry
        [void]$rows.Add([pscustomobject]@{ Key = 'cat:firewall_on'; Setting = 'Firewall State'; Value = 'Enabled'; PolicyId = 'pol-cat-1'; PolicyName = 'Catalog BitLocker'; FamilyLabel = 'Endpoint Security - Firewall'; ConflictKeys = @('cat:firewall_on'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'cat:firewall_on'; Setting = 'Firewall State'; Value = 'Enabled'; PolicyId = 'pol-cat-2'; PolicyName = 'Legacy BitLocker'; FamilyLabel = 'Endpoint Security - Firewall'; ConflictKeys = @('cat:firewall_on'); Conflict = '' })
        # 5) Additive Trusted Root cert -> exempt (zero conflicts, no flag)
        [void]$rows.Add([pscustomobject]@{ Key = 'legacy:windows81TrustedRootCertificate/trustedRootCertificate'; Setting = 'Cert'; Value = 'AAA'; PolicyId = 'pol-cert-1'; PolicyName = 'Root CA 1'; FamilyLabel = 'Template - Trusted Certificate'; ConflictKeys = @('legacy:windows81TrustedRootCertificate/trustedRootCertificate'); Conflict = '' })
        [void]$rows.Add([pscustomobject]@{ Key = 'legacy:windows81TrustedRootCertificate/trustedRootCertificate'; Setting = 'Cert'; Value = 'BBB'; PolicyId = 'pol-cert-2'; PolicyName = 'Root CA 2'; FamilyLabel = 'Template - Trusted Certificate'; ConflictKeys = @('legacy:windows81TrustedRootCertificate/trustedRootCertificate'); Conflict = '' })

        $definite = [System.Collections.Generic.HashSet[string]]::new([string[]]@('pol-cat-1', 'pol-cat-2', 'pol-comp-1', 'pol-comp-2', 'pol-cert-1', 'pol-cert-2'), [System.StringComparer]::OrdinalIgnoreCase)
        $famById = @{
            'pol-cat-1' = 'catalog'; 'pol-cat-2' = 'catalog'
            'pol-comp-1' = 'compliance'; 'pol-comp-2' = 'compliance'
            'pol-cert-1' = 'legacy'; 'pol-cert-2' = 'legacy'
        }
        $confs = @(Find-LensSettingConflicts -SettingRows $rows -SettingSources $null -DefinitePolicyIds $definite -PolicyFamilyById $famById)

        $hardConfs = @($confs | Where-Object { $_.Kind -eq 'conflict' })
        Assert-Equal $hardConfs.Count 1 'Expected exactly 1 hard CSP conflict'
        Assert-Equal @($hardConfs[0].Sources).Count 2 'Conflict Sources must deduplicate by PolicyId so pol-cat-1 appears once'
        Assert-Equal @($confs | Where-Object { $_.Kind -eq 'compliance-union' }).Count 1 'Expected 1 compliance-union item'
        Assert-Equal @($confs | Where-Object { $_.Kind -eq 'additive-merge' }).Count 1 'Expected 1 additive-merge item'
        Assert-Equal @($confs | Where-Object { $_.Key -like '*TrustedRootCertificate*' }).Count 0 'Trusted Root certs must never conflict'

        Assert-Equal $rows[0].Conflict 'CONFLICT'
        Assert-Equal $rows[3].Conflict 'ComplianceUnion'
        Assert-Equal $rows[5].Conflict 'AdditiveMerge'
        Assert-Equal $rows[7].Conflict 'Duplicate'
        Assert-Equal $rows[9].Conflict ''

        # CI gate -FailOnConflict must ignore compliance-union & additive-merge and trip ONLY on hard conflict
        $infoOnlyDev = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01' }
            Policies  = @()
            Settings  = @([pscustomobject]@{ Conflict = 'ComplianceUnion' }, [pscustomobject]@{ Conflict = 'AdditiveMerge' }, [pscustomobject]@{ Conflict = 'Duplicate' })
            Conflicts = @([pscustomobject]@{ Key = 'k1'; Kind = 'compliance-union' }, [pscustomobject]@{ Key = 'k2'; Kind = 'additive-merge' })
            Apps      = @()
        }
        Assert-Equal (Test-LensCiGates -Results @($infoOnlyDev) -FailOnConflict $true).ExitCode 0 'Informational overlaps must NOT trip -FailOnConflict'

        $appOnlyConfDev = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01' }
            Policies  = @()
            Settings  = @()
            Conflicts = @([pscustomobject]@{ Key = 'app:00000000-0000-0000-0000-000000000301'; Kind = 'app' })
            Apps      = @([pscustomobject]@{ AppId = '00000000-0000-0000-0000-000000000301'; IntentConflict = $true })
        }
        Assert-Equal (Test-LensCiGates -Results @($appOnlyConfDev) -FailOnConflict $true).ExitCode 0 'Kind = app alone must NOT trip -FailOnConflict'

        $hardConfDev = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01' }
            Policies  = @()
            Settings  = @([pscustomobject]@{ Conflict = 'CONFLICT' })
            Conflicts = @([pscustomobject]@{ Key = 'k1'; Kind = 'conflict' })
            Apps      = @()
        }
        Assert-Equal (Test-LensCiGates -Results @($hardConfDev) -FailOnConflict $true).ExitCode 2 'Hard conflict must trip -FailOnConflict with ExitCode 2'
    }

    It 'Formats iOS/iPadOS platform spelling and sentence-case status & device-reported install labels across PS and HTML' {
        $psText = [System.IO.File]::ReadAllText($script:LensScriptPath, [System.Text.Encoding]::UTF8)
        Assert-Match $psText 'iOS/iPadOS' 'IntuneLens.ps1 must use iOS/iPadOS spelling'
        Assert-Equal (ConvertTo-StateText 'upToDate') 'Up to date'

        # Verify New-AppEntry sentence-case labels for engine statuses and device-reported InstallState
        $dummyApp = [pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000301'; Name = 'Contoso App'; Type = 'Win32 app'; Platform = 'windows'; Publisher = 'Contoso'; Version = '1.0'; Desc = ''; Modified = '2026-12-01'; Created = ''; ScopeTags = @('0'); Info = @(); Relationships = @() }
        foreach ($pair in @(
            @('RequirementNotMet', 'Requirement not met'),
            @('ManagedByConfigMgr', 'Managed by ConfigMgr'),
            @('FilteredOut', 'Filtered out'),
            @('NotTargeted', 'Not targeted')
        )) {
            $entry = New-AppEntry -App $dummyApp -Result ([pscustomobject]@{ Status = $pair[0]; EffectiveIntent = ''; IntentConflict = $false; Intents = @(); Resolution = '' }) -Reported $null -ConfigPolicies @()
            Assert-Equal $entry.EffectiveLabel $pair[1] "New-AppEntry EffectiveLabel mismatch for $($pair[0])"
        }

        foreach ($statePair in @(
            @('installed', 'Installed'),
            @('failed', 'Failed'),
            @('notInstalled', 'Not installed'),
            @('uninstallFailed', 'Uninstall failed'),
            @('pendingInstall', 'Pending install'),
            @('notApplicable', 'Not applicable'),
            @('unknown', 'Unknown'),
            @('MSI', 'MSI')
        )) {
            $repEntry = New-AppEntry -App $dummyApp -Result ([pscustomobject]@{ Status = 'Applies'; EffectiveIntent = 'required'; IntentConflict = $false; Intents = @(); Resolution = '' }) `
                -Reported ([pscustomobject]@{ Intent = 'requiredInstall'; InstallState = $statePair[0]; Version = '1.0' }) -ConfigPolicies @()
            Assert-Equal $repEntry.Reported.InstallState $statePair[1] "New-AppEntry Reported.InstallState must be sentence case for '$($statePair[0])'"
        }

        # Verify IntuneLens.html JS matches DisplayLabels for iOS/iPadOS, installStateText, reportedStatusText & conflict counting
        $snapJson = (New-SyntheticContosoSnapshot) | ConvertTo-Json -Depth 20 -Compress
        $jsLabels = Invoke-LensHtmlJs -DataJson $snapJson -Expression @'
rebuildIndex();
return {
  iosLabel: PLAT_LABEL.ios,
  ipadNorm: normPlat("iPadOS"),
  hasInstallFn: typeof installStateText === "function",
  hasReportedFn: typeof reportedStatusText === "function",
  installSamples: typeof installStateText === "function" ? {
    notInstalled: installStateText("notInstalled"),
    uninstallFailed: installStateText("uninstallFailed"),
    pendingInstall: installStateText("pendingInstall"),
    notApplicable: installStateText("notApplicable"),
    msi: installStateText("MSI"),
    worded: installStateText("Failed (0x80070643 - MSI fatal error)")
  } : null,
  reportedSamples: typeof reportedStatusText === "function" ? {
    noIssues: reportedStatusText("No issues (withoutRemediation)"),
    remErr: reportedStatusText("detection: scriptError · remediation: remediationFailed (2026-11-24)"),
    appleKeep: reportedStatusText("Not applicable (macOS, iPhone)"),
    outputKeep: reportedStatusText("detection: fail · output: lastBootTime exceeded")
  } : null,
  hardConflictCount: triagePresetCount("conflicts"),
  compUnionNotCountedInMapsConf: !MAPS.conf["00000000-0000-0000-0000-000000000203"]
};
'@
        Assert-Equal $jsLabels.iosLabel 'iOS/iPadOS'
        Assert-Equal $jsLabels.ipadNorm 'ios'
        Assert-Equal $jsLabels.hasInstallFn $true 'IntuneLens.html must define installStateText() matching DisplayLabels'
        Assert-Equal $jsLabels.hasReportedFn $true 'IntuneLens.html must define reportedStatusText() matching DisplayLabels'
        Assert-Equal $jsLabels.installSamples.notInstalled 'Not installed'
        Assert-Equal $jsLabels.installSamples.uninstallFailed 'Uninstall failed'
        Assert-Equal $jsLabels.installSamples.pendingInstall 'Pending install'
        Assert-Equal $jsLabels.installSamples.notApplicable 'Not applicable'
        Assert-Equal $jsLabels.installSamples.msi 'MSI'
        Assert-Equal $jsLabels.installSamples.worded 'Failed (0x80070643 - MSI fatal error)'
        Assert-Equal $jsLabels.reportedSamples.noIssues 'No issues (without remediation)'
        Assert-Equal $jsLabels.reportedSamples.remErr 'Detection: script error · remediation: remediation failed (2026-11-24)'
        Assert-Equal $jsLabels.reportedSamples.appleKeep 'Not applicable (macOS, iPhone)'
        Assert-Equal $jsLabels.reportedSamples.outputKeep 'Detection: fail · output: lastBootTime exceeded'
        Assert-Equal $jsLabels.hardConflictCount 1 'triagePresetCount("conflicts") must count only hard conflicts (1), excluding compliance-union and additive-merge'
        Assert-Equal $jsLabels.compUnionNotCountedInMapsConf $true 'MAPS.conf must mark only CONFLICT rows, never ComplianceUnion'

        # Verify Format-LensInstallState & Format-LensReportedStatus helpers if exposed in IntuneLens.ps1
        if (Get-Command Format-LensInstallState -ErrorAction SilentlyContinue) {
            Assert-Equal (Format-LensInstallState 'notInstalled') 'Not installed'
            Assert-Equal (Format-LensInstallState 'failed (0x80070643 - MSI fatal error)') 'Failed (0x80070643 - MSI fatal error)'
            Assert-Equal (Format-LensInstallState 'MSI') 'MSI'
        }
        if (Get-Command Format-LensReportedStatus -ErrorAction SilentlyContinue) {
            Assert-Equal (Format-LensReportedStatus 'No issues (withoutRemediation)') 'No issues (without remediation)'
            Assert-Equal (Format-LensReportedStatus 'detection: scriptError · remediation: remediationFailed (2026-11-24)') 'Detection: script error · remediation: remediation failed (2026-11-24)'
            Assert-Equal (Format-LensReportedStatus 'Not applicable (macOS, iPhone)') 'Not applicable (macOS, iPhone)'
            Assert-Equal (Format-LensReportedStatus 'detection: fail · output: lastBootTime exceeded') 'Detection: fail · output: lastBootTime exceeded'
            Assert-Equal (Format-LensReportedStatus 'not in device report') 'Not in device report'
        }

        # Verify IsSecret propagation on encrypted Custom OMA-URI rows -> New-SettingRow
        Assert-True ([int]$script:CorpusCacheVersion -ge 30) "Expected CorpusCacheVersion >= 30, got $($script:CorpusCacheVersion)"
        $origRedact = $script:RedactSecrets
        try {
            $script:RedactSecrets = $true
            $omaPol = @{
                id            = '00000000-0000-0000-0000-000000000210'
                displayName   = 'Contoso Secret OMA'
                '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'
                omaSettings   = @(
                    @{ displayName = 'Escrow'; omaUri = './Device/Vendor/MSFT/BitLocker/EscrowSecret'; isEncrypted = $true; secretReferenceValueId = '00000000-0000-0000-0000-000000000211' }
                )
            }
            $omaCorpusRows = @(Convert-LegacyProperties -Policy $omaPol)
            Assert-Equal ([bool](Get-Prop $omaCorpusRows[0] 'IsSecret')) $true 'Convert-LegacyProperties must mark encrypted OMA-URI row IsSecret = $true'
            $settingRow = New-SettingRow -Setting $omaCorpusRows[0] -Policy ([pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000210'; FamilyLabel = 'Template - Custom OMA-URI' }) -PolicyName 'Contoso Secret OMA' -Via 'All devices'
            Assert-Equal ([bool](Get-Prop $settingRow 'IsSecret')) $true 'New-SettingRow must forward IsSecret = $true to device and tenant SettingRows'
        }
        finally {
            $script:RedactSecrets = $origRedact
        }
    }

    It 'Names tenant-wide scopes by tenant name alone (never "Tenant-wide") and uses Assigned wording with no CA card or effective/shadowed chips' {
        $origTName = $script:TenantName
        $origTDom  = $script:TenantDomain
        try {
            Reset-LensCorpusCaches
            $script:TenantName   = 'Contoso'
            $script:TenantDomain = 'contoso.com'

            $corpus = [pscustomobject]@{
                tenant         = '00000000-0000-0000-0000-000000000001'
                tenantName     = 'Contoso'
                tenantSettings = [pscustomobject]@{ secureByDefault = $true; deviceComplianceCheckinThresholdDays = 30; enableEnhancedJailBreakDetection = $false }
                policySetNames = @{}
                appNameById    = @{}
                filters        = @([pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000501'; Name = 'Unused Filter'; Platform = 'windows10AndLater'; Rule = '(device.osVersion -ge "10.0.22000")'; Modified = '2026-11-01' })
                policies       = @(
                    [pscustomobject]@{
                        Id = '00000000-0000-0000-0000-000000000201'; Name = 'Contoso Assigned Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0')
                        Assignments = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = ''; Options = '' })
                        Settings = @([pscustomobject]@{ Key = 'k1'; Setting = 'Setting 1'; Value = 'Enabled'; Category = 'General' }); TargetApps = @(); Modified = '2026-12-01'
                    },
                    [pscustomobject]@{
                        Id = '00000000-0000-0000-0000-000000000202'; Name = 'Contoso Unassigned Policy'; Family = 'catalog'; FamilyLabel = 'Settings Catalog'; Platform = 'windows'; ScopeTags = @('0')
                        Assignments = @(); Settings = @(); TargetApps = @(); Modified = '2026-12-01'
                    }
                )
                apps          = @(
                    [pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000301'; Name = 'Contoso Unassigned App'; Type = 'Win32 app'; OdataType = 'win32LobApp'; Platform = 'windows'; ScopeTags = @('0'); Assignments = @(); Info = @(); Relationships = @(); Modified = '2026-12-01' }
                )
                assignedItems = @()
            }

            & {
                function Resolve-GroupNames { param([string[]]$Ids) }
                $inv = Get-TenantInventoryResultant -Corpus $corpus
                Assert-Equal $inv.Device.Scope 'tenant'
                Assert-NotMatch $inv.Device.DeviceName '(?i)tenant-wide' 'Tenant scope DeviceName must be named by tenant alone, never "Tenant-wide"'
                Assert-Match $inv.Device.DeviceName 'Contoso' 'Tenant scope DeviceName must carry the tenant name (Contoso)'
                Assert-Equal ($inv.Policies | Where-Object { $_.PolicyId -eq '00000000-0000-0000-0000-000000000201' }).Status 'Assigned'
                Assert-Equal ($inv.Policies | Where-Object { $_.PolicyId -eq '00000000-0000-0000-0000-000000000202' }).Status 'NotAssigned'
                Assert-Equal @($inv.Conflicts).Count 0
                Assert-True ($null -ne $inv.Hygiene) 'Tenant inventory must include Hygiene summary'

                $tenantEnv = [ordered]@{
                    schema     = 9
                    version    = '0.1.0-alpha'
                    query      = 'Contoso'
                    scope      = 'tenant'
                    tenant     = '00000000-0000-0000-0000-000000000001'
                    tenantName = 'Contoso'
                    hygiene    = $inv.Hygiene
                    devices    = @($inv)
                    warnings   = @()
                }
                $tenantJson = $tenantEnv | ConvertTo-Json -Depth 20 -Compress
                $tenantUi = Invoke-LensHtmlJs -DataJson $tenantJson -Expression @'
rebuildIndex();
renderOverview();
const lbl = scopeLabel(D().Device);
const legacyLbl = scopeLabel({ Scope: "tenant", DeviceName: "TENANT-WIDE INVENTORY" });
const statHtml = document.getElementById("statCards").innerHTML;
const statusTileHtml = document.getElementById("tileStatus").innerHTML;
const caHidden = document.getElementById("ovCa").hidden;
return {
  lbl,
  legacyLbl,
  caHidden,
  statHtml,
  statusTileHtml
};
'@
                Assert-Equal $tenantUi.lbl 'Contoso' 'scopeLabel() must name tenant scope by tenant name alone ("Contoso")'
                Assert-Equal $tenantUi.legacyLbl 'Contoso' 'scopeLabel() must normalize legacy "TENANT-WIDE INVENTORY" snapshots to tenant name alone ("Contoso")'
                Assert-Equal $tenantUi.caHidden $true 'Conditional Access card (#ovCa) must stay hidden on tenant scope'
                Assert-NotMatch $tenantUi.statHtml '(?i)effective|shadowed' 'Tenant scope summary must not show effective/shadowed chips'
                Assert-Match ($tenantUi.statHtml + ' ' + $tenantUi.statusTileHtml) 'Assigned' 'Tenant scope Overview must use Assigned wording'

                # Verify Get-LensExportScopeSlug & Get-LensExportBaseName do not duplicate tenant name and strip File:/Input file:
                $ts = [datetime]::new(2026, 12, 5, 14, 30, 0)
                Assert-Equal (Get-LensExportScopeSlug -Label 'Contoso' -Results @($inv)) 'Tenant'
                Assert-Equal (Get-LensExportBaseName -Label 'Contoso' -Results @($inv) -Tenant 'contoso.com' -Timestamp $ts) 'IntuneLens-Contoso-Tenant-1430-05-12-2026'
                $devStubs = @(
                    [pscustomobject]@{ Device = [pscustomobject]@{ Scope = 'device'; DeviceName = 'WIN-PC01' } },
                    [pscustomobject]@{ Device = [pscustomobject]@{ Scope = 'device'; DeviceName = 'WIN-PC02' } }
                )
                Assert-Equal (Get-LensExportScopeSlug -Label 'File: targets.csv' -Results $devStubs) 'Devices-2-targets-csv'
                Assert-Equal (Get-LensExportScopeSlug -Label 'Input file: targets.csv' -Results $devStubs) 'Devices-2-targets-csv'

                # Verify Export-HtmlReport does not emit duplicated "Intune Lens - Contoso - Contoso" title on tenant scope
                $tmpTitleDir = [System.IO.Directory]::CreateTempSubdirectory('IntuneLens-title-').FullName
                try {
                    $tenHtmlPath = Join-Path $tmpTitleDir 'tenant.html'
                    Export-HtmlReport -Results @($inv) -Path $tenHtmlPath -QueryLabel 'Contoso' -Tenant '00000000-0000-0000-0000-000000000001' -Scope 'tenant' -QuietSecretsWarning
                    $tenHtmlRaw = [System.IO.File]::ReadAllText($tenHtmlPath, [System.Text.Encoding]::UTF8)
                    Assert-Match $tenHtmlRaw '<title>Intune Lens - Contoso</title>' 'Tenant report <title> should be "Intune Lens - Contoso" without duplicating tenant name'
                }
                finally {
                    Remove-Item -LiteralPath $tmpTitleDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        finally {
            $script:TenantName   = $origTName
            $script:TenantDomain = $origTDom
            Reset-LensCorpusCaches
        }
    }

    It 'Enforces RSOP filter evaluation, same-kind exclusions, ESP priority winners, Co-Management shadow & Win32 RequirementNotMet' {
        try {
            Reset-LensCorpusCaches
            $md = @{
                id                                        = '00000000-0000-0000-0000-000000000051'
                deviceName                                = 'WIN-PC01'
                serialNumber                              = 'SN-001'
                operatingSystem                           = 'Windows'
                osVersion                                 = '10.0.22631.4317'
                skuNumber                                 = 4
                cpuArchitecture                           = 'x64'
                joinType                                  = 'azureADJoined'
                complianceState                           = 'compliant'
                managementAgent                           = 'configurationManagerClientMdm'
                physicalMemoryInBytes                     = [int64](8GB)
                freeStorageSpaceInBytes                   = [int64](64GB)
                configurationManagerClientEnabledFeatures = @{
                    windowsUpdateForBusiness = $false
                    deviceConfiguration      = $true
                    endpointProtection       = $true
                }
            }
            Assert-Equal (Test-FilterRuleLocal -Rule '(device.osVersion -ge "10.0.22621") and (device.cpuArchitecture -eq "x64")' -Md $md) $true
            Assert-Equal (Test-FilterRuleLocal -Rule '(device.osVersion -lt "10.0.22000")' -Md $md) $false

            $gDevInc  = '00000000-0000-0000-0000-000000000101'
            $gUsrExcl = '00000000-0000-0000-0000-000000000102'
            $script:GroupNameCache[$gDevInc]  = 'Contoso Pilot'
            $script:GroupNameCache[$gUsrExcl] = 'Contoso User Exceptions'

            $ctx = [pscustomobject]@{
                ManagedDevice           = $md
                DirectoryId             = '00000000-0000-0000-0000-000000000061'
                DeviceGroupIds          = [System.Collections.Generic.HashSet[string]]::new([string[]]@($gDevInc), [System.StringComparer]::OrdinalIgnoreCase)
                UserGroupIds            = [System.Collections.Generic.HashSet[string]]::new([string[]]@($gUsrExcl), [System.StringComparer]::OrdinalIgnoreCase)
                DeviceGroupsResolved    = $true
                UserGroupsResolved      = $true
                HasPrimaryUser          = $true
                EvaluatedUserId         = '00000000-0000-0000-0000-000000000091'
                EvaluatedUser           = 'alex.rivera@contoso.com'
                EvaluatedUserIsOverride = $false
            }
            $allDev = @([pscustomobject]@{ Type = 'allDevicesAssignmentTarget'; GroupId = ''; FilterId = ''; FilterType = ''; Intent = 'required'; Options = '' })
            $corpus = [pscustomobject]@{
                policies = @(
                    [pscustomobject]@{
                        Id = 'pol-same-kind'; Name = 'Device Include + User Exclude'; Family = 'catalog'; FamilyLabel = 'Endpoint Security - Disk Encryption'; Platform = 'windows'; ScopeTags = @('0')
                        Assignments = @(
                            [pscustomobject]@{ Type = 'groupAssignmentTarget'; GroupId = $gDevInc; FilterId = ''; FilterType = ''; Intent = ''; Options = '' },
                            [pscustomobject]@{ Type = 'exclusionGroupAssignmentTarget'; GroupId = $gUsrExcl; FilterId = ''; FilterType = ''; Intent = ''; Options = '' }
                        )
                        Settings = @([pscustomobject]@{ Key = 'bl_1'; Setting = 'Require Encryption'; Value = '1'; Category = 'BitLocker' }); TargetApps = @()
                    },
                    [pscustomobject]@{ Id = 'esp-1'; Name = 'ESP Prio 1'; Family = 'enrollment'; FamilyLabel = 'Enrollment Status Page'; Platform = 'windows'; Priority = 1; PriorityClass = 'esp'; ScopeTags = @('0'); Assignments = $allDev; Settings = @(); TargetApps = @() },
                    [pscustomobject]@{ Id = 'esp-2'; Name = 'ESP Prio 2'; Family = 'enrollment'; FamilyLabel = 'Enrollment Status Page'; Platform = 'windows'; Priority = 2; PriorityClass = 'esp'; ScopeTags = @('0'); Assignments = $allDev; Settings = @(); TargetApps = @() },
                    [pscustomobject]@{
                        Id = 'wufb-1'; Name = 'Update Ring'; Family = 'extra'; FamilyLabel = 'Windows Update - Feature'; Platform = 'windows'; ScopeTags = @('0')
                        Assignments = $allDev; Settings = @([pscustomobject]@{ Key = 'upd_1'; Setting = 'Target Version'; Value = '24H2'; Category = 'Updates' }); TargetApps = @()
                    }
                )
                apps = @(
                    [pscustomobject]@{
                        Id = 'app-heavy'; Name = 'Contoso Heavy CAD'; Type = 'Win32 app'; OdataType = 'win32LobApp'; Platform = 'windows'; ScopeTags = @('0')
                        Assignments = $allDev; Relationships = @()
                        Info = @([pscustomobject]@{ Label = 'Minimum memory (MB)'; Value = '32768' })
                    }
                )
                assignedItems = @(); filters = @()
            }

            & {
                function Resolve-GroupNames { param([string[]]$Ids) }
                $res = Resolve-DeviceResultant -ManagedDevice $md -Corpus $corpus -DeviceContext $ctx -SkipReported
                Assert-Equal ($res.Policies | Where-Object { $_.PolicyId -eq 'pol-same-kind' }).Status 'Applies' 'User-group exclusion must NOT cancel device-group inclusion'
                Assert-Equal ($res.Policies | Where-Object { $_.PolicyId -eq 'esp-1' }).Status 'Applies'
                Assert-Equal ($res.Policies | Where-Object { $_.PolicyId -eq 'esp-2' }).Status 'Superseded'
                Assert-Equal ($res.Policies | Where-Object { $_.PolicyId -eq 'wufb-1' }).Status 'ManagedByConfigMgr'
                Assert-Equal @($res.Shadow | Where-Object { $_.PolicyId -eq 'wufb-1' }).Count 1 'Co-managed setting must move to Shadow'
                Assert-Equal ($res.Apps | Where-Object { $_.AppId -eq 'app-heavy' }).Status 'RequirementNotMet'
            }
        }
        finally {
            Reset-LensCorpusCaches
        }
    }
}

#endregion

#region ---------- Suite 4: IntuneLens.html Security, CSP, JS Syntax & UI Invariants ----------

Describe 'Suite 4: IntuneLens.html CSP, Zero Inline Handlers/Styles, JS Syntax, Export for AI & No Shortcut Hints' {
    It 'Enforces Schema v9 marker, strict Content-Security-Policy (default-src ''none''), and JSON data island' {
        $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
        Assert-True ($html.Contains('<meta name="intunelens-schema" content="9">')) 'Missing Schema v9 meta tag'
        Assert-True ($html.Contains('<title>__TITLE__</title>')) 'Missing <title>__TITLE__</title> placeholder'
        Assert-True ($html.Contains('<script id="reportData" type="application/json">__DATA__</script>')) 'Missing inert JSON data island'

        $cspMatch = [regex]::Match($html, '<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        Assert-True $cspMatch.Success 'Missing Content-Security-Policy meta tag'
        $csp = $cspMatch.Groups[1].Value
        foreach ($directive in @("default-src 'none'", "connect-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'")) {
            Assert-True ($csp.Contains($directive)) "CSP meta tag missing directive: $directive"
        }
    }

    It 'Contains zero inline event handlers (on*=) and zero inline style= attributes in HTML markup or JS templates' {
        $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
        $markupOnly = [regex]::Replace($html, '<script\b[^>]*>[\s\S]*?</script>', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $markupOnly = [regex]::Replace($markupOnly, '<style\b[^>]*>[\s\S]*?</style>', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

        $inlineOnHits = [regex]::Matches($markupOnly, '<[^!>][^>]*\son[a-z]+\s*=\s*["'']', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        Assert-Equal $inlineOnHits.Count 0 ("Found $($inlineOnHits.Count) inline on*= event handler attribute(s) in IntuneLens.html markup")

        $inlineStyleHits = [regex]::Matches($markupOnly, '<[^!>][^>]*\sstyle\s*=\s*["'']', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        Assert-Equal $inlineStyleHits.Count 0 ("Found $($inlineStyleHits.Count) inline style= attribute(s) in IntuneLens.html markup")

        $execJs = (Get-HtmlExecutableScripts -Html $html) -join "`n"
        $jsStyleHits = [regex]::Matches($execJs, '\bstyle\s*=\s*["'']', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        Assert-Equal $jsStyleHits.Count 0 ("Found $($jsStyleHits.Count) inline style= string(s) inside IntuneLens.html JS")
    }

    It 'Passes node --check JavaScript syntax validation across every executable <script> block' {
        $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
        $scripts = @(Get-HtmlExecutableScripts -Html $html)
        Assert-True ($scripts.Count -ge 1) 'Expected at least 1 executable <script> block'
        for ($i = 0; $i -lt $scripts.Count; $i++) {
            Test-JsSyntaxWithNode -Code $scripts[$i] -Label ("IntuneLens.html script#$($i + 1)")
        }
    }

    It 'Includes Export for AI controls & dialog and generates masked Markdown across Full, Security, Troubleshooting & Changes' {
        $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
        foreach ($id in @('aiOpen', 'aiDialog', 'aiMode', 'aiScope', 'aiLimit', 'aiMask', 'aiPreview', 'aiCopy', 'aiDownload')) {
            Assert-Match $html ("id=`"{0}`"" -f [regex]::Escape($id)) "IntuneLens.html missing Export for AI control #$id"
        }
        Assert-Match $html 'Export for AI' 'Missing "Export for AI" button/title text'
        Assert-Match $html 'Copy for AI' 'Missing "Copy for AI" control text'
        Assert-Match $html 'Download Markdown' 'Missing "Download Markdown" control text'

        $snap1 = New-SyntheticContosoSnapshot -DeviceName 'WIN-PC01' -SerialNumber 'SN-001' -BitLockerVal '1'
        $snap2 = New-SyntheticContosoSnapshot -DeviceName 'WIN-PC02' -SerialNumber 'SN-002' -BitLockerVal '0'
        $snap1.devices = @($snap1.devices[0], $snap2.devices[0])
        $multiJson = $snap1 | ConvertTo-Json -Depth 25 -Compress

        $aiRes = Invoke-LensHtmlJs -DataJson $multiJson -Expression @'
rebuildIndex();
const fullMd = buildAiMarkdown([DATA.devices[0]], "Full", true, 32000, "")[0];
const secMd  = buildAiMarkdown([DATA.devices[0]], "Security", true, 32000, "")[0];
const trbMd  = buildAiMarkdown([DATA.devices[0]], "Troubleshooting", true, 32000, "")[0];
const chgMd  = buildAiMarkdown(DATA.devices, "Changes", true, 32000, "")[0];
return { fullMd, secMd, trbMd, chgMd };
'@
        foreach ($md in @($aiRes.fullMd, $aiRes.secMd, $aiRes.trbMd, $aiRes.chgMd)) {
            Assert-NotMatch $md 'WIN-PC01|WIN-PC02|SN-001|SN-002|Contoso|alex\.rivera@contoso\.com|00000000-0000-0000-0000-000000000001|SyntheticPlaintextOmaSecret-001|SyntheticScriptBody-001' 'Browser Export for AI leaked private identity, GUID, OMA-URI secret, or script body'
        }
        Assert-NotMatch $aiRes.fullMd 'scope\(s\)' 'Browser Export for AI must use singular/plural scope/scopes, not scope(s)'
        Assert-Match $aiRes.fullMd '\[withheld\]' 'Browser Export for AI Full mode must withhold OMA-URI / script values'
        Assert-Match $aiRes.secMd 'Require Device Encryption' 'Browser Export for AI Security mode must retain BitLocker setting'
        Assert-Match $aiRes.trbMd '## A1 \[tenant\] Agent' 'Browser Export for AI Troubleshooting mode must include failed app (masked)'
        Assert-Match $aiRes.trbMd '## A2 \[tenant\] Runtime' 'Browser Export for AI Troubleshooting mode must traverse autoInstall dependency (masked)'
        Assert-Match $aiRes.chgMd 'Before .*Require Device Encryption = 1' 'Browser Export for AI Changes mode missing Before delta'
        Assert-Match $aiRes.chgMd 'After .*Require Device Encryption = 0' 'Browser Export for AI Changes mode missing After delta'
    }

    It 'Omits advertised keyboard-shortcut key hints, removes #tileAreas, hides empty sidebar items, and keeps #securityBanner & sentence-case Compare labels' {
        $html = [System.IO.File]::ReadAllText($script:LensTemplatePath, [System.Text.Encoding]::UTF8)
        $markupOnly = [regex]::Replace($html, '<script\b[^>]*>[\s\S]*?</script>', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $markupOnly = [regex]::Replace($markupOnly, '<style\b[^>]*>[\s\S]*?</style>', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $execJs = (Get-HtmlExecutableScripts -Html $html) -join "`n"

        Assert-NotMatch $markupOnly '(?i)press\s+(?:slash|<code>/</code>|/)\s+to\s+focus' 'Markup must not advertise slash keyboard shortcut hint'
        Assert-NotMatch $markupOnly '(?i)\(Esc\)|Ctrl\+K|Cmd\+K|⌘K|Ctrl\+C|Cmd\+C|<kbd\b' 'Markup must not advertise keyboard shortcut key hints'
        Assert-NotMatch $execJs 'e\.key\s*===\s*"/"' 'Global "/" keyboard shortcut must be removed from JS'
        Assert-NotMatch $execJs '(?-i:\(Esc\))|(?i:Ctrl\+C|Cmd\+C|Ctrl\+K|Cmd\+K)' 'JS fallback copy dialogs must not advertise Ctrl+C/Cmd+C or (Esc) key hints'
        Assert-NotMatch $markupOnly 'id="tileAreas"' 'Obsolete per-area coverage card (#tileAreas) must be removed from Overview'

        foreach ($label in @('Side by side', 'All scopes', 'Copy as Markdown', 'Export differences (CSV)', 'Compliance union', 'Merged additively')) {
            Assert-True ($markupOnly.Contains($label)) "Expected sentence-case UI label '$label' in IntuneLens.html markup"
        }

        $snapJson = (New-SyntheticContosoSnapshot) | ConvertTo-Json -Depth 25 -Compress
        $uiState = Invoke-LensHtmlJs -DataJson $snapJson -Expression @'
rebuildIndex();
renderOverview();
if (typeof renderPlatNav === "function") renderPlatNav();
if (typeof syncSideNavHeads === "function") syncSideNavHeads();

// Check #securityBanner behavior (PowerShell main feature #5: visible when decryptedOmaSettings present, hidden when redacted)
renderSecurityBanner();
const secVisibleWhenDecrypted = !document.getElementById("securityBanner").hidden;
DATA.redactedSecrets = true;
DATA.decryptedOmaSettings = [];
renderSecurityBanner();
const secHiddenWhenRedacted = document.getElementById("securityBanner").hidden;

// Check script diff key normalization in computeDiffData (script:scriptContent vs script:s1:scriptContent -> 0 false diff)
const devA = { Device: { DeviceName: "WIN-PC01", Scope: "device" }, Policies: [{ PolicyId: "s1", Name: "Script A", Status: "Applies" }], Settings: [{ PolicyId: "s1", Key: "script:scriptContent", Setting: "Script content", Value: "Write-Output 1" }], Shadow: [], Apps: [], Conflicts: [] };
const devB = { Device: { DeviceName: "WIN-PC01", Scope: "device" }, Policies: [{ PolicyId: "s1", Name: "Script A", Status: "Applies" }], Settings: [{ PolicyId: "s1", Key: "script:s1:scriptContent", Setting: "Script content", Value: "Write-Output 1" }], Shadow: [], Apps: [], Conflicts: [] };
DATA.devices = [devA, devB];
cmpIdxA = 0; cmpIdxB = 1;
const scriptDiff = computeDiffData();
const falseScriptChanges = scriptDiff.settings.filter(r => r.change !== "same").length;

return {
  secVisibleWhenDecrypted,
  secHiddenWhenRedacted,
  falseScriptChanges
};
'@
        Assert-Equal $uiState.secVisibleWhenDecrypted $true '#securityBanner must warn when decryptedOmaSettings is non-empty'
        Assert-Equal $uiState.secHiddenWhenRedacted $true '#securityBanner must hide when secrets are redacted'
        Assert-Equal $uiState.falseScriptChanges 0 'computeDiffData() must normalize old shared script:scriptContent keys to per-script keys without false changes'
    }
}

#endregion

#region ---------- Suite 5: Offline Bundling, Snapshot Diff/Compare & -ExportLLM CLI ----------

Describe 'Suite 5: Offline HTML Bundling, Snapshot Diff/Compare, -ExportLLM & Audit Digest' {
    It 'Bundles Schema v9 HTML, CSV, JSON & AuditLog offline via -FromJson with XSS breakout protection and private permissions' {
        $work = [System.IO.Directory]::CreateTempSubdirectory('IntuneLens-bundle-').FullName
        try {
            $snap     = New-SyntheticContosoSnapshot
            $inJson   = Join-Path $work 'input.json'
            $outHtml  = Join-Path $work 'report.html'
            $outCsv   = Join-Path $work 'report.csv'
            $outJson  = Join-Path $work 'report.json'
            $auditLog = Join-Path $work 'audit.jsonl'

            [System.IO.File]::WriteAllText($inJson, ($snap | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))
            $global:LASTEXITCODE = 0
            $cliOut = & $script:LensScriptPath -FromJson $inJson -ExportHtml $outHtml -ExportCsv $outCsv -ExportJson $outJson -AuditLog $auditLog 2>&1
            Assert-Equal $LASTEXITCODE 0 ("-FromJson export failed: " + ($cliOut -join "`n"))

            foreach ($f in @($outHtml, $outCsv, $outJson, $auditLog)) {
                Assert-PrivatePermissions -Path $f
            }

            $htmlRaw = [System.IO.File]::ReadAllText($outHtml, [System.Text.Encoding]::UTF8)
            Assert-NotMatch $htmlRaw '__TITLE__|__DATA__' 'Bundled HTML left unreplaced template placeholders'
            Assert-Match $htmlRaw '<title>Intune Lens - Device: WIN-PC01 - Contoso</title>' 'Bundled HTML title mismatch'
            Assert-NotMatch $htmlRaw '</script><img src=x' 'Bundled HTML must JSON-escape </script> breakout payloads'
            foreach ($s in (Get-HtmlExecutableScripts -Html $htmlRaw)) {
                Test-JsSyntaxWithNode -Code $s -Label 'Bundled report.html'
            }

            $island = (Get-HtmlDataIsland -Html $htmlRaw) | ConvertFrom-Json
            Assert-Equal ([int]$island.schema) 9
            Assert-Equal $island.generated $snap.generated '-FromJson must preserve original snapshot generated timestamp'
            Assert-Equal $island.utcOffset $snap.utcOffset '-FromJson must preserve original snapshot utcOffset'

            $csvRaw = [System.IO.File]::ReadAllText($outCsv, [System.Text.Encoding]::UTF8)
            Assert-NotMatch $csvRaw ',"=CMD\|' 'CSV formula trigger was not neutralized'
            Assert-Match $csvRaw '"WIN-PC01","SN-001"' 'CSV missing expected synthetic device row'

            $auditObj = ([System.IO.File]::ReadAllText($auditLog, [System.Text.Encoding]::UTF8).Trim()) | ConvertFrom-Json
            Assert-True (@($auditObj.outputs).Count -ge 3) 'AuditLog must list written HTML, CSV, and JSON outputs'
            foreach ($o in $auditObj.outputs) {
                $actualHash = (Get-FileHash -LiteralPath $o.path -Algorithm SHA256).Hash.ToLowerInvariant()
                Assert-Equal ([string]$o.sha256).ToLowerInvariant() $actualHash "AuditLog SHA-256 mismatch for $($o.path)"
            }
        }
        finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Computes Get-LensStructuredDiff (-IgnoreReported & group renames) and enforces -Compare / -Baseline -FailOnDrift exit code 2' {
        $gId = '00000000-0000-0000-0000-000000000101'
        $baseDev = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01'; SerialNumber = 'SN-001' }
            Policies  = @(
                [pscustomobject]@{
                    PolicyId = 'p1'; Name = 'BitLocker'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; Reported = 'Succeeded'
                    AssignmentDetail = @([pscustomobject]@{ Mode = 'Include'; Target = 'Group: Contoso Old'; GroupId = $gId; Filter = ''; FilterMode = '' })
                },
                [pscustomobject]@{ PolicyId = 'p-rep'; Name = 'MAM Stub'; FamilyLabel = 'App Protection'; Status = 'ReportedOnly'; Reported = 'Applied' }
            )
            Settings  = @()
            Conflicts = @()
            Apps      = @()
        }
        $targetDev = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01'; SerialNumber = 'SN-001' }
            Policies  = @(
                [pscustomobject]@{
                    PolicyId = 'p1'; Name = 'BitLocker'; FamilyLabel = 'Settings Catalog'; Status = 'Applies'; Reported = 'Error'
                    AssignmentDetail = @([pscustomobject]@{ Mode = 'Include'; Target = 'Group: Contoso New'; GroupId = $gId; Filter = ''; FilterMode = '' })
                }
            )
            Settings  = @()
            Conflicts = @()
            Apps      = @()
        }
        $unitDiff = Get-LensStructuredDiff -BaselineDevice $baseDev -TargetDevice $targetDev -IgnoreReported
        Assert-Equal @($unitDiff.Policies.removed).Count 0 'ReportedOnly policy must be ignored under -IgnoreReported'
        Assert-Equal @($unitDiff.Policies.changed).Count 1 'Group rename via GroupId must be detected as assignment change'

        # Script diff key normalization: old shared script:scriptContent matches per-script script:s1:scriptContent
        $scrBase = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01'; SerialNumber = 'SN-001' }
            Policies  = @()
            Settings  = @([pscustomobject]@{ PolicyId = 's1'; Key = 'script:scriptContent'; Setting = 'Script content'; Value = "Write-Output 'Contoso'" })
            Conflicts = @(); Apps = @()
        }
        $scrTgt = [pscustomobject]@{
            Device    = [pscustomobject]@{ DeviceName = 'WIN-PC01'; SerialNumber = 'SN-001' }
            Policies  = @()
            Settings  = @([pscustomobject]@{ PolicyId = 's1'; Key = 'script:s1:scriptContent'; Setting = 'Script content'; Value = "Write-Output 'Contoso'" })
            Conflicts = @(); Apps = @()
        }
        $scrDiff = Get-LensStructuredDiff -BaselineDevice $scrBase -TargetDevice $scrTgt
        Assert-Equal ([int]$scrDiff.Summary.settings.added + [int]$scrDiff.Summary.settings.removed + [int]$scrDiff.Summary.settings.changed) 0 'Get-LensStructuredDiff must normalize pre-per-script keys without false add/remove'

        # Multi-device Resolve-CompareResults scope pairing + legacy conflict kind import normalization
        $pairWork = [System.IO.Directory]::CreateTempSubdirectory('IntuneLens-pair-').FullName
        try {
            $pA = Join-Path $pairWork 'snapA.json'
            $pB = Join-Path $pairWork 'snapB.json'
            $s1 = New-SyntheticContosoSnapshot -DeviceName 'WIN-PC01' -SerialNumber 'SN-001' -BitLockerVal '1'
            $s1.devices[0].Conflicts[1].Kind = 'complianceUnion'
            $s1.devices[0].Conflicts[2].Kind = 'defenderMerge'
            $s2Other = New-SyntheticContosoSnapshot -DeviceName 'WIN-PC02' -SerialNumber 'SN-002' -BitLockerVal '1'
            $s2Other.devices[0].Device.IntuneDeviceId = '00000000-0000-0000-0000-000000000052'
            $s2Match = New-SyntheticContosoSnapshot -DeviceName 'WIN-PC01' -SerialNumber 'SN-001' -BitLockerVal '1'
            $s2 = New-SyntheticContosoSnapshot
            $s2.devices = @($s2Other.devices[0], $s2Match.devices[0])
            [System.IO.File]::WriteAllText($pA, ($s1 | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::WriteAllText($pB, ($s2 | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))

            $imported = Import-LensJsonSnapshot -Path $pA
            $kinds = @($imported.Devices[0].Conflicts | ForEach-Object { $_.Kind })
            Assert-True ($kinds -contains 'compliance-union') 'Import-LensJsonSnapshot must normalize legacy complianceUnion to compliance-union'
            Assert-True ($kinds -contains 'additive-merge') 'Import-LensJsonSnapshot must normalize legacy defenderMerge to additive-merge'

            $cmpPaired = Resolve-CompareResults -Paths @($pA, $pB)
            Assert-Equal ([bool]$cmpPaired.DiffReport.Summary.hasDrift) $false 'Resolve-CompareResults must pair WIN-PC01 against matching WIN-PC01 in multi-device snapshot B (0 drift)'
        }
        finally {
            Remove-Item -LiteralPath $pairWork -Recurse -Force -ErrorAction SilentlyContinue
        }

        $work = [System.IO.Directory]::CreateTempSubdirectory('IntuneLens-compare-').FullName
        try {
            $beforePath = Join-Path $work 'before.json'
            $afterPath  = Join-Path $work 'after.json'
            $cmpHtml    = Join-Path $work 'compare.html'
            $diffJson   = Join-Path $work 'diff.json'

            $beforeSnap = New-SyntheticContosoSnapshot -BitLockerVal '1' -Generated '2026-12-01 10:00' -GeneratedIso '2026-12-01T10:00:00Z'
            $afterSnap  = New-SyntheticContosoSnapshot -BitLockerVal '0' -Generated '2026-12-05 10:00' -GeneratedIso '2026-12-05T10:00:00Z'
            [System.IO.File]::WriteAllText($beforePath, ($beforeSnap | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::WriteAllText($afterPath,  ($afterSnap  | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))

            $escapedLens   = $script:LensScriptPath -replace "'", "''"
            $escapedBefore = $beforePath -replace "'", "''"
            $escapedAfter  = $afterPath  -replace "'", "''"
            $escapedHtml   = $cmpHtml    -replace "'", "''"
            $escapedDiff   = $diffJson   -replace "'", "''"

            $cmd = "& '$escapedLens' -Compare @('$escapedBefore','$escapedAfter') -RedactSecrets -ExportHtml '$escapedHtml' -ExportDiffJson '$escapedDiff' -FailOnDrift; exit `$LASTEXITCODE"
            $null = & pwsh -NoProfile -NonInteractive -Command $cmd 2>&1
            Assert-Equal $LASTEXITCODE 2 'CLI -Compare -FailOnDrift must exit with code 2 when drift is detected'

            $diffObj = ([System.IO.File]::ReadAllText($diffJson, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
            Assert-Equal ([bool]$diffObj.Summary.hasDrift) $true
            $cmpHtmlText = [System.IO.File]::ReadAllText($cmpHtml, [System.Text.Encoding]::UTF8)
            Assert-NotMatch $cmpHtmlText 'SyntheticPlaintextOmaSecret-001' '-Compare -RedactSecrets leaked OMA-URI secret'
            $cmpData = (Get-HtmlDataIsland -Html $cmpHtmlText) | ConvertFrom-Json
            Assert-Equal ([bool]$cmpData.diffDefault) $true '-Compare HTML must set diffDefault = true'
        }
        finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Generates offline -ExportLLM AI Markdown across Full, Security, Troubleshooting, Changes & multi-part splitting' {
        $work = [System.IO.Directory]::CreateTempSubdirectory('IntuneLens-llm-').FullName
        try {
            $snapA = New-SyntheticContosoSnapshot -BitLockerVal '1'
            $snapB = New-SyntheticContosoSnapshot -BitLockerVal '0'
            $jsonA = Join-Path $work 'a.json'
            $jsonB = Join-Path $work 'b.json'
            $htmlA = Join-Path $work 'a.html'
            [System.IO.File]::WriteAllText($jsonA, ($snapA | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::WriteAllText($jsonB, ($snapB | ConvertTo-Json -Depth 25), [System.Text.UTF8Encoding]::new($false))

            $fullMdPath = Join-Path $work 'full.md'
            $global:LASTEXITCODE = 0
            $null = & $script:LensScriptPath -FromJson $jsonA -ExportHtml $htmlA -ExportLLM $fullMdPath -LLMAnonymize 2>&1
            Assert-Equal $LASTEXITCODE 0
            $fullMd = [System.IO.File]::ReadAllText($fullMdPath, [System.Text.Encoding]::UTF8)
            Assert-NotMatch $fullMd 'WIN-PC01|SN-001|Contoso|alex\.rivera@contoso\.com|00000000-0000-0000-0000-000000000001|SyntheticPlaintextOmaSecret-001|SyntheticScriptBody-001' '-ExportLLM -LLMAnonymize leaked sensitive identifier or secret'
            Assert-Match $fullMd 'Require Device Encryption = 1'

            # Convert directly from bundled HTML report in Troubleshooting mode
            $trbMdPath = Join-Path $work 'triage.md'
            $global:LASTEXITCODE = 0
            $null = & $script:LensScriptPath -FromJson $htmlA -NoHtml -ExportLLM $trbMdPath -LLMMode Troubleshooting -LLMAnonymize 2>&1
            Assert-Equal $LASTEXITCODE 0
            $trbMd = [System.IO.File]::ReadAllText($trbMdPath, [System.Text.Encoding]::UTF8)
            Assert-Match $trbMd 'Agent' 'Troubleshooting Markdown must include failed app'
            Assert-Match $trbMd 'Runtime' 'Troubleshooting Markdown must include autoInstall dependency'

            # Changes mode & multi-part token splitting
            $chgMdPath = Join-Path $work 'changes.md'
            $global:LASTEXITCODE = 0
            $null = & $script:LensScriptPath -Compare @($htmlA, $jsonB) -NoHtml -ExportLLM $chgMdPath -LLMMode Changes -LLMAnonymize 2>&1
            Assert-Equal $LASTEXITCODE 0
            $chgMd = [System.IO.File]::ReadAllText($chgMdPath, [System.Text.Encoding]::UTF8)
            Assert-Match $chgMd 'Before .*Require Device Encryption = 1'
            Assert-Match $chgMd 'After .*Require Device Encryption = 0'

            $splitMdPath = Join-Path $work 'split.md'
            $global:LASTEXITCODE = 0
            $null = & $script:LensScriptPath -FromJson @($jsonA, $jsonB) -NoHtml -ExportLLM $splitMdPath -LLMMaxTokens 180 2>&1
            Assert-Equal $LASTEXITCODE 0
            Assert-True (Test-Path -LiteralPath (Join-Path $work 'split.part002.md')) 'Expected multi-part split.part002.md output'
        }
        finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

#endregion

if (-not $script:IsUnderPester) {
    $passed = @($script:TestResults | Where-Object { $_.Passed }).Count
    $failed = @($script:TestResults | Where-Object { -not $_.Passed }).Count
    $totalMs = ($script:TestResults | Measure-Object -Property DurationMs -Sum).Sum
    Write-Host ''
    $summaryColor = if ($failed -eq 0) { 'Green' } else { 'Red' }
    Write-Host ("Tests completed in {0}ms -- Passed: {1}, Failed: {2}, Total: {3}" -f $totalMs, $passed, $failed, $script:TestResults.Count) -ForegroundColor $summaryColor
    if ($failed -gt 0) {
        exit 1
    }
}
