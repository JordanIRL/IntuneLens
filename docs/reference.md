# Intune Lens reference

[Quick start](../README.md#quick-start) · [Report coverage](#report-coverage) · [Examples](#examples) · [Command-line reference](#command-line-reference) · [AI export options](#ai-export-options) · [Data handling](#data-handling) · [Testing](#testing)

## Graph permissions

Intune Lens reads tenant data without changing Intune or Entra ID. Live queries use the `Microsoft.Graph.Authentication` module. You can open, compare and convert saved reports offline without signing in.

Interactive and device-code sign-ins use delegated permissions. Certificate, managed identity and app-only token sessions use application permissions.

| Workload | Permissions for live queries |
| --- | --- |
| Intune policies and devices | `DeviceManagementConfiguration.Read.All`, `DeviceManagementManagedDevices.Read.All` |
| Apps and scripts | `DeviceManagementApps.Read.All`, `DeviceManagementScripts.Read.All` |
| Enrollment and scope tags | `DeviceManagementServiceConfig.Read.All`, `DeviceManagementRBAC.Read.All` |
| Entra groups and membership | `Group.Read.All`, `GroupMember.Read.All` |
| Entra devices, users and tenant | `Device.Read.All`, `User.Read.All`, `Organization.Read.All` |

When reusing a session, Intune Lens accepts `Directory.Read.All` in place of the five Entra permissions.

| Additional permission | When the script requests it |
| --- | --- |
| `DeviceManagementConfiguration.ReadWrite.All` | By default on new delegated sign-ins to decrypt encrypted custom OMA-URI values. Pass `-RedactSecrets` before sign-in to skip this request. Existing grants remain in effect. |
| `Policy.Read.All` | With `-IncludeConditionalAccess` to evaluate device and app grant controls. |
| `CloudPC.Read.All` | With `-IncludeCloudPc` to read Windows 365 records, provisioning policies and user settings. Coverage depends on licensing and role assignments. |

Review [what the exports contain](#data-handling) before sharing them.

## Report coverage

- **Configuration** includes Settings Catalog, Endpoint Security, baselines, Administrative Templates, custom OMA-URI, certificates, BIOS and App Control.
- **Device management** includes compliance, Windows Update, scripts, remediations, enrollment, Autopilot and co-management.
- **Apps** include assignment intent, Win32 requirements, dependencies, supersedence, app configuration and protection policies.
- **Targeting** considers device and user group membership, exclusions, assignment filters, priorities and platform support. Enrollment predictions reflect current assignments. Historical assignments may differ.

**Status** shows the result of the targeting evaluation. **Device reported** shows available check-in data. For example, a device can match a policy that changed after its last check-in. A tenant inventory shows assignments without evaluating every device.

## Examples

Run these commands in PowerShell 7.4 or later from the folder containing `IntuneLens.ps1` and `IntuneLens.html`. Substitute your own names and paths.

### Check a device

```powershell
# Open a report with assignment and device check-in data
./IntuneLens.ps1 -DeviceName LAPTOP-01 -RedactSecrets -ExcludeScriptBodies -Open

# Check assignments only
./IntuneLens.ps1 -SerialNumber 5CD1234XYZ -Fast -RedactSecrets -ExcludeScriptBodies

# Read a CSV with a DeviceName column
Import-Csv ./targets.csv | ./IntuneLens.ps1 -RedactSecrets -ExcludeScriptBodies -ExportHtml ./fleet.html
```

### Simulate an assignment

The first command evaluates a different primary user. The second compares current group membership with a proposed change. Both leave Entra ID and Intune unchanged.

```powershell
./IntuneLens.ps1 -DeviceName SHARED-PC-01 -User alex@contoso.com -RedactSecrets -ExcludeScriptBodies
./IntuneLens.ps1 -DeviceName LAPTOP-01 -SimulateAddGroup "Pilot BitLocker" -SimulateRemoveGroup "Legacy Exceptions" -RedactSecrets -ExcludeScriptBodies -ExportDiffJson ./whatif.json
```

### Inventory a tenant

Use `-All` to review tenant assignments and hygiene. Use `-All -ScopeGroup` to see which policies reach a group. Use `-Group` to evaluate individual devices in that group.

```powershell
./IntuneLens.ps1 -All -RedactSecrets -ExcludeScriptBodies -Open
./IntuneLens.ps1 -All -ScopeGroup "Finance Devices" -ScopeTag "EMEA" -RedactSecrets -ExcludeScriptBodies
./IntuneLens.ps1 -Group "Finance Devices" -RedactSecrets -ExcludeScriptBodies -ExportJson ./finance.json
```

### Compare saved reports

Both commands run offline. `-Compare` accepts two JSON snapshots, two HTML reports or one of each.

When opening several reports in the viewer, check the selected baseline and target on **Compare**. On **Overview**, switch **Scope** to see each source's tenant, capture time, collection mode and diagnostics when available. The viewer lists skipped files and keeps the valid scopes. If a compressed setting has lost its definition or policy reference, use a complete copy of the original report.

```powershell
./IntuneLens.ps1 -Compare ./before.json,./after.html -ExportHtml ./diff.html -ExportDiffJson ./diff.json
./IntuneLens.ps1 -FromJson ./snapshot.json -RedactSecrets -ExcludeScriptBodies -ExportHtml ./redacted.html
```

### Check for drift in CI

Use a saved baseline to check each device. Either drift or a hard setting conflict triggers exit code `2` in this example.

```powershell
$params = @{
    InputFile           = './fleet.csv'
    Baseline            = './baseline.json'
    ExportDiffJson      = './drift.json'
    AuditLog            = './audit.jsonl'
    RedactSecrets       = $true
    ExcludeScriptBodies = $true
    FailOnDrift         = $true
    FailOnConflict      = $true
}
./IntuneLens.ps1 @params
```

For unattended collection, supply your app ID and certificate thumbprint. This example uses the US Government cloud.

```powershell
$params = @{
    Environment           = 'USGov'
    TenantId              = 'contoso.onmicrosoft.us'
    ClientId              = '00000000-0000-0000-0000-000000000000'
    CertificateThumbprint = 'YOUR_CERTIFICATE_THUMBPRINT'
}
./IntuneLens.ps1 @params -All -RedactSecrets -ExcludeScriptBodies -ExportJson ./nightly.json -NoHtml
```

## Command-line reference

Run `Get-Help ./IntuneLens.ps1 -Full` for built-in help. Omit the target to launch the guided menu. Choose **O** for options or **6** for comparisons and simulations.

### Targets and snapshots

| Parameter | Use |
| --- | --- |
| `-SerialNumber` | One or more serial numbers. Also accepts the first positional argument. |
| `-DeviceName` | One or more Intune device names. |
| `-DeviceId` | One or more Intune managed device IDs or Entra device IDs. Aliases `-IntuneDeviceId`, `-EntraDeviceId` and `-AzureADDeviceId`. |
| `-InputObject` | Pipeline input of multi-column CSV or Graph objects, or strings. Resolves `DeviceId`, `IntuneDeviceId`, `EntraDeviceId`, `AzureADDeviceId` or GUID `Id` first, then `SerialNumber`, then `DeviceName`. |
| `-Group` | Managed devices in an Entra group, including nested groups. Supply a display name or object ID. |
| `-AssignmentFilter` | Devices matching an Intune assignment filter by name or ID. |
| `-InputFile` | CSV with `DeviceId`, `IntuneDeviceId`, `EntraDeviceId`, `AzureADDeviceId`, `SerialNumber` or `DeviceName`, or a text file with one target per line. Blank lines and `#` comments are ignored in text files. |
| `-All` | Tenant inventory including unassigned policies, apps, settings and hygiene findings. |
| `-ScopeGroup` | Limit `-All` to assignments that include or exclude this group, including through parent groups or broad assignments. |
| `-ScopeFilter` | Limit `-All` to policies that reference this assignment filter. Can be combined with `-ScopeGroup`. |
| `-ScopeTag` | Filter live results by Intune role-based access control scope tag name or ID. |
| `-FromJson` | Reopen one or more saved JSON snapshots or HTML reports offline. Supports schemas 7, 8 and 9. |
| `-Compare` | Compare two saved snapshots offline. The HTML report starts in Compare view. |

Pipeline input binds to `-InputObject` (for example from `Import-Csv` or `Get-MgDeviceManagementManagedDevice`), resolving multi-column objects without parameter-set collisions and auto-detecting bare strings.

### Simulations and workloads

| Parameter | Use |
| --- | --- |
| `-User` | Evaluate user assignments with a different primary user by UPN or Entra object ID. |
| `-SimulateAddGroup` | Add group names or IDs to the simulated membership. |
| `-SimulateRemoveGroup` | Remove group names or IDs from the simulated membership. |
| `-SimulateGroupTarget` | Apply the simulation to `Device` (default) or `User` membership. |
| `-Fast` | Skip per-device reports, including script runs, certificates and app states. Alias `-SkipReported`. |
| `-ExcludeWorkloads` | Skip any of `Apps`, `Scripts`, `Updates`, `TenantItems`, `AppProtection`, `AppConfig`, `Compliance` and `Enrollment`. |
| `-IncludeConditionalAccess` | Include Conditional Access device and app grant controls. |
| `-IncludeCloudPc` | Request the Windows 365 Cloud PC permission at sign-in. |

### Reports and privacy

By default, each run creates a timestamped folder under `Intune Lens Exports` beside the script. It contains HTML, CSV and JSON files, plus a structured diff when available. With explicit export paths, HTML still defaults to the run folder unless you specify `-ExportHtml` or `-NoHtml`.

Use distinct paths for the inputs, exports and audit log. PowerShell checks explicit paths before collection. It writes each export to a temporary file in the destination folder and replaces the previous file only when the new one is complete. Each output is saved independently.

| Parameter | Use |
| --- | --- |
| `-ExportHtml` | Write a self-contained, interactive HTML report. |
| `-ExportCsv` | Write a flat table of settings and app assignments. |
| `-ExportJson` | Save a schema 9 snapshot for future reports, comparisons or baselines. |
| `-ExportDiffJson` | Write the structured differences from a comparison, baseline check or group simulation. |
| `-ExportLLM` | Write [Markdown for AI review](#ai-export-options) to a `.md` file. |
| `-LLMMode` | Select `Full` (default), `Troubleshooting`, `Security` or `Changes`. |
| `-LLMAnonymize` | Mask known identifiers in Markdown only. |
| `-LLMMaxTokens` | Target an estimated number of tokens per part. Defaults to 32,000. Use `0` for one file. |
| `-NoHtml` | Suppress default HTML generation. |
| `-Open` | Open the generated report in your default browser after a command-line query. |
| `-PassThru` | Return result objects to the PowerShell pipeline. |
| `-RedactSecrets` | Skip live OMA-URI decryption or scrub saved secrets when reopening or comparing reports. |
| `-ExcludeScriptBodies` | Replace script content with metadata. See [data handling](#data-handling) for offline limits. |
| `-AllowOmaReadWriteScope` | Compatibility switch for the default delegated decryption request. Alias `-DecryptOmaSecrets`. `-RedactSecrets` takes precedence. |
| `-AuditLog` | Append a JSONL record with run details, redaction status, decrypted value count, exit code and SHA-256 file hashes. |

### Baselines and exit codes

The three failure switches below set exit code `2` when their conditions are met. If there are no scopes to evaluate, the command raises an error. For `-Compare` and `-Baseline`, conflict and reported error checks apply to the targets. An error in the baseline alone does not fail the run.

Invalid combinations fail fast before sign-in or export: `-Baseline` cannot be used with `-All` or `-Compare`; `-FailOnDrift` requires `-Compare`, `-Baseline`, `-SimulateAddGroup` or `-SimulateRemoveGroup`; and `-FailOnReportedError` cannot be combined with `-Fast` (`-SkipReported`).

| Parameter | Use |
| --- | --- |
| `-Baseline` | Compare each target against a saved baseline JSON snapshot. |
| `-FailOnDrift` | Detect differences in a comparison, baseline check or group simulation. |
| `-FailOnConflict` | Detect hard setting conflicts. App intent conflicts, compliance unions, additive merges and duplicates do not trigger this check. |
| `-FailOnReportedError` | Detect reported policy and setting failures, noncompliance, app installation failures and app intent mismatches. Each affected policy or app counts once. Zero error counts, missing reports and appended script output alone do not trigger this check. |

### Performance

| Parameter | Use |
| --- | --- |
| `-MaxDevices` | Cap group, filter, input file and pipeline (`-InputObject`) queries at 25 devices by default. Use `0` for unlimited. |
| `-CacheMinutes` | Reuse cached tenant policies for 60 minutes by default. Use `0` to disable. Static definitions have a separate seven-day cache. |
| `-Refresh` | Refresh the policy cache from Graph. Unchanged policies can be reused. |
| `-ThrottleLimit` | Allow 1–8 concurrent Graph batch requests. Defaults to 4 and adjusts when throttled. |

### Authentication

| Parameter | Use |
| --- | --- |
| `-TenantId` | Entra tenant ID or domain. |
| `-ClientId` | Custom app registration ID. Defaults to the Microsoft Graph PowerShell SDK app. |
| `-CertificateThumbprint` | App-only certificate sign-in. Requires `-ClientId` and `-TenantId`. |
| `-AccessToken` | Existing nonempty Graph access token as a string or `SecureString`. |
| `-Identity` | Sign in with an Azure managed identity. |
| `-Environment` | Select `Global` (default), `USGov`, `USGovDoD` or `China` for Graph and portal links. |
| `-UseDeviceCode` | Sign in using a device code. |

## AI export options

[Open a saved report and export Markdown](../README.md#export-for-ai) in your browser. The preview, copying and download all work locally. Intune Lens does not send files to an AI service.

![Export for AI dialog showing the mode, scope, masking option and Markdown preview for a sample device](../assets/export-for-ai.png)

| Mode | What it includes |
| --- | --- |
| **Full** | Policies, settings, targeting, conflicts, apps, device reports and available compliance and Conditional Access data. |
| **Troubleshooting** | Errors, conflicts, uncertain targeting, failed or mismatched apps, dependencies and adverse Conditional Access results. |
| **Security** | Policies selected by workload or terms such as Defender, BitLocker and firewall. Custom configurations can be missed. |
| **Changes** | Records added, removed or changed between two scopes. This only compares fields included in Markdown. Use `-ExportDiffJson` for a structured report comparison. |

**Filter the export.** From a table, **Current filtered view** includes matching rows across all pages and their policy context, and retains matching `Conflicts` when exporting filtered Settings, Policies, App Configurations or Apps. Select the current device or **All scopes** to broaden the export.

**Compare reports.** Load both files with **Choose reports**, select **Changes**, then check **Before** and **After**. Compare table filters do not affect this selection.

**Handle large exports.** For a split preview, select each part in order and choose **Copy part** or **Download part**. Set **Split near** to **One file** to keep everything together.

After reviewing a filtered BitLocker export, try this prompt in your approved AI tool.

> Which policies configure BitLocker? List the policy reference and value for each setting. Separate what the policy requires from what the device reported, and flag anything the export cannot confirm.

### Export Markdown in PowerShell

Replace the sample paths with your saved files. Use `-FromJson` for either HTML or JSON input.

```powershell
# Convert one report offline
./IntuneLens.ps1 -FromJson ./report.html -ExportLLM ./review.md -LLMAnonymize -NoHtml

# Compare snapshots offline
./IntuneLens.ps1 -Compare ./before.json,./after.html -ExportLLM ./changes.md -LLMMode Changes -LLMAnonymize -NoHtml

# Collect a fresh tenant inventory for a security review
./IntuneLens.ps1 -All -RedactSecrets -ExcludeScriptBodies -ExportLLM ./security.md -LLMMode Security -LLMAnonymize -LLMMaxTokens 16000 -NoHtml
```

- **References** identify a scope (`D`), policy (`P`), app (`A`), conflict (`C`) or group (`G`) within the export. Shared records appear once.
- **Changes** compares the first scope with each later scope in a multi-scope file. With `-Compare`, the first baseline scope is paired with the matching tenant or device in the second file using device ID, serial number or name. If no match exists, check the selected pair because the first scopes may be used.
- **Split files** use the requested filename followed by `.part002.md`, `.part003.md` and so on. Check the printed filenames if earlier parts already exist. Token estimates assume four characters per token. Long records stay intact and can exceed the split target. Use `-LLMMaxTokens 0` for a single file.

## Data handling

**Treat every export as sensitive.** Even with `-RedactSecrets -ExcludeScriptBodies`, reports can include usernames, device names, serial numbers, groups and tenant identifiers.

- **Encrypted settings.** The policy cache stores references to encrypted custom OMA-URI values. If a report contains decrypted values, use **Review affected settings** to inspect them. Regenerate with `-RedactSecrets` before sharing. `-RedactSecrets` also scrubs `SettingStatus[].Detail` (`current value:` and secret OMA-URI detail), script secrets inside `Conflicts` and historical reported script output (stripping reported output when combined with `-ExcludeScriptBodies`).
- **Saved reports.** Older reports can contain code despite an exclusion flag. [Re-export the original snapshot](#compare-saved-reports) with both switches and inspect the new file. Opening a file in the viewer leaves the original unchanged.
- **Combined reports.** A combined file can identify multiple tenants and operators. The optional Schema v9 field `sourceReports` links source metadata to scopes and log entries by zero-based index. Older combined reports may only have shared metadata. The viewer builds portal links from the cloud environment of the selected scope.
- **Scripts.** Offline script exclusion also applies to baseline, pipeline and structured diff results. Hashes describe the saved text, which may already be truncated or scrubbed. A Win32 rule list containing script text is omitted as a unit.
- **Markdown.** The export omits script bodies, script output and custom attribute values appended to reported status, app commands, OMA-URI values, secret `SettingStatus[].Detail` values (in both PowerShell and the browser viewer), unverified conflict values, portal links and raw diagnostics. Identity masking defaults on in the browser. Enable it with `-LLMAnonymize` in PowerShell. It can mask meaningful setting IDs while leaving group names and sensitive free text visible. It affects Markdown only.
- **Files.** PowerShell restricts exports, caches, audit logs and temporary downloads to the current user on macOS and Linux, and the current user, SYSTEM and Administrators on Windows. Browser downloads follow browser and operating system defaults.

## Testing

Run the offline suites in PowerShell 7.4 or later with Node.js on `PATH` for the headless HTML viewer suite. They use synthetic data and require no Graph sign-in or external modules.

```powershell
# Run AST checks, all PowerShell suites and the Node.js HTML viewer suite
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/Run-Tests.ps1

# Run matching checks only
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/Run-Tests.ps1 -Filter CoreRegressions
```

You can also run individual suites directly:

```powershell
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/IntuneLens.Tests.ps1
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/MarkdownExport.ps1
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/ScriptExclusion.ps1
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/Reliability.ps1
pwsh -NoProfile -NonInteractive -InputFormat None -File ./tests/CoreRegressions.ps1
node ./tests/HtmlViewer.Tests.mjs
```

GitHub Actions CI runs `tests/Run-Tests.ps1` on `ubuntu-latest` and `windows-latest`.
