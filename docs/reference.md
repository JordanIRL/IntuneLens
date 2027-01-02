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
| `-ExportLLM` | Write a redacted [Markdown review file for AI](#ai-export-options). Requires a `.md` extension and non-interactive parameters (cannot be combined with the interactive menu). Suppresses default CSV/JSON, while the default HTML report is still generated unless `-NoHtml` is also passed. |
| `-LLMMode` | Select `Full` (default), `Troubleshooting`, `Security` or `Changes`. `Changes` requires at least two scopes and compares `D1` against each later scope (`D2..Dn`). |
| `-LLMAnonymize` | Off by default (unlike the browser modal, which defaults on). Masks identities, server and site names, Wi-Fi networks, certificate names and thumbprints, company branding and all GUIDs in Markdown only without altering other outputs. See [Masking](#masking-mask-identities-vs--llmanonymize). |
| `-LLMMaxTokens` | Target an estimated number of tokens per part (`0`–`100,000,000`; defaults to `32,000`; `0` for one file). Splitting drops no data and keeps oversized records intact. |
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

[Open a saved report and export Markdown](../README.md#export-for-ai) in your browser, or generate the same format from PowerShell with `-ExportLLM`. Preview, copying and downloading all run locally without PowerShell or a Graph sign-in. Intune Lens never sends files to an AI service.

AI Markdown is a **compact, redacted subset** designed for prompt efficiency and safety, not a raw dump of the HTML or JSON report. Synthetic references identify each scope (`D#`), policy (`P#`), app (`A#`), conflict (`C#`) and group (`G#`).

![Export for AI dialog showing the mode, scope, masking option and Markdown preview for a sample device](../assets/export-for-ai.png)

### Modes

| Mode | Includes | Drops / loses | Best for |
| --- | --- | --- | --- |
| **Full** | All policies, settings, shadow settings, conflicts, apps, `DefaultCompliance` and `ConditionalAccess` in the selected scope(s). Deduplicates identical records across multi-scope exports (`[all]`, `[D1,D2]`). | Everything always withheld or omitted from Markdown (see below). Does not filter out healthy items. | General review of a device, filtered slice or tenant snapshot with full policy and app context. |
| **Troubleshooting** | Policies with errors/warnings, conflicts, unsupported settings, unknown applicability or any `SettingStatus` rows (emitting all settings of each selected policy); all conflicts; apps with install failures, intent conflicts, mismatches or conflict references plus transitive `Depends on` targets; blocked or failing Conditional Access policies. | Healthy policies and apps; excluded or filtered-out policies without errors or conflicts; passing Conditional Access policies; `DefaultCompliance` (always omitted, even when non-compliant); and `Supersedes` / `Superseded by` target apps (noted on selected apps, not pulled in). | Investigating failures, conflicts and delivery mismatches with minimal token noise. |
| **Security** | Policies matching built-in security workload/keyword terms (by area, family, name or setting category/name/key); conflicts matching those terms or referencing a selected policy; apps whose **`Name`** matches those terms; plus `DefaultCompliance` and all `ConditionalAccess` policies. | Custom or generically named hardening policies/scripts without matching English security keywords (such as Update rings, SCEP/PKCS certs, VPN/Wi-Fi, USB or browser policies); security apps whose names lack those keywords (for example third-party EDR/VPN agents); dependencies of matched apps; and non-matching conflicts. | Fast posture reviews of Defender, BitLocker, firewall, compliance and Conditional Access settings. |
| **Changes** | Line-level `Added`, `Removed` and `Changed` (`- Before` / `- After`) entries across emitted Markdown lines. Compares the two selected scopes (**Before** vs. **After**) in the browser, or baseline `D1` against each later scope (`D2..Dn`) in PowerShell. | All unchanged records and unchanged lines within modified policies. Cannot detect changes to `[withheld]` values (scripts, OMA-URI, secrets) or omitted fields (device properties/groups, policy metadata, `App.Info`). Cannot combine with browser filtered view or All scopes. | Reviewing snapshot diffs, baseline drift or group simulation changes. Use `-ExportDiffJson` for a structured report diff. |

### Browser scope options

When **Mode** is not **Changes** (which uses **Before** and **After** scope pickers instead), the browser dialog offers three scopes:

- **Current tab / filtered view** *(labeled with the active tab, e.g. `Filtered · Settings tab only` or `Current tab · Policies tab only`; available on **All settings**, **All policies**, **App configurations**, **Apps** and **Conflicts**)*: Exports matching rows across all pages of the active tab only, **dropping sections outside that tab**. `DefaultCompliance` and `ConditionalAccess` are always excluded in filtered mode:
  - **All settings**: matching settings, their parent policies and matching conflicts — drops all Apps, shadow settings, zero-setting policies (such as scripts and remediations), `DefaultCompliance` and `ConditionalAccess`.
  - **All policies**: matching policies, their settings/shadow rows and matching conflicts — drops all Apps, app-intent conflicts, `DefaultCompliance` and `ConditionalAccess`.
  - **App configurations**: matching app-config policies, their settings/shadow rows and matching conflicts — drops all other policies, Apps, `DefaultCompliance` and `ConditionalAccess`.
  - **Apps**: matching apps and app conflicts — drops all Policies, Settings, shadow rows, non-app conflicts, `DefaultCompliance` and `ConditionalAccess`.
  - **Conflicts**: matching conflicts only — drops all Policies, Settings, shadow rows, Apps, `DefaultCompliance` and `ConditionalAccess`.
  - On these tabs, **Scope** defaults to the filtered tab view only when a search or filter is active on that tab; otherwise it defaults to **Current scope** so other sections are not silently dropped.
- **Current scope** (`Current · <scope>`): Exports the entire active device or tenant scope, ignoring active UI table filters.
- **All scopes**: Exports every loaded scope with cross-scope record deduplication (`[all]`, `[D1,D2]`). Available when two or more scopes are loaded.

### What is always withheld or omitted (vs. HTML/JSON report)

All four modes—including **Full** with masking turned off—apply two layers of reduction:

1. **Withheld for safety (even unmasked):**
   - **Script bodies and reported outputs**: Platform, remediation and compliance script bodies are replaced with `[withheld]`. Appended script/remediation output (`· output:`) and custom attribute values (`· value:`) are stripped from policy `Reported` summaries.
   - **OMA-URI and secret values**: Custom OMA-URI values, secret-flagged settings (`IsSecret` / `omaSecretKeys`) and unverified conflict source values are replaced with `[withheld]`.
   - **`SettingStatus[].Detail` redaction**: Both browser and PowerShell exports withhold the entire detail on OMA-URI and secret-flagged or secret-named rows (cross-referencing hidden setting keys and `IsSecret`), withhold text after `current value:` / `currentValue:` on all remaining rows, and run command-line and script-body scrubbers in PowerShell.
   - **App `Info` details**: The entire app `Info` block—install/uninstall commands, detection rules, requirement rules, MSI/bundle IDs and return codes—is omitted.
2. **Omitted for token efficiency (structural data loss):**
   - **Report-level sections**: Tenant Hygiene findings, what-if Group Simulation metadata, structured drift summaries, telemetry, portal links, per-source report metadata and raw warning entries (only a summary count or note appears in the header).
   - **Device metadata**: Only `DeviceName` (when unmasked), `Scope`, `OS`, `Model`, `LastSync`, `Compliance`, `Encrypted`, `JoinType` and snapshot timestamp are emitted. Omitted: serial number, Intune/Entra device IDs, primary/evaluated user fields, ownership, device category, Scope Tags, enrollment details, management agent, Co-management, Autopilot, Apple ADE, Cloud PC, App Protection and raw group membership lists (`DeviceGroups`, `UserGroups`).
   - **Policy and app metadata**: Real `PolicyId`, `AppId` and `GroupId` GUIDs (replaced by `P#`, `A#`, `G#`), descriptions (`Desc`), created/modified timestamps, `ChangedSinceSync`, Scope Tags, policy `Area`/`Family`/`Detail`, `ReportedDetail`, app `ConfigPolicies` and relationship notes.
   - **Setting and compliance details**: Setting descriptions (`Info`), documentation links (`InfoUrl`), raw setting `Key` (when `Setting` is present), conflict keys, exact unsupported-reason text (flattened to `unsupported`) and `DefaultCompliance` summary text.

### Masking (`Mask identities` vs. `-LLMAnonymize`)

- **Opposite defaults**: Masking defaults **ON** in the browser (`Mask identities, server names, Wi-Fi networks and certificates`) and **OFF** in PowerShell CLI (`-LLMAnonymize`). It affects Markdown output only and leaves the report and other exports untouched.
- **What gets replaced**: Known tenant names/domains/accounts become `[tenant]`, known device names/serials/IDs become `D#` (and `DeviceName` is omitted from the scope line), known users and all email addresses become `U#`, and **every GUID** becomes `ID#`—including public Microsoft GUIDs inside setting values such as ASR or WDAC rule GUIDs. These values also get numbered placeholders, and one number always stands for the same value:

  | Placeholder | Replaces |
  | --- | --- |
  | `NAME#` | People's names in group names, script and remediation publishers, and the Company Portal contact |
  | `HOST#` | Server and site names in URLs, UNC paths and host lists. Public sites such as `learn.microsoft.com` stay readable, and so do wildcards, ports and paths |
  | `NET#` | Wi-Fi network names and SSIDs |
  | `CERT#`, `THUMB#` | Certificate subjects, issuers and file names, and thumbprints. Expiry dates, Intune variables such as `{{UserName}}` and Microsoft's own publisher names stay readable |
  | `ORG#`, `PHONE#` | Company name and phone number in Windows Security and Company Portal branding |
  | `TOKEN#` | JSON web tokens and the OneDrive tenant association key. These are `[withheld]` even with masking off |

- **How names are found**: A person's name in a group is recognized by its shape: two or more capitalized words in a row that are not everyday IT or business words, a possessive such as `Alex's`, or `first.last`. A single first name, a name in capitals or initials can be missed, and a place name can be masked by mistake.
- **What stays readable**: The rest of each group name in the `## Groups` legend, policy, app and assignment-filter names, public host names, IP addresses outside URLs and server lists, URL paths, local paths and other free text. Review the preview or file before sharing.

### Defaults and missing values

- **`not returned`**: Intune did not return the value. Intune accepts 1 to 120 days for the compliance check-in threshold, so a returned `0` counts as missing, and `SecureByDefault=false` beside it is marked `unconfirmed`.
- **`template default, not necessarily set`**: The Windows 10 Endpoint Protection template has settings with no "not configured" state, such as LAN Manager level, NTLM session security, smart card removal and Xbox services. Graph returns their default whether or not anyone chose it.
- **`No included group`**: The policy has exclusions only, so it is assigned to nobody.

### Splitting (`Split near` vs. `-LLMMaxTokens`)

- Splitting **drops no data**. Exports break cleanly between `##` records using an estimate of four characters per token (`ceil(chars / 4)`). A single record larger than the target stays intact and can exceed the limit.
- Every part repeats the export header, scope list and a per-part `## Groups` legend listing only the groups referenced in that part. Multi-part outputs prepend `Part X of Y`.
- **Browser**: Offers presets (`8,000`, `16,000`, `32,000` default, `64,000` or `One file`). Select each part in order to **Copy part** or **Download part**. Filenames use `IntuneLens-<Mode>.md` (one file) or `IntuneLens-<Mode>.part001.md`, `.part002.md`, etc.
- **PowerShell CLI**: Accepts any integer `0`–`100,000,000` (default `32,000`; `0` for one file). Part 1 writes to the exact `-ExportLLM` path (`<name>.md`), and later parts write to `<name>.part002.md`, `<name>.part003.md`, etc. (appending `-2`, `-3` on filename collisions). Check the printed filenames if earlier parts already exist.

### Browser modal vs. PowerShell CLI

| Capability | Browser modal (`Export for AI`) | PowerShell CLI (`-ExportLLM`) |
| --- | --- | --- |
| **Default masking** | **ON** (checkbox checked) | **OFF** (pass `-LLMAnonymize`) |
| **Scope selection** | Active tab / filtered view, current scope or all scopes | All resolved scopes (no UI filter slice) |
| **`Changes` comparison** | Any two chosen scopes (**Before** and **After**); Compare table filters do not apply | First scope (`D1`) against each later scope (`D2..Dn`); with `-Compare`, pairs first baseline scope with matching device/tenant in second file |
| **Split target & Part 1 name** | Presets (`8k`–`64k` or `One file`); `IntuneLens-<Mode>.part001.md` | Any integer `0`–`100,000,000`; `<name>.md`, then `<name>.part002.md` |
| **Execution context** | Offline in browser from any saved HTML or JSON report | Non-interactive CLI only (rejected in interactive menu); add `-NoHtml` to skip default HTML |

After reviewing a filtered BitLocker export, try this prompt in your approved AI tool:

> Which policies configure BitLocker? List the policy reference and value for each setting. Separate what the policy requires from what the device reported, and flag anything the export cannot confirm.

### Export Markdown in PowerShell

Replace the sample paths with your saved files. Use `-FromJson` for either HTML or JSON input, and pass `-NoHtml` when you only want Markdown.

```powershell
# Convert one report offline (masking enabled)
./IntuneLens.ps1 -FromJson ./report.html -ExportLLM ./review.md -LLMAnonymize -NoHtml

# Compare snapshots offline
./IntuneLens.ps1 -Compare ./before.json,./after.html -ExportLLM ./changes.md -LLMMode Changes -LLMAnonymize -NoHtml

# Collect a fresh tenant inventory for a security review
./IntuneLens.ps1 -All -RedactSecrets -ExcludeScriptBodies -ExportLLM ./security.md -LLMMode Security -LLMAnonymize -LLMMaxTokens 16000 -NoHtml
```

## Data handling

**Treat every export as sensitive.** Even with `-RedactSecrets -ExcludeScriptBodies`, reports can include usernames, device names, serial numbers, groups and tenant identifiers.

- **Encrypted settings.** The policy cache stores references to encrypted custom OMA-URI values. If a report contains decrypted values, use **Review affected settings** to inspect them. Regenerate with `-RedactSecrets` before sharing. `-RedactSecrets` also scrubs `SettingStatus[].Detail` (`current value:` and secret OMA-URI detail), script secrets inside `Conflicts` and historical reported script output (stripping reported output when combined with `-ExcludeScriptBodies`).
- **Saved reports.** Older reports can contain code despite an exclusion flag. [Re-export the original snapshot](#compare-saved-reports) with both switches and inspect the new file. Opening a file in the viewer leaves the original unchanged.
- **Combined reports.** A combined file can identify multiple tenants and operators. The optional Schema v9 field `sourceReports` links source metadata to scopes and log entries by zero-based index. Older combined reports may only have shared metadata. The viewer builds portal links from the cloud environment of the selected scope.
- **Scripts.** Offline script exclusion also applies to baseline, pipeline and structured diff results. Hashes describe the saved text, which may already be truncated or scrubbed. A Win32 rule list containing script text is omitted as a unit.
- **Markdown.** Even unmasked, AI Markdown withholds script bodies and reported outputs/values, OMA-URI and secret values, secret `SettingStatus[].Detail` values and `current value:` text, unverified conflict values and the app `Info` block (install/uninstall commands, detection and requirement rules), and omits structural report sections such as Tenant Hygiene, Simulation, device group lists and raw warnings. Identity masking defaults **on** in the browser and **off** in PowerShell (`-LLMAnonymize`), affects Markdown only, replaces all GUIDs (including Microsoft rule/policy GUIDs) and leaves most group display names and free text readable. See [AI export options](#ai-export-options) for the complete breakdown.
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
