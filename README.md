<p align="center"><img src="assets/logo.svg" width="128" height="128" alt="Intune Lens logo"></p>

# Intune Lens

> [!WARNING]
> **Alpha software.** Intune Lens is in early alpha (`0.1.0-alpha`). It has not been fully tested and is likely to contain bugs, incomplete coverage, and inaccurate results. It is provided as-is, without warranty of any kind (see [LICENSE](LICENSE)). Verify important findings in the Microsoft Intune admin center before acting on them, and expect behaviour, parameters, and output formats to change between releases. Bug reports and feedback are welcome via GitHub Issues.

**Intune Lens** is a read-only PowerShell 7.4+ engine and self-contained interactive HTML workbench (Schema v9) that computes the **resultant settings** for Microsoft Intune-managed devices and tenant inventories: every policy, setting, and app that applies, why it applies, and where it conflicts.

It answers: *"What are ALL the policies, settings, conflicts, scripts, remediations, updates, compliance rules, Conditional Access controls, and apps that apply to this device — why do they apply, what drifted from baseline, and what did the device actually report?"*

---

## Export for AI

Already have an Intune Lens report? Use your browser to turn it into a compact Markdown (`.md`) file for an AI chat. Conversion runs locally without PowerShell or a Graph sign-in.

1. **Open your saved HTML report.** If you see **Export for AI** at the top right, skip to step 3.
2. **For an older report or a JSON snapshot**, [download the latest ZIP](https://github.com/JordanIRL/IntuneLens/archive/refs/heads/main.zip), extract it and double-click `IntuneLens.html`. Click **Choose reports** and select your saved `.html` or `.json` file. The **Export for AI** button appears after the report loads.
3. **Choose what to share.** On **Overview**, click **Export for AI**. For a first review, leave **Mode** on **Full** and check that **Scope** shows the device or inventory you want. Keep identity masking on and review the preview for sensitive names or values.
4. **Send the Markdown to your approved AI tool.** Click **Copy for AI** and paste the text into your chat, or click **Download Markdown** and attach `IntuneLens-Full.md`. Intune Lens never sends the report to an AI service for you.

**Try a focused review.** Open **All settings**, search for `BitLocker`, then click **Export for AI**. Leave **Scope** on **Current filtered view** and copy the preview. Ask your AI tool the following question.

> Which policies configure BitLocker? Show the policy reference and value for each setting. Separate what the policy requires from what the device reported, and flag anything the export cannot confirm.

[See the export dialog, other modes, split files and PowerShell commands](#ai-export-options)

## Key Capabilities

- **Full Intune & Entra workload coverage**: Settings Catalog (with deep expansion of **Reusable Policy Settings**), Endpoint Security & Security Baselines (modern & legacy intents), classic Device Configuration templates (including Custom OMA-URI & linked certificates), Administrative Templates (ADMX), Compliance policies (classic, Settings Catalog, discovery scripts, and **Tenant Default Compliance** `secureByDefault`), Windows Update (Rings, Feature, Quality/Expedite, Hotpatch, Drivers), Platform Scripts, Custom Attributes & Linux scripts, Remediations, Applications (intent conflicts, supersedence, `autoInstall` dependencies, and local **Win32 hardware/OS requirement evaluation** -> `RequirementNotMet`), App Configuration (MDM & MAM), App Protection (MAM/WIP), Enrollment configurations (ESP, WHfB, restrictions, device limits, co-management, Apple ADE, Android Enterprise enrollment profiles), Autopilot v1 & **Autopilot Device Preparation (v2)** GUID resolution, **Policy Set** name resolution, Windows 365 Cloud PCs, BIOS configurations, WDAC/App Control, Properties Catalog, and optional **Conditional Access** device-grant evaluation (`-IncludeConditionalAccess`).
- **Faithful Intune targeting & cross-type conflict engine**: Transitive Entra device/user group resolution, same-kind exclusion isolation, Intune assignment filter precedence (`Exclude` > `No filter` > `Include`), priority winners (ESP, restrictions, limits, Autopilot), per-setting Windows SKU/version support checks, Co-Management workload awareness (`ManagedByConfigMgr`), and a **157-entry Legacy Template & Intent ↔ Settings Catalog CSP bridge** separating **Hard conflict** (`conflict` / `CONFLICT`), **Compliance union** (`compliance-union` / `ComplianceUnion`), **Merged additively** Defender AV and attack surface reduction exclusions (`additive-merge` / `AdditiveMerge`), agreeing duplicates (`Duplicate`), and additive Trusted Root/Intermediate certificates — counting only `CONFLICT` toward conflict totals.
- **Enterprise speed & Graph resilience**: Centralized 70-endpoint Graph registry with missing-scope HTTP 403 hints, sovereign cloud support (`Global`, `USGov`, `USGovDoD`, `China`), **split 7-day static definitions cache** + **incremental tenant corpus refresh** + **lazy single-device cold-cache hydration**, multi-device batched prefetch (`POST v1.0/$batch` `getMemberGroups` + parallel `reports/exportJobs`), bounded HTTP 429 `Retry-After` backoff, **AIMD throttle recovery** with ±15% retry jitter, bounded timeouts and circuit breakers on throttled reporting endpoints, ETA progress bars, and Graph telemetry summaries.
- **What-If, drift detection, CI gates & export controls**:
  - **Group What-If simulation** (`-SimulateAddGroup` / `-SimulateRemoveGroup` / `-SimulateGroupTarget`) & User What-If (`-User`) without modifying Entra ID or Intune.
  - **Golden baseline drift** (`-Baseline`) & structured diff JSON (`-ExportDiffJson`) with **CI exit-code gates** (`-FailOnDrift`, `-FailOnConflict`, `-FailOnReportedError` -> exit code `2`).
  - **Bulk targeting**: `-InputFile` (auto-detecting CSV or TXT) and PowerShell pipeline input (`ValueFromPipelineByPropertyName`).
  - **AI Markdown, redaction & auditing**: Offline Markdown **Export for AI** (`-ExportLLM`, `-LLMMode`, `-LLMAnonymize`, `-LLMMaxTokens`), `-RedactSecrets`, `-ExcludeScriptBodies`, automatic device script stdout secret scrubbing, and owner-only JSONL `-AuditLog` with output SHA-256 digests.
- **Interactive HTML workbench (Schema v9)**: Strict CSP (`default-src 'none'`), inert JSON data island, zero inline event handlers or `style=` attributes, Fluent 2 Light/Dark/System themes (with light print styling), sentence-case UI and device-reported statuses, `"iOS/iPadOS"` platform labels, dynamic hiding of empty navigation sections, **triage presets & saved views**, **Tenant hygiene & migration readiness** dashboard (`-All`, named by the tenant alone with **Assigned** status wording), **Export for AI** dialog and standalone **Choose reports** offline viewer, **sovereign Intune & Entra portal deep-links**, **5-step decision waterfall**, **Copy as Markdown** summaries, **client-side drag-and-drop `.json`/`.html` Compare** (**Side by side** and **All scopes** views, plus **Export differences (CSV)**), zero-dependency **inline word/line diff**, rich values (CSP-safe SVG color swatches, 19 Defender ASR GUID names, humanized Graph enums, pure-JS PowerShell/JSON/XML syntax highlighting), and chunked `requestAnimationFrame` rendering.

---

## Prerequisites

- **PowerShell 7.4 or later** on Windows, macOS, or Linux.
- **`Microsoft.Graph.Authentication`** module:
  ```powershell
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  ```
- Save both download files, `IntuneLens.ps1` and `IntuneLens.html`, in the same directory.
- **Read-only operations & smart defaults** (**Delegated** for interactive / `-UseDeviceCode`; **Application** for `-CertificateThumbprint` / `-Identity` / app-only `-AccessToken`):
  - **Intune**: `DeviceManagementConfiguration.Read.All`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementApps.Read.All`, `DeviceManagementScripts.Read.All`, `DeviceManagementServiceConfig.Read.All`, `DeviceManagementRBAC.Read.All`. New delegated sign-ins also request `DeviceManagementConfiguration.ReadWrite.All` for OMA-URI decryption by default. Start with `-RedactSecrets` to skip this request. Changing the option after sign-in does not remove existing permissions.
  - **Entra ID**: `Group.Read.All`, `GroupMember.Read.All`, `Device.Read.All`, `User.Read.All`, `Organization.Read.All` *(an existing session with `Directory.Read.All` also satisfies all five)*
  - **Optional / License-gated**:
    - `CloudPC.Read.All` — Windows 365 Cloud PC records, provisioning policies & user settings *(Intune Lens checks `v1.0/subscribedSkus` first and skips Windows 365 endpoints cleanly when no active Windows 365 license is present)*
    - `Policy.Read.All` — Conditional Access device-grant evaluation via `-IncludeConditionalAccess` or interactive `[O]` Options -> Include Conditional Access *(degrades cleanly if absent)*

---

## Quick Start

### Guided Interactive Menu (No CLI Switches Needed)
```powershell
./IntuneLens.ps1
```
Use the menu to target by serial, device name, Entra group, assignment filter, or whole tenant (`[1]`–`[5]`), run **Compare / Baseline / Group & User What-If** (`[6]`), or toggle **Fast mode, RedactSecrets, ExcludeScriptBodies, Conditional Access, Scope Tag filters, MaxDevices, and OMA-URI reconnection** under `[O] Options & settings`.

### Common CLI Examples

```powershell
# Fast assignment-only evaluation (skips per-device reported check-in calls) and auto-open HTML
./IntuneLens.ps1 -SerialNumber 5CD1234XYZ -Fast -Open

# Multiple devices by name or ID, plus pipeline input
./IntuneLens.ps1 -DeviceName LAPTOP-01,LAPTOP-02 -ExportCsv intunelens.csv -ExportJson intunelens.json
Import-Csv ./targets.csv | ./IntuneLens.ps1 -Fast -ExportHtml fleet.html

# User What-If & Group What-If simulations (Live vs Simulated diff without changing Entra/Intune)
./IntuneLens.ps1 -DeviceName SHARED-PC-01 -User alex.rivera@contoso.com
./IntuneLens.ps1 -SerialNumber 5CD1234XYZ -SimulateAddGroup "Pilot BitLocker" -SimulateRemoveGroup "Legacy Exceptions" -ExportDiffJson whatif.json

# Fleet drift check against a golden baseline with CI exit-code gates & JSONL audit log
./IntuneLens.ps1 -InputFile ./fleet.csv -Baseline ./golden-win11.json -ExportDiffJson ./drift.json -FailOnDrift -FailOnConflict -AuditLog ./intunelens-audit.jsonl

# Whole-tenant inventory with tenant hygiene analytics (named by tenant, optionally scoped or workload-filtered)
./IntuneLens.ps1 -All -IncludeConditionalAccess
./IntuneLens.ps1 -All -ScopeGroup "Finance Devices" -ScopeTag "EMEA-Workstations" -ExcludeWorkloads Apps,Updates

# Redact OMA-URI secrets and exclude script bodies. Identifiers remain visible.
./IntuneLens.ps1 -Group "Sales Laptops" -RedactSecrets -ExcludeScriptBodies -ExportHtml ./redacted.html
./IntuneLens.ps1 -FromJson ./snapshot.json -RedactSecrets -ExcludeScriptBodies -ExportHtml ./redacted.html

# Offline side-by-side comparison of two saved snapshots with CI drift gate
./IntuneLens.ps1 -Compare ./before.json,./after.json -ExportHtml ./diff.html -ExportDiffJson ./diff.json -FailOnDrift

# Unattended automation (app-only certificate, sovereign cloud)
./IntuneLens.ps1 -All -Environment USGov -TenantId contoso.onmicrosoft.us -ClientId <app-id> -CertificateThumbprint <thumbprint> -RedactSecrets -ExportJson ./nightly.json -NoHtml
```

---

## AI export options

![Intune Lens showing the Export for AI button at the top right, the Markdown preview for a sample device, and the copy and download buttons](assets/export-for-ai.png)

- **Only seeing part of the report?** Table views default to **Current filtered view**. This includes all matching rows across pages. Settings include parent policy context. Policies and app configurations include their settings. Select the current device or **All scopes** to export beyond the filtered table.
- **Comparing two reports?** Load both files with **Choose reports**. Select **Export for AI** and set **Mode** to **Changes**. Check **Before** and **After**. These selections are independent of the Compare table filters. Changes needs at least two loaded scopes.
- **Seeing “Part 1 of 3”?** Select each part in order and use **Copy part** or **Download part** for each. You can also set **Split near** to **One file** if your AI tool can accept the full export. The preview shows the byte count and estimated tokens for the selected part. Browser downloads use your browser's normal file permissions.

| Mode | Included |
|---|---|
| Full | Policy settings and shadow rows, targeting, applicability, device reports, conflicts, apps and relationships, compliance defaults and Conditional Access when available |
| Troubleshooting | Policies with errors, conflicts or uncertain applicability, failed or mismatched apps, their available dependencies and adverse Conditional Access results |
| Security | Workloads and keywords such as compliance, Defender, BitLocker and firewall. Includes the settings of each matching policy. This is a selection aid and can miss custom configurations. |
| Changes | Added, removed and changed Markdown records. Compares the fields included in this export and ignores line order. Withheld values, raw script changes and other omitted fields are outside this comparison. Use `-ExportDiffJson` for the standard Intune Lens comparison. |

### PowerShell examples

For an offline conversion, open PowerShell 7.4 or later in the folder containing `IntuneLens.ps1`. Copy your saved report into that folder and replace `report.html` in the first command with its filename. The command writes `review.md` in the same folder. Use quotes around paths with spaces.

```powershell
# Convert an existing HTML or JSON report offline. Both use -FromJson.
./IntuneLens.ps1 -FromJson ./report.html -ExportLLM ./review.md -LLMAnonymize -NoHtml

# Compare matching scopes across two snapshots offline
./IntuneLens.ps1 -Compare ./before.json,./after.html -ExportLLM ./changes.md -LLMMode Changes -LLMAnonymize -NoHtml

# Collect a fresh tenant inventory and export a focused review
./IntuneLens.ps1 -All -RedactSecrets -ExcludeScriptBodies -ExportLLM ./security.md -LLMMode Security -LLMAnonymize -LLMMaxTokens 16000 -NoHtml
```

With multiple scopes, matching records appear once. D identifies a scope, P a policy, A an app, C a conflict and G a group. References are local to the export. Group names appear in each part that uses them. In Changes mode PowerShell uses the first scope as the baseline for each later scope. `-Compare` pairs the first scope of the baseline file against the matching scope in the second file (tenant-to-tenant, or matching `IntuneDeviceId`, `SerialNumber`, or `DeviceName`), falling back to the first scope of each file when distinct. For a multi-scope file use `-FromJson` or select a pair in the viewer.

The split target defaults to 32,000 estimated tokens at roughly four characters per token. Long records stay intact and may exceed the target. PowerShell writes the first part to the requested filename and adds `.part002.md`, `.part003.md` and so on. It chooses a free suffix for existing additional filenames. Check the printed filenames or audit log for the current run. Set `-LLMMaxTokens 0` for a single file.

**Review before sharing.** The Markdown omits known script bodies, app commands, OMA-URI values, unverified setting conflict copies, portal links and raw diagnostic data. Identity masking defaults on in the browser and is opt-in with `-LLMAnonymize` in PowerShell. It replaces known identifiers, email addresses and GUIDs, which can include meaningful setting IDs. Short names, group names, custom values and other free text may still identify your organization or contain sensitive data. Review the actual text before pasting it into an approved tool. Masking applies only to Markdown. The source and other exports retain their own settings. Keep the original snapshot for verification.

## CLI Parameter Reference

### Target & Mode Parameters

| Parameter | Description |
| --- | --- |
| `-SerialNumber <string[]>` | Target one or more Intune devices by serial number (positional default; accepts pipeline input by property name). |
| `-DeviceName <string[]>` | Target one or more Intune devices by device name (accepts pipeline input by property name). |
| `-DeviceId <string[]>` | Target one or more devices by Intune Managed Device ID or Entra Device ID (alias `IntuneDeviceId`; accepts pipeline input). |
| `-Group <string>` | Evaluate transitive managed device members of an Entra ID group (display name or object ID). |
| `-AssignmentFilter <string>` | Evaluate managed devices matching an Intune assignment filter (name or ID). |
| `-InputFile <string>` | Bulk-target devices from a CSV (`DeviceId`, `IntuneDeviceId`, `EntraDeviceId`, `SerialNumber`, or `DeviceName`) or line-delimited TXT file (auto-detects GUIDs vs serials/names; skips blanks & `#` comments). |
| `-All` | Whole-tenant inventory of all policies, apps, settings, default compliance, and tenant hygiene & migration readiness analytics (named by the tenant alone, using `Assigned` status wording). |
| `-ScopeGroup <string>` | With `-All`: narrow inventory to items reaching/excluding an Entra group (directly, via parent, or All devices/users). |
| `-ScopeFilter <string>` | With `-All`: narrow inventory to items referencing a specific assignment filter. |
| `-ScopeTag <string>` | Filter policies, apps, `ConfigPolicies`, `ReportedOnly` entries, and decrypted secret warnings to an Intune RBAC scope tag (name or ID). |
| `-FromJson <string[]>` | Offline mode: load one or more saved Schema v7/v8/v9 JSON snapshots or Intune Lens HTML reports and re-render HTML/CSV/JSON without Graph access (single-snapshot runs preserve original timestamps; combinable with `-RedactSecrets` and `-ExcludeScriptBodies`). |
| `-Compare <string[]>` | Offline mode: compare two saved JSON or Intune Lens HTML snapshots side-by-side (`diffDefault = true`), print a CLI diff summary, and feed `-ExportDiffJson` / `-FailOnDrift`. |

### What-If Simulation & Workload Scope Parameters

| Parameter | Description |
| --- | --- |
| `-User <string>` | Override the device primary user (UPN or Entra Object ID) to simulate user-targeted policies and app states without mixing in the original user's MAM check-ins. |
| `-SimulateAddGroup <string[]>` | Temporarily add one or more Entra group names/IDs during evaluation for side-by-side `(Live)` vs `(Simulated)` What-If comparison. |
| `-SimulateRemoveGroup <string[]>` | Temporarily remove one or more Entra group names/IDs during evaluation for side-by-side `(Live)` vs `(Simulated)` What-If comparison. |
| `-SimulateGroupTarget <string>` | Whether `-SimulateAddGroup` / `-SimulateRemoveGroup` modify `Device` (default) or `User` group membership. |
| `-Fast` | Skip per-device reported status, script runs, `exportJobs`, certificates, failing-setting drilldowns, and reported app states for fast assignment-only evaluation (alias `-SkipReported`). |
| `-ExcludeWorkloads <string[]>` | Skip selected corpus workload families: `Apps`, `Scripts`, `Updates`, `TenantItems`, `AppProtection`, `AppConfig`, `Compliance`, `Enrollment`. |
| `-ExcludeScriptBodies` | Replace script bodies with metadata before exporting or comparing live results and saved snapshots. When text is available, metadata includes line and byte counts and a SHA-256 prefix. |
| `-IncludeConditionalAccess` | Fetch Entra Conditional Access policies (`Policy.Read.All`; degrades cleanly if absent) and evaluate device/app grant controls (`compliantDevice`, `domainJoinedDevice`, `approvedApplication`, `compliantApplication`). |
| `-IncludeCloudPc` | Opt-in switch to request `CloudPC.Read.All` during Graph sign-in so Windows 365 Cloud PC provisioning policies, user settings, and Cloud PC records can be read on tenants with Windows 365 licenses and Cloud PC / Intune RBAC read rights (degrades cleanly as a capture gap if absent or unlicensed). |

### Drift, Export, Security & CI Gate Parameters

| Parameter | Description |
| --- | --- |
| `-Baseline <string>` | Path to a golden baseline JSON snapshot. Compares every resolved device against the baseline, prepends baseline as scope 0 for **Side by side** and **All scopes** Compare views, populates `driftSummary`, and feeds `-ExportDiffJson` / `-FailOnDrift`. |
| `-ExportHtml <string>` | Output path for the interactive Schema v9 HTML report (defaults to `.\Intune Lens Exports\<scope>-<timestamp>\IntuneLens-<tenant>-<scope>-<timestamp>.html`, alongside automatic `.csv` and `.json` exports when no explicit export paths are passed). |
| `-ExportCsv <string>` | Optional flat CSV export path (one row per device × setting/app, including `ManagedByConfigMgr` rows and headers on empty results). |
| `-ExportJson <string>` | Optional Schema v9 JSON snapshot export (`portalBase`, `telemetry`, `hygiene`, `driftSummary`, `simulation`, `omaSecretKeys`, `exportNames`; reusable with `-FromJson` / `-Compare` / `-Baseline`). |
| `-ExportDiffJson <string>` | Optional machine-readable structured diff JSON emitted by `-Compare`, `-Baseline`, or Group What-If simulation. |
| `-ExportLLM <file.md>` | Write compact Markdown using the same private file writer and audit logging as other PowerShell exports. |
| `-LLMMode <mode>` | Full (default), Troubleshooting, Security or Changes. |
| `-LLMAnonymize` | Mask known identifiers in Markdown. Review the result before sharing. |
| `-LLMMaxTokens <int>` | Approximate split target per part, 32,000 by default. Zero disables splitting. |
| `-NoHtml` | Suppress default HTML generation. |
| `-Open` | Automatically open the generated HTML report in the default browser. |
| `-PassThru` | Emit the resolved per-device result objects to the PowerShell pipeline. |
| `-RedactSecrets` | Skip decrypting encrypted Custom OMA-URI values on live runs (without poisoning the corpus cache), or scrub decrypted OMA-URI secrets, script literals, and app command lines offline in `-FromJson` / `-Compare`. |
| `-AllowOmaReadWriteScope` | Compatibility switch (alias `-DecryptOmaSecrets`). Delegated runs already request this scope by default. `-RedactSecrets` takes precedence even if both switches are passed. |
| `-AuditLog <string>` | Append one owner-only (`0600`/NTFS ACL) JSONL record per run with timestamp, operator, tenant, mode, target count, redaction status, decrypted secret count, exit code, and SHA-256 hashes of all written output files. |
| `-FailOnDrift` | CI gate: exit with code `2` when drift is detected in `-Compare`, `-Baseline`, or Group What-If mode. |
| `-FailOnConflict` | CI gate: exit with code `2` when any resolved target device has one or more hard CSP setting conflicts (`CONFLICT` / `conflict`; excludes `app` intent conflicts and informational `compliance-union`, `additive-merge`, and `Duplicate`). |
| `-FailOnReportedError` | CI gate: exit with code `2` when any resolved target device has policy or app reported errors or mismatches. |

### Performance & Caching Parameters

| Parameter | Description |
| --- | --- |
| `-MaxDevices <int>` | Safety cap for `-Group`, `-AssignmentFilter`, and `-InputFile` runs (default `25`; `0` = unlimited). |
| `-CacheMinutes <int>` | On-disk tenant policy corpus cache TTL in minutes (default `60`; `0` disables caching). Static catalog definitions are cached separately for 7 days. |
| `-Refresh` | Force corpus refresh from Microsoft Graph (uses incremental signature comparison to skip unchanged policies). |
| `-ThrottleLimit <int>` | Concurrent Graph `/$batch` requests (`1`–`8`, default `4`; auto-halves on 429/503 and recovers via AIMD after 5 clean rounds). |

### Authentication Parameters

| Parameter | Description |
| --- | --- |
| `-TenantId <string>` | Entra tenant GUID or domain name. |
| `-ClientId <string>` | Custom Entra app registration client ID (defaults to the Microsoft Graph PowerShell SDK app). |
| `-CertificateThumbprint <string>` | App-only certificate authentication for unattended runs (requires `-ClientId` and `-TenantId`). |
| `-AccessToken <string\|SecureString>` | Non-empty pre-acquired Graph access token for CI/CD or custom auth flows (honors `-Environment`). |
| `-Identity` | Sign in using Azure Managed Identity. |
| `-Environment <string>` | Graph cloud environment: `Global` (default), `USGov`, `USGovDoD`, or `China` (also sets sovereign `portalBase` deep-links). |
| `-UseDeviceCode` | Interactive device-code sign-in (ideal over SSH or in headless containers). |

---

## Security & Secret Handling

- **Identifiers remain visible.** Reports can include tenant details, usernames, device names, serial numbers, group names and IDs even with `-RedactSecrets` and `-ExcludeScriptBodies`. Review the entire file before sharing it.
- **Read-only**: Intune Lens performs only `GET` and read-only report `POST` calls; it never modifies tenant state.
- **Encrypted Custom OMA-URI values** are stored as references in the policy cache. If a report contains decrypted settings, the console and HTML warn you. Expand **Review affected settings** to inspect a setting. Regenerate with `-RedactSecrets` before sharing.
- **Offline script exclusion** applies to `-FromJson`, `-Compare` and `-Baseline`, including pipeline results and diff JSON. Offline hashes describe the saved text, which may have been truncated or scrubbed. If a Win32 detection or requirement list contains script text, the entire list is replaced because the saved format has no reliable separator between scripts and adjacent rules.
- **Older reports** may say script bodies were excluded while still containing code. Re-export from the original JSON with `-RedactSecrets -ExcludeScriptBodies`. Check the new file before sharing. Importing a file in the HTML viewer only updates the comparison and its indicators.
- **Script body, command-line & device stdout scrubbing**: `Protect-LensScriptBody` and `Protect-LensCommandLine` scrub hardcoded credentials, PEM keys, Bearer tokens, and nested `ConvertTo-SecureString` literals across platform scripts, remediations, Win32 rules, AND device-reported script stdout (`preRemediationDetectionScriptOutput`, `resultMessage`, `errorDescription`) while keeping `$var` references intact.
- **Private permissions & report hardening**: Cache files, temp downloads, audit logs, and HTML/CSV/JSON exports are created with owner-only permissions (`0600` on macOS/Linux; protected NTFS ACL restricted to current user / `SYSTEM` / `Administrators` on Windows). Generated HTML enforces strict CSP (`default-src 'none'`), zero inline event handlers or `style=` attributes, trusted HTTPS portal URL validation, and CSV formula neutralization.

---

## Testing

Run the deterministic offline test suite in PowerShell 7.4 or later (no Microsoft Graph sign-in or external modules required):

```powershell
pwsh -NoProfile -File ./tests/IntuneLens.Tests.ps1
pwsh -NoProfile -File ./tests/MarkdownExport.ps1
pwsh -NoProfile -File ./tests/ScriptExclusion.ps1
```
