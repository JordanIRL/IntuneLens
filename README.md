# Intune Lens

> [!WARNING]
> **Alpha software.** Intune Lens is in early alpha (`0.1.0-alpha`). It has not been fully tested and is likely to contain bugs, incomplete coverage, and inaccurate results. It is provided as-is, without warranty of any kind (see [LICENSE](LICENSE)). Verify important findings in the Microsoft Intune admin center before acting on them, and expect behaviour, parameters, and output formats to change between releases. Bug reports and feedback are welcome via GitHub Issues.

**Intune Lens** is a read-only PowerShell 7.4+ engine and self-contained interactive HTML workbench (Schema v9) that computes the **resultant settings** for Microsoft Intune-managed devices and tenant inventories: every policy, setting, and app that applies, why it applies, and where it conflicts.

It answers: *"What are ALL the policies, settings, conflicts, scripts, remediations, updates, compliance rules, Conditional Access controls, and apps that apply to this device — why do they apply, what drifted from baseline, and what did the device actually report?"*

---

## Key Capabilities

- **Full Intune & Entra workload coverage**: Settings Catalog (with deep expansion of **Reusable Policy Settings**), Endpoint Security & Security Baselines (modern & legacy intents), classic Device Configuration templates (including Custom OMA-URI & linked certificates), Administrative Templates (ADMX), Compliance policies (classic, Settings Catalog, discovery scripts, and **Tenant Default Compliance** `secureByDefault`), Windows Update (Rings, Feature, Quality/Expedite, Hotpatch, Drivers), Platform Scripts, Custom Attributes & Linux scripts, Remediations, Applications (intent conflicts, supersedence, `autoInstall` dependencies, and local **Win32 hardware/OS requirement evaluation** -> `RequirementNotMet`), App Configuration (MDM & MAM), App Protection (MAM/WIP), Enrollment configurations (ESP, WHfB, restrictions, device limits, co-management, Apple ADE, Android Enterprise enrollment profiles), Autopilot v1 & **Autopilot Device Preparation (v2)** GUID resolution, **Policy Set** name resolution, Windows 365 Cloud PCs, BIOS configurations, WDAC/App Control, Properties Catalog, and optional **Conditional Access** device-grant evaluation (`-IncludeConditionalAccess`).
- **Faithful Intune targeting & cross-type conflict engine**: Transitive Entra device/user group resolution, same-kind exclusion isolation, Intune assignment filter precedence (`Exclude` > `No filter` > `Include`), priority winners (ESP, restrictions, limits, Autopilot), per-setting Windows SKU/version support checks, Co-Management workload awareness (`ManagedByConfigMgr`), and a **157-entry Legacy Template & Intent ↔ Settings Catalog CSP bridge** separating hard CSP conflicts (`conflict`), Compliance union (`compliance-union`), additive Defender AV/ASR exclusions (`additive-merge`), and additive Trusted Root/Intermediate certificates.
- **Enterprise Speed & Graph Resilience**: Centralized 70-endpoint Graph registry with missing-scope HTTP 403 hints, sovereign cloud support (`Global`, `USGov`, `USGovDoD`, `China`), **split 7-day static definitions cache** + **incremental tenant corpus refresh** + **lazy single-device cold-cache hydration**, multi-device batched prefetch (`POST v1.0/$batch` `getMemberGroups` + parallel `reports/exportJobs`), **AIMD throttle recovery** with ±15% retry jitter, ETA progress bars, and Graph telemetry summaries.
- **What-If, Drift Detection, CI Gates & Safe Sharing**:
  - **Group What-If Simulation** (`-SimulateAddGroup` / `-SimulateRemoveGroup` / `-SimulateGroupTarget`) & User What-If (`-User`) without modifying Entra ID or Intune.
  - **Golden Baseline Drift** (`-Baseline`) & structured diff JSON (`-ExportDiffJson`) with **CI exit-code gates** (`-FailOnDrift`, `-FailOnConflict`, `-FailOnReportedError` -> exit code `2`).
  - **Bulk targeting**: `-InputFile` (auto-detecting CSV or TXT) and PowerShell pipeline input (`ValueFromPipelineByPropertyName`).
  - **Safe external sharing & auditing**: Deterministic per-run salted SHA-256 `-Anonymize` (live & offline), `-RedactSecrets`, `-ExcludeScriptBodies`, automatic device script stdout secret scrubbing, and owner-only JSONL `-AuditLog` with output SHA-256 digests.
- **Interactive HTML Workbench (Schema v9)**: Strict CSP (`default-src 'none'`), inert JSON data island, zero inline event handlers or `style=` attributes, Fluent 2 Light/Dark/System themes, **One-Click Triage Presets & Saved Views**, **Tenant Hygiene & Migration Readiness** dashboard (`-All`), **sovereign Intune & Entra portal deep-links**, **5-step visual Decision Waterfall**, **Copy Markdown** ticket summaries, **client-side drag-and-drop `.json`/`.html` Compare**, **Fleet Drift & Outlier Matrix** heatmap, zero-dep **inline word/line diff**, rich values (CSP-safe SVG color swatches, 19 Defender ASR GUID names, humanized Graph enums, pure-JS PowerShell/JSON/XML syntax highlighting), **Command Palette (`Ctrl+K` / `Cmd+K`)**, **Investigation Pinboard**, **Executive Summary Print Mode**, and chunked `requestAnimationFrame` enterprise rendering.

---

## Prerequisites

- **PowerShell 7.4 or later** on Windows, macOS, or Linux.
- **`Microsoft.Graph.Authentication`** module:
  ```powershell
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  ```
- Save both download files, `Get-IntuneResultantSettings.ps1` and `report-template.html`, in the same directory.
- **Read-only operations & smart defaults** (**Delegated** for interactive / `-UseDeviceCode`; **Application** for `-CertificateThumbprint` / `-Identity` / app-only `-AccessToken`):
  - **Intune**: `DeviceManagementConfiguration.Read.All`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementApps.Read.All`, `DeviceManagementScripts.Read.All`, `DeviceManagementServiceConfig.Read.All`, `DeviceManagementRBAC.Read.All` *(delegated interactive runs also request `DeviceManagementConfiguration.ReadWrite.All` by default so encrypted Custom OMA-URI values decrypt out of the box without needing CLI switches; pass `-RedactSecrets` or toggle Redact in the interactive `[O]` Options menu to keep tokens strictly on `Read.All`)*
  - **Entra ID**: `Group.Read.All`, `GroupMember.Read.All`, `Device.Read.All`, `User.Read.All`, `Organization.Read.All` *(an existing session with `Directory.Read.All` also satisfies all five)*
  - **Optional / License-gated**:
    - `CloudPC.Read.All` — Windows 365 Cloud PC records, provisioning policies & user settings *(Intune Lens checks `v1.0/subscribedSkus` first and skips Windows 365 endpoints cleanly when no active Windows 365 license is present)*
    - `Policy.Read.All` — Conditional Access device-grant evaluation via `-IncludeConditionalAccess` or interactive `[O]` Options -> Include Conditional Access *(degrades cleanly if absent)*

---

## Quick Start

### Guided Interactive Menu (No CLI Switches Needed)
```powershell
./Get-IntuneResultantSettings.ps1
```
Everything is available interactively: target by serial, device name, Entra group, assignment filter, or tenant-wide inventory (`[1]`–`[5]`), run **Compare / Baseline / Group & User What-If** (`[6]`), or toggle **Fast mode, RedactSecrets, Anonymize, ExcludeScriptBodies, Conditional Access, Scope Tag filters, MaxDevices, and OMA-URI reconnection** under `[O] Options & settings`.

### Common CLI Examples

```powershell
# Fast assignment-only evaluation (skips per-device reported check-in calls) and auto-open HTML
./Get-IntuneResultantSettings.ps1 -SerialNumber 5CD1234XYZ -Fast -Open

# Multiple devices by name or ID, plus pipeline input
./Get-IntuneResultantSettings.ps1 -DeviceName LAPTOP-01,LAPTOP-02 -ExportCsv intunelens.csv -ExportJson intunelens.json
Import-Csv ./targets.csv | ./Get-IntuneResultantSettings.ps1 -Fast -ExportHtml fleet.html

# User What-If & Group What-If simulations (Live vs Simulated diff without changing Entra/Intune)
./Get-IntuneResultantSettings.ps1 -DeviceName SHARED-PC-01 -User alex.rivera@contoso.com
./Get-IntuneResultantSettings.ps1 -SerialNumber 5CD1234XYZ -SimulateAddGroup "Pilot BitLocker" -SimulateRemoveGroup "Legacy Exceptions" -ExportDiffJson whatif.json

# Fleet drift check against a golden baseline with CI exit-code gates & JSONL audit log
./Get-IntuneResultantSettings.ps1 -InputFile ./fleet.csv -Baseline ./golden-win11.json -ExportDiffJson ./drift.json -FailOnDrift -FailOnConflict -AuditLog ./intunelens-audit.jsonl

# Tenant-wide inventory with Tenant Hygiene analytics (optionally scoped or workload-filtered)
./Get-IntuneResultantSettings.ps1 -All -IncludeConditionalAccess
./Get-IntuneResultantSettings.ps1 -All -ScopeGroup "Finance Devices" -ScopeTag "EMEA-Workstations" -ExcludeWorkloads Apps,Updates

# Shareable anonymized & redacted report (live or offline)
./Get-IntuneResultantSettings.ps1 -Group "Sales Laptops" -RedactSecrets -ExcludeScriptBodies -Anonymize -ExportHtml ./shareable.html
./Get-IntuneResultantSettings.ps1 -FromJson ./snapshot.json -RedactSecrets -Anonymize -ExportHtml ./shareable.html

# Offline side-by-side comparison of two saved snapshots with CI drift gate
./Get-IntuneResultantSettings.ps1 -Compare ./before.json,./after.json -ExportHtml ./diff.html -ExportDiffJson ./diff.json -FailOnDrift

# Unattended automation (app-only certificate, sovereign cloud)
./Get-IntuneResultantSettings.ps1 -All -Environment USGov -TenantId contoso.onmicrosoft.us -ClientId <app-id> -CertificateThumbprint <thumbprint> -RedactSecrets -ExportJson ./nightly.json -NoHtml
```

---

## CLI Parameter Reference (47 Parameters)

### Target & Mode Parameters

| Parameter | Description |
| --- | --- |
| `-SerialNumber <string[]>` | Target one or more Intune devices by serial number (positional default; accepts pipeline input by property name). |
| `-DeviceName <string[]>` | Target one or more Intune devices by device name (accepts pipeline input by property name). |
| `-DeviceId <string[]>` | Target one or more devices by Intune Managed Device ID or Entra Device ID (alias `IntuneDeviceId`; accepts pipeline input). |
| `-Group <string>` | Evaluate transitive managed device members of an Entra ID group (display name or object ID). |
| `-AssignmentFilter <string>` | Evaluate managed devices matching an Intune assignment filter (name or ID). |
| `-InputFile <string>` | Bulk-target devices from a CSV (`DeviceId`, `IntuneDeviceId`, `EntraDeviceId`, `SerialNumber`, or `DeviceName`) or line-delimited TXT file (auto-detects GUIDs vs serials/names; skips blanks & `#` comments). |
| `-All` | Tenant-wide inventory of all policies, apps, settings, default compliance, and **Tenant Hygiene & Migration Readiness** analytics. |
| `-ScopeGroup <string>` | With `-All`: narrow inventory to items reaching/excluding an Entra group (directly, via parent, or All devices/users). |
| `-ScopeFilter <string>` | With `-All`: narrow inventory to items referencing a specific assignment filter. |
| `-ScopeTag <string>` | Filter policies, apps, `ConfigPolicies`, `ReportedOnly` entries, and decrypted secret warnings to an Intune RBAC scope tag (name or ID). |
| `-FromJson <string[]>` | Offline mode: load one or more saved Schema v7/v8/v9 JSON snapshots and re-render HTML/CSV/JSON without Graph access (single-snapshot runs preserve original timestamps; combinable with `-RedactSecrets` and `-Anonymize`). |
| `-Compare <string[]>` | Offline mode: compare two saved JSON snapshots side-by-side (`diffDefault = true`), print a CLI diff summary, and feed `-ExportDiffJson` / `-FailOnDrift`. |

### What-If Simulation & Workload Scope Parameters

| Parameter | Description |
| --- | --- |
| `-User <string>` | Override the device primary user (UPN or Entra Object ID) to simulate user-targeted policies and app states without mixing in the original user's MAM check-ins. |
| `-SimulateAddGroup <string[]>` | Temporarily add one or more Entra group names/IDs during evaluation for side-by-side `(Live)` vs `(Simulated)` What-If comparison. |
| `-SimulateRemoveGroup <string[]>` | Temporarily remove one or more Entra group names/IDs during evaluation for side-by-side `(Live)` vs `(Simulated)` What-If comparison. |
| `-SimulateGroupTarget <string>` | Whether `-SimulateAddGroup` / `-SimulateRemoveGroup` modify `Device` (default) or `User` group membership. |
| `-Fast` | Skip per-device reported status, script runs, `exportJobs`, certificates, failing-setting drilldowns, and reported app states for fast assignment-only evaluation (alias `-SkipReported`). |
| `-ExcludeWorkloads <string[]>` | Skip selected corpus workload families: `Apps`, `Scripts`, `Updates`, `TenantItems`, `AppProtection`, `AppConfig`, `Compliance`, `Enrollment`. |
| `-ExcludeScriptBodies` | Omit decoded script bodies from outputs and emit a deterministic diffable metadata stub (filename, line/byte counts, SHA-256 prefix) instead. |
| `-IncludeConditionalAccess` | Fetch Entra Conditional Access policies (`Policy.Read.All`; degrades cleanly if absent) and evaluate device/app grant controls (`compliantDevice`, `domainJoinedDevice`, `approvedApplication`, `compliantApplication`). |
| `-IncludeCloudPc` | Opt-in switch to request `CloudPC.Read.All` during Graph sign-in so Windows 365 Cloud PC provisioning policies, user settings, and Cloud PC records can be read on tenants with Windows 365 licenses and Cloud PC / Intune RBAC read rights (degrades cleanly as a capture gap if absent or unlicensed). |

### Drift, Export, Security & CI Gate Parameters

| Parameter | Description |
| --- | --- |
| `-Baseline <string>` | Path to a golden baseline JSON snapshot. Compares every resolved device against the baseline, prepends baseline as scope 0 for Compare / Fleet Matrix, populates `driftSummary`, and feeds `-ExportDiffJson` / `-FailOnDrift`. |
| `-ExportHtml <string>` | Output path for the interactive Schema v9 HTML report (default `.\IntuneLens-<tenant>-<scope>-<timestamp>.html`). |
| `-ExportCsv <string>` | Optional flat CSV export path (one row per device × setting/app, including `ManagedByConfigMgr` rows and headers on empty results). |
| `-ExportJson <string>` | Optional Schema v9 JSON snapshot export (`portalBase`, `telemetry`, `hygiene`, `driftSummary`, `simulation`, `omaSecretKeys`, `exportNames`; reusable with `-FromJson` / `-Compare` / `-Baseline`). |
| `-ExportDiffJson <string>` | Optional machine-readable structured diff JSON emitted by `-Compare`, `-Baseline`, or Group What-If simulation. |
| `-NoHtml` | Suppress default HTML generation. |
| `-Open` | Automatically open the generated HTML report in the default browser. |
| `-PassThru` | Emit the resolved per-device result objects to the PowerShell pipeline. |
| `-RedactSecrets` | Skip decrypting encrypted Custom OMA-URI values on live runs (without poisoning the corpus cache), or scrub decrypted OMA-URI secrets, script literals, and app command lines offline in `-FromJson` / `-Compare`. |
| `-AllowOmaReadWriteScope` | Opt-in switch (alias `-DecryptOmaSecrets`, or press `[O]` in the interactive menu) that adds `DeviceManagementConfiguration.ReadWrite.All` during `Connect-MgGraph` (and requires it when reusing an existing session) so Intune's `getOmaSettingPlainTextValue` endpoint can decrypt encrypted Custom OMA-URI settings when `Read.All` returns HTTP 403. Intune Lens never performs write operations; omit this flag (or pass `-RedactSecrets`) to keep tokens strictly read-only. |
| `-Anonymize` | Deterministically pseudonymize tenant ID/name/domain, operator, device names (`Device-01`), serials (`SN-0001`), GUIDs, UPNs (`user-01@example.invalid`), and groups (`Group-001`) using per-run salted SHA-256 while preserving all cross-links and public Microsoft ASR GUIDs (works live & offline). |
| `-AuditLog <string>` | Append one owner-only (`0600`/NTFS ACL) JSONL record per run with timestamp, operator, tenant, mode, target count, redaction/anonymization flags, decrypted secret count, exit code, and SHA-256 hashes of all written output files. |
| `-FailOnDrift` | CI gate: exit with code `2` when drift is detected in `-Compare`, `-Baseline`, or Group What-If mode. |
| `-FailOnConflict` | CI gate: exit with code `2` when any resolved target device has one or more hard CSP conflicts (excludes `compliance-union` and `additive-merge`). |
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

- **Read-only**: Intune Lens performs only `GET` and read-only report `POST` calls; it never modifies tenant state.
- **Encrypted Custom OMA-URI values**: Decrypted values are never written to the on-disk corpus cache (`omaSecrets` references are cached instead so `-RedactSecrets` never poisons subsequent unredacted runs). Delegated runs include `DeviceManagementConfiguration.ReadWrite.All` by default so `getOmaSettingPlainTextValue` decrypts without extra CLI flags; pass `-RedactSecrets` (or toggle Redact under interactive `[O] Options`) to skip decryption and stay strictly on `Read.All`. Any decrypted values surface a console warning and a clickable `#securityBanner` in the HTML report.
- **Script body, command-line & device stdout scrubbing**: `Protect-LensScriptBody` and `Protect-LensCommandLine` scrub hardcoded credentials, PEM keys, Bearer tokens, and nested `ConvertTo-SecureString` literals across platform scripts, remediations, Win32 rules, AND device-reported script stdout (`preRemediationDetectionScriptOutput`, `resultMessage`, `errorDescription`) while keeping `$var` references intact.
- **Private permissions & report hardening**: Cache files, temp downloads, audit logs, and HTML/CSV/JSON exports are created with owner-only permissions (`0600` on macOS/Linux; protected NTFS ACL restricted to current user / `SYSTEM` / `Administrators` on Windows). Generated HTML enforces strict CSP (`default-src 'none'`), zero inline event handlers or `style=` attributes, trusted HTTPS portal URL validation, and CSV formula neutralization.
