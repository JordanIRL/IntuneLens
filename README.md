<h1 align="center">
  <img src="assets/logo.svg" width="80" height="80" alt=""><br>
  Intune Lens
</h1>

<p align="center">
  See which Microsoft Intune policies and apps apply to a device and why.
</p>

<p align="center">
  <a href="https://github.com/JordanIRL/IntuneLens/archive/refs/heads/main.zip"><strong>Download ZIP</strong></a> ·
  <a href="docs/reference.md#graph-permissions">Graph permissions</a> ·
  <a href="docs/reference.md#command-line-reference">CLI reference</a> ·
  <a href="#export-for-ai">Export for AI</a>
</p>

Intune Lens reads Microsoft Graph without modifying your tenant. Use the offline HTML report to compare assignments with device check-ins, trace conflicts and review simulated group changes.

> [!IMPORTANT]
> **Alpha release.** Verify important findings in the Intune admin center before acting on them.

## Quick start

**Requires PowerShell 7.4+** on Windows, macOS or Linux. Extract the ZIP and run these commands in the folder containing `IntuneLens.ps1` and `IntuneLens.html`.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./IntuneLens.ps1 -RedactSecrets -ExcludeScriptBodies
```

Sign in, choose **2** (Devices by name) and enter a device name. Open the HTML report under `Intune Lens Exports` beside the script. You’ll also find CSV and JSON copies there.

This example omits script bodies and skips OMA-URI decryption. Without `-RedactSecrets`, new delegated sign-ins request [`DeviceManagementConfiguration.ReadWrite.All`](docs/reference.md#graph-permissions) for decryption. Reports can still include [identifying details](docs/reference.md#data-handling).

## Read a device report

| Question | Where to look |
| --- | --- |
| Which policies configure BitLocker? | Search **All settings** for `BitLocker` and check **Policy** and **Value**. |
| Why does a policy apply? | Open it in **All policies** and follow **How this was decided**. |
| Did the device receive it? | Compare **Status** with **Device reported** in **All policies**. Assignment alone doesn’t confirm delivery. |
| Which values disagree? | Open **Conflicts** to compare values by policy. |
| What changed? | Load a second snapshot in **Compare** and select **Side by side**. |

**PowerShell examples** · [Device query](docs/reference.md#check-a-device) · [Group simulation](docs/reference.md#simulate-an-assignment) · [Tenant inventory](docs/reference.md#inventory-a-tenant) · [Drift checks](docs/reference.md#check-for-drift-in-ci)

## Export for AI

1. Open your saved HTML report. For older reports or JSON snapshots, open `IntuneLens.html` and select **Choose reports**.
2. On **Overview**, select **Export for AI**. To focus on BitLocker, filter **All settings** first and export the **Current filtered view**.
3. Leave identity masking on, check the preview for sensitive names and values, then select **Copy for AI** or **Download Markdown**.

The conversion runs locally, without PowerShell or a Graph sign-in.

[See the export dialog, modes and split files](docs/reference.md#ai-export-options) · [Report an issue](https://github.com/JordanIRL/IntuneLens/issues) · [License](LICENSE)
