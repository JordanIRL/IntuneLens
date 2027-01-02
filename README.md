<h1 align="center"><img src="assets/banner.svg" width="100%" alt="Intune Lens"></h1>

<p align="center">
  <strong>See which Microsoft Intune policies and apps apply to a device, and why.</strong><br>
  Compare assignments with device check-ins and trace conflicting settings back to each policy.
</p>

<p align="center">
  <a href="https://github.com/JordanIRL/IntuneLens/archive/refs/heads/main.zip"><strong>Download ZIP</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="docs/reference.md#graph-permissions">Graph permissions</a> &nbsp;·&nbsp;
  <a href="docs/reference.md#command-line-reference">CLI reference</a> &nbsp;·&nbsp;
  <a href="#export-for-ai">Export for AI</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/overview-dark.png">
  <img src="assets/overview-light.png" width="100%" alt="Intune Lens overview for sample device LAPTOP-01. Of 28 policies, 21 apply. The device is compliant and has one setting conflict.">
</picture>

## Quick start

Intune Lens reads Microsoft Graph without changing your tenant. Collect a snapshot with **PowerShell 7.4+** on Windows, macOS or Linux, then explore the HTML report offline.

[Download and extract the ZIP](https://github.com/JordanIRL/IntuneLens/archive/refs/heads/main.zip). Open PowerShell in the folder containing `IntuneLens.ps1` and `IntuneLens.html`. Replace `LAPTOP-01` with your device name.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./IntuneLens.ps1 -DeviceName LAPTOP-01 -RedactSecrets -ExcludeScriptBodies -Open
```

Sign in when prompted. The report opens in your browser. The script saves HTML, CSV and JSON files under `Intune Lens Exports` beside the script.

> [!IMPORTANT]
> This command omits script bodies and skips OMA-URI decryption. Without `-RedactSecrets`, new delegated sign-ins request [`DeviceManagementConfiguration.ReadWrite.All`](docs/reference.md#graph-permissions) for decryption. Reports can still contain [user, device and tenant identifiers](docs/reference.md#data-handling).

**Already have a snapshot?** Open a saved HTML report directly, or open `IntuneLens.html` and drop in HTML or JSON snapshots. No PowerShell or Graph sign-in is needed to review them.

## Read a device report

In the sample above, **LAPTOP-01** is compliant, yet two policies disagree. Open **Conflicts** to see which policies set **Require Device Encryption** and compare their values.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/conflict-dark.png">
  <img src="assets/conflict-light.png" width="100%" alt="BitLocker pilot sets Require Device Encryption to 1. Legacy encryption sets it to 0.">
</picture>

1. **Find related settings.** Search **All settings** for `BitLocker` to see each setting, value and source policy.
2. **Trace the assignment.** Open a policy in **All policies** and follow **How this was decided** to check groups, exclusions and filters.
3. **Check delivery.** Compare **Status** with **Device reported**. A policy can match the device even if it changed after the last check-in.

Verify critical findings in the Intune admin center before changing production policies.

## More ways to investigate

| What do you want to check? | Where to start |
| --- | --- |
| What changed between reports? | [Compare two snapshots](docs/reference.md#compare-saved-reports) in **Compare** → **Side by side**. |
| What would a group change do? | [Simulate adding or removing a group](docs/reference.md#simulate-an-assignment) without editing Entra ID. |
| Which apps and policies have no assignments? | [Run a tenant inventory](docs/reference.md#inventory-a-tenant) with `-All` and review **Tenant hygiene & migration**. |
| Which devices differ from a baseline? | [Check for drift in CI](docs/reference.md#check-for-drift-in-ci) and flag changes with an exit code. |

## Export for AI

Select **Export for AI** in a saved report to generate Markdown locally. Choose **Troubleshooting** for flagged issues, **Changes** for a comparison, **Security** for a security review or **Full** for the broadest coverage. Check the scope and preview before selecting **Copy for AI** or **Download Markdown**.

<details>
<summary><strong>Preview a troubleshooting export</strong></summary>

<p align="center">
  <img src="assets/export-for-ai.png" width="660" alt="Troubleshooting export for the sample laptop with two policies, two settings, one conflict and identity masking enabled.">
</p>

</details>

<details>
<summary><strong>Export Markdown from PowerShell</strong></summary>

Use a saved HTML or JSON file. This command runs offline and enables identity masking.

```powershell
./IntuneLens.ps1 -FromJson ./report.html -ExportLLM ./review.md -LLMAnonymize -NoHtml
```

</details>

**Review before sharing.** The browser masks identities, server names, Wi-Fi networks and certificate details by default. In PowerShell, add `-LLMAnonymize` to enable masking. Other group, policy and app names remain readable. Markdown omits script bodies and outputs, OMA-URI and secret values, app commands and rules. [See exactly what each mode includes and omits](docs/reference.md#ai-export-options).

---

[Report coverage](docs/reference.md#report-coverage) · [PowerShell examples](docs/reference.md#examples) · [Run the tests](docs/reference.md#testing) · [Report an issue](https://github.com/JordanIRL/IntuneLens/issues) · [License](LICENSE)
