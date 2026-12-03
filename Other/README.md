# Other tools

This folder contains general-purpose tools that are not tied to a specific Microsoft service.

## Analyze CSP Header

`Analyze-CSP-Header.ps1` checks one or more HTTPS sites for Content Security Policy response
headers and creates a self-contained interactive HTML report.

### Capabilities

- Checks enforced `Content-Security-Policy` headers.
- Identifies `Content-Security-Policy-Report-Only` separately from enforced policies.
- Parses multiple policies and their directives without requiring external modules.
- Highlights broad sources, wildcards, scheme-wide sources, `unsafe-inline`, `unsafe-eval`, and
  executable `data:` or `blob:` sources.
- Reviews fallback coverage and defensive directives such as `object-src`, `base-uri`,
  `frame-ancestors`, `form-action`, and `upgrade-insecure-requests`.
- Sends HEAD requests first and uses GET when HEAD is unsupported or does not return a CSP header.
- Follows HTTP 301, 302, 307, and 308 redirects up to five hops and records the redirect chain.
- Displays a report error when a request exceeds the five-redirect limit.
- Uses a Microsoft Edge User-Agent string for HTTP requests.
- Uses installed Microsoft Edge in headless mode when the native Windows HTTP client cannot
  establish a connection.
- Writes a warning to the log whenever the Edge fallback is used.
- Removes the temporary Edge profile, DOM output, error output, and NetLog immediately after
  extracting the response information.
- Records a per-site error and continues with remaining URLs when Edge is unavailable or its
  capture fails.
- Keeps failures isolated so one unavailable site does not stop the remaining checks.
- Records status, final URL, request method, elapsed time, findings, parsed directives, and raw
  response headers.
- Produces one HTML file with embedded CSS, JavaScript, and report data. The report has no external
  runtime dependencies.
- Supports search, status filtering, expandable site details, and responsive layouts.
- Writes a CMTrace-compatible timestamped log file.

The assessment is a practical review aid. Application requirements and intended source access
must be considered before changing a CSP.

### Requirements

- PowerShell 7
- HTTPS access to each supplied target

No PowerShell modules or external web libraries are required. Microsoft Edge is optional and is
used automatically as a fallback for sites that the native Windows HTTP client cannot reach. Edge
is normally present on modern Windows desktop installations; environments such as Windows Server
Core or customized images may not include it.

### Usage

Analyze one site:

```powershell
.\Analyze-CSP-Header.ps1 -Url 'https://www.microsoft.com'
```

Analyze multiple sites:

```powershell
.\Analyze-CSP-Header.ps1 -Url @(
    'https://intune.best'
    'https://www.microsoft.com'
    'https://www.google.com'
)
```

Create a report at a specific path without opening the browser:

```powershell
.\Analyze-CSP-Header.ps1 `
    -Url 'https://www.microsoft.com' `
    -OutputPath '.\CSP-Report.html' `
    -OpenReport:$false
```

Set the request timeout and log folder:

```powershell
.\Analyze-CSP-Header.ps1 `
    -Url 'https://www.google.com' `
    -TimeoutSeconds 60 `
    -LogPath '.\Logs'
```

### Parameters

| Parameter | Description |
| --- | --- |
| `Url` | One or more absolute HTTPS URLs. This parameter is required and has no default targets. |
| `OutputPath` | HTML report path. A timestamped filename in the current folder is used when omitted. |
| `TimeoutSeconds` | Timeout for each HEAD or GET request. The default is 30 seconds. |
| `OpenReport` | Opens the completed report in the default browser. The default is `$true`. |
| `LogPath` | Log directory. The current folder is used by default. |
| `LogFile` | Log filename. A timestamped filename is generated when omitted. |

### Report statuses

| Status | Meaning |
| --- | --- |
| `Good` | An enforced CSP was found and the automated checks found none of the tested concerns. |
| `Review` | An enforced CSP was found with directives or sources that warrant review. |
| `Missing` | No enforced CSP was returned. A report-only policy may still be present. |
| `Request failed` | The target could not be analyzed due to connectivity, protocol, timeout, validation, or redirect-limit errors. |

### Demo

Open [Analyze-CSP-Header-Demo.html](Analyze-CSP-Header-Demo.html) to view a generated report that
uses public example domains.

### Acknowledgement

Thanks to [httpbin.org](https://httpbin.org) for providing public HTTP request and redirect
endpoints used to validate redirect handling and the five-redirect boundary.

## Stale Device Cleanup Alert (on-premises)

`Send-StaleDeviceCleanupAlertOnPrem.ps1` is the on-premises copy of the Azure Automation runbook
`Intune\Runbooks\Send-StaleDeviceCleanupAlert.ps1`. It forecasts which Intune devices reach the
tenant's device cleanup rule threshold within `NotifyBeforeDays`, routes each device by an Entra
device extension attribute, and mails every recipient a digest with only the devices routed to
that address. Mail goes over SMTP through a configurable Exchange server. The script only reads
data and never changes a device, an extension attribute, or a cleanup rule.

### Requirements

- PowerShell 7.4 or later
- `Microsoft.Graph.Authentication` module
- Microsoft Graph permissions `DeviceManagementManagedDevices.Read.All` and `Device.Read.All`:
  application permissions with admin consent for the certificate sign-in, or delegated
  permissions for the interactive sign-in
- For unattended runs, an app registration certificate with its private key in
  `Cert:\CurrentUser\My` of the account that runs the script
- An Exchange receive connector that accepts the sender from this host

### Usage

Preview the routing with an interactive sign-in. No mail is sent:

```powershell
.\Send-StaleDeviceCleanupAlertOnPrem.ps1 `
    -RecipientMapJson '{"Berlin":["berlin-it@example.org","service-desk@example.org"],"Paris":"paris-it@example.org"}' `
    -SenderAddress 'intune@example.org' `
    -SmtpServer 'mail.example.org'
```

Send unattended, for example from a scheduled task running as a group managed service account:

```powershell
.\Send-StaleDeviceCleanupAlertOnPrem.ps1 `
    -TenantId 'example.onmicrosoft.com' `
    -ClientId '00000000-0000-0000-0000-000000000000' `
    -CertificateThumbprint '0123456789ABCDEF0123456789ABCDEF01234567' `
    -RecipientMapJson '{"Berlin":"berlin-it@example.org","Paris":"paris-it@example.org"}' `
    -SenderAddress 'intune@example.org' `
    -SmtpServer 'mail.example.org' `
    -UseDefaultSmtpCredentials `
    -LogPath 'D:\Logs\StaleDeviceCleanupAlert' `
    -Mode Send
```

Use SMTP AUTH on the client submission connector:

```powershell
.\Send-StaleDeviceCleanupAlertOnPrem.ps1 @settings -SmtpPort 587 -SmtpCredential (Get-Credential) -Mode Send
```

### Parameters

| Parameter | Description |
| --- | --- |
| `NotifyBeforeDays` | Days of advance notice. The default is 7. Zero selects only devices already at the threshold. |
| `ExtensionAttributeNumber` | Entra device extension attribute 1 through 15 used for routing. The default is 3. |
| `RecipientMapJson` | JSON object that maps attribute values to one address or an array of addresses. Keys match case-insensitively after trimming whitespace. |
| `SenderAddress` | Address in the From header of every digest. |
| `SmtpServer` | Host name or IP address of the Exchange server or the load-balanced SMTP namespace. |
| `SmtpPort` | SMTP port. The default is 25. Use 587 for the client submission connector. Port 465 is rejected because System.Net.Mail only supports STARTTLS. |
| `SmtpEncryption` | `StartTls` (default) requires STARTTLS with a server certificate that this host trusts. `None` sends without encryption and is only accepted without `SmtpCredential`. |
| `SmtpCredential` | Credential for SMTP AUTH. Requires `StartTls`. |
| `UseDefaultSmtpCredentials` | Authenticates to SMTP with the Windows account that runs the script (Kerberos or NTLM). Without this switch and without `SmtpCredential`, the connection is anonymous. |
| `Mode` | `Preview` (default) writes one row per device and recipient to the pipeline. `Send` submits mail and writes one result per recipient. |
| `TenantId` | Tenant ID or primary domain. Required with `CertificateThumbprint`. |
| `ClientId` | Application (client) ID. Required with `CertificateThumbprint`. |
| `CertificateThumbprint` | App registration certificate thumbprint for the app-only sign-in. When omitted, the script signs in interactively. |
| `LogPath` | Log directory. The current folder is used by default. |
| `LogFile` | Log filename. A timestamped filename is generated when omitted. |

### Behavior

- The shortest applicable cleanup rule per platform applies, and both the warning and due
  boundaries are inclusive.
- Intune `azureADDeviceId` is matched to the Entra `deviceId`. Devices without an Entra match or
  without a mapped attribute value are written to the log and the warning stream and never
  receive a default recipient.
- Every recipient gets a separate message that only lists the devices routed to that address.
- No mail is sent in Preview mode, when no device is in the window, or when no device is routed.
- Every Graph request goes through the GraphRetry block, which honors `Retry-After` on throttling.
- An app-only Graph session is disconnected when the script finishes.
- Anonymous relay on an Exchange frontend connector only delivers to accepted domains.

### Tests

`tests\Test-StaleDeviceCleanupAlertOnPrem.ps1` runs offline with synthetic Graph data. SMTP
messages go to a temporary pickup directory, and a Send run against a closed loopback port checks
failure handling. Run it in a fresh PowerShell 7.4 process:

```powershell
pwsh -NoProfile -File .\tests\Test-StaleDeviceCleanupAlertOnPrem.ps1
```
