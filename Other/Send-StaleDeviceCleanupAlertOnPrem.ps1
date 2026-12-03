<#
.SYNOPSIS
    Routes Intune device cleanup forecasts by an Entra device extension attribute and mails
    them through an on-premises Exchange server.
.DESCRIPTION
    Standalone PowerShell 7.4 script for an on-premises host, for example a scheduled task on a
    management server. Reads the tenant's Intune cleanup rules from Microsoft Graph and finds
    visible devices due now or within NotifyBeforeDays of their inactivity threshold. The
    forecast assumes no further check-in. Intune cleanup hides records; this script never
    modifies a device, an extension attribute, or a rule.

    Matches managedDevice.azureADDeviceId to device.deviceId. Each recipient gets a digest
    containing only the devices routed to that address. Unmatched devices are written to the
    log and the warning stream and are never sent to a default recipient.

    Microsoft Graph access uses Connect-MgGraph from the Microsoft.Graph.Authentication module:
    app-only with a certificate when CertificateThumbprint is supplied, otherwise an interactive
    delegated sign-in. Every Graph request goes through the GraphRetry block. Digests are sent
    over SMTP to the configured Exchange server, one message per recipient.
.PARAMETER NotifyBeforeDays
    Days of advance notice (default 7). Zero selects only devices already at the threshold.
.PARAMETER ExtensionAttributeNumber
    Device extension attribute 1 through 15. Defaults to 3 (department in the enrichment runbook).
.PARAMETER RecipientMapJson
    JSON object mapping attribute values to one address or an array of addresses.
    Keys are matched case-insensitively after trimming whitespace. Example:
    {"Finance":["finance-it@example.org","audit@example.org"],"Sales":"sales-it@example.org"}
.PARAMETER SenderAddress
    Address in the From header of every digest. The Exchange receive connector must accept
    this sender for the selected SMTP authentication.
.PARAMETER SmtpServer
    Host name or IP address of the Exchange server or of the load-balanced SMTP namespace.
.PARAMETER SmtpPort
    SMTP port (default 25). Use 587 for the authenticated client submission connector.
    Port 465 (implicit TLS) is rejected because System.Net.Mail only supports STARTTLS.
.PARAMETER SmtpEncryption
    StartTls (default) requires the server to offer STARTTLS with a certificate that this host
    trusts. None sends without encryption and is only accepted without SmtpCredential.
.PARAMETER SmtpCredential
    Optional credential for SMTP AUTH, for example on the client submission connector (587).
.PARAMETER UseDefaultSmtpCredentials
    Authenticates to SMTP with the Windows account that runs the script (Kerberos or NTLM), for
    example the group managed service account of a scheduled task. Without SmtpCredential and
    without this switch the script connects anonymously.
.PARAMETER Mode
    Preview (default) outputs one row per device and intended recipient. Send submits mail.
.PARAMETER TenantId
    Tenant ID or primary domain. Required with CertificateThumbprint.
.PARAMETER ClientId
    Application (client) ID of the app registration. Required with CertificateThumbprint.
.PARAMETER CertificateThumbprint
    Thumbprint of the app registration certificate. The certificate and its private key must be
    in Cert:\CurrentUser\My of the account that runs the script. When omitted, the script signs
    in interactively with delegated permissions.
.PARAMETER LogPath
    Directory in which the log file is created. The default is the current directory.
.PARAMETER LogFile
    Log filename. When omitted, a timestamped filename is generated.
.EXAMPLE
    .\Send-StaleDeviceCleanupAlertOnPrem.ps1 -RecipientMapJson '{"Berlin":"berlin-it@example.org"}' -SenderAddress 'intune@example.org' -SmtpServer 'mail.example.org'
    Signs in interactively and previews the routing without sending mail.
.EXAMPLE
    $settings = @{
        TenantId                  = 'example.onmicrosoft.com'
        ClientId                  = '00000000-0000-0000-0000-000000000000'
        CertificateThumbprint     = '0123456789ABCDEF0123456789ABCDEF01234567'
        NotifyBeforeDays          = 7
        ExtensionAttributeNumber  = 3
        RecipientMapJson          = '{"Berlin":["berlin-it@example.org","service-desk@example.org"],"Paris":"paris-it@example.org"}'
        SenderAddress             = 'intune@example.org'
        SmtpServer                = 'mail.example.org'
        UseDefaultSmtpCredentials = $true
        LogPath                   = 'D:\Logs\StaleDeviceCleanupAlert'
    }
    .\Send-StaleDeviceCleanupAlertOnPrem.ps1 @settings -Mode Send
    Runs unattended with the certificate and the Windows account of the scheduled task. If
    extensionAttribute3 is Berlin, Berlin IT and the service desk each get that device in their
    own message. Paris IT only sees devices whose value is Paris.
.EXAMPLE
    .\Send-StaleDeviceCleanupAlertOnPrem.ps1 @settings -SmtpPort 587 -SmtpCredential (Get-Credential) -Mode Send
    Uses SMTP AUTH with STARTTLS on the client submission connector.
.NOTES
    Version: 1.0
    Author: Martin Himken improved upon Ugur Koc's original script
    Original script name: Send-StaleDeviceCleanupAlertOnPrem.ps1
    Initial creation date: 2026-11-23
    Last change: 2026-11-23
    Changes: Initial version. On-premises copy of Intune\Runbooks\Send-StaleDeviceCleanupAlert.ps1
    version 1.1 with certificate or interactive Graph sign-in, SMTP delivery through a
    configurable Exchange server, and Write-Log logging.
    Inspired by Ugur Koc's Stale Device Cleanup Alert Notification at intuneautomation.com.
    Requirements: PowerShell 7.4 or later and the Microsoft.Graph.Authentication module.
    Graph permissions: DeviceManagementManagedDevices.Read.All and Device.Read.All, as
    application permissions with admin consent for the certificate sign-in, or as delegated
    permissions for the interactive sign-in.
    Exchange: the receive connector must accept the sender from this host. Anonymous internal
    relay only delivers to accepted domains; use UseDefaultSmtpCredentials or SmtpCredential
    when the connector requires authentication. STARTTLS requires a certificate on the Exchange
    server that this host trusts.
    Validate the mapping with Preview before you schedule Mode=Send. The script is stateless:
    a device still in the window appears again at the next run. Eligibility is not a
    guaranteed deletion date. Compare a sample with the Intune cleanup rule's affected-device
    preview. Limit access to the log folder to operators who may see the combined inventory.
    https://learn.microsoft.com/intune/governance/configure-cleanup-rules
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 270)][int]$NotifyBeforeDays = 7,
    [ValidateRange(1, 15)][int]$ExtensionAttributeNumber = 3,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$RecipientMapJson,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SenderAddress,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SmtpServer,
    [ValidateRange(1, 65535)][int]$SmtpPort = 25,
    [ValidateSet('StartTls', 'None')][string]$SmtpEncryption = 'StartTls',
    [pscredential]$SmtpCredential,
    [switch]$UseDefaultSmtpCredentials,
    [ValidateSet('Preview', 'Send')][string]$Mode = 'Preview',
    [string]$TenantId,
    [string]$ClientId,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
    [string]$LogPath = (Get-Location).Path,
    [string]$LogFile = $null
)

$Pwsh7Path = Get-Command pwsh -ErrorAction SilentlyContinue
if (-not $Pwsh7Path) {
    Write-Error 'PowerShell 7 is required. Install PowerShell 7 and run the script again.'
    exit 1
}
if ($PSVersionTable.PSVersion -lt [version]'7.4') {
    Write-Error 'This script requires PowerShell 7.4 or later. Start the script with pwsh.exe.'
    exit 1
}

function Write-Log {
    <#
    .DESCRIPTION
    This is a (heavily) modified version of the script by Ryan Ephgrave.
    .LINK
    https://www.ephingadmin.com/powershell-cmtrace-log-function/
    #>
    Param (
        [Parameter(Mandatory = $false)]
        $Message,
        $Component,
        # Type: 1 = Normal, 2 = Warning (yellow), 3 = Error (red)
        [ValidateSet('1', '2', '3')]
        [int]$Type
    )
    if ($Script:LogFile) {
        $Time = Get-Date -Format 'HH:mm:ss.ffffff'
        $Date = Get-Date -Format 'MM-dd-yyyy'
        if (-not($Component)) { $Component = 'Runner' }
        if (-not($Script:ToConsole)) {
            $LogMessage = "<![LOG[$Message" + "]LOG]!><time=`"$Time`" date=`"$Date`" component=`"$Component`" context=`"`" type=`"$Type`" thread=`"`" file=`"`">"
            $LogMessage | Out-File -Append -Encoding UTF8 -FilePath $Script:LogFile
        } elseif ($Script:ToConsole) {
            switch ($Type) {
                1 { Write-Host "T:$Type C:$Component M:$Message" }
                2 { Write-Host "T:$Type C:$Component M:$Message" -BackgroundColor Yellow -ForegroundColor Black }
                3 { Write-Host "T:$Type C:$Component M:$Message" -BackgroundColor Red -ForegroundColor White }
                default { Write-Host "T:$Type C:$Component M:$Message" }
            }
        }
    }
}

function Initialize-Script {
    $Script:DateTime = Get-Date -Format 'yyyy-MM-ddTHH-mm-ss'
    $DefinedScriptName = 'Send-StaleDeviceCleanupAlertOnPrem'
    $SanitizedScriptName = $DefinedScriptName -replace '\s+', ''
    if (-not (Test-Path -LiteralPath $LogPath)) {
        $null = New-Item -Path $LogPath -ItemType Directory -Force
    }
    if (-not $LogFile) {
        $LogFile = "$($SanitizedScriptName)_$($Script:DateTime).log"
    }
    $Script:LogFile = Join-Path -Path $LogPath -ChildPath $LogFile
    $Script:ToConsole = $false
    $Script:RunUtc = [datetimeoffset]::UtcNow
    $Script:GraphRoot = 'https://graph.microsoft.com'
    $Script:AttributeName = "extensionAttribute$ExtensionAttributeNumber"
    $Script:GraphConnectedByScript = $false
    if ($CertificateThumbprint -and (!$TenantId -or !$ClientId)) { throw 'CertificateThumbprint requires TenantId and ClientId.' }
    if ([System.Uri]::CheckHostName($SmtpServer) -eq 'Unknown') { throw "SmtpServer '$SmtpServer' is not a valid host name or IP address." }
    if ($SmtpPort -eq 465) { throw 'Port 465 uses implicit TLS, which System.Net.Mail does not support. Use port 587 or 25 with SmtpEncryption StartTls.' }
    if ($SmtpCredential -and $UseDefaultSmtpCredentials) { throw 'Use either SmtpCredential or UseDefaultSmtpCredentials.' }
    if ($SmtpCredential -and $SmtpEncryption -ne 'StartTls') { throw 'SmtpCredential requires SmtpEncryption StartTls so the password is only sent over an encrypted connection.' }
    $Script:RecipientRoutes = ConvertTo-RecipientMap $RecipientMapJson
    $Script:SenderAddress = Get-MailboxAddress $SenderAddress
}
#region GraphRetry 1.0.0
# Microsoft Graph throttling and retry functions from the handle-graph-throttling skill.
# Single source: .github\skills\handle-graph-throttling\references\GraphRetryFunctions.ps1 in the toolbox repository.
# Change the single source only, then run tools\Update-GraphRetryBlock.ps1 to refresh every copy.
# Requires PowerShell 7.4 or later. Call Initialize-GraphRetry once before the first Graph request.
# Sources:
#   https://learn.microsoft.com/graph/throttling
#   https://learn.microsoft.com/graph/throttling-limits
#   https://learn.microsoft.com/graph/json-batching
#   https://www.rfc-editor.org/rfc/rfc9110#field.retry-after
#   https://learn.microsoft.com/azure/architecture/best-practices/transient-faults
#   https://learn.microsoft.com/azure/automation/automation-runbook-output-and-messages

function Initialize-GraphRetry {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Script', 'Runbook')]
        [string]$ScriptType,

        [ValidateSet('RestMethod', 'MgGraphRequest')]
        [string]$Transport = 'RestMethod',

        [ValidateRange(0, 100)]
        [int]$MaximumRetryCount = 10,

        [ValidateRange(0, 86400)]
        [int]$MaximumTotalWaitSeconds = 900,

        [ValidateRange(0.001, 600)]
        [double]$BaseDelaySeconds = 2,

        [ValidateRange(0.001, 3600)]
        [double]$MaximumBackoffSeconds = 60,

        [ValidateRange(0, 1)]
        [double]$JitterRatio = 0.25,

        [ValidateRange(0, 60000)]
        [int]$MinimumRetryDelayMilliseconds = 1000,

        [ValidateRange(0, 60000)]
        [int]$RetryAfterJitterMilliseconds = 1000
    )
    if ($ScriptType -eq 'Script' -and -not (Get-Command -Name 'Write-Log' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw 'ScriptType Script requires the Write-Log function. Define Write-Log before calling Initialize-GraphRetry, or use ScriptType Runbook.'
    }
    $Script:GraphRetrySettings = [ordered]@{
        MaximumRetryCount             = $MaximumRetryCount
        MaximumTotalWaitSeconds       = $MaximumTotalWaitSeconds
        BaseDelaySeconds              = $BaseDelaySeconds
        MaximumBackoffSeconds         = $MaximumBackoffSeconds
        JitterRatio                   = $JitterRatio
        MinimumRetryDelayMilliseconds = $MinimumRetryDelayMilliseconds
        RetryAfterJitterMilliseconds  = $RetryAfterJitterMilliseconds
        Transport                     = $Transport
        ScriptType                    = $ScriptType
    }
    $Script:GraphRetryStatistics = [ordered]@{
        Requests                  = 0
        Retries                   = 0
        ThrottleRetries           = 0
        ServiceUnavailableRetries = 0
        GatewayTimeoutRetries     = 0
        RetryAfterWaits           = 0
        BackoffWaits              = 0
        TotalWaitMilliseconds     = [long]0
    }
    if ($Transport -eq 'MgGraphRequest') {
        # The Graph SDK has its own retry handler. MaxRetry 0 keeps this block as the only retry layer.
        $null = Set-MgRequestContext -MaxRetry 0
    }
}

function Confirm-GraphRetryInitialized {
    param()
    if (-not (Get-Variable -Name 'GraphRetrySettings' -Scope Script -ErrorAction SilentlyContinue)) {
        throw 'Graph retry settings are missing. Call Initialize-GraphRetry before the first Graph request.'
    }
}

function Get-GraphPropertyValue {
    param(
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $PropertyValue = $null
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($DictionaryKey in $InputObject.Keys) {
            if ([string]$DictionaryKey -ieq $Name) {
                $PropertyValue = $InputObject[$DictionaryKey]
                break
            }
        }
    } else {
        $MatchingProperty = $InputObject.PSObject.Properties[$Name]
        if ($MatchingProperty) { $PropertyValue = $MatchingProperty.Value }
    }
    # The unary comma returns arrays as one object, so a one-item value array stays an array.
    return , $PropertyValue
}

function Get-GraphHeaderValue {
    param(
        [AllowNull()]
        [object]$Headers,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )
    $HeaderValue = Get-GraphPropertyValue -InputObject $Headers -Name $Name
    if ($null -eq $HeaderValue) { return $null }
    $HeaderValues = @($HeaderValue)
    if ($HeaderValues.Count -eq 0 -or $null -eq $HeaderValues[0]) { return $null }
    return ([string]$HeaderValues[0]).Trim()
}

function Get-GraphRetryAfterDelay {
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RetryAfterValue
    )
    if (-not $RetryAfterValue) { return $null }
    $TrimmedValue = $RetryAfterValue.Trim()
    if ($TrimmedValue.Length -eq 0) { return $null }
    if ($TrimmedValue -match '^[0-9]{1,9}$') {
        return ([long]$TrimmedValue) * 1000
    }
    # The typed variable lets PowerShell select the TryParseExact overload with an out DateTimeOffset.
    [System.DateTimeOffset]$ParsedRetryDate = [System.DateTimeOffset]::MinValue
    $IsHttpDate = [System.DateTimeOffset]::TryParseExact(
        $TrimmedValue,
        'r',
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal,
        [ref]$ParsedRetryDate
    )
    if (-not $IsHttpDate) { return $null }
    $TimeUntilRetry = New-TimeSpan -Start (Get-Date -AsUTC) -End $ParsedRetryDate.UtcDateTime
    return [long][System.Math]::Ceiling($TimeUntilRetry.TotalMilliseconds)
}

function Get-GraphBackoffDelay {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 1000)]
        [int]$RetryNumber
    )
    $Settings = $Script:GraphRetrySettings
    $ExponentialSeconds = $Settings.BaseDelaySeconds * [System.Math]::Pow(2, $RetryNumber - 1)
    $CappedMilliseconds = [System.Math]::Min($ExponentialSeconds, $Settings.MaximumBackoffSeconds) * 1000
    # Jitter is added after the cap, so one wait is at most MaximumBackoffSeconds * (1 + JitterRatio).
    $JitterCeiling = [long][System.Math]::Floor($CappedMilliseconds * $Settings.JitterRatio)
    $JitterMilliseconds = 0
    if ($JitterCeiling -gt 0) {
        $JitterMilliseconds = Get-Random -Minimum 0 -Maximum ($JitterCeiling + 1)
    }
    return [long][System.Math]::Ceiling($CappedMilliseconds + $JitterMilliseconds)
}

function Test-GraphRetryableResponse {
    param(
        [Parameter(Mandatory = $true)]
        [int]$StatusCode,

        [Parameter(Mandatory = $true)]
        [string]$Method
    )
    if ($StatusCode -eq 429 -or $StatusCode -eq 503) { return $true }
    # A 504 can arrive after the service processed the request, so only idempotent methods retry it.
    if ($StatusCode -eq 504 -and $Method -in @('GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE')) { return $true }
    return $false
}

function Get-GraphErrorDetail {
    param(
        [AllowNull()]
        [object]$ResponseBody,

        [AllowNull()]
        [object]$Headers
    )
    $ParsedBody = $ResponseBody
    if ($ResponseBody -is [string]) {
        $ParsedBody = $null
        if ($ResponseBody.TrimStart().StartsWith('{')) {
            try {
                $ParsedBody = ConvertFrom-Json -InputObject $ResponseBody -ErrorAction Stop
            } catch {
                Write-Verbose -Message "The Graph error body is not valid JSON: $($_.Exception.Message)"
            }
        }
    }
    $GraphError = Get-GraphPropertyValue -InputObject $ParsedBody -Name 'error'
    $InnerError = Get-GraphPropertyValue -InputObject $GraphError -Name 'innerError'
    $RequestId = Get-GraphPropertyValue -InputObject $InnerError -Name 'request-id'
    if (-not $RequestId) { $RequestId = Get-GraphHeaderValue -Headers $Headers -Name 'request-id' }
    $ClientRequestId = Get-GraphPropertyValue -InputObject $InnerError -Name 'client-request-id'
    if (-not $ClientRequestId) { $ClientRequestId = Get-GraphHeaderValue -Headers $Headers -Name 'client-request-id' }
    $ErrorDate = Get-GraphPropertyValue -InputObject $InnerError -Name 'date'
    if (-not $ErrorDate) { $ErrorDate = Get-GraphHeaderValue -Headers $Headers -Name 'Date' }
    if ($ErrorDate -is [datetime]) { $ErrorDate = Get-Date -Date $ErrorDate -Format 'o' }
    return [pscustomobject]@{
        Code            = [string](Get-GraphPropertyValue -InputObject $GraphError -Name 'code')
        Message         = [string](Get-GraphPropertyValue -InputObject $GraphError -Name 'message')
        RequestId       = [string]$RequestId
        ClientRequestId = [string]$ClientRequestId
        Date            = [string]$ErrorDate
    }
}

function Write-GraphRetryMessage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [ValidateSet('Information', 'Warning', 'Verbose', 'Error')]
        [string]$Level = 'Information',

        [string]$Detail
    )
    if ($Script:GraphRetrySettings.ScriptType -eq 'Runbook') {
        # Runbook streams: Output, Warning, and Error reach the job history. Verbose needs verbose logging on the runbook.
        # The Error level writes nothing here because the throw that follows creates the error record.
        switch ($Level) {
            'Information' { Write-Output -InputObject $Message }
            'Warning' { Write-Warning -Message $Message }
            'Verbose' { Write-Verbose -Message $Message }
        }
        if ($Detail -and $Level -ne 'Error') { Write-Verbose -Message $Detail }
        return
    }
    $LogMessage = $Message
    if ($Detail) { $LogMessage = "$Message $Detail" }
    switch ($Level) {
        'Information' { Write-Log -Message $LogMessage -Component 'GraphRetry' -Type 1 }
        'Warning' { Write-Log -Message $LogMessage -Component 'GraphRetry' -Type 2 }
        'Error' { Write-Log -Message $LogMessage -Component 'GraphRetry' -Type 3 }
        'Verbose' { Write-Verbose -Message $LogMessage }
    }
}

function Wait-GraphRetry {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 1000)]
        [int]$RetryNumber,

        [Parameter(Mandatory = $true)]
        [int]$StatusCode,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$RetryAfterValue,

        [Parameter(Mandatory = $true)]
        [string]$RequestDescription,

        [long]$ElapsedWaitMilliseconds = 0,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$RequestId
    )
    $Settings = $Script:GraphRetrySettings
    $Statistics = $Script:GraphRetryStatistics
    $RetryAfterMilliseconds = Get-GraphRetryAfterDelay -RetryAfterValue $RetryAfterValue
    if ($null -ne $RetryAfterMilliseconds) {
        $WaitSource = 'Retry-After'
        $RetryAfterJitter = 0
        if ($Settings.RetryAfterJitterMilliseconds -gt 0) {
            $RetryAfterJitter = Get-Random -Minimum 0 -Maximum ($Settings.RetryAfterJitterMilliseconds + 1)
        }
        # Retry-After is never shortened. A value of 0 or a date in the past waits the minimum delay.
        $WaitMilliseconds = [long]([System.Math]::Max($RetryAfterMilliseconds, $Settings.MinimumRetryDelayMilliseconds) + $RetryAfterJitter)
    } else {
        $WaitSource = 'exponential backoff'
        $WaitMilliseconds = Get-GraphBackoffDelay -RetryNumber $RetryNumber
    }
    $StatusLabel = switch ($StatusCode) {
        429 { 'throttled (429)' }
        503 { 'service unavailable (503)' }
        504 { 'gateway timeout (504)' }
        default { "status $StatusCode" }
    }
    if (-not $RequestId) { $RequestId = 'none' }
    $LimitReached = $null
    if ($RetryNumber -gt $Settings.MaximumRetryCount) {
        $LimitReached = "MaximumRetryCount $($Settings.MaximumRetryCount)"
    } elseif (($ElapsedWaitMilliseconds + $WaitMilliseconds) -gt ([long]$Settings.MaximumTotalWaitSeconds * 1000)) {
        $LimitReached = "MaximumTotalWaitSeconds $($Settings.MaximumTotalWaitSeconds)"
    }
    if ($LimitReached) {
        $ElapsedSeconds = [System.Math]::Round($ElapsedWaitMilliseconds / 1000, 1)
        $NextWaitSeconds = [System.Math]::Round($WaitMilliseconds / 1000, 1)
        $FailureMessage = "Graph request $StatusLabel. $RequestDescription stopped after $RetryNumber attempts and $ElapsedSeconds seconds of waiting, limit $LimitReached reached. The next wait would have been $NextWaitSeconds seconds, source $WaitSource. Last request-id $RequestId."
        Write-GraphRetryMessage -Level Error -Message $FailureMessage
        $LimitException = New-Object -TypeName System.InvalidOperationException -ArgumentList $FailureMessage
        $LimitException.Data['StatusCode'] = $StatusCode
        $LimitException.Data['RequestId'] = $RequestId
        $LimitException.Data['Attempts'] = $RetryNumber
        $LimitException.Data['LimitReached'] = $LimitReached
        throw $LimitException
    }
    $Statistics.Retries++
    switch ($StatusCode) {
        429 { $Statistics.ThrottleRetries++ }
        503 { $Statistics.ServiceUnavailableRetries++ }
        504 { $Statistics.GatewayTimeoutRetries++ }
    }
    if ($WaitSource -eq 'Retry-After') { $Statistics.RetryAfterWaits++ } else { $Statistics.BackoffWaits++ }
    $Statistics.TotalWaitMilliseconds += $WaitMilliseconds
    $WaitSeconds = [System.Math]::Round($WaitMilliseconds / 1000, 1)
    $HeaderText = $RetryAfterValue
    if (-not $HeaderText) { $HeaderText = 'none' }
    Write-GraphRetryMessage -Level Warning -Message "Graph request $StatusLabel. $RequestDescription, retry $RetryNumber of $($Settings.MaximumRetryCount), waiting $WaitSeconds seconds, source $WaitSource." -Detail "Retry-After header: $HeaderText. Request-id: $RequestId."
    Start-Sleep -Milliseconds $WaitMilliseconds
    return $WaitMilliseconds
}

function Invoke-GraphRequestWithRetry {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GET', 'POST', 'PATCH', 'PUT', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [uri]$Uri,

        [System.Collections.IDictionary]$Headers = @{},

        [AllowNull()]
        [object]$Body,

        [string]$ContentType = 'application/json'
    )
    Confirm-GraphRetryInitialized
    $Settings = $Script:GraphRetrySettings
    $Method = $Method.ToUpperInvariant()
    # Serialize once so every attempt sends identical content.
    $RequestBody = $null
    if ($null -ne $Body) {
        if ($Body -is [string]) {
            $RequestBody = $Body
        } else {
            $RequestBody = ConvertTo-Json -InputObject $Body -Depth 20 -Compress
        }
    }
    if ($Uri.IsAbsoluteUri) {
        $RequestPath = $Uri.AbsolutePath
    } else {
        $RequestPath = ($Uri.OriginalString -split '\?')[0]
    }
    $RequestDescription = "$Method $RequestPath"
    $RequestParameters = @{
        Method                  = $Method
        Uri                     = $Uri
        Headers                 = $Headers
        SkipHttpErrorCheck      = $true
        StatusCodeVariable      = 'GraphStatusCode'
        ResponseHeadersVariable = 'GraphResponseHeaders'
        ErrorAction             = 'Stop'
    }
    if ($null -ne $RequestBody) {
        $RequestParameters['Body'] = $RequestBody
        $RequestParameters['ContentType'] = $ContentType
    }
    if ($Settings.Transport -eq 'MgGraphRequest') {
        $RequestParameters['OutputType'] = 'PSObject'
    }
    $RetryNumber = 0
    $ElapsedWaitMilliseconds = [long]0
    while ($true) {
        $GraphStatusCode = 0
        $GraphResponseHeaders = $null
        $Script:GraphRetryStatistics.Requests++
        # Network errors and timeouts without an HTTP status are not retried here and reach the caller unchanged.
        if ($Settings.Transport -eq 'MgGraphRequest') {
            $GraphResponse = Invoke-MgGraphRequest @RequestParameters
        } else {
            $GraphResponse = Invoke-RestMethod @RequestParameters
        }
        if ($GraphStatusCode -ge 200 -and $GraphStatusCode -le 299) {
            return $GraphResponse
        }
        $ErrorDetail = Get-GraphErrorDetail -ResponseBody $GraphResponse -Headers $GraphResponseHeaders
        if (-not (Test-GraphRetryableResponse -StatusCode $GraphStatusCode -Method $Method)) {
            $FailureMessage = "Graph request failed. $RequestDescription returned status $GraphStatusCode, error code '$($ErrorDetail.Code)', message '$($ErrorDetail.Message)', request-id $($ErrorDetail.RequestId), client-request-id $($ErrorDetail.ClientRequestId), date $($ErrorDetail.Date)."
            $RequestException = New-Object -TypeName System.InvalidOperationException -ArgumentList $FailureMessage
            $RequestException.Data['StatusCode'] = $GraphStatusCode
            $RequestException.Data['ErrorCode'] = $ErrorDetail.Code
            $RequestException.Data['RequestId'] = $ErrorDetail.RequestId
            $RequestException.Data['Attempts'] = $RetryNumber + 1
            throw $RequestException
        }
        $RetryNumber++
        $RetryAfterValue = Get-GraphHeaderValue -Headers $GraphResponseHeaders -Name 'Retry-After'
        $WaitedMilliseconds = Wait-GraphRetry -RetryNumber $RetryNumber -StatusCode $GraphStatusCode -RetryAfterValue $RetryAfterValue -RequestDescription $RequestDescription -ElapsedWaitMilliseconds $ElapsedWaitMilliseconds -RequestId $ErrorDetail.RequestId
        $ElapsedWaitMilliseconds += $WaitedMilliseconds
    }
}

function Get-GraphPagedCollection {
    param(
        [Parameter(Mandatory = $true)]
        [uri]$Uri,

        [System.Collections.IDictionary]$Headers = @{},

        [string]$DeltaLinkVariable
    )
    $PageUri = [string]$Uri
    $DeltaLink = $null
    while ($PageUri) {
        # A throttled page is retried inside Invoke-GraphRequestWithRetry with the same nextLink.
        $GraphPage = Invoke-GraphRequestWithRetry -Method GET -Uri $PageUri -Headers $Headers
        $PageItems = Get-GraphPropertyValue -InputObject $GraphPage -Name 'value'
        if ($null -ne $PageItems) {
            foreach ($PageItem in $PageItems) { $PageItem }
        }
        $PageDeltaLink = Get-GraphPropertyValue -InputObject $GraphPage -Name '@odata.deltaLink'
        if ($PageDeltaLink) { $DeltaLink = [string]$PageDeltaLink }
        $PageUri = [string](Get-GraphPropertyValue -InputObject $GraphPage -Name '@odata.nextLink')
    }
    if ($DeltaLinkVariable) {
        Set-Variable -Name $DeltaLinkVariable -Value $DeltaLink -Scope 1
    }
}

function ConvertTo-GraphBatchResult {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [int]$Status,

        [AllowNull()]
        [object]$Body,

        [AllowNull()]
        [object]$Headers,

        [int]$Attempts,

        [string]$ErrorCode,

        [string]$ErrorMessage
    )
    if ($Status -lt 200 -or $Status -gt 299) {
        $ErrorDetail = Get-GraphErrorDetail -ResponseBody $Body -Headers $Headers
        if (-not $ErrorCode) { $ErrorCode = $ErrorDetail.Code }
        if (-not $ErrorMessage) { $ErrorMessage = $ErrorDetail.Message }
    }
    return [pscustomobject]@{
        Id           = $Id
        Status       = $Status
        Body         = $Body
        Headers      = $Headers
        ErrorCode    = $ErrorCode
        ErrorMessage = $ErrorMessage
        Attempts     = $Attempts
    }
}

function Invoke-GraphBatchWithRetry {
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Requests,

        [System.Collections.IDictionary]$Headers = @{},

        [uri]$BatchUri = 'https://graph.microsoft.com/v1.0/$batch'
    )
    Confirm-GraphRetryInitialized
    # JSON batching accepts at most 20 requests per batch.
    $MaximumBatchSize = 20
    $RequestsById = @{}
    $RequestIndex = @{}
    $RequestOrder = [System.Collections.Generic.List[string]]::new()
    foreach ($BatchRequest in $Requests) {
        $RequestId = [string](Get-GraphPropertyValue -InputObject $BatchRequest -Name 'id')
        $RequestMethod = [string](Get-GraphPropertyValue -InputObject $BatchRequest -Name 'method')
        $RequestUrl = [string](Get-GraphPropertyValue -InputObject $BatchRequest -Name 'url')
        if (-not $RequestId -or -not $RequestMethod -or -not $RequestUrl) {
            throw 'Every batch request needs an id, a method, and a url.'
        }
        if ($RequestsById.ContainsKey($RequestId)) {
            throw "Batch request id '$RequestId' is used more than once. Request ids must be unique."
        }
        $RequestBody = Get-GraphPropertyValue -InputObject $BatchRequest -Name 'body'
        $RequestHeaders = Get-GraphPropertyValue -InputObject $BatchRequest -Name 'headers'
        $DependsOnValue = Get-GraphPropertyValue -InputObject $BatchRequest -Name 'dependsOn'
        $DependsOnIds = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $DependsOnValue) {
            foreach ($DependencyId in @($DependsOnValue)) {
                if ($DependencyId) { $DependsOnIds.Add([string]$DependencyId) }
            }
        }
        $NormalizedRequest = [ordered]@{
            id     = $RequestId
            method = $RequestMethod.ToUpperInvariant()
            url    = $RequestUrl
        }
        # Copy the headers so the caller's request objects stay unchanged.
        $HeaderCopy = [ordered]@{}
        if ($RequestHeaders -is [System.Collections.IDictionary]) {
            foreach ($HeaderKey in $RequestHeaders.Keys) { $HeaderCopy[[string]$HeaderKey] = $RequestHeaders[$HeaderKey] }
        } elseif ($null -ne $RequestHeaders) {
            foreach ($HeaderProperty in $RequestHeaders.PSObject.Properties) { $HeaderCopy[$HeaderProperty.Name] = $HeaderProperty.Value }
        }
        if ($null -ne $RequestBody) {
            $NormalizedRequest['body'] = $RequestBody
            if (-not (Get-GraphHeaderValue -Headers $HeaderCopy -Name 'Content-Type')) {
                $HeaderCopy['Content-Type'] = 'application/json'
            }
        }
        if ($HeaderCopy.Count -gt 0) { $NormalizedRequest['headers'] = $HeaderCopy }
        $RequestsById[$RequestId] = [pscustomobject]@{
            Request   = $NormalizedRequest
            DependsOn = $DependsOnIds.ToArray()
        }
        $RequestIndex[$RequestId] = $RequestOrder.Count
        $RequestOrder.Add($RequestId)
    }

    # Requests linked through dependsOn must travel in the same batch.
    $GroupOf = @{}
    $GroupMembers = [ordered]@{}
    foreach ($RequestId in $RequestOrder) {
        $GroupOf[$RequestId] = $RequestId
        $GroupMembers[$RequestId] = [System.Collections.Generic.List[string]]::new()
        $GroupMembers[$RequestId].Add($RequestId)
    }
    foreach ($RequestId in $RequestOrder) {
        foreach ($DependencyId in $RequestsById[$RequestId].DependsOn) {
            if (-not $RequestsById.ContainsKey($DependencyId)) {
                throw "Batch request '$RequestId' depends on '$DependencyId', which is not part of the request list."
            }
            $SourceGroup = $GroupOf[$RequestId]
            $TargetGroup = $GroupOf[$DependencyId]
            if ($SourceGroup -ne $TargetGroup) {
                foreach ($MemberId in $GroupMembers[$TargetGroup]) {
                    $GroupOf[$MemberId] = $SourceGroup
                    $GroupMembers[$SourceGroup].Add($MemberId)
                }
                $GroupMembers.Remove($TargetGroup)
            }
        }
    }
    $Chunks = [System.Collections.Generic.List[object]]::new()
    $CurrentChunk = [System.Collections.Generic.List[string]]::new()
    foreach ($GroupKey in @($GroupMembers.Keys)) {
        $Members = $GroupMembers[$GroupKey]
        if ($Members.Count -gt $MaximumBatchSize) {
            throw "A dependsOn chain with $($Members.Count) requests exceeds the batch limit of $MaximumBatchSize requests. Split the chain."
        }
        if ($CurrentChunk.Count + $Members.Count -gt $MaximumBatchSize) {
            $Chunks.Add($CurrentChunk)
            $CurrentChunk = [System.Collections.Generic.List[string]]::new()
        }
        $CurrentChunk.AddRange($Members)
    }
    if ($CurrentChunk.Count -gt 0) { $Chunks.Add($CurrentChunk) }

    $Results = @{}
    $BatchPath = $BatchUri.OriginalString
    if ($BatchUri.IsAbsoluteUri) { $BatchPath = $BatchUri.AbsolutePath }
    foreach ($Chunk in $Chunks) {
        $PendingIds = @($Chunk | Sort-Object -Property { $RequestIndex[$_] })
        $Attempts = @{}
        foreach ($PendingId in $PendingIds) { $Attempts[$PendingId] = 0 }
        $LastStatus = @{}
        $RoundNumber = 0
        $ElapsedWaitMilliseconds = [long]0
        while ($PendingIds.Count -gt 0) {
            $PendingLookup = @{}
            foreach ($PendingId in $PendingIds) { $PendingLookup[$PendingId] = $true }
            $OutgoingRequests = [System.Collections.Generic.List[object]]::new()
            foreach ($PendingId in $PendingIds) {
                $SourceRequest = $RequestsById[$PendingId]
                $OutgoingRequest = [ordered]@{}
                foreach ($RequestKey in $SourceRequest.Request.Keys) { $OutgoingRequest[$RequestKey] = $SourceRequest.Request[$RequestKey] }
                # Keep dependencies on requests that are sent again and drop dependencies on requests that already succeeded.
                $ActiveDependencies = @($SourceRequest.DependsOn | Where-Object { $PendingLookup.ContainsKey($_) })
                if ($ActiveDependencies.Count -gt 0) { $OutgoingRequest['dependsOn'] = $ActiveDependencies }
                $OutgoingRequests.Add($OutgoingRequest)
                $Attempts[$PendingId]++
            }
            $BatchResponse = Invoke-GraphRequestWithRetry -Method POST -Uri $BatchUri -Headers $Headers -Body @{ requests = $OutgoingRequests.ToArray() }
            $InnerResponses = Get-GraphPropertyValue -InputObject $BatchResponse -Name 'responses'
            $ResponsesById = @{}
            if ($null -ne $InnerResponses) {
                foreach ($InnerResponse in $InnerResponses) {
                    $ResponsesById[[string](Get-GraphPropertyValue -InputObject $InnerResponse -Name 'id')] = $InnerResponse
                }
            }
            $ResendLookup = @{}
            $DeferredIds = [System.Collections.Generic.List[string]]::new()
            $LongestRetryAfterMilliseconds = $null
            $LongestRetryAfterValue = $null
            $RoundStatusCode = 0
            $RoundRequestId = $null
            foreach ($PendingId in $PendingIds) {
                $InnerResponse = $ResponsesById[$PendingId]
                if ($null -eq $InnerResponse) {
                    $Results[$PendingId] = ConvertTo-GraphBatchResult -Id $PendingId -Status 0 -Attempts $Attempts[$PendingId] -ErrorCode 'MissingBatchResponse' -ErrorMessage 'The batch response contained no response for this request.'
                    continue
                }
                $InnerStatus = [int](Get-GraphPropertyValue -InputObject $InnerResponse -Name 'status')
                $InnerBody = Get-GraphPropertyValue -InputObject $InnerResponse -Name 'body'
                $InnerHeaders = Get-GraphPropertyValue -InputObject $InnerResponse -Name 'headers'
                $LastStatus[$PendingId] = $InnerStatus
                if ($InnerStatus -ge 200 -and $InnerStatus -le 299) {
                    $Results[$PendingId] = ConvertTo-GraphBatchResult -Id $PendingId -Status $InnerStatus -Body $InnerBody -Headers $InnerHeaders -Attempts $Attempts[$PendingId]
                    continue
                }
                if (Test-GraphRetryableResponse -StatusCode $InnerStatus -Method $RequestsById[$PendingId].Request.method) {
                    $ResendLookup[$PendingId] = $true
                    if ($RoundStatusCode -eq 0) {
                        $RoundStatusCode = $InnerStatus
                        $RoundRequestId = (Get-GraphErrorDetail -ResponseBody $InnerBody -Headers $InnerHeaders).RequestId
                    }
                    $InnerRetryAfterValue = Get-GraphHeaderValue -Headers $InnerHeaders -Name 'Retry-After'
                    $InnerRetryAfterMilliseconds = Get-GraphRetryAfterDelay -RetryAfterValue $InnerRetryAfterValue
                    if ($null -ne $InnerRetryAfterMilliseconds -and ($null -eq $LongestRetryAfterMilliseconds -or $InnerRetryAfterMilliseconds -gt $LongestRetryAfterMilliseconds)) {
                        $LongestRetryAfterMilliseconds = $InnerRetryAfterMilliseconds
                        $LongestRetryAfterValue = $InnerRetryAfterValue
                        $RoundStatusCode = $InnerStatus
                        $RoundRequestId = (Get-GraphErrorDetail -ResponseBody $InnerBody -Headers $InnerHeaders).RequestId
                    }
                    continue
                }
                if ($InnerStatus -eq 424) {
                    $DeferredIds.Add($PendingId)
                    continue
                }
                $Results[$PendingId] = ConvertTo-GraphBatchResult -Id $PendingId -Status $InnerStatus -Body $InnerBody -Headers $InnerHeaders -Attempts $Attempts[$PendingId]
            }
            # A 424 whose dependency is sent again is sent again as well. Repeat until no further request joins the resend set.
            do {
                $AddedDependentRequest = $false
                foreach ($DeferredId in @($DeferredIds)) {
                    $ResentDependencies = @($RequestsById[$DeferredId].DependsOn | Where-Object { $ResendLookup.ContainsKey($_) })
                    if ($ResentDependencies.Count -gt 0) {
                        $ResendLookup[$DeferredId] = $true
                        $null = $DeferredIds.Remove($DeferredId)
                        $AddedDependentRequest = $true
                    }
                }
            } while ($AddedDependentRequest)
            foreach ($DeferredId in $DeferredIds) {
                $InnerResponse = $ResponsesById[$DeferredId]
                $Results[$DeferredId] = ConvertTo-GraphBatchResult -Id $DeferredId -Status 424 -Body (Get-GraphPropertyValue -InputObject $InnerResponse -Name 'body') -Headers (Get-GraphPropertyValue -InputObject $InnerResponse -Name 'headers') -Attempts $Attempts[$DeferredId]
            }
            if ($ResendLookup.Count -eq 0) { break }
            $ResendIds = @($PendingIds | Where-Object { $ResendLookup.ContainsKey($_) })
            $RoundNumber++
            $RoundDescription = "POST $BatchPath, $($ResendIds.Count) of $($PendingIds.Count) batch requests to send again"
            try {
                $WaitedMilliseconds = Wait-GraphRetry -RetryNumber $RoundNumber -StatusCode $RoundStatusCode -RetryAfterValue $LongestRetryAfterValue -RequestDescription $RoundDescription -ElapsedWaitMilliseconds $ElapsedWaitMilliseconds -RequestId $RoundRequestId
            } catch {
                $LimitError = $_
                if (-not $LimitError.Exception.Data.Contains('LimitReached')) { throw }
                # The limit applies to the remaining requests only. Results of completed requests stay available.
                foreach ($ResendId in $ResendIds) {
                    $Results[$ResendId] = ConvertTo-GraphBatchResult -Id $ResendId -Status $LastStatus[$ResendId] -Attempts $Attempts[$ResendId] -ErrorCode 'RetryLimitReached' -ErrorMessage $LimitError.Exception.Message
                }
                break
            }
            $ElapsedWaitMilliseconds += $WaitedMilliseconds
            $PendingIds = $ResendIds
        }
    }
    foreach ($RequestId in $RequestOrder) { $Results[$RequestId] }
}

function Write-GraphRetrySummary {
    param()
    Confirm-GraphRetryInitialized
    $Statistics = $Script:GraphRetryStatistics
    $TotalWaitSeconds = [System.Math]::Round($Statistics.TotalWaitMilliseconds / 1000, 1)
    $SummaryMessage = "Graph retry summary: $($Statistics.Requests) requests sent, $($Statistics.Retries) retries (429: $($Statistics.ThrottleRetries), 503: $($Statistics.ServiceUnavailableRetries), 504: $($Statistics.GatewayTimeoutRetries)), $($Statistics.RetryAfterWaits) waits from Retry-After, $($Statistics.BackoffWaits) waits from exponential backoff, $TotalWaitSeconds seconds total wait."
    $SummaryLevel = 'Information'
    if ($Statistics.Retries -gt 0) { $SummaryLevel = 'Warning' }
    Write-GraphRetryMessage -Level $SummaryLevel -Message $SummaryMessage
}
#endregion GraphRetry

function Write-ForecastWarning {
    param([string]$Message)
    Write-Log -Message $Message -Component 'Forecast' -Type 2
    Write-Warning -Message $Message
}

function Get-MailboxAddress {
    param([string]$Text)
    $address = $Text.Trim()
    $parsedAddress = $null
    if (![System.Net.Mail.MailAddress]::TryCreate($address, [ref]$parsedAddress) -or
        $parsedAddress.Address -cne $address -or $address -match '[\r\n;,\s]' -or !$address.Contains('@')) {
        throw 'Supply a single plain mailbox address for each entry.'
    }
    $parsedAddress.Address
}

function ConvertTo-RecipientMap {
    param([string]$Json)
    # Enumerating JSON properties preserves duplicate keys so ambiguous routes can be rejected.
    $document = [System.Text.Json.JsonDocument]::Parse($Json)
    try {
        if ($document.RootElement.ValueKind -ne 'Object') { throw 'RecipientMapJson must be a JSON object.' }
        $routes = @{}
        foreach ($property in $document.RootElement.EnumerateObject()) {
            $route = $property.Name.Trim()
            if (!$route -or $routes.ContainsKey($route)) { throw 'Recipient map contains an empty or duplicate key.' }
            $elements = switch ($property.Value.ValueKind) {
                'String' { $property.Value }
                'Array'  { $property.Value.EnumerateArray() }
                default  { throw "Expected an address or an address array for '$route'." }
            }
            $addresses = @(foreach ($element in $elements) {
                if ($element.ValueKind -ne 'String') { throw "Expected addresses as strings for '$route'." }
                Get-MailboxAddress $element.GetString()
            })
            if (!$addresses.Count) { throw "Empty recipient list for '$route'." }
            $routes[$route] = @($addresses | Sort-Object -Unique)
        }
        if (!$routes.Count) { throw 'Configure at least one recipient mapping.' }
        $routes
    } finally { $document.Dispose() }
}

function Connect-GraphSession {
    try { Import-Module -Name Microsoft.Graph.Authentication -ErrorAction Stop }
    catch { throw "Install the Microsoft.Graph.Authentication module and run the script again. $($_.Exception.Message)" }
    $connectParameters = @{ NoWelcome = $true; ErrorAction = 'Stop' }
    if ($TenantId) { $connectParameters['TenantId'] = $TenantId }
    if ($ClientId) { $connectParameters['ClientId'] = $ClientId }
    if ($CertificateThumbprint) {
        $connectParameters['CertificateThumbprint'] = $CertificateThumbprint
        Connect-MgGraph @connectParameters
        $Script:GraphConnectedByScript = $true
    } else {
        $connectParameters['Scopes'] = @('DeviceManagementManagedDevices.Read.All', 'Device.Read.All')
        Connect-MgGraph @connectParameters
    }
    $graphContext = Get-MgContext
    if (!$graphContext) { throw 'Connect-MgGraph did not establish a Microsoft Graph context.' }
    Write-Log -Message "Connected to Microsoft Graph. Tenant $($graphContext.TenantId), authentication $($graphContext.AuthType), client $($graphContext.ClientId)." -Component 'Connect'
}

function Get-CleanupPlatform {
    param($Device)
    if ($Device.managementAgent -eq 'intuneAosp' -or $Device.deviceEnrollmentType -like 'androidAOSP*' -or $Device.deviceType -eq 'androidnGMS') { return 'androidAOSP' }
    if ($Device.deviceEnrollmentType -in 'androidEnterpriseDedicatedDevice','androidEnterpriseFullyManaged','androidEnterpriseCorporateWorkProfile') {
        return 'androidDedicatedAndFullyManagedCorporateOwnedWorkProfile'
    }
    switch ($Device.deviceType) {
        'androidForWork' { return 'androidPersonallyOwnedWorkProfile' }
        'android'        { return 'androidDeviceAdministrator' }
        'holoLens'       { return 'windowsHolographic' }
        'visionOS'       { return 'visionOS' }
        'tvOS'           { return 'tvOS' }
    }
    switch ($Device.operatingSystem) {
        { $_ -in 'iOS','iPadOS' } { return 'ios' }
        { $_ -in 'Windows','macOS','ChromeOS','visionOS','tvOS','Windows Holographic' } { return ($_ -replace ' ', '') }
    }
    # Insufficient evidence for a platform-specific rule; an all-platform rule may still apply.
    return ''
}

function Get-CleanupCandidate {
    param($Device, [hashtable]$Thresholds, [datetimeoffset]$AsOf, [int]$LeadDays)
    if ($Device.managementAgent -eq 'jamf') { return }
    $platformKey = Get-CleanupPlatform $Device
    $days = $Thresholds['all']
    if (!$platformKey -and ($Thresholds.Count -gt 1 -or $null -eq $days)) {
        Write-ForecastWarning "No specific platform match for Intune device $($Device.id) ($($Device.operatingSystem), $($Device.deviceType), $($Device.deviceEnrollmentType)); only an all-platform rule can be evaluated."
    }
    if ($platformKey -and $Thresholds.ContainsKey($platformKey) -and
        ($null -eq $days -or $Thresholds[$platformKey] -lt $days)) { $days = $Thresholds[$platformKey] }
    if ($null -eq $days) { return }
    if (!$Device.lastSyncDateTime) { Write-ForecastWarning "Missing check-in: $($Device.id)."; return }
    try { $syncUtc = ([datetimeoffset]$Device.lastSyncDateTime).ToUniversalTime() }
    catch { Write-ForecastWarning "Invalid check-in: $($Device.id)."; return }
    if ($syncUtc.Year -le 1 -or $syncUtc -gt $AsOf) { Write-ForecastWarning "Unusable check-in: $($Device.id)."; return }
    $dueUtc = $syncUtc.AddDays($days)
    if ($dueUtc -gt $AsOf.AddDays($LeadDays)) { return }
    [pscustomobject]@{
        ManagedDeviceId = $Device.id; DeviceName = $Device.deviceName; OS = $Device.operatingSystem
        EntraDeviceId = $Device.azureADDeviceId; LastSyncUtc = $syncUtc; CleanupDays = $days
        DueUtc = $dueUtc; Status = $(if ($dueUtc -le $AsOf) { 'Due' } else { 'Upcoming' })
    }
}

function Get-AttributeLookup {
    param([string[]]$DeviceKeys)
    $lookup = @{}
    if ($DeviceKeys.Count) {
        $requests = @(foreach ($deviceKey in $DeviceKeys) {
            @{ id = $deviceKey; method = 'GET'; url = "/devices(deviceId='$deviceKey')?`$select=deviceId,extensionAttributes" }
        })
        $results = @(Invoke-GraphBatchWithRetry -Requests $requests -BatchUri "$Script:GraphRoot/v1.0/`$batch")
        foreach ($result in $results) {
            if ($lookup.ContainsKey($result.Id)) { throw "Duplicate Entra response for $($result.Id)." }
            if ($result.Status -eq 404) { $lookup[$result.Id] = $null; continue }
            if ($result.Status -ne 200) { throw "Entra lookup for $($result.Id) returned HTTP $($result.Status)." }
            if ($result.Body.deviceId -ne $result.Id) { throw "Mismatched Entra deviceId for $($result.Id)." }
            $lookup[$result.Id] = $result.Body.extensionAttributes
        }
        foreach ($deviceKey in $DeviceKeys) { if (!$lookup.ContainsKey($deviceKey)) { throw "Missing Entra response for $deviceKey." } }
    }
    $lookup
}

function New-SmtpClient {
    $smtpClient = [System.Net.Mail.SmtpClient]::new($SmtpServer, $SmtpPort)
    $smtpClient.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network
    # EnableSsl makes System.Net.Mail require STARTTLS and validate the server certificate.
    $smtpClient.EnableSsl = $SmtpEncryption -eq 'StartTls'
    if ($SmtpCredential) {
        $smtpClient.Credentials = $SmtpCredential.GetNetworkCredential()
    } elseif ($UseDefaultSmtpCredentials) {
        $smtpClient.UseDefaultCredentials = $true
    }
    $smtpClient
}

function Send-CleanupDigest {
    param([string]$Recipient, $Rows, [System.Net.Mail.SmtpClient]$SmtpClient)
    $lines = foreach ($row in $Rows) {
        '{0} | {1} | {2} | {3:u} | {4:u} | {5} | {6}' -f ($row.DeviceName -replace '[\r\n|]', ' '),
            $row.OS, $row.ManagedDeviceId, $row.LastSyncUtc, $row.DueUtc, $row.CleanupDays, $row.Status
    }
    $text = "Intune cleanup forecast as of $($Script:RunUtc.ToString('u')). A new device check-in changes eligibility.`r`n" +
        "Cleanup hides an inactive Intune record. No devices were changed by this alert.`r`n`r`n" +
        "Device | OS | Intune ID | Last check-in UTC | Eligible UTC | Rule days | Status`r`n" + ($lines -join "`r`n")
    $mailMessage = [System.Net.Mail.MailMessage]::new($Script:SenderAddress, $Recipient)
    try {
        $mailMessage.Subject = "Intune cleanup forecast: $($Rows.Count) device(s)"
        $mailMessage.SubjectEncoding = [System.Text.Encoding]::UTF8
        $mailMessage.Body = $text
        $mailMessage.BodyEncoding = [System.Text.Encoding]::UTF8
        $mailMessage.IsBodyHtml = $false
        $SmtpClient.Send($mailMessage)
    } finally { $mailMessage.Dispose() }
}

function Invoke-CleanupForecast {
    $ruleUri = "$Script:GraphRoot/beta/deviceManagement/managedDeviceCleanupRules?`$select=deviceCleanupRulePlatformType,deviceInactivityBeforeRetirementInDays"
    $thresholds = @{}
    foreach ($rule in (Get-GraphPagedCollection -Uri $ruleUri)) {
        $platform = [string]$rule.deviceCleanupRulePlatformType
        $period = [int]$rule.deviceInactivityBeforeRetirementInDays
        if (!$platform -or $period -lt 30 -or $period -gt 270) { throw "Unexpected cleanup rule: platform '$platform', interval $period." }
        if (!$thresholds.ContainsKey($platform) -or $period -lt $thresholds[$platform]) { $thresholds[$platform] = $period }
    }
    if (!$thresholds.Count) { Write-ForecastWarning 'No Intune cleanup rules configured. No email submitted.'; return }
    $minimumDays = ($thresholds.Values | Measure-Object -Minimum).Minimum
    # Graph documents lt/gt for lastSyncDateTime. Recheck the inclusive boundary locally.
    $cutoff = $Script:RunUtc.AddDays(-$minimumDays + $NotifyBeforeDays).AddSeconds(1).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $deviceUri = "$Script:GraphRoot/beta/deviceManagement/managedDevices?`$filter=lastSyncDateTime lt $cutoff&`$select=id,deviceName,azureADDeviceId,operatingSystem,deviceType,deviceEnrollmentType,managementAgent,lastSyncDateTime"
    $candidates = @{}
    $deviceKeys = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($device in (Get-GraphPagedCollection -Uri $deviceUri)) {
        $candidate = Get-CleanupCandidate $device $thresholds $Script:RunUtc $NotifyBeforeDays
        if (!$candidate) { continue }
        if (!$candidate.ManagedDeviceId) { throw 'Intune returned a candidate without a managed device ID.' }
        $candidates[$candidate.ManagedDeviceId] = $candidate
        $parsedId = [guid]::Empty
        if ([guid]::TryParse([string]$candidate.EntraDeviceId, [ref]$parsedId) -and $parsedId -ne [guid]::Empty) {
            $candidate.EntraDeviceId = $parsedId.ToString()
            [void]$deviceKeys.Add($candidate.EntraDeviceId)
        }
    }
    $lookup = Get-AttributeLookup -DeviceKeys @($deviceKeys)
    $digests = @{}
    $unrouted = 0
    foreach ($row in $candidates.Values) {
        $attributes = $lookup[[string]$row.EntraDeviceId]
        $routeValue = ([string]$attributes.$Script:AttributeName).Trim()
        if (!$routeValue -or !$Script:RecipientRoutes.ContainsKey($routeValue)) {
            $unrouted++
            $reason = if (!$lookup.ContainsKey([string]$row.EntraDeviceId)) { 'missing or invalid Intune azureADDeviceId' }
                elseif ($null -eq $attributes) { 'no Entra match or no extension attributes' }
                elseif (!$routeValue) { "blank $Script:AttributeName" }
                else { "unmapped $Script:AttributeName" }
            Write-ForecastWarning "No recipient for Intune device $($row.ManagedDeviceId): $reason."
            continue
        }
        foreach ($address in $Script:RecipientRoutes[$routeValue]) {
            if (!$digests.ContainsKey($address)) { $digests[$address] = [System.Collections.Generic.List[object]]::new() }
            $digests[$address].Add($row)
        }
    }
    $smtpClient = $null
    try {
        foreach ($address in ($digests.Keys | Sort-Object)) {
            $rows = @($digests[$address] | Sort-Object DueUtc, ManagedDeviceId)
            if ($Mode -eq 'Preview') {
                $rows | Select-Object @{n='Recipient';e={$address}}, DeviceName, OS, ManagedDeviceId, LastSyncUtc, DueUtc, CleanupDays, Status
            } else {
                if (!$smtpClient) { $smtpClient = New-SmtpClient }
                Send-CleanupDigest -Recipient $address -Rows $rows -SmtpClient $smtpClient
                Write-Log -Message "Exchange server $SmtpServer accepted the digest for $address ($($rows.Count) devices)." -Component 'Mail'
                [pscustomobject]@{ Recipient = $address; Devices = $rows.Count; SmtpServer = $SmtpServer; Status = 'Submitted' }
            }
        }
    } finally {
        if ($smtpClient) { $smtpClient.Dispose() }
    }
    Write-Log -Message "Mode=$Mode; candidates=$($candidates.Count); unrouted=$unrouted; recipient digests=$($digests.Count)." -Component 'Forecast'
}

# Main
$savedErrorActionPreference = $ErrorActionPreference
$isGraphRetryReady = $false
try {
    $ErrorActionPreference = 'Stop'
    Initialize-Script
    Write-Log -Message "Started. Mode $Mode, NotifyBeforeDays $NotifyBeforeDays, $Script:AttributeName, SMTP $($SmtpServer):$SmtpPort ($SmtpEncryption)." -Component 'Main'
    Connect-GraphSession
    Initialize-GraphRetry -ScriptType Script -Transport MgGraphRequest
    $isGraphRetryReady = $true
    Invoke-CleanupForecast
    Write-Log -Message 'Finished.' -Component 'Main'
} catch {
    Write-Log -Message "Stopped: $($_.Exception.Message)" -Component 'Main' -Type 3
    throw
} finally {
    if ($isGraphRetryReady) { Write-GraphRetrySummary }
    if ($Script:GraphConnectedByScript) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue }
    $ErrorActionPreference = $savedErrorActionPreference
}
