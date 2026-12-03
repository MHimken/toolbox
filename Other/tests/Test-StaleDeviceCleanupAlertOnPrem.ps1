<#
.SYNOPSIS
    Offline checks for the on-premises stale-device forecast. Run in a fresh PowerShell 7.4 process.
.DESCRIPTION
    Uses synthetic Intune and Entra records. SMTP messages go to a temporary pickup directory and
    are decoded from the written MIME files. The complete script then runs with stubbed
    Microsoft.Graph.Authentication commands, and a Send run targets a closed loopback port to check
    failure handling. No Microsoft Graph endpoint, identity endpoint, or mail server is contacted.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$sourcePath = Join-Path $PSScriptRoot '..\Send-StaleDeviceCleanupAlertOnPrem.ps1'
$parseIssues = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$parseIssues)
if ($parseIssues.Count) { throw ($parseIssues -join "`n") }
$names = 'Write-Log','Initialize-Script','Write-ForecastWarning','Get-MailboxAddress','ConvertTo-RecipientMap',
    'Get-CleanupPlatform','Get-CleanupCandidate','Get-AttributeLookup','New-SmtpClient','Send-CleanupDigest','Invoke-CleanupForecast'
foreach ($definition in $ast.EndBlock.Statements) {
    if ($definition -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -in $names) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Reason)
    if (!$Condition) { throw $Reason }
}
function Assert-Throws {
    param([scriptblock]$Action, [string]$ExpectedText, [string]$Reason)
    $failureMessage = $null
    try { & $Action } catch { $failureMessage = $_.Exception.Message }
    Assert-True ($failureMessage -and $failureMessage.Contains($ExpectedText)) "$Reason Actual: '$failureMessage'."
}
function Initialize-TestScript {
    # The script parameter $LogFile and $Script:LogFile share one variable in this scope.
    $script:LogFile = $null
    Initialize-Script
}
function Get-GraphPagedCollection {
    param($Uri)
    if ($Uri -like '*/managedDeviceCleanupRules?*') { return $script:ruleFixture }
    if ($Uri -like '*/managedDevices?*') { return $script:inventoryFixture }
    throw "Unexpected collection URI: $Uri"
}
function Invoke-GraphBatchWithRetry {
    param($Requests, $BatchUri)
    foreach ($item in $Requests) {
        Assert-True ($item.url -ceq "/devices(deviceId='$($item.id)')?`$select=deviceId,extensionAttributes") 'Wrong Entra join or select.'
        Assert-True ($script:directoryFixture.ContainsKey($item.id)) 'Looked up an unrelated device or used the Intune ID.'
        $record = $script:directoryFixture[$item.id]
        if ($null -eq $record) { [pscustomobject]@{Id=$item.id; Status=404}; continue }
        [pscustomobject]@{Id=$item.id; Status=200; Body=$record}
    }
}
function Get-PickupMessage {
    param([string]$Directory)
    foreach ($file in (Get-ChildItem -LiteralPath $Directory -Filter '*.eml')) {
        $raw = Get-Content -LiteralPath $file.FullName -Raw
        $headerText, $bodyText = $raw -split "`r`n`r`n", 2
        $headers = @{}
        foreach ($line in ($headerText -split "`r`n")) {
            $name, $value = $line -split ': ', 2
            $headers[$name] = $value
        }
        Assert-True ($headers['Content-Transfer-Encoding'] -eq 'base64') 'Unexpected transfer encoding.'
        [pscustomobject]@{
            Headers = $headers
            Body    = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String(($bodyText -replace '\s', '')))
        }
    }
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("CleanupAlertOnPrem-" + [guid]::NewGuid())
$null = New-Item -Path $testRoot -ItemType Directory
try {
    $LogPath = Join-Path $testRoot 'logs'
    $LogFile = $null
    $Mode = 'Preview'
    $ExtensionAttributeNumber = 4
    $NotifyBeforeDays = 7
    $SenderAddress = 'sender@example.org'
    $SmtpServer = 'mail.example.org'
    $SmtpPort = 25
    $SmtpEncryption = 'StartTls'
    $SmtpCredential = $null
    $UseDefaultSmtpCredentials = $false
    $TenantId = $null
    $ClientId = $null
    $CertificateThumbprint = $null
    $RecipientMapJson = '{"Berlin":["berlin@example.org","BERLIN@example.org","shared@example.org"],"Paris":"paris@example.org"}'

    Initialize-TestScript
    Assert-True ($script:LogFile -like (Join-Path $LogPath 'Send-StaleDeviceCleanupAlertOnPrem_*.log')) 'Unexpected log file path.'

    $SmtpPort = 465
    Assert-Throws { Initialize-TestScript } 'implicit TLS' 'Port 465 was accepted.'
    $SmtpPort = 587
    $SmtpCredential = [pscredential]::new('relay@example.org', (ConvertTo-SecureString 'offline-placeholder' -AsPlainText -Force))
    $SmtpEncryption = 'None'
    Assert-Throws { Initialize-TestScript } 'requires SmtpEncryption StartTls' 'Credential without STARTTLS was accepted.'
    $SmtpEncryption = 'StartTls'
    $UseDefaultSmtpCredentials = $true
    Assert-Throws { Initialize-TestScript } 'either SmtpCredential or UseDefaultSmtpCredentials' 'Two SMTP authentication methods were accepted.'
    $UseDefaultSmtpCredentials = $false
    $SmtpServer = 'mail server'
    Assert-Throws { Initialize-TestScript } 'not a valid host name' 'Invalid SMTP host was accepted.'
    $SmtpServer = 'mail.example.org'
    $CertificateThumbprint = '0123456789ABCDEF0123456789ABCDEF01234567'
    Assert-Throws { Initialize-TestScript } 'requires TenantId and ClientId' 'Certificate sign-in without tenant and client was accepted.'
    $CertificateThumbprint = $null
    $SenderAddress = 'Sender <sender@example.org>'
    Assert-Throws { Initialize-TestScript } 'single plain mailbox address' 'Display-name sender was accepted.'
    $SenderAddress = 'sender@example.org'

    $smtpClient = New-SmtpClient
    try {
        Assert-True ($smtpClient.Host -eq 'mail.example.org' -and $smtpClient.Port -eq 587 -and $smtpClient.EnableSsl) 'Configured server, port, or STARTTLS not applied.'
        Assert-True ($smtpClient.Credentials.UserName -eq 'relay@example.org' -and !$smtpClient.UseDefaultCredentials) 'Explicit SMTP credential not applied.'
    } finally { $smtpClient.Dispose() }
    $SmtpCredential = $null
    $UseDefaultSmtpCredentials = $true
    $smtpClient = New-SmtpClient
    try { Assert-True ($smtpClient.UseDefaultCredentials) 'Integrated Windows authentication not applied.' } finally { $smtpClient.Dispose() }
    $UseDefaultSmtpCredentials = $false
    $SmtpEncryption = 'None'
    $SmtpPort = 25
    $smtpClient = New-SmtpClient
    try { Assert-True (!$smtpClient.EnableSsl -and $null -eq $smtpClient.Credentials) 'Anonymous unencrypted client is misconfigured.' } finally { $smtpClient.Dispose() }

    Initialize-TestScript
    $script:RunUtc = [datetimeoffset]'2026-01-31T12:00:00Z'
    $script:ruleFixture = @(
        @{deviceCleanupRulePlatformType='all'; deviceInactivityBeforeRetirementInDays=90}
        @{deviceCleanupRulePlatformType='windows'; deviceInactivityBeforeRetirementInDays=30}
    )
    $script:directoryFixture = @{}
    $script:inventoryFixture = @(foreach ($entry in @(
        @{name='Berlin-Laptop'; age=23; os='Windows'; value=' berlin '}
        @{name='Paris-Mac'; age=90; os='macOS'; value='Paris'}
        @{name='Too-Recent'; age=22; os='Windows'; value='Berlin'}
        @{name='Jamf-Mac'; age=95; os='macOS'; value='Paris'; agent='jamf'}
        @{name='No-Directory-Record'; age=30; os='Windows'; missing=$true}
        @{name='Unmapped'; age=31; os='Windows'; value='unlisted'}
    )) {
        $directoryKey = [guid]::NewGuid().ToString()
        if ($entry.name -notin 'Too-Recent','Jamf-Mac') {
            $script:directoryFixture[$directoryKey] = if (!$entry.missing) {
                @{id=[guid]::NewGuid().ToString(); deviceId=$directoryKey; extensionAttributes=@{extensionAttribute3='wrong'; extensionAttribute4=$entry.value}}
            }
        }
        @{id=[guid]::NewGuid().ToString(); deviceName=$entry.name; azureADDeviceId=$directoryKey;
            operatingSystem=$entry.os; managementAgent=$entry.agent; lastSyncDateTime=$script:RunUtc.AddDays(-$entry.age)}
    })

    $pickupDirectory = Join-Path $testRoot 'pickup'
    $null = New-Item -Path $pickupDirectory -ItemType Directory
    $script:smtpClientsCreated = 0
    function New-SmtpClient {
        $script:smtpClientsCreated++
        $pickupClient = [System.Net.Mail.SmtpClient]::new('localhost')
        $pickupClient.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::SpecifiedPickupDirectory
        $pickupClient.PickupDirectoryLocation = $pickupDirectory
        $pickupClient
    }

    $rows = @(Invoke-CleanupForecast 3>$null)
    Assert-True ($rows.Count -eq 3 -and $script:smtpClientsCreated -eq 0) 'Preview must return three routed rows and create no SMTP client.'
    Assert-True (@(Get-ChildItem -LiteralPath $pickupDirectory).Count -eq 0) 'Preview wrote mail.'
    $berlin = @($rows | Where-Object DeviceName -eq 'Berlin-Laptop')
    $paris = @($rows | Where-Object DeviceName -eq 'Paris-Mac')
    Assert-True ($berlin.Count -eq 2 -and 'shared@example.org' -in $berlin.Recipient -and 'berlin@example.org' -in $berlin.Recipient) 'Berlin routing or deduplication is wrong.'
    Assert-True ($berlin[0].Status -eq 'Upcoming' -and $berlin[0].DueUtc -eq $script:RunUtc.AddDays(7)) 'Inclusive warning boundary or shorter rule is wrong.'
    Assert-True ($paris.Count -eq 1 -and $paris[0].Recipient -eq 'paris@example.org' -and $paris[0].Status -eq 'Due') 'Paris routing or all-platform threshold is wrong.'

    $Mode = 'Send'
    $sendResults = @(Invoke-CleanupForecast 3>$null)
    Assert-True ($script:smtpClientsCreated -eq 1) 'Expected one SMTP client per run.'
    Assert-True ($sendResults.Count -eq 3 -and @($sendResults | Where-Object Status -ne 'Submitted').Count -eq 0) 'Expected three submitted results.'
    $messages = @(Get-PickupMessage -Directory $pickupDirectory)
    Assert-True ($messages.Count -eq 3) 'Expected one message per distinct address.'
    Assert-True (((@($messages | ForEach-Object { $_.Headers['To'] }) | Sort-Object) -join ',') -eq 'berlin@example.org,paris@example.org,shared@example.org') 'Wrong recipient set.'
    foreach ($message in $messages) {
        $recipient = $message.Headers['To']
        Assert-True ($message.Headers['X-Receiver'] -eq $recipient -and !$message.Headers.ContainsKey('Cc') -and !$message.Headers.ContainsKey('Bcc')) 'Message has another envelope or header recipient.'
        Assert-True ($message.Headers['From'] -eq 'sender@example.org' -and $message.Headers['X-Sender'] -eq 'sender@example.org') 'Wrong sender.'
        Assert-True ($message.Headers['Subject'] -eq 'Intune cleanup forecast: 1 device(s)') 'Unexpected subject.'
        $forParis = $recipient -eq 'paris@example.org'
        Assert-True ($message.Body.Contains('Paris-Mac') -eq $forParis -and $message.Body.Contains('Berlin-Laptop') -ne $forParis) 'Digest contains another route or omits its own.'
        Assert-True ($message.Body -notmatch 'Unmapped|No-Directory-Record|Too-Recent|Jamf-Mac') 'Ineligible or unrouted device disclosed.'
    }
    $script:inventoryFixture = @()
    $null = Invoke-CleanupForecast 3>$null
    Assert-True ($script:smtpClientsCreated -eq 1 -and @(Get-PickupMessage -Directory $pickupDirectory).Count -eq 3) 'Empty inventory triggered mail.'
    $logText = Get-Content -LiteralPath $script:LogFile -Raw
    Assert-True ($logText.Contains('unmapped extensionAttribute4') -and $logText.Contains('accepted the digest for paris@example.org')) 'Expected warnings and submissions in the log.'
    Write-Output 'Passed SMTP configuration, forecast, Entra join, preview, and message-isolation checks.'

    $standaloneDirectory = Join-Path $testRoot 'standalone'
    $null = New-Item -Path $standaloneDirectory -ItemType Directory
    $standalonePath = Join-Path $standaloneDirectory 'Send-StaleDeviceCleanupAlertOnPrem.ps1'
    Copy-Item -LiteralPath $sourcePath -Destination $standalonePath
    $script:inventoryFixture = @(foreach ($deviceFixture in @(
        @{name='Berlin-Laptop'; age=23; os='Windows'; key='11111111-1111-1111-1111-111111111111'}
        @{name='Paris-Mac'; age=90; os='macOS'; key='22222222-2222-2222-2222-222222222222'}
    )) {
        @{id=[guid]::NewGuid().ToString(); deviceName=$deviceFixture.name; azureADDeviceId=$deviceFixture.key;
            operatingSystem=$deviceFixture.os; lastSyncDateTime=[datetimeoffset]::UtcNow.AddDays(-$deviceFixture.age).AddMinutes(-1)}
    })
    $script:directoryFixture = @{
        '11111111-1111-1111-1111-111111111111' = @{deviceId='11111111-1111-1111-1111-111111111111'; extensionAttributes=@{extensionAttribute4='Berlin'}}
        '22222222-2222-2222-2222-222222222222' = @{deviceId='22222222-2222-2222-2222-222222222222'; extensionAttributes=@{extensionAttribute4='Paris'}}
    }
    $script:graphCalls = [System.Collections.Generic.List[string]]::new()

    & {
        function Import-Module { $graphCalls.Add("Import-Module $($args -join ' ')") }
        function Connect-MgGraph {
            param($TenantId, $ClientId, $CertificateThumbprint, $Scopes, [switch]$NoWelcome, $ErrorAction)
            $graphCalls.Add("Connect-MgGraph tenant=$TenantId client=$ClientId certificate=$CertificateThumbprint scopes=$($Scopes -join ',')")
        }
        function Get-MgContext { [pscustomobject]@{TenantId='offline-tenant'; ClientId='offline-client'; AuthType='AppOnly'} }
        function Disconnect-MgGraph { $graphCalls.Add('Disconnect-MgGraph') }
        function Set-MgRequestContext { param($MaxRetry) $graphCalls.Add("Set-MgRequestContext $MaxRetry") }
        function Invoke-MgGraphRequest {
            param($Method, $Uri, $Headers, $Body, $ContentType, $OutputType, $ErrorAction,
                [switch]$SkipHttpErrorCheck, $StatusCodeVariable, $ResponseHeadersVariable)
            Assert-True ([string]$Uri -like 'https://graph.microsoft.com/*') 'Unexpected transport target.'
            Assert-True ($SkipHttpErrorCheck -and $StatusCodeVariable -and $ResponseHeadersVariable -and $OutputType -eq 'PSObject') 'Graph request bypassed the retry transport.'
            $graphCalls.Add("$Method $Uri")
            Set-Variable -Name $StatusCodeVariable -Value 200 -Scope 1
            Set-Variable -Name $ResponseHeadersVariable -Value @{} -Scope 1
            if ($Method -eq 'GET' -and [string]$Uri -like '*/managedDeviceCleanupRules?*') { return @{value=$ruleFixture} }
            if ($Method -eq 'GET' -and [string]$Uri -like '*/managedDevices?*') { return @{value=$inventoryFixture} }
            if ($Method -eq 'POST' -and [string]$Uri -eq 'https://graph.microsoft.com/v1.0/$batch') {
                $batch = ConvertFrom-Json $Body
                return @{responses=@(foreach ($request in $batch.requests) {
                    $record = $directoryFixture[$request.id]
                    if ($null -eq $record) { @{id=$request.id; status=404}; continue }
                    @{id=$request.id; status=200; body=$record}
                })}
            }
            throw "Unexpected offline request: $Method $Uri"
        }

        $settings = @{
            TenantId                 = 'offline.example.org'
            ClientId                 = '00000000-0000-0000-0000-000000000001'
            CertificateThumbprint    = '0123456789ABCDEF0123456789ABCDEF01234567'
            NotifyBeforeDays         = 7
            ExtensionAttributeNumber = 4
            RecipientMapJson         = '{"Berlin":"berlin@example.org","Paris":"paris@example.org"}'
            SenderAddress            = 'sender@example.org'
            SmtpServer               = '127.0.0.1'
            SmtpEncryption           = 'None'
            LogPath                  = (Join-Path $testRoot 'standalone-logs')
            Mode                     = 'Preview'
        }
        Push-Location -LiteralPath $standaloneDirectory
        try {
            & {
                $originalPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    $result = @(& $standalonePath @settings)
                    Assert-True ($ErrorActionPreference -eq 'Continue') 'Script did not restore the caller error preference.'
                    Assert-True ($result.Count -eq 2 -and @($result | Where-Object { $_ -is [string] }).Count -eq 0) 'Standalone preview must return only the two routed rows.'
                    Assert-True ($script:graphCalls -contains 'Connect-MgGraph tenant=offline.example.org client=00000000-0000-0000-0000-000000000001 certificate=0123456789ABCDEF0123456789ABCDEF01234567 scopes=') 'Certificate sign-in not used.'
                    Assert-True ($script:graphCalls -contains 'Set-MgRequestContext 0') 'SDK retry handler was not disabled.'
                    Assert-True (@($script:graphCalls | Where-Object { $_ -like 'GET *' -or $_ -like 'POST *' }).Count -eq 3) 'Standalone run did not use collection and batch wrappers.'
                    Assert-True ($script:graphCalls[-1] -eq 'Disconnect-MgGraph') 'App-only session was not disconnected.'
                    $standaloneLog = Get-Content -Path (Join-Path $settings.LogPath '*.log') -Raw
                    Assert-True ($standaloneLog.Contains('Graph retry summary') -and $standaloneLog.Contains('Finished.')) 'Expected the retry summary and completion in the log.'
                } finally { $ErrorActionPreference = $originalPreference }
            }

            $closedPortListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $closedPortListener.Start()
            $closedPort = ([System.Net.IPEndPoint]$closedPortListener.LocalEndpoint).Port
            $closedPortListener.Stop()
            $script:graphCalls.Clear()
            $settings['Mode'] = 'Send'
            $settings['SmtpPort'] = $closedPort
            $settings['LogPath'] = Join-Path $testRoot 'failure-logs'
            & {
                $originalPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    $failureMessage = $null
                    try { & $standalonePath @settings | Out-Null }
                    catch { $failureMessage = $_.Exception.Message }
                    Assert-True ($failureMessage -like '*Failure sending mail*') "SMTP connection failure was swallowed or changed. Actual: '$failureMessage'."
                    Assert-True ($ErrorActionPreference -eq 'Continue') 'Script did not restore error preference after failure.'
                    Assert-True ($script:graphCalls[-1] -eq 'Disconnect-MgGraph') 'App-only session was not disconnected after failure.'
                    $failureLog = Get-Content -Path (Join-Path $settings.LogPath '*.log') -Raw
                    Assert-True ($failureLog -match 'Stopped: .+type="3"' -and $failureLog.Contains('Graph retry summary')) 'Failure or retry summary missing from the log.'
                } finally { $ErrorActionPreference = $originalPreference }
            }
        } finally { Pop-Location }
    }
    Write-Output 'Passed isolated standalone execution, certificate sign-in, SMTP failure, and preference-restoration checks.'
} finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
