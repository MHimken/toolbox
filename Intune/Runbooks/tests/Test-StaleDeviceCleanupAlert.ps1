<#
.SYNOPSIS
    Offline checks for the stale-device forecast. Run in a fresh PowerShell 7.4 process.
.DESCRIPTION
    Uses synthetic Intune and Entra records for focused forecast checks, then runs an
    isolated copy of the complete runbook with a mocked Invoke-RestMethod. No identity
    endpoint, Microsoft Graph endpoint, or mail service is contacted.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$sourcePath = Join-Path $PSScriptRoot '..\Send-StaleDeviceCleanupAlert.ps1'
$parseIssues = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$parseIssues)
if ($parseIssues.Count) { throw ($parseIssues -join "`n") }
$names = 'Initialize-Script','Get-MailboxAddress','ConvertTo-RecipientMap','Get-CleanupPlatform',
    'Get-CleanupCandidate','Get-AttributeLookup','Invoke-CleanupForecast','Send-CleanupDigest'
foreach ($definition in $ast.EndBlock.Statements) {
    if ($definition -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -in $names) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Reason)
    if (!$Condition) { throw $Reason }
}
function Get-GraphPagedCollection {
    param($Uri, $Headers)
    if ($Uri -like '*/managedDeviceCleanupRules?*') { return $script:ruleFixture }
    if ($Uri -like '*/managedDevices?*') { return $script:inventoryFixture }
    throw "Unexpected collection URI: $Uri"
}
function Invoke-GraphBatchWithRetry {
    param($Requests, $BatchUri, $Headers)
    foreach ($item in $Requests) {
        Assert-True ($item.url -ceq "/devices(deviceId='$($item.id)')?`$select=deviceId,extensionAttributes") 'Wrong Entra join or select.'
        Assert-True ($script:directoryFixture.ContainsKey($item.id)) 'Looked up an unrelated device or used the Intune ID.'
        $record = $script:directoryFixture[$item.id]
        if ($null -eq $record) { @{id=$item.id; status=404}; continue }
        @{id=$item.id; status=200; body=$record}
    }
}
function Invoke-GraphRequestWithRetry {
    param($Method, $Uri, $Headers, $ContentType, $Body)
    Assert-True ($Method -ceq 'POST' -and $Uri -eq $script:MailUri) 'Unexpected write request.'
    $script:submissions.Add((ConvertFrom-Json $Body))
}

$Mode = 'Preview'
$ExtensionAttributeNumber = 4
$NotifyBeforeDays = 7
$SenderUPN = 'sender@example.org'
$RecipientMapJson = '{"Berlin":["berlin@example.org","BERLIN@example.org","shared@example.org"],"Paris":"paris@example.org"}'
Initialize-Script
$script:RunUtc = [datetimeoffset]'2026-01-31T12:00:00Z'
$script:ruleFixture = @(
    @{deviceCleanupRulePlatformType='all'; deviceInactivityBeforeRetirementInDays=90}
    @{deviceCleanupRulePlatformType='windows'; deviceInactivityBeforeRetirementInDays=30}
)
$script:submissions = [System.Collections.Generic.List[object]]::new()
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
$rows = @(Invoke-CleanupForecast -Headers @{} | Where-Object { $_ -isnot [string] })
Assert-True ($rows.Count -eq 3 -and $script:submissions.Count -eq 0) 'Preview must return three routed rows and submit nothing.'
$berlin = @($rows | Where-Object DeviceName -eq 'Berlin-Laptop')
$paris = @($rows | Where-Object DeviceName -eq 'Paris-Mac')
Assert-True ($berlin.Count -eq 2 -and 'shared@example.org' -in $berlin.Recipient -and 'berlin@example.org' -in $berlin.Recipient) 'Berlin routing or deduplication is wrong.'
Assert-True ($berlin[0].Status -eq 'Upcoming' -and $berlin[0].DueUtc -eq $script:RunUtc.AddDays(7)) 'Inclusive warning boundary or shorter rule is wrong.'
Assert-True ($paris.Count -eq 1 -and $paris[0].Recipient -eq 'paris@example.org' -and $paris[0].Status -eq 'Due') 'Paris routing or all-platform threshold is wrong.'

$Mode = 'Send'
Invoke-CleanupForecast -Headers @{} | Out-Null
Assert-True ($script:submissions.Count -eq 3) 'Expected one digest per distinct address.'
foreach ($submission in $script:submissions) {
    $recipients = $submission.message.toRecipients
    Assert-True ($recipients.Count -eq 1) 'Digest exposed another recipient.'
    $text = $submission.message.body.content
    $forParis = $recipients[0].emailAddress.address -eq 'paris@example.org'
    Assert-True ($text.Contains('Paris-Mac') -eq $forParis -and $text.Contains('Berlin-Laptop') -ne $forParis) 'Digest contains another route or omits its own.'
    Assert-True ($text -notmatch 'Unmapped|No-Directory-Record|Too-Recent|Jamf-Mac') 'Ineligible or unrouted device disclosed.'
}
$savedInventoryFixture = $script:inventoryFixture
$script:inventoryFixture = @()
Invoke-CleanupForecast -Headers @{} | Out-Null
Assert-True ($script:submissions.Count -eq 3) 'Empty inventory triggered mail.'
Write-Output 'Passed offline forecast, Entra join, preview, and message-isolation checks.'

$standaloneDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ("CleanupAlert-" + [guid]::NewGuid())
$standalonePath = Join-Path $standaloneDirectory 'Send-StaleDeviceCleanupAlert.ps1'
$savedIdentityEndpoint = $env:IDENTITY_ENDPOINT
$savedIdentityHeader = $env:IDENTITY_HEADER
try {
    $null = New-Item -Path $standaloneDirectory -ItemType Directory
    Copy-Item -LiteralPath $sourcePath -Destination $standalonePath
    $script:inventoryFixture = $savedInventoryFixture
    $clockOffset = [datetimeoffset]::UtcNow - $script:RunUtc
    foreach ($deviceFixture in $script:inventoryFixture) {
        $deviceFixture.lastSyncDateTime = $deviceFixture.lastSyncDateTime.Add($clockOffset)
    }
    $script:offlineGraphRequests = 0
    $script:rejectOfflineIdentity = $false
    $env:IDENTITY_ENDPOINT = 'https://offline.invalid/identity'
    $env:IDENTITY_HEADER = 'offline-placeholder'

    & {
        function Invoke-RestMethod {
            param($Method, $Uri, $Headers, $MaximumRedirection, $ErrorAction,
                [switch]$SkipHttpErrorCheck, $StatusCodeVariable, $ResponseHeadersVariable, $Body, $ContentType)
            if ([string]$Uri -like 'https://offline.invalid/identity?*') {
                if ($script:rejectOfflineIdentity) { throw 'Offline identity failure.' }
                return @{access_token='offline-placeholder'}
            }
            Assert-True ([string]$Uri -like 'https://graph.microsoft.com/*') 'Unexpected transport target.'
            Assert-True ($SkipHttpErrorCheck -and $StatusCodeVariable -and $ResponseHeadersVariable) 'Graph request bypassed the retry transport.'
            $script:offlineGraphRequests++
            Set-Variable -Name $StatusCodeVariable -Value 200 -Scope 1
            Set-Variable -Name $ResponseHeadersVariable -Value @{} -Scope 1
            if ($Method -eq 'GET' -and [string]$Uri -like '*/managedDeviceCleanupRules?*') {
                return @{value=$script:ruleFixture}
            }
            if ($Method -eq 'GET' -and [string]$Uri -like '*/managedDevices?*') {
                return @{value=$script:inventoryFixture}
            }
            if ($Method -eq 'POST' -and [string]$Uri -eq 'https://graph.microsoft.com/v1.0/$batch') {
                $batch = ConvertFrom-Json $Body
                return @{responses=@(foreach ($request in $batch.requests) {
                    $record = $script:directoryFixture[$request.id]
                    if ($null -eq $record) { @{id=$request.id; status=404}; continue }
                    @{id=$request.id; status=200; body=$record}
                })}
            }
            throw "Unexpected offline request: $Method $Uri"
        }

        $settings = @{
            NotifyBeforeDays = 7
            ExtensionAttributeNumber = 4
            RecipientMapJson = $RecipientMapJson
            SenderUPN = $SenderUPN
            Mode = 'Preview'
        }
        Push-Location -LiteralPath $standaloneDirectory
        try {
            & {
                $originalPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    $result = @(. $standalonePath @settings)
                    Assert-True ($ErrorActionPreference -eq 'Continue') 'Runbook did not restore the caller error preference.'
                    $previewRows = @($result | Where-Object { $_ -isnot [string] })
                    Assert-True ($previewRows.Count -eq 3) 'Standalone preview did not preserve recipient routing.'
                    Assert-True ($script:offlineGraphRequests -eq 3) 'Standalone run did not use collection and batch wrappers.'
                    Assert-True (@($result | Where-Object { $_ -is [string] -and $_ -like 'Graph retry summary*' }).Count -eq 1) 'Expected one retry summary.'
                } finally { $ErrorActionPreference = $originalPreference }
            }
            $script:rejectOfflineIdentity = $true
            & {
                $originalPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    $failureMessage = $null
                    try { . $standalonePath @settings | Out-Null }
                    catch { $failureMessage = $_.Exception.Message }
                    Assert-True ($failureMessage -eq 'Offline identity failure.') 'Identity failure was swallowed or changed.'
                    Assert-True ($ErrorActionPreference -eq 'Continue') 'Runbook did not restore error preference after failure.'
                } finally { $ErrorActionPreference = $originalPreference }
            }
        } finally { Pop-Location }
    }
    Write-Output 'Passed isolated standalone execution, embedded wrappers, and preference-restoration checks.'
} finally {
    $env:IDENTITY_ENDPOINT = $savedIdentityEndpoint
    $env:IDENTITY_HEADER = $savedIdentityHeader
    if (Test-Path -LiteralPath $standalonePath) { Remove-Item -LiteralPath $standalonePath }
    if (Test-Path -LiteralPath $standaloneDirectory) { Remove-Item -LiteralPath $standaloneDirectory }
}
