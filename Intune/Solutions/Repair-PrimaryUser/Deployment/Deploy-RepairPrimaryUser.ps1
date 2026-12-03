#Requires -Version 7.2
<#
.SYNOPSIS
    Deploys and schedules the Repair Primary User Azure Automation solution.
.DESCRIPTION
    Deploys the Azure foundation from Bicep, imports both PowerShell 7.2 runbooks, creates daily and
    weekly UTC schedules, and optionally grants the required Microsoft Graph application permissions
    to the Automation Account system-assigned managed identity. Saves configuration, resource IDs,
    and completed stages to a local JSON checkpoint so interrupted deployments can continue.
    Finds each runbook in the parent Runbooks folder first, then beside this deployment script. A resume
    without the runbook files verifies the runbooks that an earlier run imported.
    Imports the runbooks through the Azure Automation REST API and verifies that each published runbook
    declares its parameters. A resume imports a runbook again when its published parameters are missing,
    for example after Import-AzAutomationRunbook from Az.Automation 1.13.0 stored it as one line.
    Confirmation prompts continue only when YES is typed in capital letters.
    When the signed-in account cannot create Azure role assignments, for example with only the
    Contributor role, deploys everything else and prints the table role assignments that an
    administrator must create. A later -Resume verifies them and completes the deployment.
    Creates the Automation variables RepairPrimaryUser-ExcludedGroupIds and
    RepairPrimaryUser-ExcludedDeviceNamePrefixes, empty by default. Devices excluded through them,
    such as shared devices, never get a primary user, and an existing primary user is removed.
.PARAMETER ExcludedGroupIds
    Microsoft Entra group object IDs whose device members, including members of nested groups, never
    get a primary user. Accepts an array or a comma-separated list. Writes the Automation variable
    RepairPrimaryUser-ExcludedGroupIds. When omitted, the existing variable is kept. Use @() or an
    empty string to remove all group exclusions.
.PARAMETER ExcludedDeviceNamePrefixes
    Device name prefixes, such as KIOSK-, whose devices never get a primary user. Matching ignores
    case; a single trailing * is optional. Accepts an array or a comma-separated list. Writes the
    Automation variable RepairPrimaryUser-ExcludedDeviceNamePrefixes. When omitted, the existing
    variable is kept. Use @() or an empty string to remove all prefix exclusions.
.PARAMETER DeploymentStatePath
    Checkpoint file path. Defaults to .repair-primary-user-deployment-state.json beside this script.
.PARAMETER Resume
    Approves continuing a saved deployment without the confirmation prompt. Saved configuration is
    restored; explicitly supplied configuration must match it.
.PARAMETER ForceRecreate
    Replaces the checkpoint using the supplied configuration and reconciles all deployment stages.
    Does not delete Azure resources. Supply all required initial-deployment parameters.
.PARAMETER InstallTemporaryBicep
    Approves downloading a temporary Microsoft-signed Bicep executable on Windows when Bicep is not
    available on PATH. Without this switch, the script asks before downloading it.
.NOTES
    Run this deployment script from PowerShell 7.2 or later on an administration workstation or Azure Cloud Shell.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [guid]$SubscriptionId,

    [guid]$TenantId,

    [ValidatePattern('^[a-zA-Z0-9._()-]{1,90}$')]
    [string]$ResourceGroupName,

    [string]$Location,

    [ValidatePattern('^[a-z0-9]{3,24}$')]
    [string]$StorageAccountName,

    [ValidateLength(6, 50)]
    [string]$AutomationAccountName,

    [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')]
    [string]$CollectorStartTimeUtc = '03:00',

    [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')]
    [string]$AnalyzerStartTimeUtc = '05:00',

    [ValidateSet('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')]
    [string]$AnalyzerDayOfWeek = 'Sunday',

    [ValidateRange(1, 90)]
    [int]$DaysToAnalyze = 28,

    [ValidateRange(29, 365)]
    [int]$RetentionDays = 35,

    [string[]]$ExcludedGroupIds,

    [string[]]$ExcludedDeviceNamePrefixes,

    [switch]$InstallMissingModules,

    [switch]$InstallTemporaryBicep,

    [switch]$SkipGraphPermissionGrant,

    [string]$DeploymentStatePath = (Join-Path -Path $PSScriptRoot -ChildPath '.repair-primary-user-deployment-state.json'),

    [switch]$Resume,

    [switch]$ForceRecreate
)

Set-StrictMode -Version Latest
$script:OriginalErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Stop'
$script:OriginalPath = $env:PATH
$script:TemporaryBicepDirectory = $null
# ParentResourceNotFound is returned for child resources, such as tables, when the storage account is missing.
$script:AzureNotFoundErrorCodes = @('ResourceNotFound', 'ResourceGroupNotFound', 'ParentResourceNotFound', 'RoleAssignmentNotFound')
$script:StorageTableDataContributorRoleId = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
$script:MissingTableRoleScopes = @()
# Matches the Automation Account API version in main.bicep.
$script:AutomationApiVersion = '2023-11-01'
$script:AutomationAccountLocation = ''

function Confirm-Action {
    param([Parameter(Mandatory = $true)][string]$Message)

    while ($true) {
        $answer = ([string](Read-Host "$Message Type YES in capital letters to continue")).Trim()
        if ($answer -ceq 'YES') { return $true }
        # Any answer other than a yes in the wrong letter case cancels.
        if ($answer -ne 'YES') { return $false }
        Write-Warning 'Confirmation requires YES in capital letters. Type YES to continue, or any other answer to cancel.'
    }
}

function Initialize-DeploymentState {
    param([System.Collections.IDictionary]$DeploymentArguments)

    if ($Resume -and $ForceRecreate) { throw '-Resume and -ForceRecreate cannot be combined.' }
    $script:DeploymentState = $null
    if (-not $ForceRecreate -and (Test-Path -LiteralPath $DeploymentStatePath)) {
        try {
            $script:DeploymentState = Get-Content -LiteralPath $DeploymentStatePath -Raw -ErrorAction Stop |
                ConvertFrom-Json -AsHashtable -ErrorAction Stop
        } catch {
            throw "Cannot read deployment checkpoint '$DeploymentStatePath': $($_.Exception.Message)"
        }
        $savedState = $script:DeploymentState
        if ($savedState -isnot [System.Collections.IDictionary] -or
            -not $savedState.Contains('version') -or $savedState.version -ne 1 -or
            -not $savedState.Contains('configuration') -or
            $savedState.configuration -isnot [System.Collections.IDictionary] -or
            -not $savedState.Contains('completedStages') -or
            $savedState.completedStages -isnot [System.Collections.IDictionary] -or
            -not $savedState.Contains('resources') -or
            $savedState.resources -isnot [System.Collections.IDictionary] -or
            -not $savedState.Contains('automationResourceIds') -or
            $savedState.automationResourceIds -isnot [System.Collections.IDictionary] -or
            -not $savedState.Contains('roleAssignmentIds') -or
            -not $savedState.Contains('managedIdentityPrincipalId')) {
            throw "Invalid deployment checkpoint '$DeploymentStatePath'. Review it or use -ForceRecreate with complete parameters."
        }
    } elseif ($Resume) {
        throw "No deployment checkpoint exists at '$DeploymentStatePath'. Supply initial-deployment parameters."
    }

    $configurationNames = @(
        'SubscriptionId', 'TenantId', 'ResourceGroupName', 'Location', 'StorageAccountName',
        'AutomationAccountName', 'CollectorStartTimeUtc', 'AnalyzerStartTimeUtc',
        'AnalyzerDayOfWeek', 'DaysToAnalyze', 'RetentionDays'
    )
    if ($null -ne $script:DeploymentState) {
        foreach ($configurationName in $configurationNames) {
            if (-not $script:DeploymentState.configuration.Contains($configurationName)) {
                throw "The deployment checkpoint is missing configuration '$configurationName'."
            }
            $savedValue = $script:DeploymentState.configuration[$configurationName]
            if ($DeploymentArguments.ContainsKey($configurationName) -and
                [string]$DeploymentArguments[$configurationName] -ne [string]$savedValue) {
                throw "Parameter '$configurationName' differs from the checkpoint. Omit it to resume, or use -ForceRecreate with complete parameters to reconfigure."
            }
            Set-Variable -Name $configurationName -Value $savedValue -Scope Script -WhatIf:$false -Confirm:$false
        }
        if (-not $Resume -and -not $WhatIfPreference -and
            -not (Confirm-Action -Message "Continue the saved deployment for resource group '$ResourceGroupName'?")) {
            throw 'Resume was declined. No deployment changes were made.'
        }
        Write-Output "Loaded deployment checkpoint '$DeploymentStatePath'."
    }

    if ($SubscriptionId -eq [guid]::Empty -or [string]::IsNullOrWhiteSpace($ResourceGroupName) -or
        [string]::IsNullOrWhiteSpace($Location) -or [string]::IsNullOrWhiteSpace($StorageAccountName)) {
        throw 'SubscriptionId, ResourceGroupName, Location, and StorageAccountName are required when starting without a checkpoint.'
    }
    if ([string]::IsNullOrWhiteSpace($AutomationAccountName)) {
        $script:AutomationAccountName = "aa-rpu-$StorageAccountName"
    }
    $script:ResolvedAutomationAccountName = $AutomationAccountName
    if ($script:ResolvedAutomationAccountName.Length -gt 50) { throw 'The derived Automation Account name exceeds 50 characters.' }

    if ($null -eq $script:DeploymentState) {
        $configuration = @{}
        foreach ($configurationName in $configurationNames) {
            $configurationValue = Get-Variable -Name $configurationName -ValueOnly -Scope Script
            $configuration[$configurationName] = if ($configurationName -in @('DaysToAnalyze', 'RetentionDays')) {
                [int]$configurationValue
            } else {
                [string]$configurationValue
            }
        }
        $script:DeploymentState = @{
            version = 1
            configuration = $configuration
            completedStages = @{}
            resources = @{}
            automationResourceIds = @{}
            roleAssignmentIds = @()
            managedIdentityPrincipalId = ''
            deploymentCompleted = $false
        }
    }
}

function Write-DeploymentState {
    param([string]$Stage, [string]$Fingerprint = '1')

    if (-not [string]::IsNullOrWhiteSpace($Stage)) {
        $script:DeploymentState.completedStages[$Stage] = $Fingerprint
    }
    $script:DeploymentState.updatedAtUtc = [datetime]::UtcNow.ToString('o')
    $stateDirectory = Split-Path -Path $DeploymentStatePath -Parent
    if (-not (Test-Path -LiteralPath $stateDirectory -PathType Container)) {
        New-Item -Path $stateDirectory -ItemType Directory -ErrorAction Stop | Out-Null
    }
    $temporaryStatePath = "$DeploymentStatePath.$([guid]::NewGuid()).tmp"
    try {
        $script:DeploymentState | ConvertTo-Json -Depth 10 |
            Set-Content -LiteralPath $temporaryStatePath -Encoding utf8 -ErrorAction Stop
        [IO.File]::Move($temporaryStatePath, $DeploymentStatePath, $true)
    } finally {
        if (Test-Path -LiteralPath $temporaryStatePath) {
            Remove-Item -LiteralPath $temporaryStatePath -Force -ErrorAction Stop
        }
    }
}

function Test-DeploymentStageCompleted {
    param([string]$Stage, [string]$Fingerprint = '1')

    return $script:DeploymentState.completedStages.Contains($Stage) -and
        $script:DeploymentState.completedStages[$Stage] -eq $Fingerprint
}

function Start-DeploymentStage {
    param([string]$Stage)

    $script:DeploymentState.currentStage = $Stage
    $script:DeploymentState.deploymentCompleted = $false
    $script:DeploymentState.completedStages.Remove($Stage) | Out-Null
    Write-DeploymentState
}

function Test-AzureResourceNotFound {
    param([System.Management.Automation.ErrorRecord]$OperationError)

    $azureErrorCode = ''
    if ($null -ne $OperationError.ErrorDetails -and -not [string]::IsNullOrWhiteSpace($OperationError.ErrorDetails.Message)) {
        try {
            $azureError = $OperationError.ErrorDetails.Message | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            if ($azureError -is [System.Collections.IDictionary] -and $azureError.Contains('error')) {
                $azureErrorCode = [string]$azureError.error.code
            }
        } catch {
            Write-Verbose 'The Azure error response did not contain a JSON error code.'
        }
    }
    return $azureErrorCode -in $script:AzureNotFoundErrorCodes -or
        $OperationError.FullyQualifiedErrorId -like '*ResourceNotFound*' -or
        $OperationError.FullyQualifiedErrorId -like '*ResourceGroupNotFound*'
}

function Test-AzureNotFoundResponse {
    param([int]$StatusCode, [string]$Content)

    if ($StatusCode -ne 404) { return $false }
    try {
        $azureError = ConvertFrom-Json -InputObject $Content -AsHashtable -ErrorAction Stop
    } catch {
        return $false
    }
    return $azureError -is [System.Collections.IDictionary] -and
        $azureError.Contains('error') -and
        $azureError['error'] -is [System.Collections.IDictionary] -and
        $azureError['error'].Contains('code') -and
        [string]$azureError['error']['code'] -in $script:AzureNotFoundErrorCodes
}

function Get-DeploymentResource {
    param([string]$ResourceId)

    # Extension resources use the API version of their own provider, not the parent Storage provider.
    $resourceApiVersion = switch -Wildcard ($ResourceId) {
        '*/providers/Microsoft.Authorization/roleAssignments/*' { '2022-04-01'; break }
        '*/providers/Microsoft.Automation/automationAccounts/*' { $script:AutomationApiVersion; break }
        '*/providers/Microsoft.Storage/storageAccounts/*' { '2023-05-01'; break }
        default { throw "No deployment inventory API version is defined for resource '$ResourceId'." }
    }
    try {
        $response = Invoke-AzRestMethod -Path "$ResourceId`?api-version=$resourceApiVersion" -Method GET -ErrorAction Stop
    } catch {
        if (Test-AzureResourceNotFound -OperationError $_) { return $null }
        throw
    }
    if ($null -eq $response -or $null -eq $response.PSObject.Properties['StatusCode'] -or
        $null -eq $response.PSObject.Properties['Content']) {
        throw "Azure returned an invalid HTTP response for '$ResourceId'."
    }

    $statusCode = [int]$response.StatusCode
    if ($statusCode -lt 200 -or $statusCode -ge 300) {
        $errorBody = [string]$response.Content
        if (Test-AzureNotFoundResponse -StatusCode $statusCode -Content $errorBody) { return $null }
        throw "Azure resource lookup failed for '$ResourceId' (HTTP $statusCode). Response: $errorBody"
    }

    $resource = $response.Content | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if ($resource -isnot [System.Collections.IDictionary] -or
        -not $resource.Contains('id') -or [string]$resource['id'] -ine $ResourceId) {
        throw "Azure returned an unexpected resource for '$ResourceId'."
    }
    return [pscustomobject]@{ ResourceId = [string]$resource['id'] }
}

function Update-DeploymentResourceInventory {
    $resourceGroupId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
    $storageId = "$resourceGroupId/providers/Microsoft.Storage/storageAccounts/$StorageAccountName"
    $automationId = "$resourceGroupId/providers/Microsoft.Automation/automationAccounts/$script:ResolvedAutomationAccountName"
    $expectedIds = @($storageId, $automationId) + @(
        'PrimaryUserDaily', 'PrimaryUserState', 'PrimaryUserAudit' | ForEach-Object {
            "$storageId/tableServices/default/tables/$_"
        }
    )
    $allResourcesPresent = $true
    $resourceInventory = @{}
    foreach ($resourceId in ($expectedIds + @($script:DeploymentState.roleAssignmentIds))) {
        $azureResource = Get-DeploymentResource -ResourceId $resourceId
        if ($null -eq $azureResource) {
            $allResourcesPresent = $false
        } else {
            $resourceInventory[$resourceId] = [string]$azureResource.ResourceId
        }
    }
    $script:DeploymentState.resources = $resourceInventory
    $script:DeploymentState.resourceGroupId = $resourceGroupId
    if ($resourceInventory.Contains($automationId)) {
        $automationAccount = Get-AzAutomationAccount -ResourceGroupName $ResourceGroupName `
            -Name $script:ResolvedAutomationAccountName -ErrorAction Stop
        $currentPrincipalId = [string]$automationAccount.Identity.PrincipalId
        if ($currentPrincipalId -ne [string]$script:DeploymentState.managedIdentityPrincipalId) {
            $script:DeploymentState.completedStages.Remove('GraphPermissionsGranted') | Out-Null
            $script:DeploymentState.completedStages.Remove('AzureResourcesReady') | Out-Null
        }
        $script:DeploymentState.managedIdentityPrincipalId = $currentPrincipalId
        $script:AutomationAccountLocation = [string]$automationAccount.Location
        if ([string]::IsNullOrWhiteSpace($currentPrincipalId)) { $allResourcesPresent = $false }
    } else {
        $script:DeploymentState.managedIdentityPrincipalId = ''
    }
    $tableRolesReady = (Get-TableRoleAssignmentMode) -eq 'Manual' -or @($script:DeploymentState.roleAssignmentIds).Count -eq 3
    return $allResourcesPresent -and $tableRolesReady
}

function Get-TableRoleAssignmentMode {
    # Older checkpoints do not contain this key and always used template-managed role assignments.
    if ($script:DeploymentState.Contains('tableRoleAssignmentMode') -and
        $script:DeploymentState['tableRoleAssignmentMode'] -eq 'Manual') {
        return 'Manual'
    }
    return 'Template'
}

function Test-TableRoleAssignmentDeploymentBlocked {
    param([System.Management.Automation.ErrorRecord]$OperationError)

    $errorMessages = @()
    if ($null -ne $OperationError.ErrorDetails) { $errorMessages += $OperationError.ErrorDetails.Message }
    $exception = $OperationError.Exception
    while ($null -ne $exception) {
        $errorMessages += $exception.Message
        $exception = $exception.InnerException
    }
    # RoleAssignmentExists means an administrator already created the assignment under another name.
    return ($errorMessages -join ' ') -match 'Microsoft\.Authorization/roleAssignments/write|RoleAssignmentExists'
}

function Invoke-AzureFoundationDeployment {
    param([Parameter(Mandatory = $true)][bool]$AssignTableRoles)

    $templateParameters = @{
        location              = $Location
        storageAccountName    = $StorageAccountName
        automationAccountName = $script:ResolvedAutomationAccountName
        assignTableRoles      = $AssignTableRoles
    }
    $deployment = New-AzResourceGroupDeployment -Name "RepairPrimaryUser-$([datetime]::UtcNow.ToString('yyyyMMddHHmmss'))" `
        -ResourceGroupName $ResourceGroupName -TemplateFile $script:TemplatePath -TemplateParameterObject $templateParameters `
        -Mode Incremental -ErrorAction Stop
    if ($deployment.ProvisioningState -ne 'Succeeded') { throw "Azure deployment completed with state '$($deployment.ProvisioningState)'." }
    return $deployment
}

function Get-MissingTableRoleAssignmentScope {
    param([Parameter(Mandatory = $true)][guid]$PrincipalId)

    $storageId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Storage/storageAccounts/$StorageAccountName"
    $tableIds = @('PrimaryUserDaily', 'PrimaryUserState', 'PrimaryUserAudit' | ForEach-Object {
        "$storageId/tableServices/default/tables/$_"
    })
    # A principal filter returns assignments at, above, and below the storage account scope.
    $principalFilter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $response = Invoke-AzRestMethod -Method GET -ErrorAction Stop `
        -Path "$storageId/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=$principalFilter"
    if ($null -eq $response -or $null -eq $response.PSObject.Properties['StatusCode'] -or
        $null -eq $response.PSObject.Properties['Content']) {
        throw "Azure returned an invalid HTTP response for the role assignments of '$storageId'."
    }
    $statusCode = [int]$response.StatusCode
    if ($statusCode -lt 200 -or $statusCode -ge 300) {
        throw "Azure role assignment lookup failed for '$storageId' (HTTP $statusCode). Response: $($response.Content)"
    }
    $assignmentList = ConvertFrom-Json -InputObject ([string]$response.Content) -AsHashtable -ErrorAction Stop
    if ($assignmentList -isnot [System.Collections.IDictionary] -or -not $assignmentList.Contains('value')) {
        throw "Azure returned an unexpected role assignment list for '$storageId'."
    }

    $assignedScopes = @(foreach ($assignment in @($assignmentList['value'])) {
        if ($assignment -isnot [System.Collections.IDictionary] -or
            $assignment['properties'] -isnot [System.Collections.IDictionary]) { continue }
        $assignedScope = ([string]$assignment['properties']['scope']).TrimEnd('/')
        if (-not [string]::IsNullOrWhiteSpace($assignedScope) -and
            [string]$assignment['properties']['roleDefinitionId'] -like "*/roleDefinitions/$script:StorageTableDataContributorRoleId") {
            $assignedScope
        }
    })
    return @($tableIds | Where-Object {
        $tableId = $_
        @($assignedScopes | Where-Object {
            $tableId -ieq $_ -or $tableId.StartsWith("$_/", [StringComparison]::OrdinalIgnoreCase)
        }).Count -eq 0
    })
}

function Write-TableRoleAssignmentInstruction {
    param(
        [Parameter(Mandatory = $true)][guid]$PrincipalId,
        [Parameter(Mandatory = $true)][string[]]$Scope
    )

    $scopeLines = ($Scope | ForEach-Object { "    '$_'" }) -join [Environment]::NewLine
    $scriptPath = $PSCommandPath.Replace("'", "''")
    $statePath = $script:DeploymentStatePath.Replace("'", "''")
    Write-Warning "Deployment is incomplete. The Automation Account managed identity needs Storage Table Data Contributor on $($Scope.Count) table(s). The runbooks cannot use their tables until these role assignments exist."
    Write-Output @"

MANUAL STEP: Ask an account with Owner, User Access Administrator, or Role Based Access Control Administrator
rights on storage account '$StorageAccountName' to run:

Connect-AzAccount -Tenant '$TenantId' -Subscription '$SubscriptionId'
`$principalId = '$PrincipalId'
foreach (`$tableScope in @(
$scopeLines
)) {
    New-AzRoleAssignment -ObjectId `$principalId -ObjectType ServicePrincipal -RoleDefinitionName 'Storage Table Data Contributor' -Scope `$tableScope
}

Azure portal alternative: Storage account '$StorageAccountName' > Access control (IAM) > Add role assignment >
Storage Table Data Contributor > Managed identity > Automation Account '$script:ResolvedAutomationAccountName'.
This storage account scope covers all solution tables.

Afterwards, verify the role assignments and complete the deployment with:
& '$scriptPath' -Resume -DeploymentStatePath '$statePath'

"@
}

function Initialize-Bicep {
    if (Get-Command bicep -ErrorAction SilentlyContinue) {
        Write-Output 'Using the Bicep executable available on PATH.'
        return
    }
    if (-not $IsWindows) {
        throw 'Bicep is not available on PATH. Temporary Bicep installation is currently supported only on Windows.'
    }

    Write-Warning 'Bicep is required to deploy the Azure resource template.'
    Write-Warning 'The temporary installation is stored under the current user TEMP directory and does not normally require administrator rights.'
    if (-not $InstallTemporaryBicep -and -not (Confirm-Action -Message 'Download Microsoft Bicep temporarily for this deployment?')) {
        throw 'Bicep is required and the temporary download was declined.'
    }

    $script:TemporaryBicepDirectory = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "RepairPrimaryUser-Bicep-$([guid]::NewGuid())"
    $bicepPath = Join-Path -Path $script:TemporaryBicepDirectory -ChildPath 'bicep.exe'
    $downloadUri = 'https://github.com/Azure/bicep/releases/latest/download/bicep-win-x64.exe'
    Write-Output 'Downloading a temporary Bicep executable from the official Azure Bicep release.'
    New-Item -Path $script:TemporaryBicepDirectory -ItemType Directory -ErrorAction Stop | Out-Null
    Invoke-WebRequest -Uri $downloadUri -OutFile $bicepPath -ErrorAction Stop

    $signature = Get-AuthenticodeSignature -FilePath $bicepPath -ErrorAction Stop
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        [string]$signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
        throw 'The downloaded Bicep executable does not have a valid Microsoft Authenticode signature.'
    }

    $env:PATH = "$($script:TemporaryBicepDirectory)$([IO.Path]::PathSeparator)$env:PATH"
    $versionOutput = & $bicepPath --version
    if ($LASTEXITCODE -ne 0) {
        throw 'The temporary Bicep executable could not be started.'
    }
    Write-Output "Temporary $versionOutput is ready for this deployment."
}

function Remove-TemporaryBicep {
    if ([string]::IsNullOrWhiteSpace($script:TemporaryBicepDirectory)) { return }
    $env:PATH = $script:OriginalPath
    if (Test-Path -LiteralPath $script:TemporaryBicepDirectory) {
        try {
            Remove-Item -LiteralPath $script:TemporaryBicepDirectory -Recurse -Force -ErrorAction Stop
        } catch {
            Write-Warning "Could not remove temporary Bicep directory '$script:TemporaryBicepDirectory': $($_.Exception.Message)"
        }
    }
}

function Import-DeploymentModules {
    $requiredModules = @('Az.Accounts', 'Az.Automation', 'Az.Resources', 'Microsoft.Graph.Authentication')
    $missing = @($requiredModules | Where-Object { -not (Get-Module -ListAvailable -Name $_) })
    if ($missing.Count -gt 0) {
        if (-not $InstallMissingModules -and -not (Confirm-Action -Message "Install missing modules for the current user ($($missing -join ', '))?")) {
            throw "Missing modules: $($missing -join ', ')."
        }
        foreach ($moduleName in $missing) {
            Install-Module -Name $moduleName -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
        }
    }
    foreach ($moduleName in $requiredModules) { Import-Module -Name $moduleName -ErrorAction Stop }
}

function Connect-DeploymentAccounts {
    $parameters = @{ Subscription = $SubscriptionId; ErrorAction = 'Stop' }
    if ($TenantId -ne [guid]::Empty) { $parameters.Tenant = $TenantId }
    Connect-AzAccount @parameters | Out-Null
    Set-AzContext -SubscriptionId $SubscriptionId -ErrorAction Stop | Out-Null

    if (-not $SkipGraphPermissionGrant) {
        $graphParameters = @{
            Scopes = @('Application.Read.All', 'AppRoleAssignment.ReadWrite.All')
            NoWelcome = $true
            TenantId = [string](Get-AzContext -ErrorAction Stop).Tenant.Id
        }
        Connect-MgGraph @graphParameters | Out-Null
    }
}

function Get-NextUtcStartTime {
    param(
        [Parameter(Mandatory = $true)][string]$Time,
        [string]$DayOfWeek
    )

    $parts = $Time.Split(':')
    $candidate = [datetime]::UtcNow.Date.AddHours([int]$parts[0]).AddMinutes([int]$parts[1])
    if ([string]::IsNullOrWhiteSpace($DayOfWeek)) {
        if ($candidate -le [datetime]::UtcNow.AddMinutes(10)) { $candidate = $candidate.AddDays(1) }
    } else {
        while ([string]$candidate.DayOfWeek -ne $DayOfWeek -or $candidate -le [datetime]::UtcNow.AddMinutes(10)) {
            $candidate = $candidate.AddDays(1)
        }
    }
    return [datetimeoffset]::new($candidate, [timespan]::Zero)
}

function Grant-ManagedIdentityGraphPermissions {
    param([Parameter(Mandatory = $true)][guid]$ManagedIdentityPrincipalId)

    if ($SkipGraphPermissionGrant) { return }
    $graphApplicationId = '00000003-0000-0000-c000-000000000000'
    $response = Invoke-MgGraphRequest -Method Get -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$graphApplicationId'&`$select=id,appRoles" -OutputType PSObject
    $graphServicePrincipal = @($response.value)[0]
    if ($null -eq $graphServicePrincipal) { throw 'The Microsoft Graph service principal could not be found.' }

    $identityAvailable = $false
    for ($attempt = 1; $attempt -le 6 -and -not $identityAvailable; $attempt++) {
        try {
            Invoke-MgGraphRequest -Method Get -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/${ManagedIdentityPrincipalId}?`$select=id" -OutputType PSObject | Out-Null
            $identityAvailable = $true
        } catch {
            if ($attempt -eq 6) { throw }
            Start-Sleep -Seconds (5 * $attempt)
        }
    }

    $assignments = Invoke-MgGraphRequest -Method Get -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ManagedIdentityPrincipalId/appRoleAssignments?`$select=appRoleId,resourceId" -OutputType PSObject
    # GroupMember.Read.All and Device.Read.All resolve excluded groups; granting them always keeps later variable edits working.
    foreach ($permissionValue in @('AuditLog.Read.All', 'DeviceManagementManagedDevices.ReadWrite.All', 'GroupMember.Read.All', 'Device.Read.All')) {
        $appRole = @($graphServicePrincipal.appRoles | Where-Object {
            $_.value -eq $permissionValue -and $_.isEnabled -and $_.allowedMemberTypes -contains 'Application'
        })[0]
        if ($null -eq $appRole) { throw "Microsoft Graph application permission '$permissionValue' could not be found." }

        $exists = @($assignments.value | Where-Object {
            [string]$_.appRoleId -eq [string]$appRole.id -and [string]$_.resourceId -eq [string]$graphServicePrincipal.id
        }).Count -gt 0
        if ($exists) {
            Write-Output "Microsoft Graph permission $permissionValue is already assigned."
            continue
        }

        $body = @{
            principalId = [string]$ManagedIdentityPrincipalId
            resourceId  = [string]$graphServicePrincipal.id
            appRoleId   = [string]$appRole.id
        } | ConvertTo-Json -Compress
        Invoke-MgGraphRequest -Method Post -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ManagedIdentityPrincipalId/appRoleAssignments" -Body $body -ContentType 'application/json' | Out-Null
        Write-Output "Granted Microsoft Graph permission $permissionValue."
    }
}

# Accepts arrays and comma-separated lists, because pwsh -File passes a list as one string. Uses the analyzer's rules.
function ConvertTo-ExclusionValue {
    param(
        [AllowNull()][AllowEmptyCollection()][string[]]$Entries,
        [Parameter(Mandatory = $true)][ValidateSet('ExcludedGroupIds', 'ExcludedDeviceNamePrefixes')][string]$ParameterName
    )

    $values = [Collections.Generic.List[string]]::new()
    foreach ($entry in @($Entries -split '[\s,;]+' | Where-Object { $_ -ne '' })) {
        # pwsh -File passes PowerShell array syntax, such as 'A', 'B', through as literal text.
        if ($entry.IndexOfAny([char[]]@('"', "'")) -ge 0) {
            throw ("Parameter $ParameterName contains $entry, including quotation marks. With pwsh -File, pass several " +
                "entries as one comma-separated value, for example -$ParameterName '<first>,<second>'.")
        }
        if ($ParameterName -eq 'ExcludedGroupIds') {
            $groupId = [guid]::Empty
            if (-not [guid]::TryParse($entry, [ref]$groupId)) {
                throw "Parameter ExcludedGroupIds contains '$entry', which is not a group object ID."
            }
            $values.Add($groupId.ToString())
        } elseif ($entry -notmatch '^[^*?]+\*?$') {
            throw "Parameter ExcludedDeviceNamePrefixes contains '$entry'. Use device name prefixes such as 'KIOSK-'; only a single trailing '*' is allowed."
        } else {
            $values.Add($entry)
        }
    }
    return $values -join ', '
}

# Creates a missing variable, overwrites it only when its parameter was supplied, and otherwise keeps portal edits.
function Set-ExclusionVariable {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $true)][bool]$ValueSupplied,
        [Parameter(Mandatory = $true)][string]$ParameterName,
        [Parameter(Mandatory = $true)][string]$Description
    )

    $existingVariables = @(Get-AzAutomationVariable -ResourceGroupName $ResourceGroupName `
        -AutomationAccountName $script:ResolvedAutomationAccountName -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
    $displayValue = if ([string]::IsNullOrWhiteSpace($Value)) { 'empty, no exclusions' } else { "'$Value'" }
    if ($existingVariables.Count -eq 0) {
        New-AzAutomationVariable -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -Name $Name -Value $Value -Encrypted $false -Description $Description -ErrorAction Stop | Out-Null
        Write-Output "Created Automation variable $Name ($displayValue)."
    } elseif ($ValueSupplied) {
        # Set-AzAutomationVariable cannot change encryption, so the existing setting is kept.
        Set-AzAutomationVariable -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -Name $Name -Value $Value -Encrypted ([bool]$existingVariables[0].Encrypted) -ErrorAction Stop | Out-Null
        Write-Output "Updated Automation variable $Name ($displayValue)."
    } else {
        Write-Output "Kept Automation variable $Name. Use -$ParameterName to change it."
    }
}

function Get-SolutionRunbookPath {
    param([Parameter(Mandatory = $true)][string]$Name)

    $candidatePaths = @(
        (Join-Path -Path $script:SolutionRoot -ChildPath "Runbooks\$Name")
        (Join-Path -Path $PSScriptRoot -ChildPath $Name)
    )
    foreach ($candidatePath in $candidatePaths) {
        if (Test-Path -LiteralPath $candidatePath -PathType Leaf) { return $candidatePath }
    }
    $notFoundMessage = "Required runbook '$Name' was not found. Checked: $($candidatePaths -join '; ')."
    # A resume can verify a runbook imported by an earlier run; updating its content still requires the source file.
    if ($script:DeploymentState.completedStages.Contains([IO.Path]::GetFileNameWithoutExtension($Name))) {
        Write-Warning "$notFoundMessage Verifying the runbook already imported by this deployment instead."
        return $null
    }
    throw $notFoundMessage
}

function Get-ResourceManagerAccessToken {
    param([Parameter(Mandatory = $true)][string]$ResourceUrl)

    $tokenParameters = @{ ResourceUrl = $ResourceUrl; ErrorAction = 'Stop' }
    # Older Az.Accounts versions return a plain-text token unless -AsSecureString is used.
    if ((Get-Command -Name Get-AzAccessToken -ErrorAction Stop).Parameters.ContainsKey('AsSecureString')) {
        $tokenParameters.AsSecureString = $true
    }
    $accessToken = (Get-AzAccessToken @tokenParameters).Token
    if ($accessToken -is [securestring]) { return $accessToken }
    return ConvertTo-SecureString -String ([string]$accessToken) -AsPlainText -Force
}

# Sends a runbook request to the Azure Automation REST API and waits until asynchronous operations finish.
function Invoke-AutomationRunbookRequest {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('GET', 'PUT', 'POST')][string]$Method,
        [Parameter(Mandatory = $true)][string]$Name,
        [ValidateSet('', 'draft/content', 'publish')][string]$Operation = '',
        [string]$Body,
        [string]$ContentType = 'application/json',
        [switch]$AllowNotFound
    )

    $resourceManagerUrl = [string](Get-AzContext -ErrorAction Stop).Environment.ResourceManagerUrl
    if ([string]::IsNullOrWhiteSpace($resourceManagerUrl)) { throw 'The Azure context does not define a Resource Manager endpoint.' }
    $runbookPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Automation/" +
        "automationAccounts/$script:ResolvedAutomationAccountName/runbooks/$Name"
    if (-not [string]::IsNullOrEmpty($Operation)) { $runbookPath += "/$Operation" }
    $requestUri = "$($resourceManagerUrl.TrimEnd('/'))$runbookPath`?api-version=$script:AutomationApiVersion"
    $requestParameters = @{ Uri = $requestUri; Method = $Method }
    if ($PSBoundParameters.ContainsKey('Body')) {
        # UTF-8 bytes without a byte order mark keep the runbook text unchanged on every PowerShell 7 version.
        $requestParameters.Body = [Text.UTF8Encoding]::new($false).GetBytes($Body)
        $requestParameters.ContentType = $ContentType
    }

    $deadline = [datetime]::UtcNow.AddMinutes(10)
    while ($true) {
        $accessToken = Get-ResourceManagerAccessToken -ResourceUrl $resourceManagerUrl
        $response = Invoke-WebRequest @requestParameters -Authentication Bearer -Token $accessToken -SkipHttpErrorCheck -ErrorAction Stop
        $statusCode = [int]$response.StatusCode
        if ($statusCode -ne 202) { break }

        # Content uploads and publishing return 202 and a Location that returns 202 until the operation finishes.
        $locationHeader = [string]@($response.Headers['Location'])[0]
        if (-not [string]::IsNullOrWhiteSpace($locationHeader)) {
            $operationUri = $null
            if (-not [uri]::TryCreate($locationHeader, [UriKind]::Absolute, [ref]$operationUri) -or
                $operationUri.Scheme -ne [uri]::UriSchemeHttps -or $operationUri.Host -ne ([uri]$resourceManagerUrl).Host) {
                throw "Azure Automation request $Method $runbookPath returned an unexpected operation location: $locationHeader"
            }
            $requestParameters = @{ Uri = $locationHeader; Method = 'GET' }
        } elseif ($requestParameters.Uri -eq $requestUri) {
            throw "Azure Automation accepted request $Method $runbookPath without an operation location to monitor."
        }
        if ([datetime]::UtcNow -ge $deadline) {
            throw "Azure Automation request $Method $runbookPath did not finish within 10 minutes."
        }
        $retryAfterSeconds = 5
        $parsedRetryAfter = 0
        if ([int]::TryParse([string]@($response.Headers['Retry-After'])[0], [ref]$parsedRetryAfter)) {
            $retryAfterSeconds = [Math]::Min([Math]::Max($parsedRetryAfter, 0), 60)
        }
        Start-Sleep -Seconds $retryAfterSeconds
    }

    $responseContent = if ($response.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($response.Content) } else { [string]$response.Content }
    if ($statusCode -ge 200 -and $statusCode -lt 300) { return $responseContent }
    if ($AllowNotFound -and (Test-AzureNotFoundResponse -StatusCode $statusCode -Content $responseContent)) { return $null }
    throw "Azure Automation request $Method $runbookPath failed (HTTP $statusCode). Response: $responseContent"
}

function Get-RunbookParameterName {
    param([Parameter(Mandatory = $true)][string]$Path)

    $parseErrors = $null
    $runbookAst = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    if (@($parseErrors).Count -gt 0) { throw "Runbook '$Path' cannot be parsed: $(@($parseErrors)[0].Message)" }
    if ($null -eq $runbookAst.ParamBlock) { return }
    foreach ($runbookParameter in $runbookAst.ParamBlock.Parameters) { $runbookParameter.Name.VariablePath.UserPath }
}

# Returns whether the runbook is published and which of the expected parameters its published version lacks.
function Get-SolutionRunbookStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [string[]]$ParameterName
    )

    $published = $false
    $publishedParameterNames = @()
    $runbookContent = Invoke-AutomationRunbookRequest -Method GET -Name $Name -AllowNotFound
    if ($null -ne $runbookContent) {
        $runbook = ConvertFrom-Json -InputObject $runbookContent -AsHashtable -ErrorAction Stop
        if ($runbook -isnot [System.Collections.IDictionary] -or $runbook['properties'] -isnot [System.Collections.IDictionary]) {
            throw "Azure returned an unexpected runbook for '$Name'."
        }
        $published = [string]$runbook['properties']['state'] -eq 'Published'
        if ($runbook['properties']['parameters'] -is [System.Collections.IDictionary]) {
            $publishedParameterNames = @($runbook['properties']['parameters'].Keys)
        }
    }
    return [pscustomobject]@{
        Published = $published
        # Azure Automation can change the letter case of parameter names, so -notin compares them without case.
        MissingParameterNames = @(foreach ($expectedName in $ParameterName) {
            if ($expectedName -notin $publishedParameterNames) { $expectedName }
        })
    }
}

# Import-AzAutomationRunbook from Az.Automation 1.13.0 uploads the runbook as a JSON string, which Azure stores as one
# line without parameters (Azure/azure-powershell#30466). The REST API receives the unchanged file as text/powershell.
function Import-SolutionRunbook {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $parameterNames = @(Get-RunbookParameterName -Path $Path)
    $runbookDefinition = @{
        name       = $Name
        location   = $script:AutomationAccountLocation
        properties = @{ runbookType = 'PowerShell72'; logVerbose = $false; logProgress = $false; draft = @{} }
    } | ConvertTo-Json -Depth 5 -Compress
    Invoke-AutomationRunbookRequest -Method PUT -Name $Name -Body $runbookDefinition | Out-Null
    Invoke-AutomationRunbookRequest -Method PUT -Name $Name -Operation 'draft/content' `
        -Body ([IO.File]::ReadAllText($Path)) -ContentType 'text/powershell' | Out-Null
    Invoke-AutomationRunbookRequest -Method POST -Name $Name -Operation 'publish' | Out-Null

    $runbookStatus = Get-SolutionRunbookStatus -Name $Name -ParameterName $parameterNames
    if (-not $runbookStatus.Published) {
        throw "Runbook '$Name' was uploaded, but Azure Automation does not show it as published. Resume the deployment to import it again."
    }
    if ($runbookStatus.MissingParameterNames.Count -gt 0) {
        throw ("Runbook '$Name' was uploaded, but the published runbook does not declare the parameters " +
            "$($runbookStatus.MissingParameterNames -join ', '). Check the runbook content in the Azure portal, then resume the " +
            'deployment to import it again.')
    }
    Write-Output "Imported and published runbook $Name."
}

function Test-SolutionRunbookReady {
    param([string]$Name, [string]$Path, [string]$Fingerprint)

    if (-not (Test-DeploymentStageCompleted -Stage $Name -Fingerprint $Fingerprint)) { return $false }
    $runbookStatus = Get-SolutionRunbookStatus -Name $Name -ParameterName @(Get-RunbookParameterName -Path $Path)
    if (-not $runbookStatus.Published) { return $false }
    if ($runbookStatus.MissingParameterNames.Count -gt 0) {
        Write-Warning ("Published runbook $Name does not declare the parameters $($runbookStatus.MissingParameterNames -join ', '). " +
            'Importing it again. Runbooks imported with Az.Automation 1.13.0 are stored as one line without parameters.')
        return $false
    }
    return $true
}

function Test-SolutionScheduleReady {
    param([string]$RunbookName, [string]$ScheduleName)

    if (-not (Test-DeploymentStageCompleted -Stage $ScheduleName)) { return $false }
    $schedules = @(Get-AzAutomationSchedule -ResourceGroupName $ResourceGroupName `
        -AutomationAccountName $script:ResolvedAutomationAccountName -ErrorAction Stop)
    $links = @(Get-AzAutomationScheduledRunbook -ResourceGroupName $ResourceGroupName `
        -AutomationAccountName $script:ResolvedAutomationAccountName -RunbookName $RunbookName -ErrorAction Stop)
    return @($schedules | Where-Object { $_.Name -eq $ScheduleName }).Count -eq 1 -and
        @($links | Where-Object { $_.ScheduleName -eq $ScheduleName }).Count -eq 1
}

function Set-RunbookSchedule {
    param(
        [Parameter(Mandatory = $true)][string]$RunbookName,
        [Parameter(Mandatory = $true)][string]$ScheduleName,
        [Parameter(Mandatory = $true)][datetimeoffset]$StartTime,
        [Parameter(Mandatory = $true)][ValidateSet('Daily', 'Weekly')][string]$Frequency,
        [hashtable]$Parameters,
        [string]$DayOfWeek
    )

    $existingLinks = @(Get-AzAutomationScheduledRunbook -ResourceGroupName $ResourceGroupName `
        -AutomationAccountName $script:ResolvedAutomationAccountName -RunbookName $RunbookName -ErrorAction Stop)
    foreach ($link in @($existingLinks | Where-Object { $_.ScheduleName -eq $ScheduleName })) {
        Unregister-AzAutomationScheduledRunbook -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -RunbookName $RunbookName -ScheduleName $ScheduleName -Force -ErrorAction Stop
    }

    $existingSchedule = Get-AzAutomationSchedule -ResourceGroupName $ResourceGroupName `
        -AutomationAccountName $script:ResolvedAutomationAccountName -ErrorAction Stop |
        Where-Object { $_.Name -eq $ScheduleName }
    if ($null -ne $existingSchedule) {
        Remove-AzAutomationSchedule -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -Name $ScheduleName -Force -ErrorAction Stop
    }

    if ($Frequency -eq 'Daily') {
        New-AzAutomationSchedule -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -Name $ScheduleName -StartTime $StartTime -DayInterval 1 -TimeZone 'Etc/UTC' -ErrorAction Stop | Out-Null
    } else {
        New-AzAutomationSchedule -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
            -Name $ScheduleName -StartTime $StartTime -WeekInterval 1 -DaysOfWeek $DayOfWeek -TimeZone 'Etc/UTC' -ErrorAction Stop | Out-Null
    }

    Register-AzAutomationScheduledRunbook -ResourceGroupName $ResourceGroupName -AutomationAccountName $script:ResolvedAutomationAccountName `
        -RunbookName $RunbookName -ScheduleName $ScheduleName -Parameters $Parameters -ErrorAction Stop | Out-Null
    Write-Output "Configured $Frequency schedule $ScheduleName at $($StartTime.ToString('u'))."
}

try {
    $script:DeploymentStarted = $false
    # Invalid exclusions stop the run before the checkpoint or any Azure resource changes.
    $excludedGroupIdsValue = ConvertTo-ExclusionValue -Entries $ExcludedGroupIds -ParameterName 'ExcludedGroupIds'
    $excludedPrefixesValue = ConvertTo-ExclusionValue -Entries $ExcludedDeviceNamePrefixes -ParameterName 'ExcludedDeviceNamePrefixes'
    $script:DeploymentStatePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DeploymentStatePath)
    Initialize-DeploymentState -DeploymentArguments $PSBoundParameters
    $script:SolutionRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:TemplatePath = Join-Path -Path $PSScriptRoot -ChildPath 'main.bicep'
    if (-not (Test-Path -LiteralPath $script:TemplatePath -PathType Leaf)) {
        throw "Required deployment file was not found: $script:TemplatePath"
    }
    if ((Get-Content -LiteralPath $script:TemplatePath -Raw) -notmatch '(?m)^\s*param\s+assignTableRoles\s+bool\b') {
        throw "The template '$script:TemplatePath' is from an older version. Copy main.bicep from the same version as this script."
    }
    $collectorPath = Get-SolutionRunbookPath -Name 'Collect-PrimaryUserSignInData.ps1'
    $analyzerPath = Get-SolutionRunbookPath -Name 'Repair-PrimaryUserAssignments.ps1'
    $collectorTime = [timespan]::ParseExact($CollectorStartTimeUtc, 'hh\:mm', [Globalization.CultureInfo]::InvariantCulture)
    $analyzerTime = [timespan]::ParseExact($AnalyzerStartTimeUtc, 'hh\:mm', [Globalization.CultureInfo]::InvariantCulture)
    if ($analyzerTime -lt $collectorTime.Add([timespan]::FromHours(1))) {
        throw 'AnalyzerStartTimeUtc must be at least one hour after CollectorStartTimeUtc on the same UTC day.'
    }

    try {
        Import-DeploymentModules
        Connect-DeploymentAccounts
        if (-not $PSCmdlet.ShouldProcess($ResourceGroupName, 'Deploy Repair Primary User resources and schedules')) { return }
        $azureContext = Get-AzContext -ErrorAction Stop
        if ([string]$azureContext.Subscription.Id -ne [string]$SubscriptionId -or
            ($TenantId -ne [guid]::Empty -and [string]$azureContext.Tenant.Id -ne [string]$TenantId)) {
            throw 'The Azure context does not match the deployment subscription and tenant.'
        }
        $script:TenantId = [guid]$azureContext.Tenant.Id
        $script:DeploymentState.configuration.TenantId = [string]$TenantId
        $script:DeploymentState.deploymentCompleted = $false
        $script:DeploymentStarted = $true
        Write-DeploymentState

        $templateFingerprint = (Get-FileHash -LiteralPath $script:TemplatePath -Algorithm SHA256).Hash
        $resourcesReady = Update-DeploymentResourceInventory
        Write-DeploymentState
        if (-not $resourcesReady -or -not (Test-DeploymentStageCompleted -Stage 'AzureResourcesReady' -Fingerprint $templateFingerprint)) {
            Start-DeploymentStage -Stage 'AzureResourcesReady'
            Initialize-Bicep
            try {
                $resourceGroup = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction Stop
            } catch {
                if (-not (Test-AzureResourceNotFound -OperationError $_)) { throw }
                $resourceGroup = $null
            }
            if ($null -eq $resourceGroup) {
                New-AzResourceGroup -Name $ResourceGroupName -Location $Location -ErrorAction Stop | Out-Null
            }
            $assignTableRoles = (Get-TableRoleAssignmentMode) -eq 'Template'
            try {
                $deployment = Invoke-AzureFoundationDeployment -AssignTableRoles $assignTableRoles
            } catch {
                if (-not $assignTableRoles -or -not (Test-TableRoleAssignmentDeploymentBlocked -OperationError $_)) { throw }
                Write-Verbose "Template role assignment error: $($_.Exception.Message)"
                Write-Warning ('This deployment cannot create the Storage Table Data Contributor role assignments. The signed-in account ' +
                    'lacks Microsoft.Authorization/roleAssignments/write (for example, it has only Contributor), or the assignments ' +
                    'already exist outside this template. Deploying the remaining resources; existing role assignments are verified next.')
                $assignTableRoles = $false
                $script:DeploymentState.tableRoleAssignmentMode = 'Manual'
                Write-DeploymentState
                $deployment = Invoke-AzureFoundationDeployment -AssignTableRoles $false
            }
            $script:DeploymentState.roleAssignmentIds = @()
            if ($assignTableRoles) {
                $script:DeploymentState.roleAssignmentIds = @($deployment.Outputs.tableRoleAssignmentIds.Value)
            }
            if (-not (Update-DeploymentResourceInventory)) { throw 'Azure deployment completed, but the expected resources could not all be verified.' }
            Write-DeploymentState -Stage 'AzureResourcesReady' -Fingerprint $templateFingerprint
        } else {
            Write-Output 'Verified Azure resources; skipping Bicep deployment.'
        }

        $principalId = [guid]$script:DeploymentState.managedIdentityPrincipalId
        if ((Get-TableRoleAssignmentMode) -eq 'Manual') {
            $script:MissingTableRoleScopes = @(Get-MissingTableRoleAssignmentScope -PrincipalId $principalId)
            if ($script:MissingTableRoleScopes.Count -eq 0) {
                Write-Output 'Verified the manually created Storage Table Data Contributor role assignments.'
            } else {
                Write-Warning 'Table role assignments are missing. Continuing with the remaining steps; the manual steps are listed at the end.'
            }
        }
        if (-not $SkipGraphPermissionGrant) {
            if (-not $PSCmdlet.ShouldProcess([string]$principalId, 'Grant required Microsoft Graph application permissions')) {
                throw 'Graph permission reconciliation was declined. Resume to finish, or use -SkipGraphPermissionGrant when granting permissions separately.'
            }
            Start-DeploymentStage -Stage 'GraphPermissionsGranted'
            Grant-ManagedIdentityGraphPermissions -ManagedIdentityPrincipalId $principalId
            Write-DeploymentState -Stage 'GraphPermissionsGranted'
        }
        $script:DeploymentState.graphPermissionGrantSkipped = [bool]$SkipGraphPermissionGrant
        $automationResourceId = "$($script:DeploymentState.resourceGroupId)/providers/Microsoft.Automation/automationAccounts/$script:ResolvedAutomationAccountName"

        # The analyzer stops when these variables are missing, so they are created before it is imported.
        Start-DeploymentStage -Stage 'ExclusionVariables'
        Set-ExclusionVariable -Name 'RepairPrimaryUser-ExcludedGroupIds' -Value $excludedGroupIdsValue `
            -ValueSupplied $PSBoundParameters.ContainsKey('ExcludedGroupIds') -ParameterName 'ExcludedGroupIds' `
            -Description 'Microsoft Entra group object IDs whose device members never get a primary user. Separate entries with commas; empty means none.'
        Set-ExclusionVariable -Name 'RepairPrimaryUser-ExcludedDeviceNamePrefixes' -Value $excludedPrefixesValue `
            -ValueSupplied $PSBoundParameters.ContainsKey('ExcludedDeviceNamePrefixes') -ParameterName 'ExcludedDeviceNamePrefixes' `
            -Description 'Device name prefixes, such as KIOSK-, whose devices never get a primary user. Separate entries with commas; empty means none.'
        foreach ($variableName in @('RepairPrimaryUser-ExcludedGroupIds', 'RepairPrimaryUser-ExcludedDeviceNamePrefixes')) {
            $script:DeploymentState.automationResourceIds[$variableName] = "$automationResourceId/variables/$variableName"
        }
        Write-DeploymentState -Stage 'ExclusionVariables'

        $collectorScheduleParameters = @{ StorageAccountName = $StorageAccountName; RetentionDays = $RetentionDays }
        $analyzerScheduleParameters = @{ StorageAccountName = $StorageAccountName; DaysToAnalyze = $DaysToAnalyze }
        foreach ($runbookDefinition in @(
            @{ Name = 'Collect-PrimaryUserSignInData'; Path = $collectorPath; ScheduleParameters = $collectorScheduleParameters },
            @{ Name = 'Repair-PrimaryUserAssignments'; Path = $analyzerPath; ScheduleParameters = $analyzerScheduleParameters }
        )) {
            if ($null -eq $runbookDefinition.Path) {
                $runbookStatus = Get-SolutionRunbookStatus -Name $runbookDefinition.Name -ParameterName @($runbookDefinition.ScheduleParameters.Keys)
                if (-not $runbookStatus.Published) {
                    throw ("Runbook '$($runbookDefinition.Name)' is not published in Automation Account '$script:ResolvedAutomationAccountName', " +
                        "and its source file was not found. Copy $($runbookDefinition.Name).ps1 into the Runbooks folder above this script " +
                        'or beside this script, then resume.')
                }
                if ($runbookStatus.MissingParameterNames.Count -gt 0) {
                    throw ("Published runbook '$($runbookDefinition.Name)' does not declare the schedule parameters " +
                        "$($runbookStatus.MissingParameterNames -join ', '), and its source file was not found to import it again. " +
                        'Runbooks imported with Az.Automation 1.13.0 are stored as one line without parameters. ' +
                        "Copy $($runbookDefinition.Name).ps1 into the Runbooks folder above this script or beside this script, then resume.")
                }
                Write-Output "Verified published runbook $($runbookDefinition.Name); its source file is unavailable, so content changes were not checked."
                continue
            }
            $runbookFingerprint = (Get-FileHash -LiteralPath $runbookDefinition.Path -Algorithm SHA256).Hash
            if (-not (Test-SolutionRunbookReady -Name $runbookDefinition.Name -Path $runbookDefinition.Path -Fingerprint $runbookFingerprint)) {
                Start-DeploymentStage -Stage $runbookDefinition.Name
                Import-SolutionRunbook -Name $runbookDefinition.Name -Path $runbookDefinition.Path
                $script:DeploymentState.automationResourceIds[$runbookDefinition.Name] = "$automationResourceId/runbooks/$($runbookDefinition.Name)"
                Write-DeploymentState -Stage $runbookDefinition.Name -Fingerprint $runbookFingerprint
            } else {
                Write-Output "Verified published runbook $($runbookDefinition.Name); skipping import."
            }
        }

        if (-not (Test-SolutionScheduleReady -RunbookName 'Collect-PrimaryUserSignInData' -ScheduleName 'RepairPrimaryUser-DailyCollection')) {
            Start-DeploymentStage -Stage 'RepairPrimaryUser-DailyCollection'
            Set-RunbookSchedule -RunbookName 'Collect-PrimaryUserSignInData' -ScheduleName 'RepairPrimaryUser-DailyCollection' `
                -StartTime (Get-NextUtcStartTime -Time $CollectorStartTimeUtc) -Frequency Daily -Parameters $collectorScheduleParameters
            $script:DeploymentState.automationResourceIds['RepairPrimaryUser-DailyCollection'] = "$automationResourceId/schedules/RepairPrimaryUser-DailyCollection"
            Write-DeploymentState -Stage 'RepairPrimaryUser-DailyCollection'
        }
        if (-not (Test-SolutionScheduleReady -RunbookName 'Repair-PrimaryUserAssignments' -ScheduleName 'RepairPrimaryUser-WeeklyAnalysis')) {
            Start-DeploymentStage -Stage 'RepairPrimaryUser-WeeklyAnalysis'
            Set-RunbookSchedule -RunbookName 'Repair-PrimaryUserAssignments' -ScheduleName 'RepairPrimaryUser-WeeklyAnalysis' `
                -StartTime (Get-NextUtcStartTime -Time $AnalyzerStartTimeUtc -DayOfWeek $AnalyzerDayOfWeek) -Frequency Weekly `
                -DayOfWeek $AnalyzerDayOfWeek -Parameters $analyzerScheduleParameters
            $script:DeploymentState.automationResourceIds['RepairPrimaryUser-WeeklyAnalysis'] = "$automationResourceId/schedules/RepairPrimaryUser-WeeklyAnalysis"
            Write-DeploymentState -Stage 'RepairPrimaryUser-WeeklyAnalysis'
        }

        $script:DeploymentState.currentStage = ''
        if ($script:MissingTableRoleScopes.Count -gt 0) {
            Write-DeploymentState
            Write-TableRoleAssignmentInstruction -PrincipalId $principalId -Scope $script:MissingTableRoleScopes
            return
        }
        $script:DeploymentState.deploymentCompleted = $true
        Write-DeploymentState
        Write-Output "Deployment complete. Daily collection: $CollectorStartTimeUtc UTC. Weekly analysis: $AnalyzerDayOfWeek $AnalyzerStartTimeUtc UTC."
    } catch {
        if ($script:DeploymentStarted) {
            try {
                $script:DeploymentState.deploymentCompleted = $false
                Update-DeploymentResourceInventory | Out-Null
                Write-DeploymentState
            } catch {
                Write-Warning "Could not refresh the deployment checkpoint after failure: $($_.Exception.Message)"
            }
        }
        # A later stage failure, such as missing Graph rights, must not hide the pending manual role assignments.
        if ($script:MissingTableRoleScopes.Count -gt 0) {
            Write-TableRoleAssignmentInstruction -PrincipalId $principalId -Scope $script:MissingTableRoleScopes
        }
        throw
    } finally {
        Remove-TemporaryBicep
        if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
    }
} finally {
    $ErrorActionPreference = $script:OriginalErrorActionPreference
}