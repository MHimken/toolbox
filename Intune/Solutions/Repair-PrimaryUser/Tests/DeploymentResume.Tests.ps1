#Requires -Version 7.2
<#
.SYNOPSIS
    Exercises deployment recovery and runbook discovery with in-memory Azure and Graph responses.
.DESCRIPTION
    Runs without Azure modules, credentials, or Pester. All cloud commands are mocked locally.
.NOTES
    Run with pwsh -NoProfile -File .\Tests\DeploymentResume.Tests.ps1.
#>

Set-StrictMode -Version Latest
$deploymentScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Deployment\Deploy-RepairPrimaryUser.ps1'
$testDirectory = Join-Path ([IO.Path]::GetTempPath()) "RepairPrimaryUser-ResumeTests-$([guid]::NewGuid())"
$checkpointPath = Join-Path $testDirectory 'state.json'
$layoutTestDirectory = Join-Path $testDirectory 'Runbook Layout Test'
$testSubscriptionId = '11111111-1111-1111-1111-111111111111'
$testTenantId = '22222222-2222-2222-2222-222222222222'
$testPrincipalId = '33333333-3333-3333-3333-333333333333'
$testResourceGroupId = "/subscriptions/$testSubscriptionId/resourceGroups/rg-resume-test"
$testStorageId = "$testResourceGroupId/providers/Microsoft.Storage/storageAccounts/rpuresumetest"
$testAutomationId = "$testResourceGroupId/providers/Microsoft.Automation/automationAccounts/aa-rpu-rpuresumetest"
$tableRoleDefinitionId = "/subscriptions/$testSubscriptionId/providers/Microsoft.Authorization/roleDefinitions/0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3"
$readerRoleDefinitionId = "/subscriptions/$testSubscriptionId/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
$mockDeploymentEnvironment = @{
    Resources = @{}
    Runbooks = @{}
    RunbookContents = @{}
    DropRunbookParameters = $false
    Schedules = @{}
    Links = @{}
    Variables = @{}
    VariableCreations = 0
    VariableUpdates = 0
    Assignments = @()
    Deployments = 0
    Imports = 0
    ScheduleCreations = 0
    ScheduleRemovals = 0
    GraphPosts = 0
    FailGraph = $true
    FailWeeklyRegistration = $false
    FailBicep = $false
    DenyResourceReads = $false
    ResourceResponseOverride = $null
    ThrowMissingResource = $false
    DenyRoleAssignmentWrite = $false
    RoleAssignmentExists = $false
    ManualRoleAssignments = @()
    ConfirmationAnswer = 'NO'
    ConfirmationAnswers = [Collections.Generic.Queue[string]]::new()
    ConfirmationPrompts = [Collections.Generic.List[string]]::new()
    ConfirmationRequests = 0
    ResourceGroupExists = $true
}
$initialParameters = @{
    SubscriptionId = $testSubscriptionId
    TenantId = $testTenantId
    ResourceGroupName = 'rg-resume-test'
    Location = 'westeurope'
    StorageAccountName = 'rpuresumetest'
    DeploymentStatePath = $checkpointPath
}
$resumeParameters = @{ Resume = $true; DeploymentStatePath = $checkpointPath }

function Assert-Condition {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-DeploymentFailure {
    param([hashtable]$Parameters, [string]$ExpectedMessage)
    try {
        & $deploymentScript @Parameters | Out-Null
    } catch {
        if ($_.Exception.Message -notlike "*$ExpectedMessage*") { throw }
        return
    }
    throw "Expected deployment failure containing '$ExpectedMessage'."
}

function Read-TestCheckpoint {
    Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -AsHashtable
}

# These functions shadow cloud commands only within this test script and its child scripts.
function Get-Module { [pscustomobject]@{ Name = 'Mock prerequisite' } }
function Import-Module {}
function Connect-AzAccount {}
function Set-AzContext {}
function Connect-MgGraph {}
function Disconnect-MgGraph {}
function bicep {}
function Read-Host {
    param([string]$Prompt)
    $mockDeploymentEnvironment.ConfirmationRequests++
    $mockDeploymentEnvironment.ConfirmationPrompts.Add($Prompt)
    if ($mockDeploymentEnvironment.ConfirmationAnswers.Count -gt 0) { return $mockDeploymentEnvironment.ConfirmationAnswers.Dequeue() }
    return $mockDeploymentEnvironment.ConfirmationAnswer
}
function Get-AzContext {
    [pscustomobject]@{
        Subscription = [pscustomobject]@{ Id = $testSubscriptionId }
        Tenant = [pscustomobject]@{ Id = $testTenantId }
        Environment = [pscustomobject]@{ ResourceManagerUrl = 'https://management.azure.com/' }
    }
}
function Get-AzResourceGroup {
    if ($mockDeploymentEnvironment.ResourceGroupExists) {
        return [pscustomobject]@{ ResourceGroupName = 'rg-resume-test' }
    }
    $notFoundError = [Management.Automation.ErrorRecord]::new(
        [Exception]::new('The requested resource group does not exist.'), 'ResourceGroupNotFound',
        [Management.Automation.ErrorCategory]::ObjectNotFound, 'rg-resume-test'
    )
    $notFoundError.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":{"code":"ResourceGroupNotFound"}}')
    throw $notFoundError
}
function New-AzResourceGroup { $mockDeploymentEnvironment.ResourceGroupExists = $true }
function Get-AzResource {
    param([string]$ResourceId, [string]$ApiVersion)
    if ($ResourceId -like '*/providers/Microsoft.Authorization/roleAssignments/*') {
        if ($ApiVersion -ne '2022-04-01') {
            throw "No registered resource provider found for API version '$ApiVersion' for type 'roleAssignments'."
        }
    } elseif ($ResourceId -like '*/providers/Microsoft.Automation/automationAccounts/*') {
        Assert-Condition ($ApiVersion -eq '2023-11-01') 'Automation lookups must use the template API version.'
    } else {
        Assert-Condition ($ApiVersion -eq '2023-05-01') 'Storage and table lookups must use the template API version.'
    }
    if ($mockDeploymentEnvironment.DenyResourceReads) { throw 'AuthorizationFailed' }
    if ($mockDeploymentEnvironment.Resources.ContainsKey($ResourceId)) {
        return [pscustomobject]@{ ResourceId = $ResourceId }
    }
    throw [Management.Automation.ErrorRecord]::new(
        [Exception]::new('The requested resource does not exist.'), 'ResourceNotFound',
        [Management.Automation.ErrorCategory]::ObjectNotFound, $ResourceId
    )
}
function Invoke-AzRestMethod {
    param([string]$Path, [string]$Method)
    if ($Method -ne 'GET') { throw "Unexpected inventory method '$Method'." }
    if ($Path.Contains('/providers/Microsoft.Authorization/roleAssignments?')) {
        Assert-Condition ($Path -like "*api-version=2022-04-01*principalId%20eq%20%27$testPrincipalId%27*") 'Role assignment lists must filter by managed identity.'
        # Like ARM, return assignments regardless of scope so the deployment script must filter inherited scopes itself.
        $assignments = @($mockDeploymentEnvironment.ManualRoleAssignments | ForEach-Object {
            @{ properties = @{ scope = $_.Scope; roleDefinitionId = $_.RoleDefinitionId; principalId = $testPrincipalId } }
        })
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = $assignments } | ConvertTo-Json -Depth 5 -Compress) }
    }
    if ($null -ne $mockDeploymentEnvironment.ResourceResponseOverride) {
        return $mockDeploymentEnvironment.ResourceResponseOverride
    }
    if ($mockDeploymentEnvironment.DenyResourceReads) {
        return [pscustomobject]@{
            StatusCode = 403
            Content = '{"error":{"code":"AuthorizationFailed","message":"Access denied."}}'
        }
    }
    $resourceId, $apiVersion = $Path -split '\?api-version=', 2
    if ($resourceId -like '*/providers/Microsoft.Authorization/roleAssignments/*') {
        if ($apiVersion -ne '2022-04-01') {
            throw "No registered resource provider found for API version '$apiVersion' for type 'roleAssignments'."
        }
    } elseif ($resourceId -like '*/providers/Microsoft.Automation/automationAccounts/*') {
        Assert-Condition ($apiVersion -eq '2023-11-01') 'Automation lookups must use the template API version.'
    } else {
        Assert-Condition ($apiVersion -eq '2023-05-01') 'Storage and table lookups must use the template API version.'
    }
    if (-not $mockDeploymentEnvironment.Resources.ContainsKey($resourceId)) {
        if ($mockDeploymentEnvironment.ThrowMissingResource) {
            $notFoundError = [Management.Automation.ErrorRecord]::new(
                [Exception]::new('The requested resource does not exist.'), 'ResourceNotFound',
                [Management.Automation.ErrorCategory]::ObjectNotFound, $resourceId
            )
            $notFoundError.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":{"code":"ResourceNotFound"}}')
            throw $notFoundError
        }
        $missingResourceCode = if (-not $mockDeploymentEnvironment.ResourceGroupExists) {
            'ResourceGroupNotFound'
        } elseif ($resourceId.StartsWith("$testStorageId/", [StringComparison]::OrdinalIgnoreCase) -and
            -not $mockDeploymentEnvironment.Resources.ContainsKey($testStorageId)) {
            'ParentResourceNotFound'
        } else {
            'ResourceNotFound'
        }
        return [pscustomobject]@{
            StatusCode = 404
            Content = (@{ error = @{ code = $missingResourceCode; message = 'Resource does not exist.' } } |
                ConvertTo-Json -Compress)
        }
    }
    [pscustomobject]@{ StatusCode = 200; Content = (@{ id = $resourceId } | ConvertTo-Json -Compress) }
}
function Get-AzAutomationAccount {
    [pscustomobject]@{ Location = 'westeurope'; Identity = [pscustomobject]@{ PrincipalId = $testPrincipalId } }
}
function New-AzResourceGroupDeployment {
    param([string]$Mode, [hashtable]$TemplateParameterObject)
    Assert-Condition ($Mode -eq 'Incremental') 'Bicep must reconcile resources incrementally.'
    Assert-Condition ($TemplateParameterObject.storageAccountName -eq 'rpuresumetest' -and
        $TemplateParameterObject.automationAccountName -eq 'aa-rpu-rpuresumetest' -and
        $TemplateParameterObject.location -eq 'westeurope') 'Template parameters must come from the deployment configuration.'
    $assignTableRoles = [bool]$TemplateParameterObject.assignTableRoles
    $mockDeploymentEnvironment.Deployments++
    if ($mockDeploymentEnvironment.FailBicep) { throw 'Simulated Bicep failure' }
    if ($assignTableRoles -and $mockDeploymentEnvironment.DenyRoleAssignmentWrite) {
        throw ("InvalidTemplateDeployment - The template deployment failed with error: 'Authorization failed for template " +
            "resource of type 'Microsoft.Authorization/roleAssignments'. The client does not have permission to perform " +
            "action 'Microsoft.Authorization/roleAssignments/write' at scope '$testStorageId'.'")
    }
    $roleIds = @()
    $mockDeploymentEnvironment.Resources[$testStorageId] = $true
    $mockDeploymentEnvironment.Resources[$testAutomationId] = $true
    foreach ($tableName in @('PrimaryUserDaily', 'PrimaryUserState', 'PrimaryUserAudit')) {
        $tableId = "$testStorageId/tableServices/default/tables/$tableName"
        $mockDeploymentEnvironment.Resources[$tableId] = $true
        if (-not $assignTableRoles) { continue }
        if ($mockDeploymentEnvironment.RoleAssignmentExists) {
            throw "The deployment failed. Status Message: The role assignment already exists. (Code:RoleAssignmentExists)"
        }
        $roleId = "$tableId/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000001"
        $mockDeploymentEnvironment.Resources[$roleId] = $true
        $roleIds += $roleId
    }
    [pscustomobject]@{
        ProvisioningState = 'Succeeded'
        Outputs = @{ tableRoleAssignmentIds = @{ Value = $roleIds } }
    }
}
function Invoke-MgGraphRequest {
    param([string]$Method, [string]$Uri, [string]$Body)
    if ($Method -eq 'Post') {
        if ($mockDeploymentEnvironment.FailGraph) { throw 'Simulated Graph failure' }
        $assignment = $Body | ConvertFrom-Json
        $mockDeploymentEnvironment.Assignments += $assignment
        $mockDeploymentEnvironment.GraphPosts++
    } elseif ($Uri -like '*appRoleAssignments*') {
        [pscustomobject]@{ value = @($mockDeploymentEnvironment.Assignments) }
    } elseif ($Uri -like '*appId eq*') {
        [pscustomobject]@{
            value = @([pscustomobject]@{
                id = '44444444-4444-4444-4444-444444444444'
                appRoles = @(
                    [pscustomobject]@{
                        id = '55555555-5555-5555-5555-555555555555'
                        value = 'AuditLog.Read.All'; isEnabled = $true; allowedMemberTypes = @('Application')
                    },
                    [pscustomobject]@{
                        id = '66666666-6666-6666-6666-666666666666'
                        value = 'DeviceManagementManagedDevices.ReadWrite.All'; isEnabled = $true; allowedMemberTypes = @('Application')
                    },
                    [pscustomobject]@{
                        id = '88888888-8888-8888-8888-888888888888'
                        value = 'GroupMember.Read.All'; isEnabled = $true; allowedMemberTypes = @('Application')
                    },
                    [pscustomobject]@{
                        id = '99999999-9999-9999-9999-999999999999'
                        value = 'Device.Read.All'; isEnabled = $true; allowedMemberTypes = @('Application')
                    }
                )
            })
        }
    } else {
        [pscustomobject]@{ id = $testPrincipalId }
    }
}
# Az.Automation 1.13.0 stores runbooks from Import-AzAutomationRunbook as one line without parameters.
function Import-AzAutomationRunbook { throw 'Runbooks must be imported through the Azure Automation REST API.' }
function Get-AzAutomationRunbook { throw 'Runbooks must be read through the Azure Automation REST API.' }
function Get-AzAccessToken {
    [CmdletBinding()]
    param([string]$ResourceUrl, [switch]$AsSecureString)
    Assert-Condition ($ResourceUrl -eq 'https://management.azure.com/' -and $AsSecureString) 'Runbook requests must use a SecureString Resource Manager token.'
    [pscustomobject]@{ Token = (ConvertTo-SecureString -String 'test-token' -AsPlainText -Force) }
}
# Emulates the runbook REST API: content uploads and publishing finish asynchronously, and publishing reads the param block.
function Invoke-WebRequest {
    [CmdletBinding()]
    param(
        [string]$Uri, [string]$Method, [byte[]]$Body, [string]$ContentType,
        [string]$Authentication, [securestring]$Token, [switch]$SkipHttpErrorCheck
    )
    Assert-Condition ($Authentication -eq 'Bearer' -and $null -ne $Token -and $SkipHttpErrorCheck) 'Runbook requests must use a bearer token and read HTTP errors.'
    $runbooksUri = "https://management.azure.com$testAutomationId/runbooks/"
    $requestPath, $requestQuery = $Uri -split '\?', 2
    Assert-Condition ($requestPath.StartsWith($runbooksUri, [StringComparison]::OrdinalIgnoreCase)) "Unexpected web request '$Uri'."
    $runbookName, $operation = $requestPath.Substring($runbooksUri.Length) -split '/', 2
    $runbook = $mockDeploymentEnvironment.Runbooks[$runbookName]
    if ($Method -eq 'GET' -and $operation -like 'operationResults/*') {
        return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = '' }
    }
    Assert-Condition ($requestQuery -eq 'api-version=2023-11-01') 'Runbook requests must use the template API version.'
    $acceptedResponse = [pscustomobject]@{
        StatusCode = 202
        Headers = @{ Location = "$runbooksUri$runbookName/operationResults/$([guid]::NewGuid())?api-version=2023-11-01"; 'Retry-After' = '0' }
        Content = ''
    }
    if ($Method -eq 'GET' -and $null -eq $operation) {
        if ($null -eq $runbook) {
            return [pscustomobject]@{ StatusCode = 404; Headers = @{}; Content = '{"error":{"code":"ResourceNotFound","message":"Not found."}}' }
        }
        $publishedParameters = @{}
        foreach ($parameterName in $runbook.Parameters) { $publishedParameters[$parameterName] = @{ type = 'System.String'; isMandatory = $false } }
        $runbookResource = @{
            id = "$testAutomationId/runbooks/$runbookName"
            properties = @{ runbookType = 'PowerShell72'; state = $runbook.State; parameters = $publishedParameters }
        }
        return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = ($runbookResource | ConvertTo-Json -Depth 5 -Compress) }
    }
    if ($Method -eq 'PUT' -and $null -eq $operation) {
        $runbookDefinition = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json -AsHashtable
        Assert-Condition ($ContentType -eq 'application/json' -and $runbookDefinition.name -eq $runbookName -and
            $runbookDefinition.location -eq 'westeurope' -and $runbookDefinition.properties.runbookType -eq 'PowerShell72') `
            'Runbooks must be PowerShell 7.2 runbooks in the Automation Account location.'
        if ($null -eq $runbook) {
            $mockDeploymentEnvironment.Runbooks[$runbookName] = [pscustomobject]@{ Name = $runbookName; State = 'New'; Parameters = @(); Draft = '' }
        }
        return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = '{}' }
    }
    if ($Method -eq 'PUT' -and $operation -eq 'draft/content') {
        Assert-Condition ($null -ne $runbook -and $ContentType -eq 'text/powershell') 'Runbook content must be uploaded as text/powershell.'
        $runbook.Draft = [Text.Encoding]::UTF8.GetString($Body)
        return $acceptedResponse
    }
    if ($Method -eq 'POST' -and $operation -eq 'publish') {
        Assert-Condition ($null -ne $runbook -and $runbook.Draft -ne '') 'Only uploaded runbook content can be published.'
        $runbookAst = [Management.Automation.Language.Parser]::ParseInput($runbook.Draft, [ref]$null, [ref]$null)
        $runbook.Parameters = @(if ($null -ne $runbookAst.ParamBlock -and -not $mockDeploymentEnvironment.DropRunbookParameters) {
            $runbookAst.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        })
        $runbook.State = 'Published'
        $mockDeploymentEnvironment.RunbookContents[$runbookName] = $runbook.Draft
        $mockDeploymentEnvironment.Imports++
        return $acceptedResponse
    }
    throw "Unexpected runbook request $Method $Uri."
}
function Get-AzAutomationSchedule { $mockDeploymentEnvironment.Schedules.Values }
function Get-AzAutomationScheduledRunbook {
    param([string]$RunbookName)
    $mockDeploymentEnvironment.Links.Values | Where-Object { $_.RunbookName -eq $RunbookName }
}
function New-AzAutomationSchedule {
    param([string]$Name)
    $mockDeploymentEnvironment.ScheduleCreations++
    $mockDeploymentEnvironment.Schedules[$Name] = [pscustomobject]@{ Name = $Name }
}
function Remove-AzAutomationSchedule {
    param([string]$Name)
    $mockDeploymentEnvironment.ScheduleRemovals++
    $mockDeploymentEnvironment.Schedules.Remove($Name) | Out-Null
}
function Register-AzAutomationScheduledRunbook {
    param([string]$RunbookName, [string]$ScheduleName, [hashtable]$Parameters)
    if ($mockDeploymentEnvironment.FailWeeklyRegistration -and $ScheduleName -eq 'RepairPrimaryUser-WeeklyAnalysis') {
        throw 'Simulated weekly registration failure'
    }
    # Like Az.Automation, reject schedule parameters that the published runbook does not declare.
    $runbook = $mockDeploymentEnvironment.Runbooks[$RunbookName]
    foreach ($parameterName in $Parameters.Keys) {
        if ($null -eq $runbook -or $runbook.State -ne 'Published' -or $parameterName -notin $runbook.Parameters) {
            throw 'Invalid runbook parameters.'
        }
    }
    $mockDeploymentEnvironment.Links[$ScheduleName] = [pscustomobject]@{
        RunbookName = $RunbookName; ScheduleName = $ScheduleName
    }
}
function Unregister-AzAutomationScheduledRunbook {
    param([string]$ScheduleName)
    $mockDeploymentEnvironment.Links.Remove($ScheduleName) | Out-Null
}
function Get-AzAutomationVariable { $mockDeploymentEnvironment.Variables.Values }
function New-AzAutomationVariable {
    param([string]$Name, [object]$Value, [bool]$Encrypted, [string]$Description)
    Assert-Condition ($Value -is [string] -and -not $Encrypted -and -not [string]::IsNullOrWhiteSpace($Description)) `
        'Exclusion variables must be unencrypted, described String variables.'
    $mockDeploymentEnvironment.VariableCreations++
    $mockDeploymentEnvironment.Variables[$Name] = [pscustomobject]@{ Name = $Name; Value = $Value; Encrypted = $Encrypted }
}
function Set-AzAutomationVariable {
    param([string]$Name, [object]$Value, [bool]$Encrypted)
    Assert-Condition ($Value -is [string] -and $mockDeploymentEnvironment.Variables.ContainsKey($Name)) 'Only existing variables must be updated.'
    $mockDeploymentEnvironment.VariableUpdates++
    $mockDeploymentEnvironment.Variables[$Name].Value = $Value
}

try {
    # Adopt accounts left by an older deployment, then interrupt the Graph stage.
    $mockDeploymentEnvironment.Resources[$testStorageId] = $true
    $mockDeploymentEnvironment.Resources[$testAutomationId] = $true
    Assert-DeploymentFailure -Parameters $initialParameters -ExpectedMessage 'Simulated Graph failure'
    $savedCheckpoint = Read-TestCheckpoint
    Assert-Condition ($savedCheckpoint.completedStages.Contains('AzureResourcesReady')) 'Foundation must be checkpointed before Graph.'
    Assert-Condition (-not $savedCheckpoint.completedStages.Contains('GraphPermissionsGranted')) 'A failed Graph stage must remain incomplete.'
    Assert-Condition ($savedCheckpoint.resources.Count -eq 8) 'Both accounts, three tables, and three role IDs must be recorded.'
    Assert-Condition ($savedCheckpoint.managedIdentityPrincipalId -eq $testPrincipalId) 'The managed identity must be recorded.'

    # Complete Graph and both imports, but interrupt the second schedule after creation.
    $mockDeploymentEnvironment.FailGraph = $false
    $mockDeploymentEnvironment.FailWeeklyRegistration = $true
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Simulated weekly registration failure'
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq 1) 'Resume must skip verified Bicep resources.'
    Assert-Condition ((Read-TestCheckpoint).completedStages.Contains('RepairPrimaryUser-DailyCollection')) 'The daily schedule must be checkpointed separately.'
    $mockDeploymentEnvironment.FailWeeklyRegistration = $false
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ((Read-TestCheckpoint).deploymentCompleted) 'Resume must finish the installation.'
    Assert-Condition ($mockDeploymentEnvironment.Imports -eq 2) 'Completed runbook imports must be skipped.'
    Assert-Condition ($mockDeploymentEnvironment.ScheduleCreations -eq 3) 'Only the interrupted schedule must be retried.'
    Assert-Condition ($mockDeploymentEnvironment.ScheduleRemovals -eq 1) 'Only the uncheckpointed partial schedule must be replaced.'
    Assert-Condition ($mockDeploymentEnvironment.GraphPosts -eq 4) 'Existing Graph assignments must not be duplicated.'
    Assert-Condition ((Read-TestCheckpoint).automationResourceIds.Count -eq 6) 'Runbook, schedule, and variable resource IDs must be recorded.'

    # Repeated successful resumes preserve existing schedules and runbooks.
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq 1 -and $mockDeploymentEnvironment.Imports -eq 2 -and
        $mockDeploymentEnvironment.ScheduleCreations -eq 3) 'A completed resume must avoid redeployment.'
    Assert-DeploymentFailure -Parameters @{ DeploymentStatePath = $checkpointPath } -ExpectedMessage 'Resume was declined'
    Assert-Condition ($mockDeploymentEnvironment.ConfirmationRequests -eq 1 -and
        $mockDeploymentEnvironment.ConfirmationPrompts[0].EndsWith('Type YES in capital letters to continue')) 'Automatic resume must ask for YES in capital letters.'
    # A yes in the wrong letter case asks again instead of cancelling.
    $mockDeploymentEnvironment.ConfirmationAnswers.Enqueue('yes')
    $mockDeploymentEnvironment.ConfirmationAnswer = 'YES'
    $confirmationOutput = & $deploymentScript -DeploymentStatePath $checkpointPath 3>&1 | Out-String -Width 4096
    Assert-Condition ($mockDeploymentEnvironment.ConfirmationRequests -eq 3 -and
        $confirmationOutput.Contains('Confirmation requires YES in capital letters.')) 'A lowercase yes must repeat the confirmation.'
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq 1) 'A confirmed parameterless resume must reuse saved configuration.'

    # Exclusion variables start empty, change only when their parameter is supplied, and otherwise keep portal edits.
    $groupVariable = $mockDeploymentEnvironment.Variables['RepairPrimaryUser-ExcludedGroupIds']
    $prefixVariable = $mockDeploymentEnvironment.Variables['RepairPrimaryUser-ExcludedDeviceNamePrefixes']
    Assert-Condition ($mockDeploymentEnvironment.VariableCreations -eq 2 -and $mockDeploymentEnvironment.VariableUpdates -eq 0 -and
        $groupVariable.Value -eq '' -and $prefixVariable.Value -eq '') 'Exclusion variables must be created once, without exclusions.'
    & $deploymentScript @resumeParameters -ExcludedGroupIds '77777777-7777-7777-7777-777777777777' -ExcludedDeviceNamePrefixes 'KIOSK-', 'LAB-*' | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.VariableUpdates -eq 2 -and $groupVariable.Value -eq '77777777-7777-7777-7777-777777777777' -and
        $prefixVariable.Value -eq 'KIOSK-, LAB-*') 'Supplied exclusions must update the variables on resume.'
    $clearOutput = & $deploymentScript @resumeParameters -ExcludedDeviceNamePrefixes @() | Out-String -Width 4096
    Assert-Condition ($mockDeploymentEnvironment.VariableUpdates -eq 3 -and $prefixVariable.Value -eq '' -and
        $groupVariable.Value -eq '77777777-7777-7777-7777-777777777777' -and
        $clearOutput.Contains('Updated Automation variable RepairPrimaryUser-ExcludedDeviceNamePrefixes (empty, no exclusions).') -and
        $clearOutput.Contains('Kept Automation variable RepairPrimaryUser-ExcludedGroupIds. Use -ExcludedGroupIds to change it.')) `
        'An empty list must clear only its own variable.'
    # pwsh -File passes a list as one comma-separated string.
    & $deploymentScript @resumeParameters -ExcludedGroupIds '77777777-7777-7777-7777-777777777777,88888888-8888-8888-8888-888888888888' `
        -ExcludedDeviceNamePrefixes 'KIOSK-,LAB-*' | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.VariableUpdates -eq 5 -and
        $groupVariable.Value -eq '77777777-7777-7777-7777-777777777777, 88888888-8888-8888-8888-888888888888' -and
        $prefixVariable.Value -eq 'KIOSK-, LAB-*') 'Comma-separated lists must be stored like arrays.'
    Assert-DeploymentFailure -Parameters ($resumeParameters + @{ ExcludedDeviceNamePrefixes = @('KIOSK-', '*') }) `
        -ExpectedMessage "Parameter ExcludedDeviceNamePrefixes contains '[*]'."
    Assert-DeploymentFailure -Parameters ($resumeParameters + @{ ExcludedGroupIds = 'Shared-Devices' }) `
        -ExpectedMessage "Parameter ExcludedGroupIds contains 'Shared-Devices', which is not a group object ID."
    # pwsh -File turns -ExcludedDeviceNamePrefixes 'KIOSK-', 'LAB-' into the literal text 'KIOSK-',
    Assert-DeploymentFailure -Parameters ($resumeParameters + @{ ExcludedDeviceNamePrefixes = "'KIOSK-'," }) `
        -ExpectedMessage "Parameter ExcludedDeviceNamePrefixes contains 'KIOSK-', including quotation marks."
    Assert-Condition ($mockDeploymentEnvironment.VariableUpdates -eq 5) 'Invalid exclusions must not change the variables.'

    # Deleted cloud objects and changed source fingerprints invalidate only their stages.
    $mockDeploymentEnvironment.Runbooks.Remove('Collect-PrimaryUserSignInData')
    $mockDeploymentEnvironment.Links.Remove('RepairPrimaryUser-DailyCollection')
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.Imports -eq 3 -and $mockDeploymentEnvironment.ScheduleCreations -eq 4) 'Missing runbooks and links must be repaired.'
    $savedCheckpoint = Read-TestCheckpoint
    $savedCheckpoint.completedStages['Repair-PrimaryUserAssignments'] = 'outdated-source-hash'
    $savedCheckpoint | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $checkpointPath
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.Imports -eq 4 -and $mockDeploymentEnvironment.Deployments -eq 1) 'A changed runbook hash must trigger only its import.'

    # Az.Automation 1.13.0 published runbooks as one line without parameters, so registering their schedules failed.
    $mockDeploymentEnvironment.Runbooks['Collect-PrimaryUserSignInData'].Parameters = @()
    $mockDeploymentEnvironment.Links.Remove('RepairPrimaryUser-DailyCollection')
    $repairOutput = & $deploymentScript @resumeParameters 3>&1 | Out-String -Width 4096
    $collectorSourcePath = Join-Path (Split-Path (Split-Path $deploymentScript -Parent) -Parent) 'Runbooks\Collect-PrimaryUserSignInData.ps1'
    Assert-Condition ($mockDeploymentEnvironment.Imports -eq 5 -and
        $repairOutput.Contains('Published runbook Collect-PrimaryUserSignInData does not declare the parameters')) 'A published runbook without parameters must be imported again.'
    Assert-Condition ($mockDeploymentEnvironment.RunbookContents['Collect-PrimaryUserSignInData'] -ceq
        [IO.File]::ReadAllText($collectorSourcePath)) 'Runbook files must be uploaded unchanged.'
    Assert-Condition ($mockDeploymentEnvironment.Links.ContainsKey('RepairPrimaryUser-DailyCollection') -and
        (Read-TestCheckpoint).deploymentCompleted) 'The schedule must be registered after the runbook is repaired.'

    # An import completes only when the published runbook declares the parameters of its source file.
    $mockDeploymentEnvironment.Runbooks.Remove('Repair-PrimaryUserAssignments')
    $mockDeploymentEnvironment.DropRunbookParameters = $true
    Assert-DeploymentFailure -Parameters $resumeParameters `
        -ExpectedMessage 'was uploaded, but the published runbook does not declare the parameters StorageAccountName'
    Assert-Condition (-not (Read-TestCheckpoint).completedStages.Contains('Repair-PrimaryUserAssignments')) 'An unverified import must not be checkpointed.'
    $mockDeploymentEnvironment.DropRunbookParameters = $false
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ((Read-TestCheckpoint).deploymentCompleted -and
        $mockDeploymentEnvironment.Runbooks['Repair-PrimaryUserAssignments'].Parameters -contains 'DaysToAnalyze') 'A resume must import the unverified runbook again.'
    $mockDeploymentEnvironment.Resources.Remove("$testStorageId/tableServices/default/tables/PrimaryUserAudit")
    $mockDeploymentEnvironment.ThrowMissingResource = $true
    & $deploymentScript @resumeParameters | Out-Null
    $mockDeploymentEnvironment.ThrowMissingResource = $false
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq 2) 'Missing foundation resources must trigger reconciliation.'

    # Read errors and parameter conflicts must fail rather than creating another deployment.
    $mockDeploymentEnvironment.DenyResourceReads = $true
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'HTTP 403'
    $mockDeploymentEnvironment.DenyResourceReads = $false
    $mockDeploymentEnvironment.ResourceResponseOverride = [pscustomobject]@{
        StatusCode = 404
        Content = '{"error":{"code":"SubscriptionNotFound","message":"Subscription does not exist."}}'
    }
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'SubscriptionNotFound'
    $mockDeploymentEnvironment.ResourceResponseOverride = [pscustomobject]@{
        StatusCode = 404
        Content = 'Unknown endpoint'
    }
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Unknown endpoint'
    $mockDeploymentEnvironment.ResourceResponseOverride = [pscustomobject]@{
        StatusCode = 403
        Content = '{"error":{"code":"ResourceNotFound","message":"Access denied."}}'
    }
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'HTTP 403'
    $mockDeploymentEnvironment.ResourceResponseOverride = [pscustomobject]@{
        StatusCode = 503
        Content = 'Service unavailable'
    }
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Service unavailable'
    $mockDeploymentEnvironment.ResourceResponseOverride = [pscustomobject]@{
        StatusCode = 200
        Content = '{"name":"missing-id"}'
    }
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Azure returned an unexpected resource'
    $mockDeploymentEnvironment.ResourceResponseOverride = $null
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq 2) 'Authorization errors must never be treated as missing resources.'
    Assert-DeploymentFailure -Parameters ($resumeParameters + @{ ResourceGroupName = 'rg-conflicting' }) -ExpectedMessage 'differs from the checkpoint'
    $checkpointBeforePreview = Get-Content -LiteralPath $checkpointPath -Raw
    & $deploymentScript @resumeParameters -WhatIf | Out-Null
    Assert-Condition ((Get-Content -LiteralPath $checkpointPath -Raw) -eq $checkpointBeforePreview) 'WhatIf must not update the checkpoint.'

    # ForceRecreate is explicit, and even a failed Bicep call preserves discovered accounts.
    $mockDeploymentEnvironment.FailBicep = $true
    Assert-DeploymentFailure -Parameters ($initialParameters + @{ ForceRecreate = $true }) -ExpectedMessage 'Simulated Bicep failure'
    Assert-Condition ((Read-TestCheckpoint).resources.Contains($testStorageId)) 'Partial resources must survive in the checkpoint after failure.'
    Assert-Condition (-not (Read-TestCheckpoint).completedStages.Contains('AzureResourcesReady')) 'A failed resource deployment must not be checkpointed as complete.'
    $mockDeploymentEnvironment.FailBicep = $false
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ((Read-TestCheckpoint).deploymentCompleted) 'A failed Bicep deployment must be resumable.'
    & $deploymentScript @initialParameters -ForceRecreate -SkipGraphPermissionGrant | Out-Null
    Assert-Condition (-not (Read-TestCheckpoint).completedStages.Contains('GraphPermissionsGranted')) 'Skipped Graph permissions must remain incomplete.'
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ((Read-TestCheckpoint).completedStages.Contains('GraphPermissionsGranted')) 'A later resume must reconcile previously skipped permissions.'
    Set-Content -LiteralPath $checkpointPath -Value '{"version":1}'
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Invalid deployment checkpoint'
    Set-Content -LiteralPath $checkpointPath -Value '{invalid-json'
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'Cannot read deployment checkpoint'
    Assert-Condition ((Get-Content -LiteralPath $checkpointPath -Raw).Trim() -eq '{invalid-json') 'An unreadable checkpoint must not be overwritten.'
    Remove-Item -LiteralPath $checkpointPath -Force
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'No deployment checkpoint exists'
    Assert-DeploymentFailure -Parameters @{ DeploymentStatePath = $checkpointPath } -ExpectedMessage 'are required when starting without a checkpoint'
    $mockDeploymentEnvironment.Resources.Clear()
    $mockDeploymentEnvironment.ResourceGroupExists = $false
    & $deploymentScript @initialParameters | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.ResourceGroupExists -and (Read-TestCheckpoint).deploymentCompleted) 'A new resource group must still be deployable.'

    # An existing resource group without the storage account reports its tables as ParentResourceNotFound.
    $mockDeploymentEnvironment.Resources.Clear()
    $deploymentsBeforeExistingGroup = $mockDeploymentEnvironment.Deployments
    & $deploymentScript @initialParameters -ForceRecreate | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq $deploymentsBeforeExistingGroup + 1 -and
        (Read-TestCheckpoint).deploymentCompleted) 'An existing resource group without solution resources must be deployable.'

    # A Contributor cannot write role assignments: deploy the rest and print the manual steps, even if a later stage fails.
    $tableIdPrefix = "$testStorageId/tableServices/default/tables"
    $mockDeploymentEnvironment.Resources.Clear()
    $mockDeploymentEnvironment.DenyRoleAssignmentWrite = $true
    $mockDeploymentEnvironment.FailWeeklyRegistration = $true
    $deploymentsBeforeContributor = $mockDeploymentEnvironment.Deployments
    $contributorOutput = [Collections.Generic.List[string]]::new()
    $contributorFailure = $null
    try {
        & $deploymentScript @initialParameters -ForceRecreate 3>&1 | ForEach-Object { $contributorOutput.Add([string]$_) }
    } catch {
        $contributorFailure = $_
    }
    $contributorText = $contributorOutput -join "`n"
    $savedCheckpoint = Read-TestCheckpoint
    Assert-Condition ($null -ne $contributorFailure -and
        $contributorFailure.Exception.Message -like '*Simulated weekly registration failure*') 'A later stage failure must still fail the run.'
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq $deploymentsBeforeContributor + 2) 'Denied role assignments must trigger one deployment without them.'
    Assert-Condition ($savedCheckpoint.tableRoleAssignmentMode -eq 'Manual' -and $savedCheckpoint.roleAssignmentIds.Count -eq 0 -and
        $savedCheckpoint.completedStages.Contains('AzureResourcesReady')) 'The fallback deployment must be checkpointed in manual mode.'
    Assert-Condition ($contributorText.Contains('New-AzRoleAssignment') -and $contributorText.Contains($testPrincipalId) -and
        $contributorText.Contains("'$tableIdPrefix/PrimaryUserAudit'")) 'Manual steps must survive a later stage failure.'

    $mockDeploymentEnvironment.FailWeeklyRegistration = $false
    $contributorText = & $deploymentScript @resumeParameters 3>&1 | Out-String -Width 4096
    $savedCheckpoint = Read-TestCheckpoint
    Assert-Condition ($mockDeploymentEnvironment.Deployments -eq $deploymentsBeforeContributor + 2) 'Manual mode resumes must not redeploy verified resources.'
    Assert-Condition (-not $savedCheckpoint.deploymentCompleted -and
        $savedCheckpoint.completedStages.Contains('RepairPrimaryUser-WeeklyAnalysis')) 'All other stages must finish while role assignments are missing.'
    foreach ($tableName in @('PrimaryUserDaily', 'PrimaryUserState', 'PrimaryUserAudit')) {
        Assert-Condition ($contributorText.Contains("'$tableIdPrefix/$tableName'")) "Manual steps must list table $tableName."
    }
    Assert-Condition ($contributorText.Contains("-Resume -DeploymentStatePath '$checkpointPath'")) 'Manual steps must include the resume command.'

    # Wrong roles, sibling resources, and similar names do not satisfy table assignments.
    $mockDeploymentEnvironment.ManualRoleAssignments = @(
        @{ Scope = "$tableIdPrefix/PrimaryUserDaily"; RoleDefinitionId = $tableRoleDefinitionId }
        @{ Scope = "$tableIdPrefix/PrimaryUserState"; RoleDefinitionId = $readerRoleDefinitionId }
        @{ Scope = "$tableIdPrefix/PrimaryUserAuditArchive"; RoleDefinitionId = $tableRoleDefinitionId }
        @{ Scope = "${testStorageId}archive"; RoleDefinitionId = $tableRoleDefinitionId }
    )
    $contributorText = & $deploymentScript @resumeParameters 3>&1 | Out-String -Width 4096
    Assert-Condition (-not (Read-TestCheckpoint).deploymentCompleted) 'Partial manual role assignments must leave deployment incomplete.'
    Assert-Condition (-not $contributorText.Contains("'$tableIdPrefix/PrimaryUserDaily'") -and
        $contributorText.Contains("'$tableIdPrefix/PrimaryUserState'") -and
        $contributorText.Contains("'$tableIdPrefix/PrimaryUserAudit'")) 'Manual steps must list only uncovered tables.'

    # A storage account scope assignment covers all tables.
    $mockDeploymentEnvironment.ManualRoleAssignments = @(@{ Scope = $testStorageId; RoleDefinitionId = $tableRoleDefinitionId })
    & $deploymentScript @resumeParameters | Out-Null
    Assert-Condition ((Read-TestCheckpoint).deploymentCompleted -and
        $mockDeploymentEnvironment.Deployments -eq $deploymentsBeforeContributor + 2) 'Verified manual role assignments must complete the deployment.'

    # Assignments created manually under other names make template role assignments conflict.
    $mockDeploymentEnvironment.DenyRoleAssignmentWrite = $false
    $mockDeploymentEnvironment.RoleAssignmentExists = $true
    $deploymentsBeforeConflict = $mockDeploymentEnvironment.Deployments
    & $deploymentScript @initialParameters -ForceRecreate 3>$null | Out-Null
    $savedCheckpoint = Read-TestCheckpoint
    Assert-Condition ($savedCheckpoint.deploymentCompleted -and $savedCheckpoint.tableRoleAssignmentMode -eq 'Manual' -and
        $mockDeploymentEnvironment.Deployments -eq $deploymentsBeforeConflict + 2) 'Existing manual role assignments must be adopted.'
    $mockDeploymentEnvironment.RoleAssignmentExists = $false
    $mockDeploymentEnvironment.ManualRoleAssignments = @()

    $layoutDeploymentDirectory = Join-Path $layoutTestDirectory 'Deployment'
    $layoutRunbooksDirectory = Join-Path $layoutTestDirectory 'Runbooks'
    New-Item -Path @($layoutDeploymentDirectory, $layoutRunbooksDirectory) -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $deploymentScript -Destination $layoutDeploymentDirectory
    Copy-Item -LiteralPath (Join-Path (Split-Path $deploymentScript -Parent) 'main.bicep') -Destination $layoutDeploymentDirectory
    $sourceSolutionRoot = Split-Path (Split-Path $deploymentScript -Parent) -Parent
    $runbookNames = @('Collect-PrimaryUserSignInData', 'Repair-PrimaryUserAssignments')
    foreach ($runbookName in $runbookNames) {
        $sourceRunbookPath = Join-Path $sourceSolutionRoot "Runbooks\$runbookName.ps1"
        Copy-Item -LiteralPath $sourceRunbookPath -Destination $layoutRunbooksDirectory
        # The adjacent copy differs from the parent copy, so the uploaded content shows which file was imported.
        [IO.File]::WriteAllText((Join-Path $layoutDeploymentDirectory "$runbookName.ps1"),
            [IO.File]::ReadAllText($sourceRunbookPath) + "`n# Adjacent copy`n")
    }
    $deploymentScript = Join-Path $layoutDeploymentDirectory 'Deploy-RepairPrimaryUser.ps1'

    & $deploymentScript @initialParameters -ForceRecreate -SkipGraphPermissionGrant | Out-Null
    foreach ($runbookName in $runbookNames) {
        Assert-Condition ($mockDeploymentEnvironment.RunbookContents[$runbookName] -ceq
            [IO.File]::ReadAllText((Join-Path $layoutRunbooksDirectory "$runbookName.ps1"))) 'Parent Runbooks must take precedence over adjacent copies.'
    }

    $parentCollectorPath = Join-Path $layoutRunbooksDirectory 'Collect-PrimaryUserSignInData.ps1'
    $adjacentCollectorPath = Join-Path $layoutDeploymentDirectory 'Collect-PrimaryUserSignInData.ps1'
    Remove-Item -LiteralPath $parentCollectorPath -Force
    & $deploymentScript @initialParameters -ForceRecreate -SkipGraphPermissionGrant | Out-Null
    Assert-Condition ($mockDeploymentEnvironment.RunbookContents['Collect-PrimaryUserSignInData'] -ceq
        [IO.File]::ReadAllText($adjacentCollectorPath)) 'A missing parent collector must fall back to the adjacent file.'
    Assert-Condition ($mockDeploymentEnvironment.RunbookContents['Repair-PrimaryUserAssignments'] -ceq
        [IO.File]::ReadAllText((Join-Path $layoutRunbooksDirectory 'Repair-PrimaryUserAssignments.ps1'))) 'Each runbook must be resolved independently.'

    Remove-Item -LiteralPath (Join-Path $layoutRunbooksDirectory 'Repair-PrimaryUserAssignments.ps1') -Force
    & $deploymentScript @initialParameters -ForceRecreate -SkipGraphPermissionGrant | Out-Null
    foreach ($runbookName in $runbookNames) {
        Assert-Condition ($mockDeploymentEnvironment.RunbookContents[$runbookName] -ceq
            [IO.File]::ReadAllText((Join-Path $layoutDeploymentDirectory "$runbookName.ps1"))) 'Both runbooks must support deployment from the same folder.'
    }

    Remove-Item -LiteralPath $adjacentCollectorPath -Force
    $checkpointBeforeMissingRunbook = Get-Content -LiteralPath $checkpointPath -Raw
    $missingRunbookFailure = $null
    try {
        & $deploymentScript @initialParameters -ForceRecreate -SkipGraphPermissionGrant | Out-Null
    } catch {
        $missingRunbookFailure = $_
    }
    Assert-Condition ($null -ne $missingRunbookFailure) 'A runbook missing from both locations must stop deployment.'
    Assert-Condition ($missingRunbookFailure.Exception.Message.Contains($parentCollectorPath) -and
        $missingRunbookFailure.Exception.Message.Contains($adjacentCollectorPath)) 'Missing-runbook errors must identify both checked paths.'
    Assert-Condition ((Get-Content -LiteralPath $checkpointPath -Raw) -eq
        $checkpointBeforeMissingRunbook) 'Missing runbooks must fail before changing the deployment checkpoint.'

    # A resume from a folder without runbook files verifies runbooks that the checkpoint already imported.
    $importsBeforeSourcelessResume = $mockDeploymentEnvironment.Imports
    $sourcelessOutput = & $deploymentScript @resumeParameters 3>&1 | Out-String -Width 4096
    Assert-Condition ((Read-TestCheckpoint).deploymentCompleted -and
        $mockDeploymentEnvironment.Imports -eq $importsBeforeSourcelessResume) 'Imported runbooks must not require source files on resume.'
    Assert-Condition ($sourcelessOutput.Contains($parentCollectorPath) -and
        $sourcelessOutput.Contains('content changes were not checked')) 'Sourceless resumes must report the unchecked runbook.'
    $mockDeploymentEnvironment.Runbooks['Collect-PrimaryUserSignInData'].Parameters = @('StorageAccountName')
    Assert-DeploymentFailure -Parameters $resumeParameters `
        -ExpectedMessage 'does not declare the schedule parameters RetentionDays, and its source file was not found to import it again'
    $mockDeploymentEnvironment.Runbooks.Remove('Collect-PrimaryUserSignInData')
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'is not published in Automation Account'

    $layoutTemplatePath = Join-Path $layoutDeploymentDirectory 'main.bicep'
    (Get-Content -LiteralPath $layoutTemplatePath -Raw) -replace '(?m)^param assignTableRoles bool = true\r?\n', '' |
        Set-Content -LiteralPath $layoutTemplatePath
    Assert-DeploymentFailure -Parameters $resumeParameters -ExpectedMessage 'is from an older version'
    Write-Output 'Deployment recovery tests passed.'
} finally {
    if (Test-Path -LiteralPath $checkpointPath) { Remove-Item -LiteralPath $checkpointPath -Force }
    if (Test-Path -LiteralPath $layoutTestDirectory) { Remove-Item -LiteralPath $layoutTestDirectory -Recurse -Force }
    if (Test-Path -LiteralPath $testDirectory) { Remove-Item -LiteralPath $testDirectory -Force }
}
