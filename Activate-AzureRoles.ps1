<#
.SYNOPSIS
    Activates Azure RBAC roles for which the current user is eligible
    through Microsoft Entra Privileged Identity Management (PIM).

.DESCRIPTION
    Discovers the current user's Azure RBAC PIM-eligible assignments and
    submits SelfActivate requests for each role.

    Default behavior is PREVIEW ONLY.
    Use -Activate to actually submit activation requests.

    Activation duration:
        8 hours (PT8H)

    Justification:
        Prompted for at activation time

.NOTES
    Requires:
        Az.Accounts
        Az.Resources

    Microsoft documentation:
        https://learn.microsoft.com/en-us/azure/active-directory/privileged-identity-management/pim-resource-roles-activate-your-roles

        https://learn.microsoft.com/en-us/powershell/module/az.resources/get-azroleeligibilityscheduleinstance

        https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-requests/create

    Important:
        The actual maximum activation duration is controlled by the
        PIM policy configured by your administrator. Requesting PT8H
        does not override a shorter PIM policy maximum.

.EXAMPLE
    .\Activate-AzureRoles.ps1

    Preview eligible roles without activating anything.

.EXAMPLE
    .\Activate-AzureRoles.ps1 -Activate

    Activate all discovered eligible Azure RBAC roles. The activation duration
    is prompted for, with 8 hours as the default.

.EXAMPLE
    .\Activate-AzureRoles.ps1 -Activate -RoleName "Contributor"

    Activate only eligible roles named "Contributor".

.EXAMPLE
    .\Activate-AzureRoles.ps1 -Activate -RoleName "Security Reader","Contributor"

    Activate only the specified eligible roles.

.EXAMPLE
    .\Activate-AzureRoles.ps1 -NoLogin

    Use the currently authenticated Az session instead of prompting for login.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    # Actually submit PIM activation requests.
    # Without this switch the script is preview-only.
    [switch]$Activate,

    # Optional role-name filter.
    # If omitted, every eligible Azure RBAC role is considered.
    [string[]]$RoleName,

# Requested activation duration.
# 8 hours is the requested/default value.
# Supports hours or minutes, e.g. PT8H, PT1H, PT30M.
[ValidatePattern('^PT(\d+H|\d+M)$')]
[string]$Duration = 'PT8H',

    # Optional PIM justification. Prompted for when activating if omitted.
    [string]$Justification,

    # Do not call Connect-AzAccount if no current context exists.
    [switch]$NoLogin
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'

$ApiVersion = '2020-10-01'

# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------

function Write-Section {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkGray
    Write-Host $Message -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkGray
}

function Get-RequiredAzModules {
    $requiredModules = @(
        'Az.Accounts',
        'Az.Resources'
    )

    foreach ($module in $requiredModules) {
        if (-not (Get-Module -ListAvailable -Name $module)) {
            throw @"
Required PowerShell module '$module' is not installed.

Install it with:

    Install-Module $module -Scope CurrentUser

"@
        }
    }
}

function Get-RoleName {
    param(
        [Parameter(Mandatory)]
        $Role
    )

    # Get-AzRoleEligibilityScheduleInstance already provides the
    # friendly role name in RoleDefinitionDisplayName.
    if (-not [string]::IsNullOrWhiteSpace($Role.RoleDefinitionDisplayName)) {
        return $Role.RoleDefinitionDisplayName
    }

    # Fallback if the property is unavailable.
    $roleDefinitionId = $Role.RoleDefinitionId

    if ([string]::IsNullOrWhiteSpace($roleDefinitionId)) {
        return 'Unknown'
    }

    return ($roleDefinitionId -split '/')[-1]
}

function Get-ScopeDisplayName {
    param(
        [Parameter(Mandatory)]
        [string]$Scope
    )

    if ($Scope -eq '/') {
        return 'Tenant Root'
    }

    if ($Scope -match '/subscriptions/([^/]+)$') {
        $subscriptionId = $Matches[1]

        try {
            $subscription = Get-AzSubscription -SubscriptionId $subscriptionId -ErrorAction Stop
            return $subscription.Name
        }
        catch {
            return $subscriptionId
        }
    }

    if ($Scope -match '/resourceGroups/([^/]+)') {
        return "Resource Group: $($Matches[1])"
    }

    if ($Scope -match '/providers/Microsoft.Management/managementGroups/([^/]+)') {
        return "Management Group: $($Matches[1])"
    }

    return $Scope
}

function Get-CurrentPrincipalId {
    $context = Get-AzContext

    if (-not $context) {
        throw 'No Azure context is available.'
    }

    # Get-AzAccessToken requests a token for ARM and exposes the authenticated
    # account information. The PIM API itself requires the Entra object ID
    # as principalId.
    #
    # Get-AzContext.Account.Id is NOT assumed to be the object ID.

    $accountId = $context.Account.Id

    if ([string]::IsNullOrWhiteSpace($accountId)) {
        throw 'Unable to determine the authenticated account.'
    }

    # The Azure PowerShell account object exposes the Entra object ID when
    # available. Otherwise query Microsoft Graph through the Az context.
    try {
        $token = Get-AzAccessToken `
            -ResourceTypeName MSGraph `
            -ErrorAction Stop

        $tokenString = [System.Net.NetworkCredential]::new(
            '',
            $token.Token
        ).Password

        $headers = @{
            Authorization = "Bearer $tokenString"
        }

        $response = Invoke-RestMethod `
            -Method Get `
            -Uri "https://graph.microsoft.com/v1.0/me?`$select=id,userPrincipalName,displayName" `
            -Headers $headers `
            -ErrorAction Stop

        if (-not $response.id) {
            throw 'Microsoft Graph did not return an object ID.'
        }

        return $response
    }
    catch {
        throw @"
Unable to determine your Entra object ID.

The PIM API requires the user's Entra object ID as principalId.

Microsoft Graph access could not be used to resolve it.

Error:
$($_.Exception.Message)

"@
    }
}

function Get-PimEligibleRoles {
    Write-Section 'Discovering PIM-eligible Azure RBAC roles'

    Write-Host 'Querying Azure RBAC PIM eligibility...' -ForegroundColor Gray

    # "/" represents the tenant/root resource scope.
    #
    # asTarget() tells Azure Authorization to return eligible assignments
    # for the currently authenticated user, including assignments inherited
    # through groups.
    $roles = @(
        Get-AzRoleEligibilityScheduleInstance `
            -Scope '/' `
            -Filter 'asTarget()'
    )

    return $roles
}

function New-PimActivationPayload {
    param(
        [Parameter(Mandatory)]
        $Role,

        [Parameter(Mandatory)]
        [string]$PrincipalId,

        [Parameter(Mandatory)]
        [string]$Duration,

        [Parameter(Mandatory)]
        [string]$Justification
    )

    # Preserve assignment conditions if the eligible role has one.
    $properties = @{
        principalId                     = $PrincipalId
        roleDefinitionId                = $Role.RoleDefinitionId
        requestType                     = 'SelfActivate'
        linkedRoleEligibilityScheduleId = $Role.Name
        justification                   = $Justification

        scheduleInfo = @{
            startDateTime = (Get-Date).ToUniversalTime().ToString('o')

            expiration = @{
                type        = 'AfterDuration'
                endDateTime = $null
                duration    = $Duration
            }
        }
    }

    # If the eligibility contains a condition, preserve it when activating.
    if ($Role.PSObject.Properties.Name -contains 'Condition') {
        if (-not [string]::IsNullOrWhiteSpace($Role.Condition)) {
            $properties.condition = $Role.Condition
        }
    }

    if ($Role.PSObject.Properties.Name -contains 'ConditionVersion') {
        if (-not [string]::IsNullOrWhiteSpace($Role.ConditionVersion)) {
            $properties.conditionVersion = $Role.ConditionVersion
        }
    }

    return @{
        properties = $properties
    }
}

function Invoke-PimActivation {
    param(
        [Parameter(Mandatory)]
        $Role,

        [Parameter(Mandatory)]
        [string]$PrincipalId,

        [Parameter(Mandatory)]
        [string]$Duration,

        [Parameter(Mandatory)]
        [string]$Justification
    )

    $requestId = [guid]::NewGuid().Guid

    $scope = $Role.Scope.TrimEnd('/')

    $path = "$scope/providers/Microsoft.Authorization/" +
            "roleAssignmentScheduleRequests/$requestId" +
            "?api-version=$ApiVersion"

    $payload = New-PimActivationPayload `
        -Role $Role `
        -PrincipalId $PrincipalId `
        -Duration $Duration `
        -Justification $Justification

    $json = $payload | ConvertTo-Json -Depth 20

    $response = Invoke-AzRestMethod `
        -Method PUT `
        -Path $path `
        -Payload $json `
        -ErrorAction Stop

    return [PSCustomObject]@{
        RoleName       = Get-RoleName -Role $Role
        Scope          = Get-ScopeDisplayName -Scope $Role.Scope
        Status         = $response.StatusCode
        RequestId      = $requestId
        Response       = $response.Content
    }
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------

Write-Section 'Azure PIM Role Activation'

Write-Host "Requested duration : $Duration"

if ([string]::IsNullOrWhiteSpace($Justification)) {
    Write-Host "Justification      : Prompted at activation"
}
else {
    Write-Host "Justification      : $Justification"
}


if ($Activate) {
    Write-Host "Mode               : ACTIVATE" -ForegroundColor Yellow
}
else {
    Write-Host "Mode               : PREVIEW ONLY" -ForegroundColor Green
    Write-Host ''
    Write-Host 'Nothing will be activated.' -ForegroundColor Green
    Write-Host 'Use -Activate when you are ready to submit the PIM requests.' `
        -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Verify modules
# ---------------------------------------------------------------------------

Get-RequiredAzModules

Import-Module Az.Accounts
Import-Module Az.Resources

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

$context = Get-AzContext

if (-not $context) {

    if ($NoLogin) {
        throw @"
No Azure login was found and -NoLogin was specified.

Run:

    Connect-AzAccount

then run this script again.
"@
    }

    Write-Host ''
    Write-Host 'No Azure session found. Starting Azure login...' `
        -ForegroundColor Yellow

    Connect-AzAccount

    $context = Get-AzContext
}

if (-not $context) {
    throw 'Azure authentication failed or no Azure context is available.'
}

Write-Host ''
Write-Host "Tenant : $($context.Tenant.Id)" -ForegroundColor Gray
Write-Host "Account: $($context.Account.Id)" -ForegroundColor Gray

# ---------------------------------------------------------------------------
# Resolve the actual Entra object ID
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Resolving Entra object ID...' -ForegroundColor Gray

$principal = Get-CurrentPrincipalId

$principalId = $principal.id

Write-Host "User   : $($principal.displayName)" -ForegroundColor Gray
Write-Host "UPN    : $($principal.userPrincipalName)" -ForegroundColor Gray
Write-Host "Object : $principalId" -ForegroundColor Gray

# ---------------------------------------------------------------------------
# Discover eligible roles
# ---------------------------------------------------------------------------

$eligibleRoles = @(Get-PimEligibleRoles)

if ($eligibleRoles.Count -eq 0) {

    Write-Host ''
    Write-Host 'No PIM-eligible Azure RBAC roles were found.' `
        -ForegroundColor Yellow

    return
}

# ---------------------------------------------------------------------------
# Select which group-based Reader assignments to activate
# ---------------------------------------------------------------------------

# Use a local configuration file to select among duplicate group-based Reader
# assignments without publishing organization-specific group names or scopes.

$ConfigPath = Join-Path $PSScriptRoot 'config.psd1'

$PreferredReaderAssignments = @()

if (Test-Path $ConfigPath) {
    $config = Import-PowerShellDataFile -Path $ConfigPath

    if ($config.ContainsKey('PreferredReaderAssignments')) {
        $PreferredReaderAssignments = @(
            $config.PreferredReaderAssignments
        )
    }
}

if ($PreferredReaderAssignments.Count -gt 0) {
    $eligibleRoles = @(
        $eligibleRoles | Where-Object {

            # Keep all non-Reader roles.
            if ($_.RoleDefinitionDisplayName -ne 'Reader') {
                return $true
            }

            # For Reader, only activate explicitly selected
            # group + scope combinations.
            if ($_.PrincipalType -ne 'Group') {
                return $false
            }

            foreach ($assignment in $PreferredReaderAssignments) {

                if (
                    $_.PrincipalDisplayName -eq $assignment.Group -and
                    $_.Scope -eq $assignment.Scope
                ) {
                    return $true
                }
            }

            return $false
        }
    )
}

# ---------------------------------------------------------------------------
# Resolve role names and build display objects
# ---------------------------------------------------------------------------

$roleInventory = foreach ($role in $eligibleRoles) {

    $name = Get-RoleName -Role $role

    [PSCustomObject]@{
        RoleName         = $name
        Scope            = Get-ScopeDisplayName -Scope $role.Scope
        ScopeId          = $role.Scope
        RoleDefinitionId = $role.RoleDefinitionId
        EligibilityId    = $role.Name
        Status           = $role.Status
    }
}

# Optional role filtering
if ($RoleName) {

    $eligibleRoles = @(
        $eligibleRoles | Where-Object {
            $currentName = Get-RoleName -Role $_

            $RoleName -contains $currentName
        }
    )

    $roleInventory = @(
        $roleInventory | Where-Object {
            $RoleName -contains $_.RoleName
        }
    )

    if ($eligibleRoles.Count -eq 0) {
        Write-Host ''
        Write-Host 'No eligible roles matched the -RoleName filter.' `
            -ForegroundColor Yellow

        Write-Host ''
        Write-Host 'Available eligible roles:' -ForegroundColor Cyan

        $roleInventory |
            Sort-Object RoleName, Scope |
            Format-Table RoleName, Scope, Status -AutoSize

        return
    }
}

# ---------------------------------------------------------------------------
# Display what will be activated
# ---------------------------------------------------------------------------

Write-Section 'Eligible Azure RBAC Roles'

$roleInventory |
    Sort-Object RoleName, Scope |
    Format-Table `
        RoleName,
        Scope,
        Status `
        -AutoSize

Write-Host ''
Write-Host "Roles selected: $($eligibleRoles.Count)" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# Preview mode
# ---------------------------------------------------------------------------

if (-not $Activate) {

    Write-Host ''
    Write-Host 'PREVIEW COMPLETE' -ForegroundColor Green

    Write-Host ''
    Write-Host 'To activate these roles, run:' -ForegroundColor Cyan

    Write-Host ''
    Write-Host '    .\Activate-AzureRoles.ps1 -Activate' `
        -ForegroundColor White

    return
}

# ---------------------------------------------------------------------------
# Safety confirmation
# ---------------------------------------------------------------------------

if ([string]::IsNullOrWhiteSpace($Justification)) {
    do {
        $Justification = Read-Host 'Enter PIM justification'
    } while ([string]::IsNullOrWhiteSpace($Justification))
}

# ---------------------------------------------------------------------------
# Prompt for activation duration
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Activation duration' -ForegroundColor Cyan
Write-Host 'Press Enter for the default of 8 hours.' -ForegroundColor Gray
Write-Host 'Examples: 30m, 1h, 2h, 4h, 8h' -ForegroundColor Gray

do {
    $durationInput = Read-Host 'Duration'

    if ([string]::IsNullOrWhiteSpace($durationInput)) {
        $Duration = 'PT8H'
        break
    }

    $durationInput = $durationInput.Trim().ToLower()

    if ($durationInput -match '^(\d+)\s*(m|min|mins|minute|minutes)$') {
        $Duration = "PT$($Matches[1])M"
        break
    }

    if ($durationInput -match '^(\d+)\s*(h|hr|hrs|hour|hours)$') {
        $Duration = "PT$($Matches[1])H"
        break
    }

    if ($durationInput -match '^pt(\d+)(h|m)$') {
        $Duration = "PT$($Matches[1])$($Matches[2].ToUpper())"
        break
    }

    Write-Host ''
    Write-Host "Invalid duration: '$durationInput'" -ForegroundColor Yellow
    Write-Host 'Use examples such as 30m, 1h, 2h, or 8h.' -ForegroundColor Yellow
    Write-Host ''
} while ($true)

# ---------------------------------------------------------------------------
# Confirm activation
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'WARNING: This will submit PIM activation requests.' `
    -ForegroundColor Yellow

Write-Host "Justification      : $Justification"
Write-Host "Requested duration : $Duration"
Write-Host ''

$confirmation = Read-Host 'Type ACTIVATE to continue'

if ($confirmation -cne 'ACTIVATE') {

    Write-Host ''
    Write-Host 'Activation cancelled.' -ForegroundColor Yellow

    return
}

# ---------------------------------------------------------------------------
# Activate roles
# ---------------------------------------------------------------------------

Write-Section 'Activating PIM Roles'

$results = foreach ($role in $eligibleRoles) {

    $roleName = Get-RoleName -Role $role
    $scopeName = Get-ScopeDisplayName -Scope $role.Scope

    Write-Host ''
    Write-Host "Activating: $roleName" -ForegroundColor Cyan
    Write-Host "Scope     : $scopeName" -ForegroundColor Gray

    try {

        $result = Invoke-PimActivation `
            -Role $role `
            -PrincipalId $principalId `
            -Duration $Duration `
            -Justification $Justification

        $responseObject = $null

        if ($result.Response) {
            try {
                $responseObject = $result.Response | ConvertFrom-Json
            }
            catch {
                # Response may not be JSON.
            }
        }

        $status = if ($responseObject.properties.status) {
            $responseObject.properties.status
        }
        else {
            "HTTP $($result.Status)"
        }

        Write-Host "Result    : $status" -ForegroundColor Green

        [PSCustomObject]@{
            RoleName  = $result.RoleName
            Scope     = $result.Scope
            Result    = $status
            RequestId = $result.RequestId
            Error     = $null
        }
    }
    catch {

        Write-Host 'Result    : FAILED' -ForegroundColor Red
        Write-Host "Error     : $($_.Exception.Message)" `
            -ForegroundColor Red

        [PSCustomObject]@{
            RoleName  = $roleName
            Scope     = $scopeName
            Result    = 'FAILED'
            RequestId = $null
            Error     = $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------------------
# Final summary
# ---------------------------------------------------------------------------

Write-Section 'Activation Summary'

$results |
    Format-Table `
        RoleName,
        Scope,
        Result `
        -AutoSize

$successful = @(
    $results | Where-Object {
        $_.Result -in @(
            'Provisioned',
            'PendingApproval',
            'PendingAdminDecision',
            'HTTP 201'
        )
    }
)

$failed = @(
    $results | Where-Object {
        $_.Result -eq 'FAILED'
    }
)

Write-Host ''

if ($successful.Count -gt 0) {
    Write-Host "Successful/submitted: $($successful.Count)" `
        -ForegroundColor Green
}

if ($failed.Count -gt 0) {
    Write-Host "Failed              : $($failed.Count)" `
        -ForegroundColor Red
}

Write-Host ''

Write-Host 'Requested justification:' -ForegroundColor Gray
Write-Host $Justification -ForegroundColor White

Write-Host ''
Write-Host 'Requested duration:' -ForegroundColor Gray
Write-Host $Duration -ForegroundColor White

Write-Host ''
Write-Host 'Note: The effective activation duration and approval state are' `
    -ForegroundColor DarkGray
Write-Host "controlled by your organization's PIM policy." `
    -ForegroundColor DarkGray