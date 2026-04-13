#Requires -Modules Az.Accounts, Az.Resources, Microsoft.Graph.Authentication, Microsoft.Graph.Groups, Microsoft.Graph.Users

param(
    [string]$OutputFolder = ".\Azure-Full-RBAC-Audit",
    [switch]$IncludeDisabledSubscriptions,
    [switch]$SkipGroupExpansion,
    [switch]$SkipManagementGroups
)

$ErrorActionPreference = "Stop"

$PrivilegedRoles = @(
    "Owner",
    "Contributor",
    "User Access Administrator",
    "Role Based Access Control Administrator",
    "Key Vault Administrator"
)

function Write-Section {
    param([string]$Text)
    Write-Host ""
    Write-Host "=== $Text ===" -ForegroundColor Cyan
}

function Get-ScopeType {
    param([string]$Scope)

    if (-not $Scope) { return "Unknown" }

    if ($Scope -match "^/providers/Microsoft.Management/managementGroups/[^/]+$") {
        return "ManagementGroup"
    }
    elseif ($Scope -match "^/subscriptions/[^/]+$") {
        return "Subscription"
    }
    elseif ($Scope -match "^/subscriptions/[^/]+/resourceGroups/[^/]+$") {
        return "ResourceGroup"
    }
    elseif ($Scope -match "^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/.+$") {
        return "Resource"
    }
    else {
        return "Other"
    }
}

function Get-PrincipalNameSafe {
    param($Assignment)

    foreach ($prop in @("SignInName","DisplayName","ObjectId")) {
        if ($Assignment.PSObject.Properties.Name -contains $prop) {
            $value = $Assignment.$prop
            if ($value) { return $value }
        }
    }

    return "<unknown>"
}

function Get-UserTypeSafe {
    param([string]$UserId)

    try {
        $u = Get-MgUser -UserId $UserId -Property Id,DisplayName,UserPrincipalName,UserType
        return $u.UserType
    }
    catch {
        return $null
    }
}

function Get-UserPrincipalNameSafe {
    param([string]$UserId)

    try {
        $u = Get-MgUser -UserId $UserId -Property Id,DisplayName,UserPrincipalName,UserType
        if ($u.UserPrincipalName) { return $u.UserPrincipalName }
        if ($u.DisplayName) { return $u.DisplayName }
        return $UserId
    }
    catch {
        return $UserId
    }
}

function Expand-GroupMembers {
    param(
        [string]$GroupId,
        [string]$GroupName
    )

    $results = New-Object System.Collections.Generic.List[object]

    try {
        $members = Get-MgGroupMember -GroupId $GroupId -All
        foreach ($member in $members) {
            $odataType = $member.AdditionalProperties.'@odata.type'
            $memberId  = $member.Id

            if ($odataType -eq "#microsoft.graph.user") {
                $u = Get-MgUser -UserId $memberId -Property Id,DisplayName,UserPrincipalName,UserType
                $results.Add([PSCustomObject]@{
                    GroupId              = $GroupId
                    GroupDisplayName     = $GroupName
                    MemberId             = $u.Id
                    MemberType           = "User"
                    MemberDisplayName    = $u.DisplayName
                    MemberPrincipalName  = $u.UserPrincipalName
                    UserType             = $u.UserType
                    IsGuest              = ($u.UserType -eq "Guest")
                })
            }
            else {
                $results.Add([PSCustomObject]@{
                    GroupId              = $GroupId
                    GroupDisplayName     = $GroupName
                    MemberId             = $memberId
                    MemberType           = ($odataType -replace "^#microsoft.graph\.", "")
                    MemberDisplayName    = $member.AdditionalProperties.displayName
                    MemberPrincipalName  = $null
                    UserType             = $null
                    IsGuest              = $false
                })
            }
        }
    }
    catch {
        Write-Warning "Could not expand group '$GroupName' ($GroupId): $($_.Exception.Message)"
    }

    return $results
}

if (-not (Test-Path -Path $OutputFolder)) {
    New-Item -Path $OutputFolder -ItemType Directory | Out-Null
}

Write-Section "Connecting to Azure"
Connect-AzAccount | Out-Null

Write-Section "Connecting to Microsoft Graph"
Connect-MgGraph -Scopes "Group.Read.All","User.Read.All","Directory.Read.All" | Out-Null

Write-Section "Loading subscriptions"
$subscriptions = Get-AzSubscription
if (-not $IncludeDisabledSubscriptions) {
    $subscriptions = $subscriptions | Where-Object { $_.State -eq "Enabled" }
}

Write-Section "Loading role definitions"
$roleDefinitions = Get-AzRoleDefinition
$roleDefinitionLookup = @{}
foreach ($role in $roleDefinitions) {
    $roleDefinitionLookup[$role.Name] = $role
}

$allAuditRows         = New-Object System.Collections.Generic.List[object]
$expandedAccessRows   = New-Object System.Collections.Generic.List[object]
$groupMemberRows      = New-Object System.Collections.Generic.List[object]
$errorRows            = New-Object System.Collections.Generic.List[object]

if (-not $SkipManagementGroups) {
    Write-Section "Loading management groups"
    try {
        $managementGroups = Get-AzManagementGroup
    }
    catch {
        $managementGroups = @()
        $errorRows.Add([PSCustomObject]@{
            ScopeCategory = "ManagementGroupEnumeration"
            ScopeName     = "<tenant>"
            ScopeId       = "<tenant>"
            Error         = $_.Exception.Message
        })
    }

    foreach ($mg in $managementGroups) {
        $mgScope = "/providers/Microsoft.Management/managementGroups/$($mg.Name)"
        Write-Section "Processing management group: $($mg.DisplayName) [$($mg.Name)]"

        try {
            $assignments = Get-AzRoleAssignment -Scope $mgScope

            foreach ($a in $assignments) {
                $roleDef = $null
                if ($roleDefinitionLookup.ContainsKey($a.RoleDefinitionName)) {
                    $roleDef = $roleDefinitionLookup[$a.RoleDefinitionName]
                }

                $row = [PSCustomObject]@{
                    TenantId               = $null
                    SubscriptionName       = $null
                    SubscriptionId         = $null
                    ScopeCategory          = "ManagementGroup"
                    ManagementGroupName    = $mg.DisplayName
                    ManagementGroupId      = $mg.Name
                    PrincipalName          = Get-PrincipalNameSafe -Assignment $a
                    DisplayName            = $a.DisplayName
                    SignInName             = $a.SignInName
                    ObjectType             = $a.ObjectType
                    ObjectId               = $a.ObjectId
                    RoleDefinitionName     = $a.RoleDefinitionName
                    IsCustomRole           = if ($roleDef) { [bool]$roleDef.IsCustom } else { $null }
                    Scope                  = $a.Scope
                    ScopeType              = Get-ScopeType -Scope $a.Scope
                    DirectAtSubscription   = $false
                    PrivilegedRoleFlag     = $PrivilegedRoles -contains $a.RoleDefinitionName
                    CanDelegate            = $a.CanDelegate
                    Condition              = $a.Condition
                    ConditionVersion       = $a.ConditionVersion
                }

                $allAuditRows.Add($row)
            }
        }
        catch {
            $errorRows.Add([PSCustomObject]@{
                ScopeCategory = "ManagementGroup"
                ScopeName     = $mg.DisplayName
                ScopeId       = $mg.Name
                Error         = $_.Exception.Message
            })
        }
    }
}

foreach ($sub in $subscriptions) {
    Write-Section "Processing subscription: $($sub.Name) [$($sub.Id)]"

    try {
        Set-AzContext -SubscriptionId $sub.Id | Out-Null
        $subscriptionScope = "/subscriptions/$($sub.Id)"
        $assignments = Get-AzRoleAssignment

        foreach ($a in $assignments) {
            $roleDef = $null
            if ($roleDefinitionLookup.ContainsKey($a.RoleDefinitionName)) {
                $roleDef = $roleDefinitionLookup[$a.RoleDefinitionName]
            }

            $row = [PSCustomObject]@{
                TenantId               = $sub.TenantId
                SubscriptionName       = $sub.Name
                SubscriptionId         = $sub.Id
                ScopeCategory          = "SubscriptionTree"
                ManagementGroupName    = $null
                ManagementGroupId      = $null
                PrincipalName          = Get-PrincipalNameSafe -Assignment $a
                DisplayName            = $a.DisplayName
                SignInName             = $a.SignInName
                ObjectType             = $a.ObjectType
                ObjectId               = $a.ObjectId
                RoleDefinitionName     = $a.RoleDefinitionName
                IsCustomRole           = if ($roleDef) { [bool]$roleDef.IsCustom } else { $null }
                Scope                  = $a.Scope
                ScopeType              = Get-ScopeType -Scope $a.Scope
                DirectAtSubscription   = ($a.Scope -eq $subscriptionScope)
                PrivilegedRoleFlag     = $PrivilegedRoles -contains $a.RoleDefinitionName
                CanDelegate            = $a.CanDelegate
                Condition              = $a.Condition
                ConditionVersion       = $a.ConditionVersion
            }

            $allAuditRows.Add($row)
        }
    }
    catch {
        $errorRows.Add([PSCustomObject]@{
            ScopeCategory = "Subscription"
            ScopeName     = $sub.Name
            ScopeId       = $sub.Id
            Error         = $_.Exception.Message
        })
    }
}

if (-not $SkipGroupExpansion) {
    Write-Section "Expanding group assignments"
    $groupAssignments = $allAuditRows.ToArray() | Where-Object { $_.ObjectType -eq "Group" }

    $seenGroups = @{}

    foreach ($ga in $groupAssignments) {
        if (-not $ga.ObjectId) { continue }

        if (-not $seenGroups.ContainsKey($ga.ObjectId)) {
            $seenGroups[$ga.ObjectId] = Expand-GroupMembers -GroupId $ga.ObjectId -GroupName $ga.DisplayName
            foreach ($member in $seenGroups[$ga.ObjectId]) {
                $groupMemberRows.Add($member)
            }
        }

        foreach ($member in $seenGroups[$ga.ObjectId]) {
            $expandedAccessRows.Add([PSCustomObject]@{
                ScopeCategory           = $ga.ScopeCategory
                ManagementGroupName     = $ga.ManagementGroupName
                ManagementGroupId       = $ga.ManagementGroupId
                SubscriptionName        = $ga.SubscriptionName
                SubscriptionId          = $ga.SubscriptionId
                SourcePrincipalType     = "Group"
                SourceGroupName         = $ga.DisplayName
                SourceGroupId           = $ga.ObjectId
                ResolvedMemberType      = $member.MemberType
                ResolvedMemberName      = $member.MemberDisplayName
                ResolvedMemberPrincipal = $member.MemberPrincipalName
                ResolvedMemberId        = $member.MemberId
                ResolvedUserType        = $member.UserType
                IsGuest                 = $member.IsGuest
                RoleDefinitionName      = $ga.RoleDefinitionName
                Scope                   = $ga.Scope
                ScopeType               = $ga.ScopeType
                PrivilegedRoleFlag      = $ga.PrivilegedRoleFlag
                AccessPath              = "GroupMembership"
            })
        }
    }
}

Write-Section "Creating exports"

$allRows       = $allAuditRows.ToArray()
$expandedRows  = $expandedAccessRows.ToArray()
$groupRows     = $groupMemberRows.ToArray()
$errors        = $errorRows.ToArray()

$allCsv                = Join-Path $OutputFolder "rbac-all-assignments.csv"
$mgCsv                 = Join-Path $OutputFolder "rbac-management-group-assignments.csv"
$subCsv                = Join-Path $OutputFolder "rbac-subscription-tree-assignments.csv"
$privCsv               = Join-Path $OutputFolder "rbac-privileged-assignments.csv"
$customCsv             = Join-Path $OutputFolder "rbac-custom-role-assignments.csv"
$groupMembersCsv       = Join-Path $OutputFolder "rbac-group-members.csv"
$expandedAccessCsv     = Join-Path $OutputFolder "rbac-expanded-group-access.csv"
$guestAccessCsv        = Join-Path $OutputFolder "rbac-guest-access.csv"
$errorsCsv             = Join-Path $OutputFolder "rbac-errors.csv"
$summaryTxt            = Join-Path $OutputFolder "rbac-summary.txt"

$allRows | Export-Csv -Path $allCsv -NoTypeInformation -Encoding UTF8
($allRows | Where-Object { $_.ScopeCategory -eq "ManagementGroup" }) |
    Export-Csv -Path $mgCsv -NoTypeInformation -Encoding UTF8
($allRows | Where-Object { $_.ScopeCategory -eq "SubscriptionTree" }) |
    Export-Csv -Path $subCsv -NoTypeInformation -Encoding UTF8
($allRows | Where-Object { $_.PrivilegedRoleFlag -eq $true }) |
    Export-Csv -Path $privCsv -NoTypeInformation -Encoding UTF8
($allRows | Where-Object { $_.IsCustomRole -eq $true }) |
    Export-Csv -Path $customCsv -NoTypeInformation -Encoding UTF8
$groupRows | Export-Csv -Path $groupMembersCsv -NoTypeInformation -Encoding UTF8
$expandedRows | Export-Csv -Path $expandedAccessCsv -NoTypeInformation -Encoding UTF8
($expandedRows | Where-Object { $_.IsGuest -eq $true }) |
    Export-Csv -Path $guestAccessCsv -NoTypeInformation -Encoding UTF8
$errors | Export-Csv -Path $errorsCsv -NoTypeInformation -Encoding UTF8

$summary = [System.Collections.Generic.List[string]]::new()
$summary.Add("Azure Full RBAC Audit Summary")
$summary.Add("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$summary.Add("")
$summary.Add("Direct RBAC assignments collected: $($allRows.Count)")
$summary.Add("Expanded group-based access rows: $($expandedRows.Count)")
$summary.Add("Unique expanded group members: $($groupRows.Count)")
$summary.Add("Privileged direct assignments: $(($allRows | Where-Object { $_.PrivilegedRoleFlag }).Count)")
$summary.Add("Guest access rows from group expansion: $(($expandedRows | Where-Object { $_.IsGuest }).Count)")
$summary.Add("Errors: $($errors.Count)")
$summary.Add("")
$summary.Add("Files:")
$summary.Add(" - $allCsv")
$summary.Add(" - $mgCsv")
$summary.Add(" - $subCsv")
$summary.Add(" - $privCsv")
$summary.Add(" - $customCsv")
$summary.Add(" - $groupMembersCsv")
$summary.Add(" - $expandedAccessCsv")
$summary.Add(" - $guestAccessCsv")
$summary.Add(" - $errorsCsv")

$summary | Set-Content -Path $summaryTxt -Encoding UTF8
$summary | ForEach-Object { Write-Host $_ }
