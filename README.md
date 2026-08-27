# Azure PIM Role Activation

PowerShell script for discovering and activating the current user's eligible Azure RBAC roles through Microsoft Entra Privileged Identity Management (PIM).

The script is **user-independent** and operates against whichever Azure account is currently authenticated.

## Prerequisites

Requires PowerShell and these Az modules:

```powershell
Install-Module Az.Accounts -Scope CurrentUser
Install-Module Az.Resources -Scope CurrentUser
```

Verify installation:

```powershell
Get-Module -ListAvailable Az.Accounts, Az.Resources
```

> Azure CLI (`az`) is not required.

## Authenticate

Sign in with the Azure account whose PIM roles you want to activate:

```powershell
Connect-AzAccount
```

Verify the authenticated account:

```powershell
Get-AzContext
```

## Configuration

The script supports an optional local `config.psd1` file for environments where multiple eligible group-based Reader assignments exist.

### Default

If no `config.psd1` exists, the script uses:

```powershell
$PreferredReaderAssignments = @()
```

Without a configuration file, all discovered eligible roles are selected.
Create `config.psd1` when you need to select specific group-based Reader assignments.

### Using `config.psd1`

If your environment requires specific Reader assignments, create a local file named:

```text
config.psd1
```

Use `config.example.psd1` as a template.

Example:

```powershell
@{
    PreferredReaderAssignments = @(
        @{
            Group = 'YOUR-ENTRA-GROUP-NAME'
            Scope = '/providers/Microsoft.Management/managementGroups/YOUR-MANAGEMENT-GROUP'
        }
    )
}
```

You can specify multiple preferred assignments:

```powershell
@{
    PreferredReaderAssignments = @(
        @{
            Group = 'YOUR-READER-GROUP'
            Scope = '/providers/Microsoft.Management/managementGroups/YOUR-MANAGEMENT-GROUP'
        }
        @{
            Group = 'YOUR-LEGACY-READER-GROUP'
            Scope = '/providers/Microsoft.Management/managementGroups/YOUR-LEGACY-GROUP'
        }
    )
}
```

To find eligible Reader assignments for the currently authenticated user:

```powershell
Get-AzRoleEligibilityScheduleInstance `
    -Scope "/" `
    -Filter "asTarget()" |
    Where-Object {
        $_.RoleDefinitionDisplayName -eq 'Reader'
    } |
    Format-Table `
        PrincipalDisplayName,
        Scope `
        -AutoSize
```

Use the appropriate `PrincipalDisplayName` for `Group` and the corresponding `Scope`.

> **Do not commit `config.psd1` to a public repository.**
>
> The repository should contain `config.example.psd1` with placeholder values. Add `config.psd1` to `.gitignore`.

## Run the Script

### Preview

Displays the current user's eligible PIM roles without activating anything:

```powershell
.\Activate-AzureRoles.ps1
```

### Activate

Activates all selected eligible roles:

```powershell
.\Activate-AzureRoles.ps1 -Activate
```

The script prompts for a justification, activation duration, and confirmation before submitting activation requests. The duration defaults to 8 hours; press Enter to accept it or enter a positive whole number of hours to change it.

You can provide the justification directly:

```powershell
.\Activate-AzureRoles.ps1 -Activate -Justification "Investigating an incident"
```

To provide the duration without using the prompt, use an ISO-8601 duration:

```powershell
.\Activate-AzureRoles.ps1 -Activate -Duration "PT2H"
```

### Activate Specific Roles

Activate only selected roles:

```powershell
.\Activate-AzureRoles.ps1 -Activate -RoleName "Contributor"
```

Multiple roles:

```powershell
.\Activate-AzureRoles.ps1 -Activate -RoleName "Security Reader","Contributor"
```

## PowerShell Alias

To create a temporary alias for the current PowerShell session:

```powershell
Set-Alias pim .\Activate-AzureRoles.ps1
```

Then run:

```powershell
pim
```

or:

```powershell
pim -Activate
```

### Persistent Alias

To make the alias available every time PowerShell starts, add this to your PowerShell profile:

```powershell
Set-Alias pim "C:\Path\To\Activate-AzureRoles.ps1"
```

Open your profile with:

```powershell
notepad $PROFILE
```

If the profile does not exist:

```powershell
New-Item -ItemType File -Path $PROFILE -Force
```

Then add the alias and restart PowerShell.

## Typical Workflow

Without custom configuration:

```powershell
Connect-AzAccount
pim
pim -Activate
```

With a local `config.psd1`:

```powershell
Connect-AzAccount
pim
pim -Activate
```

The script automatically uses the currently authenticated Azure user and does not contain user-specific credentials or object IDs.

## Repository Files

```text
Activate-AzureRoles.ps1    # Main script
config.example.psd1        # Configuration template
config.psd1                # Local configuration (DO NOT COMMIT)
README.md                  # Documentation
.gitignore                 # Excludes local configuration
```