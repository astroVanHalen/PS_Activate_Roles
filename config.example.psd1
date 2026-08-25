# Copy this file to config.psd1 and replace the placeholder values.

@{
    PreferredReaderAssignments = @(
        @{
            Group = 'GROUP-NAME-01'
            Scope = '/providers/Microsoft.Management/managementGroups/MANAGEMENT-GROUP'
        }
        @{
            Group = 'GROUP-NAME-02'
            Scope = '/providers/Microsoft.Management/managementGroups/MANAGEMENT-GROUP'
        }
        # Add or remove assignments as needed.
    )
}