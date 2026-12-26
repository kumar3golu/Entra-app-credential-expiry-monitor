<#
.SYNOPSIS
    Scans all Microsoft Entra ID App Registrations for expired or expiring Client Secrets and Certificates (30/60/90 days).

.DESCRIPTION
    Uses the Microsoft Graph PowerShell SDK (Application.Read.All) to audit all App Registrations in a tenant.
    Categorizes credentials into Expired, 0-30 Days (Critical), 31-60 Days (Warning), and 61-90 Days (Upcoming),
    retrieves application owners for remediation follow-up, and exports the findings to a CSV file.

.PARAMETER MaxDays
    Maximum lookahead window in days (default: 90).

.PARAMETER IncludeExpired
    Include credentials that have already expired (default: $true).

.PARAMETER OutputPath
    File path for the exported CSV report.

.EXAMPLE
    .\Get-EntraAppCredentialExpiry.ps1 -MaxDays 90 -OutputPath ".\EntraAppExpiryReport.csv"
#>

[CmdletBinding()]
param (
    [int]$MaxDays = 90,
    [bool]$IncludeExpired = $true,
    [string]$OutputPath = ".\EntraAppCredentialExpiry_$(Get-Date -Format 'yyyyMMdd_HHmm').csv"
)

# 1. Verify required Microsoft Graph modules
$requiredModules = @("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications")
foreach ($mod in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $mod)) {
        Write-Error "Missing required module: $mod. Install it using: Install-Module $mod -Scope CurrentUser"
        return
    }
}

# 2. Connect to Microsoft Graph (Least-Privilege Read-Only)
Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
Connect-MgGraph -Scopes "Application.Read.All" -NoWelcome

$now = (Get-Date).ToUniversalTime()
$results = [System.Collections.Generic.List[PSObject]]::new()

# 3. Fetch all App Registrations with explicit credential properties
Write-Host "Fetching all App Registrations..." -ForegroundColor Cyan
$apps = Get-MgApplication -All -Property "Id,AppId,DisplayName,PasswordCredentials,KeyCredentials"
Write-Host "Scanning $($apps.Count) applications..." -ForegroundColor Cyan

# Helper function to classify expiry bucket
function Get-ExpiryBucket {
    param ([int]$DaysLeft)
    if ($DaysLeft -lt 0)      { return "Expired" }
    elseif ($DaysLeft -le 30) { return "0-30 Days (Critical)" }
    elseif ($DaysLeft -le 60) { return "31-60 Days (Warning)" }
    elseif ($DaysLeft -le 90) { return "61-90 Days (Upcoming)" }
    else                      { return "Healthy (>90 Days)" }
}

foreach ($app in $apps) {
    $appFindings = [System.Collections.Generic.List[PSObject]]::new()

    # Check Client Secrets (PasswordCredentials)
    foreach ($secret in $app.PasswordCredentials) {
        if (-not $secret.EndDateTime) { continue }
        $daysLeft = [math]::Floor(($secret.EndDateTime.ToUniversalTime() - $now).TotalDays)

        if (($daysLeft -le $MaxDays) -and ($IncludeExpired -or $daysLeft -ge 0)) {
            $appFindings.Add([PSCustomObject]@{
                Type           = "Client Secret"
                CredentialName = if ($secret.DisplayName) { $secret.DisplayName } else { "Unnamed Secret" }
                KeyId          = $secret.KeyId
                EndDateUtc     = $secret.EndDateTime.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                DaysLeft       = $daysLeft
                StatusBucket   = Get-ExpiryBucket -DaysLeft $daysLeft
            })
        }
    }

    # Check Certificates (KeyCredentials)
    foreach ($cert in $app.KeyCredentials) {
        if (-not $cert.EndDateTime) { continue }
        $daysLeft = [math]::Floor(($cert.EndDateTime.ToUniversalTime() - $now).TotalDays)

        if (($daysLeft -le $MaxDays) -and ($IncludeExpired -or $daysLeft -ge 0)) {
            $appFindings.Add([PSCustomObject]@{
                Type           = "Certificate"
                CredentialName = if ($cert.DisplayName) { $cert.DisplayName } else { "Unnamed Certificate" }
                KeyId          = $cert.KeyId
                EndDateUtc     = $cert.EndDateTime.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                DaysLeft       = $daysLeft
                StatusBucket   = Get-ExpiryBucket -DaysLeft $daysLeft
            })
        }
    }

    # Only query Owners if the app has expiring/expired credentials (saves API calls)
    if ($appFindings.Count -gt 0) {
        $owners = Get-MgApplicationOwner -ApplicationId $app.Id -ErrorAction SilentlyContinue
        $ownerList = ($owners | ForEach-Object {
            $_.AdditionalProperties["userPrincipalName"]
        } | Where-Object { $_ }) -join "; "

        if ([string]::IsNullOrWhiteSpace($ownerList)) {
            $ownerList = "No Owner Assigned"
        }

        foreach ($item in $appFindings) {
            $results.Add([PSCustomObject]@{
                AppDisplayName = $app.DisplayName
                AppId          = $app.AppId
                ObjectId       = $app.Id
                CredentialType = $item.Type
                CredentialName = $item.CredentialName
                KeyId          = $item.KeyId
                ExpiryDateUtc  = $item.EndDateUtc
                DaysRemaining  = $item.DaysLeft
                Status         = $item.StatusBucket
                Owners         = $ownerList
            })
        }
    }
}

# 4. Sort and Export Results
$sortedResults = $results | Sort-Object DaysRemaining

if ($sortedResults.Count -gt 0) {
    $sortedResults | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host "`n--- Scan Summary ---" -ForegroundColor Green
    $sortedResults | Group-Object Status | Select-Object Name, Count | Format-Table -AutoSize
    Write-Host "Report exported successfully to: $OutputPath" -ForegroundColor Green
} else {
    Write-Host "`nNo credentials found expiring within $MaxDays days." -ForegroundColor Yellow
}
