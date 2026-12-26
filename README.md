# Microsoft Entra ID – App Registration Credential Expiry Monitor

A lightweight, least-privilege PowerShell automation script using the **Microsoft Graph PowerShell SDK** to audit all Microsoft Entra ID App Registrations for expired and expiring **Client Secrets** and **Certificates** across 30, 60, and 90-day windows.

## Why This Matters
Expired client secrets and certificates cause silent production outages (`AADSTS7000222`). This script proactively identifies at-risk credentials, maps them to their **Application Owners** (or flags ownerless apps), and exports an actionable CSV report for IAM teams.

## Key Features
- **Modern Graph SDK:** Built on `Microsoft.Graph.Applications` (no deprecated `AzureAD`/`MSOnline` modules).
- **Least-Privilege:** Requires only read-only `Application.Read.All` permission.
- **Smart Bucketing:** Groups credentials into `Expired`, `0-30 Days (Critical)`, `31-60 Days (Warning)`, and `61-90 Days (Upcoming)`.
- **API-Efficient Owner Lookup:** Fetches application owners only for apps that have flagged credentials.

## Usage
```powershell
# Default: 90-day lookahead including already expired credentials
.\Get-EntraAppCredentialExpiry.ps1

# Custom window (e.g., 60 days, excluding already expired)
.\Get-EntraAppCredentialExpiry.ps1 -MaxDays 60 -IncludeExpired $false -OutputPath "C:\Reports\AppExpiry.csv"
