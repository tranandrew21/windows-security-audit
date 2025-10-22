<#
Windows Security Audit Tool
------------------------------------------------------------
Performs a local Windows security audit and exports results 
to CSV and a summarized HTML report. Designed for IT and 
cybersecurity environments to quickly review local account, 
firewall, RDP, and logon data.
#>

# Accepts optional parameters:
#   -OutDir: where audit results will be saved
#   -FailedLogonHours: time window (in hours) to pull failed login attempts
param(
  [string]$OutDir = ".\audit_out",
  [int]$FailedLogonHours = 24
)

# Create output directory if it doesn't exist
if (-not (Test-Path $OutDir)) { 
  New-Item -ItemType Directory -Path $OutDir | Out-Null 
}

# Helper function to safely export any collected data to CSV
function Write-Csv($Path, $Data) { 
  if ($null -ne $Data) { 
    $Data | Export-Csv -NoTypeInformation -Path $Path -Encoding UTF8 -Force 
  } 
}

# === 1. Local Administrator Accounts ===
# Lists all members of the local Administrators group.
$localAdmins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | 
  Select Name, PrincipalSource
Write-Csv (Join-Path $OutDir "local_admins.csv") $localAdmins

# === 2. Local User Accounts ===
# Lists all local users with key properties including password settings and last logon.
$localUsers = Get-LocalUser | 
  Select Name, Enabled, PasswordExpires, PasswordChangeableDate, LastLogon
Write-Csv (Join-Path $OutDir "local_users.csv") $localUsers

# === 3. Firewall Profiles ===
# Retrieves firewall status and default inbound/outbound actions.
$fwProfiles = Get-NetFirewallProfile | 
  Select Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Write-Csv (Join-Path $OutDir "firewall_profiles.csv") $fwProfiles

# === 4. Remote Desktop Status ===
# Checks registry key to determine if RDP connections are allowed.
$rdpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$rdpEnabled = (Get-ItemProperty -Path $rdpKey -Name "fDenyTSConnections" -ErrorAction SilentlyContinue).fDenyTSConnections
$rdpStatus = if ($rdpEnabled -eq 0) { "Enabled" } else { "Disabled" }

# Output RDP status to CSV for consistent reporting
"Name,Status`nRDP,$rdpStatus" | Out-File (Join-Path $OutDir "rdp_status.csv") -Encoding UTF8 -Force

# === 5. Failed Logons ===
# Collects Windows Security Event Log entries (ID 4625) representing failed logons
# within the defined time window.
$startTime = (Get-Date).AddHours(-1 * $FailedLogonHours)
$failedLogons = Get-WinEvent -FilterHashtable @{ 
  LogName='Security'; 
  Id=4625; 
  StartTime=$startTime 
} -ErrorAction SilentlyContinue |
ForEach-Object {
  # Convert the raw XML to extract username and IP address fields
  $xml = [xml]$_.ToXml()
  [pscustomobject]@{
    TimeCreated = $_.TimeCreated
    TargetUser  = $xml.Event.EventData.Data | Where-Object {$_.Name -eq "TargetUserName"} | Select-Object -ExpandProperty '#text'
    IpAddress   = $xml.Event.EventData.Data | Where-Object {$_.Name -eq "IpAddress"} | Select-Object -ExpandProperty '#text'
  }
}
Write-Csv (Join-Path $OutDir "failed_logons.csv") $failedLogons

# === 6. System Information Summary ===
# Retrieves host name and OS version for report header.
$hostInfo = Get-ComputerInfo | Select WindowsProductName, WindowsVersion, CsName

# === 7. Generate HTML Summary Report ===
# Summarizes all collected data into a readable HTML report.
$html = @"
<html>
  <body>
    <h1>Windows Security Audit Report</h1>
    <p><b>Host:</b> $($hostInfo.CsName)</p>
    <ul>
      <li>Admins: $($localAdmins.Count)</li>
      <li>Users: $($localUsers.Count)</li>
      <li>Firewall: $($fwProfiles.Count) profiles</li>
      <li>Failed Logons: $($failedLogons.Count)</li>
      <li>RDP: $rdpStatus</li>
    </ul>
  </body>
</html>
"@

# Write the report to the output directory
$html | Out-File (Join-Path $OutDir "report.html") -Encoding UTF8 -Force

# === 8. Completion Message ===
"Audit complete. Reports available at: $OutDir"
