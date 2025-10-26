# Find-DangerousACLs

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue.svg)](https://github.com/PowerShell/PowerShell)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)](https://www.microsoft.com/windows)

> A PowerShell tool for auditing Active Directory group permissions to identify privilege escalation paths and ACL misconfigurations.

##  Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Examples](#examples)
- [Output](#output)
- [Detection & OPSEC](#detection--opsec)
- [Remediation](#remediation)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

---

##  Overview

**Find-DangerousACLs** is a security auditing tool that identifies potentially dangerous Access Control List (ACL) permissions on Active Directory groups. It helps security professionals and system administrators discover privilege escalation paths by detecting accounts with excessive permissions on critical groups like Domain Admins, Enterprise Admins, and Schema Admins.

### Why This Tool?

During security assessments, it's common to find that Exchange-related groups, service accounts, or other unexpected principals have excessive permissions on high-privilege AD groups. These misconfigurations can allow attackers to escalate privileges and compromise entire domains.

This tool automates the discovery of these issues by:
- Filtering out expected/normal permissions
- Highlighting the most dangerous permissions per account
- Providing risk-based prioritization
- Supporting both PowerView and native .NET methods

<img width="2442" height="1340" alt="Find-DangerousACLs" src="https://github.com/user-attachments/assets/4eb792f1-04bc-4dc6-bba5-41c2a3dfb1fa" />

---

##  Features

- **Privilege Escalation Detection** - Identifies accounts with dangerous permissions (GenericAll, WriteDACL, WriteProperty, etc.)
- **Risk-Based Scoring** - Prioritizes findings by severity (CRITICAL/HIGH/MEDIUM/LOW)
- **Smart Filtering** - Excludes expected high-privilege accounts (SYSTEM, Administrators, etc.)
- **Flexible Targeting** - Audit any AD group, not just Domain Admins
- **Multiple Query Methods** - Supports PowerView or native .NET (stealth mode)
- **CSV Export** - Export results for reporting and compliance
- **OPSEC Features** - Stealth mode with delays and native methods to reduce detection
---

##  Requirements

### Minimum Requirements
- **PowerShell**: Version 5.1 or higher
- **Permissions**: Domain user account (read access to AD)
- **Network**: Access to Domain Controller (LDAP ports 389/636)

### Dependencies

**Option 1: PowerView (Recommended)**
- [PowerView](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1) from PowerSploit
- Provides enhanced features and GUID resolution

**Option 2: Native .NET (Stealth Mode)**
- No external dependencies
- Uses built-in .NET DirectoryServices
- More OPSEC-safe but fewer features

---

##  Installation

### Clone Repository
```powershell
# Clone the repository
git clone https://github.com/aazamil/Find-DangerousACLs.git
cd Find-DangerousACLs

# Import PowerView (if using standard mode)
Import-Module .\PowerView.ps1

# Run the script
.\Find-DangerousACLs.ps1
```

### Direct Download
```powershell
# Download the script
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/aazamil/Find-DangerousACLs/main/Find-DangerousACLs.ps1" -OutFile "Find-DangerousACLs.ps1"

# Run it
.\Find-DangerousACLs.ps1
```

### In-Memory Execution
```powershell
IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/aazamil/Find-DangerousACLs/main/Find-DangerousACLs.ps1')
Find-DangerousACLs -TargetGroup "Domain Admins"
```

---

##  Usage

### Basic Syntax
```powershell
.\Find-DangerousACLs.ps1 [-TargetGroup <String>] [-UseNativeMethods] [-Delay <Int>] [-Obfuscate] [-ExportCsv <String>]
```

### Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-TargetGroup` | String | "Domain Admins" | The AD group to audit |
| `-UseNativeMethods` | Switch | False | Use .NET instead of PowerView (stealth mode) |
| `-Delay` | Int | 500 | Delay in milliseconds between operations (OPSEC) |
| `-Obfuscate` | Switch | False | Enable obfuscation and logging evasion |
| `-ExportCsv` | String | None | Path to export results as CSV |
| `-ExcludeExpectedAccounts` | Bool | True | Filter out SYSTEM, Administrators, etc. |

### Get Help
```powershell
Get-Help .\Find-DangerousACLs.ps1 -Full
```

---

##  Examples

### Basic Audit (Domain Admins)
```powershell
.\Find-DangerousACLs.ps1
```
Audits the Domain Admins group using default settings.

### Audit Specific Group
```powershell
.\Find-DangerousACLs.ps1 -TargetGroup "Enterprise Admins"
```
Audits the Enterprise Admins group.

### Stealth Mode
```powershell
.\Find-DangerousACLs.ps1 -TargetGroup "Schema Admins" -UseNativeMethods -Delay 1000
```
Uses native .NET methods with 1-second delays between queries for OPSEC.

### Export Results
```powershell
.\Find-DangerousACLs.ps1 -TargetGroup "Domain Admins" -ExportCsv ".\DA_ACL_Report.csv"
```
Audits Domain Admins and exports results to CSV.

### Full Stealth 
```powershell
.\Find-DangerousACLs.ps1 -UseNativeMethods -Obfuscate -Delay 2000
```
Maximum stealth with obfuscation, native methods, and 2-second delays.

### Audit Multiple Groups
```powershell
$groups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Backup Operators")
foreach ($group in $groups) {
    Write-Host "`n=== Auditing: $group ===`n" -ForegroundColor Cyan
    .\Find-DangerousACLs.ps1 -TargetGroup $group -ExportCsv ".\$($group.Replace(' ','_'))_ACL.csv"
}
```
Batch audit multiple privileged groups.

### Example 7: Include All Accounts (No Filtering)
```powershell
.\Find-DangerousACLs.ps1 -ExcludeExpectedAccounts:$false
```
Shows ALL permissions including expected ones like SYSTEM and Administrators.

---

##  Output

### Terminal Output

<img width="2442" height="1340" alt="Find-DangerousACLs" src="https://github.com/user-attachments/assets/4eb792f1-04bc-4dc6-bba5-41c2a3dfb1fa" />


The script provides:
- **Account Name**: Who has the permission
- **Risk Level**: CRITICAL  / HIGH  / MEDIUM  / LOW
- **Permissions**: Specific AD rights detected
- **Impact**: What the account can do

### Risk Summary
```
--- RISK SUMMARY ---
 CRITICAL: 2
 HIGH:     4
 MEDIUM:   2
```

### CSV Export
When using `-ExportCsv`, the script generates a CSV file with columns:
- Account
- RiskLevel
- Permissions
- Impact
- TargetGroup

---

##  Detection & OPSEC

### Event IDs Triggered

| Event ID | Description | Mitigation |
|----------|-------------|------------|
| **4104** | PowerShell Script Block Logging | Use `-UseNativeMethods` flag |
| **4662** | Operation performed on AD object | Only if SACL auditing enabled on target |
| **Network** | LDAP queries to DC (389/636) | Use `-Delay` to slow queries |

### Stealth Comparison

| Method | Detection Risk | Speed | Features |
|--------|---------------|-------|----------|
| PowerView | 🔴 High | Fast | Full features |
| Native .NET | 🟡 Medium | Fast | Basic features |
| Native + Delays | 🟢 Low | Slow | Basic features |
| Offline (ADExplorer) | 🟢 Very Low | N/A | Full features |

### OPSEC Best Practices

1. **Use Native Methods**: Add `-UseNativeMethods` flag
2. **Add Delays**: Use `-Delay 2000` for 2-second pauses
3. **Run from DC**: Queries from DC to DC are normal
4. **Business Hours**: Run during normal admin activity times
5. **Service Account**: Use legitimate service account credentials
6. **Limit Scope**: Audit specific groups, not entire domain

---

##  Remediation

### Critical Findings (GenericAll, WriteDACL)

**Exchange Trusted Subsystem / Organization Management:**
```powershell
# Remove dangerous permissions
Remove-ADPermission "Domain Admins" -User "Exchange Trusted Subsystem" -ExtendedRights GenericAll -Confirm:$false
Remove-ADPermission "Domain Admins" -User "Organization Management" -ExtendedRights GenericAll -Confirm:$false
```

**Azure AD Connect Account (MSOL):**
```powershell
# Remove WriteProperty permission
Remove-ADPermission "Domain Admins" -User "MSQL" -ExtendedRights WriteProperty -Confirm:$false
```

### General Hardening

1. **Enable AdminSDHolder Protection**
   ```powershell
   # Verify AdminSDHolder is protecting Domain Admins
   $group = Get-ADGroup "Domain Admins" -Properties adminCount
   if ($group.adminCount -ne 1) {
       Write-Warning "AdminSDHolder not protecting Domain Admins!"
   }
   ```

2. **Implement Least Privilege**
   - Remove unnecessary permissions
   - Use Read-Only permissions where possible
   - Separate Exchange admin from AD admin roles

3. **Monitor Changes**
   ```powershell
   # Enable auditing on Domain Admins group
   Set-Acl "CN=Domain Admins,CN=Users,DC=domain,DC=local" -AuditRuleArguments @{
       IdentityReference = "Everyone"
       ActiveDirectoryRights = "GenericAll"
       AuditFlags = "Success"
   }
   ```

4. **Regular Audits**
   - Run this script monthly
   - Review new permissions immediately
   - Document all changes to critical groups

---

##  Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues.



---

##  License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

##  Disclaimer

**FOR EDUCATIONAL AND AUTHORIZED SECURITY TESTING ONLY**

This tool is provided for security research, penetration testing, and authorized security assessments only. Users are responsible for ensuring they have proper authorization before running this tool against any Active Directory environment.

-  Only use on systems you own or have explicit written permission to test
-  Unauthorized access to computer systems is illegal
-  The authors assume no liability for misuse or damage caused by this tool

By using this tool, you agree to use it responsibly and in accordance with all applicable laws and regulations.

---

##  References & Resources

### Learning Resources
- [Active Directory ACL Attacks](https://adsecurity.org/?p=3658) - Sean Metcalf
- [An ACE Up The Sleeve](https://posts.specterops.io/an-ace-up-the-sleeve-designing-active-directory-dacl-backdoors-1b6b9f68a5c3) - SpecterOps
- [BloodHound Documentation](https://bloodhound.readthedocs.io/) - Understanding AD Relationships

### Related Tools
- [PowerView](https://github.com/PowerShellMafia/PowerSploit) - Active Directory enumeration
- [BloodHound](https://github.com/BloodHoundAD/BloodHound) - AD relationship graphing
- [ADExplorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) - Offline AD analysis
- [PingCastle](https://www.pingcastle.com/) - AD security assessment

---

##  Acknowledgments

- **Will Schroeder** (@harmj0y) - PowerView creator
- **Sean Metcalf** (@PyroTek3) - Active Directory security research
- **SpecterOps Team** - ACL abuse research and techniques
- **BloodHound Team** - Graph theory approach to AD security

---

##  Contact

- **Issues**: [GitHub Issues](https://github.com/aazamil/Find-DangerousACLs/issues)
---

<div align="center">

**Star  this repository if you find it useful!**

Made with ❤️ for the InfoSec community

</div>
