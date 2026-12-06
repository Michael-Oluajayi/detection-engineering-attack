# Lab Setup

How to build the lab used to test every detection. Total cost: $0 for the Windows side, a few dollars a month or less for the AWS side if you tear it down after testing.

> Build this only on your own machines and your own AWS account. Keep the Windows VMs on an isolated virtual network.

---

## 1. Windows endpoints

Reuse the domain from the [Active Directory Help Desk lab](https://github.com/Michael-Oluajayi/learn-oluajayi-labs/tree/main/secplus-active-directory-helpdesk) (DC01 + CLIENT01), or build two fresh VMs from the free Microsoft evaluation ISOs.

### Install Sysmon on CLIENT01 and DC01

1. Download Sysmon from Microsoft Sysinternals.
2. Download the community config from the `SwiftOnSecurity/sysmon-config` GitHub repo (`sysmonconfig-export.xml`).
3. Install from an elevated prompt:
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
4. Confirm events in Event Viewer: **Applications and Services Logs > Microsoft > Windows > Sysmon > Operational**.

Sysmon event IDs used by these rules: **1** (process creation), **10** (process access), **13** (registry value set).

### Turn on the Windows audit policy

Run on both VMs (or set it in a GPO under **Advanced Audit Policy Configuration**):

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable
# Include the full command line in 4688 events
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Security event IDs used: **1102, 4624, 4688, 4720, 4728, 4732, 4740, 4756**.

## 2. SIEM

Pick one:

| Option | Notes |
|---|---|
| **Splunk Free** (Ubuntu VM or the homelab server) | 500 MB/day limit is plenty for a lab. Install the Universal Forwarder on each Windows VM and collect `Security` and `Microsoft-Windows-Sysmon/Operational`. Install the Splunk Add-on for Microsoft Windows and the Splunk Add-on for Sysmon so field names match the SPL in `queries/splunk/`. |
| **Elastic Security** (Elastic Cloud trial or self-hosted) | Install Winlogbeat on each Windows VM. The Lucene queries in `queries/elastic/` use ECS field names from Winlogbeat 7+. |

**Splunk:** the converted queries contain only the detection logic. Put your index and sourcetype in front, for example:

```
index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" <query from queries/splunk/...>
```

Save each one as an **Alert** that runs every 5 minutes over the last 5 minutes.

## 3. AWS CloudTrail

1. Use a **dedicated lab AWS account** with a budget alert.
2. Create a CloudTrail trail for **all regions**, management events, delivering to a new S3 bucket.
3. Ingest into the SIEM:
   - **Splunk:** Splunk Add-on for AWS, S3 input (or SQS-based S3) for the CloudTrail bucket.
   - **Elastic:** the AWS integration, CloudTrail data stream.
4. Turn on **GuardDuty** (needed for DET-020).

## 4. Emulation tools

| Tool | Platform | Install |
|---|---|---|
| **Atomic Red Team** (Invoke-AtomicRedTeam) | Windows | `IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics` |
| **Stratus Red Team** | AWS | Download the release binary from the `DataDog/stratus-red-team` GitHub repo, set AWS credentials for the lab account, then `stratus detonate <technique-id>` and `stratus cleanup <technique-id>` |

Microsoft Defender will block some Atomic tests. On the **lab VM only**, add an exclusion for `C:\AtomicRedTeam`, and note in the test plan that DET-009 (Defender disabled) is expected to fire when you do this.

## 5. Run the tests

Work through [`tests/TEST-PLAN.md`](../tests/TEST-PLAN.md). For each detection:

1. Run the emulation command.
2. Confirm the alert in the SIEM.
3. Screenshot the alert and save it as `screenshots/det-0XX-alert.png`.
4. Record pass or fail, the time to alert, and any false positives you saw.
5. Clean up (`Invoke-AtomicTest <id> -Cleanup`, `stratus cleanup <id>`).

## 6. Teardown

- Delete the CloudTrail trail and S3 bucket, and disable GuardDuty in the lab account when you're done, or leave them if the cost is fine.
- Revert the Windows VMs to a clean snapshot.
