# Lab Setup

How to build the lab used to test every detection. Total cost: $0 for the Windows side, a few dollars a month or less for the AWS side if you tear it down after testing.

> Build this only on your own machines and your own AWS account. Keep the Windows VMs on an isolated virtual network.

**New to this?** The lab has three parts: Windows computers that get "attacked," a SIEM (Splunk) that collects their logs and fires alerts, and an AWS account whose activity log (CloudTrail) also flows into Splunk.

![Lab network layout](<img width="1541" height="618" alt="001setup-03-event-id-cheatsheet" src="https://github.com/user-attachments/assets/2b6f69a2-9ef6-4e67-a6e4-2c056a739d65" />)

| Machine | What it is | IP address | RAM |
|---|---|---|---|
| DC01 | Windows Server, domain controller and DNS | 10.0.50.10 | 4 GB |
| CLIENT01 | Windows 11 workstation, where attacks are run | 10.0.50.20 | 4 GB |
| SIEM01 | Ubuntu Server running Splunk Free | 10.0.50.30 | 4 GB |

---

## 1. Windows endpoints

Reuse the domain from the [Active Directory Help Desk lab](https://github.com/Michael-Oluajayi/learn-oluajayi-labs/tree/main/secplus-active-directory-helpdesk) (DC01 + CLIENT01), or build two fresh VMs from the free Microsoft evaluation ISOs.

<img width="1895" height="1026" alt="111setup-01-lab-network" src="https://github.com/user-attachments/assets/d94cdf84-c0f3-4c2c-a130-3acbfc1284c3" />
 `screenshots/setup-01-vms.png` (VirtualBox or Hyper-V showing all three VMs)

### How Windows activity turns into an alert

![How Windows activity becomes a Splunk alert](../images/setup-02-windows-log-flow.png)

Windows records activity in two places. **Sysmon** adds detailed logs (every program that starts, with its full command line). The built-in **Security log** records account and logon activity, but only after you turn on the right audit settings.

### Install Sysmon on CLIENT01 and DC01

1. Download Sysmon from Microsoft Sysinternals and unzip it to `C:\Tools\Sysmon`.
2. Download the community config from the `SwiftOnSecurity/sysmon-config` GitHub repo (`sysmonconfig-export.xml`) into the same folder.
3. Open PowerShell **as Administrator** and install:
   ```powershell
   cd C:\Tools\Sysmon
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
4. Confirm events in Event Viewer: **Applications and Services Logs > Microsoft > Windows > Sysmon > Operational**. Open Notepad, then refresh. You should see an Event ID 1 for `notepad.exe`.

<img width="2751" height="417" alt="112setup-02-windows-log-flow" src="https://github.com/user-attachments/assets/e36b23bf-13e5-44a1-a91c-959039d00f86" />
 `screenshots/setup-02-sysmon-install.png` (PowerShell showing Sysmon installed)<img width="1895" height="1026" alt="111setup-01-lab-network" src="https://github.com/user-attachments/assets/9513ab23-ac80-4c66-88ae-0417fbdb7cf8" />
<img width="1895" height="1026" alt="111setup-01-lab-network" src="https://github.com/user-attachments/assets/5066190e-f64f-472e-a754-b3e2a10c7aa2" />

<img width="1541" height="618" alt="113setup-03-event-id-cheatsheet" src="https://github.com/user-attachments/assets/1381079a-ffb1-436d-8655-34d0bed0d1b6" />
 `screenshots/setup-03-sysmon-events.png` (Event Viewer showing Sysmon Event ID 1)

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

Check it worked:

```powershell
auditpol /get /category:*
```

<img width="2691" height="417" alt="114setup-04-aws-log-flow" src="https://github.com/user-attachments/assets/a3064fab-aeeb-4cdc-b5b2-d7bd61fb4459" /> `screenshots/setup-04-auditpol.png` (auditpol output with Process Creation set to Success)

### Event IDs this lab uses

![Windows event IDs this lab needs](../images/setup-03-event-id-cheatsheet.png)

## 2. SIEM (Splunk Free)

Elastic Security works too (see the note at the end of this section), but these steps use Splunk.

### Install Splunk on SIEM01 (Ubuntu Server)

1. Create a free account on splunk.com and download **Splunk Enterprise** for Linux (`.deb`). Copy it to SIEM01.
2. Install and start it:
   ```bash
   sudo dpkg -i splunk-*.deb
   sudo /opt/splunk/bin/splunk start --accept-license
   sudo /opt/splunk/bin/splunk enable boot-start
   ```
3. Open `http://10.0.50.30:8000` in a browser and log in with the admin account you created during install.
4. Switch to the free license: **Settings > Licensing > Change license group > Free license**. The 500 MB/day limit is plenty for a lab.
5. Turn on receiving: **Settings > Forwarding and receiving > Configure receiving > New Receiving Port > 9997**.
6. Create the index: **Settings > Indexes > New Index**, name it `wineventlog`.
7. Install two add-ons from **Apps > Find More Apps**: **Splunk Add-on for Microsoft Windows** and **Splunk Add-on for Sysmon**. These make the field names match the SPL in `queries/splunk/`.

<img width="2245" height="489" alt="115setup-05-testing-loop" src="https://github.com/user-attachments/assets/a498bd21-980b-4aea-a95c-b61bdaa71754" /> `screenshots/setup-05-splunk-home.png` (Splunk home page after login)

### Install the Universal Forwarder on DC01 and CLIENT01

1. Download the **Splunk Universal Forwarder** for Windows (`.msi`) and run it.
2. When asked for a **Receiving Indexer**, enter `10.0.50.30` port `9997`. Skip the deployment server.
3. Create or edit `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:
   ```ini
   [WinEventLog://Security]
   index = wineventlog
   renderXml = true

   [WinEventLog://Microsoft-Windows-Sysmon/Operational]
   index = wineventlog
   renderXml = true
   ```
4. Restart the forwarder:
   ```powershell
   & "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart
   ```
5. In Splunk, run this search. You should see both hosts and both log types:
   ```
   index=wineventlog | stats count by host, sourcetype
   ```

<img width="1828" height="695" alt="116setup-06-forwarder-reference" src="https://github.com/user-attachments/assets/ba9f93d2-2452-4bf4-a89d-2ab51c75f564" />`screenshots/setup-06-logs-flowing.png` (the search above showing DC01 and CLIENT01)

### Load the detections

The converted queries contain only the detection logic. Put your index and sourcetype in front, for example:

```
index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" <query from queries/splunk/...>
```

Save each one: **Save As > Alert**, run on a cron schedule every 5 minutes (`*/5 * * * *`), time range last 5 minutes, trigger when results are greater than 0, action **Add to Triggered Alerts**.

<img width="1192" height="624" alt="117setup-07-alert-settings-reference" src="https://github.com/user-attachments/assets/2cbe39f0-0c68-4900-aa39-28085ea5d721" />`screenshots/setup-07-saved-alerts.png` (Searches, Reports, and Alerts page listing your detections)

> **Using Elastic instead?** Install Winlogbeat on each Windows VM. The Lucene queries in `queries/elastic/` use ECS field names from Winlogbeat 7+.

## 3. AWS CloudTrail

![How AWS activity reaches Splunk](../images/setup-04-aws-log-flow.png)

1. Use a **dedicated lab AWS account** with a budget alert (**Billing > Budgets**, for example $10).
2. **CloudTrail > Create trail:** apply to all regions, management events (read and write), and create a new S3 bucket for the logs.
3. **SQS:** create a standard queue, then on the S3 bucket add an **event notification** for "All object create events" that sends to the queue.
4. **IAM:** create a user for Splunk with read-only access to that bucket and permission to read and delete messages from that queue. Create an access key for it.
5. **Splunk:** install the **Splunk Add-on for AWS**, add the access key under **Configuration > Account**, then **Inputs > Create New Input > CloudTrail > SQS-Based S3**, pointing at your queue. Set sourcetype `aws:cloudtrail`.
6. Turn on **GuardDuty** (needed for DET-020).
7. Check it worked by running an AWS CLI command (`aws s3 ls`), wait about 10 minutes, then search:
   ```
   sourcetype=aws:cloudtrail | stats count by eventName
   ```

<img width="1192" height="624" alt="118setup-08-cloudtrail-settings-reference" src="https://github.com/user-attachments/assets/1c7efa06-bd1d-4724-868a-152ee3bc2e8a" />`screenshots/setup-08-cloudtrail-trail.png` (trail settings showing all regions)
<img width="2132" height="335" alt="119setup-09-aws-input-reference" src="https://github.com/user-attachments/assets/d909f520-8b06-427b-8b9f-d12e06d54482" />`screenshots/setup-09-cloudtrail-in-splunk.png` (the search above with events)

> Never commit the Splunk access key. Delete the IAM user's key when you finish the lab.

## 4. Emulation tools

| Tool | Platform | Install |
|---|---|---|
| **Atomic Red Team** (Invoke-AtomicRedTeam) | Windows (CLIENT01) | `IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics` |
| **Stratus Red Team** | AWS | Download the release binary from the `DataDog/stratus-red-team` GitHub repo, set AWS credentials for the lab account, then `stratus detonate <technique-id>` and `stratus cleanup <technique-id>` |

Microsoft Defender will block some Atomic tests. On the **lab VM only**, add an exclusion for `C:\AtomicRedTeam`, and note in the test plan that DET-009 (Defender disabled) is expected to fire when you do this.

<img width="2770" height="351" alt="1110" src="https://github.com/user-attachments/assets/fe6c2a34-c1d3-479d-abc6-474be2c804b3" />`screenshots/setup-10-atomic-installed.png` (Invoke-AtomicTest loaded in PowerShell)

## 5. Run the tests

![Testing loop for every detection](../images/setup-05-testing-loop.png)

Work through [`tests/TEST-PLAN.md`](../tests/TEST-PLAN.md). For each detection:

1. Take a VM snapshot so you can roll back.
2. Run the emulation command.
3. Wait up to 5 minutes and confirm the alert in **Activity > Triggered Alerts**.
4. Screenshot the attack and the alert: `screenshots/det-0XX-emulation.png` and `screenshots/det-0XX-alert.png`.
5. Record pass or fail, the time to alert, and any false positives you saw.
6. Clean up (`Invoke-AtomicTest <id> -Cleanup`, `stratus cleanup <id>`).

**No alert?** Check in this order: is the event in Splunk at all (search for it directly)? Do the field names match (look at a raw event)? Is the rule logic right (run the query by hand over the last hour)?

## 6. Teardown

- Delete the CloudTrail trail and S3 bucket, the SQS queue, and the Splunk IAM user's access key, and disable GuardDuty in the lab account when you're done, or leave them if the cost is fine.
- Revert the Windows VMs to a clean snapshot.

## Before you commit screenshots

Blur or crop your real Windows username, host PC name, AWS account ID, and any access key IDs.
