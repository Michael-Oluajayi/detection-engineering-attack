# Triage Runbooks

What a SOC analyst does when each detection fires. Ordered by severity.

## DET-002: Suspicious Access to LSASS Memory

- **Severity:** Critical
- **ATT&CK:** [T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- **Data source:** Sysmon EID 10
- **What it means:** Detects a process opening LSASS with access rights used by credential dumping tools such as Mimikatz and procdump.
- **Common false positives:** EDR and antivirus products; Backup software
- **Triage steps:** Isolate the host, identify the source process and its hash, reset credentials for every account that logged on to the host.
- **Rule:** [`rules/windows/win_lsass_memory_access.yml`](../rules/windows/win_lsass_memory_access.yml)

## DET-013: Volume Shadow Copies Deleted

- **Severity:** Critical
- **ATT&CK:** [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects deletion of shadow copies, done by almost every ransomware family before encrypting files.
- **Common false positives:** Almost never legitimate
- **Triage steps:** Treat as ransomware in progress. Isolate the host immediately and check for mass file changes.
- **Rule:** [`rules/windows/win_shadow_copy_deletion.yml`](../rules/windows/win_shadow_copy_deletion.yml)

## DET-015: AWS CloudTrail Logging Stopped or Deleted

- **Severity:** Critical
- **ATT&CK:** [T1562.008 Impair Defenses: Disable or Modify Cloud Logs](https://attack.mitre.org/techniques/T1562/008/)
- **Data source:** CloudTrail
- **What it means:** Detects CloudTrail trails being stopped, deleted, or changed, which blinds the account's audit log.
- **Common false positives:** Approved logging changes through infrastructure as code
- **Triage steps:** Restart logging, identify the principal (userIdentity.arn), and review its actions since its last login.
- **Rule:** [`rules/aws/aws_cloudtrail_logging_stopped.yml`](../rules/aws/aws_cloudtrail_logging_stopped.yml)

## DET-020: GuardDuty Detector Deleted or Disabled

- **Severity:** Critical
- **ATT&CK:** [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- **Data source:** CloudTrail
- **What it means:** Detects GuardDuty being deleted or turned off, which removes AWS threat detection for the account.
- **Common false positives:** Approved GuardDuty configuration changes
- **Triage steps:** Re-enable GuardDuty, identify the principal, and check for other defense evasion events from it.
- **Rule:** [`rules/aws/aws_guardduty_disabled.yml`](../rules/aws/aws_guardduty_disabled.yml)

## DET-001: PowerShell Executed With Encoded Command

- **Severity:** High
- **ATT&CK:** [T1059.001 Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects PowerShell launched with an encoded command, a common way attackers hide malicious scripts from command-line logging.
- **Common false positives:** Some legitimate admin and software deployment tools use encoded commands
- **Triage steps:** Decode the base64 string, identify the parent process and user, check for network connections from the PowerShell process.
- **Rule:** [`rules/windows/win_powershell_encoded_command.yml`](../rules/windows/win_powershell_encoded_command.yml)

## DET-004: User Added to Privileged Group

- **Severity:** High
- **ATT&CK:** [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- **Data source:** Security 4728 / 4732 / 4756
- **What it means:** Detects a member being added to Administrators, Domain Admins, or Enterprise Admins.
- **Common false positives:** Approved privilege changes by the identity team
- **Triage steps:** Verify an approved change request, remove the membership if unapproved, and review the actor's other activity in the last 24 hours.
- **Rule:** [`rules/windows/win_user_added_to_admin_group.yml`](../rules/windows/win_user_added_to_admin_group.yml)

## DET-008: Windows Security Event Log Cleared

- **Severity:** High
- **ATT&CK:** [T1070.001 Indicator Removal: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
- **Data source:** Security 1102
- **What it means:** Detects the Security event log being cleared, which attackers do to erase evidence.
- **Common false positives:** Rare. Lab rebuilds or approved log maintenance
- **Triage steps:** Treat as an active incident. Pull logs from the SIEM (already forwarded) for the hour before the clear.
- **Rule:** [`rules/windows/win_security_log_cleared.yml`](../rules/windows/win_security_log_cleared.yml)

## DET-009: Microsoft Defender Real-Time Protection Disabled

- **Severity:** High
- **ATT&CK:** [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects PowerShell commands that turn off Microsoft Defender real-time monitoring or add broad exclusions.
- **Common false positives:** Admins troubleshooting Defender (should be rare and ticketed)
- **Triage steps:** Re-enable protection, find the parent process and user, scan the host with Defender offline scan.
- **Rule:** [`rules/windows/win_defender_disabled_powershell.yml`](../rules/windows/win_defender_disabled_powershell.yml)

## DET-010: Certutil Used to Download a File

- **Severity:** High
- **ATT&CK:** [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects certutil.exe, a built-in Windows tool, used to download files from the internet (living off the land).
- **Common false positives:** Very rare in normal use
- **Triage steps:** Get the URL and the downloaded file, check the file hash, block the domain at the proxy or firewall.
- **Rule:** [`rules/windows/win_certutil_download.yml`](../rules/windows/win_certutil_download.yml)

## DET-014: Rundll32 Loading a DLL From a User-Writable Path

- **Severity:** High
- **ATT&CK:** [T1218.011 System Binary Proxy Execution: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects rundll32.exe running a DLL out of Temp, AppData, Downloads, or Public folders.
- **Common false positives:** Some per-user installers
- **Triage steps:** Collect the DLL and its hash, check signature and parent process.
- **Rule:** [`rules/windows/win_rundll32_from_user_path.yml`](../rules/windows/win_rundll32_from_user_path.yml)

## DET-016: AWS Root Account Console Login

- **Severity:** High
- **ATT&CK:** [T1078.004 Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- **Data source:** CloudTrail
- **What it means:** Detects a console login with the root user, which should almost never be used day to day.
- **Common false positives:** Rare break-glass or billing tasks
- **Triage steps:** Confirm with the account owner, verify MFA was used (additionalEventData.MFAUsed), rotate root credentials if unexpected.
- **Rule:** [`rules/aws/aws_root_console_login.yml`](../rules/aws/aws_root_console_login.yml)

## DET-021: S3 Public Access Block Removed or Bucket Made Public

- **Severity:** High
- **ATT&CK:** [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/)
- **Data source:** CloudTrail
- **What it means:** Detects the S3 public access block being deleted or a bucket ACL or policy being changed, which can expose data publicly.
- **Common false positives:** Approved static website buckets
- **Triage steps:** Check requestParameters for the new policy or ACL, restore the block, and review S3 data access logs for downloads.
- **Rule:** [`rules/aws/aws_s3_public_access_block_removed.yml`](../rules/aws/aws_s3_public_access_block_removed.yml)

## DET-003: New Local or Domain User Account Created

- **Severity:** Medium
- **ATT&CK:** [T1136.001 Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
- **Data source:** Security 4720
- **What it means:** Detects creation of a new user account, which attackers use to keep access after the initial compromise.
- **Common false positives:** Normal onboarding by IT staff (tune by the creating account or an approved change ticket)
- **Triage steps:** Confirm a matching onboarding ticket. If none, disable the account and review who created it (SubjectUserName).
- **Rule:** [`rules/windows/win_local_account_created.yml`](../rules/windows/win_local_account_created.yml)

## DET-005: Account Locked Out (Possible Password Guessing)

- **Severity:** Medium
- **ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- **Data source:** Security 4740
- **What it means:** Detects an account lockout, the end result of repeated failed logons against one account.
- **Common false positives:** Users with an old password saved on a phone or mapped drive
- **Triage steps:** Check the caller computer (TargetDomainName field), look for many accounts locked from the same source (spraying), contact the user.
- **Rule:** [`rules/windows/win_account_lockout.yml`](../rules/windows/win_account_lockout.yml)

## DET-006: Scheduled Task Created via Command Line

- **Severity:** Medium
- **ATT&CK:** [T1053.005 Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects schtasks.exe creating a task, a common persistence method that runs payloads at logon or on a timer.
- **Common false positives:** Software installers and updaters
- **Triage steps:** Review the task action (/tr), the account it runs as, and the parent process that created it.
- **Rule:** [`rules/windows/win_schtasks_create.yml`](../rules/windows/win_schtasks_create.yml)

## DET-007: Registry Run Key Persistence

- **Severity:** Medium
- **ATT&CK:** [T1547.001 Boot or Logon Autostart Execution: Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/)
- **Data source:** Sysmon EID 13
- **What it means:** Detects a value written to a Run or RunOnce key pointing to a user-writable or script location.
- **Common false positives:** Per-user apps that install to AppData (Teams, Zoom, Spotify)
- **Triage steps:** Check the binary path and hash, who wrote the key, and whether the file exists and is signed.
- **Rule:** [`rules/windows/win_registry_run_key_persistence.yml`](../rules/windows/win_registry_run_key_persistence.yml)

## DET-018: IAM Access Key Created

- **Severity:** Medium
- **ATT&CK:** [T1098.001 Account Manipulation: Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/)
- **Data source:** CloudTrail
- **What it means:** Detects new IAM access keys, which attackers create to keep long-term programmatic access.
- **Common false positives:** Approved service account key rotation
- **Triage steps:** Check whether the caller created a key for a different user (requestParameters.userName vs userIdentity). Deactivate if unapproved.
- **Rule:** [`rules/aws/aws_access_key_created_for_other_user.yml`](../rules/aws/aws_access_key_created_for_other_user.yml)

## DET-019: New IAM User Created

- **Severity:** Medium
- **ATT&CK:** [T1136.003 Create Account: Cloud Account](https://attack.mitre.org/techniques/T1136/003/)
- **Data source:** CloudTrail
- **What it means:** Detects creation of a new IAM user, a common persistence step after an account is compromised.
- **Common false positives:** Approved onboarding (most orgs use SSO instead of IAM users)
- **Triage steps:** Confirm a ticket exists, check what policies were attached next (AttachUserPolicy), delete if unapproved.
- **Rule:** [`rules/aws/aws_iam_user_created.yml`](../rules/aws/aws_iam_user_created.yml)

## DET-011: Domain Admin Group Discovery

- **Severity:** Low
- **ATT&CK:** [T1087.002 Account Discovery: Domain Account](https://attack.mitre.org/techniques/T1087/002/)
- **Data source:** Sysmon EID 1 / Security 4688
- **What it means:** Detects net.exe used to list domain admins or all domain users, a common early step before privilege escalation.
- **Common false positives:** IT staff and help desk scripts
- **Triage steps:** Low severity alone. Raise priority if the same host or user also triggers credential access or lateral movement rules.
- **Rule:** [`rules/windows/win_domain_admin_discovery.yml`](../rules/windows/win_domain_admin_discovery.yml)

## DET-012: Remote Desktop Logon

- **Severity:** Low
- **ATT&CK:** [T1021.001 Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- **Data source:** Security 4624 (LogonType 10)
- **What it means:** Records successful RDP logons so unusual source hosts or accounts can be spotted and correlated.
- **Common false positives:** Normal admin RDP use (baseline by user and source IP)
- **Triage steps:** Compare the source IP and account to the baseline of who normally RDPs to this host.
- **Rule:** [`rules/windows/win_rdp_logon.yml`](../rules/windows/win_rdp_logon.yml)

## DET-017: AWS Console Login Failure

- **Severity:** Low
- **ATT&CK:** [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- **Data source:** CloudTrail
- **What it means:** Records failed AWS console logins so repeated failures against one user or from one IP can be spotted.
- **Common false positives:** Users mistyping passwords
- **Triage steps:** Group by sourceIPAddress and userIdentity. Many failures from one IP is guessing; one IP across many users is spraying.
- **Rule:** [`rules/aws/aws_console_login_failure.yml`](../rules/aws/aws_console_login_failure.yml)

## DET-022: Cloud Infrastructure Discovery From a New Principal

- **Severity:** Low
- **ATT&CK:** [T1580 Cloud Infrastructure Discovery](https://attack.mitre.org/techniques/T1580/)
- **Data source:** CloudTrail
- **What it means:** Records broad discovery API calls (DescribeInstances, ListBuckets, GetAccountAuthorizationDetails) for correlation with other alerts.
- **Common false positives:** Normal console browsing and security tools (high volume, use for correlation only)
- **Triage steps:** Low severity alone. Raise priority if the same principal triggers a persistence or defense evasion rule within an hour.
- **Rule:** [`rules/aws/aws_ec2_instance_enumeration.yml`](../rules/aws/aws_ec2_instance_enumeration.yml)
