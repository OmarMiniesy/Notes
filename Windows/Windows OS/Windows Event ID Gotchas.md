### General Notes

This is a note of some details related to [[Windows Events Log]] IDs that might be useful when conducting investigations.

---
### 4624 - An account was successfully logged on

When investigating RDP logins:
1. Look for `4624` event with logon type `10`. This has the Source [[IP]], `Source Network Address` and `TargetUserName`.
2. Look for another `4624` event right before it with same source IP and target user name but with logon type `3`. This will have the `Workstation Name` that was used.

| **Logon Type** | **Description**                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2              | Interactive (logon at keyboard and screen of system)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| 3              | Network (i.e. connection to shared folder on this computer from elsewhere on network)                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 4              | Batch (i.e. scheduled task)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 5              | Service (Service startup)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 7              | Unlock (i.e. unnattended workstation with password protected screen saver)                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 8              | NetworkCleartext (Logon with credentials sent in the clear text. Most often indicates a logon to IIS with "basic authentication") [See this article for more information.](http://www.windowsitpro.com/Articles/Print.cfm?ArticleID=45214)                                                                                                                                                                                                                                                                                              |
| 9              | NewCredentials such as with RunAs or mapping a network drive with alternate credentials.  This logon type does not seem to show up in any events.  If you want to track users attempting to logon with alternate credentials see [4648](http://www.ultimatewindowssecurity.com/wiki/SecurityLogEventID4648.ashx).  MS says "A caller cloned its current token and specified new credentials for outbound connections. The new logon session has the same local identity, but uses different credentials for other network connections." |
| 10             | RemoteInteractive (Terminal Services, Remote Desktop or Remote Assistance) - RDP                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 11             | CachedInteractive (logon with cached domain credentials such as when logging on to a laptop when away from the network)                                                                                                                                                                                                                                                                                                                                                                                                                 |

##### Subject vs New Logon

Every `4624` has two account sections, and only one of them is the account that logged in.
- **Subject** (`Subject*` fields) is the account that *requested* the logon, usually a Windows component or the computer account.
- **New Logon** (`Target*` fields) is the account that *was logged on*. This is the one to pivot on when looking for compromised accounts.

`WorkstationName` is reported by the client and is not verified.
- On a Type 3 logon it holds the remote machine's name, which can expose the attacker's host (e.g. `kali`).
- On a Type 10 logon it holds the server's own name, because the session is created locally.

##### RDP Logon Sequence

A successful RDP logon with *NLA* (Network Level Authentication) writes 2 `4624` events in the same second, or 3 if the account is an administrator.
- **Type 3** with `NtLmSsp` / [[NTLM]] and process `-`: NLA validates the credentials before any session exists. The Subject is `NULL SID` because thex request came straight from the network client.
- **Type 10** with `User32` / `Negotiate` and process `svchost.exe`: the Remote Desktop service creates the session, so the Subject is the server's computer account (e.g. `ST-WIN02$`).
- **A second Type 10**: for administrators, [[User Access Control (UAC)|UAC]] creates a standard session (`ElevatedToken: No`) and an elevated one (`ElevatedToken: Yes`). Each event's `TargetLinkedLogonId` equals the other's `TargetLogonId`, which proves they are one login.

> A Type 3 from the attacker's IP with no Type 10 after it means the credentials were valid but no session was created. During a [[Password Spraying|spray]] this is the hit: the attacker owns a working password even if they haven't used it yet.

Other things a logon event tells you:
- If `TargetDomainName` equals the host name, the account is a *local* account, not a domain account.
- An elevated linked session (3 events) means the account is privileged on that host.
- Account names ending in `$` are machine accounts. Exclude them with `NOT TargetUserName="*$"` to see human logons.

##### Finding Lateral Movement

Once the attacker has a foothold, don't scope logon searches to their external IP.
- After the first compromise, they can authenticate from the compromised host, so the source becomes an internal IP.
- Search all `4624` events after a pivotal timestamp (e.g. the first credential dump), exclude machine accounts, and look for new account and host pairs.
- Check out [[Splunk Investigation Methodology#Following Lateral Movement]].

---
### 4625 - An account failed to log on

We can look for logon types `3` and `10` which are remote logons when investigating RDP brute force logins.

---
### 4768 / 4769 - Kerberos Ticket Requests

The `TicketEncryptionType` field shows which cipher protects the issued [[Kerberos]] ticket.

| Value | Cipher |
| --- | --- |
| `0x1`, `0x3` | DES (deprecated, crackable) |
| `0x11` | AES128-CTS-HMAC-SHA1 |
| `0x12` | AES256-CTS-HMAC-SHA1 |
| `0x17` | RC4-HMAC |
| `0x18` | RC4-HMAC-EXP |

> Baseline the environment before alerting on RC4. If every ticket is `0x17`, the domain still allows legacy RC4, and an RC4 ticket alone says nothing about [[Kerberoasting]]. It only stands out in an environment that normally issues AES tickets.

---
