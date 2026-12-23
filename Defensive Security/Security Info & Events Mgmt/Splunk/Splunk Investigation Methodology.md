### General Notes

This is my methodology for investigating on a [[SIEM]] using [[Splunk]] and the [[Splunk Processing Language (SPL)]].

---
### Understanding the Data

##### Understand the type of data present in the index

This outputs all the `sourcetype` present, along with the count of events present in each.
- This can be used to understand the type of data present in the index and its quantities.
- This helps in knowing where to look for and search for specific data.

``` 
index=main
| stats count by sourcetype
```

---
### Investigating [[Sysmon]]

Look at the Event Codes present:
```
sourcetype = sysmon
| stats count by EventCode
```
- Understand the data present.
- Go through event codes based on need.


To look at all the values of something and group them by something else:
```
| stats values(something), count by (something-else)
```
- For ex, to look at all the processes and group them by their parent process.


##### `EventCode 1` - Process Creation

To have a holistic view when analyzing processes:
- Can also include the `ParentProcessId` for correlation and mapping
```
| table _time Image ParentImage CommandLine User IntegrityLevel ProcessId
```

To get a count of the parent/process relationships:
```
| stats count by ParentImage, Image
```

Understand what was executed, see rare events, remove noisy processes.
```
| stats count by Image
| sort - count
```

Understand parent-child process relationships. Check out known bad, or weird looking events.
```
| stats count by ParentImage Image
| sort - count
```

---
### Investigating an Intrusion

The loop that takes an investigation from the first alert to the last compromised host:
1. **Find the foothold**: the attacker's first successful logon, check [[Windows Event ID Gotchas#RDP Logon Sequence]].
2. **Build a timeline of that host** from that timestamp, scoped to the compromised user.
3. **Note the pivotal timestamps**: tool downloads, persistence, credential dumping.
4. **Search for new logons after each pivotal timestamp** to find the next host and account.
5. **Repeat from step 2** on the new host.

> Every hop in the chain is found with a timestamp from the previous host. Write them down as you go.

##### Host Timeline from Sysmon

This shows every relevant [[Sysmon]] event of one user on one host as a single readable timeline:
```spl
index=<index> earliest="<foothold time>" host="<host>"
    ("winlog.event_data.User"="<DOMAIN>\\<user>" OR "winlog.event_data.SourceUser"="<DOMAIN>\\<user>")
    "event.code" IN (1,3,10,11,13,22,29)
    NOT ("event.code"=13 AND "winlog.event_data.Details"="Binary Data")
    (NOT "event.code"=10 OR "winlog.event_data.TargetImage"="*\\lsass.exe")
| rename winlog.event_data.* AS *
| eval Image=coalesce(Image, SourceImage), ProcessId=coalesce(ProcessId, SourceProcessId)
| eval detail=case(
    'event.code'="1",  "CMD: ".CommandLine,
    'event.code'="3",  "NET: ".DestinationIp.":".DestinationPort,
    'event.code'="10", "ACCESS: -> ".TargetImage." access=".GrantedAccess,
    'event.code'="11", "FILE: ".TargetFilename,
    'event.code'="13", "REG: ".TargetObject." = ".Details,
    'event.code'="22", "DNS: ".QueryName." -> ".coalesce(QueryResults,"-"),
    'event.code'="29", "EXE: ".TargetFilename." ".Hashes)
| eval Image=replace(Image, "^.*\\\\", ""), ParentImage=replace(ParentImage, "^.*\\\\", "")
| table UtcTime event.code ProcessId Image ParentProcessId ParentImage detail ParentCommandLine
| sort 0 UtcTime
```
- The event codes cover execution (`1`), network (`3`), credential access (`10`), file drops (`11`, `29`), persistence (`13`) and name resolution (`22`).
- Filtering on `SourceUser` as well keeps Event ID 10, which has no `User` field.
- Event ID 10 is restricted to `lsass.exe` as the target, since most process access is benign.
- `coalesce`, `case` and `replace` put each event's key detail in one `detail` column, see [[Splunk Processing Language (SPL)#Shaping Results for Investigations]].
- Sorting on `UtcTime` orders by when the action happened, see [[Sysmon#Investigation Gotchas]].

> Read the timeline as cause and effect: a `NET` to an external IP, then a `FILE` from the same `ProcessId` seconds later, is a download ([[Ingress Tool Transfer]]).

Remove noise iteratively once the timeline is up.
- Add `NOT` filters for benign images (`OneDrive.exe`, `spoolsv.exe`, `DrvInst.exe`) or specific noisy PIDs, and rerun.
- A server like a [[Domain Controller]] is much noisier, so also restrict to `winlog.channel="Microsoft-Windows-Sysmon/Operational"`.

##### Pivoting on a Process

In an RDP session the attacker controls, that session's `explorer.exe` is the parent of everything they launch by hand.
- Filter on its PID as `ParentProcessId` to list what the attacker started.
- Then filter on those PIDs as both `ProcessId` and `ParentProcessId` to see what each one did and spawned.

To profile one suspicious process before reading its events, count its activity by event code:
```spl
index=<index> host="<host>"
    ("winlog.event_data.ProcessId"=<pid> OR "winlog.event_data.ParentProcessId"=<pid> OR "winlog.event_data.SourceProcessId"=<pid>)
| stats count by event.code
```
- Shows at a glance whether the process loaded DLLs (`7`), used the network (`3`, `22`), or accessed other processes (`10`).
- When tabling its events afterwards, include `OriginalFileName`, which exposes renamed tools.

##### Following Lateral Movement

After each credential dump, search for logons that happen after it, across all hosts:
```spl
index=<index> "event.code"=4624 earliest="<dump time>" NOT winlog.event_data.TargetUserName="*$"
| sort 0 _time
| table _time host winlog.event_data.TargetDomainName winlog.event_data.TargetUserName winlog.event_data.LogonType winlog.event_data.LogonProcessName winlog.event_data.AuthenticationPackageName winlog.event_data.WorkstationName winlog.event_data.IpAddress
```
- Not scoped to the attacker's IP, because after the foothold they can authenticate from inside the network.
- `*$` removes machine accounts.
- A new account on a new host right after the dump is the next hop. Read its events with [[Windows Event ID Gotchas#4624 - An account was successfully logged on]].

Before querying specific Security events for an account, list what exists for it:
```spl
index=<index> host="<host>" "<user>" winlog.channel="Security"
| stats count by event.code
```
- Tells you which event IDs are worth tabling, e.g. `4648`, `4768`, `4769`.

---
