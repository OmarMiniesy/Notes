### General Notes

A technique exploited by attackers to extract password hashes from [[Active Directory]] Domain Controllers.
- Attackers impersonate [[Domain Controller]]s and request [[Domain Controller#Replication|Replication]] data from a target domain controller.
- This works because DCs replicate user account data between them to ensure synchronized changes.
- So if an attacker manages to convince a DC into giving them this replication data, they can extract the *password hashes*. May contain the passwords of valuable accounts like `krbtgt` and *administrators*.

However, for an account to request replication, these permissions need to exist:
- `Replicating Directory Changes`
- `Replicating Directory Changes All`

> These permissions are granted to *Administrators*, *Domain Admins*, *Enterprise Admins*, *accounts on the domain controller*, and the *SYSTEM* account.

Once the attacker has extracted the hashed passwords, the following can take place:
- Crack the passwords offline using tools like [[John the Ripper]].
- Perform [[Pass the Hash]] attacks, which are when the attacker simply places the hashed password as is during requests. The ciphertext is enough, the attacker does not need to know the plaintext.

---
### Attack Path

First, we need to obtain access to a user with the permissions that are specified above.
- Once that is done, we can then start with the attack scenario.

We can run a command prompt *as* the identified user with the necessary permissions:
```powershell
runas /user:<username> cmd.exe
```
- This runs the `cmd.exe` as the user specified.

Now, we can use the tool `Mimikatz` which can be used to implement the *DCSync* attack.
```powershell
mimkatz.exe

lsadump::dcsync /domain:<domainname> /user:<targetusername>
```
- We specify the domain we are targeting, and the username that we want to obtain the password of.
- The `user` can be `/all` if we want to dump the hashes of the entire [[Active Directory]] environment.

---
### Prevention & Detection

We can prevent this attack using an *RPC Firewall* which will allow replications only between Domain Controllers.

We can detect this attack by detecting the Event ID of `4662` from [[Windows Events Log]], which logs on Domain Controller replications.
- This records `DS-Replication-Get-Changes` operations, however, `Audit Policy Configuration` is needed since it is not enable by default.
- We can then check the *Account Name* that performed the replication. If it is not a Domain Controller username, we know immediately that the attack took place.
- We can also whitelist certain accounts, like `Azure AD Connect` and machine accounts.

If the *Properties* field has either of these Control Access Rights, it is indicative that the necessary permissions are in place and the DCSync attack has taken place.
- `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`
- `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`

We can also look at the `Access_Mask=0x100`.
- `Access Mask 0x100` specifically requests `Control Access` typically needed for DCSync's high-level permissions.

Whenever a tool like *mimikatz* performs DCSync, the Domain Controller logs:
```
Access Check: Replicating Directory Changes
```
- We can filter for this in the `Message` property of the event log with ID `4662`.
- Check out [[Splunk Attack Specific Queries#Detecting DCSync]]

When `4662` auditing is not enabled, the network pattern on the source host can still point to DCSync.
- Replication runs over *DRSUAPI*, an RPC interface, so the tool first contacts the RPC endpoint mapper on [[Port]] `135` of the DC, then a high dynamic port (e.g. `49667`).
- A [[Sysmon]] Event ID 3 pattern of `135` then a high port to a DC, from a process that isn't a DC service (like a renamed `mimikatz.exe`), is a strong lead to confirm with `4662`.

---
