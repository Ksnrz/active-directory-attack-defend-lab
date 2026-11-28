# Active Directory attack & defend lab: full write-up

## Summary

A small Active Directory domain built in VMware, attacked with three common techniques, hardened with native AD controls (gMSA, Kerberos pre-authentication, fine-grained password policy, Protected Users), monitored with a honey SPN in Wazuh, and assessed with PingCastle before and after.

- **Password spraying:** before, the password of `c.chan` was recovered · after, the sprayed password no longer works, and the privileged account `c.chan` refuses NTLM even with its correct new password
- **AS-REP roasting:** before, the hash of `asrep.user` was obtained and cracked · after, no hash can be requested and the leaked password no longer works
- **Kerberoasting:** before, an RC4 ticket for `svc_sql` was obtained and cracked · after, only the decoy account is returned (and raises an alert), and the real SPN now issues AES tickets
- **PingCastle:** Stale Objects dropped from 45 to 30 (the pre-authentication and "no AES support" findings are gone); the overall score stayed at 85

| Technique | ATT&CK | Event ID on DC | Detected by default Wazuh rules? | AD-native fix | Before | After |
|---|---|---|---|---|---|---|
| Password spraying | T1110.003 | 4625 + 4776 | Per-account events only: logon failure (60122, level 5) and successful remote logon (92652, level 6); not identified as spraying | PSO-Tier0 (≥ 15 characters) for privileged accounts + password reset + Protected Users | ✅ Password recovered | ❌ Sprayed password rejected · `c.chan` refuses NTLM |
| AS-REP roasting | T1558.004 | 4768 (Pre-Authentication Type 0) | No | Pre-authentication enforced + domain-wide query + reset of the leaked password | ✅ Password recovered | ❌ No hash · old password rejected |
| Kerberoasting | T1558.003 | 4769 | No default rule · honey SPN rule 100040 ✅ | SPN moved to an AES-only gMSA + `svc_sql` disabled | ✅ Password recovered | ❌ Only the decoy is returned · ticket is AES (`0x12`) |

**Scope:** the password policy protects only the privileged group (`Tier0-Lab`); other users stay on the default domain policy. Protected Users only blocks the NTLM path. Password guessing over Kerberos (for example with kerbrute) is stopped by the password policy and long passwords. Account lockout only stops repeated guesses against a single account.

## Timeline

| Phase | Date | Time (UTC) |
|---|---|---|
| Password spraying | 2026-11-20 | 17:10:34–17:10:52 |
| AS-REP roasting | 2026-11-27 | 07:42:10–07:42:43 |
| Kerberoasting | 2026-11-27 | 08:54:43–08:55:03 |
| Honey SPN test matrix | 2026-11-28 | ~10:15–10:23 |
| Retest of all three attacks after hardening | 2026-11-28 | 10:48:51–10:52:49 |

## Lab layout

| Machine | Role | IP |
|---|---|---|
| Kali | Attacker (nxc, impacket, john) | 192.168.95.129 |
| DC01 | Windows Server 2022, domain controller for `lab.local`, Wazuh agent | 192.168.95.10 |
| win11-lab | Domain-joined Windows 11 workstation used by `alice`, runs PingCastle | same subnet (192.168.95.0/24) |
| Wazuh (Ubuntu) | SIEM receiving Windows Security logs from DC01 | 192.168.95.130 |

All four machines share one isolated VMware network. Kali attacks DC01; DC01's Wazuh agent forwards its Security log to the Wazuh server; win11-lab provides normal domain traffic and runs PingCastle.

Intentionally weak accounts (the passwords below exist only in this lab):

| Account | Intended weakness | Used for |
|---|---|---|
| `c.chan` | Common password `Winter2026!` | Password spraying |
| `asrep.user` | Kerberos pre-authentication disabled, password `Summer2026!` | AS-REP roasting |
| `svc_sql` | SPN `MSSQLSvc/dc01.lab.local:1433`, password `P@ssw0rd`, RC4 allowed | Kerberoasting |
| `svc_backup_old` | Decoy account with an SPN that nothing uses, random 32-character password | Honey SPN |

## Kerberos in plain terms

Think of DC01 as the front desk of a company. Anyone who wants to enter the building or a room has to get a card there.

1. **Employee badge (TGT):** at logon, the employee gives their name and first proves they know their own password. This step is **pre-authentication**. Once it passes, they receive a badge that lasts for the day.
2. **Room card (service ticket):** to use a service, such as the SQL room, the employee shows the badge and names the room. That room name is the **SPN**. The desk issues the card immediately and does not check whether the employee may use that room; that check belongs to the room itself.
3. **Cards are locked with the owner's password:** the SQL room card is encrypted with the password of the account that runs the room (`svc_sql`). The reply to a badge request is encrypted with the employee's own password.

The weakness is point 3: whoever holds a card can take it away and guess the owner's password offline for as long as they like, without talking to the DC again, so no failed-guess log is produced.

- **Kerberoasting** abuses point 2: any employee can request a card for any room that has an SPN, then guess the service account's password.
- **AS-REP roasting** abuses point 1: if an account has pre-authentication disabled, anyone can request data encrypted with that account's password, without having an account at all.
- Both only succeed when the password is weak. The fix is therefore to leave nothing worth guessing (pre-authentication, the long random password of a gMSA) rather than to rely on catching the attacker afterwards.

## Technique 1: Password spraying (T1110.003)

- **Attack:** try one common password once against every account
  ```bash
  nxc smb 192.168.95.10 -u users.txt -p 'Winter2026!' --continue-on-success
  ```
- **Result:** `[+] lab.local\c.chan:Winter2026!`
- **Event IDs on DC:** 4625 (failed logon) + 4776 (NTLM credential validation)
- **Detection:** the default Wazuh rules fire per account, 60122 (level 5, "Logon Failure") for each wrong guess and 92652 (level 6, "Successful Remote Logon") for the hit on `c.chan`; no default rule correlates them as one spray across accounts
- **Fix:**
  - Created the group `Tier0-Lab`, added `c.chan` (standing in for a privileged account), and linked the fine-grained password policy `PSO-Tier0`: minimum length 15, complexity, 24 remembered passwords, lockout after 5 failures for 15 minutes. The policy applies only to members of `Tier0-Lab`
  - A PSO does not change passwords that are already set, so the password of `c.chan` was reset. A first attempt with a 12-character password was rejected, which proves the PSO is applied
  - Added `c.chan` to Protected Users (no NTLM, no RC4, 4-hour TGT). This was done after the reset so that the DC had already generated AES keys for the account
  - Set a domain lockout policy for everyone else (5 failures in 30 minutes)
  - **Lockout does not stop spraying:** spraying tries each account only once, so no account reaches the lockout threshold. Lockout only stops repeated guessing against one account
- **Before/after:** before, `c.chan` was recovered · after (retest 2026-11-28), spraying `Winter2026!` returns no `[+]` line, `PasswordLastSet` of `c.chan` shows the reset time, and even the correct new password returns `STATUS_ACCOUNT_RESTRICTION` over NTLM

## Technique 2: AS-REP roasting (T1558.004)

- **Attack:** request an AS-REP for every account without any password. Accounts with pre-authentication disabled return data encrypted with their password, which can be cracked offline
  ```bash
  impacket-GetNPUsers lab.local/ -usersfile users.txt -dc-ip 192.168.95.10 -format hashcat -outputfile asrep.hash
  john --format=krb5asrep --wordlist=season.txt asrep.hash
  ```
  (`-format hashcat` only sets the hash layout in the output file; John the Ripper reads the same layout.)
- **Result:** hash of `asrep.user` (`$krb5asrep$23$...`, RC4), cracked to `Summer2026!` with a short season-plus-year wordlist (`season.txt`)
- **Event ID on DC:** 4768 with Pre-Authentication Type 0
- **Detection:** no default rule; successful Kerberos events are not raised as alerts, so the root cause was fixed instead
- **Fix:**
  - Enabled pre-authentication on `asrep.user`, then queried the whole domain for accounts without it (`Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`); the result must be empty
  - Reset the password of `asrep.user`, because a cracked password still works for logon even after the weakness that leaked it is closed
- **Before/after:** before, the password was recovered · after (retest 2026-11-28), every account reports "doesn't have UF_DONT_REQUIRE_PREAUTH set" and `Summer2026!` returns `STATUS_LOGON_FAILURE`

## Technique 3: Kerberoasting (T1558.003)

- **Attack:** using `c.chan` from the spraying step, request a service ticket for every account with an SPN and crack it offline. This shows how one compromise leads to the next
  ```bash
  impacket-GetUserSPNs lab.local/c.chan:'Winter2026!' -dc-ip 192.168.95.10 -request -outputfile kerb.hash
  john --format=krb5tgs --wordlist=/usr/share/wordlists/rockyou.txt kerb.hash
  ```
- **Result:** RC4 ticket for `svc_sql` (`$krb5tgs$23$...`), cracked to `P@ssw0rd` (the lab's weak password) from rockyou
- **Event ID on DC:** 4769 with Ticket Encryption Type `0x17` (RC4)
- **Detection:** no default rule (normal 4769 events blend into everyday use), so detection relies on the honey SPN rule 100040 (see Deception)
- **Fix:**
  - Created the gMSA `gmsa_sql` restricted to AES (`msDS-SupportedEncryptionTypes = 24`). The DC sets a random 240-byte password and rotates it every 30 days, so no one knows it
  - Moved the SPN `MSSQLSvc/dc01.lab.local:1433` from `svc_sql` to `gmsa_sql` and disabled `svc_sql`
- **Before/after:** before, the password of `svc_sql` was recovered · after (retest 2026-11-28, using `alice` because the old `c.chan` password no longer works), `GetUserSPNs` returns only the decoy `svc_backup_old` and rule 100040 fires. Requesting the original SPN directly (`impacket-getST -spn MSSQLSvc/dc01.lab.local:1433`) still yields a ticket, but event 4769 on DC01 shows `gmsa_sql$` with `0x12` (AES256), encrypted with a random password that no wordlist contains

## Deception: honey SPN

`svc_backup_old` has the SPN `MSSQLSvc/backup01.lab.local:1433` (no host named backup01 exists) and no application uses it. Normal users have no reason to request its ticket, so a single request is enough to alert. Unlike count-based rules, there is no threshold to tune.

The decoy is itself kerberoastable on purpose: it has to look like a real service account, so it has an SPN and accepts RC4. Its password is a random 32-character string, so the ticket an attacker takes away cannot be cracked in practice, while the request itself has already raised the alert.

```xml
<group name="ad_lab,">
  <rule id="100040" level="13">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.serviceName">^svc_backup_old$</field>
    <description>AD lab: honey SPN - มีคนขอ service ticket ของ svc_backup_old (Kerberoasting)</description>
    <mitre><id>T1558.003</id></mitre>
  </rule>
</group>
```

The deployed rule is in [`rules/local_rules.xml`](rules/local_rules.xml) (its description is in Thai: "someone requested a service ticket for svc_backup_old").

- The alert includes `serviceName`, `targetUserName` (who asked) and `ipAddress` (source host), which separates an authorized scanner from an unknown machine
- It fires whether the ticket is RC4 or AES (the test ticket was `0x12` and the rule still fired)
- An alert means "there is no legitimate reason to request this ticket" and calls for investigation; it is not by itself proof of compromise

![honey SPN positive test](evidence/ad/21-matrix-honey-positive.png)

## Posture: PingCastle before and after

`PingCastle.exe --healthcheck --server lab.local` was run as a standard user (`alice`) on win11-lab both times.

| Indicator | Before | After |
|---|---|---|
| Domain Risk Level | 85 / 100 | 85 / 100 |
| Stale Objects | 45 (11 rules) | **30 (9 rules)** |
| Privileged Accounts | 40 | 40 |
| Trusts | 0 | 0 |
| Anomalies | 85 | 85 |

- The Domain Risk Level is the **highest of the four indicators**. The highest is Anomalies (85), which this lab did not address, so the overall score did not change
- **Removed findings** (Stale Objects, −15 points):
  - Presence of service accounts without AES support = 1 (−10) ← SPN moved to a gMSA
  - Number of accounts which do not require Kerberos pre-authentication: 1 (−5) ← pre-authentication enforced
- **Remaining findings:** LAN Manager allows NTLMv1 or LM (+15), non-admin users can add up to 10 computers to the domain (+10), incomplete subnet declaration (+5), and the whole Anomalies category
- **New findings:** none in Stale Objects (`svc_backup_old` supports AES, so it is not flagged); the other categories kept the same number of rules

## Test matrix

Checks that the trap fires when it should, stays silent during normal use, and does not silence existing rules (2026-11-28).

| Type | Action | Expected | Result |
|---|---|---|---|
| Positive | `GetUserSPNs` requests every SPN | 100040 fires once | ✅ level 13, `svc_backup_old`, `c.chan@LAB.LOCAL` |
| Negative | `alice` signs in and opens `\\dc01\SYSVOL` | 100040 silent | ✅ No results |
| Negative | `getTGT` + `getST cifs/dc01` | 100040 silent | ✅ No results |
| Regression | Spray with nxc | Default spraying rule still fires | ✅ 60122 × 4 |
| Regression | `GetNPUsers` | Default AS-REP rule | - (no default rule) |
| Regression | `GetUserSPNs` | Default Kerberoasting rule | - (no default rule) |

## Limitations

- One lab, one domain; the rule depends on the field names of this Wazuh version
- The password policy (`PSO-Tier0`) and Protected Users cover only the privileged account `c.chan`; other users remain on the default domain policy and could still fall to spraying if they chose a weak password
- The spraying retest tried only the original password `Winter2026!`
- Lockout does not stop spraying, because each account is tried only once
- Protected Users only blocks NTLM; guessing over Kerberos is countered by the password policy and long passwords
- AS-REP roasting has no detection rule; it is fixed at the root cause, and the query and PingCastle should be rerun periodically
- The honey SPN only catches attackers who request every SPN; a request for a single real account does not trigger it
- The decoy account has never logged on (`LastLogon <never>`); a careful attacker could notice this and suspect a trap
- `c.chan` is not a real Domain Admin; it stands in for a privileged account
- PingCastle was run as a standard user, not in `--privileged` mode
- The gMSA result is shown by the ticket type (`0x12`); cracking it was not attempted
- `svc_sql` was disabled but not deleted; in production the old account should be removed after migration
- The DC01 clock is not set to UTC, so times must be converted when comparing Kali, DC01 and Wazuh

## Evidence

Screenshots are in [`evidence/ad/`](evidence/ad/), together with `pingcastle-before.html` and `pingcastle-after.html`.

| Stage | Screenshots |
|---|---|
| Lab build and agent | `02`–`05` |
| Attacks | Spraying `06`–`09` · AS-REP `10`, `10a`, `10b`, `11` · Kerberoasting `12`, `12a`, `13` |
| Baseline and default rules | `14`–`18` |
| Honey SPN and test matrix | `19`, `20`, `20b`, `21`, `21b`, `22` |
| Hardening | `24` (gMSA), `25` (pre-authentication), `26` (PSO + Protected Users) |
| Retest after hardening | `27`–`30`, `30a` |
| PingCastle after | `31` |

Two planned screenshots were not captured: `01` (domain controller promotion) and `23` (pre-hardening check output). The domain is visible in every later screenshot, and the pre-hardening state is shown by `02` (vulnerable accounts) and `07` (spray result).

## Out of scope

DCSync, pass-the-hash with LAPS, in-depth BloodHound analysis, disabling RC4 domain-wide, multiple domains, Entra ID
