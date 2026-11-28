# Active Directory attack & defend lab

I built a small Active Directory domain in VMware, attacked it with three common techniques, and closed each attack path with native AD controls.

To detect what the default rules missed, I planted a **honey SPN** that turns Kerberoasting into a high-confidence Wazuh alert. To check the hardening with an independent tool, I ran a **PingCastle assessment before and after**.

**Tools:** Windows Server 2022 · Kali (nxc, impacket, john) · Wazuh · PingCastle

## Attacks and fixes

| Attack | Before | AD-native fix | After |
|---|---|---|---|
| Password spraying (T1110.003) | ✅ Password of `c.chan` recovered | Fine-grained password policy (≥ 15 characters) for privileged accounts + password reset + Protected Users | ❌ Sprayed password rejected; `c.chan` refuses NTLM even with the correct password |
| AS-REP roasting (T1558.004) | ✅ Hash of `asrep.user` obtained and cracked | Kerberos pre-authentication enforced + domain-wide check + reset of the leaked password | ❌ No hash returned; leaked password rejected |
| Kerberoasting (T1558.003) | ✅ RC4 ticket of `svc_sql` obtained and cracked | SPN moved to an AES-only gMSA + old account disabled | ❌ Only the decoy is returned (and alerts); real SPN now issues AES tickets |

## Detection: honey SPN

Default Wazuh rules raised no alert for Kerberoasting, because normal service ticket requests (event 4769) look the same as an attacker's. Instead of tuning a noisy threshold, I planted a trap:

1. **Decoy:** `svc_backup_old` has an SPN for a server that does not exist, so no real user ever needs its ticket
2. **Rule:** a custom Wazuh rule (100040, level 13) fires on any ticket request for that account
3. **Bait is safe:** the decoy's password is a random 32-character string, so the ticket an attacker takes away cannot be cracked

| Test | Result |
|---|---|
| Attacker runs Kerberoasting (requests every SPN) | ✅ Alert fires once, showing who asked and from which IP |
| Normal user signs in and opens a share | ✅ Silent |
| Normal service ticket for the DC | ✅ Silent |

![Honey SPN alert in Wazuh](evidence/ad/21-matrix-honey-positive.png)

## Measuring the result: PingCastle

PingCastle audits the whole domain and scores risk by category (lower is better). I ran it as a standard user before and after hardening.

| Before | After |
|---|---|
| ![PingCastle before](evidence/ad/14-pingcastle-before.png) | ![PingCastle after](evidence/ad/31-pingcastle-after.png) |

**Stale Objects: 45 → 30.** Both findings tied to this lab disappeared:

| Finding removed | Points | Fixed by |
|---|---|---|
| Service accounts without AES support | −10 | Moving the SPN to an AES-only gMSA |
| Accounts that do not require Kerberos pre-authentication | −5 | Enforcing pre-authentication |

The overall score stayed at 85 because PingCastle reports the highest category (Anomalies), which covers domain-wide settings outside this lab's scope. The category score and the removed findings are the real evidence.

## What I learned

- Fixing the root cause beats detection: AS-REP roasting produces no default alert, but enforcing pre-authentication removes the attack entirely.
- Account lockout does not stop password spraying, because each account is tried only once; long passwords do.
- A deception account gives a high-confidence alert with no threshold to tune, but only catches attackers who request every SPN.

## More detail

- [Full write-up](WRITEUP.md): how Kerberos works in plain terms, each attack step by step, timeline, test matrix, and limitations
- [Wazuh rule](rules/local_rules.xml)
- [Evidence screenshots and PingCastle reports](evidence/ad/)

*All passwords shown are intentionally weak lab passwords on an isolated network. The password policy fix covers the privileged account only; see Limitations in the write-up.*
