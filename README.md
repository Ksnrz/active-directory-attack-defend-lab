# AD attack & defend: lab.local

## สรุปใน 5 บรรทัด

สร้าง Active Directory เล็ก ๆ ใน VMware, โจมตี 3 เทคนิค, ปิดทางด้วยกลไกของ AD เอง (gMSA, pre-auth, FGPP, Protected Users), วางกับดัก honey SPN และวัดคะแนน PingCastle ก่อน/หลัง

- **Password spraying:** ก่อน = ได้รหัส `c.chan` · หลัง = ไม่มีบัญชีไหนเข้าได้ รหัสถูกก็เข้า NTLM ไม่ได้
- **AS-REP roasting:** ก่อน = ได้ hash และ crack รหัส `asrep.user` · หลัง = ขอ hash ไม่ได้ รหัสที่หลุดใช้ไม่ได้
- **Kerberoasting:** ก่อน = ได้ hash RC4 และ crack รหัส `svc_sql` · หลัง = เหลือแค่บัญชีล่อ (ดังทันที) ตั๋วของ SPN จริงเป็น AES
- **PingCastle:** หมวด Stale Objects 45 → 30 (ข้อ pre-auth และ service account ไม่รองรับ AES หายไป) คะแนนรวม 85 → 85

| เทคนิค | ATT&CK | Event ID บน DC | Wazuh เดิมจับได้ไหม | การแก้แบบ AD | ก่อน | หลัง |
|---|---|---|---|---|---|---|
| Password spraying | T1110.003 | 4625 + 4776 | logon failure (60122, level 5) ไม่บอกว่าเป็น spray | PSO-Tier0 (≥ 15 ตัว) + reset รหัส + Protected Users | ✅ ได้รหัส | ❌ เข้าไม่ได้ |
| AS-REP roasting | T1558.004 | 4768 (PreAuth = 0) | ไม่มี rule | เปิด pre-auth + query ทั้ง domain + reset รหัสที่หลุด | ✅ ได้รหัส | ❌ ไม่ได้ hash · รหัสเก่าใช้ไม่ได้ |
| Kerberoasting | T1558.003 | 4769 | ไม่มี rule เดิม · honey 100040 ✅ | ย้าย SPN ไป gMSA (AES) + ปิด `svc_sql` | ✅ ได้รหัส | ❌ เหลือแค่บัญชีล่อ · ตั๋วเป็น AES `0x12` |

**ขอบเขต:** Protected Users ตัดได้แค่ทาง NTLM ถ้าผู้โจมตีเดารหัสผ่าน Kerberos (เช่น kerbrute) ด่านที่กันคือ PSO กับรหัสยาว ส่วน lockout กันได้แค่การเดารัวใส่บัญชีเดียว

## ผังระบบ

| เครื่อง | บทบาท | IP |
|---|---|---|
| Kali | ผู้โจมตี (nxc, impacket, john) | 192.168.95.129 |
| DC01 | Windows Server 2022, domain controller ของ `lab.local` + Wazuh agent | 192.168.95.10 |
| win11-lab | เครื่องลูกใน domain ใช้งานปกติ (`alice`) และรัน PingCastle | - |
| Wazuh (Ubuntu) | SIEM รับ log จาก DC01 | 192.168.95.130 |

Kali → DC01 (`lab.local`) + win11-lab → Wazuh

บัญชีที่ตั้งให้อ่อนโดยตั้งใจ (รหัสด้านล่างเป็นของ lab เท่านั้น):

| บัญชี | ช่องโหว่ที่ตั้งใจ | ใช้กับ |
|---|---|---|
| `c.chan` | รหัสยอดฮิต `Winter2026!` | password spraying |
| `asrep.user` | ปิด Kerberos pre-auth, รหัส `Summer2026!` | AS-REP roasting |
| `svc_sql` | มี SPN `MSSQLSvc/dc01.lab.local:1433`, รหัส `P@ssw0rd`, ยอม RC4 | Kerberoasting |
| `svc_backup_old` | บัญชีล่อ มี SPN แต่ไม่มีใครใช้ | honey SPN |

## Kerberos แบบภาษาคน

ลองนึกว่า DC01 เป็นเคาน์เตอร์ฝ่ายบุคคลของบริษัท ทุกคนที่จะเข้าตึกหรือเข้าห้องไหนต้องมาขอบัตรที่นี่

1. **ขอบัตรพนักงาน (TGT):** ตอน login พนักงานบอกชื่อ แล้วพิสูจน์ว่ารู้รหัสของตัวเองก่อน ขั้นนี้เรียกว่า **pre-auth** ผ่านแล้วจึงได้บัตรพนักงานไว้ใช้ทั้งวัน
2. **ขอบัตรเข้าห้อง (service ticket):** อยากใช้บริการไหน เช่น ห้อง SQL ก็ยื่นบัตรพนักงานแล้วบอกชื่อห้อง ชื่อห้องนี้คือ **SPN** เคาน์เตอร์ออกบัตรให้ทันที ไม่ถามว่ามีสิทธิ์ใช้ห้องนั้นไหม เพราะเรื่องสิทธิ์เป็นหน้าที่ของห้องที่จะตรวจเอง
3. **บัตรล็อกด้วยรหัสของเจ้าของ:** บัตรเข้าห้อง SQL ล็อกด้วยรหัสของบัญชีที่รันห้องนั้น (`svc_sql`) ส่วนข้อมูลที่ตอบกลับตอนขอบัตรพนักงานล็อกด้วยรหัสของพนักงานคนนั้นเอง

จุดอ่อนอยู่ที่ข้อ 3: ใครได้บัตรไปก็เอากลับบ้านไปนั่งเดารหัสเจ้าของได้เรื่อย ๆ แบบ offline โดยไม่ต้องคุยกับ DC อีก จึงไม่มี log การเดารหัสให้เห็น

- **Kerberoasting** ใช้ข้อ 2: พนักงานคนไหนก็ขอบัตรเข้าห้องที่มี SPN ได้ แล้วเอาไปเดารหัสของบัญชี service
- **AS-REP roasting** ใช้ข้อ 1: ถ้าบัญชีไหนปิด pre-auth ไว้ ใครก็ขอข้อมูลที่ล็อกด้วยรหัสของบัญชีนั้นได้ โดยไม่ต้องมีบัญชีในบริษัทเลย
- ทั้งสองแบบจะเดาสำเร็จก็ต่อเมื่อรหัสอ่อน การแก้จึงเป็นการทำให้ไม่มีอะไรให้เดา (pre-auth, รหัสสุ่มยาวของ gMSA) มากกว่าการไล่จับทีหลัง

## เทคนิคที่ 1: Password spraying (T1110.003)

- **วิธียิง:** ลองรหัสยอดฮิตรหัสเดียวกับทุกบัญชี บัญชีละครั้ง (2026-11-20 17:10:34–17:10:52 UTC)
  ```bash
  nxc smb 192.168.95.10 -u users.txt -p 'Winter2026!' --continue-on-success
  ```
- **ผล:** `[+] lab.local\c.chan:Winter2026!`
- **Event ID บน DC:** 4625 (logon ไม่สำเร็จ) + 4776 (ตรวจรหัสแบบ NTLM)
- **การจับ:** Wazuh เดิมขึ้น rule 60122 level 5 "Logon Failure" ทีละบัญชี ไม่มี rule ที่รวมว่าเป็นการไล่รหัสข้ามบัญชี
- **การแก้:**
  - สร้างกลุ่ม `Tier0-Lab` ใส่ `c.chan` (เล่นบทบัญชีสิทธิ์สูง) แล้วผูก FGPP `PSO-Tier0`: รหัส ≥ 15 ตัว, complexity, จำรหัสเก่า 24 ตัว, ผิด 5 ครั้งล็อก 15 นาที
  - PSO ไม่เปลี่ยนรหัสที่ตั้งไว้แล้ว จึง reset รหัส `c.chan` (รอบแรกลองรหัส 12 ตัว ถูกปฏิเสธ เป็นหลักฐานว่า PSO ทำงาน)
  - ใส่ `c.chan` เข้า Protected Users (ห้าม NTLM, ห้าม RC4, TGT อยู่ 4 ชั่วโมง) หลัง reset เพื่อให้ DC สร้าง key แบบ AES ก่อน
  - **lockout ไม่กัน spraying:** spraying ลองบัญชีละครั้ง จึงไม่มีบัญชีไหนผิดถึงเกณฑ์ lockout ที่ตั้งให้ domain (5 ครั้ง / 30 นาที) กันได้แค่การเดารัวใส่บัญชีเดียว
- **ก่อน/หลัง:** ก่อน = ได้ `c.chan` · หลัง = ไม่มีแถว `[+]`, `PasswordLastSet` ของ `c.chan` เป็นเวลาที่ reset และแม้ใช้รหัสใหม่ที่ถูกต้อง NTLM ก็ได้ `STATUS_ACCOUNT_RESTRICTION`

## เทคนิคที่ 2: AS-REP roasting (T1558.004)

- **วิธียิง:** ขอ AS-REP ของทุกบัญชีโดยไม่ต้องมีรหัสเลย บัญชีที่ปิด pre-auth จะได้ข้อมูลที่ล็อกด้วยรหัสของมันมา crack offline (2026-11-27 07:42:10–07:42:43 UTC)
  ```bash
  impacket-GetNPUsers lab.local/ -usersfile users.txt -dc-ip 192.168.95.10 -format hashcat -outputfile asrep.hash
  john --format=krb5asrep --wordlist=season.txt asrep.hash
  ```
- **ผล:** ได้ hash ของ `asrep.user` (`$krb5asrep$23$...` = RC4) และ crack ได้ `Summer2026!` ด้วย wordlist สั้น ๆ ของรหัสแบบ ฤดูกาล+ปี (`season.txt`)
- **Event ID บน DC:** 4768 ที่ Pre-Authentication Type = 0
- **การจับ:** ไม่มี rule เดิม event ที่สำเร็จไม่ถูกตั้งเป็น alert จึงแก้ที่ต้นเหตุแทน
- **การแก้:**
  - เปิด pre-auth ของ `asrep.user` แล้ว query หาบัญชีที่ปิด pre-auth ทั้ง domain (`Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`) ผลต้องว่าง
  - reset รหัส `asrep.user` เพราะรหัสที่ถูก crack ไปแล้วยังใช้ login ได้ แม้ปิดช่องที่ทำให้หลุดแล้ว
- **ก่อน/หลัง:** ก่อน = ได้รหัส · หลัง = ทุกบัญชีขึ้น "doesn't have UF_DONT_REQUIRE_PREAUTH set" และ `Summer2026!` ได้ `STATUS_LOGON_FAILURE`

## เทคนิคที่ 3: Kerberoasting (T1558.003)

- **วิธียิง:** ใช้ `c.chan` ที่ได้จาก spraying ขอ service ticket ของทุกบัญชีที่มี SPN แล้ว crack offline (2026-11-27 08:54:43–08:55:03 UTC) แสดงว่าการโจมตีต่อกันเป็นทอด ๆ
  ```bash
  impacket-GetUserSPNs lab.local/c.chan:'Winter2026!' -dc-ip 192.168.95.10 -request -outputfile kerb.hash
  john --format=krb5tgs --wordlist=/usr/share/wordlists/rockyou.txt kerb.hash
  ```
- **ผล:** ได้ตั๋วของ `svc_sql` แบบ RC4 (`$krb5tgs$23$...`) และ crack ได้ `P@ssw0rd` (รหัสอ่อนของ lab) จาก rockyou
- **Event ID บน DC:** 4769 ที่ Ticket Encryption Type = `0x17` (RC4)
- **การจับ:** ไม่มี rule เดิม (4769 ปกติปนกับการใช้งานทั่วไป) จึงจับด้วย honey SPN rule 100040 (ดูหัวข้อ Deception)
- **การแก้:**
  - สร้าง gMSA `gmsa_sql` ที่ใช้ AES อย่างเดียว (`msDS-SupportedEncryptionTypes = 24`) DC สุ่มรหัส 240 byte และเปลี่ยนเองทุก 30 วัน ไม่มีใครรู้รหัส
  - ย้าย SPN `MSSQLSvc/dc01.lab.local:1433` จาก `svc_sql` ไป `gmsa_sql` แล้วปิด `svc_sql`
- **ก่อน/หลัง:** ก่อน = ได้รหัส `svc_sql` · หลัง = `GetUserSPNs` เห็นแค่บัญชีล่อ `svc_backup_old` และ rule 100040 ดัง ส่วนการขอตั๋วของ SPN เดิมตรง ๆ (`impacket-getST -spn MSSQLSvc/dc01.lab.local:1433`) ยังได้ตั๋ว แต่ 4769 บน DC01 เป็น `gmsa_sql$` + `0x12` (AES256) ล็อกด้วยรหัสสุ่มที่ไม่มีใน wordlist

## Deception: honey SPN

`svc_backup_old` มี SPN `MSSQLSvc/backup01.lab.local:1433` (ไม่มีเครื่อง backup01 จริง) และไม่มีโปรแกรมไหนใช้ คนทำงานปกติจึงไม่มีเหตุให้ขอ ticket ของมัน ใครขอแม้ครั้งเดียวก็ดัง ไม่ต้องเดา threshold แบบ rule ที่นับจำนวนครั้ง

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

ไฟล์เต็มอยู่ที่ [`rules/local_rules.xml`](rules/local_rules.xml)

- alert มี `serviceName`, `targetUserName` (ใครขอ) และ `ipAddress` (เครื่องต้นทาง) ใช้แยกเครื่อง scanner ของเราเองออกจากเครื่องแปลก
- ดังได้ไม่ว่าตั๋วเป็น RC4 หรือ AES (ในรอบทดสอบตั๋วเป็น `0x12` แต่ rule ก็ดัง)
- ดังแล้วแปลว่า "ไม่มีเหตุปกติให้ขอตั๋วนี้" ต้องสืบต่อ ไม่ใช่ตัดสินทันทีว่าโดนเจาะ

![honey SPN positive](evidence/ad/21-matrix-honey-positive.png)

## Posture: PingCastle ก่อน/หลัง

รัน `PingCastle.exe --healthcheck --server lab.local` ด้วย user ธรรมดา (`alice`) บน win11-lab ทั้งสองรอบ

| ตัวชี้วัด | ก่อน | หลัง |
|---|---|---|
| คะแนนรวม (Domain Risk Level) | 85 / 100 | 85 / 100 |
| Stale Objects | 45 (11 rules) | **30 (9 rules)** |
| Privileged Accounts | 40 | 40 |
| Trusts | 0 | 0 |
| Anomalies | 85 | 85 |

- คะแนนรวมคือ **ค่าสูงสุดของ 4 หมวด** หมวดสูงสุดคือ Anomalies (85) ซึ่ง lab ไม่ได้แก้ คะแนนรวมจึงไม่ขยับ
- **ข้อที่หายไป** (Stale Objects, −15 คะแนน):
  - Presence of service accounts without AES support = 1 (−10) ← ย้าย SPN ไป gMSA
  - Number of accounts which do not require Kerberos pre-authentication: 1 (−5) ← เปิด pre-auth
- **ข้อที่ยังค้าง:** LAN Manager ยอม NTLMv1/LM (+15), non-admin เพิ่มเครื่องเข้า domain ได้ 10 เครื่อง (+10), subnet declaration ไม่ครบ (+5) และ Anomalies ทั้งหมวด
- **ข้อที่เพิ่ม:** ไม่มีในหมวด Stale Objects (`svc_backup_old` รองรับ AES จึงไม่ถูกฟ้อง)

## Test matrix

ทดสอบว่ากับดักดังเมื่อควรดัง เงียบเมื่อควรเงียบ และไม่ทำให้ rule เดิมเงียบ (2026-11-28)

| ชนิด | ทำอะไร | ต้องได้ | ผล |
|---|---|---|---|
| positive | `GetUserSPNs` ขอทุก SPN | 100040 ดัง 1 ครั้ง | ✅ level 13, `svc_backup_old`, `c.chan@LAB.LOCAL` |
| negative | `alice` login + เปิด `\\dc01\SYSVOL` | 100040 เงียบ | ✅ No results |
| negative | `getTGT` + `getST cifs/dc01` | 100040 เงียบ | ✅ No results |
| regression | spray ด้วย nxc | rule เดิมของ spraying ยังดัง | ✅ 60122 × 4 |
| regression | `GetNPUsers` | rule เดิมของ AS-REP | - (ไม่มี rule เดิม) |
| regression | `GetUserSPNs` | rule เดิมของ Kerberoast | - (ไม่มี rule เดิม) |

## ข้อจำกัด

- lab เดียว domain เดียว rule ผูกกับชื่อ field ของ Wazuh เวอร์ชันนี้
- lockout ไม่กัน spraying เพราะ spraying ลองบัญชีละครั้ง ไม่มีบัญชีไหนผิดถึงเกณฑ์
- Protected Users ตัดได้แค่ NTLM การเดารหัสผ่าน Kerberos ใช้ PSO กับรหัสยาวกัน
- AS-REP ไม่มี rule จับ แก้ที่ต้นเหตุแทน และต้องรัน query กับ PingCastle ซ้ำเป็นระยะ
- honey จับได้เฉพาะผู้โจมตีที่ขอตั๋วทุก SPN ถ้าเลือกขอเฉพาะบัญชีจริงจะไม่ดัง
- บัญชีล่อไม่เคย login (`LastLogon <never>`) ผู้โจมตีที่ระวังตัวอาจดูแล้วรู้ว่าเป็นกับดัก
- `c.chan` ไม่ได้อยู่ใน Domain Admins จริง ใช้แทนบัญชีสิทธิ์สูง
- PingCastle รันด้วย user ธรรมดา ไม่ได้ใช้โหมด `--privileged`
- gMSA พิสูจน์ด้วยชนิดของตั๋ว (`0x12`) ไม่ได้ลอง crack จริง
- `svc_sql` ถูกปิดแต่ยังไม่ได้ลบ องค์กรจริงควรลบบัญชีเก่าหลังย้ายเสร็จ
- ไม่ได้แคปผลคำสั่งตรวจก่อนแก้ของขั้น 4.01 (`23-harden-before.png`) สถานะก่อนแก้ใช้รูป `02` (บัญชีที่มีช่องโหว่) และ `07` (ผล spray) แทน
- นาฬิกา DC01 ไม่ตรงกับ UTC ตอนเทียบเวลาระหว่าง Kali, DC01 และ Wazuh ต้องแปลงเวลาเสมอ

## หลักฐาน

screenshot อยู่ใน [`evidence/ad/`](evidence/ad/) พร้อม `pingcastle-before.html` และ `pingcastle-after.html`

| ขั้น | รูป |
|---|---|
| สร้าง lab + agent | `02`–`05` |
| ยิง 3 เทคนิค | spraying `06`–`09` · AS-REP `10`, `10a`, `10b`, `11` · Kerberoast `12`, `12a`, `13` |
| วัดก่อน + ดู rule เดิม | `14`–`18` |
| honey SPN + test matrix | `19`, `20`, `20b`, `21`, `21b`, `22` |
| hardening | `24` (gMSA), `25` (pre-auth), `26` (PSO + Protected Users) |
| ยิงซ้ำหลังแก้ | `27`–`30`, `30a` |
| วัดหลัง | `31` |

## ที่ไม่ได้ทำ

DCSync, pass-the-hash + LAPS, BloodHound เชิงลึก, ปิด RC4 ทั้ง domain, หลาย domain, Entra ID
