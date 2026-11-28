# ตารางก่อน/หลัง hardening (ขั้น 4.06, 2026-11-28)

## 3 เทคนิค

| เทคนิค | ก่อน | แก้ด้วย | หลัง | หลักฐาน (ก่อน → หลัง) |
|---|---|---|---|---|
| Password spraying | ✅ ได้ `c.chan` | PSO-Tier0 (≥ 15 ตัว) + reset รหัส + Protected Users | ❌ spray ไม่มี `[+]` · รหัสเดิมตาย (PasswordLastSet ใหม่) · รหัสถูกก็เข้า NTLM ไม่ได้ (`STATUS_ACCOUNT_RESTRICTION`) | `07` → `26`, `27` |
| AS-REP roasting | ✅ ได้ hash + crack `asrep.user` | เปิด pre-auth + query ทั้ง domain + reset รหัสที่หลุด | ❌ ไม่ได้ hash · `Summer2026!` ใช้ไม่ได้ (`STATUS_LOGON_FAILURE`) | `02`, `10` → `25`, `28` |
| Kerberoasting | ✅ ได้ hash + crack `svc_sql` (RC4 `0x17`) | gMSA (AES) + ปิด `svc_sql` | ❌ เหลือแค่บัญชีล่อ `svc_backup_old` + 100040 ดัง · ขอตรงได้แต่เป็น AES `0x12` | `02`, `12` → `24`, `29`, `30` |

หมายเหตุ: ไม่ได้แคป `23-harden-before.png` ตอน 4.01 (ลืม) รูปก่อนแก้ใช้ `02` และ `07` แทน ค่า `Get-ADUserResultantPasswordPolicy c.chan` ก่อนแก้ไม่ได้บันทึก (ใช้นโยบายกลางของ domain) หลังแก้ยืนยันด้วยรูป `26`

## PingCastle (รายงาน `pingcastle-before.html` → `pingcastle-after.html`)

| ตัวชี้วัด | ก่อน | หลัง |
|---|---|---|
| คะแนนรวม (Domain Risk Level) | 85 / 100 | 85 / 100 |
| Stale Objects | 45 (11 rules) | **30 (9 rules)** |
| Privileged Accounts | 40 (4 rules) | 40 (4 rules) |
| Trusts | 0 (0 rules) | 0 (0 rules) |
| Anomalies | 85 (17 rules) | 85 (17 rules) |

คะแนนรวมคือค่าสูงสุดของ 4 หมวด (Anomalies 85) ซึ่ง lab ไม่ได้แก้ จึงไม่ขยับ หลักฐานหลักคือรายชื่อข้อที่หายไปในหมวด Stale Objects

### ข้อที่หายไป (Stale Objects, รวม −15 คะแนน = 45 → 30)

| ข้อที่หาย | คะแนน | ตรงกับขั้น |
|---|---|---|
| Presence of service accounts without AES support = 1 | −10 | 4.02 (ย้าย SPN ไป gMSA ที่ใช้ AES + ปิด `svc_sql`) |
| Number of accounts which do not require Kerberos pre-authentication: 1 | −5 | 4.03 (เปิด pre-auth ของ `asrep.user`) |

### ข้อที่ยังเหลือ (lab นี้ไม่ได้แก้)

- The LAN Manager Authentication Level allows the use of NTLMv1 or LM (+15)
- Non-admin users can add up to 10 computer(s) to a domain (+10)
- The subnet declaration is incomplete (+5)
- Informative rules 6 ข้อ (Kerberos Armoring, script extensions, Defender ASR, scripts engine, GPO Terminal Services)

### ข้อที่เพิ่มมา

- หมวด Stale Objects: ไม่มี (`svc_backup_old` ไม่ถูกฟ้อง เพราะรองรับ AES)
- หมวดอื่น: จำนวน rule เท่าเดิม (ยังไม่ได้เทียบรายชื่อข้อ)

## หลักฐาน

`evidence/ad/` รูป `26`–`30`, `31-pingcastle-after.png`, `14-pingcastle-before.png`, `pingcastle-before.html`, `pingcastle-after.html`
