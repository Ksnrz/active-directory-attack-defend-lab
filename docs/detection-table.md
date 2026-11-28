# ตารางสรุป "จับได้ไหม" (ขั้น 3.06, ก่อน hardening)

Wazuh เดิมเห็นอะไรจาก 3 เทคนิค และช่องไหนต้องพึ่งกับดัก (honey SPN `svc_backup_old`, rule 100040) หรือการแก้ AD ในขั้น 4

| เทคนิค | ATT&CK | Event ID บน DC | rule เดิม (id / level) | honey 100040 | ผล test matrix |
|---|---|---|---|---|---|
| Password spraying | T1110.003 | 4625 + 4776 | 60122 / 5 (Logon Failure) | - | regression ✅ |
| AS-REP roasting | T1558.004 | 4768 PreAuth=0 | ไม่มี | - | - |
| Kerberoasting | T1558.003 | 4769 | ไม่มี | ดัง ✅ | positive ✅ · negative 2 แบบ ✅ |

- **AS-REP:** ไม่มีการจับ แก้ที่ต้นเหตุในขั้น 4.03 (เปิด pre-auth ทั้ง domain + reset รหัสที่หลุด)
- **Kerberoast:** rule เดิมไม่มี ตั๋ว 4769 ปกติอยู่ใน level 3 ปนกับ logon ทั่วไป จึงต้องพึ่ง honey ส่วนตัวบัญชีจริง (`svc_sql`) แก้ในขั้น 4.02 ด้วย gMSA + AES
- **Spraying:** rule เดิมเห็นแค่ logon failure level 5 ไม่บอกว่าเป็นการไล่รหัสข้ามบัญชี แก้ด้วย PSO + Protected Users ในขั้น 4.04

## Test matrix (ขั้น 3.05, 2026-11-28)

เวลาด้านล่างเป็นเวลาไทยตามที่ Wazuh แสดง · รอบ positive ราว 17:15 · รอบ negative ถัดมาหลังรออย่างน้อย 2 นาที (ช่วงค้น 17:18 ถึง 17:23)

| ชนิด | ทำอะไร | ต้องได้ | ผลจริง | ผล |
|---|---|---|---|---|
| positive | `GetUserSPNs` ขอทุก SPN | 100040 ดัง 1 ครั้ง | 17:15:50 level 13, `serviceName` = `svc_backup_old`, `targetUserName` = `c.chan@LAB.LOCAL`, `ticketEncryptionType` = `0x12` | ✅ |
| negative | alice login + เปิด `\\dc01\SYSVOL` | 100040 เงียบ | No results (17:18 ถึง 17:23) | ✅ |
| negative | `getTGT` + `getST cifs/dc01` (DC01$) | 100040 เงียบ | No results (ช่วงเดียวกัน) | ✅ |
| regression | spray ด้วย nxc | rule เดิมของ spraying ดังเหมือน 3.02 | 60122 level 5 × 4 ที่ 17:15:29 | ✅ |
| regression | `GetNPUsers` | rule เดิมของ AS-REP | ไม่มี rule เดิม | - |
| regression | `GetUserSPNs` | rule เดิมของ Kerberoast | ไม่มี rule เดิม | - |

## ข้อควรรู้

- honey จับได้เฉพาะผู้โจมตีที่ขอตั๋วทุก SPN (เช่น `GetUserSPNs -request`) ถ้าเลือกขอเฉพาะ `svc_sql` จะไม่ดัง
- 100040 บอกแค่ "ไม่มีเหตุปกติให้ขอตั๋วนี้" alert มี `ipAddress` ต้นทาง (`::ffff:192.168.95.129` = Kali) ใช้แยกเครื่อง scanner ของเราออกจากเครื่องแปลก
- honey ดังได้ไม่ว่าตั๋วเป็น RC4 หรือ AES (ตั๋วที่ได้เป็น `0x12`)

## หลักฐาน

`evidence/ad/` รูป `15`–`17` (ดู rule เดิมของ Wazuh), `18` (field ของ 4769), `19`–`20b` (บัญชีล่อ + rule 100040), `21`, `21b`, `22` (test matrix)
