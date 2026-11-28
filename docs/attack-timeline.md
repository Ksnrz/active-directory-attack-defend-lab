# Attack timeline (ก่อน hardening)

ตารางเวลายิง 3 เทคนิคจาก Kali ไปที่ DC01 (`lab.local`) ก่อนแก้ช่องโหว่ ใช้เป็นฐานเทียบกับตาราง "หลัง hardening"

| เทคนิค | ATT&CK | วันที่ | เวลาเริ่ม–จบ (UTC) | Event ID บน DC | บัญชีที่หลุด | ยิงสำเร็จ |
|---|---|---|---|---|---|---|
| Password spraying | T1110.003 | 2026-11-20 | 17:10:34–17:10:52 | 4625 + 4776 (NTLM) | c.chan | ✅ |
| AS-REP roasting | T1558.004 | 2026-11-27 | 07:42:10–07:42:43 | 4768 (PreAuth = 0) | asrep.user | ✅ |
| Kerberoasting | T1558.003 | 2026-11-27 | 08:54:43–08:55:03 | 4769 (RC4 `0x17`) | svc_sql | ✅ |

## ที่มาของเวลา

- **Spraying:** รูป `evidence/ad/07-spray-nxc.png` ใช้ `date` ธรรมดา ได้ 12:10:34–12:10:52 PM EST แปลงเป็น UTC โดยบวก 5 ชม.
- **AS-REP:** รูป `10a-asrep-hash.png` ใช้ `date -u` ตรงกับ 4768 บน DC01 เวลา 11:42:23 PM (รูป `11-asrep-4768.png`)
- **Kerberoast:** รูป `12a-kerberoast-hash.png` ใช้ `date -u` ตรงกับ 4769 บน DC01 เวลา 12:54:52 AM (รูป `13-kerberoast-4769.png`)
- **นาฬิกา DC01 ช้ากว่า UTC 8 ชม.** ก่อนค้น Event Viewer หรือ Wazuh ให้บวก 8 ชม. จากเวลาในตารางนี้
- Spraying ทำคนละวันกับอีกสองเทคนิค ตอนค้น Wazuh ต้องตั้งช่วงเวลาแยกกัน

## หลักฐาน

`evidence/ad/` รูป `06`–`13` (spraying = 06–09, AS-REP = 10, 10a, 10b, 11, Kerberoast = 12, 12a, 13)

## ยังไม่ได้ทำ

- ค้น alert ใน Wazuh ตามช่วงเวลาข้างบน (ขั้น "จับด้วย Wazuh")
- ตาราง "หลัง hardening"
