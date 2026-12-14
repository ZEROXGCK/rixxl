#!/bin/bash
# อัปเดตระบบ rider จาก rider-app.zip บน GitHub (สำรองไฟล์เดิมเป็น .old)
set -euo pipefail
cd "$(mktemp -d)"
curl -fsSLO https://raw.githubusercontent.com/ZEROXGCK/rixxl/main/rider-app.zip
python3 -m zipfile -e rider-app.zip .
grep -q ghinstall server.py || { echo "FAILED: zip บน GitHub ยังเป็นตัวเก่า"; exit 1; }
python3 -c "compile(open('server.py',encoding='utf-8').read(),'server.py','exec')"
F=$( { grep -rl rider7tok /var/www /opt/rider /usr/share/nginx --include=index.html 2>/dev/null || true; } | head -1)
[ -n "$F" ] || { echo "FAILED: หาโฟลเดอร์หน้าเว็บไม่พบ"; exit 1; }
WEB=$(dirname "$F")
for n in index.html manifest.json sw.js icon-192.png icon-512.png; do
  [ -f "$WEB/$n" ] && cp "$WEB/$n" "$WEB/$n.old"
  install -m 644 "$n" "$WEB/$n"
done
cp /opt/rider/server.py /opt/rider/server.py.old
cp server.py /opt/rider/server.py
systemctl restart rider
sleep 2
systemctl is-active --quiet rider && echo "UPDATED $WEB" || { echo "FAILED: rider ไม่ทำงาน"; exit 1; }
