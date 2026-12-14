#!/usr/bin/env python3
# เซิร์ฟเวอร์เก็บข้อมูลรายได้ไรเดอร์ แยกบัญชีผู้ใช้ (ใช้เฉพาะไลบรารีมาตรฐานของ Python)
#
# API
#   POST   /api/register  {first,last,user,pass,email}  -> สมัครสมาชิก (ได้ token กลับมาเลย)
#   POST   /api/login     {user,pass}                   -> เข้าสู่ระบบ (ได้ token)
#   POST   /api/logout                                   -> ออกจากระบบ (ยกเลิก token)
#   GET    /api/version                                  -> เวอร์ชันของ server.py ที่กำลังรัน (ไม่ต้องล็อกอิน ใช้ให้หน้าเว็บตรวจการอัปเดต)
#   GET    /api/me                                       -> ข้อมูลโปรไฟล์
#   GET    /api/data[?since=REV]                         -> ข้อมูลรายได้ (304 ถ้าไม่มีอะไรเปลี่ยน)
#   PUT    /api/data                                     -> บันทึกข้อมูลรายได้ {S,R,F}  (F = บันทึกค่าน้ำมัน ไม่บังคับ)
#   GET    /api/users, DELETE /api/users                 -> เฉพาะแอดมิน
#   GET    /api/admin/all                                -> เฉพาะแอดมิน: ข้อมูลทุกบัญชี (โปรไฟล์ + การตั้งค่า + รายการทั้งหมด)
#   GET    /api/slips[?id=ไฟล์]                          -> รายการสลิปเงิน (หรือรายละเอียดของไฟล์เดียว)
#   PUT    /api/slips {urls:[ลิงก์,...]}                 -> ตั้งโฟลเดอร์ Google Drive ที่บริษัทอัปสลิป (ได้หลายลิงก์ สูงสุด 10 ลิงก์ และอ่านโฟลเดอร์ย่อยข้างในให้ด้วย)
#                                                            (ยังรับ {url:"ลิงก์เดียว"} แบบเดิมได้)
#   POST   /api/slips/sync                               -> สั่งดึงสลิปใหม่ทันที (ปกติดึงเองทุก 10 นาที)
#   ทุกคำขอที่ต้องล็อกอินส่ง  Authorization: Bearer <token>
#
# ตัวแปร: RIDER_ADMIN / RIDER_ADMIN_PASS = บัญชีแอดมิน (ดูรายชื่อ ข้อมูลรายได้ของทุกบัญชี และลบผู้ใช้ได้)
#         RIDER_MAX_USERS = จำนวนบัญชีสูงสุด (ค่าเริ่มต้น 100)
#         RIDER_GAPI_KEY = (ไม่บังคับ) Google API key ถ้าใส่จะใช้ Drive API ทางการ ถ้าไม่ใส่จะอ่านจากหน้าโฟลเดอร์สาธารณะ, RIDER_SLIP_MIN = ตรวจทุกกี่นาที (10)
#         ต้องติดตั้ง poppler-utils (คำสั่ง pdftotext) บนเครื่อง
import json, os, re, hmac, hashlib, secrets, time, shutil, threading, subprocess, tempfile
import urllib.request, urllib.error
import html as htmlmod
from urllib.parse import urlsplit, parse_qs, unquote, urlencode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = os.environ.get('RIDER_DIR', '/opt/rider/users')
LEGACY = os.environ.get('RIDER_DATA', '/opt/rider/data.json')
ADMIN = os.environ.get('RIDER_ADMIN', '').strip()
ADMIN_PASS = os.environ.get('RIDER_ADMIN_PASS', '')
MAX_USERS = int(os.environ.get('RIDER_MAX_USERS', '100'))
PORT = int(os.environ.get('RIDER_PORT', '8998'))
def _self_version():
    """ลายนิ้วมือของไฟล์ server.py ที่รันอยู่ (เปลี่ยนเมื่อมีการอัปเดตโค้ด)"""
    try:
        with open(os.path.abspath(__file__), 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()[:12]
    except Exception:
        return ''


VERSION = _self_version()
TOKEN_TTL = 30 * 86400
MAX_TOKENS = 10

ipf, uf, sg = {}, {}, {}  # ล็อกอินพลาดตาม IP / ตามชื่อ, สมัครใหม่ตาม IP
LOCK = threading.RLock()

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'-]{0,39}$")   # ชื่อ-นามสกุล ภาษาอังกฤษเท่านั้น
USER_RE = re.compile(r"^[A-Za-z0-9_.-]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,200}\.[^@\s]{2,}$")


def recent(d, k, win):
    now = time.time()
    d[k] = [t for t in d.get(k, []) if now - t < win]
    return d[k]


def pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 120000).hex()


def ukey(user):
    return hashlib.sha256(user.lower().encode()).hexdigest()[:40]


def user_path(user):
    return os.path.join(DIR, ukey(user) + '.json')


def path_from_key(k):
    return os.path.join(DIR, k + '.json') if re.fullmatch(r'[0-9a-f]{40}', k or '') else None


def th(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def save(p, obj):
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    if os.path.exists(p):
        shutil.copy(p, p + '.bak')
    with open(p + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(p + '.tmp', p)


def load(p):
    try:
        with open(p, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def all_users():
    return [f for f in (os.listdir(DIR) if os.path.isdir(DIR) else []) if f.endswith('.json')]


def email_taken(email):
    e = email.lower()
    for f in all_users():
        a = load(os.path.join(DIR, f)) or {}
        if a.get('email', '').lower() == e:
            return True
    return False


def is_admin(acc):
    return bool(ADMIN and ADMIN_PASS and acc and acc.get('name', '').lower() == ADMIN.lower())


def profile(acc):
    return {'user': acc.get('name', ''), 'first': acc.get('first_name', ''), 'last': acc.get('last_name', ''),
            'email': acc.get('email', ''), 'created': acc.get('created', 0)}


def new_acc(user, pw):
    acc = {'name': user, 'data': {}, 'created': int(time.time()), 'rev': 0}
    if pw is not None:
        acc['salt'] = secrets.token_hex(16)
        acc['hash'] = pw_hash(pw, acc['salt'])
    if not all_users() and os.path.exists(LEGACY):  # บัญชีแรกรับข้อมูลเดิมไปเลย
        try:
            with open(LEGACY, encoding='utf-8') as f:
                acc['data'] = json.load(f)
            os.replace(LEGACY, LEGACY + '.migrated')
        except Exception:
            pass
    return acc


def issue_token(p, acc):
    """สร้าง token ใหม่ เก็บเฉพาะค่าแฮชไว้ในไฟล์บัญชี"""
    now = time.time()
    toks = {h: e for h, e in (acc.get('tok') or {}).items() if e > now}
    if len(toks) >= MAX_TOKENS:  # เกินจำนวน ตัดอันที่หมดอายุเร็วสุดออก
        for h, _ in sorted(toks.items(), key=lambda x: x[1])[:len(toks) - MAX_TOKENS + 1]:
            del toks[h]
    tok = os.path.basename(p)[:-5] + '.' + secrets.token_urlsafe(32)
    toks[th(tok)] = int(now + TOKEN_TTL)
    acc['tok'] = toks
    acc['login'] = int(now)
    save(p, acc)
    return tok


def err(code, **kw):
    return json.dumps(dict(error=code, **kw), ensure_ascii=False).encode()


# ---------- สลิปเงิน: ดึง PDF จากโฟลเดอร์ Google Drive แล้วอ่านข้อความ ----------
SDIR = os.environ.get('RIDER_SLIPS', DIR.rstrip('/') + '_slips')   # เก็บสลิปแยกจากไฟล์บัญชี
GAPI = os.environ.get('RIDER_GAPI_KEY', '').strip()                 # Google API key (เปิด Drive API)
SLIP_MIN = max(2, int(os.environ.get('RIDER_SLIP_MIN', '10')))      # ตรวจโฟลเดอร์ทุกกี่นาที
SLOCK = threading.RLock()
syncing, last_sync = set(), {}
prog = {}                 # ความคืบหน้าการซิงก์ขณะกำลังทำงาน (อยู่ในหน่วยความจำ)
MAX_FOLDERS = 10          # จำนวนลิงก์โฟลเดอร์สูงสุดต่อบัญชี
MAX_SUBS = 60             # จำนวนโฟลเดอร์ย่อยสูงสุดที่ไล่อ่านต่อ 1 ลิงก์
MAX_DEPTH = 5             # ซ้อนโฟลเดอร์ลึกสุดกี่ชั้น
PER_ROUND = 200           # ดาวน์โหลดไฟล์ใหม่สูงสุดต่อรอบ

THMON = {'มค': 1, 'กพ': 2, 'มีค': 3, 'เมย': 4, 'พค': 5, 'มิย': 6, 'กค': 7, 'สค': 8, 'กย': 9, 'ตค': 10, 'พย': 11, 'ธค': 12,
         'มกราคม': 1, 'กุมภาพันธ์': 2, 'มีนาคม': 3, 'เมษายน': 4, 'พฤษภาคม': 5, 'มิถุนายน': 6, 'กรกฎาคม': 7,
         'สิงหาคม': 8, 'กันยายน': 9, 'ตุลาคม': 10, 'พฤศจิกายน': 11, 'ธันวาคม': 12}
TH_DIGITS = str.maketrans('๐๑๒๓๔๕๖๗๘๙', '0123456789')
NUM_RE = re.compile(r'-?\d[\d,]*(?:\.\d+)?')
FIELDS = (('net', ('สุทธิ', 'ยอดโอน', 'โอนเข้า', 'ยอดจ่าย', 'รับจริง')),
          ('tax', ('ภาษี', 'ณ ที่จ่าย', 'ณที่จ่าย')),
          ('bills', ('จำนวนบิล', 'จำนวนงาน', 'จำนวนออเดอร์', 'บิลรวม', 'รวมบิล')),
          ('gross', ('ยอดรวม', 'รวมรายได้', 'รายได้รวม', 'ยอดเงิน', 'ค่าตอบแทน', 'ก่อนหัก')))


def num(s):
    m = NUM_RE.search(str(s).translate(TH_DIGITS))
    try:
        return float(m.group().replace(',', '')) if m else None
    except ValueError:
        return None


def fix_year(y):
    if y < 100:
        y += 2500
    return y - 543 if y > 2400 else y


def slip_date(name, text):
    """หาวันที่รอบจ่ายจากชื่อไฟล์ (เช่น พ.ย._23_69) ไม่เจอค่อยหาในเนื้อหา"""
    for m in re.finditer(r'([ก-๙.]{2,12})[\s_\-]*(\d{1,2})[\s_\-]+(\d{2,4})', name):
        mo = THMON.get(re.sub(r'[.\s]', '', m.group(1)))
        if mo:
            try:
                y = fix_year(int(m.group(3)))
                d = int(m.group(2))
                time.strptime('%04d-%02d-%02d' % (y, mo, d), '%Y-%m-%d')
                return '%04d-%02d-%02d' % (y, mo, d)
            except ValueError:
                pass
    m = re.search(r'(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})', text.translate(TH_DIGITS))
    if m:
        try:
            y, mo, d = fix_year(int(m.group(3))), int(m.group(2)), int(m.group(1))
            time.strptime('%04d-%02d-%02d' % (y, mo, d), '%Y-%m-%d')
            return '%04d-%02d-%02d' % (y, mo, d)
        except ValueError:
            pass
    return ''


def slip_lines(text):
    out = []
    for raw in text.replace('\f', '\n').split('\n'):
        raw = raw.strip()
        if not raw:
            continue
        cells = [c.strip() for c in re.split(r'\s{2,}|\t', raw) if c.strip()]
        if len(cells) == 1:
            m = re.match(r'^([^:：]{1,40})[:：]\s*(.+)$', cells[0])
            if m and not re.fullmatch(r'\d{1,2}', m.group(1).strip()):
                cells = [m.group(1).strip(), m.group(2).strip()]
        out.append(cells[:12])
        if len(out) >= 400:
            break
    return out


def slip_sum(lines):
    f = {}
    for cells in lines:
        if len(cells) < 2:
            continue
        label, val = cells[0], num(cells[-1])
        if val is None:
            continue
        for key, words in FIELDS:
            if key in f or not any(w in label for w in words):
                continue
            if key == 'tax' and 'ก่อนหัก' in label:   # "ยอดเงินก่อนหักภาษี" คือยอดรวม ไม่ใช่ภาษี
                continue
            if key == 'bills' and val != int(val):
                continue
            f[key] = val
            break
    return f


# ---------- อ่านใบสำคัญจ่ายของบริษัท (แบบฟอร์ม PAYMENT VOUCHER) ----------
PV = 3   # เลขรุ่นของตัวอ่าน เปลี่ยนเมื่อไหร่ สลิปเก่าจะถูกอ่านซ้ำจากข้อความที่เก็บไว้
TH_FIX = (('ครบงวดที', 'ครบงวดที่'), ('ทีจ่าย', 'ที่จ่าย'), ('เริมงาน', 'เริ่มงาน'), ('เสือ', 'เสื้อ'),
          ('นำมัน', 'น้ำมัน'), ('เครือง', 'เครื่อง'), ('เครื่องCOD', 'เครื่อง COD'), ('ผูร้ บั เงิน', 'ผู้รับเงิน'), ('ชือ', 'ชื่อ'))
MONS = '|'.join(sorted((k for k in THMON if len(k) > 4), key=len, reverse=True))


def nrm(s):
    """ทำให้เทียบคำได้แม้ตัวอ่าน PDF ทำวรรณยุกต์หาย/มีช่องว่างเกิน"""
    return re.sub(r'[\s\u0e48-\u0e4b]', '', s.replace('\u0e4d\u0e32', '\u0e33'))


def fix_th(s):
    s = s.replace('\u0e4d\u0e32', '\u0e33')
    s = re.sub(r'(?<=[ก-๙]) (?=[\u0e30-\u0e3a\u0e45\u0e47-\u0e4e])', '', s)   # "กระเป๋ า" -> "กระเป๋า"
    for a, b in TH_FIX:
        s = s.replace(a, b)
    return re.sub(r'\s+', ' ', s).strip()


def numdash(c):
    c = c.strip()
    return 0.0 if c == '-' else num(c)


def iso_th(d, mo, y):
    try:
        y = fix_year(int(y))
        time.strptime('%04d-%02d-%02d' % (y, mo, int(d)), '%Y-%m-%d')
        return '%04d-%02d-%02d' % (y, mo, int(d))
    except ValueError:
        return ''


def parse_voucher(text):
    L = [l.rstrip() for l in text.replace('\f', '\n').split('\n')]
    N = [nrm(l) for l in L]

    def find(word, start=0):
        w = nrm(word)
        for i in range(max(start, 0), len(L)):
            if w in N[i]:
                return i
        return -1

    m = re.search(r'\b([A-Z]{2,8}-\d{4,})\b', text)
    h, t = find('รายการ / Description'), find('รวมค่าขนส่ง')
    n = find('คงเหลือสุทธิ', t)
    if not m or h < 0 or t < 0 or n < 0:
        return None
    cells = lambda i: [c for c in re.split(r'\s{2,}|\t', L[i].strip()) if c]
    v = {'no': m.group(1)}
    dm = re.search(r'(\d{1,2})\s*(' + MONS + r')\s*(\d{4})', text)
    v['date'] = iso_th(dm.group(1), THMON[dm.group(2)], dm.group(3)) if dm else ''
    i = find('รหัสสาขา')
    if i >= 0:
        line = ' '.join(L[i].split())
        pm = re.search(r'จ่ายให\S*\s+(.+?)\s+รหัส', line)
        v['payee'] = re.sub(r'^แก่\s+', '', pm.group(1)) if pm else ''
        bm = re.search(r'สาขา\s*(\d{3,8})', line)
        v['bc'] = bm.group(1) if bm else ''
        tail = line.rsplit('สาขา', 1)[-1].strip()
        v['bn'] = '' if re.fullmatch(r'[\d\s]*', tail) else tail
    j = find('ธนาคาร')
    if j >= 0:
        line = ' '.join(L[j].split())
        am, bk = re.search(r'\b(\d{9,12})\b', line), re.search(r'ธนาคาร\s*(\S+)', line)
        v['acct'] = am.group(1)[-4:] if am else ''   # เก็บเฉพาะ 4 ตัวท้าย
        v['bank'] = bk.group(1) if bk else ''
    # รายได้
    items = []
    for i in range(h + 1, t):
        if not L[i].strip():
            continue
        c, tail = cells(i), []
        while len(c) > 1 and len(tail) < 3 and re.fullmatch(r'-?[\d,]+(?:\.\d+)?|-', c[-1]):
            tail.insert(0, c.pop())   # ดึงตัวเลขท้ายบรรทัดออกมา (เที่ยว / เที่ยวละ / จำนวนเงิน)
        if not tail:
            continue
        label = ' '.join(c)
        it = {'l': fix_th(label), 'a': numdash(tail[-1]), 'q': None, 'r': None}
        if len(tail) == 3:
            it['q'], it['r'] = numdash(tail[0]), numdash(tail[1])
        if not items:
            pm = re.search(r'(\d{1,2})\s*([ก-๙.]*)\s*-\s*(\d{1,2})\s*([ก-๙.]+)\s*(\d{4})', label)
            v['per'] = re.sub(r'\s+', ' ', pm.group(0)).strip() if pm else ''
            v['ps'] = v['pe'] = ''
            if pm:
                m2 = THMON.get(re.sub(r'[.\s]', '', pm.group(4)), 0)
                m1 = THMON.get(re.sub(r'[.\s]', '', pm.group(2)), 0) or m2
                y2 = fix_year(int(pm.group(5)))
                v['pe'] = iso_th(pm.group(3), m2, y2) if m2 else ''
                v['ps'] = iso_th(pm.group(1), m1, y2 - (1 if m1 > m2 else 0)) if m2 else ''
            it['l'] = 'ค่าขนส่ง'
            it['main'] = 1
        items.append(it)
    c = cells(t)
    v['items'] = items
    v['sub'] = numdash(c[-1]) if len(c) >= 2 else None
    # รายการหัก / บวก
    ded, add = [], []
    for i in range(t + 1, n):
        if not L[i].strip():
            continue
        c = cells(i)
        first = nrm(c[0])
        kind = 'add' if first.startswith('บวก') else 'ded' if first.startswith('หัก') else None
        a = numdash(c[-1]) if len(c) >= 2 else None
        if not kind or a is None:
            continue
        row = {'l': fix_th(re.sub(r'^(หัก|บวก)\s*', '', c[0])), 'a': a,
               'd': fix_th(' '.join(c[1:-1])) if len(c) > 2 else ''}
        if row['d'] == '0':
            row['d'] = ''
        (add if kind == 'add' else ded).append(row)
    v['ded'], v['add'] = ded, add
    c = cells(n)
    v['net'] = numdash(c[-1]) if len(c) >= 2 else None
    if v['net'] is None or v['sub'] is None:
        return None
    v['chk'] = abs(v['sub'] - sum(x['a'] for x in ded) + sum(x['a'] for x in add) - v['net']) < 0.015
    # หมายเหตุ + ตารางรายวัน
    d0 = find('รายละเอียดค่าขนส่ง', n)
    for i in range(n + 1, d0 if d0 > 0 else len(L)):
        if len(L[i].strip()) > 20:
            v['note'] = fix_th(L[i])
            break
    days = []
    for i in range(d0 + 1, len(L)) if d0 > 0 else []:
        rm = re.match(r'^\s*(\S.*?)\s{2,}(\d+)\s+(\d[\d,]*\.\d{2})\s+(\d[\d,]*\.\d{2}|-)\s*$', L[i])
        if rm:
            q, a = int(rm.group(2)), numdash(rm.group(4)) or 0.0
            if q > 0 or a > 0:
                dd = re.fullmatch(r'(\d{1,2})/(\d{1,2})/(\d{2,4})', rm.group(1).strip())
                days.append({'d': iso_th(dd.group(1), int(dd.group(2)), dd.group(3)) if dd else '',
                             'l': fix_th(rm.group(1)), 'q': q, 'r': num(rm.group(3)), 'a': a})
            continue
        tm = re.match(r'^\s*(\d+)\s{2,}(\d[\d,]*\.\d{2})\s*$', L[i])
        if tm:
            v['tq'], v['ta'] = int(tm.group(1)), num(tm.group(2))
    v['days'] = days
    mi = items[0] if items else {}
    v['trips'] = v.get('tq') if v.get('tq') is not None else mi.get('q')
    return v


def parse_slip(name, text):
    lines = slip_lines(text)
    v = parse_voucher(text)
    if v:
        tax = sum(x['a'] for x in v['ded'] if 'ภาษี' in x['l'])
        sm = {'net': v['net'], 'gross': v['sub'], 'tax': tax, 'bills': v.get('trips')}
        sm = {k: x for k, x in sm.items() if x is not None}
    else:
        sm = slip_sum(lines)
    out = {'date': (v or {}).get('date') or slip_date(name, text), 'sum': sm, 'lines': lines, 'pv': PV}
    if v:
        out['v'] = v
    return out


def make_slip(meta, text):
    return dict(parse_slip(meta.get('name', ''), text), name=meta.get('name', ''), mt=meta.get('modifiedTime', ''),
                text=text[:20000], added=int(time.time()))


def slip_view(x):
    return x if x.get('pv') == PV else dict(x, **parse_slip(x.get('name', ''), x.get('text', '')))


def slip_path(key):
    return os.path.join(SDIR, key + '.json')


def sload(key):
    return load(slip_path(key)) or {}


def ssave(key, obj):
    os.makedirs(SDIR, mode=0o700, exist_ok=True)
    p = slip_path(key)
    with open(p + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(p + '.tmp', p)


def norm_s(s):
    """แปลงข้อมูลแบบเก่า (folder เดียว) เป็นแบบใหม่ (folders เป็นลิสต์) และระบุว่าสลิปแต่ละใบมาจากลิงก์ไหน"""
    fl = s.get('folders')
    if not isinstance(fl, list):
        fl = [s['folder']] if s.get('folder') else []
    s['folders'] = fl
    s.pop('folder', None)
    for x in (s.get('slips') or {}).values():
        if fl and not x.get('src'):
            x['src'] = fl[0]
    return s


def folder_id(s):
    s = s.strip()
    m = re.search(r'/folders/([A-Za-z0-9_-]{10,})', s) or re.search(r'[?&]id=([A-Za-z0-9_-]{10,})', s)
    if m:
        return m.group(1)
    return s if re.fullmatch(r'[A-Za-z0-9_-]{10,}', s) else None


def gget(url, limit):
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) rider-slips',
                                               'Accept-Language': 'th,en;q=0.8'})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError('too_big')
    return data


def list_entries(fid):
    """อ่านเนื้อหา 1 โฟลเดอร์ -> (รายชื่อ PDF, รายชื่อโฟลเดอร์ย่อย): ใช้ Drive API ถ้ามีคีย์ ไม่มีก็อ่านจากหน้าโฟลเดอร์สาธารณะ"""
    if GAPI:
        files, subs, tok = [], [], None
        for _ in range(5):
            q = {'q': "'%s' in parents and trashed=false and (mimeType='application/pdf' or "
                      "mimeType='application/vnd.google-apps.folder')" % fid,
                 'fields': 'nextPageToken,files(id,name,mimeType,modifiedTime,size)', 'pageSize': '100',
                 'orderBy': 'modifiedTime desc', 'supportsAllDrives': 'true', 'includeItemsFromAllDrives': 'true',
                 'key': GAPI}
            if tok:
                q['pageToken'] = tok
            j = json.loads(gget('https://www.googleapis.com/drive/v3/files?' + urlencode(q), 2_000_000))
            for f in j.get('files', []):
                (subs if f.get('mimeType') == 'application/vnd.google-apps.folder' else files).append(f)
            tok = j.get('nextPageToken')
            if not tok:
                break
        return files, [f['id'] for f in subs]
    page = gget('https://drive.google.com/embeddedfolderview?id=%s' % fid, 3_000_000).decode('utf-8', 'replace')
    files, subs = [], []
    for m in re.finditer(r'id="entry-([A-Za-z0-9_-]{10,})"(.*?)(?=id="entry-|$)', page, re.S):
        blk = m.group(2)
        t = re.search(r'flip-entry-title[^>]*>(.*?)</div>', blk, re.S)
        name = htmlmod.unescape(re.sub(r'<[^>]+>', '', t.group(1))).strip() if t else ''
        if '/folders/' in blk or 'application/vnd.google-apps.folder' in blk:   # รายการนี้เป็นโฟลเดอร์ย่อย
            subs.append(m.group(1))
        elif name.lower().endswith('.pdf'):
            files.append({'id': m.group(1), 'name': name, 'modifiedTime': ''})
    if not files and not subs and 'flip-entry' not in page:
        raise ValueError('no_list')
    return files, subs


def walk(root, key):
    """ไล่อ่านโฟลเดอร์ที่ลิงก์ไว้ รวมโฟลเดอร์ย่อยที่ซ้อนอยู่ข้างใน -> (ไฟล์ทั้งหมด, จำนวนโฟลเดอร์ย่อยที่อ่านได้, มีโฟลเดอร์ย่อยอ่านไม่ได้ไหม)"""
    files, seen, queue, nsub, bad = {}, {root}, [(root, 0)], 0, False
    while queue:
        fid, depth = queue.pop(0)
        try:
            fs, subs = list_entries(fid)
        except Exception:
            if fid == root:
                raise              # ลิงก์หลักอ่านไม่ได้ ให้ฟ้องผู้ใช้
            bad = True             # โฟลเดอร์ย่อยอ่านไม่ได้ ข้ามไปก่อน
            continue
        if fid != root:
            nsub += 1
        for f in fs:
            files.setdefault(f['id'], f)
        for sid in subs:
            if sid not in seen and depth < MAX_DEPTH and len(seen) <= MAX_SUBS:
                seen.add(sid)
                queue.append((sid, depth + 1))
        with SLOCK:
            p = prog.get(key)
            if p is not None:
                p['scanned'] = p.get('scanned', 0) + 1
                p['found'] = p.get('base', 0) + len(files)
    return files, nsub, bad


def download(fid_file):
    if GAPI:
        data = gget('https://www.googleapis.com/drive/v3/files/%s?alt=media&key=%s' % (fid_file, GAPI), 10_000_000)
    else:
        data = gget('https://drive.google.com/uc?export=download&id=%s' % fid_file, 10_000_000)
    if not data.startswith(b'%PDF'):
        raise ValueError('dl_failed')
    return data


def pdf_text(data):
    with tempfile.NamedTemporaryFile(suffix='.pdf') as t:
        t.write(data)
        t.flush()
        r = subprocess.run(['pdftotext', '-layout', '-enc', 'UTF-8', t.name, '-'], capture_output=True, timeout=40)
    if r.returncode != 0:
        raise ValueError('pdftotext_failed')
    return r.stdout.decode('utf-8', 'replace')


def sync_user(key):
    with SLOCK:
        s = norm_s(sload(key))
        folders = list(s['folders'])
        if not folders or key in syncing:
            return
        syncing.add(key)
        prog[key] = {'phase': 'scan', 'scanned': 0, 'found': 0, 'base': 0, 'total': 0, 'have': 0}
    slips, error, fstat = dict(s.get('slips') or {}), '', {}
    total = have = 0
    try:
        # 1) สแกนทุกลิงก์ (รวมโฟลเดอร์ย่อย) เพื่อรู้ว่ามีไฟล์ทั้งหมดกี่ไฟล์
        found = {}
        for root in folders:
            st = fstat[root] = {'files': 0, 'subs': 0, 'err': ''}
            try:
                fs, nsub, bad = walk(root, key)
                st['subs'] = nsub
                if bad:
                    st['err'] = 'sub_failed'
                for fid_file, f in fs.items():
                    if fid_file not in found:
                        found[fid_file] = dict(f, src=root)
                        st['files'] += 1
            except urllib.error.HTTPError as e:
                st['err'] = 'http_%d' % e.code
            except Exception as e:
                st['err'] = (str(e) or 'error')[:40]
            with SLOCK:
                prog[key]['base'] = len(found)
                prog[key]['found'] = len(found)
        total = len(found)
        todo, skipped = [], 0
        for fid_file, f in found.items():
            old = slips.get(fid_file)
            if old and (not f.get('modifiedTime') or old.get('mt') == f.get('modifiedTime')):
                old['src'] = f['src']
                continue
            if int(f.get('size') or 0) > 10_000_000:
                skipped += 1
                continue
            todo.append(f)
        have = total - len(todo) - skipped
        with SLOCK:
            prog[key].update(phase='fetch', total=total, have=have)
        # 2) ดาวน์โหลด + อ่านไฟล์ใหม่ทีละไฟล์ พร้อมอัปเดตเปอร์เซ็นต์
        for f in todo[:PER_ROUND]:
            try:
                data = download(f['id'])
            except ValueError as e:
                if str(e) == 'dl_failed':   # โหลดไฟล์นี้ไม่ได้ ข้ามไปไฟล์ถัดไป แต่แจ้งเตือนไว้
                    error = 'dl_failed'
                    continue
                raise
            try:
                text = pdf_text(data)
            except ValueError:
                text = ''   # เปิดไฟล์ไม่ได้ (ติดรหัส/เสีย) ข้ามไฟล์นี้ไม่ให้ล้มทั้งรอบ
            slips[f['id']] = dict(make_slip(f, text), src=f['src'])
            have += 1
            with SLOCK:
                prog[key]['have'] = have
    except urllib.error.HTTPError as e:
        error = 'http_%d' % e.code
    except FileNotFoundError:
        error = 'no_pdftotext'
    except Exception as e:
        error = (str(e) or 'error')[:80]
    if not error:   # ไม่มีข้อผิดพลาดรวม ก็ยกข้อผิดพลาดของลิงก์แรกที่มีปัญหาขึ้นมาแสดง
        error = next((st['err'] for st in fstat.values() if st['err'] and st['err'] != 'sub_failed'), '')
    with SLOCK:
        syncing.discard(key)
        prog.pop(key, None)
        s2 = norm_s(sload(key))
        if s2['folders'] == folders:   # ถ้าระหว่างซิงก์ผู้ใช้เปลี่ยนลิงก์ ให้ทิ้งผลรอบนี้
            s2.update(slips=slips, synced=int(time.time()), err=error, fstat=fstat, prog={'total': total, 'have': have})
            ssave(key, s2)


def slip_loop():
    time.sleep(20)
    while True:
        try:
            for f in (os.listdir(SDIR) if os.path.isdir(SDIR) else []):
                if f.endswith('.json'):
                    sync_user(f[:-5])
                    time.sleep(2)
        except Exception:
            pass
        time.sleep(SLIP_MIN * 60)


def start_sync(key):
    threading.Thread(target=sync_user, args=(key,), daemon=True).start()


class H(BaseHTTPRequestHandler):
    adm = False
    rev = None

    def send(self, code, body=b'{}'):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if self.adm:
            self.send_header('X-Admin', '1')
        if self.rev is not None:
            self.send_header('X-Rev', str(self.rev))
        if code == 304:
            self.end_headers()
            return
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def ip(self):
        return self.headers.get('X-Real-IP') or self.client_address[0]

    def route(self):
        return urlsplit(self.path).path

    def query(self):
        return parse_qs(urlsplit(self.path).query)

    def read_json(self, limit):
        try:
            n = int(self.headers.get('Content-Length', 0))
        except ValueError:
            n = 0
        if n <= 0:
            return None, 400
        if n > limit:
            return None, 413
        try:
            d = json.loads(self.rfile.read(n))
            return (d, 200) if isinstance(d, dict) else (None, 400)
        except Exception:
            return None, 400

    # ---------- ตรวจโทเคน ----------
    def auth(self):
        h = self.headers.get('Authorization', '')
        tok = h[7:].strip() if h.startswith('Bearer ') else ''
        key, _, sec = tok.partition('.')
        p = path_from_key(key)
        if not p or not sec or len(tok) > 200 or not os.path.exists(p):
            self.send(401, err('auth')); return None
        acc = load(p)
        exp = ((acc or {}).get('tok') or {}).get(th(tok))
        if not exp or exp < time.time():
            self.send(401, err('auth')); return None
        self.adm = is_admin(acc)
        return p, acc

    # ---------- สมัครสมาชิก / เข้าสู่ระบบ ----------
    def do_register(self):
        d, c = self.read_json(10_000)
        if d is None:
            return self.send(c, err('bad_request'))
        ip, now = self.ip(), time.time()
        first, last = str(d.get('first', '')).strip(), str(d.get('last', '')).strip()
        user, pw, email = str(d.get('user', '')).strip(), str(d.get('pass', '')), str(d.get('email', '')).strip()
        f = {}
        if not NAME_RE.fullmatch(first): f['first'] = 'name'
        if not NAME_RE.fullmatch(last): f['last'] = 'name'
        if not USER_RE.fullmatch(user): f['user'] = 'format'
        if len(pw) < 8 or len(pw) > 100: f['pass'] = 'length'
        if len(email) > 120 or not EMAIL_RE.fullmatch(email): f['email'] = 'format'
        if f:
            return self.send(400, err('invalid', fields=f))
        with LOCK:
            if len(recent(sg, ip, 3600)) >= 5:
                return self.send(429, err('too_many'))
            sg[ip].append(now)
            if len(all_users()) >= MAX_USERS:
                return self.send(403, err('full'))
            p = user_path(user)
            if os.path.exists(p) or (ADMIN and user.lower() == ADMIN.lower()):
                return self.send(409, err('user_taken'))
            if email_taken(email):
                return self.send(409, err('email_taken'))
            acc = new_acc(user, pw)
            acc.update(first_name=first, last_name=last, email=email)
            tok = issue_token(p, acc)  # บันทึกไฟล์พร้อมโทเคน
        self.send(201, json.dumps({'token': tok, 'profile': profile(acc), 'admin': False}, ensure_ascii=False).encode())

    def do_login(self):
        d, c = self.read_json(10_000)
        if d is None:
            return self.send(c, err('bad_request'))
        ip, now = self.ip(), time.time()
        user, pw = str(d.get('user', '')).strip(), str(d.get('pass', ''))
        if not user or not pw or len(user) > 40 or len(pw) > 100:
            return self.send(401, err('bad_login'))
        uk = user.lower()
        if len(recent(ipf, ip, 600)) >= 10 or len(recent(uf, uk, 600)) >= 10:
            return self.send(429, err('too_many'))

        def fail():
            ipf[ip].append(now); uf[uk].append(now)
            self.send(401, err('bad_login'))

        p = user_path(user)
        with LOCK:
            if ADMIN and ADMIN_PASS and uk == ADMIN.lower():
                if not hmac.compare_digest(pw.encode(), ADMIN_PASS.encode()):
                    return fail()
                acc = load(p) or new_acc(ADMIN, None)
            else:
                acc = load(p) if os.path.exists(p) else None
                if not acc or 'salt' not in acc:
                    pw_hash(pw, '00' * 16)  # หน่วงเวลาให้เท่ากัน กันเดาชื่อผู้ใช้
                    return fail()
                if not hmac.compare_digest(pw_hash(pw, acc['salt']), acc['hash']):
                    return fail()
            tok = issue_token(p, acc)
        self.adm = is_admin(acc)
        self.send(200, json.dumps({'token': tok, 'profile': profile(acc), 'admin': self.adm}, ensure_ascii=False).encode())

    def do_logout(self):
        r = self.auth()
        if not r:
            return
        with LOCK:
            h = self.headers.get('Authorization', '')[7:].strip()
            (r[1].get('tok') or {}).pop(th(h), None)
            save(r[0], r[1])
        self.send(200)

    # ---------- จัดการบัญชีตัวเอง ----------
    def account(self, act):
        a = self.auth()
        if not a:
            return
        d, c = self.read_json(10_000)
        if d is None:
            return self.send(c, err('bad_request'))
        if self.adm:   # บัญชีแอดมินตั้งค่าผ่านตัวแปรของเซิร์ฟเวอร์
            return self.send(403, err('admin'))
        p, now = a[0], time.time()
        with LOCK:
            acc = load(p)
            if not acc:
                return self.send(401, err('auth'))
            uk = acc.get('name', '').lower()
            if len(recent(uf, uk, 600)) >= 10:
                return self.send(429, err('too_many'))
            pw = str(d.get('pass', ''))
            if len(pw) > 100 or not hmac.compare_digest(pw_hash(pw, acc['salt']), acc['hash']):
                uf[uk].append(now)
                return self.send(403, err('bad_pass'))
            if act == 'password':
                new = str(d.get('new', ''))
                if not 8 <= len(new) <= 100:
                    return self.send(400, err('invalid'))
                acc['salt'] = secrets.token_hex(16)
                acc['hash'] = pw_hash(new, acc['salt'])
                mine = th(self.headers.get('Authorization', '')[7:].strip())
                acc['tok'] = {h: e for h, e in (acc.get('tok') or {}).items() if h == mine}  # อุปกรณ์อื่นต้องล็อกอินใหม่
            elif act == 'profile':
                first, last, email = (str(d.get(k, '')).strip() for k in ('first', 'last', 'email'))
                if not (NAME_RE.fullmatch(first) and NAME_RE.fullmatch(last) and len(email) <= 120 and EMAIL_RE.fullmatch(email)):
                    return self.send(400, err('invalid'))
                if email.lower() != acc.get('email', '').lower() and email_taken(email):
                    return self.send(409, err('email_taken'))
                acc.update(first_name=first, last_name=last, email=email)
            else:
                for q in (p, p + '.bak', slip_path(os.path.basename(p)[:-5])):
                    if os.path.exists(q):
                        os.remove(q)
                return self.send(200)
            save(p, acc)
        self.send(200, json.dumps(profile(acc), ensure_ascii=False).encode())

    # ---------- สลิปเงิน ----------
    def slips_get(self, p):
        key = os.path.basename(p)[:-5]
        with SLOCK:
            s, busy = norm_s(sload(key)), key in syncing
            live = dict(prog.get(key) or {})
        sl = s.get('slips') or {}
        sid = self.query().get('id', [''])[0]
        if sid:
            x = sl.get(sid)
            if not x:
                return self.send(404, err('not_found'))
            return self.send(200, json.dumps(dict(slip_view(x), id=sid), ensure_ascii=False).encode())
        items = []
        for i, x in sl.items():
            x = slip_view(x)
            v = x.get('v') or {}
            items.append({'id': i, 'name': x.get('name', ''), 'date': x.get('date', ''), 'sum': x.get('sum', {}),
                          'per': v.get('per', ''), 'no': v.get('no', ''), 'ps': v.get('ps', ''), 'pe': v.get('pe', ''),
                          'days': [{'d': d.get('d', ''), 'q': d.get('q', 0)} for d in v.get('days', [])], 'added': x.get('added', 0), 'empty': not x.get('text')})
        items.sort(key=lambda x: (x['date'], x['name']), reverse=True)
        fst = s.get('fstat') or {}
        pg = ({'phase': live.get('phase', 'scan'), 'scanned': live.get('scanned', 0), 'found': live.get('found', 0),
               'total': live.get('total', 0), 'have': live.get('have', 0)} if busy else
              {'phase': 'done', 'total': (s.get('prog') or {}).get('total', 0), 'have': (s.get('prog') or {}).get('have', 0)})
        out = {'folders': [dict(id=f, **{k: (fst.get(f) or {}).get(k, 0 if k != 'err' else '') for k in ('files', 'subs', 'err')})
                           for f in s['folders']],
               'synced': s.get('synced', 0), 'err': s.get('err', ''), 'key': bool(GAPI), 'busy': busy,
               'prog': pg, 'slips': items}
        self.send(200, json.dumps(out, ensure_ascii=False).encode())

    def slips_put(self):
        a = self.auth()
        if not a:
            return
        d, c = self.read_json(6000)
        if d is None:
            return self.send(c, err('bad_request'))
        raw = d.get('urls')
        if not isinstance(raw, list):
            raw = [d.get('url', '')]   # รับแบบเดิม (ลิงก์เดียว)
        fids = []
        for i, u in enumerate(raw):
            u = str(u).strip()
            if not u:
                continue
            fid = folder_id(u)
            if not fid:
                return self.send(400, err('bad_folder', index=i))
            if fid not in fids:
                fids.append(fid)
        if len(fids) > MAX_FOLDERS:
            return self.send(400, err('too_many_folders', max=MAX_FOLDERS))
        key = os.path.basename(a[0])[:-5]
        with SLOCK:
            s = norm_s(sload(key))
            if s['folders'] != fids:
                keep = {i: x for i, x in (s.get('slips') or {}).items() if x.get('src') in fids}   # สลิปจากลิงก์ที่ถูกลบออกจะหายไปด้วย
                s = {'folders': fids, 'slips': keep, 'synced': s.get('synced', 0)}
                ssave(key, s)
        if fids:
            start_sync(key)
        self.send(200)

    def slips_sync(self):
        a = self.auth()
        if not a:
            return
        key = os.path.basename(a[0])[:-5]
        if time.time() - last_sync.get(key, 0) < 15:
            return self.send(429, err('too_many'))
        last_sync[key] = time.time()
        start_sync(key)
        self.send(202)

    # ---------- เส้นทางหลัก ----------
    def do_POST(self):
        r = self.route()
        if r == '/api/register': return self.do_register()
        if r == '/api/login': return self.do_login()
        if r == '/api/logout': return self.do_logout()
        if r == '/api/slips/sync': return self.slips_sync()
        if r in ('/api/password', '/api/profile', '/api/delete-account'): return self.account(r[5:])
        self.send(404)

    def do_GET(self):
        r = self.route()
        if r == '/api/version':
            return self.send(200, json.dumps({'server': VERSION}).encode())
        if r not in ('/api/data', '/api/users', '/api/me', '/api/admin/all', '/api/slips'):
            return self.send(404)
        a = self.auth()
        if not a:
            return
        p, acc = a
        if r == '/api/me':
            return self.send(200, json.dumps(profile(acc), ensure_ascii=False).encode())
        if r == '/api/data':
            self.rev = acc.get('rev', 0)
            if self.query().get('since', [''])[0] == str(self.rev):
                return self.send(304)  # ไม่มีอะไรเปลี่ยน ไม่ต้องส่งข้อมูลซ้ำ
            return self.send(200, json.dumps(acc['data'], ensure_ascii=False).encode())
        if r == '/api/slips':
            return self.slips_get(p)
        if not self.adm:
            return self.send(403, err('forbidden'))
        if r == '/api/admin/all':
            now, out = time.time(), []
            for f in sorted(all_users()):
                u = load(os.path.join(DIR, f)) or {}
                d = u.get('data') or {}
                out.append({'name': u.get('name', '?'), 'first': u.get('first_name', ''), 'last': u.get('last_name', ''),
                            'email': u.get('email', ''), 'created': u.get('created', 0), 'last_seen': u.get('last', 0),
                            'login': u.get('login', 0), 'rev': u.get('rev', 0),
                            'sessions': sum(1 for e in (u.get('tok') or {}).values() if e > now),
                            'me': u.get('name', '').lower() == ADMIN.lower(),
                            'S': d.get('S') if isinstance(d.get('S'), dict) else {},
                            'R': d.get('R') if isinstance(d.get('R'), list) else []})
            out.sort(key=lambda x: x['created'])
            return self.send(200, json.dumps(out, ensure_ascii=False).encode())
        out = []
        for f in sorted(all_users()):
            u = load(os.path.join(DIR, f)) or {}
            out.append({'name': u.get('name', '?'), 'first': u.get('first_name', ''), 'last': u.get('last_name', ''),
                        'email': u.get('email', ''), 'created': u.get('created', 0), 'last_seen': u.get('last', 0),
                        'n': len((u.get('data') or {}).get('R', [])),
                        'me': u.get('name', '').lower() == ADMIN.lower()})
        out.sort(key=lambda u: u['created'])
        self.send(200, json.dumps(out, ensure_ascii=False).encode())

    def do_PUT(self):
        if self.route() == '/api/slips':
            return self.slips_put()
        if self.route() != '/api/data':
            return self.send(404)
        a = self.auth()
        if not a:
            return
        obj, c = self.read_json(5_000_000)
        if obj is None:
            return self.send(c, err('bad_request'))
        if not isinstance(obj.get('R'), list) or len(obj['R']) > 50000 or not isinstance(obj.get('S', {}), dict):
            return self.send(400, err('bad_request'))
        if 'F' in obj and (not isinstance(obj['F'], list) or len(obj['F']) > 50000):
            return self.send(400, err('bad_request'))
        with LOCK:
            p = a[0]
            acc = load(p)  # โหลดซ้ำกันชนกับคำขออื่น
            if not acc:  # บัญชีถูกลบไปแล้ว ห้ามสร้างกลับมา
                return self.send(401, err('auth'))
            old_f = (acc.get('data') or {}).get('F')
            if 'F' not in obj and isinstance(old_f, list):  # หน้าเว็บเวอร์ชันเก่าที่ไม่รู้จัก F ต้องไม่ลบบันทึกค่าน้ำมัน
                obj['F'] = old_f
            acc['data'] = obj
            acc['last'] = int(time.time())
            acc['rev'] = int(acc.get('rev', 0)) + 1
            save(p, acc)
        self.rev = acc['rev']
        self.send(200, json.dumps({'rev': acc['rev']}).encode())

    def do_DELETE(self):
        if self.route() != '/api/users':
            return self.send(404)
        a = self.auth()
        if not a:
            return
        if not self.adm:
            return self.send(403, err('forbidden'))
        target = unquote(self.headers.get('X-Target', '')).strip()
        if not target or target.lower() == ADMIN.lower():
            return self.send(400, err('bad_request'))
        p = user_path(target)
        if not os.path.exists(p):
            return self.send(404, err('not_found'))
        with LOCK:
            for q in (p, p + '.bak', slip_path(ukey(target))):
                if os.path.exists(q):
                    os.remove(q)
        self.send(200)

    def log_message(self, *a):
        pass


if __name__ == '__main__':
    os.umask(0o077)
    threading.Thread(target=slip_loop, daemon=True).start()
    ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
