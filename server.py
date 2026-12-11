#!/usr/bin/env python3
"""Project Omega v0.2 Backend: Identity, AI Proxy + Tool Calling, Sandboxed Workspaces,
IT / 3D Blender / Media / Education / Automation / Research tools, Workflow Engine.
Faqat Python standart kutubxonasi. Ishga tushirish: python3 server.py -> http://localhost:8787
"""
import ast, base64, hashlib, hmac, html, ipaddress, json, os, re, secrets, shutil, socket
import sqlite3, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
DB = os.environ.get("OMEGA_DB", str(HERE / "omega.db"))
WS_ROOT = Path(os.environ.get("OMEGA_WS_DIR", str(HERE / "workspaces"))).resolve()
PORT = int(os.environ.get("OMEGA_PORT", "8787"))
HOSTS = [h.strip().lower() for h in os.environ.get("OMEGA_ALLOWED_HOSTS", "").split(",") if h.strip()]
ALLOW_PRIVATE = os.environ.get("OMEGA_ALLOW_PRIVATE") == "1"
ALLOW_EXEC = os.environ.get("OMEGA_ALLOW_EXEC", "1") == "1"  # Prod muhitda Docker ichida ishlating
OPEN_REG = os.environ.get("OMEGA_OPEN_REG", "1") == "1"

if os.environ.get("OMEGA_SECRET"):
    SECRET = os.environ["OMEGA_SECRET"].encode()
else:
    sf = HERE / ".omega_secret"
    if not sf.exists():
        sf.write_text(secrets.token_hex(32))
        try: os.chmod(sf, 0o600)
        except OSError: pass
    SECRET = sf.read_text().strip().encode()

ROLES = {
    "owner": ["*"],
    "admin": ["chat", "tools.run", "workflow.run", "workflow.edit", "http.fetch", "keys.manage", "users.manage", "audit.read"],
    "member": ["chat", "tools.run", "workflow.run", "workflow.edit", "http.fetch", "keys.manage"],
    "viewer": ["read"],
}
PLANS = {"free": {"tokens": 30000, "rpm": 25}, "pro": {"tokens": 500000, "rpm": 120}}
STEPS = {"ai", "http", "set", "note", "emit", "tool"}
LOCK = threading.Lock()

class Err(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg

def q(sql, a=(), one=False, write=False):
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, a)
        if write: c.commit(); return cur.lastrowid
        rows = cur.fetchone() if one else cur.fetchall()
    finally: c.close()
    return (dict(rows) if rows else None) if one else [dict(r) for r in rows]

def init():
    WS_ROOT.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=15)
    c.execute("PRAGMA journal_mode=WAL;")
    c.close()
    for s in [
        "create table if not exists users(id integer primary key,email text unique,salt text,pw text,role text,plan text,created real)",
        "create table if not exists sessions(th text primary key,user_id integer,exp real)",
        "create table if not exists keys(user_id integer,provider text,blob text,primary key(user_id,provider))",
        "create table if not exists usage(id integer primary key,user_id integer,ts real,provider text,model text,tin integer,tout integer,kind text)",
        "create table if not exists audit(id integer primary key,ts real,user_id integer,action text,detail text)",
        "create table if not exists workflows(id integer primary key,user_id integer,name text,trigger text,spec text,enabled integer)",
        "create table if not exists runs(id integer primary key,wf_id integer,user_id integer,ts real,status text,log text)",
        "create table if not exists ctx(user_id integer,ws text,data text,primary key(user_id,ws))",
    ]:
        q(s, write=True)

def audit(uid, action, detail=""):
    q("insert into audit(ts,user_id,action,detail) values(?,?,?,?)", (time.time(), uid, action, str(detail)[:300]), write=True)

# ---------- Shifrlash & Auth ----------
def _ks(nonce, n):
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(SECRET, b"k" + nonce + i.to_bytes(4, "big"), hashlib.sha256).digest(); i += 1
    return out[:n]
def enc(s):
    p = s.encode(); nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(p, _ks(nonce, len(p))))
    return base64.b64encode(nonce + hmac.new(SECRET, b"t" + nonce + ct, hashlib.sha256).digest()[:16] + ct).decode()
def dec(b):
    raw = base64.b64decode(b); nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    if not hmac.compare_digest(tag, hmac.new(SECRET, b"t" + nonce + ct, hashlib.sha256).digest()[:16]):
        raise Err(500, "Kalitni ochib bo‘lmadi")
    return bytes(a ^ b for a, b in zip(ct, _ks(nonce, len(ct)))).decode()

def hpw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
def has(u, p): return "*" in ROLES[u["role"]] or p in ROLES[u["role"]]
def need(u, p):
    if not has(u, p): raise Err(403, "Ruxsat yo‘q: " + p)
def pub(u): return {"id": u["id"], "email": u["email"], "role": u["role"], "plan": u["plan"], "perms": ROLES[u["role"]]}
def new_session(uid):
    t = secrets.token_urlsafe(32)
    q("insert into sessions values(?,?,?)", (hashlib.sha256(t.encode()).hexdigest(), uid, time.time() + 30 * 86400), write=True)
    return t

# ---------- Resource & Rate Limit ----------
RATE, FAILS = {}, {}
def rate(u):
    with LOCK:
        now = time.time(); w = [t for t in RATE.get(u["id"], []) if now - t < 60]
        if len(w) >= PLANS[u["plan"]]["rpm"]: raise Err(429, "Daqiqalik so‘rov limiti oshdi")
        w.append(now); RATE[u["id"]] = w
def month_start():
    d = datetime.now(timezone.utc); return datetime(d.year, d.month, 1, tzinfo=timezone.utc).timestamp()
def used(uid):
    return q("select coalesce(sum(tin+tout),0) n from usage where user_id=? and ts>=?", (uid, month_start()), one=True)["n"]

# ---------- Sandboxed Workspace Fayllari ----------
def ws_dir(uid, ws):
    if not re.match(r"^[a-z0-9_-]{1,24}$", str(ws or "")): raise Err(400, "Workspace nomi noto‘g‘ri")
    d = (WS_ROOT / str(uid) / ws).resolve()
    if WS_ROOT not in d.parents: raise Err(403, "Noto‘g‘ri yo‘l")
    d.mkdir(parents=True, exist_ok=True)
    return d

def safe_path(uid, ws, rel):
    base = ws_dir(uid, ws)
    clean = str(rel or "").strip().lstrip("/\\")
    if not clean or ".." in Path(clean).parts: raise Err(400, "Fayl nomi xavfsiz emas")
    target = (base / clean).resolve()
    if target != base and base not in target.parents: raise Err(403, "Sandbox tashqarisiga chiqish taqiqlangan")
    return base, target

def list_ws_files(uid, ws):
    base = ws_dir(uid, ws); items = []
    for p in sorted(base.rglob("*")):
        if ".git" in p.parts: continue
        if p.is_file():
            items.append({"name": p.relative_to(base).as_posix(), "size": p.stat().st_size, "mtime": int(p.stat().st_mtime)})
    return items[:120]

def ctx_note(uid, ws, text):
    r = q("select data from ctx where user_id=? and ws=?", (uid, ws), one=True)
    d = json.loads(r["data"]) if r else {"msgs": [], "notes": []}
    d.setdefault("notes", []).append(str(text)[:2000])
    q("insert or replace into ctx values(?,?,?)", (uid, ws, json.dumps(d, ensure_ascii=False)), write=True)

# ---------- SSRF-himoyali HTTP & HTML Extractor ----------
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
OPENER = urllib.request.build_opener(NoRedir)

def check_url(url):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname: raise Err(400, "URL noto‘g‘ri")
    h = u.hostname.lower()
    if HOSTS and not any(h == x or h.endswith("." + x) for x in HOSTS): raise Err(403, "Bu host ruxsat etilmagan: " + h)
    if not ALLOW_PRIVATE:
        try: infos = socket.getaddrinfo(h, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        except socket.gaierror: raise Err(400, "Host topilmadi")
        for i in infos:
            if not ipaddress.ip_address(i[4][0].split("%")[0]).is_global: raise Err(403, "Ichki manzillarga so‘rov taqiqlangan")

def safe_fetch(url, method="GET", headers=None, body=None):
    method = (method or "GET").upper()
    if method not in ("GET", "POST"): raise Err(400, "Faqat GET va POST")
    for _ in range(4):
        check_url(url)
        hd = {"user-agent": "OmegaBot/2.0"}
        hd.update({k: str(v) for k, v in (headers or {}).items() if k.lower() != "host"})
        req = urllib.request.Request(url, body.encode() if isinstance(body, str) else None, hd, method=method)
        try:
            with OPENER.open(req, timeout=15) as r:
                return {"status": r.status, "body": r.read(250000).decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                url, method, body = urllib.parse.urljoin(url, e.headers["Location"]), "GET", None; continue
            return {"status": e.code, "body": e.read(25000).decode("utf-8", "replace")}
        except (urllib.error.URLError, TimeoutError) as e: raise Err(502, "So‘rov bajarilmadi: " + str(e))
    raise Err(502, "Juda ko‘p yo‘naltirish")

class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(); self.skip = 0; self.tag = ""; self.title = ""; self.heads = []; self.text = []
    def handle_starttag(self, t, a):
        self.tag = t
        if t in ("script", "style", "noscript"): self.skip += 1
    def handle_endtag(self, t):
        if t in ("script", "style", "noscript") and self.skip: self.skip -= 1
        self.tag = ""
    def handle_data(self, d):
        if self.skip: return
        s = re.sub(r"\s+", " ", d).strip()
        if not s: return
        if self.tag == "title" and not self.title: self.title = s
        elif self.tag in ("h1", "h2", "h3"): self.heads.append(s)
        self.text.append(s)

# ---------- 3D Procedural Mesh + Blender bpy Generator ----------
def _box_mesh(cx, cy, cz, sx, sy, sz, v_off):
    hx, hy, hz = sx / 2, sy / 2, sz / 2
    verts = [
        (cx - hx, cy - hy, cz - hz), (cx + hx, cy - hy, cz - hz),
        (cx + hx, cy + hy, cz - hz), (cx - hx, cy + hy, cz - hz),
        (cx - hx, cy - hy, cz + hz), (cx + hx, cy - hy, cz + hz),
        (cx + hx, cy + hy, cz + hz), (cx - hx, cy + hy, cz + hz),
    ]
    faces = [(1,2,3,4),(5,8,7,6),(1,5,6,2),(2,6,7,3),(3,7,8,4),(4,8,5,1)]
    return verts, [tuple(i + v_off for i in f) for f in faces]

PRESETS_3D = {
    "hero": [
        ("Head",     (0, 1.65, 0), (0.45, 0.45, 0.45)),
        ("Torso",    (0, 1.05, 0), (0.65, 0.72, 0.36)),
        ("Arm_L",    (-0.52, 1.05, 0), (0.24, 0.68, 0.24)),
        ("Arm_R",    (0.52, 1.05, 0), (0.24, 0.68, 0.24)),
        ("Leg_L",    (-0.18, 0.36, 0), (0.25, 0.72, 0.26)),
        ("Leg_R",    (0.18, 0.36, 0), (0.25, 0.72, 0.26)),
    ],
    "sword": [
        ("Blade",    (0, 1.15, 0), (0.14, 1.35, 0.04)),
        ("Tip",      (0, 1.92, 0), (0.08, 0.22, 0.03)),
        ("Guard",    (0, 0.45, 0), (0.58, 0.10, 0.12)),
        ("Handle",   (0, 0.20, 0), (0.09, 0.42, 0.09)),
        ("Pommel",   (0, -0.05, 0), (0.16, 0.14, 0.16)),
    ],
    "tower": [
        ("Base",     (0, 0.20, 0), (1.40, 0.40, 1.40)),
        ("Body",     (0, 1.25, 0), (1.05, 1.70, 1.05)),
        ("Top",      (0, 2.20, 0), (1.25, 0.25, 1.25)),
        ("Merlon1",  (-0.48, 2.45, -0.48), (0.26, 0.28, 0.26)),
        ("Merlon2",  (0.48, 2.45, -0.48), (0.26, 0.28, 0.26)),
        ("Merlon3",  (-0.48, 2.45, 0.48), (0.26, 0.28, 0.26)),
        ("Merlon4",  (0.48, 2.45, 0.48), (0.26, 0.28, 0.26)),
    ],
    "cube": [("Cube", (0, 0.5, 0), (1.0, 1.0, 1.0))],
}

def build_3d_assets(name, preset, color="#f0a93b"):
    parts = PRESETS_3D.get(preset, PRESETS_3D["hero"])
    obj_lines = [f"# Project Omega 3D Asset: {name} ({preset})"]
    v_off = 0
    for pname, (cx, cy, cz), (sx, sy, sz) in parts:
        obj_lines.append(f"o {pname}")
        verts, faces = _box_mesh(cx, cy, cz, sx, sy, sz, v_off)
        for x, y, z in verts: obj_lines.append(f"v {x:.3f} {y:.3f} {z:.3f}")
        for f in faces: obj_lines.append("f " + " ".join(str(i) for i in f))
        v_off += len(verts)
    hx = color.lstrip("#")
    rgb = tuple(int(hx[i:i+2], 16) / 255 for i in (0, 2, 4)) if len(hx) == 6 else (0.94, 0.66, 0.23)
    py_lines = [
        "import bpy, sys",
        "bpy.ops.wm.read_factory_settings(use_empty=True)",
        f"mat = bpy.data.materials.new('{name}_Mat')",
        "mat.use_nodes = True",
        f"mat.node_tree.nodes['Principled BSDF'].inputs['Base Color'].default_value = ({rgb[0]:.3f}, {rgb[1]:.3f}, {rgb[2]:.3f}, 1.0)",
    ]
    for pname, (cx, cy, cz), (sx, sy, sz) in parts:
        # Blender Z-up: (x, z, y)
        py_lines += [
            f"bpy.ops.mesh.primitive_cube_add(size=1.0, location=({cx}, {cz}, {cy}))",
            f"obj = bpy.context.active_object; obj.name = '{pname}'; obj.scale = ({sx}, {sz}, {sy})",
            "obj.data.materials.append(mat)",
        ]
    py_lines += [
        f"out_glb = sys.argv[sys.argv.index('--')+1] if '--' in sys.argv else '{name}.glb'",
        "bpy.ops.export_scene.gltf(filepath=out_glb, export_format='GLB')",
        "print('EXPORTED:', out_glb)",
    ]
    return "\n".join(obj_lines) + "\n", "\n".join(py_lines) + "\n"

# ---------- UNIVERSAL TOOL REGISTRY ----------
TOOLS = {}
def tool(tid, ws_list, desc, schema):
    def deco(fn):
        TOOLS[tid] = {"id": tid, "ws": ws_list, "desc": desc, "schema": schema, "fn": fn}
        return fn
    return deco

# --- Umumiy fayl vositalari (Barcha Workspace'lar) ---
@tool("fs.list", ["*"], "Workspace ichidagi fayllar ro‘yxatini ko‘rsatadi", {})
def _(u, ws, a):
    return {"files": list_ws_files(u["id"], ws)}

@tool("fs.read", ["*"], "Workspace ichidagi faylni o‘qiydi", {"path": "fayl.py"})
def _(u, ws, a):
    _, p = safe_path(u["id"], ws, a.get("path"))
    if not p.is_file(): raise Err(404, "Fayl topilmadi")
    return {"path": a["path"], "content": p.read_text("utf-8", "replace")[:150000]}

@tool("fs.write", ["*"], "Workspace ichiga yangi fayl yozadi yoki yangilaydi", {"path": "main.py", "content": "kod matni"})
def _(u, ws, a):
    _, p = safe_path(u["id"], ws, a.get("path"))
    content = str(a.get("content", ""))
    if len(content) > 250000: raise Err(413, "Fayl juda katta")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, "utf-8")
    return {"saved": a["path"], "bytes": len(content.encode("utf-8"))}

# --- IT WORKSPACE TOOLS ---
@tool("code.run_python", ["it", "edu", "auto"], "Workspace ichidagi Python faylini xavfsiz timeout (8s) bilan ishga tushiradi", {"path": "main.py"})
def _(u, ws, a):
    if not ALLOW_EXEC: raise Err(403, "Kod bajarish o‘chirilgan (OMEGA_ALLOW_EXEC=0)")
    base, p = safe_path(u["id"], ws, a.get("path", "main.py"))
    if not p.is_file(): raise Err(404, "Python fayli topilmadi: " + str(a.get("path")))
    try:
        r = subprocess.run([sys.executable, "-I", str(p)], cwd=str(base), capture_output=True, text=True, timeout=8)
        return {"returncode": r.returncode, "stdout": r.stdout[:10000], "stderr": r.stderr[:6000]}
    except subprocess.TimeoutExpired:
        raise Err(408, "Skript 8 soniyadan oshib ketdi va to‘xtatildi")

@tool("sec.analyze", ["it"], "Python/JS kodida xavfsizlik xatolarini (eval, shell=True, API kalitlar, SQLi) tekshiradi", {"path": "main.py"})
def _(u, ws, a):
    _, p = safe_path(u["id"], ws, a.get("path"))
    if not p.is_file(): raise Err(404, "Fayl topilmadi")
    code = p.read_text("utf-8", "replace"); findings = []
    patterns = [
        (r"\b(eval|exec)\s*\(", "HIGH", "Xavfli eval/exec chaqiruvi — kod inyeksiyasi xavfi"),
        (r"shell\s*=\s*True", "HIGH", "subprocess shell=True — command injection xavfi"),
        (r"(sk-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})", "CRITICAL", "Kod ichida ochiq API kalit qolib ketgan"),
        (r"(SELECT|INSERT|UPDATE|DELETE).{0,40}(\+|%s|f['\"])", "MEDIUM", "Ehtimoliy SQL Injection — parametrli so‘rov (?) ishlating"),
        (r"innerHTML\s*=", "MEDIUM", "innerHTML ishlatilgan — XSS oldini olish uchun escape qiling"),
    ]
    for i, line in enumerate(code.splitlines(), 1):
        for rx, sev, msg in patterns:
            if re.search(rx, line): findings.append({"line": i, "severity": sev, "issue": msg, "code": line.strip()[:120]})
    if p.suffix == ".py":
        try: ast.parse(code)
        except SyntaxError as e: findings.append({"line": e.lineno or 0, "severity": "ERROR", "issue": "Sintaksis xatosi: " + str(e.msg)})
    return {"file": a["path"], "score": max(0, 100 - len(findings) * 18), "findings": findings or [{"line": 0, "severity": "OK", "issue": "Jiddiy xavfsizlik xatosi topilmadi"}]}

@tool("git.status", ["it"], "Workspace ichida lokal Git holatini ko‘rsatadi (init=true bo‘lsa git init qiladi)", {"init": False})
def _(u, ws, a):
    if not ALLOW_EXEC: raise Err(403, "Buyruq bajarish o‘chirilgan")
    if not shutil.which("git"): return {"installed": False, "output": "Kompyuterda git o‘rnatilmagan"}
    base = ws_dir(u["id"], ws)
    if a.get("init") and not (base / ".git").exists():
        subprocess.run(["git", "init"], cwd=str(base), capture_output=True, text=True, timeout=5)
    if not (base / ".git").exists():
        return {"installed": True, "initialized": False, "output": "Git ishga tushirilmagan. init=true bilan boshlang."}
    r = subprocess.run(["git", "status", "-sb"], cwd=str(base), capture_output=True, text=True, timeout=5)
    return {"installed": True, "initialized": True, "output": r.stdout.strip() or r.stderr.strip()}

# --- 3D & GAME WORKSPACE TOOLS ---
@tool("blender.generate_script", ["game"], "Blender bpy skripti va darhol ko‘rish uchun 3D .obj model yaratadi (preset: hero/sword/tower/cube)", {"name": "hero", "preset": "hero", "color": "#f0a93b"})
def _(u, ws, a):
    name = re.sub(r"[^a-zA-Z0-9_-]", "", str(a.get("name") or "hero"))[:32] or "hero"
    preset = str(a.get("preset") or "hero").lower()
    color = str(a.get("color") or "#f0a93b")
    obj_txt, py_txt = build_3d_assets(name, preset, color)
    base = ws_dir(u["id"], ws)
    (base / f"{name}.obj").write_text(obj_txt, "utf-8")
    (base / f"{name}_blender.py").write_text(py_txt, "utf-8")
    ctx_note(u["id"], ws, f"3D model yaratildi: {name}.obj va {name}_blender.py (preset: {preset})")
    return {"obj_file": f"{name}.obj", "blender_script": f"{name}_blender.py", "preset": preset, "blender_installed": bool(shutil.which("blender"))}

@tool("blender.run_headless", ["game"], "O‘rnatilgan Blender orqali bpy skriptni orqa fonda ishlatib .glb eksport qiladi", {"script": "hero_blender.py", "out": "hero.glb"})
def _(u, ws, a):
    if not ALLOW_EXEC: raise Err(403, "Buyruq bajarish o‘chirilgan")
    bl = shutil.which("blender")
    base, sp = safe_path(u["id"], ws, a.get("script", "hero_blender.py"))
    _, outp = safe_path(u["id"], ws, a.get("out", "hero.glb"))
    if not sp.is_file(): raise Err(404, "Blender skripti topilmadi")
    if not bl:
        return {"ran": False, "message": "Blender CLI tizimda topilmadi. Skript saqlandi, qo‘lda ishlatish buyrug‘i: blender --background --python " + sp.name + " -- " + outp.name}
    try:
        r = subprocess.run([bl, "--background", "--python", str(sp), "--", str(outp)], cwd=str(base), capture_output=True, text=True, timeout=30)
        return {"ran": True, "returncode": r.returncode, "exported": outp.name if outp.exists() else None, "stdout": r.stdout[-2000:], "stderr": r.stderr[-1000:]}
    except subprocess.TimeoutExpired:
        raise Err(408, "Blender 30 soniyada yakunlanmadi")

@tool("game.scaffold_scene", ["game", "edu"], "O‘rganish va sinash uchun brauzerda ishlaydigan mini-o‘yin sahnasini yaratadi", {"title": "Omega Arena", "speed": 5, "gravity": 0.6})
def _(u, ws, a):
    title = html.escape(str(a.get("title") or "Omega Arena")[:40])
    spd = float(a.get("speed") or 5)
    grav = float(a.get("gravity") or 0.6)
    fname = re.sub(r"[^a-zA-Z0-9_-]", "", title.lower().replace(" ", "_"))[:24] or "game"
    code = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{margin:0;background:#0c1220;color:#e8e3d6;font-family:sans-serif;text-align:center}}canvas{{background:#141c2e;border:1px solid #26324d;margin-top:8px;max-width:98vw}}</style></head>
<body><h3>{title} — WASD / Strelkalar bilan boshqaring</h3><canvas id="c" width="540" height="300"></canvas><div id="sc">Ball: 0</div>
<script>
// O'RGANISH TOPSHIRIG'I: SPEED va GRAVITY qiymatlarini o'zgartirib sinab ko'ring!
const SPEED = {spd}, GRAVITY = {grav}, JUMP = -11;
const c=document.getElementById('c'),x=c.getContext('2d'),k={{}};
let p={{x:50,y:220,vx:0,vy:0,w:24,h:34}},coin={{x:320,y:190}},score=0;
onkeydown=e=>k[e.key.toLowerCase()]=1; onkeyup=e=>k[e.key.toLowerCase()]=0;
function loop(){{
  p.vx=((k.d||k.arrowright)?SPEED:0)-((k.a||k.arrowleft)?SPEED:0);
  if((k.w||k.arrowup||k[' '])&&p.y>=236) p.vy=JUMP;
  p.vy+=GRAVITY; p.x=Math.max(0,Math.min(c.width-p.w,p.x+p.vx)); p.y+=p.vy;
  if(p.y>236){{p.y=236;p.vy=0}}
  if(Math.hypot(p.x-coin.x,p.y-coin.y)<28){{score++;coin.x=40+Math.random()*460;coin.y=120+Math.random()*130;document.getElementById('sc').textContent='Ball: '+score}}
  x.clearRect(0,0,c.width,c.height);
  x.fillStyle='#26324d'; x.fillRect(0,270,c.width,30);
  x.fillStyle='#f0a93b'; x.fillRect(p.x,p.y,p.w,p.h);
  x.fillStyle='#5fd0a0'; x.beginPath(); x.arc(coin.x,coin.y,10,0,7); x.fill();
  requestAnimationFrame(loop);
}} loop();
</script></body></html>"""
    _, fp = safe_path(u["id"], ws, f"{fname}.html")
    fp.write_text(code, "utf-8")
    return {"file": fp.name, "hint": "Fayllar bo‘limidan ochib jonli o‘ynashingiz va SPEED/GRAVITY ni o‘zgartirib o‘rganishingiz mumkin."}

# --- AI MEDIA WORKSPACE TOOLS ---
@tool("media.svg_gen", ["media"], "Zamonaviy vektor SVG logo, banner yoki poster yaratib saqlaydi", {"name": "logo", "title": "OMEGA", "subtitle": "AI Ecosystem", "accent": "#f0a93b"})
def _(u, ws, a):
    name = re.sub(r"[^a-zA-Z0-9_-]", "", str(a.get("name") or "poster"))[:28] or "poster"
    t = html.escape(str(a.get("title") or "PROJECT OMEGA")[:36])
    sub = html.escape(str(a.get("subtitle") or "Universal AI Studio")[:48])
    acc = re.sub(r"[^#a-zA-Z0-9]", "", str(a.get("accent") or "#f0a93b"))[:12]
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 360">
  <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0c1220"/><stop offset="100%" stop-color="#1b2644"/></linearGradient></defs>
  <rect width="640" height="360" rx="20" fill="url(#g)"/>
  <circle cx="520" cy="90" r="110" fill="{acc}" fill-opacity="0.14"/>
  <circle cx="110" cy="180" r="54" fill="none" stroke="{acc}" stroke-width="5"/>
  <text x="110" y="198" text-anchor="middle" fill="{acc}" font-size="52" font-family="sans-serif" font-weight="700">Ω</text>
  <text x="195" y="172" fill="#e8e3d6" font-size="38" font-family="sans-serif" font-weight="700">{t}</text>
  <text x="195" y="212" fill="#8f98b0" font-size="20" font-family="sans-serif">{sub}</text>
</svg>'''
    _, fp = safe_path(u["id"], ws, f"{name}.svg")
    fp.write_text(svg, "utf-8")
    return {"file": fp.name, "preview": "svg"}

@tool("media.storyboard", ["media"], "Video yoki animatsiya uchun kadrlar bo‘yicha ssenariy jadvali yaratadi", {"title": "Promo", "scenes": ["Kirish kadri", "Muammo ko‘rsatish", "Omega yechimi", "Chaqiriq"]})
def _(u, ws, a):
    title = str(a.get("title") or "Storyboard")
    scenes = a.get("scenes") if isinstance(a.get("scenes"), list) and a.get("scenes") else ["Kirish (0-5s)", "Asosiy namoyish (5-20s)", "Yakun (20-30s)"]
    lines = [f"# Storyboard: {title}\n", "| Kadr | Vaqt | Vizual sahna | Audio / Matn |", "| --- | --- | --- | --- |"]
    for i, sc in enumerate(scenes[:12], 1):
        lines.append(f"| #{i} | {(i-1)*5}-{i*5}s | {sc} | Qisqa izoh va fon musiqasi |")
    fname = re.sub(r"[^a-zA-Z0-9_-]", "", title.lower().replace(" ", "_"))[:24] or "storyboard"
    _, fp = safe_path(u["id"], ws, f"{fname}.md")
    fp.write_text("\n".join(lines) + "\n", "utf-8")
    return {"file": fp.name, "scenes": len(scenes)}

@tool("media.palette", ["media"], "Dizayn uchun uyg‘un ranglar palitrasi (CSS + JSON) yaratadi", {"mood": "cyber"})
def _(u, ws, a):
    mood = str(a.get("mood") or "cyber").lower()
    pals = {
        "cyber": ["#0c1220", "#141c2e", "#7d92ff", "#5fd0a0", "#f0a93b"],
        "warm":  ["#1a120b", "#3c2a21", "#d5cea3", "#e5a93b", "#e05d5d"],
        "clean": ["#f4f6fb", "#ffffff", "#14203a", "#3347d9", "#0e8a5f"],
    }
    cols = pals.get(mood, pals["cyber"])
    css = ":root {\n" + "\n".join(f"  --color-{i+1}: {c};" for i, c in enumerate(cols)) + "\n}\n"
    _, fp = safe_path(u["id"], ws, f"palette_{mood}.css")
    fp.write_text(css, "utf-8")
    return {"file": fp.name, "colors": cols}

# --- EDUCATION WORKSPACE TOOLS ---
@tool("edu.quiz_gen", ["edu"], "Brauzerda bosib yechiladigan interaktiv .quiz.json test yaratadi", {"topic": "Python", "questions": []})
def _(u, ws, a):
    topic = str(a.get("topic") or "Dasturlash")
    qs = a.get("questions") if isinstance(a.get("questions"), list) and a.get("questions") else [
        {"q": f"{topic}: O‘zgaruvchini xavfsiz solishtirish operatori qaysi?", "opts": ["=", "==", ":=", "!"], "ans": 1},
        {"q": f"{topic}: Funksiya natijasini qaytarish kalit so‘zi?", "opts": ["print", "yield_end", "return", "break"], "ans": 2},
        {"q": f"{topic}: Ro‘yxat (list) uzunligini qaysi funksiya beradi?", "opts": ["size()", "count()", "len()", "length()"], "ans": 2},
    ]
    fname = re.sub(r"[^a-zA-Z0-9_-]", "", topic.lower().replace(" ", "_"))[:24] or "quiz"
    _, fp = safe_path(u["id"], ws, f"{fname}.quiz.json")
    fp.write_text(json.dumps({"topic": topic, "questions": qs}, ensure_ascii=False, indent=2), "utf-8")
    return {"file": fp.name, "count": len(qs)}

@tool("edu.challenge", ["edu", "it"], "Avtomatik tekshiruv (unit test) bilan amaliy Python topshirig‘i yaratadi", {"name": "sum_even"})
def _(u, ws, a):
    name = re.sub(r"[^a-zA-Z0-9_]", "", str(a.get("name") or "sum_even"))[:24] or "sum_even"
    base = ws_dir(u["id"], ws)
    (base / f"task_{name}.py").write_text(
        f"# TOPSHIRIQ: ro'yxatdagi faqat juft sonlar yig'indisini qaytaruvchi funksiya yozing\n"
        f"def solve(nums):\n    # Shu yerga kodingizni yozing\n    return 0\n", "utf-8")
    (base / f"test_{name}.py").write_text(
        f"from task_{name} import solve\n"
        f"assert solve([1,2,3,4]) == 6, 'Xato: [1,2,3,4] -> 6 bolishi kerak'\n"
        f"assert solve([10,15,20]) == 30, 'Xato: [10,15,20] -> 30 bolishi kerak'\n"
        f"assert solve([]) == 0, 'Xato: [] -> 0 bolishi kerak'\n"
        f"print('TABRIKLAYMIZ! Barcha testlar muvaffaqiyatli otdi!')\n", "utf-8")
    return {"task_file": f"task_{name}.py", "test_file": f"test_{name}.py"}

# --- AUTOMATION WORKSPACE TOOLS ---
@tool("auto.create_wf", ["auto"], "Yangi avtomatik Workflow yaratib bazaga saqlaydi", {"name": "AutoPlan", "trigger": "manual", "steps": []})
def _(u, ws, a):
    need(u, "workflow.edit")
    steps = a.get("steps") if isinstance(a.get("steps"), list) and a.get("steps") else [
        {"id": "plan", "type": "ai", "provider": "mock", "prompt": "Reja tuz: {{input}}"},
        {"id": "save", "type": "note", "ws": "auto", "text": "{{plan}}"},
    ]
    for s in steps:
        if s.get("type") not in STEPS: raise Err(400, "Noto‘g‘ri step turi: " + str(s.get("type")))
    trig = str(a.get("trigger") or "manual")
    wid = q("insert into workflows(user_id,name,trigger,spec,enabled) values(?,?,?,?,1)",
            (u["id"], str(a.get("name") or "Yangi Workflow")[:80], trig, json.dumps({"steps": steps}, ensure_ascii=False)), write=True)
    audit(u["id"], "workflow.create", f"tool:{wid}")
    return {"workflow_id": wid, "trigger": trig, "steps": len(steps)}

@tool("auto.http_test", ["auto", "it"], "SSRF-himoyali tashqi API GET/POST tekshiruvi", {"url": "https://api.github.com", "method": "GET"})
def _(u, ws, a):
    need(u, "http.fetch")
    r = safe_fetch(str(a.get("url") or ""), a.get("method", "GET"), a.get("headers"), a.get("body"))
    return {"status": r["status"], "preview": r["body"][:1500]}

@tool("auto.emit", ["auto"], "Hodisa (event) yuborib, unga bog‘langan workflow'larni ishga tushiradi", {"event": "custom", "payload": "salom"})
def _(u, ws, a):
    ev = str(a.get("event") or "custom")
    emit(ev, u["id"], {"input": str(a.get("payload") or "")})
    return {"emitted": "event:" + ev}

# --- RESEARCH WORKSPACE TOOLS ---
@tool("research.fetch_extract", ["res2"], "Veb-sahifani yuklab, toza matn va sarlavhalarni Markdown faylga saqlaydi", {"url": "https://example.org", "name": "source"})
def _(u, ws, a):
    need(u, "http.fetch")
    url = str(a.get("url") or "")
    r = safe_fetch(url, "GET")
    p = TextExtractor(); p.feed(r["body"])
    fname = re.sub(r"[^a-zA-Z0-9_-]", "", str(a.get("name") or "extract"))[:28] or "extract"
    md = f"# {p.title or url}\nManba: {url}\nStatus: {r['status']}\n\n## Sarlavhalar\n" + \
         "\n".join(f"- {h}" for h in p.heads[:15]) + "\n\n## Asosiy matn\n" + " ".join(p.text)[:6000]
    _, fp = safe_path(u["id"], ws, f"{fname}.md")
    fp.write_text(md, "utf-8")
    ctx_note(u["id"], ws, f"Manba tahlil qilindi: {p.title or url} ({fp.name})")
    return {"file": fp.name, "title": p.title, "headings": len(p.heads)}

@tool("research.compare_table", ["res2"], "Bir nechta variantlarni mezonlar bo‘yicha Markdown taqqoslash jadvaliga saqlaydi", {"title": "Taqqoslash", "items": ["A", "B"], "criteria": ["Narx", "Tezlik"]})
def _(u, ws, a):
    title = str(a.get("title") or "Taqqoslash")
    items = a.get("items") or ["Variant A", "Variant B"]
    crit = a.get("criteria") or ["Tezlik", "Qulaylik", "Narx"]
    lines = [f"# {title}\n", "| Mezon | " + " | ".join(str(x) for x in items) + " |", "| --- | " + " | ".join("---" for _ in items) + " |"]
    for c in crit: lines.append(f"| {c} | " + " | ".join("Baholash..." for _ in items) + " |")
    fname = re.sub(r"[^a-zA-Z0-9_-]", "", title.lower().replace(" ", "_"))[:24] or "compare"
    _, fp = safe_path(u["id"], ws, f"{fname}.md")
    fp.write_text("\n".join(lines) + "\n", "utf-8")
    return {"file": fp.name}

@tool("research.cite_note", ["res2", "edu"], "Manba havolasi bilan tadqiqot yozuvini kontekstga saqlaydi", {"source": "https://example.org", "note": "Muhim fakt"})
def _(u, ws, a):
    ctx_note(u["id"], ws, f"[{a.get('source', 'manba')}] {a.get('note', '')}")
    return {"saved": True}

def ws_tools_meta(ws):
    return [{"id": t["id"], "desc": t["desc"], "schema": t["schema"]} for t in TOOLS.values() if "*" in t["ws"] or ws in t["ws"]]

def run_tool(u, ws, tid, args):
    need(u, "tools.run")
    t = TOOLS.get(tid)
    if not t: raise Err(404, "Vosita topilmadi: " + str(tid))
    if "*" not in t["ws"] and ws not in t["ws"]: raise Err(403, f"{tid} vositasi '{ws}' bo‘limi uchun emas")
    res = t["fn"](u, ws, args if isinstance(args, dict) else {})
    audit(u["id"], "tool.run", f"{ws}:{tid}")
    return res

# ---------- AI Proxy + Universal Tool Calling ----------
def post_json(url, headers, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: m = json.loads(e.read()).get("error", {}); m = m.get("message") if isinstance(m, dict) else m
        except Exception: m = None
        raise Err(502, "Provayder xatosi: " + str(m or e.code))
    except (urllib.error.URLError, TimeoutError) as e: raise Err(502, "Provayderga ulanib bo‘lmadi: " + str(e))

def extract_tool_calls(text):
    calls, dec_json = [], json.JSONDecoder()
    for m in re.finditer(r"\[\[TOOL:([\w.]+)\|", text):
        try:
            obj, end = dec_json.raw_decode(text, m.end())
            if text[end:end+2] == "]]": calls.append((m.group(1), obj))
        except ValueError: pass
    return calls[:3]

def mock_reply(ws, prompt):
    low = prompt.lower()
    if ws == "game" and any(k in low for k in ("qahramon", "hero", "qilich", "sword", "minora", "tower", "3d", "blender")):
        pr = "sword" if ("qilich" in low or "sword" in low) else ("tower" if ("minora" in low or "tower" in low) else "hero")
        return f"Demo Agent: {pr} uchun 3D model va Blender skriptini yaratyapman.\n[[TOOL:blender.generate_script|{{\"name\":\"{pr}\",\"preset\":\"{pr}\"}}]]"
    if ws == "game" and any(k in low for k in ("o'yin", "oyin", "o‘yin", "sahna", "game")):
        return "Demo Agent: Brauzerda o‘ynaladigan o‘yin sahnasini yaratdim.\n[[TOOL:game.scaffold_scene|{\"title\":\"Omega Quest\",\"speed\":5,\"gravity\":0.6}]]"
    if ws == "it" and any(k in low for k in ("python", "kod", "skript", "hello")):
        return "Demo Agent: `demo.py` yaratib ishga tushiryapman.\n[[TOOL:fs.write|{\"path\":\"demo.py\",\"content\":\"print('Salom, Project Omega IT Workspace!')\\nfor i in range(1,4): print('Bosqich:', i)\"}]]\n[[TOOL:code.run_python|{\"path\":\"demo.py\"}]]"
    if ws == "media" and any(k in low for k in ("svg", "logo", "banner", "poster", "rasm")):
        return "Demo Agent: SVG banner yaratdim.\n[[TOOL:media.svg_gen|{\"name\":\"omega_banner\",\"title\":\"PROJECT OMEGA\",\"subtitle\":\"AI Creative Studio\"}]]"
    if ws == "edu" and any(k in low for k in ("test", "quiz", "savol")):
        return "Demo Agent: Interaktiv test tayyorladim.\n[[TOOL:edu.quiz_gen|{\"topic\":\"Python Asoslari\"}]]"
    if ws == "res2" and any(k in low for k in ("taqqosla", "jadval", "compare")):
        return "Demo Agent: Taqqoslash jadvalini yaratdim.\n[[TOOL:research.compare_table|{\"title\":\"AI_Taqqoslash\",\"items\":[\"Omega\",\"Oddiy Chat\"],\"criteria\":[\"Kontekst\",\"Vositalar\",\"Avtomatizatsiya\"]}]]"
    return "Demo rejim (kalitsiz): Vazifangiz qabul qilindi. O‘ng tarafdagi «Asboblar» bo‘limidan foydalaning yoki Sozlamalarda API kalit kiriting.\nSo‘rovingiz: " + prompt[:200]

def ai(u, provider, model, system, messages, base_url=None, kind="chat", ws=None):
    need(u, "chat"); rate(u)
    lim = PLANS[u["plan"]]["tokens"]
    if used(u["id"]) >= lim: raise Err(429, "Oylik token limiti tugadi (%d)" % lim)
    messages = [{"role": m["role"], "content": str(m["content"])} for m in messages][-20:]
    sys_full = system or ""
    if ws:
        tlist = ws_tools_meta(ws)
        sys_full += "\n\nSenda quyidagi real vositalar bor. Vosita ishlatish kerak bo‘lsa javobingda aynan shu formatda yoz: [[TOOL:vosita_id|{json_argumentlar}]]\nVositalar:\n" + \
                    "\n".join(f"- {t['id']}: {t['desc']} | misol: {json.dumps(t['schema'], ensure_ascii=False)}" for t in tlist)
    if provider == "mock":
        text = mock_reply(ws, messages[-1]["content"]); tin, tout = len(messages[-1]["content"]) // 4, len(text) // 4
    else:
        r = q("select blob from keys where user_id=? and provider=?", (u["id"], provider), one=True)
        key = dec(r["blob"]) if r else os.environ.get("OMEGA_KEY_" + provider.upper(), "")
        if not key: raise Err(400, "%s uchun API kalit yo‘q. Identity bo‘limida kalit qo‘shing." % provider)
        if provider == "anthropic":
            d = post_json("https://api.anthropic.com/v1/messages", {"x-api-key": key, "anthropic-version": "2023-06-01"},
                          {"model": model or "claude-sonnet-4-5", "max_tokens": 1200, "system": sys_full, "messages": messages})
            text = "".join(b.get("text", "") for b in d["content"]); tin, tout = d["usage"]["input_tokens"], d["usage"]["output_tokens"]
        elif provider in ("openai", "groq"):
            base = ("https://api.groq.com/openai/v1" if provider == "groq" else (base_url or "https://api.openai.com/v1")).rstrip("/"); check_url(base)
            d = post_json(base + "/chat/completions", {"authorization": "Bearer " + key},
                          {"model": model or ("llama-3.3-70b-versatile" if provider == "groq" else "gpt-4o-mini"),
                           "messages": [{"role": "system", "content": sys_full}] + messages})
            text = d["choices"][0]["message"]["content"]; tin, tout = d.get("usage", {}).get("prompt_tokens", 0), d.get("usage", {}).get("completion_tokens", 0)
        else: raise Err(400, "Noma’lum provayder")
    q("insert into usage(user_id,ts,provider,model,tin,tout,kind) values(?,?,?,?,?,?,?)",
      (u["id"], time.time(), provider, model or "", tin, tout, kind), write=True)
    tool_results = []
    if ws:
        for tid, targs in extract_tool_calls(text):
            try: tool_results.append({"tool": tid, "ok": True, "result": run_tool(u, ws, tid, targs)})
            except Err as e: tool_results.append({"tool": tid, "ok": False, "error": e.msg})
    return text, tin, tout, tool_results

# ---------- Workflow & Event Engine ----------
def tpl(t, vars):
    def f(m):
        v = vars
        for k in m.group(1).split("."): v = v.get(k, "") if isinstance(v, dict) else ""
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return re.sub(r"\{\{\s*([\w.]+)\s*\}\}", f, str(t))

def run_wf(wf, u, inp, depth=0):
    vars, log, status = {"input": inp}, [], "ok"
    for n, st in enumerate(json.loads(wf["spec"])["steps"][:20]):
        sid, t = st.get("id") or "s%d" % (n + 1), st.get("type")
        try:
            if t == "ai":
                out = ai(u, st.get("provider", "mock"), st.get("model"), tpl(st.get("system", ""), vars),
                         [{"role": "user", "content": tpl(st.get("prompt", "{{input}}"), vars)}], st.get("base_url"), "workflow", st.get("ws"))[0]
            elif t == "http":
                need(u, "http.fetch")
                out = safe_fetch(tpl(st["url"], vars), st.get("method"), st.get("headers"), tpl(st["body"], vars) if st.get("body") else None)["body"]
            elif t == "set": out = tpl(st.get("value", ""), vars)
            elif t == "note": ctx_note(u["id"], st.get("ws", "it"), tpl(st.get("text", ""), vars)); out = "saqlandi"
            elif t == "emit": emit(st.get("event", "custom"), u["id"], {"input": tpl(st.get("value", ""), vars)}, depth); out = "yuborildi"
            elif t == "tool":
                targs = {k: (tpl(v, vars) if isinstance(v, str) else v) for k, v in (st.get("args") or {}).items()}
                out = json.dumps(run_tool(u, st.get("ws", "it"), st["tool"], targs), ensure_ascii=False)
            else: raise Err(400, "Noma’lum qadam turi: %s" % t)
            vars[sid] = out; log.append({"id": sid, "type": t, "ok": True, "out": str(out)[:500]})
        except (Err, KeyError) as e:
            log.append({"id": sid, "type": t, "ok": False, "out": getattr(e, "msg", "Maydon yetishmaydi: %s" % e)}); status = "error"; break
    q("insert into runs(wf_id,user_id,ts,status,log) values(?,?,?,?,?)", (wf["id"], u["id"], time.time(), status, json.dumps(log, ensure_ascii=False)), write=True)
    return {"status": status, "log": log}

def emit(name, uid, payload, depth=0):
    if depth >= 3: return
    for wf in q("select * from workflows where user_id=? and enabled=1 and trigger=?", (uid, "event:" + name)):
        def bg(wf=wf):
            u = q("select * from users where id=?", (uid,), one=True)
            if u: run_wf(wf, u, json.dumps(payload, ensure_ascii=False), depth + 1)
        threading.Thread(target=bg, daemon=True).start()

# ---------- HTTP API ----------
ROUTES = []
def route(method, pattern, auth=True):
    def d(f): ROUTES.append((method, re.compile("^" + pattern + "$"), f, auth)); return f
    return d

@route("GET", "/api/health", False)
def _(u, b, m, qs): return {"ok": True, "version": "0.2", "tools": len(TOOLS), "blender": bool(shutil.which("blender"))}

@route("POST", "/api/register", False)
def _(u, b, m, qs):
    email, pw = str(b.get("email", "")).strip().lower(), str(b.get("password", ""))
    n = q("select count(*) n from users", one=True)["n"]
    if n and not OPEN_REG: raise Err(403, "Ro‘yxatdan o‘tish yopiq")
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(pw) < 8: raise Err(400, "Email noto‘g‘ri yoki parol 8 belgidan qisqa")
    if q("select 1 from users where email=?", (email,), one=True): raise Err(409, "Bu email band")
    salt = secrets.token_hex(16)
    uid = q("insert into users(email,salt,pw,role,plan,created) values(?,?,?,?,?,?)",
            (email, salt, hpw(pw, salt), "owner" if n == 0 else "member", "free", time.time()), write=True)
    audit(uid, "register", email)
    return {"token": new_session(uid), "user": pub(q("select * from users where id=?", (uid,), one=True))}

@route("POST", "/api/login", False)
def _(u, b, m, qs):
    email = str(b.get("email", "")).strip().lower(); now = time.time()
    with LOCK:
        f = [t for t in FAILS.get(email, []) if now - t < 300]
        if len(f) >= 5: raise Err(429, "Juda ko‘p urinish. 5 daqiqadan keyin qayta urining")
    r = q("select * from users where email=?", (email,), one=True)
    if not r or not hmac.compare_digest(hpw(str(b.get("password", "")), r["salt"]), r["pw"]):
        with LOCK: FAILS[email] = f + [now]
        raise Err(401, "Email yoki parol noto‘g‘ri")
    with LOCK: FAILS.pop(email, None)
    audit(r["id"], "login")
    return {"token": new_session(r["id"]), "user": pub(r)}

@route("POST", "/api/logout")
def _(u, b, m, qs): q("delete from sessions where user_id=?", (u["id"],), write=True); audit(u["id"], "logout"); return {"ok": True}
@route("GET", "/api/me")
def _(u, b, m, qs): return pub(u)
@route("GET", "/api/keys")
def _(u, b, m, qs): return {"providers": [r["provider"] for r in q("select provider from keys where user_id=?", (u["id"],))]}

@route("PUT", "/api/keys")
def _(u, b, m, qs):
    need(u, "keys.manage"); p, k = b.get("provider"), str(b.get("key", "")).strip()
    if p not in ("anthropic", "openai", "groq") or len(k) < 8: raise Err(400, "Provayder yoki kalit noto‘g‘ri")
    q("insert or replace into keys values(?,?,?)", (u["id"], p, enc(k)), write=True); audit(u["id"], "key.set", p); return {"ok": True}

@route("DELETE", "/api/keys/(\\w+)")
def _(u, b, m, qs): need(u, "keys.manage"); q("delete from keys where user_id=? and provider=?", (u["id"], m[0]), write=True); audit(u["id"], "key.delete", m[0]); return {"ok": True}

@route("POST", "/api/chat")
def _(u, b, m, qs):
    msgs = b.get("messages") or []
    if not msgs: raise Err(400, "Xabar yo‘q")
    ws = b.get("ws")
    text, tin, tout, tres = ai(u, b.get("provider", "mock"), b.get("model"), b.get("system"), msgs, b.get("base_url"), "chat", ws)
    emit("chat.done", u["id"], {"ws": ws, "reply": text[:500]})
    return {"text": text, "usage": {"in": tin, "out": tout}, "tool_results": tres}

@route("GET", "/api/tools/(\\w+)")
def _(u, b, m, qs): return {"tools": ws_tools_meta(m[0])}

@route("POST", "/api/tools/run")
def _(u, b, m, qs):
    rate(u)
    return {"ok": True, "tool": b.get("tool"), "result": run_tool(u, b.get("ws", "it"), b.get("tool"), b.get("args") or {})}

@route("GET", "/api/files/(\\w+)")
def _(u, b, m, qs): return {"files": list_ws_files(u["id"], m[0])}

@route("GET", "/api/files/(\\w+)/read")
def _(u, b, m, qs):
    path = (qs.get("path") or [""])[0]
    _, p = safe_path(u["id"], m[0], path)
    if not p.is_file(): raise Err(404, "Fayl topilmadi")
    return {"path": path, "content": p.read_text("utf-8", "replace")[:150000]}

@route("PUT", "/api/files/(\\w+)")
def _(u, b, m, qs):
    need(u, "tools.run")
    _, p = safe_path(u["id"], m[0], b.get("path"))
    content = str(b.get("content", ""))
    if len(content) > 250000: raise Err(413, "Fayl juda katta")
    p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content, "utf-8")
    return {"ok": True, "path": b.get("path")}

@route("DELETE", "/api/files/(\\w+)")
def _(u, b, m, qs):
    need(u, "tools.run")
    _, p = safe_path(u["id"], m[0], b.get("path") or (qs.get("path") or [""])[0])
    if p.is_file(): p.unlink()
    return {"ok": True}

@route("GET", "/api/usage")
def _(u, b, m, qs):
    pr = q("select provider,count(*) calls,sum(tin) tin,sum(tout) tout from usage where user_id=? and ts>=? group by provider", (u["id"], month_start()))
    return {"plan": u["plan"], "used": used(u["id"]), "limit": PLANS[u["plan"]]["tokens"], "rpm": PLANS[u["plan"]]["rpm"], "by_provider": pr}

@route("GET", "/api/context/(\\w+)")
def _(u, b, m, qs):
    r = q("select data from ctx where user_id=? and ws=?", (u["id"], m[0]), one=True)
    return json.loads(r["data"]) if r else {"msgs": [], "notes": []}

@route("PUT", "/api/context/(\\w+)")
def _(u, b, m, qs):
    need(u, "chat"); s = json.dumps(b, ensure_ascii=False)
    if len(s) > 250000: raise Err(413, "Kontekst juda katta")
    q("insert or replace into ctx values(?,?,?)", (u["id"], m[0], s), write=True); emit("context.saved", u["id"], {"ws": m[0]}); return {"ok": True}

@route("POST", "/api/tools/http")
def _(u, b, m, qs):
    need(u, "http.fetch"); rate(u); audit(u["id"], "http.fetch", str(b.get("url")))
    return safe_fetch(str(b.get("url", "")), b.get("method"), b.get("headers"), b.get("body"))

@route("GET", "/api/workflows")
def _(u, b, m, qs):
    return {"workflows": [dict(w, spec=json.loads(w["spec"])) for w in q("select * from workflows where user_id=? order by id desc", (u["id"],))]}

@route("POST", "/api/workflows")
def _(u, b, m, qs):
    need(u, "workflow.edit"); spec = b.get("spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("steps"), list) or not 0 < len(spec["steps"]) <= 20:
        raise Err(400, "spec.steps 1–20 ta qadam bo‘lishi kerak")
    for s in spec["steps"]:
        if not isinstance(s, dict) or s.get("type") not in STEPS: raise Err(400, "Qadam turi: " + ", ".join(sorted(STEPS)))
    trig = b.get("trigger", "manual")
    if trig != "manual" and not trig.startswith("event:"): raise Err(400, "Trigger: manual yoki event:<nom>")
    wid = q("insert into workflows(user_id,name,trigger,spec,enabled) values(?,?,?,?,1)",
            (u["id"], str(b.get("name") or "Nomsiz")[:80], trig, json.dumps(spec, ensure_ascii=False)), write=True)
    audit(u["id"], "workflow.create", str(wid)); return {"id": wid}

def own_wf(u, wid):
    w = q("select * from workflows where id=? and user_id=?", (wid, u["id"]), one=True)
    if not w: raise Err(404, "Workflow topilmadi")
    return w

@route("POST", "/api/workflows/(\\d+)/run")
def _(u, b, m, qs): need(u, "workflow.run"); rate(u); return run_wf(own_wf(u, m[0]), u, str(b.get("input", "")))
@route("GET", "/api/workflows/(\\d+)/runs")
def _(u, b, m, qs): own_wf(u, m[0]); return {"runs": [dict(r, log=json.loads(r["log"])) for r in q("select * from runs where wf_id=? order by id desc limit 10", (m[0],))]}
@route("DELETE", "/api/workflows/(\\d+)")
def _(u, b, m, qs):
    need(u, "workflow.edit"); own_wf(u, m[0]); q("delete from workflows where id=?", (m[0],), write=True); q("delete from runs where wf_id=?", (m[0],), write=True); return {"ok": True}

@route("GET", "/api/audit")
def _(u, b, m, qs):
    if qs.get("all") == ["1"] and has(u, "audit.read"):
        return {"audit": q("select a.ts,a.action,a.detail,u.email from audit a left join users u on u.id=a.user_id order by a.id desc limit 50")}
    return {"audit": q("select ts,action,detail from audit where user_id=? order by id desc limit 30", (u["id"],))}

@route("GET", "/api/users")
def _(u, b, m, qs): need(u, "users.manage"); return {"users": [{k: r[k] for k in ("id", "email", "role", "plan")} for r in q("select * from users")]}

@route("PATCH", "/api/users/(\\d+)")
def _(u, b, m, qs):
    need(u, "users.manage"); t = q("select * from users where id=?", (m[0],), one=True)
    if not t: raise Err(404, "Foydalanuvchi topilmadi")
    role, plan = b.get("role", t["role"]), b.get("plan", t["plan"])
    if role not in ROLES or plan not in PLANS: raise Err(400, "Rol yoki reja noto‘g‘ri")
    if (role == "owner" or t["role"] == "owner") and u["role"] != "owner": raise Err(403, "Owner rolini faqat owner o‘zgartiradi")
    if t["role"] == "owner" and role != "owner" and q("select count(*) n from users where role='owner'", one=True)["n"] < 2:
        raise Err(400, "Oxirgi ownerni o‘zgartirib bo‘lmaydi")
    q("update users set role=?,plan=? where id=?", (role, plan, t["id"]), write=True); audit(u["id"], "user.update", f"{t['email']} -> {role}/{plan}"); return {"ok": True}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, data, ctype="application/json"):
        raw = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("content-type", ctype + "; charset=utf-8"); self.send_header("content-length", str(len(raw)))
        self.send_header("access-control-allow-origin", "*"); self.send_header("access-control-allow-headers", "content-type, authorization")
        self.send_header("access-control-allow-methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS"); self.send_header("x-content-type-options", "nosniff"); self.end_headers(); self.wfile.write(raw)
    def do_OPTIONS(self): self.send(204, b"")
    def handle_any(self, method):
        pr = urllib.parse.urlparse(self.path)
        try:
            if method == "GET" and pr.path in ("/", "/index.html"):
                return self.send(200, (HERE / "omega.html").read_bytes(), "text/html")
            for mt, rx, fn, auth in ROUTES:
                m = rx.match(pr.path)
                if mt != method or not m: continue
                n = int(self.headers.get("content-length") or 0)
                if n > 1_000_000: raise Err(413, "So‘rov juda katta")
                try: body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                except ValueError: raise Err(400, "JSON noto‘g‘ri")
                if not isinstance(body, dict): raise Err(400, "JSON obyekt bo‘lishi kerak")
                u = None
                if auth:
                    h = self.headers.get("authorization", "")
                    th = hashlib.sha256(h[7:].encode()).hexdigest() if h.startswith("Bearer ") else ""
                    s = q("select user_id from sessions where th=? and exp>?", (th, time.time()), one=True)
                    u = q("select * from users where id=?", (s["user_id"],), one=True) if s else None
                    if not u: raise Err(401, "Kirish talab qilinadi (Identity bo‘limidan kiring)")
                return self.send(200, fn(u, body, m.groups(), urllib.parse.parse_qs(pr.query)))
            raise Err(404, "Topilmadi")
        except Err as e: self.send(e.code, {"error": e.msg})
        except Exception as e: self.send(500, {"error": "Server xatosi: " + type(e).__name__})
    do_GET = lambda s: s.handle_any("GET")
    do_POST = lambda s: s.handle_any("POST")
    do_PUT = lambda s: s.handle_any("PUT")
    do_PATCH = lambda s: s.handle_any("PATCH")
    do_DELETE = lambda s: s.handle_any("DELETE")

if __name__ == "__main__":
    init(); print(f"Omega v0.2 backend: http://localhost:{PORT} | Tools: {len(TOOLS)} | Workspaces: {WS_ROOT}")
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
