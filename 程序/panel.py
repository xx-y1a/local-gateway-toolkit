# -*- coding: utf-8 -*-
"""Antigravity Account Manager - local web UI (light instrument-panel theme).

Run:  python 程序\panel.py
  - list saved accounts, highlight the active one
  - query quota PER ACCOUNT independently (using each account's own token)
  - save current login as a reusable profile
  - switch account (write credential blob + restart Antigravity)
"""
import os, sys, json, hmac, secrets, webbrowser, threading, subprocess, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import credentials
import quota_snapshot
import quota

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA_DIR = os.path.join(ROOT, "数据")
try:
    os.makedirs(DATA_DIR, exist_ok=True)
except OSError:
    pass
PORT = int(os.environ.get("AGM_PORT") or 7899)
TOKEN_FILE = os.path.join(DATA_DIR, "manager.token")


def _load_token():
    """Shared secret for the local panel API.

    The API can switch accounts and read quota, so "anything that happens to
    run on this machine" must not be able to call it. The token is generated
    once, kept in manager.token, and handed to the browser through the URL
    query string (?t=...) when the panel opens.
    """
    token = (os.environ.get("AGM_TOKEN") or "").strip()
    if token:
        return token
    try:
        with open(TOKEN_FILE, encoding="utf-8") as fh:
            token = fh.read().strip()
        if len(token) >= 16:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(24)
    try:
        with open(TOKEN_FILE, "w", encoding="utf-8") as fh:
            fh.write(token)
    except OSError:
        pass
    return token


TOKEN = _load_token()
def find_app_exe():
    """Locate Antigravity.exe across users / install locations."""
    import glob
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe"),
        os.path.expandvars(r"%ProgramFiles%\antigravity\Antigravity.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\antigravity\Antigravity.exe"),
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    for base in [os.path.expandvars("%LOCALAPPDATA%"),
                 os.path.expandvars("%ProgramFiles%")]:
        hits = glob.glob(os.path.join(base, "**", "Antigravity.exe"), recursive=True)
        if hits:
            return hits[0]
    return None
APP_EXE = find_app_exe()


def active_info():
    import base64
    blob, persist = credentials.read_active()
    if not blob:
        return None
    info = credentials.parse_blob(blob)
    rt = info.get("refresh_token", "")
    # Blob often lacks an email field. Resolve it by matching refresh_token
    # against saved profiles (email lives in the profile's outer JSON).
    if not info.get("email") and rt:
        for a in credentials.list_saved():
            try:
                d = json.load(open(a["path"], encoding="utf-8"))
                pi = credentials.parse_blob(base64.b64decode(d["blob_b64"]))
                if pi.get("refresh_token") == rt:
                    info["email"] = a["email"]
                    break
            except Exception:
                pass
    info.pop("access_token", None)
    info.pop("refresh_token", None)
    return info


def _gateway_port():
    """Port the gateway is actually on (it may have moved off 8899)."""
    try:
        with open(os.path.join(DATA_DIR, "state.json"), encoding="utf-8") as fh:
            return int(json.load(fh).get("mitm_port") or 8899)
    except Exception:
        return 8899


def restart_antigravity():
    port = _gateway_port()
    for img in ("Antigravity.exe", "language_server.exe"):
        subprocess.run(["taskkill", "/F", "/IM", img],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                             text=True, timeout=8).stdout
        for ln in out.splitlines():
            if (":%d" % port) in ln and "LISTENING" in ln:
                subprocess.run(["taskkill", "/F", "/PID", ln.split()[-1]],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    time.sleep(1)
    genv = os.environ.copy()
    genv["AGP_MITM_PORT"] = str(port)
    genv["AGP_STATE"] = os.path.join(DATA_DIR, "state.json")
    subprocess.Popen([sys.executable, os.path.join(HERE, "gateway.py")],
                     cwd=HERE, env=genv, creationflags=0x08000000)
    time.sleep(1)
    if not APP_EXE:
        raise RuntimeError("Antigravity.exe 未找到")
    env = os.environ.copy()
    proxy = "http://127.0.0.1:%d" % port
    for k in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"):
        env[k] = proxy
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1,*.local,10.0.0.0/8,192.168.0.0/16,172.16.0.0/12"
    env.pop("ELECTRON_RUN_AS_NODE", None)
    subprocess.Popen([APP_EXE, "--proxy-server=" + proxy], env=env,
                     creationflags=0x00000008)
    return True


def format_quota(data):
    """Normalize quota (either raw API dict or already-normalized dict)."""
    if not data or (isinstance(data, dict) and data.get("ok") is False):
        return {"ok": False, "error": (data or {}).get("error", "暂无额度数据") if isinstance(data, dict) else "暂无额度数据"}
    # already normalized from quota_snapshot.parse()
    if isinstance(data, dict) and "groups" in data and isinstance(data["groups"], list):
        g0 = data["groups"][0] if data["groups"] else {}
        if g0 and "buckets" in g0 and "pct" in (g0["buckets"][0] if g0["buckets"] else {}):
            return data  # already display-ready
    groups = []
    for g in data.get("groups", []):
        buckets = []
        for b in g.get("buckets", []):
            frac = b.get("remainingFraction")
            try:
                pct = round(float(frac) * 100, 1) if frac is not None else None
            except Exception:
                pct = None
            buckets.append({
                "id": b.get("bucketId", ""), "name": b.get("displayName", ""),
                "window": b.get("window", ""), "pct": pct,
                "reset": b.get("resetTime", ""), "desc": b.get("description", ""),
            })
        groups.append({"name": g.get("displayName", ""), "buckets": buckets})
    return {"ok": True, "groups": groups}


def quota_for_account(file_name):
    """Query each account's quota independently via its own refresh token."""
    accounts = credentials.list_saved()
    target = next((a for a in accounts if a["file"] == file_name), None)
    if file_name in ("", "__active__"):
        # active account: find its profile file, fall back to direct refresh
        active = active_info()
        target = next((a for a in accounts if active and a.get("email") == active.get("email")), None)
        if not target:
            try:
                return format_quota(quota.query_active()), True
            except Exception as e:
                return {"ok": False, "error": str(e)[:200]}, True
    if not target:
        return {"ok": False, "error": "账号配置不存在"}, False
    try:
        raw = quota.query_saved(target["file"])
        return format_quota(raw), True
    except Exception as e:
        # fall back to the last saved snapshot
        try:
            snap = credentials.get_quota_snapshot(target["file"])
            if snap:
                r = format_quota(snap)
                r["error"] = "实时查询失败，显示快照: " + str(e)[:80]
                return r, False
        except Exception:
            pass
        return {"ok": False, "error": str(e)[:200]}, False

class Handler(BaseHTTPRequestHandler):
    def _authorised(self):
        """Every /api/* call must carry the shared token."""
        supplied = self.headers.get("X-Auth") or ""
        return bool(supplied) and hmac.compare_digest(supplied, TOKEN)

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path in ("/", "/index.html"):
            self._send(200, HTML, "text/html; charset=utf-8")
            return
        if not self._authorised():
            self._send(403, {"ok": False, "error": "forbidden: missing or bad token"})
            return
        if path == "/api/state":
            self._send(200, {
                "active": active_info(),
                "accounts": credentials.list_saved(),
            })
        elif path == "/api/quota":
            qs = parse_qs(u.query)
            acct = qs.get("account", [""])[0]
            try:
                result, is_fresh = quota_for_account(acct)
                result["fresh"] = is_fresh
                self._send(200, result)
            except Exception as e:
                self._send(200, {"ok": False, "error": str(e)[:300], "fresh": False})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        if not self._authorised():
            self._send(403, {"ok": False, "error": "forbidden: missing or bad token"})
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            params = json.loads(raw or b"{}")
        except Exception:
            params = {}
        if path == "/api/save":
            p = credentials.save_current()
            self._send(200, {"ok": bool(p)})
        elif path == "/api/switch":
            fn = params.get("file", "")
            # Before switching away, snapshot the current account's quota so we
            # can still show it later while another account is logged in.
            try:
                cur = active_info()
                if cur:
                    cur_file = next((a["file"] for a in credentials.list_saved()
                                     if a.get("email") == cur.get("email")), None)
                    if cur_file:
                        snap = quota_snapshot.parse()
                        if snap.get("ok"):
                            credentials.save_quota_snapshot(cur_file, snap)
            except Exception:
                pass
            email, err = credentials.switch_to(fn)
            if err:
                self._send(200, {"ok": False, "error": err})
            else:
                threading.Thread(target=restart_antigravity, daemon=True).start()
                self._send(200, {"ok": True, "email": email,
                                 "note": "已切换，Antigravity 正在重启（约 5-10 秒）。"})
        elif path == "/api/restart":
            threading.Thread(target=restart_antigravity, daemon=True).start()
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


HTML = r'''
<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>账号与额度</title>
<style>
:root{
  --bg:#f4f6fa; --paper:#fff; --ink:#1e293b; --muted:#475569; --faint:#64748b;
  --line:#e8edf5; --line2:#dfe6f0;
  --blue:#2563eb; --blue-d:#1d4ed8; --blue-s:#e8f0fe; --blue-line:#bfd3f7;
  --amber:#c2871a; --red:#d64b3c;
  --sans:"Segoe UI","Microsoft YaHei",-apple-system,BlinkMacSystemFont,sans-serif;
  --mono:"Cascadia Mono",Consolas,monospace;
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100vh}
body{background:radial-gradient(900px 420px at 88% -8%,rgba(37,99,235,.07),transparent 60%),var(--bg);
  color:var(--ink);font-family:var(--sans);-webkit-font-smoothing:antialiased}
.wrap{max-width:1000px;margin:0 auto;padding:28px 22px 56px}

header{display:flex;align-items:center;justify-content:space-between;margin-bottom:22px}
.brand{display:flex;align-items:center;gap:12px}
.mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(145deg,#3b82f6,#1d4ed8);
  position:relative;flex:none;box-shadow:0 5px 14px rgba(37,99,235,.26)}
.mark:before{content:"";position:absolute;inset:10px;border:2px solid #fff;border-radius:4px;transform:rotate(45deg)}
.mark:after{content:"";position:absolute;inset:16px;background:#fff;border-radius:2px}
h1{font-size:18px;margin:0;font-weight:700;letter-spacing:.3px}
.sub{font-size:11.5px;color:var(--muted);margin-top:2px}
.clock{font-family:var(--mono);font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}

.stats{display:flex;gap:10px;margin-bottom:22px}
.stat{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:11px 15px;
  box-shadow:0 2px 8px rgba(30,50,80,.04);flex:1;min-width:0}
.stat .k{font-size:11px;color:var(--faint)}
.stat .v{font-size:13px;font-weight:700;margin-top:3px;color:var(--blue-d);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

.sec{display:flex;align-items:center;gap:10px;margin:0 0 14px}
.sec h2{font-size:13px;margin:0;font-weight:700}
.sec .n{font-family:var(--mono);font-size:10px;color:var(--blue);background:var(--blue-s);
  border-radius:5px;padding:2px 7px;font-weight:700}
.sec .r{flex:1;height:1px;background:var(--line2)}

.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}
.card{background:var(--paper);border:1px solid var(--line);border-radius:18px;padding:17px 18px;
  box-shadow:0 3px 12px rgba(30,50,80,.06),0 1px 3px rgba(30,50,80,.04);
  position:relative;animation:rise .45s both;transition:transform .18s,box-shadow .18s}
@keyframes rise{from{opacity:0;transform:translateY(12px) scale(.98)}to{opacity:1;transform:none}}
.card:hover{transform:translateY(-2px);box-shadow:0 8px 22px rgba(30,50,80,.1),0 2px 6px rgba(30,50,80,.05)}
.card.active{box-shadow:0 0 0 2px rgba(37,99,235,.16),0 8px 22px rgba(37,99,235,.1);border-color:#bcd2f8}
.tag{position:absolute;top:0;right:16px;background:var(--blue);color:#fff;font-size:10px;font-weight:700;
  padding:4px 10px;border-radius:0 0 10px 10px;display:flex;align-items:center;gap:5px}
.tag i{width:5px;height:5px;border-radius:50%;background:#dbe8ff}

.who{display:flex;align-items:center;gap:10px;padding-right:52px}
.av{width:32px;height:32px;border-radius:10px;flex:none;display:flex;align-items:center;justify-content:center;
  color:#fff;font-weight:700;font-size:14px;background:linear-gradient(145deg,#3b82f6,#1d4ed8)}
.email{font-size:13px;font-weight:700;word-break:break-all;line-height:1.3}
.saved{font-size:11px;color:var(--faint);margin:7px 0 2px}
.qs{font-size:11px;color:var(--faint);display:flex;align-items:center;gap:6px;margin:9px 0 2px}
.qs .sp{width:10px;height:10px;border:2px solid var(--line2);border-top-color:var(--blue);border-radius:50%;animation:spin .7s linear infinite;display:none}
.qs.loading .sp{display:inline-block}
@keyframes spin{to{transform:rotate(360deg)}}

.grp{display:flex;align-items:center;gap:7px;font-size:11px;font-weight:700;color:var(--blue-d);
  margin:13px 0 3px}
.grp:before{content:"";width:12px;height:2px;background:var(--blue);border-radius:2px}
.row{padding:8px 0 9px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:none}
.rt{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.rn{font-size:12px;color:var(--muted);font-weight:600}
.rp{font-family:var(--mono);font-size:15px;font-weight:700;font-variant-numeric:tabular-nums}
.meter{height:6px;background:#eaf0f8;border-radius:6px;overflow:hidden;margin:6px 0 5px}
.meter>i{display:block;height:100%;width:0;border-radius:6px;transition:width .8s cubic-bezier(.2,.8,.2,1)}
.rst{font-size:11px;color:var(--faint);font-weight:500}
.acts{display:flex;gap:8px;margin-top:14px;padding-top:13px;border-top:1px solid var(--line)}
.btn{font-family:var(--sans);font-size:11.5px;font-weight:600;border-radius:9px;padding:7px 13px;cursor:pointer;
  border:1px solid var(--line2);background:#fff;color:var(--ink);transition:.16s}
.btn:hover{transform:translateY(-1px);border-color:var(--blue);color:var(--blue-d)}
.btn.p{background:var(--blue);border-color:transparent;color:#fff}
.btn.p:hover{background:var(--blue-d);color:#fff}
.btn:disabled{opacity:.5;cursor:default;transform:none;background:#f6f8fb;color:var(--faint)}
.btn.s{padding:6px 11px;font-size:11px}

.add{border:1.5px dashed #bfd3f7;background:rgba(37,99,235,.02);box-shadow:none;display:flex;
  align-items:center;justify-content:center;min-height:130px;color:var(--blue-d);gap:8px;font-size:12.5px;font-weight:600;cursor:pointer}
.add:hover{background:var(--blue-s)}
.add .plus{font-size:24px;font-weight:300}

.note{margin-top:22px;background:#fffaf0;border:1px solid #f3e4c4;border-left:3px solid var(--amber);
  border-radius:12px;padding:13px 16px;font-size:11.5px;line-height:1.75;color:#6b5528}
.note b{color:#5a4318}
.toast{position:fixed;left:50%;bottom:26px;transform:translate(-50%,20px);background:#1e293b;color:#fff;
  padding:10px 20px;border-radius:10px;font-size:12px;opacity:0;pointer-events:none;transition:.3s;z-index:9}
.toast.show{opacity:1;transform:translate(-50%,0)}
@media(max-width:560px){.stats{flex-direction:column}.grid{grid-template-columns:1fr}.clock{display:none}}
</style></head><body>
<div class="wrap">
<header>
  <div class="brand"><div class="mark"></div><div><h1>账号与额度</h1><div class="sub">Antigravity · 本地控制台</div></div></div>
  <div class="clock" id="clock">--:--:--</div>
</header>

<div class="stats">
  <div class="stat"><div class="k">已保存账号</div><div class="v" id="st-count">—</div></div>
  <div class="stat"><div class="k">当前登录</div><div class="v" id="st-active">—</div></div>
  <div class="stat"><div class="k">系统状态</div><div class="v">● 在线</div></div>
</div>

<div class="sec"><span class="n">01</span><h2>各账号额度</h2><span class="r"></span></div>
<div class="grid" id="grid"></div>

<div class="note"><b>说明：</b>额度由各账号独立查询，互不共享。对话以本地文件保存，<b>跨账号共享</b>——切换账号后历史对话仍全部可见。</div>
</div>
<div class="toast" id="toast"></div>

<script>
const $=s=>document.querySelector(s);
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function toast(m){const t=$('#toast');t.textContent=m;t.classList.add('show');clearTimeout(t._t);t._t=setTimeout(()=>t.classList.remove('show'),3200)}
const GRP={'Gemini Models':'Gemini 模型','Claude and GPT models':'Claude 与 GPT 模型','Gemini 4 Argon':'Gemini 4 Argon','Claude and GPT Models':'Claude 与 GPT 模型'};
const NM={'Weekly Limit Remaining':'每周剩余额度','Five Hour Limit Remaining':'5 小时剩余额度','Gemini 4 Argon Weekly Limit':'Argon 每周额度','Weekly Limit':'每周额度','Five Hour Limit':'5 小时额度'};
const WIN={'weekly':'每周','5h':'5 小时'};
function cnGrp(n){return GRP[n]||n}
function cnName(n){if(NM[n])return NM[n];n=n.replace(/Weekly Limit Remaining/,'每周剩余额度').replace(/Five Hour Limit Remaining/,'5 小时剩余额度').replace(/Weekly Limit/,'每周额度').replace(/Five Hour Limit/,'5 小时额度');return n}
function cnWin(w){return WIN[w]||w}
function color(p){return p==null?'#64748b':p>=60?'#2563eb':p>=30?'#c2871a':'#d64b3c'}
function fmtReset(s){if(!s)return '';return s.replace('T',' ').replace('Z','').replace(/\.\d+/,'')}
function rowHTML(b){
  const p=b.pct,w=(p==null?0:p),c=color(p);
  return `<div class="row"><div class="rt"><span class="rn">${esc(cnName(b.name))}</span>
    <span class="rp" style="color:${c}">${p==null?'—':p+'%'}</span></div>
    <div class="meter"><i style="background:${c};width:0" data-w="${w}"></i></div>
    <div class="rst">${esc(cnWin(b.window))} · 重置 ${fmtReset(b.reset)}</div></div>`;
}
function cardHTML(a,i){
  const isActive=state.active&&a.email===state.active.email;
  return `<section class="card ${isActive?'active':''}" style="animation-delay:${i*.05}s">
    ${isActive?'<div class="tag"><i></i>当前</div>':''}
    <div class="who"><div class="av">${esc((a.email||'?')[0].toUpperCase())}</div><div class="email">${esc(a.email)}</div></div>
    <div class="saved">保存于 ${esc(a.saved_at||'—')}</div>
    <div class="qs" id="qs-${i}"><span class="sp"></span><span class="qt">查询中…</span></div>
    <div class="qb" id="qb-${i}"></div>
    <div class="acts">
      <button class="btn p s" onclick="rq('${esc(a.file)}',${i})">${isActive?'刷新额度':'查看额度'}</button>
      ${isActive?'<button class="btn s" disabled>使用中</button>':`<button class="btn s" onclick="sw('${esc(a.file)}')">切换账号</button>`}
    </div></section>`;
}
const TOKEN=new URLSearchParams(location.search).get('t')||sessionStorage.getItem('agm_token')||'';
if(TOKEN)sessionStorage.setItem('agm_token',TOKEN);
function AUTH(extra){return Object.assign({'X-Auth':TOKEN},extra||{});}
let state={active:null,accounts:[]};
async function load(){
  state=await (await fetch('/api/state',{headers:AUTH()})).json();
  $('#grid').innerHTML=state.accounts.map(cardHTML).join('')+
    `<div class="card add" onclick="saveCurrent()"><span class="plus">＋</span>保存当前登录账号</div>`;
  $('#st-count').textContent=String(state.accounts.length).padStart(2,'0');
  $('#st-active').textContent=(state.active&&state.active.email)||'—';
  state.accounts.forEach((a,i)=>rq(a.file,i));
}
async function rq(file,i){
  const qs=$('#qs-'+i),qb=$('#qb-'+i);if(!qs||!qb)return;
  qs.classList.add('loading');qs.querySelector('.qt').textContent='读取中…';
  try{
    const d=await (await fetch('/api/quota?account='+encodeURIComponent(file),{headers:AUTH()})).json();
    qs.classList.remove('loading');
    if(d.ok){
      qs.querySelector('.qt').textContent=d.fresh?'● 实时':'○ 快照';
      let h='';d.groups.forEach(g=>{h+=`<div class="grp">${esc(cnGrp(g.name))}</div>`;g.buckets.forEach(b=>h+=rowHTML(b));});
      qb.innerHTML=h;
      requestAnimationFrame(()=>qb.querySelectorAll('.meter>i').forEach(el=>el.style.width=el.dataset.w+'%'));
    }else{qs.querySelector('.qt').textContent='未登录';qb.innerHTML=`<div class="rst">${esc(d.error||'切换后显示')}</div>`;}
  }catch(e){qs.classList.remove('loading');qs.querySelector('.qt').textContent='读取出错';}
}
async function sw(file){
  if(!confirm('切换到此账号？Antigravity 将自动重启（约 5-10 秒）。'))return;
  toast('正在切换…');
  const d=await (await fetch('/api/switch',{method:'POST',headers:AUTH({'Content-Type':'application/json'}),body:JSON.stringify({file})})).json();
  toast(d.ok?'已切换，正在重启…':('失败: '+d.error));if(d.ok)setTimeout(()=>location.reload(),9000);
}
async function saveCurrent(){const d=await (await fetch('/api/save',{method:'POST',headers:AUTH()})).json();toast(d.ok?'已保存':'保存失败');load();}
function tick(){$('#clock').textContent=new Date().toTimeString().slice(0,8)}
setInterval(tick,1000);tick();load();
</script></body></html>
'''


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    url = f"http://127.0.0.1:{PORT}/?t={TOKEN}"
    print("Antigravity Account Manager:", url, flush=True)
    print("token saved in manager.token (API requires header X-Auth)", flush=True)
    threading.Thread(target=lambda: (time.sleep(1), webbrowser.open(url)), daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
