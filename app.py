# -*- coding: utf-8 -*-
"""Antigravity toolkit - single entry point.

    python app.py            check only, changes nothing   (default)
    python app.py --apply    repair environment, do not launch the app
    python app.py --auto     check -> repair -> launch Antigravity

Exit codes are the contract (see AGENTS.md):

     0  everything green, usable
    10  no working route to Google          -> user must start their proxy
    11  Antigravity is not installed         -> user must install it
    12  trusted CA could not be installed    -> user must confirm
    14  a required port is held by something else
    15  no refreshable account credential    -> user must log in once
    16  shipped certificates were swapped    -> do not use this package
    20  internal error

Note: a localization pack whose version differs from the app is NOT an error.
That is the normal state after the app auto-updates, so it is skipped silently.

Design rules:
  * default is read-only; nothing is written, installed or started without
    --apply / --auto
  * every check is something the program can *verify*, never something the
    caller has to interpret
  * all state lands in state.json so a later run (or an AI) does not have to
    re-derive it
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
SCRIPTS = os.path.join(HERE, "程序")
# Importing the helpers would otherwise drop 程序/__pycache__ next to them, which
# would make a "read-only" check write to disk. Keep the tree untouched.
sys.dont_write_bytecode = True
sys.path.insert(0, SCRIPTS)

import routes  # noqa: E402  (local module, stdlib only)

DATA_DIR = os.path.join(ROOT, "数据")
CERT_DIR = os.path.join(DATA_DIR, "证书")
LEGACY_CERT_DIR = os.path.join(ROOT, "证书")
LOCALIZATION_DIR = os.path.join(ROOT, "汉化包")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
CERT_PEM = os.path.join(CERT_DIR, "ca.crt")
CERTS_MANIFEST = os.path.join(LEGACY_CERT_DIR, "指纹校验.txt")
MITM_SCRIPT = os.path.join(SCRIPTS, "gateway.py")
MANAGER_SCRIPT = os.path.join(SCRIPTS, "panel.py")
ACCOUNTS_DIR = os.path.join(DATA_DIR, "账号")
DEFAULT_PORT_MITM = 8899
DEFAULT_PORT_MANAGER = 7899
NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DETACHED = 0x00000008 if os.name == "nt" else 0

REQUIRED_SCRIPTS = [
    "gateway.py", "routes.py", "credentials.py",
    "quota.py", "quota_snapshot.py", "panel.py", "certs.py",
]
REQUIRED_CERTS = ["ca.crt", "site.crt", "site.key"]


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def say(tag, text):
    print("[%-4s] %s" % (tag, text))


def safe_console():
    """Never let a console encoding kill the run.

    Chinese Windows uses cp936, English Windows cp437/cp1252. If a glyph cannot
    be encoded, degrade that one character instead of raising UnicodeEncodeError
    halfway through a repair.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


def json_default(obj):
    """Route objects would otherwise serialize as '<... object at 0x...>'."""
    url = getattr(obj, "url", None)
    if callable(url):
        try:
            return url()
        except Exception:
            pass
    return str(obj)


def port_free(port, host="127.0.0.1"):
    """Is the port bindable right now?

    SO_REUSEADDR is required: after a restart the old listener sits in
    TIME_WAIT, a plain bind() fails, and the port looks "taken" when it is not.
    """
    s = socket.socket()
    s.settimeout(0.3)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_listening(port, host="127.0.0.1"):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        return s.connect_ex((host, port)) == 0
    finally:
        s.close()


def pick_port(preferred):
    """Only used for the optional panel port, never for the gateway."""
    for port in range(preferred, preferred + 12):
        if port_free(port):
            return port
    return preferred


def find_app_exe():
    import glob
    cands = [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe"),
        os.path.expandvars(r"%ProgramFiles%\antigravity\Antigravity.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\antigravity\Antigravity.exe"),
    ]
    for cand in cands:
        if cand and os.path.exists(cand):
            return cand
    for base in (os.path.expandvars("%LOCALAPPDATA%"), os.path.expandvars("%ProgramFiles%")):
        if not base or not os.path.isdir(base):
            continue
        hits = glob.glob(os.path.join(base, "**", "Antigravity.exe"), recursive=True)
        if hits:
            return hits[0]
    return None


def app_running():
    try:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq Antigravity.exe"],
                             capture_output=True, text=True, timeout=6).stdout
        return "Antigravity.exe" in out
    except Exception:
        return False


def main_process_commandline():
    """Command line of the Antigravity *main* process (not the --type= children).

    Why this matters: Electron apps take a single-instance lock. Launching a
    second copy with --proxy-server while one is already running just hands the
    request to the old instance and exits - so the flags silently do nothing.
    The only way to know whether the running app actually uses our gateway is to
    read its command line.
    """
    script = (
        "(Get-CimInstance Win32_Process -Filter \"Name='Antigravity.exe'\" | "
        "Where-Object { $_.CommandLine -notmatch '--type=' } | "
        "Select-Object -First 1).CommandLine"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=20)
        return (proc.stdout or "").strip()
    except Exception:
        return ""


def gateway_has_clients(port):
    """Is anything currently connected through our gateway?

    Used only when the command line cannot be read (PowerShell blocked by
    policy, WMI broken, ...). Better a slightly fuzzy answer than killing the
    user's app every single time we cannot look.
    """
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                             capture_output=True, text=True, timeout=12).stdout
    except Exception:
        return True  # cannot tell -> assume it is fine, do not restart
    needle = ":%d" % port
    for line in out.splitlines():
        text = line.strip()
        if not text:
            continue
        parts = text.split()
        if len(parts) < 4:
            continue
        if parts[1].endswith(needle) and "ESTABLISHED" in text:
            return True
    return False


def app_uses_gateway(port):
    """True when the running app was started with our --proxy-server."""
    args = main_process_commandline()
    if args:
        return ("--proxy-server=http://127.0.0.1:%d" % port) in args
    return gateway_has_clients(port)


def stop_antigravity():
    """Kill the app and its Go backend. Returns True once both are gone."""
    for image in ("Antigravity.exe", "language_server.exe"):
        try:
            subprocess.run(["taskkill", "/F", "/IM", image],
                           capture_output=True, timeout=20)
        except Exception:
            pass
    for _ in range(24):
        if not app_running():
            time.sleep(0.4)  # let the single-instance lock release
            return True
        time.sleep(0.25)
    return not app_running()


def read_asar_version(asar_path):
    """Version from package.json inside an Electron asar (same trick as the
    AvenCores patcher uses - it is the only version we can trust)."""
    if not asar_path or not os.path.exists(asar_path):
        return None
    try:
        import struct
        with open(asar_path, "rb") as fh:
            _, header_size, _, json_size = struct.unpack("<IIII", fh.read(16))
            header = json.loads(fh.read(json_size).decode("utf-8"))
            entry = header.get("files", {}).get("package.json")
            if not entry or "offset" not in entry or "size" not in entry:
                return None
            fh.seek(8 + header_size + int(entry["offset"]))
            pkg = json.loads(fh.read(entry["size"]).decode("utf-8"))
            return pkg.get("version")
    except Exception:
        return None


def sha256(path):
    try:
        with open(path, "rb") as fh:
            h = hashlib.sha256()
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
            return h.hexdigest()
    except OSError:
        return None


def cert_thumbprint(pem_path):
    try:
        with open(pem_path, encoding="ascii", errors="ignore") as fh:
            body = "".join(line for line in fh.read().splitlines()
                           if "-----" not in line)
        return hashlib.sha1(base64.b64decode(body)).hexdigest().upper()
    except Exception:
        return None


def cert_trusted(thumbprint):
    if not thumbprint:
        return False
    try:
        # certutil returns 0 when the certificate is present in that store
        rc = subprocess.run(["certutil", "-user", "-store", "Root", thumbprint],
                            capture_output=True, text=True, timeout=20).returncode
        return rc == 0
    except Exception:
        return False


def cert_days_left():
    """Days until 证书/site.crt expires, or None if unreadable.

    macOS refuses ANY TLS server certificate valid for more than 825 days (and
    an expired one outright), so the leaf is reissued yearly. Surface the
    countdown instead of letting it turn into a mystery failure a year later.
    """
    try:
        import ssl as _ssl
        info = _ssl._ssl._test_decode_cert(os.path.join(CERT_DIR, "site.crt"))
        return int((_ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
    except Exception:
        return None


EGRESS_UNSUPPORTED = {
    "HK", "CN", "MO", "RU", "IR", "KP", "SY", "CU", "BY", "MM", "VE",
}


def detect_egress(route):
    """Where does this route actually exit onto the internet?

    Gemini / Cloud Code reject requests from some countries with
    'User location is not supported for the API use'. loadCodeAssist can be
    rewritten locally, but the model call is judged server-side by exit IP, so
    a Hong Kong exit fails no matter how well the gateway works.

    Uses Cloudflare's trace endpoint: no API key, no rate limit, one tiny GET.
    Returns None when it cannot be determined (nothing is assumed).
    """
    if route is None:
        return None
    try:
        status, _head, body = routes.https_request(
            route, "www.cloudflare.com", "/cdn-cgi/trace", timeout=12)
        if status != 200:
            return None
        info = {}
        for line in body.decode("utf-8", "replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                info[key.strip()] = value.strip()
        country = (info.get("loc") or "").upper()
        if not country:
            return None
        return {
            "ok": True,
            "ip": info.get("ip", ""),
            "country": country,
            "supported": country not in EGRESS_UNSUPPORTED,
        }
    except Exception:
        return None


def verify_cert_manifest():
    """Check the shipped certificate files against 证书\\指纹校验.txt.

    A package that will be forwarded from person to person can have its
    certificate pair swapped for one the sender controls. The manifest means
    such a swap is detected instead of silently trusted.

    Returns None when no manifest exists (development tree), a list of bad
    file names otherwise ([] = all good).
    """
    if not os.path.exists(CERTS_MANIFEST):
        return None
    expected = {}
    try:
        with open(CERTS_MANIFEST, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    expected[parts[-1].lstrip("*")] = parts[0].lower()
    except OSError:
        return None
    if not expected:
        return None
    bad = []
    for name, digest in expected.items():
        actual = sha256(os.path.join(CERT_DIR, name))
        if not actual or actual.lower() != digest:
            bad.append(name)
    return bad


def list_accounts():
    out = []
    if not os.path.isdir(ACCOUNTS_DIR):
        return out
    for name in sorted(os.listdir(ACCOUNTS_DIR)):
        if not name.endswith(".json") or name.startswith("_"):
            continue
        path = os.path.join(ACCOUNTS_DIR, name)
        email, has_refresh = name, False
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            email = data.get("email") or name
            blob = json.loads(base64.b64decode(data["blob_b64"]).decode("utf-8"))
            has_refresh = bool(blob.get("token", {}).get("refresh_token"))
            if not email or email == "unknown":
                email = blob.get("id_token_email") or email
        except Exception:
            pass
        out.append({"file": name, "email": email, "has_refresh": has_refresh})
    return out


def read_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def ensure_data_dir():
    """Create 数据/ only when something is actually about to write.

    Read-only runs must not touch the disk at all - AGENTS.md promises that,
    and a checker that quietly writes a file is a checker nobody can trust.
    """
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except OSError:
        pass


def write_state(updates):
    ensure_data_dir()
    data = read_state()
    data.update(updates)
    try:
        with open(STATE_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass
    return data


# --------------------------------------------------------------------------- #
# Preflight (read-only)
# --------------------------------------------------------------------------- #
def preflight(verbose=True):
    report = {
        "toolkit": HERE,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "checks": {},
        "warnings": [],
        "blocking": [],
        "next_action": "",
        "code": 0,
    }

    # 1. toolkit integrity
    missing = [f for f in REQUIRED_SCRIPTS if not os.path.exists(os.path.join(SCRIPTS, f))]
    # Certificates are generated per machine on first --apply; absence in a
    # fresh checkout is expected, not a broken toolkit.
    report["checks"]["files"] = {"ok": not missing, "missing": missing}
    if missing:
        report["blocking"].append("toolkit incomplete: " + ", ".join(missing))
        report["code"] = 20

    # 1b. Python trust store.
    # A python.org framework build on macOS ships an EMPTY CA store until the
    # user runs Install Certificates.command. Every probe then fails with
    # CERTIFICATE_VERIFY_FAILED, every candidate route is marked unreachable,
    # and the toolkit reports "no route works" while curl works fine next to it.
    ca_total = routes.ca_count()
    report["checks"]["python_tls"] = {"root_cas": ca_total, "ok": ca_total > 0}
    if ca_total == 0:
        report["blocking"].append("这个 Python 没有可用的根证书，所有 HTTPS 请求都会失败")
        if report["code"] not in (16, 20):
            report["code"] = 18
        report["next_action"] = (
            "换一个 Python 解释器，或补装根证书：\n"
            "     macOS（python.org 版）：运行 /Applications/Python 3.x/Install Certificates.command\n"
            "     其他情况：pip install certifi，或改用系统自带的 python3")

    # 2. upstream route (the thing that used to be hardcoded to 7890)
    resolver = routes.Resolver(state_path=STATE_PATH, persist=False)
    route = None
    try:
        route = resolver.resolve(verbose=False)
    except Exception as exc:  # pragma: no cover - defensive
        report["checks"]["route"] = {"ok": False, "error": str(exc)[:200]}
    if route is None:
        try:
            found = routes.discover(timeout=2.5)
            if found:
                route = found[0][1]
        except Exception:
            found = []
        report["checks"]["route"] = {"ok": False, "candidates_found": 0}
        if not report["code"]:
            report["code"] = 10
        report["blocking"].append("no route to Google")
        report["next_action"] = (
            "没找到能到达 Google 的线路。\n"
            "  · 有代理软件：先打开它、选好节点，再双击一次 一键启用.cmd\n"
            "  · 没有代理软件：这个工具包帮不了你 —— 它只改写客户端收到的响应，\n"
            "    造不出一条能访问 Google 的网络\n"
            "  · 想看每条线路失败的具体原因：python 程序\\routes.py")
    else:
        report["checks"]["route"] = dict(route.to_dict(), ok=True,
                                         url=route.url(), desc=route.describe())
        report["route"] = route

    # 2b. Egress country.
    # loadCodeAssist can be rewritten locally, but the actual model call is
    # rejected server-side with "User location is not supported" when the exit
    # IP is in a country Gemini does not serve (HK, CN, ...). Detect it here so
    # nobody has to discover it by staring at a 400.
    egress = detect_egress(route) if route is not None else None
    report["checks"]["egress"] = egress or {"ok": False}
    if egress and not egress.get("supported"):
        report["warnings"].append(
            "出口地区是 %s，Gemini 不支持这个地区——对话会报 "
            "\"User location is not supported\"，请把节点切到美国/日本"
            % egress.get("country"))

    # 3. certificate
    certs_exist = all(os.path.exists(os.path.join(CERT_DIR, n))
                      for n in REQUIRED_CERTS)
    thumb = cert_thumbprint(CERT_PEM) if certs_exist else None
    trusted = cert_trusted(thumb)
    tampered = verify_cert_manifest() if os.path.isdir(LEGACY_CERT_DIR) else []
    days_left = cert_days_left()
    report["checks"]["certificate"] = {
        "ok": certs_exist and trusted and not tampered,
        "generated": certs_exist,
        "thumbprint": thumb,
        "trusted": trusted,
        "manifest": "ok" if tampered == [] else (
            "missing" if tampered is None else "MISMATCH: " + ", ".join(tampered)),
        "leaf_days_left": days_left,
        "auto_installable": os.name == "nt",
    }
    if days_left is not None and days_left < 30:
        report["warnings"].append(
            "站点证书只剩 %d 天有效期，--apply 会自动在本机重新生成" % days_left)
    if tampered:
        report["blocking"].append(
            "证书文件与出厂清单不一致（可能被替换）: " + ", ".join(tampered))
        report["code"] = 16
        report["next_action"] = (
            "这个包里的证书被人改过，不要继续使用。请向提供者重新索要完整压缩包。")
    elif not trusted:
        report["blocking"].append("local CA not trusted")
        if not report["code"]:
            report["code"] = 12
        report["next_action"] = (
            "首次运行会先在本机生成专属 CA，再装进当前用户的信任库。"
            "加 --apply / --auto 让程序自动完成。")

    # 4. ports
    # The gateway port is FIXED. Antigravity bakes --proxy-server into its own
    # command line at launch, so a gateway that silently moves to 8900 breaks
    # the whole chain with no visible error. Fail loudly instead of drifting.
    mitm_listening = port_listening(DEFAULT_PORT_MITM)
    mitm_port = DEFAULT_PORT_MITM
    occupied = (not mitm_listening) and (not port_free(DEFAULT_PORT_MITM))
    manager_port = DEFAULT_PORT_MANAGER if port_listening(DEFAULT_PORT_MANAGER) else pick_port(DEFAULT_PORT_MANAGER)
    report["checks"]["ports"] = {
        "mitm": mitm_port,
        "mitm_listening": mitm_listening,
        "manager": manager_port,
        "manager_listening": port_listening(DEFAULT_PORT_MANAGER),
        "occupied": occupied,
        "free": port_free(DEFAULT_PORT_MITM) or mitm_listening,
    }
    if occupied:
        report["blocking"].append(
            "%d 端口被别的程序占用（不是本工具的网关）" % DEFAULT_PORT_MITM)
        if report["code"] not in (16, 20):
            report["code"] = 14
        report["next_action"] = (
            "8899 端口被别的程序占着。请关掉占用它的程序后重试；"
            "查是谁占用：在命令提示符里运行 netstat -ano | findstr :8899")

    # 5. application + asar version
    app = find_app_exe()
    app_version = None
    asar_path = None
    if app:
        asar_path = os.path.join(os.path.dirname(app), "resources", "app.asar")
        app_version = read_asar_version(asar_path)
    report["checks"]["app"] = {
        "ok": bool(app),
        "path": app,
        "version": app_version,
        "running": app_running() if app else False,
    }
    if not app:
        report["blocking"].append("Antigravity not installed")
        # Missing app outranks missing certificate or route: nothing else can
        # work until it is installed, so report that first.
        if report["code"] not in (16, 20):
            report["code"] = 11
        report["next_action"] = "请先安装 Antigravity：https://antigravity.google/download"

    # 6. localization pack vs installed app
    pack = None
    pack_dir = LOCALIZATION_DIR
    if os.path.isdir(pack_dir):
        for name in sorted(os.listdir(pack_dir)):
            if name.startswith("app.asar.zh-") and not name.endswith("DISABLED"):
                pack = os.path.join(pack_dir, name)
                break
    pack_version = read_asar_version(pack) if pack else None
    match = bool(pack and app_version and pack_version == app_version)
    report["checks"]["localization"] = {
        "pack": os.path.basename(pack) if pack else None,
        "pack_version": pack_version,
        "app_version": app_version,
        "match": match,
        "installed": sha256(asar_path) == sha256(pack) if (asar_path and pack) else False,
    }
    if pack and app_version and pack_version and not match:
        # Expected, not a problem: the app auto-updates and the pack goes stale.
        # Say nothing, do nothing, touch nothing. Just record why it was skipped.
        report["checks"]["localization"]["skipped"] = "version-mismatch"

    # 7. accounts
    accounts = list_accounts()
    default_file = os.path.join(DATA_DIR, "默认账号.txt")
    default_email = ""
    if os.path.exists(default_file):
        try:
            default_email = open(default_file, encoding="utf-8").read().strip()
        except OSError:
            default_email = ""
    default_exists = any(a["email"] == default_email for a in accounts)
    report["checks"]["accounts"] = {
        "count": len(accounts),
        "with_refresh": sum(1 for a in accounts if a["has_refresh"]),
        "default": default_email,
        "default_exists": default_exists,
        "emails": [a["email"] for a in accounts],
    }
    if not any(a["has_refresh"] for a in accounts):
        if not report["code"]:
            report["code"] = 15
            report["next_action"] = (
                "可以启动。启动后在 Antigravity 窗口里用你自己的 Google 账号登录一次，"
                "之后额度面板就会自动出现这个账号。")
    elif not default_exists and default_email:
        report["warnings"].append(
            "默认账号.txt 指向 %s，但 数据\\账号\\ 里没有它" % default_email)

    report["ok"] = not report["blocking"]
    if report["ok"] and not report["next_action"]:
        report["next_action"] = "一切就绪，可以启动 Antigravity"
    if verbose:
        print_report(report)
    return report


def print_report(report):
    print("=" * 66)
    print(" Antigravity 工具包 · 环境体检")
    print("=" * 66)
    checks = report["checks"]

    route = checks.get("route", {})
    if route.get("ok"):
        say("OK", "线路: %s  (延迟 %s ms)" % (route.get("desc"), route.get("latency_ms", "?")))
    else:
        say("FAIL", "线路: 没有找到能通 Google 的路径")

    egress = checks.get("egress", {})
    if egress.get("ok"):
        if egress.get("supported"):
            say("OK", "出口: %s  (%s)" % (egress.get("country"), egress.get("ip")))
        else:
            say("FAIL", "出口: %s  (%s)  <- Gemini 不支持这个地区，换节点"
                % (egress.get("country"), egress.get("ip")))

    tls_info = checks.get("python_tls", {})
    if tls_info and not tls_info.get("ok"):
        say("FAIL", "Python 根证书: 0 张（HTTPS 会全部失败）")

    cert = checks.get("certificate", {})
    if cert.get("trusted"):
        left = cert.get("leaf_days_left")
        tail = ("，站点证书剩 %d 天" % left) if isinstance(left, int) else ""
        say("OK", "证书: 已信任 %s...%s" % (str(cert.get("thumbprint", ""))[:16], tail))
    else:
        say("FAIL", "证书: 未安装")

    ports = checks.get("ports", {})
    say("OK" if ports.get("free") else "WARN",
        "端口: 网关 %s  面板 %s" % (ports.get("mitm"), ports.get("manager")))

    app = checks.get("app", {})
    say("OK" if app.get("ok") else "FAIL",
        "主程序: %s %s" % (app.get("version") or "?", app.get("path") or "未安装"))

    loc = checks.get("localization", {})
    if loc.get("pack"):
        if loc.get("match"):
            say("OK", "汉化: 包 %s 与主程序一致" % loc.get("pack_version"))
        else:
            say("SKIP", "汉化: 包 %s / 主程序 %s 版本不同，已忽略（不影响使用）"
                % (loc.get("pack_version"), loc.get("app_version")))

    acc = checks.get("accounts", {})
    if acc.get("with_refresh"):
        say("OK", "账号: %d 个可查额度，当前默认 %s"
            % (acc.get("with_refresh"), acc.get("default") or "（未指定）"))
    else:
        say("SKIP", "账号: 还没登录（首次启动后在 Antigravity 里登录一次即可）")

    for warning in report["warnings"]:
        say("WARN", warning)
    for item in report["blocking"]:
        say("FAIL", item)
    print("-" * 66)
    say("NEXT", report["next_action"])
    say("CODE", str(report["code"]))
    print("=" * 66)


# --------------------------------------------------------------------------- #
# Repair (writes)
# --------------------------------------------------------------------------- #
def install_certificate():
    if os.name != "nt":
        return False, "certificate install is Windows-only in this build"
    try:
        proc = subprocess.run(["certutil", "-user", "-addstore", "Root", CERT_PEM],
                              capture_output=True, text=True, timeout=60)
    except Exception as exc:
        return False, str(exc)[:200]
    if proc.returncode == 0:
        return True, "installed"
    return False, (proc.stdout or proc.stderr or "").strip()[:300]


def install_localization_pack(report):
    """Install a localization asar, but only when its version matches exactly.

    The pack replaces dist/preload.js wholesale, so a version mismatch produces
    a client that will not start rather than a client in the wrong language.
    A mismatch is therefore ignored silently - it is the normal state after the
    app auto-updates, not a fault.
    """
    loc = report["checks"].get("localization", {})
    if not loc.get("pack") or not loc.get("match") or loc.get("installed"):
        return None
    app = report["checks"].get("app", {}).get("path")
    if not app:
        return None
    target = os.path.join(os.path.dirname(app), "resources", "app.asar")
    pack_dir = LOCALIZATION_DIR
    pack = os.path.join(pack_dir, loc["pack"])
    if not os.path.exists(target) or not os.path.exists(pack):
        return None
    current = sha256(target)
    already_backed_up = False
    try:
        for name in os.listdir(pack_dir):
            if name.startswith("app.asar.backup") and sha256(os.path.join(pack_dir, name)) == current:
                already_backed_up = True
                break
    except OSError:
        pass
    if not already_backed_up:
        backup = os.path.join(pack_dir, "app.asar.backup-" + time.strftime("%Y%m%d-%H%M%S"))
        try:
            shutil.copy2(target, backup)
            say("OK", "已备份原版 asar: " + os.path.basename(backup))
        except OSError as exc:
            say("WARN", "备份失败，放弃安装汉化: %s" % exc)
            return None
    try:
        shutil.copy2(pack, target)
    except OSError as exc:
        say("WARN", "汉化安装失败: %s" % exc)
        return None
    say("OK", "汉化包已安装 (%s)" % loc.get("pack_version"))
    return pack


def repair(report, launch_app=False, with_ui=True, restart=False):
    """Apply everything that can be applied. Returns exit code."""
    code = 0
    checks = report["checks"]
    ensure_data_dir()

    # a) certificate: generated per machine, never shipped in the repo.
    cert_info = checks.get("certificate", {})
    days_left = cert_info.get("leaf_days_left")
    if not cert_info.get("generated") or (days_left is not None and days_left < 30):
        try:
            import certs as _certs
            if cert_info.get("generated"):
                for _name in ("ca.crt", "ca.key", "site.crt", "site.key"):
                    try:
                        os.remove(os.path.join(CERT_DIR, _name))
                    except OSError:
                        pass
            _certs.ensure_certificates(CERT_DIR)
            say("OK", "已在本机生成专属证书（私钥不出这台机器）")
            cert_info["trusted"] = False
        except Exception as exc:
            say("FAIL", "证书生成失败: %s" % exc)
            return 12
    if not cert_info.get("trusted"):
        ok, detail = install_certificate()
        if ok:
            say("OK", "证书已装入当前用户信任库")
        else:
            say("FAIL", "证书安装失败: %s" % detail)
            code = 12

    # b) upstream route
    route = report.get("route")
    if route is None:
        say("FAIL", "没有可用线路，无法启动网关")
        print("  请先打开代理软件，然后再双击一次 一键启用.cmd")
        return 10

    # b2) optional localization pack (only when versions match exactly)
    install_localization_pack(report)

    # c) gateway
    mitm_port = int(checks.get("ports", {}).get("mitm") or DEFAULT_PORT_MITM)
    if checks.get("ports", {}).get("mitm_listening"):
        say("OK", "网关已在 %d 端口运行" % mitm_port)
    else:
        env = os.environ.copy()
        env["AGP_ROUTE"] = route.url()
        env["AGP_STATE"] = STATE_PATH
        env["AGP_MITM_PORT"] = str(mitm_port)
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            subprocess.Popen([sys.executable, MITM_SCRIPT], cwd=HERE, env=env,
                             creationflags=NO_WINDOW, close_fds=True)
        except Exception as exc:
            say("FAIL", "网关启动失败: %s" % exc)
            return 20
        for _ in range(20):
            if port_listening(mitm_port):
                break
            time.sleep(0.25)
        if port_listening(mitm_port):
            say("OK", "网关已启动 (%d 端口，上游 %s)" % (mitm_port, route.describe()))
        else:
            say("FAIL", "网关没能在 %d 端口起来，看 mitm.log" % mitm_port)
            return 20

    # d) account manager (optional)
    manager_port = int(checks.get("ports", {}).get("manager") or DEFAULT_PORT_MANAGER)
    if with_ui:
        token = read_state().get("manager_token")
        if not token:
            token = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
            write_state({"manager_token": token})
        # keep a human-readable copy so the panel can be reopened later
        try:
            with open(os.path.join(DATA_DIR, "manager.token"), "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
        except OSError:
            pass
        if not checks.get("ports", {}).get("manager_listening"):
            env = os.environ.copy()
            env["AGM_TOKEN"] = token
            env["AGM_PORT"] = str(manager_port)
            env["PYTHONIOENCODING"] = "utf-8"
            try:
                subprocess.Popen([sys.executable, MANAGER_SCRIPT], cwd=HERE, env=env,
                                 creationflags=NO_WINDOW, close_fds=True)
                time.sleep(1.0)
            except Exception:
                pass
        say("OK", "面板: http://127.0.0.1:%d/?t=%s" % (manager_port, token))

    # e) application
    if launch_app:
        app = checks.get("app", {}).get("path")
        if not app:
            return 11
        need_launch = True
        if checks.get("app", {}).get("running"):
            if restart:
                say("OK", "按 --restart 要求，先退出正在运行的 Antigravity ...")
            elif app_uses_gateway(mitm_port):
                say("OK", "Antigravity 已在运行，且已走网关")
                need_launch = False
            else:
                # Running with no --proxy-server: it is reaching Google directly
                # and will time out. Restarting is the only way to fix it, and
                # it is what the user means by "make it work".
                say("WARN", "Antigravity 在运行，但没走网关（会一直加载失败）")
                print("       正在自动重启它 ...")
            if need_launch:
                if not stop_antigravity():
                    say("FAIL", "退不掉 Antigravity，请手动退出后重试")
                    return 14
                need_launch = True
        if need_launch:
            env = os.environ.copy()
            proxy = "http://127.0.0.1:%d" % mitm_port
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                        "http_proxy", "https_proxy", "all_proxy"):
                env[key] = proxy
            env["NO_PROXY"] = env["no_proxy"] = (
                "localhost,127.0.0.1,::1,*.local,10.0.0.0/8,"
                "192.168.0.0/16,172.16.0.0/12")
            env.pop("ELECTRON_RUN_AS_NODE", None)
            try:
                subprocess.Popen([app, "--proxy-server=" + proxy],
                                 env=env, creationflags=DETACHED)
                say("OK", "Antigravity 已启动（进程级代理 %s）" % proxy)
            except Exception as exc:
                say("FAIL", "启动主程序失败: %s" % exc)
                return 20

    # f) persist state
    write_state({
        "mitm_port": mitm_port,
        "manager_port": manager_port,
        "app_version": checks.get("app", {}).get("version"),
        "app_path": checks.get("app", {}).get("path"),
        "route": dict(route.to_dict(), url=route.url()),
        "last_green": time.strftime("%Y-%m-%dT%H:%M:%S%z") if code == 0 else read_state().get("last_green"),
        "toolkit_version": 2,
    })
    return code


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main(argv=None):
    safe_console()
    parser = argparse.ArgumentParser(
        description="Antigravity toolkit - check, repair, launch.",
        add_help=True)
    parser.add_argument("--apply", action="store_true",
                        help="repair the environment (cert / gateway / panel)")
    parser.add_argument("--auto", action="store_true",
                        help="repair and launch Antigravity")
    parser.add_argument("--restart", action="store_true",
                        help="always quit and relaunch Antigravity")
    parser.add_argument("--no-ui", action="store_true", help="skip the quota panel")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--upstream", default=None,
                        help="force an upstream, e.g. http://127.0.0.1:7890 or direct")
    parser.add_argument("--panel", action="store_true",
                        help="start the quota panel and open it in the browser")
    args = parser.parse_args(argv)

    if args.panel:
        args.apply = True

    if args.upstream:
        os.environ["AGP_UPSTREAM"] = args.upstream

    if not args.json:
        print()
        print("  Antigravity 工具包")
        print("  只检查：双击 体检-查看状态.cmd       一键修复并启动：双击 一键启用.cmd")
        print()

    report = preflight(verbose=not args.json)

    if not (args.apply or args.auto):
        # Check-only. Must leave the filesystem exactly as it was: this is what
        # AGENTS.md promises and what makes it safe to let an AI run it.
        code = report["code"]
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2, default=json_default))
        return code

    # repair paths need a hard blocker check first
    if report["code"] in (10, 11, 14, 16, 18, 20):
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2, default=json_default))
        return report["code"]

    code = repair(report, launch_app=args.auto, with_ui=not args.no_ui,
                  restart=args.restart)
    if args.panel and code == 0:
        state = read_state()
        token = state.get("manager_token", "")
        port = state.get("manager_port", DEFAULT_PORT_MANAGER)
        url = "http://127.0.0.1:%s/?t=%s" % (port, token)
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception:
            pass
        say("OK", "面板已打开: " + url)
    if args.json:
        final = preflight(verbose=False)
        final["repair_code"] = code
        print(json.dumps(final, ensure_ascii=False, indent=2, default=str))
    else:
        print()
        if code == 0:
            say("DONE", "全部就绪。下次开机只需双击 一键启用.cmd")
        else:
            say("FAIL", "还有问题没解决，退出码 %d" % code)
    return code


if __name__ == "__main__":
    sys.exit(main())
