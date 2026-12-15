# -*- coding: utf-8 -*-
"""Windows Credential Manager access for the 'gemini:antigravity' credential.

The Antigravity desktop app stores its login state as a JSON blob in the
Windows Credential Manager under target 'gemini:antigravity'. Format:

  {"token":{"access_token":...,"refresh_token":...,"expiry":...,...},
   "auth_method":"consumer","id_token_email":"...","writer_id":"..."}

We can read / write / list saved account blobs (kept as local files) and
switch the active account by writing the chosen blob back + restarting.
"""
import ctypes
from ctypes import wintypes
import json, os, shutil, time, ssl, urllib.request

TARGET = "gemini:antigravity"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA_DIR = os.path.join(ROOT, "数据")
CERT_DIR = os.path.join(ROOT, "证书")
ACCOUNTS_DIR = os.path.join(DATA_DIR, "账号")
# 数据/ is created on demand (ensure_accounts_dir / save_current) so that merely
# importing this module never writes to disk.


class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_adv.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                           ctypes.POINTER(ctypes.POINTER(CREDENTIAL))]
_adv.CredReadW.restype = wintypes.BOOL
_adv.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIAL), wintypes.DWORD]
_adv.CredWriteW.restype = wintypes.BOOL
_adv.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_adv.CredDeleteW.restype = wintypes.BOOL
_adv.CredFree.argtypes = [ctypes.c_void_p]


def read_active():
    """Return (blob_bytes, persist) of the active credential, or (None, None)."""
    p = ctypes.POINTER(CREDENTIAL)()
    if not _adv.CredReadW(TARGET, 1, 0, ctypes.byref(p)):
        return None, None
    try:
        c = p.contents
        blob = ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize)
        return blob, c.Persist
    finally:
        _adv.CredFree(p)


def write_active(blob, persist=2):
    """Write a credential blob to the active target. persist=2 = local machine."""
    buf = (ctypes.c_byte * len(blob)).from_buffer_copy(blob)
    c = CREDENTIAL(
        Flags=0, Type=1,
        TargetName=ctypes.cast(ctypes.c_wchar_p(TARGET), wintypes.LPWSTR),
        Comment=None, LastWritten=wintypes.FILETIME(),
        CredentialBlobSize=len(blob),
        CredentialBlob=ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)),
        Persist=persist, AttributeCount=0, Attributes=None,
        TargetAlias=None,
        UserName=ctypes.cast(ctypes.c_wchar_p("antigravity"), wintypes.LPWSTR),
    )
    ok = _adv.CredWriteW(ctypes.byref(c), 0)
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return True


_USERINFO_PATH = "/oauth2/v1/userinfo?alt=json"
_USERINFO_HOST = "www.googleapis.com"


_RESOLVER = None
_EMAIL_CACHE = {}


def _route():
    """One Resolver per process.

    Building a new one for every lookup meant re-probing every candidate route
    (2.5s+) each time the panel listed accounts - and a blob without
    id_token_email triggers one lookup per account, per refresh.
    """
    global _RESOLVER
    if _RESOLVER is None:
        import routes  # local import: keeps this module importable on its own
        state = os.environ.get("AGP_STATE") or os.path.join(DATA_DIR, "state.json")
        _RESOLVER = routes.Resolver(state_path=state)
    return _RESOLVER.resolve()


def _email_from_token(access_token):
    """Resolve the real account email from Google userinfo using the token.

    Some Antigravity credential blobs omit the top-level ``id_token_email``
    key entirely, so the only reliable source of identity is the token itself.

    Transport: goes through the same auto-discovered route as everything else,
    with normal certificate verification. An earlier version disabled TLS
    verification and pushed the Bearer token into whichever local proxy
    answered - a hijacked proxy port would have harvested every access token.

    Results are memoised per process: a blank email here means one network round
    trip, and the panel asks for it on every refresh.
    """
    if not access_token:
        return ""
    cache_key = access_token[-24:]
    if cache_key in _EMAIL_CACHE:
        return _EMAIL_CACHE[cache_key]
    try:
        import routes  # noqa: F401  (ensures the module is importable here)
        route = _route()
        if route is None:
            return ""
        status, _head, payload = routes.https_request(
            route, _USERINFO_HOST, _USERINFO_PATH, "GET",
            {"Authorization": "Bearer " + access_token,
             "Accept": "application/json",
             "User-Agent": "antigravity/2.33.0"}, timeout=15)
        if status != 200:
            return ""
        email = json.loads(payload.decode("utf-8")).get("email", "") or ""
        _EMAIL_CACHE[cache_key] = email
        return email
    except Exception:
        return ""


def parse_blob(blob):
    try:
        d = json.loads(blob.decode("utf-8"))
    except Exception:
        return {}
    tok = d.get("token", {})
    email = d.get("id_token_email", "") or _email_from_token(tok.get("access_token", ""))
    return {
        "email": email,
        "auth_method": d.get("auth_method", ""),
        "expiry": tok.get("expiry", ""),
        "access_token": tok.get("access_token", ""),
        "refresh_token": tok.get("refresh_token", ""),
        "writer_id": d.get("writer_id", ""),
    }


def _safe_name(email):
    return email.replace("@", "_at_").replace("\\", "_").replace("/", "_") or "unknown"


def ensure_accounts_dir():
    os.makedirs(ACCOUNTS_DIR, exist_ok=True)


def save_current():
    """Capture the active credential into 数据\\账号\\ as a reusable profile."""
    blob, persist = read_active()
    if not blob:
        return None
    info = parse_blob(blob)
    email = info.get("email") or "unknown"
    ensure_accounts_dir()
    path = os.path.join(ACCOUNTS_DIR, _safe_name(email) + ".json")
    payload = {
        "email": email,
        "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "persist": persist,
        "blob_b64": __import__("base64").b64encode(blob).decode("ascii"),
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return path


def list_saved():
    ensure_accounts_dir()
    out = []
    for fn in sorted(os.listdir(ACCOUNTS_DIR)):
        # Skip internal auto-backups / hidden files - they are safety copies,
        # not user accounts, and showing them creates duplicate-looking rows.
        if not fn.endswith(".json") or fn.startswith("_"):
            continue
        try:
            p = os.path.join(ACCOUNTS_DIR, fn)
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            import base64
            blob = base64.b64decode(d["blob_b64"])
            info = parse_blob(blob)
            out.append({
                "file": fn,
                "email": d.get("email") or info.get("email"),
                "saved_at": d.get("saved_at", ""),
                "expiry": info.get("expiry", ""),
                "path": p,
            })
        except Exception as e:
            out.append({"file": fn, "email": fn, "error": str(e)})
    return out


def save_quota_snapshot(file_name, quota_data):
    """Store a quota snapshot inside a saved account profile."""
    path = os.path.join(ACCOUNTS_DIR, os.path.basename(file_name))
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    d["quota_snapshot"] = quota_data
    d["quota_saved_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    return True


def get_quota_snapshot(file_name):
    path = os.path.join(ACCOUNTS_DIR, os.path.basename(file_name))
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return d.get("quota_snapshot")


def switch_to(file_name):
    """Switch active account to a saved profile. Returns (email, error)."""
    path = os.path.join(ACCOUNTS_DIR, os.path.basename(file_name))
    if not os.path.exists(path):
        return None, "profile not found"
    import base64
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    blob = base64.b64decode(d["blob_b64"])
    persist = int(d.get("persist", 2))
    # keep a safety backup of whatever is active right now
    cur, cur_persist = read_active()
    if cur:
        backup = os.path.join(ACCOUNTS_DIR, "_autobackup_before_switch.json")
        with open(backup, "w", encoding="utf-8") as f:
            json.dump({
                "email": (parse_blob(cur).get("email") or "unknown"),
                "saved_at": time.strftime("%Y-%m-%d %H:%M:%S") + " (auto backup)",
                "persist": cur_persist,
                "blob_b64": base64.b64encode(cur).decode("ascii"),
            }, f, ensure_ascii=False, indent=2)
    write_active(blob, persist)
    return parse_blob(blob).get("email"), None


if __name__ == "__main__":
    blob, persist = read_active()
    print("active:", parse_blob(blob) if blob else None, "persist", persist)
    print("saved profiles:", list_saved())
