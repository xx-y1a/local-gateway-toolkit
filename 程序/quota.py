# -*- coding: utf-8 -*-
"""Per-account quota via OAuth refresh token -> fresh access token -> quota API.

Each saved profile has its own refresh_token. Exchanging it yields a short-lived
access token that belongs to THAT account, so every card in the panel shows
genuinely independent quota without switching the logged-in account.

Transport note: requests go straight upstream through whichever route this
machine actually has (direct / HTTP proxy / SOCKS5, auto-discovered by
ag_proxy). We deliberately do NOT route them through the MITM gateway - the
quota endpoint is never rewritten, and going direct means the panel still works
when the gateway is down and never shows a 10-minute-old cached answer.
urllib is unusable here because it cannot speak SOCKS5.
"""
import json
import os
import sys
import base64
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import credentials      # noqa: E402
import routes            # noqa: E402

def _oauth_client():
    """OAuth client for token refresh, never shipped in this repo.

    Resolution order: environment variables, then 数据/oauth-client.json
    ({"client_id": ..., "client_secret": ...}, git-ignored). Without either,
    quota lookup reports a clear error instead of using a baked-in secret.
    """
    cid = os.environ.get("ANTIGRAVITY_OAUTH_CLIENT_ID", "").strip()
    secret = os.environ.get("ANTIGRAVITY_OAUTH_CLIENT_SECRET", "").strip()
    if cid and secret:
        return cid, secret
    try:
        with open(os.path.join(ROOT, "数据", "oauth-client.json"),
                  encoding="utf-8") as fh:
            cfg = json.load(fh)
        return str(cfg.get("client_id", "")), str(cfg.get("client_secret", ""))
    except Exception:
        return "", ""


TOKEN_HOST = "oauth2.googleapis.com"
TOKEN_PATH = "/token"
QUOTA_HOST = "daily-cloudcode-pa.googleapis.com"
QUOTA_PATH = "/v1internal:retrieveUserQuotaSummary"
QUOTA_BODY = b'{"project":"aicode-consumers"}'
UA = "antigravity/hub"
DATA_DIR = os.path.join(ROOT, "数据")
STATE = os.environ.get("AGP_STATE") or os.path.join(DATA_DIR, "state.json")

_RESOLVER = None
_cache = {}  # file -> (ts, quota dict)


def _route():
    """The upstream route to use, discovered once per process."""
    global _RESOLVER
    if _RESOLVER is None:
        _RESOLVER = routes.Resolver(state_path=STATE)
    route = _RESOLVER.resolve()
    if route is None:
        raise RuntimeError(
            "no route to Google - start your proxy (Clash / v2rayN / TUN) first")
    return route


def _refresh(refresh_token):
    if not all(_oauth_client()):
        raise RuntimeError(
            "未配置 OAuth client：设置环境变量 ANTIGRAVITY_OAUTH_CLIENT_ID / "
            "ANTIGRAVITY_OAUTH_CLIENT_SECRET，或在 数据/oauth-client.json 填写")
    body = urllib.parse.urlencode({
        "client_id": _oauth_client()[0],
        "client_secret": _oauth_client()[1],
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }).encode()
    status, _head, payload = routes.https_request(
        _route(), TOKEN_HOST, TOKEN_PATH, "POST",
        {"Content-Type": "application/x-www-form-urlencoded"}, body, timeout=25)
    if status != 200:
        raise RuntimeError("token refresh HTTP %d: %s"
                           % (status, payload[:160].decode("utf-8", "replace")))
    return json.loads(payload.decode("utf-8"))["access_token"]


def _query(access_token):
    status, _head, payload = routes.https_request(
        _route(), QUOTA_HOST, QUOTA_PATH, "POST",
        {"Authorization": "Bearer " + access_token,
         "Content-Type": "application/json",
         "User-Agent": UA},
        QUOTA_BODY, timeout=35)
    if status != 200:
        raise RuntimeError("quota HTTP %d: %s"
                           % (status, payload[:160].decode("utf-8", "replace")))
    return json.loads(payload.decode("utf-8"))


def query_saved(file_name, force=False):
    """Return the raw quota dict for one saved account profile."""
    path = os.path.join(credentials.ACCOUNTS_DIR, os.path.basename(file_name))
    now = time.time()
    if not force and file_name in _cache and now - _cache[file_name][0] < 30:
        return _cache[file_name][1]
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    info = credentials.parse_blob(base64.b64decode(data["blob_b64"]))
    refresh_token = info.get("refresh_token", "")
    if not refresh_token:
        raise RuntimeError("no refresh_token in profile")
    result = _query(_refresh(refresh_token))
    _cache[file_name] = (now, result)
    try:
        credentials.save_quota_snapshot(file_name, result)
    except Exception:
        pass
    return result


def query_active():
    blob, _persist = credentials.read_active()
    if not blob:
        raise RuntimeError("no active credential")
    info = credentials.parse_blob(blob)
    refresh_token = info.get("refresh_token", "")
    if not refresh_token:
        raise RuntimeError("no refresh_token in active credential")
    return _query(_refresh(refresh_token))


if __name__ == "__main__":
    for account in credentials.list_saved():
        try:
            quota = query_saved(account["file"], force=True)
            groups = [(g.get("displayName"), [round(b.get("remainingFraction", 0) * 100, 1)
                                              for b in g.get("buckets", [])])
                      for g in quota.get("groups", [])]
            print("  %-32s %s" % (account["email"], groups))
        except Exception as exc:
            print("  %-32s ERR %s" % (account["email"], repr(exc)[:120]))
