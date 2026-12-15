# -*- coding: utf-8 -*-
"""Benchmark Clash nodes by real CONNECT+TLS+GET round-trip to Google APIs.

Optional tool: only useful if the user actually runs Clash and wants the
fastest node picked automatically. The toolkit itself does NOT need this -
ag_proxy.py finds a working route on its own.

The Clash controller port is discovered, not hardcoded: it used to be pinned
to 60642 while the running config said 51778, so the script simply died.

    python bench_nodes.py              # benchmark + switch to the best node
    AGP_CLASH_API=http://127.0.0.1:9090 python bench_nodes.py
"""
import json
import os
import socket
import ssl
import statistics
import time
import urllib.parse
import urllib.request

HOST = "www.googleapis.com"
API = (os.environ.get("AGP_CLASH_API") or "").rstrip("/")
GROUP = os.environ.get("AGP_CLASH_GROUP") or ""
CANDIDATE_PORTS = (51778, 9090, 60642, 9097, 9091, 9092, 6170, 9093)


def _api():
    """Locate the Clash external-controller (RESTful API) on this machine."""
    global API, GROUP
    if API:
        if not GROUP:
            GROUP = _pick_group(API)
        return API
    for port in CANDIDATE_PORTS:
        base = "http://127.0.0.1:%d" % port
        try:
            json.load(urllib.request.urlopen(base + "/version", timeout=0.6))
        except Exception:
            continue
        API = base
        GROUP = _pick_group(API)
        return API
    raise SystemExit(
        "找不到 Clash 控制端口。\n"
        "  1) 打开 Clash，确认它正在运行\n"
        "  2) 在配置里看 external-controller 的端口\n"
        "  3) 然后运行: set AGP_CLASH_API=http://127.0.0.1:<端口>\n"
        "  提示：如果你不用 Clash，这个脚本对你没用，直接忽略。")


def _pick_group(base):
    data = json.load(urllib.request.urlopen(base + "/proxies", timeout=6))
    proxies = data.get("proxies", {})
    selectors = [name for name, info in proxies.items()
                 if info.get("type") == "Selector" and info.get("all")]
    for name in selectors:
        if "选择" in name or "Select" in name:
            return name
    return selectors[0] if selectors else "GLOBAL"


def switch(node):
    url = _api() + "/proxies/" + urllib.parse.quote(GROUP, safe="")
    req = urllib.request.Request(
        url, data=json.dumps({"name": node}).encode(), method="PUT",
        headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=6)


def probe_once():
    started = time.time()
    try:
        sock = socket.create_connection(("127.0.0.1", 7890), timeout=10)
        sock.settimeout(12)
        sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n"
                      % (HOST, HOST)).encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("connect closed")
            resp += chunk
        if b"200" not in resp.split(b"\r\n")[0]:
            raise RuntimeError("connect refused")
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(sock, server_hostname=HOST)
        tls.settimeout(12)
        tls.sendall(("GET /discovery/v1/apis HTTP/1.1\r\nHost: %s\r\n"
                     "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
                     % HOST).encode())
        tls.recv(4096)
        return time.time() - started
    except Exception:
        return 99.0


def main():
    data = json.load(urllib.request.urlopen(_api() + "/proxies", timeout=6))
    options = data["proxies"][GROUP]["all"]
    candidates = []
    for name in options:
        if not any(k in name for k in ("香港", "日本", "新加坡", "台湾", "美国")):
            continue
        if any(bad in name for bad in ("下载专用", "x0.01", "x2", "免费")):
            continue
        candidates.append(name)
    print("Clash API: %s   策略组: %s   候选: %d"
          % (_api(), GROUP, len(candidates)), flush=True)

    results = []
    for name in candidates:
        try:
            switch(name)
            time.sleep(0.6)
            values = []
            for _ in range(3):
                value = probe_once()
                values.append(value)
                if value > 15:
                    break
            results.append((statistics.median(values),
                            max(values) - min(values), values, name))
            print("%6.2fs spread %5.2f  %s  %s"
                  % (results[-1][0], results[-1][1],
                     [round(v, 2) for v in values], name), flush=True)
        except Exception as exc:
            print("ERR %s: %s" % (name, str(exc)[:50]), flush=True)

    results.sort(key=lambda item: item[0] + item[1])
    print("\n=== TOP 5 (speed + stability) ===", flush=True)
    for median, spread, _values, name in results[:5]:
        print("med %5.2fs spread %5.2fs  %s" % (median, spread, name))
    if results:
        switch(results[0][3])
        print("\nSWITCHED TO: %s" % results[0][3], flush=True)


if __name__ == "__main__":
    main()
