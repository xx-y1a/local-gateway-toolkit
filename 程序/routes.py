# -*- coding: utf-8 -*-
"""Upstream route discovery for the Antigravity MITM gateway.

Why this file exists
--------------------
The toolkit must work on a machine whose proxy is unknown. Someone may run
Clash on 7890, Clash Verge on 7897, v2rayN on 10808 (SOCKS5), a corporate
HTTP proxy with credentials, or a TUN-mode client that exposes no port at all.

Instead of asking the user to change ports, discover a working route
automatically, pick the fastest, and remember it.

Guarantees:
  * stdlib only, no pip, no external binaries
  * never touches the user's system proxy settings, hosts file, or proxy config
  * the probe validates the real Google certificate, so a captive portal or a
    middlebox returning a fake page is never mistaken for a working route

Route kinds:
  direct://            no proxy (TUN / transparent mode, or overseas network)
  http://host:port     HTTP proxy, supports CONNECT + optional Basic auth
  socks5://host:port   SOCKS5 proxy, no-auth (v2rayN / ss / Nekoray)
"""
import base64
import json
import os
import queue
import re
import socket
import ssl
import struct
import threading
import time

PROBE_HOST = "cloudcode-pa.googleapis.com"
PROBE_PORT = 443

# Local proxy ports worth trying, most common first. 8899/7899 are ours and are
# deliberately excluded so the gateway never proxies into itself.
#
# Nobody's proxy is pinned: the point of this list is breadth, and whatever gets
# found first is remembered in 数据/state.json so the next start is instant.
COMMON_PORTS = [
    (7890, "http"),     # Clash / Clash for Windows mixed-port
    (7897, "http"),     # Clash Verge Rev default
    (7892, "http"),     # Clash Verge with a custom mixed-port (very common)
    (7893, "http"),
    (7894, "http"),
    (7895, "http"),
    (7896, "http"),
    (7898, "http"),
    (10809, "http"),    # v2rayN http inbound
    (10808, "socks5"),  # v2rayN socks inbound
    (1080, "socks5"),   # Shadowsocks / generic
    (1081, "http"),
    (2080, "socks5"),   # Nekoray / v2rayA
    (2081, "http"),
    (7891, "socks5"),   # Clash socks-port
    (6152, "http"),     # Surge
    (6153, "http"),
    (8888, "http"),     # Fiddler / generic
    (8889, "http"),
    (8118, "http"),     # Privoxy
    (20171, "http"),    # Hiddify / sing-box panels
    (20170, "socks5"),
    (20172, "http"),
    (10810, "http"),    # extra v2rayN inbound
    (10811, "socks5"),
    (7788, "http"),     # some airport clients
    (9910, "http"),
]

_STATE_CACHE = {"route": None, "ts": 0.0}


# --------------------------------------------------------------------------- #
# TLS trust store
# --------------------------------------------------------------------------- #
def _ca_bundles():
    """Candidate CA bundles on this machine, most likely first."""
    out = []
    try:
        import certifi  # optional
        out.append(certifi.where())
    except Exception:
        pass
    out.extend([
        "/etc/ssl/cert.pem",                        # macOS / LibreSSL
        "/etc/ssl/certs/ca-certificates.crt",       # Debian / Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",         # RHEL / Fedora
        "/opt/homebrew/etc/openssl@3/cert.pem",     # Homebrew (Apple Silicon)
        "/usr/local/etc/openssl@3/cert.pem",        # Homebrew (Intel)
        "/opt/homebrew/etc/ca-certificates/cert.pem",
    ])
    if os.name == "nt":
        out.extend([
            r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
            r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt",
        ])
    return [p for p in out if p and os.path.exists(p)]


def tls_context():
    """A TLS context that verifies properly even on a broken interpreter.

    python.org framework builds on macOS ship with an EMPTY trust store until
    the user runs ``Install Certificates.command``. Every probe then fails with
    CERTIFICATE_VERIFY_FAILED, all twenty candidates get marked unreachable, and
    the toolkit reports "no route works" while curl works fine next to it.

    Same class of problem on stripped Windows/embedded builds. So: if the default
    store is empty, load a real CA bundle from the OS.
    """
    ctx = ssl.create_default_context()
    try:
        if ctx.cert_store_stats().get("x509_ca", 0) > 0:
            return ctx
    except Exception:
        pass
    for bundle in _ca_bundles():
        try:
            ctx.load_verify_locations(bundle)
            if ctx.cert_store_stats().get("x509_ca", 0) > 0:
                break
        except Exception:
            continue
    # Our own gateway CA: when the interpreter cannot read the system store at
    # all, talking to 127.0.0.1:8899 would fail otherwise.
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        own = os.path.join(os.path.dirname(here), "证书", "ca.crt")
        if os.path.exists(own):
            ctx.load_verify_locations(own)
    except Exception:
        pass
    return ctx


def ca_count():
    """How many root CAs this interpreter trusts. 0 means TLS cannot work."""
    try:
        return int(tls_context().cert_store_stats().get("x509_ca", 0) or 0)
    except Exception:
        return 0


# --------------------------------------------------------------------------- #
# Route
# --------------------------------------------------------------------------- #
class Route(object):
    """One way to reach the internet from this machine."""

    __slots__ = ("kind", "host", "port", "user", "password", "latency", "source")

    def __init__(self, kind, host="", port=0, user="", password="", latency=None,
                 source="probe"):
        self.kind = kind
        self.host = host
        self.port = int(port or 0)
        self.user = user
        self.password = password
        self.latency = latency
        self.source = source

    # -- identity ---------------------------------------------------------- #
    def key(self):
        return (self.kind, self.host, self.port, self.user)

    def url(self):
        if self.kind == "direct":
            return "direct://"
        auth = ""
        if self.user:
            auth = "%s:%s@" % (self.user, self.password)
        return "%s://%s%s:%d" % (self.kind, auth, self.host, self.port)

    def describe(self):
        # Never print proxy credentials into logs/screenshots.
        if self.kind == "direct":
            return "direct (no proxy)"
        auth = "***@" if self.user else ""
        return "%s://%s%s:%d" % (self.kind, auth, self.host, self.port)

    def to_dict(self):
        d = {"kind": self.kind, "host": self.host, "port": self.port,
             "source": self.source}
        if self.latency is not None:
            d["latency_ms"] = round(self.latency * 1000)
        return d

    @staticmethod
    def parse(spec):
        """Parse 'direct', 'http://h:p', 'socks5://user:pass@h:p', '127.0.0.1:7890'."""
        if not spec:
            return None
        spec = spec.strip()
        if spec.lower() in ("direct", "direct://", "none", "off"):
            return Route("direct", source="explicit")
        if "://" not in spec:
            spec = "http://" + spec
        scheme, rest = spec.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("http", "https", "socks5", "socks"):
            return None
        scheme = "socks5" if scheme.startswith("socks") else "http"
        user = password = ""
        if "@" in rest:
            cred, rest = rest.rsplit("@", 1)
            if ":" in cred:
                user, password = cred.split(":", 1)
            else:
                user = cred
        host, _, port = rest.partition(":")
        try:
            port = int(port)
        except ValueError:
            port = 443 if scheme == "https" else 0
        if not host or not port:
            return None
        return Route(scheme, host, port, user, password, source="explicit")

    # -- transport --------------------------------------------------------- #
    def _http_connect(self, host, port, timeout):
        s = socket.create_connection((self.host, self.port), timeout)
        try:
            head = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n" % (host, port, host, port)
            if self.user:
                token = base64.b64encode(
                    ("%s:%s" % (self.user, self.password)).encode("utf-8")).decode("ascii")
                head += "Proxy-Authorization: Basic %s\r\n" % token
            head += "Proxy-Connection: keep-alive\r\n\r\n"
            s.sendall(head.encode("latin-1"))
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    raise OSError("proxy closed during CONNECT")
                resp += chunk
                if len(resp) > 65536:
                    raise OSError("proxy CONNECT response too large")
            first = resp.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            if " 200" not in first:
                raise OSError("proxy CONNECT refused: %s" % first)
            return s
        except Exception:
            try:
                s.close()
            except OSError:
                pass
            raise

    def _socks5_connect(self, host, port, timeout):
        s = socket.create_connection((self.host, self.port), timeout)
        try:
            s.sendall(b"\x05\x01\x00")           # ver 5, 1 method, no-auth
            if s.recv(2) != b"\x05\x00":
                raise OSError("socks5: no-auth method refused")
            name = host.encode("idna") if not _is_ip(host) else None
            if name is None:
                req = b"\x05\x01\x00\x01" + socket.inet_aton(host)
            else:
                req = b"\x05\x01\x00\x03" + bytes([len(name)]) + name
            req += struct.pack(">H", port)
            s.sendall(req)
            head = _recv_exact(s, 4)
            if head[1] != 0:
                raise OSError("socks5: connect failed code=%d" % head[1])
            atyp = head[3]
            if atyp == 1:
                _recv_exact(s, 6)
            elif atyp == 3:
                _recv_exact(s, _recv_exact(s, 1)[0] + 2)
            elif atyp == 4:
                _recv_exact(s, 18)
            return s
        except Exception:
            try:
                s.close()
            except OSError:
                pass
            raise

    def connect(self, host, port, timeout=25):
        """Return a socket already wired to host:port through this route."""
        if self.kind == "direct":
            s = socket.create_connection((host, port), timeout)
        elif self.kind == "http":
            s = self._http_connect(host, port, timeout)
        elif self.kind == "socks5":
            s = self._socks5_connect(host, port, timeout)
        else:
            raise OSError("unknown route kind: %r" % self.kind)
        s.settimeout(None)
        return s

    def connect_tls(self, host, timeout=25):
        """Open a verified TLS connection to host:443 through this route."""
        raw = self.connect(host, PROBE_PORT if False else 443, timeout)
        ctx = tls_context()
        try:
            return ctx.wrap_socket(raw, server_hostname=host)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise


def _is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            continue
    return False


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("socket closed")
        buf += chunk
    return buf


# --------------------------------------------------------------------------- #
# Probing
# --------------------------------------------------------------------------- #
def probe_detail(route, timeout=3.0):
    """(latency, error). latency is None when this route cannot reach Google.

    Three gates, and a route has to pass all of them:
      1. open a CONNECT tunnel to cloudcode-pa.googleapis.com:443
         (a plain web server on that port refuses CONNECT)
      2. complete a TLS handshake validated against the real Google certificate
         (captive portals, hijacked DNS and fake proxies die here)
      3. read the response head
         (a proxy that accepts CONNECT but forwards nowhere dies here)

    So the decision is never "port 7890 looks like Clash" - it is "this path
    really reached Google, right now, verified by certificate".
    """
    started = time.time()
    try:
        sock = route.connect_tls(PROBE_HOST, timeout)
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, str(exc)[:70])
    try:
        sock.settimeout(timeout)
        sock.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                      % PROBE_HOST).encode())
        first = sock.recv(64)
        if not first:
            return None, "connected but no response"
        return time.time() - started, ""
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, str(exc)[:70])
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe(route, timeout=3.0):
    """Round-trip ms if this route really reaches Google, else None."""
    latency, _err = probe_detail(route, timeout)
    return latency


def system_proxy():
    """Windows system proxy (HKCU Internet Settings), if enabled."""
    if os.name != "nt":
        return None
    try:
        import winreg
        path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            try:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            except OSError:
                return None
            if not enabled:
                return None
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except OSError:
                return None
    except Exception:
        return None
    if not server:
        return None
    server = str(server).strip()
    # "http=127.0.0.1:7890;https=127.0.0.1:7890" or "127.0.0.1:7890"
    candidate = server
    if "=" in server:
        parts = {}
        for item in server.split(";"):
            if "=" in item:
                k, v = item.split("=", 1)
                parts[k.strip().lower()] = v.strip()
        candidate = parts.get("https") or parts.get("http") or ""
    if not candidate:
        return None
    route = Route.parse(candidate)
    if route is None:
        return None
    route.source = "system-proxy"
    return route


def candidates(explicit=None):
    """Every route worth testing on this machine, best guess first."""
    out = []
    seen = set()

    def add(route):
        if route is None:
            return
        k = route.key()
        if k in seen:
            return
        if route.kind == "http" and route.host in ("127.0.0.1", "localhost") and route.port in (8899, 7899):
            return  # never proxy into ourselves
        seen.add(k)
        out.append(route)

    add(Route.parse(explicit))
    add(Route.parse(os.environ.get("AGP_UPSTREAM")))
    add(Route.parse(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")))
    add(Route.parse(os.environ.get("ALL_PROXY") or os.environ.get("all_proxy")))
    add(Route("direct", source="direct"))
    add(system_proxy())
    # Both protocols on every port: the same client may expose HTTP only, SOCKS
    # only, or a mixed port that speaks both. Guessing wrong makes a perfectly
    # good proxy look dead.
    for port, kind in COMMON_PORTS:
        add(Route(kind, "127.0.0.1", port, source="port-scan"))
        add(Route("socks5" if kind == "http" else "http",
                  "127.0.0.1", port, source="port-scan"))
    return out


def discover(timeout=2.5, explicit=None, verbose=False):
    """Probe all candidates concurrently; return [(latency, Route)] fastest first."""
    routes = candidates(explicit)
    box = queue.Queue()
    results = []
    lock = threading.Lock()
    best = [None]
    failures = []

    def work(route):
        latency, error = probe_detail(route, timeout)
        box.put((latency, route, error))

    threads = []
    for route in routes:
        t = threading.Thread(target=work, args=(route,), daemon=True)
        threads.append(t)
        t.start()

    deadline = time.time() + timeout + 1.5
    pending = len(threads)
    # A direct route that answers fast is almost always the best answer
    # (TUN mode), so return immediately instead of waiting for the stragglers.
    early_exit_after = time.time() + 1.6
    while pending > 0:
        remain = deadline - time.time()
        if remain <= 0:
            break
        try:
            latency, route, error = box.get(timeout=min(remain, 0.25))
        except queue.Empty:
            if best[0] is not None and time.time() > early_exit_after:
                break
            continue
        pending -= 1
        if latency is not None:
            route.latency = latency
            results.append((latency, route))
            if best[0] is None or latency < best[0][0]:
                best[0] = (latency, route)
            if verbose:
                print("  route ok %-30s %5.0f ms  [%s]"
                      % (route.describe(), latency * 1000, route.source))
        else:
            failures.append((route, error))
            if verbose:
                print("  route -- %-30s %s" % (route.describe(), error))

    results.sort(key=lambda item: item[0])
    return results


# --------------------------------------------------------------------------- #
# Resolve / failover (used by the MITM gateway)
# --------------------------------------------------------------------------- #
class Resolver(object):
    """Remembers the best route and hands out fresh ones when it dies."""

    def __init__(self, state_path=None, explicit=None, persist=True):
        self.state_path = state_path
        self.persist = persist
        self.explicit = explicit
        self._route = None
        self._pool = []
        self._lock = threading.Lock()
        self.epoch = 0

    # -- persistence ------------------------------------------------------- #
    def _load_state(self):
        if not self.state_path or not os.path.exists(self.state_path):
            return None
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                data = json.load(fh)
            spec = (data.get("route") or {}).get("url")
            return Route.parse(spec) if spec else None
        except Exception:
            return None

    def _save_state(self, route):
        if not self.state_path or not self.persist:
            return
        try:
            data = {}
            if os.path.exists(self.state_path):
                try:
                    with open(self.state_path, encoding="utf-8") as fh:
                        data = json.load(fh)
                except Exception:
                    data = {}
            data["route"] = route.to_dict()
            data["route"]["url"] = route.url()
            data["route_updated"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            with open(self.state_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

    # -- resolution -------------------------------------------------------- #
    def resolve(self, force=False, verbose=False):
        with self._lock:
            if self._route is not None and not force:
                return self._route

            cached = None if force else self._load_state()
            if cached is not None:
                latency = probe(cached, timeout=2.0)
                if latency is not None:
                    cached.latency = latency
                    cached.source = "cached"
                    self._route = cached
                    if verbose:
                        print("  route: %s (cached, %.0f ms)"
                              % (cached.describe(), latency * 1000))
                    return cached

            results = discover(explicit=self.explicit, verbose=verbose)
            if not results:
                self._route = None
                return None
            self._pool = [route for _, route in results]
            self._route = self._pool.pop(0)
            self._save_state(self._route)
            if verbose:
                print("  route: %s (%.0f ms, %d alternative(s))"
                      % (self._route.describe(), (self._route.latency or 0) * 1000,
                         len(self._pool)))
            return self._route

    def failover(self):
        """Current route died: promote the next known-good candidate."""
        with self._lock:
            while self._pool:
                route = self._pool.pop(0)
                if probe(route, timeout=2.0) is not None:
                    self._route = route
                    self.epoch += 1
                    self._save_state(route)
                    return route
            self._route = None
        return self.resolve(force=True)

    def current(self):
        return self._route


# --------------------------------------------------------------------------- #
# Raw HTTPS over any route (urllib cannot speak SOCKS5)
# --------------------------------------------------------------------------- #
def _try_dechunk(payload):
    """Decode a chunked body; (data, complete). complete=False means truncated."""
    out = bytearray()
    pos = 0
    while True:
        end = payload.find(b"\r\n", pos)
        if end < 0:
            return None, False
        try:
            size = int(payload[pos:end].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return None, False
        pos = end + 2
        if size == 0:
            return bytes(out), True
        if len(payload) < pos + size + 2:
            return None, False
        out += payload[pos:pos + size]
        pos += size + 2


def _dechunk(payload):
    data, _complete = _try_dechunk(payload)
    return data if data is not None else bytes(payload)


def https_request(route, host, path, method="GET", headers=None, body=None,
                  timeout=30):
    """Minimal HTTPS request that works over direct / HTTP / SOCKS5.

    Handles both framing styles. A peer may answer an intercepted (MITM) host
    with keep-alive + Content-Length; waiting for EOF there would hang forever,
    so the body is delimited by its own framing whenever one is present.

    Returns (status_code, response_header_text, body_bytes).
    """
    raw = route.connect(host, 443, timeout)
    tls = None
    try:
        ctx = tls_context()
        tls = ctx.wrap_socket(raw, server_hostname=host)
        # connect() hands back a blocking socket (long-lived gateways need it).
        # Request/response calls must not inherit that.
        tls.settimeout(timeout)

        lines = {"Host": host, "Connection": "close", "Accept-Encoding": "identity"}
        if headers:
            for k, v in headers.items():
                lines[k] = v
        payload = body or b""
        if payload:
            lines["Content-Length"] = str(len(payload))
        head = "%s %s HTTP/1.1\r\n" % (method, path)
        head += "".join("%s: %s\r\n" % (k, v) for k, v in lines.items())
        head += "\r\n"
        tls.sendall(head.encode("latin-1") + payload)

        buf = b""
        head_text = None
        resp_body = b""
        length = None
        chunked = False
        while True:
            try:
                chunk = tls.recv(65536)
            except (TimeoutError, socket.timeout):
                break
            if not chunk:
                break
            buf += chunk
            if head_text is None and b"\r\n\r\n" in buf:
                head_bytes, _, buf = buf.partition(b"\r\n\r\n")
                head_text = head_bytes.decode("latin-1", "replace")
                low = head_text.lower()
                if "transfer-encoding: chunked" in low:
                    chunked = True
                else:
                    match = re.search(r"content-length:\s*(\d+)", low)
                    if match:
                        length = int(match.group(1))
            if head_text is None:
                continue
            if chunked:
                data, complete = _try_dechunk(buf)
                if complete:
                    resp_body = data
                    break
            elif length is not None:
                if len(buf) >= length:
                    resp_body = buf[:length]
                    break
            elif buf:
                resp_body = buf  # no framing info: EOF is the only boundary

        if head_text is None:
            head_text = buf.decode("latin-1", "replace")
            resp_body = b""
        elif chunked and not resp_body:
            data, _complete = _try_dechunk(buf)
            resp_body = data or b""
        elif length is None and not chunked and not resp_body:
            resp_body = buf

        status = 0
        try:
            status = int(head_text.split("\r\n", 1)[0].split()[1])
        except (IndexError, ValueError):
            pass
        return status, head_text, resp_body
    finally:
        for sock in (tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


if __name__ == "__main__":
    total = len(candidates())
    print("探测 %d 条候选线路 ..." % total)
    print()
    started = time.time()
    found = discover(verbose=True)
    print()
    print("-" * 66)
    if not found:
        print("没有一条线路能到达 Google。")
        print()
        print("如果你本来就没有代理软件：这个工具包帮不了你——")
        print("Antigravity 需要一条能访问 Google 的网络，这不是工具包能变出来的。")
        print()
        print("如果有代理软件但连不上，按上面的原因排查：")
        print("  ConnectionRefused  -> 那个端口没开（软件没启动 / 端口不是这个）")
        print("  timeout            -> 端口是开的，但转发不出去（节点没选 / 节点挂了）")
        print("  CERTIFICATE_VERIFY -> 证书校验失败（被劫持，或这个 Python 缺根证书）")
        print("  connected but no response -> 认了 CONNECT 但转发失败（多半是节点问题）")
        raise SystemExit(10)
    for latency, route in found:
        print("  %6.0f ms  %-30s [%s]"
              % (latency * 1000, route.describe(), route.source))
    print()
    print("最快: %s   （用时 %.1f 秒）" % (found[0][1].describe(), time.time() - started))
