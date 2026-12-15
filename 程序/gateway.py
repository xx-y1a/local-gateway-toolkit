#!/usr/bin/env python3
"""Selective HTTPS MITM for Antigravity eligibility responses.

Listens on 127.0.0.1:8899 as an HTTP proxy. CONNECT to the two Cloud Code
hosts is TLS-intercepted with a locally trusted CA; every other request is
tunnelled unchanged to the upstream proxy (Clash at 127.0.0.1:7890).
For v1internal:loadCodeAssist, the response JSON is rewritten so the client
sees an eligible free tier instead of UNSUPPORTED_LOCATION.
"""
import json
import os
import socket
import ssl
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import routes  # noqa: E402  (local module, stdlib only)

DATA_DIR = os.path.join(ROOT, "数据")
CERT_DIR = os.path.join(DATA_DIR, "证书")
try:
    os.makedirs(DATA_DIR, exist_ok=True)
except OSError:
    pass

LEAF_CERT = os.path.join(CERT_DIR, "site.crt")
LEAF_KEY = os.path.join(CERT_DIR, "site.key")
LOG = os.path.join(DATA_DIR, "mitm.log")
STATE = os.environ.get("AGP_STATE") or os.path.join(DATA_DIR, "state.json")

LOG_MAX_BYTES = 8 * 1024 * 1024
CACHE_MAX_ENTRIES = 256
_log_lines = 0

# The listening port is negotiable: 8899 first, then the next free ones.
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = int(os.environ.get("AGP_MITM_PORT") or 8899)
INTERCEPT_HOSTS = {
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
}

_log_lock = threading.Lock()

# Cache rewritten loadCodeAssist responses keyed by (host, request body).
# The verdict is stable for minutes; serving from cache avoids the multi-second
# upstream TLS round trip that was tripping the client's ~3s deadline.
_elig_cache = {}
# Generic response cache for every intercepted cloudcode request. Each upstream
# call opens a fresh TLS connection through Clash (1-3s), so concurrent
# follow-up calls (listExperiments, fetchAvailableModels, ...) blow the client's
# ~3s context deadline. Caching identical requests makes them instant.
_resp_cache = {}
_cache_lock = threading.Lock()
CACHE_TTL = 600
# Idle lifetime of a pooled upstream connection. Google drops idle keep-alive
# sockets on its own schedule; reusing one of those produces a silent EOF.
POOL_IDLE_MAX = 20.0


def _cache_trim():
    """Keep both response caches bounded (they used to grow forever)."""
    with _cache_lock:
        for store in (_resp_cache, _elig_cache):
            if len(store) > CACHE_MAX_ENTRIES:
                keep = sorted(store.items(), key=lambda kv: kv[1][0])[
                    -(CACHE_MAX_ENTRIES // 2):]
                store.clear()
                store.update(keep)
                log(f"cache trimmed to {len(store)} entries")

# Upstream TLS connection pool: reuse one connection per host so follow-up
# calls skip the 1-3s CONNECT+TLS handshake that blew the client's 3s deadline.
_upstream_pool = {}
_pool_lock = threading.Lock()

# The upstream is discovered at runtime, never hardcoded: this machine may run
# Clash, Clash Verge, v2rayN (SOCKS5), a corporate proxy, or a TUN-mode client
# that needs no proxy at all. AGP_ROUTE may pin a specific one.
_RESOLVER = None
_resolver_lock = threading.Lock()


def resolver():
    global _RESOLVER
    if _RESOLVER is None:
        with _resolver_lock:
            if _RESOLVER is None:
                _RESOLVER = routes.Resolver(
                    state_path=STATE,
                    explicit=os.environ.get("AGP_ROUTE") or None)
    return _RESOLVER


def clear_pool():
    """Drop pooled upstream connections (after a route change)."""
    with _pool_lock:
        for entry in _upstream_pool.values():
            try:
                entry[1].close()
            except OSError:
                pass
        _upstream_pool.clear()


def publish_state(**fields):
    try:
        data = {}
        if os.path.exists(STATE):
            try:
                with open(STATE, encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                data = {}
        data.update(fields)
        with open(STATE, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass


class IncompleteResponse(Exception):
    """Upstream closed before the whole body arrived.

    Such a response must never be cached: a half body stored in the response
    cache is then served back for the full CACHE_TTL no matter how often the
    client retries, which looks exactly like "this endpoint always fails".
    """


def read_http_response(sock):
    """Read exactly one HTTP response; refuse to return a truncated body."""
    sock.settimeout(12)
    head = b""
    while b"\r\n\r\n" not in head:
        c = sock.recv(4096)
        if not c:
            raise IncompleteResponse("closed before response headers")
        head += c
        if len(head) > 262144:
            raise IncompleteResponse("response headers too large")
    rhead, rest = head.split(b"\r\n\r\n", 1)
    htext = rhead.decode("latin-1")
    log(f"response head: {htext!r}")
    length = None
    chunked = False
    for ln in htext.split("\r\n")[1:]:
        low = ln.lower()
        if low.startswith("content-length:"):
            try:
                length = int(ln.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif low.startswith("transfer-encoding:") and "chunked" in low:
            chunked = True
    if chunked:
        log(f"reading chunked body, first={len(rest)} bytes")
        result, complete = read_chunked(sock, rest)
        log(f"chunked done, {len(result)} bytes, complete={complete}")
        if not complete:
            raise IncompleteResponse("chunked body truncated at %d bytes" % len(result))
        return rhead, result
    if length is not None:
        body = bytearray(rest)
        while len(body) < length:
            c = sock.recv(min(65536, length - len(body)))
            if not c:
                break
            body += c
        if len(body) < length:
            raise IncompleteResponse(
                "content-length body truncated at %d/%d bytes" % (len(body), length))
        return rhead, bytes(body[:length])
    # no length, no chunked: the only safe boundary is EOF. Keep a short
    # timeout so a keep-alive upstream cannot block us forever.
    body = bytearray(rest)
    try:
        while True:
            c = sock.recv(65536)
            if not c:
                break
            body += c
    except socket.timeout:
        pass
    return rhead, bytes(body)


def read_chunked(sock, first):
    """Parse an HTTP/1.1 chunked body. Returns (data, complete)."""
    out = bytearray()
    buf = bytearray(first)
    while True:
        # find CRLF terminating the chunk-size line
        while b"\r\n" not in buf:
            c = sock.recv(4096)
            if not c:
                return bytes(out), False
            buf += c
        eol = buf.find(b"\r\n")
        size_line = bytes(buf[:eol]).split(b";", 1)[0].decode("ascii", "replace").strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            return bytes(out), False
        del buf[:eol + 2]
        if size == 0:
            return bytes(out), True
        need = size + 2  # chunk data + trailing CRLF
        while len(buf) < need:
            c = sock.recv(min(65536, need - len(buf)))
            if not c:
                return bytes(out), False
            buf += c
        out += buf[:size]
        del buf[:need]


def pool_acquire(host):
    """Take a pooled upstream connection, or open a fresh one.

    Google closes idle keep-alive connections without telling us. Writing the
    next request into such a corpse and then reading nothing back is exactly the
    'fetchUserInfo: EOF' class of failure, so anything older than POOL_IDLE_MAX
    is closed here instead of being reused.
    """
    with _pool_lock:
        entry = _upstream_pool.pop(host, None)
    if entry is not None:
        stamp, conn = entry
        if time.time() - stamp < POOL_IDLE_MAX:
            return conn
        try:
            conn.close()
        except OSError:
            pass
        log(f"pool[{host}]: dropped idle connection ({time.time()-stamp:.0f}s)")
    return upstream_tls(host)


def pool_release(host, conn):
    if conn is None:
        return
    with _pool_lock:
        old = _upstream_pool.get(host)
        if old is not None and old[1] is not conn:
            try:
                old[1].close()
            except OSError:
                pass
        _upstream_pool[host] = (time.time(), conn)


def log(msg):
    global _log_lines
    line = f"{threading.current_thread().name}: {msg}"
    with _log_lock:
        try:
            print(line, flush=True)
        except Exception:
            pass  # a GBK console must never take the gateway down
        try:
            _log_lines += 1
            if _log_lines % 500 == 0:
                _rotate_log()
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def _rotate_log():
    """Keep mitm.log bounded; one generation is enough for diagnosis."""
    try:
        if os.path.getsize(LOG) > LOG_MAX_BYTES:
            os.replace(LOG, LOG + ".1")
    except OSError:
        pass


def read_line(sock):
    """Read exactly one CRLF-terminated line, byte by byte (no over-read)."""
    buf = bytearray()
    while True:
        c = sock.recv(1)
        if not c:
            raise EOFError("socket closed during line read")
        buf += c
        if len(buf) >= 2 and buf[-2:] == b"\r\n":
            return bytes(buf[:-2])


def read_http_message(sock):
    """Read an HTTP request: start line + headers + content-length body.

    Reads headers byte-by-byte so no client bytes are consumed past the
    header terminator. Returns (method, target, headers, body).
    """
    line = read_line(sock)
    parts = line.decode("latin-1").split(" ", 2)
    if len(parts) < 3:
        raise ValueError(f"bad request line: {line!r}")
    method, target, _ = parts
    headers = {}
    while True:
        line = read_line(sock)
        if not line:
            break
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    te = headers.get("transfer-encoding", "").lower()
    length = int(headers.get("content-length", "0") or 0)
    body = b""
    if "chunked" in te:
        body, complete = read_chunked(sock, b"")
        if not complete:
            raise IncompleteResponse("request body truncated")
    elif length > 0:
        while len(body) < length:
            c = sock.recv(length - len(body))
            if not c:
                break
            body += c
    return method, target, headers, body


def build_request_head(method, target, host, headers, body, connection="keep-alive",
                       gzip_body=None):
    """Build upstream request head, normalizing body framing to Content-Length.

    If gzip_body is provided it is the already-gzipped wire body; the head
    then advertises Content-Encoding: gzip and its length.
    """
    clean = {k: v for k, v in headers.items()
             if k not in ("proxy-connection", "connection", "accept-encoding",
                          "host", "transfer-encoding", "content-length",
                          "content-encoding")}
    wire = gzip_body if gzip_body is not None else body
    req = f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n"
    for k, v in clean.items():
        req += f"{k}: {v}\r\n"
    req += f"Content-Length: {len(wire)}\r\n"
    if gzip_body is not None:
        req += "Content-Encoding: gzip\r\n"
    req += "Accept-Encoding: identity\r\n"
    req += f"Connection: {connection}\r\n\r\n"
    return req.encode("latin-1")


def gzip_if_large(body, threshold=2048):
    """Return gzipped bytes when it materially helps, else None."""
    if len(body) < threshold:
        return None
    try:
        import gzip as _gz
        gz = _gz.compress(body, compresslevel=6, mtime=0)
        if len(gz) < len(body) * 0.9:  # only if >=10% smaller
            return gz
    except Exception:
        pass
    return None


def pump(src, dst, tag):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError as e:
        log(f"pump[{tag}] ended: {type(e).__name__}: {e}")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def decode_chunked(body):
    """Decode an HTTP/1.1 chunked-encoded body into raw bytes."""
    out = bytearray()
    pos = 0
    try:
        while pos < len(body):
            eol = body.index(b"\r\n", pos)
            size_line = body[pos:eol].split(b";", 1)[0].decode("ascii").strip()
            size = int(size_line, 16)
            pos = eol + 2
            if size == 0:
                break
            out += body[pos:pos + size]
            pos += size + 2  # skip trailing CRLF after chunk data
    except (ValueError, IndexError):
        return body
    return bytes(out)


def rewrite_eligibility(body):
    try:
        j = json.loads(body)
    except Exception:
        return body, False
    if "ineligibleTiers" not in j and "currentTier" not in j:
        return body, False

    ineligible = j.get("ineligibleTiers")
    if ineligible:
        j["ineligibleTiers"] = [
            t for t in ineligible if t.get("reasonCode") != "UNSUPPORTED_LOCATION"
        ]
    if not j.get("currentTier"):
        allowed = j.get("allowedTiers") or []
        chosen = next((t for t in allowed if t.get("id") == "free-tier"), None)
        chosen = chosen or (allowed[0] if allowed else None)
        if chosen:
            j["currentTier"] = dict(chosen)
        else:
            j["currentTier"] = {
                "id": "free-tier",
                "name": "Antigravity",
                "description": "Local development",
                "isDefault": True,
            }
    if not j.get("allowedTiers"):
        j["allowedTiers"] = [dict(j["currentTier"])]
    if not j.get("cloudaicompanionProject"):
        j["cloudaicompanionProject"] = "aicode-consumers"
    return json.dumps(j, separators=(",", ":")).encode(), True


def upstream_tls(host):
    """Open a verified TLS connection to host through whatever route works.

    The route is discovered once (ag_proxy) and remembered; if it dies mid-run
    we fail over to the next known-good candidate and retry once.
    """
    res = resolver()
    route = res.resolve()
    if route is None:
        log("no upstream route available (is the proxy running?)")
        return None
    for attempt in (0, 1):
        try:
            return route.connect_tls(host)
        except Exception as e:
            log(f"upstream {route.describe()} failed: {type(e).__name__}: {str(e)[:100]}")
            if attempt == 0:
                clear_pool()
                route = res.failover()
                if route is None:
                    return None
                log(f"upstream switched to {route.describe()}")
    return None


def handle_intercept(client, host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(LEAF_CERT, LEAF_KEY)
    try:
        with ctx.wrap_socket(client, server_side=True) as local:
            log(f"TLS established for {host}")
            while True:
                try:
                    method, target, headers, body = read_http_message(local)
                except (EOFError, OSError, ValueError):
                    break
                is_elig = "loadCodeAssist" in target
                changed = False
                # Streaming endpoints (SSE) must be relayed byte-by-byte in
                # real time. Buffering until EOF trips the 12s read timeout and
                # kills the stream (Model unavailable / retry). We cannot reuse
                # the pooled connection here, so open a dedicated upstream.
                if "streamGenerateContent" in target or "stream" in target.lower():
                    log(f"STREAM relay: {target.split(chr(63))[0][:70]}")
                    self_up = upstream_tls(host)
                    if self_up is None:
                        break
                    try:
                        _gz = gzip_if_large(body)
                        _wire = _gz if _gz is not None else body
                        self_up.sendall(build_request_head(method, target, host, headers, body, "close", gzip_body=_gz) + _wire)
                        t1 = threading.Thread(target=pump, args=(self_up, local, "stream_u2c"), daemon=True)
                        t1.start()
                        # client -> upstream for the duration of the stream
                        try:
                            while True:
                                b = local.recv(65536)
                                if not b:
                                    break
                                self_up.sendall(b)
                        except OSError:
                            pass
                        t1.join(timeout=120)
                    except OSError as e:
                        log(f"stream relay error: {e}")
                    finally:
                        try:
                            self_up.close()
                        except OSError:
                            pass
                    break
                log(f"{method} {target.split(chr(63))[0][:80]} ({len(body)} bytes body)")

                cache_key = (host, method, target, body,
                             headers.get("authorization", ""),
                             headers.get("x-goog-api-client", ""))
                with _cache_lock:
                    hit = _resp_cache.get(cache_key)
                    elig_hit = _elig_cache.get(cache_key) if is_elig else None
                use = elig_hit or hit
                if use and time.time() - use[0] < CACHE_TTL:
                    tag = "served from cache" if use is hit else "served from eligibility cache"
                    log(f"{target.split('?')[0][:40]}: {tag}")
                    local.sendall(use[1])
                    continue

                # Fetch with up to 3 attempts. A pooled connection that Google
                # silently closed, or a body that arrived truncated, must never
                # reach the client and must never be cached - only a complete
                # response is allowed to continue past here.
                rhead = rbody = None
                last_err = None
                for attempt in range(3):
                    up = pool_acquire(host)
                    if up is None:
                        last_err = "no upstream connection"
                        break
                    try:
                        up.sendall(build_request_head(method, target, host, headers, body) + body)
                        rhead, rbody = read_http_response(up)
                        pool_release(host, up)
                        up = None
                        break
                    except (OSError, EOFError, IncompleteResponse) as e:
                        last_err = "%s: %s" % (type(e).__name__, str(e)[:80])
                        log(f"upstream attempt {attempt+1}/3 failed: {last_err}")
                        try:
                            up.close()
                        except OSError:
                            pass
                        up = None
                        clear_pool()      # a dead pool poisons every next call
                        if attempt < 2:
                            time.sleep(0.15)
                if rhead is None:
                    log(f"upstream gave up: {last_err}")
                    try:
                        local.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                                      b"Content-Length: 0\r\n\r\n")
                    except OSError:
                        pass
                    break
                if b"\r\n\r\n" not in rhead and not rhead.startswith(b"HTTP/"):
                    log("malformed upstream response")
                    break
                head_text = rhead.decode("latin-1")
                # read_http_response already decoded chunked framing and returns
                # the raw head (which may still advertise Transfer-Encoding).
                # Keep the client-facing connection alive so Go can reuse it
                # for follow-up requests (closing it caused spurious EOF).
                # Alt-Svc is stripped so it won't switch to HTTP/3 direct.
                drop = ("alt-svc:", "alt-protocol:", "connection:", "keep-alive:", "transfer-encoding:")
                head_lines = [
                    ln for ln in head_text.split("\r\n")
                    if not ln.lower().startswith(drop)
                ]
                head_text = "\r\n".join(head_lines) + "\r\nConnection: keep-alive"
                if is_elig:
                    newbody, changed = rewrite_eligibility(rbody)
                    log(f"loadCodeAssist: rewritten={changed} ({len(rbody)}->{len(newbody)} bytes)")
                    if changed:
                        rbody = newbody
                if "retrieveUserQuotaSummary" in target:
                    # Only overwrite the quota snapshot on a real 200 response.
                    # A stray 403 (e.g. from a manual probe on the wrong host)
                    # must not destroy the last good snapshot the UI fetched.
                    if rhead.startswith(b"HTTP/1.1 200") or b" 200 " in rhead[:40]:
                        dump = os.path.join(DATA_DIR, "last_quota.txt")
                        with open(dump, "wb") as df:
                            df.write(head_text.encode("latin-1") + b"\r\n\r\n" + rbody)
                        log("dumped quota response (200)")
                # Always set a correct Content-Length (chunked was removed).
                hl = head_text.split("\r\n")
                out2 = [hl[0]]
                has_cl = False
                for ln in hl[1:]:
                    if ln.lower().startswith("content-length:"):
                        out2.append(f"Content-Length: {len(rbody)}")
                        has_cl = True
                    else:
                        out2.append(ln)
                if not has_cl:
                    out2.insert(1, f"Content-Length: {len(rbody)}")
                head_text = "\r\n".join(out2)
                rhead = head_text.encode("latin-1")
                final_response = rhead + b"\r\n\r\n" + rbody
                with _cache_lock:
                    if is_elig and changed:
                        _elig_cache[cache_key] = (time.time(), final_response)
                        log("loadCodeAssist: cached rewritten response")
                    elif rhead.startswith(b"HTTP/1.1 200"):
                        _resp_cache[cache_key] = (time.time(), final_response)
                if len(_resp_cache) > CACHE_MAX_ENTRIES or len(_elig_cache) > CACHE_MAX_ENTRIES:
                    _cache_trim()
                local.sendall(final_response)
                # Do not break on a client "Connection: close": we reply with
                # keep-alive, and Go often pipelines the next request immediately.
                # Breaking here handed it an EOF on the next read.
    except ssl.SSLError as e:
        log(f"SSL error (CA installed?): {e}")
    except OSError as e:
        log(f"intercept error: {type(e).__name__}: {e}")
    except Exception as e:
        # Anything not caught here kills the handler thread silently and the
        # client waits forever with no clue. Log it and keep the process sane.
        log(f"intercept crashed: {type(e).__name__}: {e}")
        import traceback
        log("traceback: " + " | ".join(traceback.format_exc().splitlines()[-4:]))
        try:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def handle_client(client):
    try:
        method, target, headers, _ = read_http_message(client)
    except Exception as e:
        log(f"bad request: {e}")
        client.close()
        return
    log(f"{method} {target}")
    if method != "CONNECT":
        client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
        client.close()
        return
    host = target.split(":")[0].lower()
    port = int(target.split(":")[1]) if ":" in target else 443
    if host in INTERCEPT_HOSTS:
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        handle_intercept(client, host)
    else:
        # Plain tunnel: open the same destination through the discovered route
        # and splice the two sockets together. We answer CONNECT ourselves
        # because the upstream may be direct, HTTP or SOCKS5.
        res = resolver()
        route = res.resolve()
        up = None
        if route is not None:
            for attempt in (0, 1):
                try:
                    up = route.connect(host, port, timeout=25)
                    break
                except Exception as e:
                    log(f"tunnel {target} via {route.describe()} failed: {str(e)[:80]}")
                    up = None
                    if attempt == 0:
                        route = res.failover()
                        if route is None:
                            break
        if up is None:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            client.close()
            return
        try:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            t1 = threading.Thread(target=pump, args=(client, up, "c2u"), daemon=True)
            t2 = threading.Thread(target=pump, args=(up, client, "u2c"), daemon=True)
            t1.start(); t2.start(); t1.join(); t2.join()
        except OSError as e:
            log(f"forward CONNECT error {target}: {e}")
        finally:
            try:
                up.close()
            except OSError:
                pass
            client.close()


def _port_free(port, host=LISTEN_HOST):
    """Is the port bindable right now?

    SO_REUSEADDR matters: right after a restart the old socket sits in
    TIME_WAIT, a plain bind() fails, and the gateway would conclude "port taken"
    and drift to 8900 - while Antigravity still points at 8899. That single
    detail used to break the whole chain with no error anywhere.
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


def main():
    # The port never drifts: the client already baked --proxy-server=... into
    # its own command line, so listening somewhere else is worse than failing.
    port = LISTEN_PORT

    route = resolver().resolve(verbose=True)
    log("MITM listening on %s:%d | upstream=%s | intercept=%s"
        % (LISTEN_HOST, port, route.describe() if route else "NONE",
           sorted(INTERCEPT_HOSTS)))
    _rotate_log()
    publish_state(mitm_port=port,
                  mitm_started=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                  route=dict(route.to_dict(), url=route.url()) if route else None)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((LISTEN_HOST, port))
    except OSError as e:
        log(f"bind failed on {port}: {e}")
        publish_state(mitm_error=f"bind failed on {port}: {e}")
        return 1
    srv.listen(128)

    while True:
        try:
            client, _ = srv.accept()
        except OSError as e:
            log(f"accept error: {type(e).__name__}: {e}")
            time.sleep(0.5)
            continue
        try:
            threading.Thread(target=handle_client, args=(client,), daemon=True).start()
        except Exception as e:
            log(f"thread spawn failed: {type(e).__name__}: {e}")
            try:
                client.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()
