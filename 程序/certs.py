# -*- coding: utf-8 -*-
"""Generate a per-machine local CA and leaf certificate, stdlib only.

The open-source tree ships no private key. On first --apply/--auto run this
module creates 数据/证书/{ca.crt,ca.key,site.crt,site.key} on the user's own
machine. Deleting 数据/ therefore also deletes the CA key material.

Only RSA-2048 + SHA256withRSA is implemented, which is all the gateway needs.
"""
import base64
import datetime
import hashlib
import os
import secrets

HOSTS = ("cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com")


def _len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _set(*parts):
    return _tlv(0x31, b"".join(parts))


def _int(n):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _oid(*nums):
    out = bytes([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


def _utf8(s):
    return _tlv(0x0C, s.encode("utf-8"))


def _ia5(s):
    return _tlv(0x16, s.encode("ascii"))


def _bool(v):
    return _tlv(0x01, b"\xff" if v else b"\x00")


def _bitstring(body):
    return _tlv(0x03, b"\x00" + body)


def _octet(body):
    return _tlv(0x04, body)


def _explicit(n, body):
    return _tlv(0xA0 + n, body)


def _utctime(dt):
    return _tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _name(cn):
    return _seq(_set(_seq(_oid(2, 5, 4, 3), _utf8(cn))))


_SHA256_RSA = _seq(_oid(1, 2, 840, 113549, 1, 1, 11), _tlv(0x05, b""))
_RSA_ENC = _seq(_oid(1, 2, 840, 113549, 1, 1, 1), _tlv(0x05, b""))


def _is_probable_prime(n, rounds=16):
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(n):
            return n


def _rsa_keypair(bits=2048):
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError:
            continue
        return {
            "n": p * q, "e": e, "d": d, "p": p, "q": q,
            "dp": d % (p - 1), "dq": d % (q - 1), "qinv": pow(q, -1, p),
        }


def _private_key_pem(key):
    der = _seq(_int(0), _int(key["n"]), _int(key["e"]), _int(key["d"]),
               _int(key["p"]), _int(key["q"]), _int(key["dp"]),
               _int(key["dq"]), _int(key["qinv"]))
    return _pem("RSA PRIVATE KEY", der)


def _pem(label, der):
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (
        label, "\n".join(lines), label)


def _sign(tbs, key):
    digest = hashlib.sha256(tbs).digest()
    digest_info = _seq(_seq(_oid(2, 16, 840, 1, 101, 3, 4, 2, 1),
                            _tlv(0x05, b"")), _octet(digest))
    size = (key["n"].bit_length() + 7) // 8
    pad = b"\xff" * (size - len(digest_info) - 3)
    em = b"\x00\x01" + pad + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), key["d"], key["n"])
    return sig.to_bytes(size, "big")


def _certificate(subject_cn, subject_key, issuer_cn, issuer_key, days,
                 is_ca, hosts=()):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    not_before = now - datetime.timedelta(days=1)
    not_after = now + datetime.timedelta(days=days)
    spki = _seq(_RSA_ENC, _bitstring(_seq(_int(subject_key["n"]),
                                          _int(subject_key["e"]))))
    extensions = [
        _seq(_oid(2, 5, 29, 19), _bool(True),
             _octet(_seq(_bool(True)) if is_ca else _seq())),
        _seq(_oid(2, 5, 29, 15), _bool(True),
             _octet(_bitstring(b"\x06" if is_ca else b"\x80"))),
    ]
    if hosts:
        san = _seq(*[_tlv(0x82, h.encode("ascii")) for h in hosts])
        extensions.append(_seq(_oid(2, 5, 29, 17), _octet(san)))
    if not is_ca:
        extensions.append(_seq(
            _oid(2, 5, 29, 37),
            _octet(_seq(_oid(1, 3, 6, 1, 5, 5, 7, 3, 1)))))
    tbs = _seq(
        _explicit(0, _int(2)),
        _int(secrets.randbits(63) + 1),
        _SHA256_RSA,
        _name(issuer_cn),
        _seq(_utctime(not_before), _utctime(not_after)),
        _name(subject_cn),
        spki,
        _explicit(3, _seq(*extensions)),
    )
    return _pem("CERTIFICATE",
                _seq(tbs, _SHA256_RSA, _bitstring(_sign(tbs, issuer_key))))


def ensure_certificates(cert_dir):
    """Create CA + leaf under cert_dir if missing. Returns (created, paths)."""
    os.makedirs(cert_dir, exist_ok=True)
    paths = {name: os.path.join(cert_dir, name)
             for name in ("ca.crt", "ca.key", "site.crt", "site.key")}
    if all(os.path.exists(p) for p in paths.values()):
        return False, paths
    ca_key = _rsa_keypair()
    leaf_key = _rsa_keypair()
    ca_pem = _certificate("Antigravity Local Dev CA", ca_key,
                          "Antigravity Local Dev CA", ca_key, 3650, True)
    leaf_pem = _certificate(HOSTS[0], leaf_key,
                            "Antigravity Local Dev CA", ca_key, 825,
                            False, HOSTS)
    for path, text in ((paths["ca.crt"], ca_pem),
                       (paths["ca.key"], _private_key_pem(ca_key)),
                       (paths["site.crt"], leaf_pem),
                       (paths["site.key"], _private_key_pem(leaf_key))):
        with open(path, "w", encoding="ascii", newline="\n") as fh:
            fh.write(text)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return True, paths
