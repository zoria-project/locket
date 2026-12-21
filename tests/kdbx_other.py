"""A KeePass file read and written by other means than LOCKET's: Python's cryptography and argon2 libraries, straight from
the format's description. What one writes the other must read."""
import base64, gzip, hashlib, hmac, os, struct
import xml.etree.ElementTree as ET
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES, CHACHA = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff"), bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
A2D, A2ID = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c"), bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
AESKDF = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
sha = lambda b: hashlib.sha256(b).digest()
sha5 = lambda b: hashlib.sha512(b).digest()


def composite(password, keyfile=None):
    return sha((sha(password.encode()) if password is not None else b"") + (keyfile or b""))


def chacha(key, nonce):
    return Cipher(algorithms.ChaCha20(key, b"\0\0\0\0" + nonce), None).encryptor()


def derive(k, comp):
    if k["$UUID"] == AESKDF:
        e = Cipher(algorithms.AES(k["S"]), modes.ECB()).encryptor()
        for _ in range(k["R"]):
            comp = e.update(comp)
        return sha(comp)
    return hash_secret_raw(comp, k["S"], k["I"], k["M"] // 1024, k["P"], 32, Type.ID if k["$UUID"] == A2ID else Type.D)


def block(i, base):
    return sha5(struct.pack("<Q", i) + base)


def read(data, comp):
    assert data[:12] == struct.pack("<III", 0x9AA2D903, 0xB54BFB67, 0x00040000)
    at, h = 12, {}
    while True:
        t, n = struct.unpack_from("<BI", data, at)
        h[t] = data[at + 5:at + 5 + n]
        at += 5 + n
        if t == 0:
            break
    head = data[:at]
    k, p = {}, 2
    while h[11][p]:
        t, n = struct.unpack_from("<Bi", h[11], p); p += 5
        name = h[11][p:p + n].decode(); p += n
        n, = struct.unpack_from("<i", h[11], p); p += 4
        v = h[11][p:p + n]; p += n
        k[name] = {4: lambda: struct.unpack("<I", v)[0], 5: lambda: struct.unpack("<Q", v)[0], 0x42: lambda: v}[t]()
    key = derive(k, comp)
    base = sha5(h[4] + key + b"\1")
    assert data[at:at + 32] == sha(head)
    assert data[at + 32:at + 64] == hmac.digest(block(2 ** 64 - 1, base), head, "sha256")
    at, i, body = at + 64, 0, b""
    while True:
        mac, n = data[at:at + 32], struct.unpack_from("<I", data, at + 32)[0]
        d = data[at + 36:at + 36 + n]
        assert mac == hmac.digest(block(i, base), struct.pack("<QI", i, n) + d, "sha256")
        at, i = at + 36 + n, i + 1
        if not n:
            break
        body += d
    assert at == len(data)
    master = sha(h[4] + key)
    if h[2] == CHACHA:
        body = chacha(master, h[7]).update(body)
    else:
        body = Cipher(algorithms.AES(master), modes.CBC(h[7])).decryptor().update(body)
        body = body[:-body[-1]]
    if struct.unpack("<I", h[3])[0]:
        body = gzip.decompress(body)
    at, inner, files = 0, {}, []
    while True:
        t, n = struct.unpack_from("<BI", body, at)
        v = body[at + 5:at + 5 + n]
        at += 5 + n
        if t == 0:
            break
        if t == 3:
            files.append(v[1:])
        else:
            inner[t] = v
    assert inner[1] == b"\3\0\0\0"
    s = sha5(inner[2])
    stream = chacha(s[:32], s[32:44])
    doc = ET.fromstring(body[at:])
    for v in doc.iter("Value"):
        if v.get("Protected") == "True":
            v.text = stream.update(base64.b64decode(v.text or "")).decode()
    return doc, files, k


def write(xml, comp, cipher=AES, kdf="argon2d", files=(), gz=True, minor=0):
    """`xml` holds its protected values in the plain."""
    ik = os.urandom(64)
    s = sha5(ik)
    stream = chacha(s[:32], s[32:44])
    doc = ET.fromstring(xml)
    for v in doc.iter("Value"):
        if v.get("Protected") == "True":
            v.text = base64.b64encode(stream.update((v.text or "").encode())).decode()
    f = lambda t, d: struct.pack("<BI", t, len(d)) + d
    body = f(1, struct.pack("<I", 3)) + f(2, ik) + b"".join(f(3, b"\1" + x) for x in files) + f(0, b"")
    body += ET.tostring(doc, encoding="utf-8", xml_declaration=True).replace(b"\r", b"&#13;")   # ElementTree writes it bare, and a bare one is read as a line's end
    if gz:
        body = gzip.compress(body)
    salt = os.urandom(32)
    if kdf == "aes":
        k = {"$UUID": AESKDF, "S": salt, "R": 1000}
        types = {"$UUID": 0x42, "S": 0x42, "R": 5}
    else:
        k = {"$UUID": A2ID if kdf == "argon2id" else A2D, "S": salt, "P": 2, "M": 1 << 20, "I": 2, "V": 0x13}
        types = {"$UUID": 0x42, "S": 0x42, "P": 4, "M": 5, "I": 5, "V": 4}
    raw = b"\0\1"
    for n, v in k.items():
        d = v if types[n] == 0x42 else struct.pack("<I" if types[n] == 4 else "<Q", v)
        raw += struct.pack("<Bi", types[n], len(n)) + n.encode() + struct.pack("<i", len(d)) + d
    raw += b"\0"
    key, seed, iv = derive(k, comp), os.urandom(32), os.urandom(16 if cipher == AES else 12)
    head = struct.pack("<III", 0x9AA2D903, 0xB54BFB67, 0x00040000 | minor) + f(2, cipher) + f(3, struct.pack("<I", int(gz))) + f(4, seed) + f(7, iv) + f(11, raw) + f(0, b"\r\n\r\n")
    master, base = sha(seed + key), sha5(seed + key + b"\1")
    if cipher == CHACHA:
        body = chacha(master, iv).update(body)
    else:
        n = 16 - len(body) % 16
        body = Cipher(algorithms.AES(master), modes.CBC(iv)).encryptor().update(body + bytes([n]) * n)
    out, i = head + sha(head) + hmac.digest(block(2 ** 64 - 1, base), head, "sha256"), 0
    parts = [body[x:x + (1 << 20)] for x in range(0, len(body), 1 << 20)] + [b""]
    for i, d in enumerate(parts):
        out += hmac.digest(block(i, base), struct.pack("<QI", i, len(d)) + d, "sha256") + struct.pack("<I", len(d)) + d
    return out
