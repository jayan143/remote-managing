#!/usr/bin/env python3
"""
Remote Managing - Remote Desktop server  (India server, Alpine Linux)
======================================================================
 * ID registry  : every Remote Managing PC connects out to this server and gets a 9-digit ID
 * Relay        : viewer (phone / laptop) <-> server <-> PC   (works behind NAT / CGNAT)
 * Web viewer   : open https://<server>/ on Android -> "Install app" (PWA)
 * Status API   : /api/status?ids=...  -> online / offline for the Remote Managing app

Passwords are checked on the PC itself - the server never stores them.

Run:  python3 rm_server.py --port 21300 [--cert fullchain.pem --key privkey.pem] [--data /var/lib/rm-server]
Needs: aiohttp   (Alpine: apk add py3-aiohttp)
"""
import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import socket
import ssl
import time

from aiohttp import web, WSMsgType

SERVER_VERSION = "2.2.0"
log = logging.getLogger("rm-server")


# ============================================================== storage
class DB:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.executescript("""
        CREATE TABLE IF NOT EXISTS hosts(id TEXT PRIMARY KEY, secret_hash TEXT, name TEXT, os TEXT, ver TEXT,
                                         created REAL, last_seen REAL, last_ip TEXT);
        CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, host_id TEXT, viewer TEXT, viewer_ip TEXT,
                                            started REAL, ended REAL, bytes_down INTEGER, result TEXT);
        """)
        self.c.commit()

    def host(self, hid):
        r = self.c.execute("SELECT id, secret_hash, name, last_seen FROM hosts WHERE id=?", (hid,)).fetchone()
        return r and {"id": r[0], "secret_hash": r[1], "name": r[2], "last_seen": r[3]}

    def upsert_host(self, hid, secret_hash, name, os_, ver, ip):
        now = time.time()
        if self.host(hid):
            self.c.execute("UPDATE hosts SET name=?, os=?, ver=?, last_seen=?, last_ip=? WHERE id=?",
                           (name, os_, ver, now, ip, hid))
        else:
            self.c.execute("INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?)", (hid, secret_hash, name, os_, ver, now, now, ip))
        self.c.commit()

    def seen(self, hid):
        self.c.execute("UPDATE hosts SET last_seen=? WHERE id=?", (time.time(), hid))
        self.c.commit()

    def log_session(self, s, result):
        self.c.execute("INSERT OR REPLACE INTO sessions VALUES(?,?,?,?,?,?,?,?)",
                       (s.sid, s.host_id, s.viewer_name, s.viewer_ip, s.started, time.time(), s.bytes_down, result))
        self.c.commit()


def new_id(db):
    while True:
        hid = str(secrets.randbelow(900_000_000) + 100_000_000)
        if not db.host(hid):
            return hid


def h(secret):
    return hashlib.sha256(("rm-host:" + secret).encode()).hexdigest()


# ============================================================== runtime state
class HostConn:
    def __init__(self, hid, ws, name, ip, ver):
        self.id, self.ws, self.name, self.ip, self.ver = hid, ws, name, ip, ver
        self.since = time.time()


class Session:
    """Only the introduction: password check + SDP/ICE exchange. Media goes peer-to-peer."""
    def __init__(self, host_id, viewer_ws, viewer_name, viewer_ip):
        self.sid = secrets.token_hex(8)
        self.host_id = host_id
        self.viewer_ws = viewer_ws
        self.viewer_name = viewer_name
        self.viewer_ip = viewer_ip
        self.auth = asyncio.get_event_loop().create_future()
        self.started = time.time()
        self.bytes_down = 0           # signalling bytes only (media is P2P / TURN)


class State:
    def __init__(self, db, cfg):
        self.db = db
        self.cfg = cfg
        self.hosts = {}
        self.sessions = {}
        self.fails = {}

    def too_many(self, key, limit=6, window=600):
        now = time.time()
        lst = [t for t in self.fails.get(key, []) if now - t < window]
        self.fails[key] = lst
        return len(lst) >= limit

    def fail(self, key):
        self.fails.setdefault(key, []).append(time.time())

    def ice_servers(self, sid):
        """STUN on this server (built-in) + optional TURN relay (coturn, time-limited credentials)."""
        out = []
        if self.cfg.get("stun"):
            out.append({"urls": [self.cfg["stun"]]})
        if self.cfg.get("turn_url") and self.cfg.get("turn_secret"):
            import hmac
            user = f"{int(time.time()) + 12 * 3600}:{sid}"
            pw = base64.b64encode(hmac.new(self.cfg["turn_secret"].encode(), user.encode(), hashlib.sha1).digest()).decode()
            out.append({"urls": [u.strip() for u in self.cfg["turn_url"].split(",") if u.strip()],
                        "username": user, "credential": pw})
        return out


def peer_ip(request):
    return request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or (request.remote or "")


# ============================================================== host control channel
async def ws_host(request):
    st: State = request.app["state"]
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=1 << 20)
    await ws.prepare(request)
    hid = None
    ip = peer_ip(request)
    try:
        msg = await ws.receive(timeout=15)
        if msg.type != WSMsgType.TEXT:
            return ws
        hello = json.loads(msg.data)
        secret = str(hello.get("secret") or "")
        if hello.get("t") != "hello" or len(secret) < 16:
            await ws.send_json({"t": "error", "msg": "bad hello"})
            return ws
        want = str(hello.get("id") or "")
        rec = st.db.host(want) if want else None
        if rec:
            if rec["secret_hash"] != h(secret):
                await ws.send_json({"t": "error", "msg": "id_taken"})
                return ws
            hid = want
        elif want and want.isdigit() and len(want) == 9:
            hid = want
        else:
            hid = new_id(st.db)
        name = str(hello.get("name") or "")[:60]
        ver = str(hello.get("ver") or "")[:20]
        st.db.upsert_host(hid, h(secret), name, str(hello.get("os") or "")[:30], ver, ip)
        old = st.hosts.get(hid)
        if old and not old.ws.closed:
            await old.ws.close(message=b"replaced")
        st.hosts[hid] = HostConn(hid, ws, name, ip, ver)
        await ws.send_json({"t": "hello_ok", "id": hid, "server": SERVER_VERSION, "proto": 2})
        log.info("host online %s (%s) %s v%s", hid, name, ip, ver)
        last_seen_write = time.time()
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                d = json.loads(msg.data)
            except ValueError:
                continue
            s = st.sessions.get(d.get("sid"))
            if not s or s.host_id != hid:
                continue
            if d.get("t") == "auth_res":
                if not s.auth.done():
                    s.auth.set_result(d)
            elif d.get("t") in ("sig", "bye") and not s.viewer_ws.closed:
                s.bytes_down += len(msg.data)
                await s.viewer_ws.send_str(msg.data)
            if time.time() - last_seen_write > 60:
                st.db.seen(hid)
                last_seen_write = time.time()
    except asyncio.TimeoutError:
        pass
    finally:
        if hid and st.hosts.get(hid) and st.hosts[hid].ws is ws:
            del st.hosts[hid]
            st.db.seen(hid)
            log.info("host offline %s", hid)
    return ws


# ============================================================== viewer channel (introduction only)
async def ws_view(request):
    st: State = request.app["state"]
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=1 << 20)
    await ws.prepare(request)
    ip = peer_ip(request)
    s = None
    result = "error"
    try:
        msg = await ws.receive(timeout=20)
        if msg.type != WSMsgType.TEXT:
            return ws
        d = json.loads(msg.data)
        hid = "".join(ch for ch in str(d.get("id") or "") if ch.isdigit())
        if d.get("t") != "connect" or len(hid) != 9:
            await ws.send_json({"t": "error", "msg": "Enter a valid 9-digit ID"})
            return ws
        if st.too_many("id:" + hid) or st.too_many("ip:" + ip, limit=20):
            await ws.send_json({"t": "error", "msg": "Too many wrong passwords - wait 10 minutes"})
            return ws
        host = st.hosts.get(hid)
        if not host or host.ws.closed:
            await ws.send_json({"t": "error", "msg": "Remote PC is offline"})
            return ws
        s = Session(hid, ws, str(d.get("name") or "viewer")[:40], ip)
        st.sessions[s.sid] = s
        ice = st.ice_servers(s.sid)
        await host.ws.send_json({"t": "auth", "sid": s.sid, "pw": str(d.get("pw") or "")[:128],
                                 "viewer": s.viewer_name, "ip": ip, "ice": ice, "proto": 2})
        await ws.send_json({"t": "status", "msg": "Checking password…"})
        try:
            res = await asyncio.wait_for(s.auth, 15)
        except asyncio.TimeoutError:
            await ws.send_json({"t": "error", "msg": "Remote PC did not answer (old version? update it)"})
            result = "timeout"
            return ws
        if not res.get("ok"):
            st.fail("id:" + hid)
            st.fail("ip:" + ip)
            await ws.send_json({"t": "error", "msg": res.get("msg") or "Wrong password"})
            result = "denied"
            return ws
        await ws.send_json({"t": "connected", "sid": s.sid, "name": res.get("name") or host.name, "id": hid,
                            "ice": ice, "relay": bool(st.cfg.get("turn_url"))})
        result = "ok"
        async for msg in ws:                      # viewer -> host signalling (offer / ice / bye)
            if msg.type != WSMsgType.TEXT:
                continue
            hc = st.hosts.get(hid)
            if not hc or hc.ws.closed:
                await ws.send_json({"t": "bye", "msg": "Remote PC went offline"})
                break
            try:
                m = json.loads(msg.data)
            except ValueError:
                continue
            if m.get("t") == "stat":
                log.info("session %s -> %s path=%s", s.sid, hid, str(m.get("path"))[:20])
                continue
            if m.get("t") in ("sig", "bye"):
                m["sid"] = s.sid
                raw = json.dumps(m)
                s.bytes_down += len(raw)
                await hc.ws.send_str(raw)
    except (asyncio.TimeoutError, ValueError):
        pass
    finally:
        if s:
            hc = st.hosts.get(s.host_id)
            if hc and not hc.ws.closed and result == "ok":
                try:
                    await hc.ws.send_json({"t": "bye", "sid": s.sid})
                except Exception:
                    pass
            st.sessions.pop(s.sid, None)
            try:
                st.db.log_session(s, result)
            except Exception:
                pass
    return ws


# ============================================================== built-in STUN (RFC 5389 binding) - lets peers find
# their public address so they can connect DIRECTLY. Tiny UDP packets only.
class StunProtocol(asyncio.DatagramProtocol):
    MAGIC = 0x2112A442

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        if len(data) < 20 or data[0] & 0xC0:
            return
        mtype = int.from_bytes(data[0:2], "big")
        if mtype != 0x0001 or int.from_bytes(data[4:8], "big") != self.MAGIC:
            return
        tid = data[8:20]
        ip, port = addr[0], addr[1]
        if ":" in ip and ip.startswith("::ffff:"):
            ip = ip[7:]
        if ":" in ip:
            fam, raw = 0x02, socket.inet_pton(socket.AF_INET6, ip)
            key = self.MAGIC.to_bytes(4, "big") + tid
        else:
            fam, raw = 0x01, socket.inet_aton(ip)
            key = self.MAGIC.to_bytes(4, "big")
        xport = port ^ (self.MAGIC >> 16)
        xaddr = bytes(a ^ b for a, b in zip(raw, key))
        val = bytes([0, fam]) + xport.to_bytes(2, "big") + xaddr
        attr = (0x0020).to_bytes(2, "big") + len(val).to_bytes(2, "big") + val
        hdr = (0x0101).to_bytes(2, "big") + len(attr).to_bytes(2, "big") + self.MAGIC.to_bytes(4, "big") + tid
        self.t.sendto(hdr + attr, addr)


# ============================================================== http api
async def api_status(request):
    st: State = request.app["state"]
    ids = [i for i in request.query.get("ids", "").replace(" ", "").split(",") if i.isdigit()][:500]
    out = {}
    for i in ids:
        hc = st.hosts.get(i)
        if hc and not hc.ws.closed:
            out[i] = {"online": True, "name": hc.name, "since": hc.since}
        else:
            rec = st.db.host(i)
            out[i] = {"online": False, "last_seen": rec and rec["last_seen"]}
    return web.json_response(out, headers={"Access-Control-Allow-Origin": "*"})


async def api_info(request):
    st: State = request.app["state"]
    day0 = time.time() - 86400
    row = st.db.c.execute("SELECT COUNT(*), COALESCE(SUM(bytes_down),0) FROM sessions WHERE started>?", (day0,)).fetchone()
    live = sum(x.bytes_down for x in st.sessions.values())
    return web.json_response({"app": "Remote Managing RD server", "version": SERVER_VERSION,
                              "online": len(st.hosts), "sessions": len(st.sessions),
                              "last24h_sessions": row[0], "last24h_signal_kb": round((row[1] + live) / 1024, 1),
                              "stun": st.cfg.get("stun") or "off", "relay": bool(st.cfg.get("turn_url")),
                              "public": st.cfg.get("public"), "port": st.cfg.get("port"), "https": st.cfg.get("https"),
                              "time": int(time.time())},
                             headers={"Access-Control-Allow-Origin": "*"})


async def page(request):
    return web.Response(text=VIEWER_HTML, content_type="text/html", headers={"Cache-Control": "no-cache"})


async def manifest(request):
    return web.json_response({
        "name": "Remote Managing", "short_name": "RM Remote", "start_url": "/", "display": "standalone",
        "background_color": "#0b1220", "theme_color": "#0b1220", "orientation": "any",
        "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
                  {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}]},
        content_type="application/manifest+json")


async def sw(request):
    js = ("const C='rm-v1';self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(['/'])));self.skipWaiting()});"
          "self.addEventListener('activate',e=>self.clients.claim());"
          "self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api')||u.pathname.startsWith('/ws'))return;"
          "e.respondWith(fetch(e.request).then(r=>{const cl=r.clone();caches.open(C).then(c=>c.put(e.request,cl));return r}).catch(()=>caches.match(e.request)))});")
    return web.Response(text=js, content_type="application/javascript", headers={"Cache-Control": "no-cache"})


def icon(size):
    async def handler(request):
        return web.Response(body=base64.b64decode(ICONS[size]), content_type="image/png",
                            headers={"Cache-Control": "max-age=86400"})
    return handler


def build_app(data_dir, cfg=None):
    app = web.Application(client_max_size=2 << 20)
    app["state"] = State(DB(os.path.join(data_dir, "rm_server.db")), cfg or {})
    app.add_routes([web.get("/", page), web.get("/manifest.webmanifest", manifest), web.get("/sw.js", sw),
                    web.get("/icon-192.png", icon(192)), web.get("/icon-512.png", icon(512)),
                    web.get("/ws/host", ws_host), web.get("/ws/view", ws_view),
                    web.get("/api/status", api_status), web.get("/api/info", api_info)])

    async def start_stun(app):
        port = (cfg or {}).get("stun_port")
        if port:
            loop = asyncio.get_running_loop()
            for fam, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
                try:
                    await loop.create_datagram_endpoint(StunProtocol, local_addr=(host, port), family=fam)
                except OSError as ex:
                    log.warning("STUN %s:%s not started: %s", host, port, ex)
            log.info("built-in STUN on UDP %s", port)
        zone = (cfg or {}).get("dns_zone")
        if zone:
            loop = asyncio.get_running_loop()
            ns = (cfg or {}).get("public") or zone
            try:
                await loop.create_datagram_endpoint(lambda: DnsUdp(zone, ns), local_addr=("0.0.0.0", 53))
                app["dns_tcp"] = await asyncio.start_server(lambda r, w: dns_tcp(r, w, zone, ns), "0.0.0.0", 53)
                log.info("certificate DNS for %s on port 53", zone)
            except OSError as ex:
                log.warning("DNS port 53 not started: %s", ex)
    app.on_startup.append(start_stun)
    return app



# ============================================================== tiny authoritative DNS (only for the HTTPS certificate)
# When the ISP blocks TCP 80/443, Let's Encrypt checks a TXT record instead (DNS-01).
# At the domain provider ONE record delegates  _acme-challenge.<domain>  (NS) to this server,
# certbot's hook writes the token to ACME_TXT and we answer Let's Encrypt here. Nothing else is served.
ACME_TXT = "/var/lib/rm-server/acme_txt"


def _dns_name(data, off):
    labels = []
    while True:
        n = data[off]
        if n == 0:
            return ".".join(labels).lower(), off + 1
        if n & 0xC0:
            raise ValueError("compression in question")
        labels.append(data[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def _dns_enc(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.strip(".").split(".")) + b"\0"


def dns_answer(q, zone, ns_host):
    if len(q) < 12:
        return None
    tid, flags = q[:2], int.from_bytes(q[2:4], "big")
    if flags & 0x8000 or int.from_bytes(q[4:6], "big") != 1:
        return None
    name, off = _dns_name(q, 12)
    qtype = int.from_bytes(q[off:off + 2], "big")
    question = q[12:off + 4]
    rd = flags & 0x0100
    if not (name == zone or name.endswith("." + zone)):
        return tid + (0x8000 | rd | 5).to_bytes(2, "big") + b"\0\1\0\0\0\0\0\0" + question   # REFUSED
    soa = (_dns_enc(ns_host) + _dns_enc("hostmaster." + zone) + int(time.time()).to_bytes(4, "big") +
           (3600).to_bytes(4, "big") + (600).to_bytes(4, "big") + (86400).to_bytes(4, "big") + (5).to_bytes(4, "big"))
    rr = lambda t, rdata, ttl=5: b"\xc0\x0c" + t.to_bytes(2, "big") + b"\0\1" + ttl.to_bytes(4, "big") + len(rdata).to_bytes(2, "big") + rdata
    answers = []
    if name == zone and qtype in (16, 255):
        vals = ["rm-remote-ok"]
        try:
            with open(ACME_TXT, encoding="utf-8") as f:
                vals += [l.strip() for l in f if l.strip()]
        except OSError:
            pass
        for v in vals:
            b = v.encode()[:255]
            answers.append(rr(16, bytes([len(b)]) + b))
    elif name == zone and qtype == 6:
        answers.append(rr(6, soa, 60))
    elif name == zone and qtype == 2:
        answers.append(rr(2, _dns_enc(ns_host), 60))
    hdr = tid + (0x8400 | rd).to_bytes(2, "big") + b"\0\1" + len(answers).to_bytes(2, "big")
    if answers:
        return hdr + b"\0\0\0\0" + question + b"".join(answers)
    auth = b"\xc0\x0c" + (6).to_bytes(2, "big") + b"\0\1" + (5).to_bytes(4, "big") + len(soa).to_bytes(2, "big") + soa
    return hdr + b"\0\1\0\0" + question + auth


class DnsUdp(asyncio.DatagramProtocol):
    def __init__(self, zone, ns_host):
        self.zone, self.ns = zone, ns_host

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        try:
            r = dns_answer(data, self.zone, self.ns)
            if r:
                self.t.sendto(r, addr)
        except Exception:
            pass


async def dns_tcp(reader, writer, zone, ns_host):
    try:
        n = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 10), "big")
        q = await asyncio.wait_for(reader.readexactly(n), 10)
        r = dns_answer(q, zone, ns_host)
        if r:
            writer.write(len(r).to_bytes(2, "big") + r)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()

# ============================================================== managed from the Admin tool (signed via GitHub)
# ============================================================== licensing common (RSA-2048, PKCS#1 v1.5, SHA-256)
# Pure Python - no extra packages. Shared by Remote Managing and the Admin tool.
import base64 as _b64
import hashlib as _hl
import json as _json
import os as _os
import secrets as _sec

GH_API = _os.environ.get("RM_GITHUB_API", "https://api.github.com")
GH_RAW = _os.environ.get("RM_GITHUB_RAW", "https://raw.githubusercontent.com")
_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def _is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = _sec.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        c = _sec.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(c):
            return c


def rsa_generate(bits=2048):
    e = 65537
    while True:
        p, q = _gen_prime(bits // 2), _gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)
        return {"n": format(n, "x"), "e": e, "d": format(d, "x"), "p": format(p, "x"), "q": format(q, "x")}


def _emsa(msg, k):
    t = _DIGESTINFO_SHA256 + _hl.sha256(msg).digest()
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def rsa_sign(priv, msg):
    n, d = int(priv["n"], 16), int(priv["d"], 16)
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_emsa(msg, k), "big")
    p, q = int(priv["p"], 16), int(priv["q"], 16)
    dp, dq, qinv = d % (p - 1), d % (q - 1), pow(q, -1, p)
    m1, m2 = pow(m, dp, p), pow(m, dq, q)
    s = (m2 + q * ((qinv * (m1 - m2)) % p)) % n
    if pow(s, int(priv.get("e", 65537)), n) != m:      # fault check
        raise ValueError("signature self-check failed")
    return s.to_bytes(k, "big")


def rsa_verify(n_hex, e, msg, sig):
    n = int(n_hex, 16)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, int(e), n).to_bytes(k, "big")
    return _sec.compare_digest(em, _emsa(msg, k))


def sign_payload(priv, payload_obj):
    raw = _json.dumps(payload_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"format": 1, "payload": _b64.b64encode(raw).decode(), "sig": _b64.b64encode(rsa_sign(priv, raw)).decode()}


def verify_blob(n_hex, e, blob):
    """Returns the payload dict if the signature is valid, else None."""
    try:
        raw = _b64.b64decode(blob["payload"])
        sig = _b64.b64decode(blob["sig"])
        if rsa_verify(n_hex, e, raw, sig):
            return _json.loads(raw.decode("utf-8"))
    except Exception:
        pass
    return None


def normalize_machine_id(s):
    s = "".join(ch for ch in str(s or "").upper() if ch.isalnum())
    if s.startswith("RM"):
        s = s[2:]
    return "RM-" + "-".join(s[i:i + 4] for i in range(0, len(s), 4)) if s else ""


def version_tuple(v):
    out = []
    for part in str(v or "").lstrip("vV").split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out + [0] * (3 - len(out)))
# ---- RSA encryption (PKCS#1 v1.5 type 2) for customer requests: only the admin key can read them
def rsa_encrypt(n_hex, e, data):
    n = int(n_hex, 16)
    k = (n.bit_length() + 7) // 8
    step = k - 11
    out = b""
    for i in range(0, max(len(data), 1), step):
        m = data[i:i + step]
        ps = bytes((_sec.randbelow(255) + 1) for _ in range(k - 3 - len(m)))
        em = b"\x00\x02" + ps + b"\x00" + m
        out += pow(int.from_bytes(em, "big"), int(e), n).to_bytes(k, "big")
    return out


def rsa_decrypt(priv, data):
    n, d = int(priv["n"], 16), int(priv["d"], 16)
    p, q = int(priv["p"], 16), int(priv["q"], 16)
    dp, dq, qinv = d % (p - 1), d % (q - 1), pow(q, -1, p)
    k = (n.bit_length() + 7) // 8
    out = b""
    for i in range(0, len(data), k):
        c = int.from_bytes(data[i:i + k], "big")
        m1, m2 = pow(c, dp, p), pow(c, dq, q)
        m = (m2 + q * ((qinv * (m1 - m2)) % p)) % n
        em = m.to_bytes(k, "big")
        if em[:2] != b"\x00\x02":
            raise ValueError("decrypt failed")
        out += em[em.index(b"\x00", 2) + 1:]
    return out


def seal(n_hex, e, obj):
    raw = _json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return _b64.b64encode(rsa_encrypt(n_hex, e, raw)).decode()


def unseal(priv, text):
    return _json.loads(rsa_decrypt(priv, _b64.b64decode(text)).decode("utf-8"))


def machine_id():
    """Stable per-PC ID (Windows MachineGuid), same algorithm in app and admin."""
    import hashlib
    import socket
    import sys
    raw = ""
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | 0x0100) as k:
                raw = winreg.QueryValueEx(k, "MachineGuid")[0]
        except Exception:
            raw = ""
    if not raw:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = open(p).read().strip()
                break
            except Exception:
                pass
    if not raw:
        raw = socket.gethostname()
    h = hashlib.sha256(("RemoteManaging:" + raw).encode()).hexdigest().upper()[:12]
    return normalize_machine_id(h)


DEFAULT_PLANS = [
    {"id": "monthly", "label": "Monthly", "months": 1, "price": "", "enabled": True},
    {"id": "quarterly", "label": "3 Months", "months": 3, "price": "", "enabled": True},
    {"id": "halfyearly", "label": "6 Months", "months": 6, "price": "", "enabled": True},
    {"id": "yearly", "label": "Yearly", "months": 12, "price": "", "enabled": True},
    {"id": "lifetime", "label": "Lifetime", "months": None, "price": "", "enabled": True},
]
# ============================================================== end licensing common


def code_crypt(data, key_hex, nonce_hex):
    """Symmetric stream cipher (SHA-256 counter mode) for code updates. Same call encrypts and decrypts."""
    key = bytes.fromhex(key_hex)
    nonce = bytes.fromhex(nonce_hex)
    out = bytearray(len(data))
    blk = 0
    for off in range(0, len(data), 32):
        ks = _hl.sha256(key + nonce + blk.to_bytes(8, "big")).digest()
        chunk = data[off:off + 32]
        out[off:off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
        blk += 1
    return bytes(out)


def code_dir():
    """Where verified code updates are kept (shared by the app, the service and the launcher)."""
    import os as _o
    import sys as _s
    if _s.platform.startswith("win"):
        base = _o.path.join(_o.environ.get("ProgramData") or r"C:\ProgramData", "RemoteManaging")
    else:
        base = _o.path.join(_o.environ.get("APPDATA") or _o.path.expanduser("~/.config"), "RemoteManaging")
    return _o.environ.get("RM_CODE_DIR") or _o.path.join(base, "code")


def raw_to_api(url):
    """raw.githubusercontent.com/<o>/<r>/<branch>/<path>?.. -> api.github.com contents URL (some ISPs block raw)."""
    if not url.startswith(GH_RAW + "/"):
        return None
    rest = url[len(GH_RAW) + 1:].split("?", 1)[0]
    parts = rest.split("/", 3)
    if len(parts) < 4:
        return None
    o, r, br, path = parts
    return f"{GH_API}/repos/{o}/{r}/contents/{path}?ref={br}"


RAW_BLOCKED_UNTIL = [0.0]          # raw.githubusercontent.com unreachable -> use the API for an hour


LOCAL_CONF = "/etc/rm-server/local.json"      # written once by install.sh: repo, public key, TURN secret, certs


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


async def admin_sync(app):
    """Every 2 minutes: read server/manifest.json from the admin's GitHub repo. If the Admin published newer
    server code or changed settings (ports, relay, public address) -> apply and restart (supervise-daemon respawns)."""
    import aiohttp
    loc = app["local"]
    if not (loc.get("owner") and loc.get("repo") and loc.get("pubkey_n")):
        return
    url = f"{GH_RAW}/{loc['owner']}/{loc['repo']}/{loc.get('branch') or 'main'}/server/manifest.json"
    await asyncio.sleep(10)
    while True:
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as http:
                async def fetch(u):
                    """raw.githubusercontent.com first; if this ISP blocks it -> GitHub API."""
                    if time.time() >= RAW_BLOCKED_UNTIL[0]:
                        try:
                            async with http.get(u, params={"t": str(int(time.time()))},
                                                timeout=aiohttp.ClientTimeout(total=12)) as rr:
                                return rr.status, await rr.read()
                        except Exception:
                            RAW_BLOCKED_UNTIL[0] = time.time() + 3600
                            log.info("raw.githubusercontent.com unreachable - using api.github.com")
                    async with http.get(raw_to_api(u), headers={"Accept": "application/vnd.github.raw",
                                                                "User-Agent": "rm-server"}) as rr:
                        return rr.status, await rr.read()
                st, body = await fetch(url)
                if True:
                    if st == 200:
                        blob = json.loads(body.decode())["blob"]
                        p = verify_blob(loc["pubkey_n"], int(loc.get("pubkey_e") or 65537), blob)
                        if not p:
                            log.warning("admin manifest: BAD SIGNATURE - ignored")
                        else:
                            restart = False
                            if version_tuple(p.get("version", "0")) > version_tuple(SERVER_VERSION):
                                _, code = await fetch(p["code_url"])
                                if hashlib.sha256(code).hexdigest() == p["sha256"]:
                                    compile(code, "rm_server.py", "exec")
                                    me = os.path.abspath(__file__)
                                    with open(me + ".new", "wb") as f:
                                        f.write(code)
                                    os.replace(me + ".new", me)
                                    log.info("server code updated to %s", p["version"])
                                    restart = True
                                else:
                                    log.warning("server code download corrupted - ignored")
                            cfg = p.get("config") or {}
                            cpath = os.path.join(app["data_dir"], "config.json")
                            if cfg and cfg != load_json(cpath):
                                with open(cpath + ".tmp", "w", encoding="utf-8") as f:
                                    json.dump(cfg, f, indent=1)
                                os.replace(cpath + ".tmp", cpath)
                                log.info("settings changed by admin: %s", cfg)
                                restart = True
                            if restart:
                                await asyncio.sleep(1)
                                os._exit(3)                # OpenRC supervise-daemon starts us again
        except Exception as ex:
            log.warning("admin sync: %s", ex)
        await asyncio.sleep(120)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--data", default=os.environ.get("RM_DATA", "/var/lib/rm-server"))
    ap.add_argument("--local", default=LOCAL_CONF, help="install-time settings file")
    ap.add_argument("--public", default=os.environ.get("RM_PUBLIC", ""),
                    help="public host name or IP of this server (for STUN), e.g. rd.example.com")
    ap.add_argument("--stun-port", type=int, default=-1, help="built-in STUN UDP port (0 = off)")
    ap.add_argument("--turn-url", default=os.environ.get("RM_TURN_URL", ""))
    ap.add_argument("--turn-secret", default=os.environ.get("RM_TURN_SECRET", ""))
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    loc = load_json(a.local)
    cfg_admin = load_json(os.path.join(a.data, "config.json"))      # last settings published by the Admin
    pick = lambda *v: next((x for x in v if x not in (None, "", -1, 0)), None)
    port = int(pick(a.port, cfg_admin.get("port"), loc.get("port"), 21300))
    public = pick(a.public, cfg_admin.get("public"), loc.get("public")) or ""
    stun_port = int(pick(a.stun_port if a.stun_port >= 0 else None, cfg_admin.get("stun_port"), loc.get("stun_port"), 3478))
    if a.stun_port == 0:
        stun_port = 0
    cert, key = a.cert or loc.get("cert"), a.key or loc.get("key")
    turn_secret = a.turn_secret or loc.get("turn_secret", "")
    turn_port = int(pick(cfg_admin.get("turn_port"), loc.get("turn_port"), 3479))
    relay = cfg_admin.get("relay", loc.get("relay", bool(a.turn_url)))
    turn_url = a.turn_url or (f"turn:{public}:{turn_port}?transport=udp,turn:{public}:{turn_port}?transport=tcp"
                              if (relay and turn_secret and public) else "")
    ctx = None
    if cert and key and os.path.isfile(cert):
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(cert, key)
    cfg = {"stun_port": stun_port, "turn_url": turn_url if relay else "", "turn_secret": turn_secret,
           "stun": f"stun:{public}:{stun_port}" if (public and stun_port) else "",
           "public": public, "port": port, "https": bool(ctx),
           "dns_zone": (f"_acme-challenge.{public}".lower() if (cfg_admin.get("cert_mode") or loc.get("cert_mode")) == "dns"
                        and public and not public.replace(".", "").isdigit() else "")}
    log.info("Remote Managing RD server %s on %s:%s (%s) public=%s stun=%s relay=%s admin-sync=%s", SERVER_VERSION,
             a.host, port, "https" if ctx else "http", public or "?", cfg["stun"] or "off",
             "on" if cfg["turn_url"] else "off", "on" if loc.get("repo") else "off")
    app = build_app(a.data, cfg)
    app["local"] = loc
    app["data_dir"] = a.data

    async def start_sync(app):
        app["sync"] = asyncio.ensure_future(admin_sync(app))
    app.on_startup.append(start_sync)
    web.run_app(app, host=a.host, port=port, ssl_context=ctx, access_log=None, print=None)


ICONS = {192: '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', 512: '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'}
VIEWER_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#0b1220">
<meta name="mobile-web-app-capable" content="yes">
<title>Remote Managing</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon-192.png">
<style>
:root{--bg:#0b1220;--panel:#111a2e;--panel2:#0f172a;--border:#1f2a44;--text:#e5e7eb;--muted:#94a3b8;--pri:#3b82f6;--ok:#16a34a;--bad:#ef4444}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;height:100%;background:var(--bg);color:var(--text);font-family:"Segoe UI",Roboto,system-ui,sans-serif;overflow:hidden;overscroll-behavior:none}
button{font:inherit;color:inherit;border:0;background:none;cursor:pointer}
input{font:inherit;color:var(--text)}
.ic{display:block}
/* home */
#home{height:100%;overflow:auto;padding:max(18px,env(safe-area-inset-top)) 18px 30px}
.brand{display:flex;align-items:center;gap:12px;margin:6px 0 22px}
.logo{width:44px;height:44px;border-radius:13px;background:linear-gradient(135deg,#3b82f6,#7c3aed);display:grid;place-items:center;font-weight:800;color:#fff;box-shadow:0 8px 22px rgba(59,130,246,.35)}
.brand b{font-size:18px;display:block}.brand span{font-size:12px;color:var(--muted)}
.card{background:var(--panel);border:1px solid var(--border);border-radius:18px;padding:18px;max-width:520px;margin:0 auto 16px}
.card h2{margin:0 0 14px;font-size:15px;color:var(--muted);font-weight:600;letter-spacing:.3px}
label{font-size:12px;color:var(--muted);display:block;margin:10px 0 6px}
.inp{width:100%;background:var(--panel2);border:1px solid var(--border);border-radius:12px;padding:13px 14px;outline:0;font-size:17px}
.inp:focus{border-color:var(--pri);box-shadow:0 0 0 4px rgba(59,130,246,.18)}
.idinp{font-size:24px;letter-spacing:3px;font-weight:700;text-align:center;font-family:Consolas,monospace}
.btn{width:100%;padding:14px;border-radius:12px;background:var(--pri);color:#fff;font-weight:700;font-size:16px;margin-top:16px;box-shadow:0 8px 22px rgba(59,130,246,.3)}
.btn:disabled{opacity:.6}
.row{display:flex;align-items:center;gap:8px}
.chk{display:flex;align-items:center;gap:8px;margin-top:12px;font-size:13px;color:var(--muted)}
.list .it{display:flex;align-items:center;gap:12px;padding:12px 4px;border-bottom:1px solid var(--border)}
.list .it:last-child{border-bottom:0}
.av{width:38px;height:38px;border-radius:11px;background:#1e293b;display:grid;place-items:center;font-weight:700;color:#93c5fd;flex:none}
.it .nm{flex:1;min-width:0}.it .nm b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.it .nm span{font-size:12px;color:var(--muted);font-family:Consolas,monospace}
.dot{width:9px;height:9px;border-radius:50%;background:#475569;flex:none}.dot.on{background:var(--ok);box-shadow:0 0 0 3px rgba(22,163,74,.25)}
.ib{width:38px;height:38px;border-radius:11px;display:grid;place-items:center;color:var(--muted)}.ib:active{background:#1e293b}
.msg{margin-top:12px;font-size:14px;min-height:20px;text-align:center}.msg.bad{color:#fca5a5}
.foot{text-align:center;color:#475569;font-size:11px;margin-top:20px}
/* session */
#sess{position:fixed;inset:0;display:none;background:#000;touch-action:none}
#stage{position:absolute;inset:0;overflow:hidden}
#cv{position:absolute;left:0;top:0;transform-origin:0 0;background:#000;pointer-events:none}
#cur{position:absolute;width:22px;height:22px;pointer-events:none;display:none;transform:translate(-3px,-2px)}
#tb{position:absolute;left:50%;top:max(8px,env(safe-area-inset-top));transform:translateX(-50%);display:flex;gap:4px;background:rgba(15,23,42,.92);border:1px solid #1f2a44;border-radius:14px;padding:5px;box-shadow:0 10px 30px rgba(0,0,0,.5);z-index:5;transition:transform .2s,opacity .2s}
#tb.hide{transform:translate(-50%,-140%);opacity:0}
#tb .ib{width:42px;height:40px;color:#cbd5e1}#tb .ib.on{background:#1d4ed8;color:#fff}
#grab{position:absolute;left:50%;top:0;transform:translateX(-50%);width:60px;height:18px;z-index:4;display:none}
#stats{position:absolute;right:8px;bottom:max(8px,env(safe-area-inset-bottom));font:11px Consolas,monospace;color:#94a3b8;background:rgba(0,0,0,.5);padding:3px 7px;border-radius:7px;z-index:5;pointer-events:none}
#ov{position:absolute;inset:0;display:grid;place-items:center;background:rgba(2,6,23,.85);z-index:6;text-align:center;padding:20px}
#ov .bx{max-width:360px}#ov b{display:block;font-size:17px;margin:14px 0 6px}#ov p{color:var(--muted);margin:0 0 16px}
.spin{width:38px;height:38px;border:4px solid #1e293b;border-top-color:var(--pri);border-radius:50%;animation:sp 1s linear infinite;margin:0 auto}@keyframes sp{to{transform:rotate(360deg)}}
#kb{position:absolute;left:-1000px;top:0;opacity:0;width:10px;height:10px}
#keys{position:absolute;left:50%;bottom:max(10px,env(safe-area-inset-bottom));transform:translateX(-50%);display:none;flex-wrap:wrap;gap:6px;justify-content:center;width:min(560px,96vw);background:rgba(15,23,42,.95);border:1px solid #1f2a44;border-radius:14px;padding:8px;z-index:5}
#keys button{background:#1e293b;border-radius:9px;padding:9px 11px;font-size:13px;min-width:44px;color:#e2e8f0}
#keys button.on{background:#1d4ed8}
#menu{position:absolute;top:58px;left:50%;transform:translateX(-50%);background:rgba(15,23,42,.97);border:1px solid #1f2a44;border-radius:14px;padding:6px;display:none;z-index:6;min-width:230px}
#menu button{display:flex;width:100%;padding:11px 12px;border-radius:9px;gap:10px;align-items:center;font-size:14px}#menu button:active{background:#1e293b}
#menu hr{border:0;border-top:1px solid #1f2a44;margin:4px}

#path{position:absolute;left:8px;bottom:max(8px,env(safe-area-inset-bottom));font:11px Consolas,monospace;color:#cbd5e1;background:rgba(0,0,0,.55);padding:3px 8px;border-radius:7px;z-index:5;pointer-events:none}
#path.relay{color:#fde68a}#path.direct{color:#86efac}
#secure{position:absolute;left:50%;bottom:max(46px,env(safe-area-inset-bottom));transform:translateX(-50%);background:rgba(180,83,9,.92);color:#fff;font-size:12px;padding:5px 10px;border-radius:9px;z-index:5;display:none;pointer-events:none}
#toast{position:absolute;left:50%;bottom:max(44px,env(safe-area-inset-bottom));transform:translateX(-50%);background:rgba(15,23,42,.96);border:1px solid #1f2a44;border-radius:12px;padding:10px 12px;z-index:8;display:none;max-width:92vw;font-size:13px;align-items:center;gap:10px}
#toast button{background:#1d4ed8;border-radius:8px;padding:6px 10px;font-size:12px}
#files{position:absolute;inset:auto 0 0 0;top:max(60px,env(safe-area-inset-top));background:rgba(11,18,32,.98);border-top:1px solid #1f2a44;border-radius:16px 16px 0 0;z-index:7;display:none;flex-direction:column}
#files .fh{display:flex;gap:6px;padding:10px;align-items:center;border-bottom:1px solid #1f2a44;flex-wrap:wrap}
#files .fh .p{flex:1;min-width:120px;font:12px Consolas,monospace;color:#94a3b8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#files .fh button{background:#1e293b;border-radius:9px;padding:8px 10px;font-size:13px}
#files .fh button.pri{background:#1d4ed8}
#flist{flex:1;overflow:auto;padding:4px 6px}
#flist .fi{display:flex;align-items:center;gap:10px;padding:10px 8px;border-bottom:1px solid #131c31;cursor:pointer}
#flist .fi:active{background:#1e293b}
#flist .fi .n{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#flist .fi .s{font-size:11px;color:#64748b;white-space:nowrap}
#fprog{padding:8px 12px;font-size:12px;color:#93c5fd;border-top:1px solid #1f2a44;display:none}
#fprog .bar{height:4px;background:#1e293b;border-radius:3px;margin-top:5px}#fprog .bar i{display:block;height:100%;background:#3b82f6;border-radius:3px;width:0}
.drop{outline:3px dashed #3b82f6;outline-offset:-10px}
</style>
</head>
<body>
<div id="home">
 <div class="brand"><div class="logo">RM</div><div><b>Remote Managing</b><span>Remote desktop · direct connection</span></div></div>
 <div class="card">
  <h2>CONNECT TO A PC</h2>
  <label>Remote ID</label><input id="rid" class="inp idinp" inputmode="numeric" autocomplete="off" placeholder="123 456 789">
  <label>Password</label><input id="rpw" class="inp" type="password" autocomplete="off" placeholder="Password">
  <label class="chk"><input type="checkbox" id="rsave"> Save in this device's address book</label>
  <button class="btn" id="go">Connect</button>
  <div class="msg" id="hmsg"></div>
 </div>
 <div class="card"><h2>ADDRESS BOOK & RECENT</h2><div class="list" id="book"></div></div>
 <div class="foot">Remote Managing · install: browser menu → "Install app / Add to Home screen"</div>
</div>

<div id="sess">
 <div id="stage"><video id="cv" playsinline autoplay muted></video><svg id="cur" viewBox="0 0 24 24"><path d="M3 2l7 19 2.6-7.4L20 11z" fill="#fff" stroke="#000" stroke-width="1.5" stroke-linejoin="round"/></svg></div>
 <audio id="au" autoplay></audio>
 <div id="grab"></div>
 <div id="tb">
  <button class="ib" data-a="menu" title="Menu"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h16M4 12h16M4 18h16"/></svg></button>
  <button class="ib" data-a="kbd" title="Keyboard"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M6 9h.01M10 9h.01M14 9h.01M18 9h.01M7 15h10"/></svg></button>
  <button class="ib" data-a="keys" title="Special keys"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/></svg></button>
  <button class="ib" data-a="mode" title="Touchpad / direct touch" id="modeb"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 2l7 19 2.6-7.4L20 11z"/></svg></button>
  <button class="ib" data-a="snd" title="Sound" id="sndb"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 5 6 9H2v6h4l5 4V5z"/><path id="sndw" d="M23 9l-6 6M17 9l6 6"/></svg></button>
  <button class="ib" data-a="files" title="Files"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></button>
  <button class="ib" data-a="fit" title="Fit screen"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg></button>
  <button class="ib" data-a="hide" title="Hide toolbar"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m18 15-6-6-6 6"/></svg></button>
  <button class="ib" data-a="close" title="Disconnect" style="color:#fca5a5"><svg class="ic" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg></button>
 </div>
 <div id="menu">
  <button data-q="low">Quality: Low (mobile data)</button><button data-q="auto">Quality: Auto</button><button data-q="high">Quality: High (Wi-Fi)</button><hr>
  <div id="mons"></div>
  <button data-k="ctrlaltdel">Ctrl + Alt + Del</button><button data-k="lock">Lock PC (Win + L)</button><button data-k="taskmgr">Task Manager</button>
  <button data-k="desktop">Show desktop (Win + D)</button><button data-k="explorer">File Explorer (Win + E)</button><button data-k="run">Run… (Win + R)</button><hr>
  <button data-a="pastepc">Paste my clipboard on the PC</button><button data-a="copypc">Copy the PC clipboard here</button><hr>
  <button data-a="full">Full screen</button>
 </div>
 <div id="keys">
  <button data-mod="ctrl">Ctrl</button><button data-mod="alt">Alt</button><button data-mod="shift">Shift</button><button data-mod="win">Win</button>
  <button data-c="Escape">Esc</button><button data-c="Tab">Tab</button><button data-c="Enter">Enter</button><button data-c="Backspace">⌫</button><button data-c="Delete">Del</button>
  <button data-c="ArrowLeft">←</button><button data-c="ArrowUp">↑</button><button data-c="ArrowDown">↓</button><button data-c="ArrowRight">→</button>
  <button data-c="Home">Home</button><button data-c="End">End</button><button data-c="PageUp">PgUp</button><button data-c="PageDown">PgDn</button>
  <button data-c="F1">F1</button><button data-c="F2">F2</button><button data-c="F4">F4</button><button data-c="F5">F5</button><button data-c="F11">F11</button>
  <button data-combo="ctrl+c">Copy</button><button data-a="pastepc">Paste</button><button data-combo="ctrl+z">Undo</button><button data-combo="alt+Tab">Alt+Tab</button><button data-combo="ctrl+alt+Delete" data-k2="ctrlaltdel">C+A+Del</button>
 </div>
 <div id="files">
  <div class="fh"><button data-f="up">↑ Up</button><button data-f="home">Desktop</button><select id="froots" class="inp" style="width:auto;padding:7px;font-size:13px"></select><div class="p" id="fpath"></div>
   <button data-f="refresh">⟳</button><button class="pri" data-f="upload">⬆ Upload</button><button data-f="close">✕</button></div>
  <div id="flist"></div>
  <div id="fprog"><span id="fprogt"></span><div class="bar"><i id="fprogb"></i></div></div>
  <input type="file" id="fup" multiple style="display:none">
 </div>
 <div id="stats"></div><div id="path"></div><div id="secure">Secure screen (lock / login / UAC)</div>
 <div id="toast"><span id="toastt"></span><button id="toastb" style="display:none">Copy</button></div>
 <input id="kb" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">
 <div id="ov"><div class="bx"><div class="spin"></div><b id="ovt">Connecting…</b><p id="ovm"></p><button class="btn" id="ovr" style="display:none">Reconnect</button><button class="btn" id="ovb" style="display:none;background:#334155">Back</button></div></div>
</div>

<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=id=>String(id).replace(/\D/g,'').replace(/(\d{3})(?=\d)/g,'$1 ');
const fsz=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(0)+' KB':n<1073741824?(n/1048576).toFixed(1)+' MB':(n/1073741824).toFixed(2)+' GB';
const TOUCH=matchMedia('(pointer:coarse)').matches;
if('serviceWorker' in navigator&&location.protocol==='https:')navigator.serviceWorker.register('/sw.js').catch(()=>{});

/* ---------------- address book */
const BK='rm_book_v1';
const book=()=>{try{return JSON.parse(localStorage.getItem(BK)||'[]')}catch(e){return[]}};
const saveBook=b=>{try{localStorage.setItem(BK,JSON.stringify(b.slice(0,80)))}catch(e){}};
function remember(id,name,pw,save){const old=book().find(x=>x.id===id)||{};const b=book().filter(x=>x.id!==id);
  b.unshift({id,name:name||old.name||'',pw:save?pw:(old.pw||''),ts:Date.now()});saveBook(b)}
async function renderBook(){
  const b=book();const el=$('#book');
  if(!b.length){el.innerHTML='<div style="color:#64748b;font-size:13px;padding:6px 2px">Connected PCs appear here.</div>';return}
  let st={};try{st=await (await fetch('/api/status?ids='+b.map(x=>x.id).join(','))).json()}catch(e){}
  el.innerHTML=b.map(x=>`<div class="it"><div class="av">${esc((x.name||'PC').slice(0,2).toUpperCase())}</div><span class="dot ${st[x.id]&&st[x.id].online?'on':''}"></span>
    <div class="nm"><b>${esc(x.name||'PC')}</b><span>${fmt(x.id)}</span></div>
    <button class="ib" data-del="${x.id}" title="Remove"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg></button>
    <button class="ib" data-con="${x.id}" title="Connect" style="color:#93c5fd"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M13 5l7 7-7 7"/></svg></button></div>`).join('');
  el.querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>{saveBook(book().filter(x=>x.id!==b.dataset.del));renderBook()});
  el.querySelectorAll('[data-con]').forEach(b=>b.onclick=()=>{const x=book().find(y=>y.id===b.dataset.con);$('#rid').value=fmt(x.id);$('#rpw').value=x.pw||'';if(x.pw)connect();else $('#rpw').focus()});
}
$('#rid').addEventListener('input',e=>{e.target.value=fmt(e.target.value).slice(0,11)});
$('#go').onclick=()=>connect();
$('#rpw').addEventListener('keydown',e=>{if(e.key==='Enter')connect()});

/* ---------------- session */
let ws=null,pc=null,ctl=null,fch=null,S=null;
const vid=$('#cv');
const view={scale:1,tx:0,ty:0,fit:true};
let mode=TOUCH?'pad':'direct';
let cursor={x:.5,y:.5},rcur={x:.5,y:.5,v:true};
let quality=localStorage.getItem('rm_q')||'auto';
const mods={ctrl:false,alt:false,shift:false,win:false};
const VW=()=>vid.videoWidth||0,VH=()=>vid.videoHeight||0;

function showOv(t,m,btn){$('#ov').style.display='grid';$('#ovt').textContent=t;$('#ovm').textContent=m||'';$('#ovb').style.display=btn?'':'none';$('#ovr').style.display=btn?'':'none';$('#ov .spin').style.display=btn?'none':''}
function hideOv(){$('#ov').style.display='none'}
$('#ovb').onclick=()=>endSession();
$('#ovr').onclick=()=>{const s=S;if(s)startSession(s.id,s.pw,s.save)};
let toastT;function toast(t,copyText){$('#toastt').textContent=t;const b=$('#toastb');b.style.display=copyText!=null?'':'none';
  b.onclick=()=>{writeClip(copyText,true);$('#toast').style.display='none'};$('#toast').style.display='flex';clearTimeout(toastT);toastT=setTimeout(()=>$('#toast').style.display='none',copyText!=null?8000:3500)}

function connect(){
  const id=$('#rid').value.replace(/\D/g,''),pw=$('#rpw').value;
  if(id.length!==9){$('#hmsg').textContent='Enter the 9-digit ID';$('#hmsg').className='msg bad';return}
  $('#hmsg').textContent='';startSession(id,pw,$('#rsave').checked);
}
function cleanup(){try{ws&&ws.close()}catch(e){}try{pc&&pc.close()}catch(e){}ws=null;pc=null;ctl=null;fch=null}
function startSession(id,pw,save,retry){
  cleanup();
  $('#home').style.display='none';$('#sess').style.display='block';showOv(retry?'Reconnecting…':'Connecting…',fmt(id));
  S={id,pw,save,retry:retry||0,frames:0,bytes:0,lastBytes:0,lastT:performance.now(),ended:false,connected:false};
  const me=S;
  ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws/view');
  ws.onopen=()=>ws.send(JSON.stringify({t:'connect',id,pw,name:TOUCH?'Mobile':'Browser'}));
  ws.onmessage=e=>{if(S!==me)return;onSig(JSON.parse(e.data))};
  ws.onclose=()=>{if(S!==me||S.ended)return;if(!S.connected&&!S.p2p)showOv('Could not connect',S.err||'Server not reachable',true)};
}
async function onSig(d){
  if(d.t==='status')showOv(d.msg,fmt(S.id));
  else if(d.t==='error'){S.err=d.msg;showOv('Could not connect',d.msg,true)}
  else if(d.t==='connected'){S.name=d.name;S.relayAllowed=d.relay;showOv('Opening direct connection…',d.name||fmt(S.id));await makePeer(d.ice||[])}
  else if(d.t==='sig'&&d.data&&d.data.type==='answer'){await pc.setRemoteDescription({type:'answer',sdp:d.data.sdp})}
  else if(d.t==='bye'){lost(d.msg||'Remote PC closed the session')}
}
async function makePeer(ice){
  const me=S;
  pc=new RTCPeerConnection({iceServers:ice,bundlePolicy:'max-bundle'});
  pc.addTransceiver('video',{direction:'recvonly'});pc.addTransceiver('audio',{direction:'recvonly'});
  ctl=pc.createDataChannel('ctl',{ordered:true});fch=pc.createDataChannel('file',{ordered:true});fch.binaryType='arraybuffer';
  ctl.onopen=()=>{sendCfg();send({t:'audio',on:sndOn})};ctl.onmessage=e=>onCtl(JSON.parse(e.data));
  fch.onmessage=e=>onFile(e.data);fch.bufferedAmountLowThreshold=1<<20;
  pc.ontrack=e=>{if(e.track.kind==='video'){vid.srcObject=new MediaStream([e.track]);vid.play().catch(()=>{})}else{$('#au').srcObject=new MediaStream([e.track])}};
  vid.onresize=()=>{applyFit()};
  pc.onconnectionstatechange=()=>{if(S!==me)return;const st=pc.connectionState;
    if(st==='connected'){S.connected=true;S.p2p=true;S.retry=0;remember(S.id,S.name,S.pw,S.save);hideOv();setMode(mode);detectPath();
      try{if(TOUCH&&document.documentElement.requestFullscreen)document.documentElement.requestFullscreen().catch(()=>{})}catch(e){}}
    else if(st==='failed')lost(S.connected?'Connection lost':(S.relayAllowed?'Could not connect directly or through the relay':'Direct connection not possible on these networks (relay is not set up on the server)'));
    else if(st==='disconnected'&&S.connected)showOv('Connection unstable…','waiting for network');};
  const offer=await pc.createOffer();await pc.setLocalDescription(offer);
  await new Promise(res=>{if(pc.iceGatheringState==='complete')return res();const t=setTimeout(res,3500);pc.addEventListener('icegatheringstatechange',()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);res()}})});
  ws.send(JSON.stringify({t:'sig',data:{type:'offer',sdp:pc.localDescription.sdp}}));
  setTimeout(()=>{if(S===me&&!S.connected&&!S.ended)lost('Timed out opening the connection')},30000);
}
function lost(msg){if(!S||S.ended)return;const s=S;
  if(s.connected&&s.retry<20){s.retry++;showOv('Reconnecting…',msg+' – try '+s.retry);setTimeout(()=>{if(S===s&&!s.ended)startSession(s.id,s.pw,s.save,s.retry)},3000);return}
  S.err=msg;showOv(s.connected?'Disconnected':'Could not connect',msg,true);cleanup()}
async function detectPath(){
  try{const st=await pc.getStats();let pair;st.forEach(r=>{if(r.type==='transport'&&r.selectedCandidatePairId)pair=st.get(r.selectedCandidatePairId)});
    if(!pair)st.forEach(r=>{if(r.type==='candidate-pair'&&r.nominated&&r.state==='succeeded')pair=r});
    if(!pair)return;const l=st.get(pair.localCandidateId),r=st.get(pair.remoteCandidateId);
    const relay=(l&&l.candidateType==='relay')||(r&&r.candidateType==='relay');
    S.path=relay?'relay':'direct';$('#path').textContent=relay?'Relay (server)':'Direct P2P';$('#path').className=S.path;
    if(ws&&ws.readyState===1)ws.send(JSON.stringify({t:'stat',path:S.path}))}catch(e){}
}
function onCtl(d){
  if(d.t==='hello'){S.hello=d;renderMons(d.monitors||[]);if(!d.logged_on)toast('Nobody is signed in on this PC – you see the login screen')}
  else if(d.t==='cur'){rcur=d;if(mode!=='pad')drawCursor()}
  else if(d.t==='desk'){$('#secure').style.display=d.secure?'block':'none'}
  else if(d.t==='clip'){S.pcClip=d.text;if(!TOUCH&&document.hasFocus()){writeClip(d.text,false)}else toast('PC clipboard: '+d.text.slice(0,40)+(d.text.length>40?'…':''),d.text)}
  else if(d.t==='note')toast(d.msg);
  else if(d.t==='monsel')renderMons(S.hello?S.hello.monitors:[],d.i);
}
function writeClip(t,show){if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(()=>{if(show)toast('Copied to this device')}).catch(()=>{if(show)toast('Copy blocked by the browser')})}}
function renderMons(ms,sel){const el=$('#mons');if(!ms||ms.length<2){el.innerHTML='';return}
  el.innerHTML=ms.map((m,i)=>`<button data-mon="${i}">${i===(sel||0)?'● ':''}Screen ${i+1} (${m.w}×${m.h})</button>`).join('')+'<hr>'}
function sendCfg(){const dpr=Math.min(2,window.devicePixelRatio||1);
  send({t:'cfg',q:quality,maxw:quality==='high'?1920:quality==='low'?Math.min(1280,Math.max(960,innerWidth*dpr|0)):Math.min(1600,Math.max(1280,innerWidth*dpr|0))})}
function send(o){if(ctl&&ctl.readyState==='open')ctl.send(JSON.stringify(o))}
setInterval(async()=>{if(!S||!pc||!S.connected)return;try{const st=await pc.getStats();let b=0,f=0,fps=0;
  st.forEach(r=>{if(r.type==='inbound-rtp'&&r.kind==='video'){b+=r.bytesReceived;fps=r.framesPerSecond||0}else if(r.type==='inbound-rtp')b+=r.bytesReceived});
  const now=performance.now(),kbps=(b-S.lastBytes)*8/(now-S.lastT);S.lastBytes=b;S.lastT=now;
  $('#stats').textContent=`${fps.toFixed?fps.toFixed(0):fps} fps · ${kbps.toFixed(0)} kbps · ${quality}`;if(!S.path)detectPath()}catch(e){}},2000);

function endSession(){if(S){S.ended=true;send({t:'bye'})}cleanup();S=null;vid.srcObject=null;$('#au').srcObject=null;
  $('#sess').style.display='none';$('#home').style.display='';hideKeys();$('#files').style.display='none';try{document.fullscreenElement&&document.exitFullscreen()}catch(e){};renderBook()}

/* ---------------- view transform */
function applyFit(){if(!VW())return;vid.style.width=VW()+'px';vid.style.height=VH()+'px';const sw=innerWidth,sh=innerHeight;const s=Math.min(sw/VW(),sh/VH());
  view.scale=s;view.tx=(sw-VW()*s)/2;view.ty=(sh-VH()*s)/2;view.fit=true;applyView()}
function applyView(){clampView();vid.style.transform=`translate(${view.tx}px,${view.ty}px) scale(${view.scale})`;drawCursor()}
function clampView(){const sw=innerWidth,sh=innerHeight,w=VW()*view.scale,h=VH()*view.scale;
  view.tx=w<=sw?(sw-w)/2:Math.min(0,Math.max(sw-w,view.tx));view.ty=h<=sh?(sh-h)/2:Math.min(0,Math.max(sh-h,view.ty))}
addEventListener('resize',()=>{if(view.fit)applyFit();else applyView()});
const toScreen=(nx,ny)=>[view.tx+nx*VW()*view.scale,view.ty+ny*VH()*view.scale];
const toNorm=(px,py)=>[Math.min(1,Math.max(0,(px-view.tx)/(VW()*view.scale))),Math.min(1,Math.max(0,(py-view.ty)/(VH()*view.scale)))];
function drawCursor(){const c=$('#cur');if(!VW()){c.style.display='none';return}
  const p=mode==='pad'?cursor:rcur;if(mode!=='pad'&&(!TOUCH||rcur.v===false)){c.style.display='none';return}
  const [x,y]=toScreen(p.x,p.y);c.style.display='block';c.style.left=x+'px';c.style.top=y+'px'}
function keepCursorVisible(){if(view.fit)return;const [x,y]=toScreen(cursor.x,cursor.y),m=40;
  if(x<m)view.tx+=m-x;if(x>innerWidth-m)view.tx-=x-(innerWidth-m);if(y<m+50)view.ty+=m+50-y;if(y>innerHeight-m)view.ty-=y-(innerHeight-m);applyView()}
function zoomAt(px,py,f){const ns=Math.min(5,Math.max(0.2,view.scale*f));const k=ns/view.scale;view.tx=px-(px-view.tx)*k;view.ty=py-(py-view.ty)*k;view.scale=ns;view.fit=false;applyView()}

/* ---------------- input: mouse (desktop) */
const stage=$('#stage');
let lastMove=0;
stage.addEventListener('mousemove',e=>{if(mode!=='direct')return;const now=performance.now();if(now-lastMove<12)return;lastMove=now;const [x,y]=toNorm(e.clientX,e.clientY);send({t:'m',x,y})});
stage.addEventListener('mousedown',e=>{if(mode!=='direct')return;hideMenus();const [x,y]=toNorm(e.clientX,e.clientY);send({t:'m',x,y});send({t:'b',b:e.button,d:1});e.preventDefault()});
stage.addEventListener('mouseup',e=>{if(mode!=='direct')return;send({t:'b',b:e.button,d:0})});
stage.addEventListener('contextmenu',e=>e.preventDefault());
stage.addEventListener('wheel',e=>{e.preventDefault();if(e.ctrlKey){zoomAt(e.clientX,e.clientY,e.deltaY<0?1.15:1/1.15);return}
  if(Math.abs(e.deltaX)>Math.abs(e.deltaY))send({t:'w',dy:e.deltaX>0?120:-120,h:1});else send({t:'w',dy:e.deltaY>0?-120:120})},{passive:false});
/* drag & drop files from the laptop onto the remote screen */
stage.addEventListener('dragover',e=>{e.preventDefault();stage.classList.add('drop')});
stage.addEventListener('dragleave',()=>stage.classList.remove('drop'));
stage.addEventListener('drop',e=>{e.preventDefault();stage.classList.remove('drop');if(e.dataTransfer.files.length)queueUploads([...e.dataTransfer.files],F.home||'')});

/* ---------------- input: touch (AnyDesk-style touchpad) */
let T={};const SENS=1.6;
stage.addEventListener('touchstart',e=>{e.preventDefault();hideMenus();const ts=e.touches;const now=Date.now();
  if(ts.length===1){T={n:1,x:ts[0].clientX,y:ts[0].clientY,t:now,moved:false,drag:false,last:T.last};
    if(mode==='direct'){const [x,y]=toNorm(T.x,T.y);cursor={x,y};send({t:'m',x,y})}
    T.lp=setTimeout(()=>{if(!T.moved&&T.n===1){T.drag=true;send({t:'b',b:0,d:1});navigator.vibrate&&navigator.vibrate(20)}},450)}
  else if(ts.length===2){clearTimeout(T.lp);const d=dist(ts),c=mid(ts);T={n:2,d0:d,c0:c,c:c,t:now,s0:view.scale,tx0:view.tx,ty0:view.ty,zoom:false,scroll:0,moved:false,last:T.last}}
  else if(ts.length===3){T={n:3,t:now,last:T.last}}
},{passive:false});
stage.addEventListener('touchmove',e=>{e.preventDefault();const ts=e.touches;
  if(T.n===1&&ts.length===1){const x=ts[0].clientX,y=ts[0].clientY,dx=x-T.x,dy=y-T.y;
    if(Math.abs(dx)+Math.abs(dy)>3)T.moved=true;
    if(mode==='pad'){const W=VW()*view.scale,H=VH()*view.scale;cursor.x=Math.min(1,Math.max(0,cursor.x+dx*SENS/W));cursor.y=Math.min(1,Math.max(0,cursor.y+dy*SENS/H));
      send({t:'m',x:cursor.x,y:cursor.y});drawCursor();keepCursorVisible()}
    else{const [nx,ny]=toNorm(x,y);cursor={x:nx,y:ny};send({t:'m',x:nx,y:ny});if(!T.drag&&T.moved){T.drag=true;send({t:'b',b:0,d:1})}}
    T.x=x;T.y=y}
  else if(T.n===2&&ts.length===2){const d=dist(ts),c=mid(ts);
    if(!T.zoom&&Math.abs(d-T.d0)>28)T.zoom=true;
    if(T.zoom){const k=d/T.d0;const ns=Math.min(5,Math.max(0.2,T.s0*k));view.scale=ns;view.tx=c[0]-(T.c0[0]-T.tx0)*(ns/T.s0);view.ty=c[1]-(T.c0[1]-T.ty0)*(ns/T.s0);view.fit=false;applyView()}
    else{T.scroll+=c[1]-T.c[1];while(Math.abs(T.scroll)>=24){send({t:'w',dy:T.scroll>0?120:-120});T.scroll-=Math.sign(T.scroll)*24}}
    if(Math.abs(c[1]-T.c0[1])+Math.abs(c[0]-T.c0[0])>8)T.moved=true;T.c=c}
},{passive:false});
stage.addEventListener('touchend',e=>{e.preventDefault();const now=Date.now();clearTimeout(T.lp);
  if(T.n===1&&e.touches.length===0){
    if(T.drag)send({t:'b',b:0,d:0});
    else if(!T.moved&&now-T.t<300){click(0);T.last=now}
    T.n=0}
  else if(T.n===2&&e.touches.length<2){if(!T.moved&&!T.zoom&&now-T.t<350)click(2);T.n=0}
  else if(T.n===3&&e.touches.length===0){toggleKb();T.n=0}
},{passive:false});
function click(b){send({t:'b',b,d:1});send({t:'b',b,d:0})}
const dist=ts=>Math.hypot(ts[0].clientX-ts[1].clientX,ts[0].clientY-ts[1].clientY);
const mid=ts=>[(ts[0].clientX+ts[1].clientX)/2,(ts[0].clientY+ts[1].clientY)/2];

/* ---------------- keyboard */
const kb=$('#kb');
function toggleKb(){if(document.activeElement===kb){kb.blur()}else{kb.value='  ';kb.focus();kb.setSelectionRange(2,2)}}
kb.addEventListener('beforeinput',e=>{e.preventDefault();
  if(e.inputType==='insertText'||e.inputType==='insertCompositionText'){if(e.data)typeText(e.data)}
  else if(e.inputType==='deleteContentBackward')tapKey('Backspace');
  else if(e.inputType==='insertLineBreak')tapKey('Enter')});
kb.addEventListener('keydown',e=>{if(['Enter','Backspace','Tab','Escape','ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(e.key)&&e.keyCode!==229){e.preventDefault();tapKey(e.key==='Enter'?'Enter':e.code||e.key)}});
function typeText(s){if(Object.values(mods).some(Boolean)&&s.length===1&&/[a-z0-9]/i.test(s)){tapKey(/[0-9]/.test(s)?'Digit'+s:'Key'+s.toUpperCase());return}send({t:'txt',s})}
function tapKey(code){const ms=Object.keys(mods).filter(k=>mods[k]);send({t:'keys',mods:ms,code});clearMods()}
function clearMods(){for(const k in mods)mods[k]=false;document.querySelectorAll('#keys [data-mod]').forEach(b=>b.classList.remove('on'))}
const inSess=e=>S&&S.connected&&!TOUCH&&e.target!==kb&&!['INPUT','SELECT','TEXTAREA'].includes(e.target.tagName)&&$('#files').style.display!=='flex';
document.addEventListener('keydown',e=>{if(!inSess(e))return;
  if((e.ctrlKey||e.metaKey)&&e.code==='KeyV')return;           // -> paste event sends our clipboard first
  e.preventDefault();send({t:'k',c:e.code,d:1})});
document.addEventListener('keyup',e=>{if(!inSess(e))return;if((e.ctrlKey||e.metaKey)&&e.code==='KeyV')return;e.preventDefault();send({t:'k',c:e.code,d:0})});
document.addEventListener('paste',e=>{if(!S||!S.connected||TOUCH)return;const t=(e.clipboardData||window.clipboardData).getData('text');e.preventDefault();
  send({t:'k',c:'ControlLeft',d:0});send({t:'clip',text:t||'',paste:true})});
addEventListener('blur',()=>{if(S&&S.connected&&!TOUCH)['ControlLeft','ControlRight','AltLeft','AltRight','ShiftLeft','ShiftRight','MetaLeft'].forEach(c=>send({t:'k',c,d:0}))});
async function pastePhoneClip(){try{const t=await navigator.clipboard.readText();send({t:'clip',text:t,paste:true});toast('Pasted on the PC')}catch(e){toast('Clipboard blocked – allow clipboard permission for this app')}}

/* ---------------- sound */
let sndOn=false;
function setSnd(on){sndOn=on;const a=$('#au');a.muted=!on;if(on)a.play().catch(()=>{});send({t:'audio',on});$('#sndb').classList.toggle('on',on);$('#sndw').setAttribute('d',on?'M15.5 8.5a5 5 0 0 1 0 7M19 5a10 10 0 0 1 0 14':'M23 9l-6 6M17 9l6 6')}

/* ---------------- files */
const F={path:'',home:'',dl:null,ups:[],busy:false,waiter:null};
function fsend(o){if(fch&&fch.readyState==='open')fch.send(JSON.stringify(o))}
function openFiles(){$('#files').style.display='flex';hideKeys();hideMenus();fsend({t:'ls',path:F.path||''})}
function onFile(data){
  if(typeof data!=='string'){if(F.dl){F.dl.parts.push(data);F.dl.got+=data.byteLength;prog('⬇ '+F.dl.name,F.dl.got,F.dl.size)}return}
  const d=JSON.parse(data);
  if(d.t==='ls'){F.path=d.path;F.home=d.home;$('#fpath').textContent=d.path;
    $('#froots').innerHTML='<option value="">Drives…</option>'+(d.roots||[]).map(r=>`<option>${esc(r)}</option>`).join('');
    $('#flist').innerHTML=d.items.length?d.items.map((it,i)=>`<div class="fi" data-i="${i}"><span>${it.d?'📁':'📄'}</span><span class="n">${esc(it.n)}</span><span class="s">${it.d?'':fsz(it.s)}</span></div>`).join(''):'<div style="padding:14px;color:#64748b">Empty folder</div>';
    $('#flist').querySelectorAll('.fi').forEach(el=>el.onclick=()=>{const it=d.items[+el.dataset.i];const p=join(d.path,it.n);
      if(it.d)fsend({t:'ls',path:p});else if(!F.dl){if(confirm('Download '+it.n+' ('+fsz(it.s)+')?'))fsend({t:'get',path:p,id:Date.now()})}else toast('Wait – a download is running')})}
  else if(d.t==='fstart'){F.dl={name:d.name,size:d.size,got:0,parts:[]};prog('⬇ '+d.name,0,d.size)}
  else if(d.t==='fend'&&F.dl){const b=new Blob(F.dl.parts);const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=F.dl.name;document.body.appendChild(a);a.click();
    setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},4000);toast('Downloaded '+F.dl.name);F.dl=null;prog()}
  else if(d.t==='pready'||d.t==='pdone'){if(F.waiter){const w=F.waiter;F.waiter=null;w(d)}}
  else if(d.t==='err'){toast('Files: '+d.msg);if(F.waiter){const w=F.waiter;F.waiter=null;w(null)}F.dl=null;prog()}
}
const join=(a,b)=>a.endsWith('/')||a.endsWith('\\')?a+b:a+(a.includes('\\')?'\\':'/')+b;
const parent=p=>{const s=p.includes('\\')?'\\':'/';const t=p.replace(/[\\/]+$/,'');const i=t.lastIndexOf(s);if(i<0)return p;const r=t.slice(0,i+1);return r.length<=3&&s==='\\'?r:(r.length>1?r.replace(/[\\/]$/,''):r)};
function prog(label,a,b){const el=$('#fprog');if(!label){el.style.display='none';return}el.style.display='block';$('#fprogt').textContent=`${label} – ${fsz(a)} / ${fsz(b)}`;$('#fprogb').style.width=(b?a*100/b:0)+'%'}
function waitMsg(){return new Promise(r=>{F.waiter=r})}
async function queueUploads(files,dir){F.ups.push(...files.map(f=>({f,dir})));if(F.busy)return;F.busy=true;
  while(F.ups.length){const {f,dir}=F.ups.shift();fsend({t:'put',dir,name:f.name,size:f.size,id:Date.now()});const r=await waitMsg();if(!r)continue;
    let off=0;while(off<f.size){const buf=await f.slice(off,off+16384).arrayBuffer();
      while(fch.bufferedAmount>4*1048576)await new Promise(res=>{fch.onbufferedamountlow=()=>{fch.onbufferedamountlow=null;res()}});
      fch.send(buf);off+=buf.byteLength;if(off%(16384*16)===0||off>=f.size)prog('⬆ '+f.name,off,f.size)}
    fsend({t:'pend',id:1});const done=await waitMsg();if(done)toast('Uploaded to '+done.path)}
  F.busy=false;prog();if($('#files').style.display==='flex')fsend({t:'ls',path:F.path})}
$('#files').addEventListener('click',e=>{const b=e.target.closest('[data-f]');if(!b)return;const f=b.dataset.f;
  if(f==='close')$('#files').style.display='none';else if(f==='up')fsend({t:'ls',path:parent(F.path)});else if(f==='home')fsend({t:'ls',path:''});
  else if(f==='refresh')fsend({t:'ls',path:F.path});else if(f==='upload')$('#fup').click()});
$('#froots').onchange=e=>{if(e.target.value)fsend({t:'ls',path:e.target.value})};
$('#fup').onchange=e=>{queueUploads([...e.target.files],F.path);e.target.value=''};

/* ---------------- toolbar */
function hideMenus(){$('#menu').style.display='none'}
function hideKeys(){$('#keys').style.display='none';const b=document.querySelector('[data-a=keys]');b&&b.classList.remove('on')}
function setMode(m){mode=m;$('#modeb').classList.toggle('on',m==='pad');drawCursor()}
$('#tb').addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b)return;const a=b.dataset.a;
  if(a==='close')endSession();
  else if(a==='menu')$('#menu').style.display=$('#menu').style.display==='block'?'none':'block';
  else if(a==='kbd')toggleKb();
  else if(a==='keys'){const k=$('#keys');const on=k.style.display!=='flex';k.style.display=on?'flex':'none';b.classList.toggle('on',on)}
  else if(a==='mode')setMode(mode==='pad'?'direct':'pad');
  else if(a==='snd')setSnd(!sndOn);
  else if(a==='files')openFiles();
  else if(a==='fit')applyFit();
  else if(a==='hide'){$('#tb').classList.add('hide');$('#grab').style.display='block'}});
const showTb=e=>{e&&e.preventDefault();$('#tb').classList.remove('hide');$('#grab').style.display='none'};
$('#grab').addEventListener('click',showTb);$('#grab').addEventListener('touchstart',showTb);
$('#menu').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;hideMenus();
  if(b.dataset.q){quality=b.dataset.q;localStorage.setItem('rm_q',quality);sendCfg();toast('Quality: '+quality)}
  if(b.dataset.k)send({t:'special',k:b.dataset.k});
  if(b.dataset.mon!=null)send({t:'mon',i:+b.dataset.mon});
  if(b.dataset.a==='pastepc')pastePhoneClip();
  if(b.dataset.a==='copypc'){if(S.pcClip!=null)writeClip(S.pcClip,true);else toast('The PC clipboard is empty')}
  if(b.dataset.a==='full'){try{document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen()}catch(err){}}});
$('#keys').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;
  if(b.dataset.mod){mods[b.dataset.mod]=!mods[b.dataset.mod];b.classList.toggle('on',mods[b.dataset.mod]);return}
  if(b.dataset.a==='pastepc'){pastePhoneClip();return}
  if(b.dataset.k2){send({t:'special',k:b.dataset.k2});return}
  if(b.dataset.c)tapKey(b.dataset.c);
  if(b.dataset.combo){const p=b.dataset.combo.split('+');const code=p.pop();send({t:'keys',mods:p,code:/^[a-z]$/.test(code)?'Key'+code.toUpperCase():code});clearMods()}});

/* deep link from Remote Managing: #c=ID&p=PW */
(function(){const h=new URLSearchParams(location.hash.slice(1));if(h.get('c')){$('#rid').value=fmt(h.get('c'));$('#rpw').value=h.get('p')||'';history.replaceState(null,'',location.pathname);connect()}})();
renderBook();setInterval(()=>{if(!S)renderBook()},30000);
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
