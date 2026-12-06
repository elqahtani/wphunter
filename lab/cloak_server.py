#!/usr/bin/env python3
"""Judol cloaking simulator — LAB USE ONLY, binds to 127.0.0.1.

Reproduces the serving logic of real judol kits so wphunter can be demonstrated
and tested without infecting a real WordPress site. No gambling site is contacted:
redirect targets use the reserved .test TLD.

Modes (combine with commas, default: all):
  ua        Googlebot/Bingbot User-Agent gets extra gambling content (old-school kit)
  referrer  Mobile visitors arriving from Google are redirected to a gambling site
  ipverify  Spam pages are served only to *verified* Googlebot IPs (reverse DNS);
            spoofed bots are bounced to the homepage, humans get 404
            (technique documented by Sucuri, Jan 2026)

  python3 lab/cloak_server.py --port 8899 --mode ipverify,referrer
"""
import argparse
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLEAN = """<!doctype html><html><head><title>Fakultas Teknik — Universitas Contoh</title></head>
<body><h1>Fakultas Teknik</h1><p>Selamat datang di website resmi Fakultas Teknik. Informasi
penerimaan mahasiswa baru, jadwal kuliah dan pengumuman akademik.</p>
<a href="/berita/">Berita</a> <a href="/akademik/">Akademik</a></body></html>"""

SPAM = """<!doctype html><html><head><title>SLOT GACOR HARI INI ⭐ Situs Slot88 Maxwin Terpercaya</title>
<meta name="description" content="Daftar slot gacor hari ini, bocoran rtp slot, togel hongkong"></head>
<body><h1>Slot Gacor Hari Ini - Link Alternatif WDBOS</h1>
<p>Situs judi online terpercaya, slot deposit pulsa, bonus new member, rtp live tertinggi.</p>
<a href="http://wdbos-login.test/">WDBOS Login</a> <a href="http://arena303-link.test/">Arena303</a>
</body></html>"""

UA_EXTRA = """<div><h2>Slot Gacor Maxwin</h2><p>Togel hongkong, judi bola, slot88 rtp slot gacor
hari ini.</p><a href="http://slot88-gacor.test/">slot88</a></div>"""

SPAM_PATHS = ("/slot-gacor-hari-ini/", "/?p=wdbos", "/berita/slot-gacor-maxwin/")
REDIRECT_TARGET = "http://wdbos-login.test/?ref=fakultas"
BOTS = ("googlebot", "bingbot")


def verified_google(ip: str) -> bool:
    """What the malware does: reverse DNS must end in googlebot.com / google.com."""
    try:
        host = socket.gethostbyaddr(ip)[0]
    except OSError:
        return False
    return host.endswith((".googlebot.com", ".google.com"))


class Handler(BaseHTTPRequestHandler):
    modes = set()

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body="", headers=None):
        b = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        ua = self.headers.get("User-Agent", "").lower()
        ref = self.headers.get("Referer", "").lower()
        is_bot = any(b in ua for b in BOTS)
        is_mobile = "mobile" in ua or "android" in ua
        path = self.path

        if "ipverify" in self.modes and path in SPAM_PATHS:
            if is_bot and verified_google(self.client_address[0]):
                return self._send(200, SPAM)
            if is_bot:  # fake bot: punish by bouncing to homepage
                return self._send(302, "", {"Location": "/"})
            return self._send(404, "<h1>404 Not Found</h1>")

        if "referrer" in self.modes and not is_bot and is_mobile and "google." in ref:
            return self._send(302, "", {"Location": REDIRECT_TARGET})

        if path.split("?")[0] in ("/", "/page/2/") or path.startswith("/?s="):
            body = CLEAN
            if "ua" in self.modes and is_bot:
                body = CLEAN.replace("</body>", UA_EXTRA + "</body>")
            return self._send(200, body)
        if path in ("/sitemap.xml", "/wp-sitemap.xml"):
            return self._send(404, "")
        return self._send(404, "<h1>404 Not Found</h1>")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--mode", default="ua,referrer,ipverify")
    a = ap.parse_args()
    Handler.modes = set(a.mode.split(","))
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"[lab] cloaking simulator on http://127.0.0.1:{a.port} modes={sorted(Handler.modes)}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
