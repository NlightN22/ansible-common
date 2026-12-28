#!/usr/bin/env python3
"""Check whether this host's public IPv4 is usable for Russian services.

Read-only, stdlib only. Run it ON the host that owns the address:
    ssh root@HOST python3 - < scripts/check-ip-russia.py
TLS verification is off on purpose: many Russian sites use a national CA.
"""
import ipaddress
import json
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import uuid

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36"
TIMEOUT = 15
GEO = {
    "ipinfo.io": ("https://ipinfo.io/json", "country"),
    "ip-api.com": ("http://ip-api.com/json/{ip}", "countryCode"),
    "ipwho.is": ("https://ipwho.is/{ip}", "country_code"),
    "country.is": ("https://api.country.is/{ip}", "country"),
    "geojs.io": ("https://get.geojs.io/v1/ip/geo/{ip}.json", "country_code"),
}
SITES = {
    "Gosuslugi": "https://www.gosuslugi.ru/",
    "Gosuslugi sign-in": "https://esia.gosuslugi.ru/login/",
    "FNS site": "https://www.nalog.gov.ru/",
    "FNS personal account (individuals)": "https://lkfl2.nalog.ru/lkfl/login",
    "FNS personal account (entrepreneurs)": "https://lkipgost2.nalog.ru/lk",
    "FNS personal account (companies)": "https://lkul.nalog.ru/",
    "Russian Post": "https://www.pochta.ru/",
    "Arbitration case files": "https://kad.arbitr.ru/",
    "My Arbitr filing": "https://my.arbitr.ru/",
    "Courts of general jurisdiction": "https://sudrf.ru/",
    "Sberbank Online": "https://online.sberbank.ru/",
    "Yandex": "https://ya.ru/",
    "Mail.ru": "https://mail.ru/",
    "Megafon account": "https://lk.megafon.ru/",
}
TCP = {"Multifon SIP (TCP 5060)": ("multifon.ru", 5060)}

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "ru"})
    with urllib.request.urlopen(request, timeout=TIMEOUT, context=ctx) as response:
        return response.status, response.read(200000)


def site(url):
    started = time.time()
    try:
        status, _ = fetch(url)
    except urllib.error.HTTPError as error:
        status = error.code
    except Exception as error:  # timeout, reset, DNS
        reason = str(getattr(error, "reason", error))
        if "HANDSHAKE" in reason:  # the site wants TLS we cannot offer (e.g. GOST)
            return "CHECK", "TLS handshake refused; open in a browser"
        return "FAIL", reason[:60]
    note = "HTTP %s, %.1fs" % (status, time.time() - started)
    if status < 400:
        return "OK", note
    # 401/403/429 etc. are often anti-bot answers: a person must confirm.
    return ("FAIL" if status == 451 else "CHECK"), note


def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=8):
            return "OK", "connected"
    except OSError as error:
        return "FAIL", str(error)[:60]


def own_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip",
                "https://checkip.amazonaws.com", "https://ipv4-internet.yandex.net/api/v0/ip"):
        try:
            found = fetch(url)[1].decode().strip().strip('"')
            if ipaddress.ip_address(found).is_global:
                return found
        except Exception:
            continue
    raise SystemExit("cannot determine the public IP from this host")


def main():
    ip = own_ip()
    rows = []
    for name, (url, key) in GEO.items():
        try:
            country = json.loads(fetch(url.format(ip=ip))[1]).get(key) or "?"
        except Exception:
            rows.append(("Geo " + name, "CHECK", "lookup failed"))
            continue
        rows.append(("Geo " + name, "OK" if country == "RU" else "FAIL", country))
    rows += [(name,) + site(url) for name, url in SITES.items()]
    rows += [(name,) + tcp(*target) for name, target in TCP.items()]

    print("Public IP: %s (%s)" % (ip, socket.gethostname()))
    for name, result, note in rows:
        print("[%s] %-38s %s" % ({"OK": "x", "FAIL": " ", "CHECK": "?"}[result], name, note))
    totals = {value: sum(1 for row in rows if row[1] == value) for value in ("OK", "FAIL", "CHECK")}
    print("Passed: %(OK)d  Failed: %(FAIL)d  Manual check: %(CHECK)d" % totals)


if __name__ == "__main__":
    main()
