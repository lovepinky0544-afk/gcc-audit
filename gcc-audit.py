#!/usr/bin/env python3
import sys, ssl, socket, datetime, json, os
from urllib.parse import urlparse
import requests
import dns.resolver

REPORT_DIR = "reports"
HEADERS = {"User-Agent": "GoldCoastCyber-Audit/1.0 (authorized passive check)"}
SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Frame-Options", "X-Content-Type-Options",
    "Referrer-Policy", "Permissions-Policy",
]

def normalize(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url)
    return p.netloc, p.scheme

def check_ssl(host):
    out = {"valid": False, "issuer": None, "not_after": None, "days_left": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                out["valid"] = True
                out["issuer"] = dict(x[0] for x in cert["issuer"]).get("organizationName")
                not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                out["not_after"] = not_after.strftime("%Y-%m-%d")
                out["days_left"] = (not_after - datetime.datetime.utcnow()).days
    except Exception as e:
        out["error"] = str(e)
    return out

def check_headers(url):
    out = {"status": None, "present": {}, "missing": [], "server": None, "powered_by": None}
    try:
        r = requests.get(url, headers=HEADERS, timeout=15, allow_redirects=True)
        out["status"] = r.status_code
        out["server"] = r.headers.get("Server")
        out["powered_by"] = r.headers.get("X-Powered-By")
        lower = {k.lower(): v for k, v in r.headers.items()}
        for h in SECURITY_HEADERS:
            if h.lower() in lower:
                out["present"][h] = lower[h.lower()]
            else:
                out["missing"].append(h)
    except Exception as e:
        out["status"] = f"ERROR: {e}"
    return out

def dns_records(host):
    out = {"spf": None, "dmarc": None}
    try:
        answers = dns.resolver.resolve(host, "TXT")
        for r in answers:
            txt = b"".join(r.strings).decode(errors="ignore")
            if txt.startswith("v=spf1"):
                out["spf"] = txt
    except Exception:
        pass
    try:
        answers = dns.resolver.resolve(f"_dmarc.{host}", "TXT")
        for r in answers:
            txt = b"".join(r.strings).decode(errors="ignore")
            if "v=DMARC1" in txt:
                out["dmarc"] = txt
    except Exception:
        pass
    return out

def score(results):
    pts, total = 0, 0
    total += 2
    if results["ssl"]["valid"]: pts += 2
    total += len(SECURITY_HEADERS)
    pts += len(results["headers"]["present"])
    total += 2
    if results["dns"]["spf"]: pts += 1
    if results["dns"]["dmarc"]: pts += 1
    return round((pts / total) * 100) if total else 0

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 gcc-audit.py example.com")
        sys.exit(1)
    host, scheme = normalize(sys.argv[1])
    url = f"{scheme}://{host}"
    print(f"[*] GoldCoast Cyber Audit — {host}")
    results = {
        "target": host, "url": url,
        "date": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "ssl": check_ssl(host), "headers": check_headers(url), "dns": dns_records(host),
    }
    results["score"] = score(results)
    os.makedirs(REPORT_DIR, exist_ok=True)
    base = f"{REPORT_DIR}/{host}-{datetime.datetime.utcnow().strftime('%Y%m%d')}"
    with open(base + ".json", "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))
    print(f"[+] Saved JSON: {base}.json")

if __name__ == "__main__":
    main()
