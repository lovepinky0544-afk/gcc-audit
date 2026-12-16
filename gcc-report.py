#!/usr/bin/env python3
### GoldCoast Cyber - gcc-report
### Turns gcc-audit JSON into a branded, client-ready HTML report.
import sys, json, html

def build_html(data):
    target = html.escape(data.get("target", "unknown"))
    url = html.escape(data.get("url", ""))
    date = html.escape(data.get("date", ""))
    score = data.get("score", 0)
    ssl = data.get("ssl", {})
    headers = data.get("headers", {})
    dns = data.get("dns", {})

    ssl_ok = ssl.get("valid")
    ssl_status = "PASS" if ssl_ok else "FAIL"
    ssl_color = "#16a34a" if ssl_ok else "#dc2626"
    ssl_note = (
        f"Issuer: {html.escape(str(ssl.get('issuer')))} | Expires: {html.escape(str(ssl.get('not_after')))} ({ssl.get('days_left')} days left)"
        if ssl_ok else html.escape(str(ssl.get("error")))
    )

    missing = headers.get("missing", [])
    missing_rows = "".join(f"<li>{html.escape(h)}</li>" for h in missing) or "<li>None -- all recommended headers present</li>"

    spf = html.escape(dns.get("spf") or "Not found")
    dmarc = html.escape(dns.get("dmarc") or "Not found")

    if score >= 80:
        rating, rating_color = "Good", "#16a34a"
    elif score >= 50:
        rating, rating_color = "Needs Improvement", "#d97706"
    else:
        rating, rating_color = "High Risk", "#dc2626"

    return f"""<!DOCTYPE html>
    <html lang="en">
    <head>
    <meta charset="UTF-8">
    <title>GoldCoast Cyber Security Audit — {target}</title>
    <style>
      body {{ font-family: Arial, Helvetica, sans-serif; background: #f3f4f6; color: #111827; margin: 0; padding: 24px; }}
      .container {{ max-width: 900px; margin: auto; background: #ffffff; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); overflow: hidden; }}
      .header {{ background: #0f172a; color: #facc15; padding: 24px 32px; }}
      .header h1 {{ margin: 0; font-size: 24px; }}
      .header p {{ margin: 6px 0 0; color: #e5e7eb; font-size: 14px; }}
      .content {{ padding: 28px 32px; }}
      .score-box {{ display: flex; align-items: center; justify-content: space-between; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 10px; padding: 20px; margin-bottom: 24px; }}
      .score {{ font-size: 42px; font-weight: bold; color: {rating_color}; }}
      .rating {{ font-size: 18px; font-weight: bold; color: {rating_color}; }}
      h2 {{ font-size: 18px; border-bottom: 2px solid #facc15; padding-bottom: 6px; margin-top: 28px; }}
      .row {{ margin: 10px 0; }}
      .label {{ font-weight: bold; }}
      .badge {{ display: inline-block; padding: 4px 10px; border-radius: 6px; font-size: 13px; font-weight: bold; color: #fff; background: {ssl_color}; }}
      ul {{ margin: 8px 0 0 20px; }}
      .footer {{ padding: 18px 32px; background: #f9fafb; font-size: 12px; color: #6b7280; border-top: 1px solid #e5e7eb; }}
    </style>
    </head>
    <body>
    <div class="container">
      <div class="header">
        <div style="display:flex; align-items:center; gap:14px;">
          <svg width="46" height="46" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg">
            <path d="M32 4 L56 14 V32 C56 46 45 56 32 60 C19 56 8 46 8 32 V14 Z" fill="#0f172a" stroke="#facc15" stroke-width="3"/>
            <text x="32" y="39" text-anchor="middle" font-size="20" font-weight="bold" fill="#facc15" font-family="Arial">GC</text>
          </svg>
          <div>
            <h1>GoldCoast Cyber</h1>
            <p>Website Security Audit Report — {url}</p>
          </div>
        </div>
      </div>
      <div class="content">
        <p><span class="label">Target:</span> {target} &nbsp;|&nbsp; <span class="label">Date:</span> {date}</p>
        <div class="score-box">
          <div>
            <div class="label">Overall Security Score</div>
            <div class="rating">{rating}</div>
          </div>
          <div class="score">{score}<span style="font-size:18px;color:#6b7280">/100</span></div>
        </div>
        <h2>1. SSL / HTTPS</h2>
        <p><span class="badge">{ssl_status}</span></p>
        <p>{ssl_note}</p>
        <h2>2. HTTP Security Headers</h2>
        <p><span class="label">Missing recommended headers:</span></p>
        <ul>{missing_rows}</ul>
        <p><span class="label">Server:</span> {html.escape(str(headers.get('server')))} | <span class="label">X-Powered-By:</span> {html.escape(str(headers.get('powered_by')))}</p>
        <h2>3. Email Security (DNS)</h2>
        <div class="row"><span class="label">SPF:</span> {spf}</div>
        <div class="row"><span class="label">DMARC:</span> {dmarc}</div>
        <h2>4. Recommended Next Steps</h2>
        <ul>
          <li>Enable HSTS, CPP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.</li>
          <li>Ensure SSL certificate renewal at least 14 days before expiry.</li>
          <li>Maintain SPF and DMARC policies to protect business email.</li>
          <li>Enable 2FA for all staff accounts and review admin exposure.</li>
        </ul>
      </div>
      <div class="footer">
        Prepared by GoldCoast Cyber — Practical cybersecurity for growing businesses.<br>
        Passive, non-intrusive audit performed with authorization.
<strong>contact:</strong> 0372001980 | +233249391149 
      </div>
    </div>
    </body>
    </html>"""

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 gcc-report.py reports/example.com-YYYYMMDD.json")
        sys.exit(1)
    path = sys.argv[1]
    with open(path) as f:
        data = json.load(f)
    out_path = path.replace(".json", ".html")
    with open(out_path, "w") as f:
        f.write(build_html(data))
    print(f"[+] HTML report saved: {out_path}")
