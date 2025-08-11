#!/usr/bin/env python3
"""
network_scanner_adv.py
Advanced multi-threaded scanner with protocol-aware probes and per-target reports.
"""

import socket
import concurrent.futures
import ipaddress
import ssl
import csv
import json
from datetime import datetime
from html import escape

# ---------- Config ----------
PORT_TIMEOUT = 0.7       # seconds for connect_ex
BANNER_TIMEOUT = 1.0     # seconds for banner probes
MAX_WORKERS = 200        # threadpool size for port scanning per host
# ----------------------------

def safe_filename(name: str) -> str:
    return name.replace('.', '_').replace('/', '_').replace(':', '_')

def scan_port_connect(ip, port):
    """Basic TCP connect to see if port is open."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(PORT_TIMEOUT)
            result = s.connect_ex((ip, port))
            return result == 0
    except Exception:
        return False

def grab_banner_tcp(ip, port):
    """Try to grab a banner generically (short read)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))
        try:
            data = s.recv(2048)
            return data.decode(errors="ignore").strip()
        except Exception:
            return None
        finally:
            s.close()
    except Exception:
        return None

def probe_ftp(ip, port):
    """FTP: read banner and try anonymous login (non-intrusive)."""
    result = {"banner": None, "anonymous_ok": False}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))
        banner = s.recv(2048).decode(errors="ignore").strip()
        result["banner"] = banner
        # Try anonymous login attempt (very simple):
        try:
            s.sendall(b"USER anonymous\r\n")
            resp = s.recv(1024).decode(errors="ignore")
            if "230" in resp or "331" in resp:
                result["anonymous_ok"] = True
        except Exception:
            pass
        s.close()
    except Exception:
        pass
    return result

def probe_http(ip, port):
    """HTTP: send HEAD, return server header and title if available."""
    res = {"server": None, "title": None, "status": None}
    try:
        req = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))
        s.sendall(req.encode())
        data = b""
        try:
            data = s.recv(4096)
        except Exception:
            pass
        header_text = data.decode(errors="ignore")
        # parse Server header and status
        lines = header_text.splitlines()
        if lines:
            res["status"] = lines[0].strip()
        for line in lines:
            if line.lower().startswith("server:"):
                res["server"] = line.partition(":")[2].strip()
        s.close()
        # Try to fetch title if server responded and port is 80
        if port in (80, 8080) or res["server"]:
            try:
                # Simple GET to fetch small response for title
                s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s2.settimeout(BANNER_TIMEOUT)
                s2.connect((ip, port))
                s2.sendall(f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
                raw = b""
                while True:
                    chunk = s2.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                    if len(raw) > 16_384:
                        break
                txt = raw.decode(errors="ignore")
                # find <title>
                start = txt.lower().find("<title")
                if start != -1:
                    start_tag_close = txt.find(">", start)
                    end = txt.lower().find("</title>", start_tag_close)
                    if end != -1:
                        title = txt[start_tag_close+1:end].strip()
                        res["title"] = title
                s2.close()
            except Exception:
                pass
    except Exception:
        pass
    return res

def probe_https_cert(ip, port):
    """Get TLS certificate subject/issuer/validity if possible."""
    res = {"subject": None, "issuer": None, "notBefore": None, "notAfter": None}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=BANNER_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                # cert is dict with 'subject' and 'issuer'
                subj = cert.get("subject", ())
                iss = cert.get("issuer", ())
                def fmt_name(parts):
                    return ", ".join("=".join(attr) for attrs in parts for attr in attrs)
                if subj:
                    res["subject"] = fmt_name(subj)
                if iss:
                    res["issuer"] = fmt_name(iss)
                res["notBefore"] = cert.get("notBefore")
                res["notAfter"] = cert.get("notAfter")
    except Exception:
        pass
    return res

def probe_smtp(ip, port):
    res = {"banner": None}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        res["banner"] = banner
        # Try EHLO
        try:
            s.sendall(b"EHLO test.example\r\n")
            resp = s.recv(1024).decode(errors="ignore")
            res["ehlo"] = resp.strip()
        except Exception:
            pass
        s.close()
    except Exception:
        pass
    return res

def probe_ssh(ip, port):
    res = {"banner": None}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(BANNER_TIMEOUT)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        res["banner"] = banner
        s.close()
    except Exception:
        pass
    return res

def probe_port(ip, port):
    """Detect service specifics based on common ports (non-exhaustive)."""
    info = {"port": port, "open": False, "service": None, "details": {}}
    if not scan_port_connect(ip, port):
        return info
    info["open"] = True
    # generic banner
    b = grab_banner_tcp(ip, port)
    if b:
        info["details"]["banner_raw"] = b

    # protocol-specific probes
    try:
        if port in (21,):
            info["service"] = "ftp"
            info["details"].update(probe_ftp(ip, port))
        elif port in (80, 8080, 8000, 8008):
            info["service"] = "http"
            info["details"].update(probe_http(ip, port))
        elif port in (443, 8443):
            info["service"] = "https"
            info["details"].update(probe_https_cert(ip, port))
        elif port in (25, 587, 465):
            info["service"] = "smtp"
            info["details"].update(probe_smtp(ip, port))
        elif port in (22,):
            info["service"] = "ssh"
            info["details"].update(probe_ssh(ip, port))
        else:
            # fallback: try to resolve known service name
            try:
                svc = socket.getservbyport(port)
                info["service"] = svc
            except Exception:
                info["service"] = "unknown"
    except Exception:
        pass
    return info

def scan_host(ip, ports, per_host_workers=100):
    """Scan a single host's ports concurrently and collect structured results."""
    results = {"target": ip, "scanned_at": datetime.utcnow().isoformat(), "ports": []}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(per_host_workers, len(ports))) as exe:
        futures = {exe.submit(probe_port, ip, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            try:
                r = fut.result()
                if r:
                    results["ports"].append(r)
                    if r.get("open"):
                        # print progress for open ports
                        svc = r.get("service") or "?"
                        print(f"[+] {ip}:{r['port']} OPEN ({svc})")
            except Exception:
                pass
    return results

def save_json_report(target, data):
    fn = f"scan_results_{safe_filename(target)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(fn, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[+] JSON report saved: {fn}")
    return fn

def save_html_report(target, data):
    fn = f"scan_results_{safe_filename(target)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    html_parts = []
    html_parts.append(f"<html><head><meta charset='utf-8'><title>Scan report {escape(target)}</title></head><body>")
    html_parts.append(f"<h1>Scan report for {escape(target)}</h1>")
    html_parts.append(f"<p>Scanned at: {escape(data.get('scanned_at',''))}</p>")
    html_parts.append("<table border='1' cellpadding='6' cellspacing='0'><tr><th>Port</th><th>Open</th><th>Service</th><th>Details</th></tr>")
    for p in sorted(data.get("ports", []), key=lambda x: x["port"]):
        details = "<pre>" + escape(json.dumps(p.get("details", {}), indent=2)) + "</pre>"
        html_parts.append(f"<tr><td>{p['port']}</td><td>{p['open']}</td><td>{escape(str(p.get('service','')))}</td><td>{details}</td></tr>")
    html_parts.append("</table></body></html>")
    with open(fn, "w", encoding="utf-8") as f:
        f.write("\n".join(html_parts))
    print(f"[+] HTML report saved: {fn}")
    return fn

def append_summary_csv(summary_rows, csvname="scan_summary.csv"):
    # if file exists we append header only once, but keep it simple: always append rows
    need_header = False
    try:
        with open(csvname, "x", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["target", "scanned_at", "open_port", "service", "details_json"])
            need_header = False
    except FileExistsError:
        pass

    with open(csvname, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for row in summary_rows:
            writer.writerow(row)
    print(f"[+] Summary CSV updated: {csvname}")

def expand_ports(port_range_str):
    """Parse strings like '1-1024' or '22,80,443,8000-8100'"""
    parts = port_range_str.split(',')
    ports = set()
    for p in parts:
        p = p.strip()
        if '-' in p:
            a, b = p.split('-', 1)
            ports.update(range(int(a), int(b)+1))
        else:
            if p:
                ports.add(int(p))
    return sorted(ports)

def main():
    print("=== Advanced Network Scanner (safe, non-exploitative) ===")
    target = input("Enter target IP or CIDR (e.g., 192.168.1.1 or 192.168.1.0/24): ").strip()
    pr = input("Enter port range (e.g., 1-1024 or 22,80,443): ").strip() or "1-1024"
    ports = expand_ports(pr)

    start = datetime.now()
    all_summary_rows = []

    # If it's a single IP or CIDR
    try:
        net = ipaddress.IPv4Network(target, strict=False)
        targets = [str(ip) for ip in net]
    except Exception:
        targets = [target]

    print(f"[+] Scanning {len(targets)} target(s) ...")

    for tgt in targets:
        print(f"\n[*] Scanning host {tgt}")
        results = scan_host(tgt, ports, per_host_workers=100)

        # Save detailed reports
        json_file = save_json_report(tgt, results)
        html_file = save_html_report(tgt, results)

        # Prepare summary rows (one row per open port)
        for p in results["ports"]:
            if p.get("open"):
                details_json = json.dumps(p.get("details", {}), ensure_ascii=False)
                all_summary_rows.append([tgt, results.get("scanned_at", ""), p["port"], p.get("service"), details_json])

    # Save combined CSV summary if at least one open port found
    if all_summary_rows:
        append_summary_csv(all_summary_rows)
    else:
        print("[*] No open ports found across scanned targets (or none matched configured probes).")

    end = datetime.now()
    print(f"\n[+] Full scan completed in {end - start}")

if __name__ == "__main__":
    main()