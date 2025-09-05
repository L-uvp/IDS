import json
import re
import time
import ipaddress
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from scapy.all import sniff, IP, TCP, Raw, DNSQR, get_working_ifaces
try:
    from scapy.layers.tls.handshake import TLSClientHello
    HAVE_TLS = True
except Exception:
    HAVE_TLS = False
import threading

# ------------------ Config ------------------
DEBUG = False  # set True to print inspection details

# ------------------ Load rules ------------------
with open("rules.json", "r") as f:
    rules = json.load(f)

alerts = []

def log_alert(rule, src, dst, extra=""):
    alert = {
        "timestamp": time.strftime("%H:%M:%S"),
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "description": rule["description"],
        "src_ip": src,
        "dst_ip": dst,
        "extra": extra
    }
    alerts.append(alert)
    print(f"\n[!!!] ALERT: {rule['name']}")
    print(f"    {rule['description']}")
    print(f"    {src} -> {dst}")
    if extra:
        print(f"    Info: {extra}")

# ------------------ Interface selection ------------------
def pick_iface():
    """
    Auto-select a usable adapter on Windows:
    1) Prefer Wi-Fi/Wireless/Realtek with private IPv4 (192.168/10/172.16-31)
    2) Else any adapter with a private IPv4
    3) Else None
    """
    try:
        candidates = list(get_working_ifaces())
        # Step 1: Wi-Fi-ish with private IP
        for i in candidates:
            ip = getattr(i, "ip", None)
            if not ip:
                continue
            try:
                ipa = ipaddress.ip_address(ip)
            except ValueError:
                continue
            desc = (getattr(i, "description", "") or "") + " " + (getattr(i, "name", "") or "")
            if ipa.is_private and any(k in desc for k in ["Wi-Fi", "WiFi", "Wireless", "802.11", "Realtek", "RTL"]):
                return i.name  # <-- FIX: use .name not .dev
        # Step 2: any private IP
        for i in candidates:
            ip = getattr(i, "ip", None)
            if not ip:
                continue
            try:
                if ipaddress.ip_address(ip).is_private:
                    return i.name  # <-- FIX here too
            except ValueError:
                continue
    except Exception as e:
        print(f"[!] Interface discovery error: {e}")
    return None


# ------------------ HTTP ------------------
def parse_http_headers(payload):
    headers = {}
    # Split header section only (avoid swallowing body lines with ':')
    head_body = payload.split("\r\n\r\n", 1)
    header_lines = head_body[0].split("\r\n")[1:]  # skip request line
    for line in header_lines:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    return headers

def parse_http_request(payload):
    request = {}
    lines = payload.split("\r\n")
    if len(lines) > 0:
        # Example: "POST /gate.php HTTP/1.1"
        parts = lines[0].split()
        if len(parts) >= 2:
            request["method"] = parts[0]
            request["url"] = parts[1]
    # Parse headers
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            request[k.strip()] = v.strip()
    return request


def detect_http(packet):


    if not packet.haslayer(IP) or not packet.haslayer(Raw):
        return
    try:
        payload = packet[Raw].load.decode(errors="ignore")
    except Exception:
        return

    # Must be an HTTP request (server responses won't start with these)
    if not any(payload.startswith(m) for m in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]):
        return
    
    if TCP in packet and packet[TCP].dport == 80 and packet.haslayer(Raw):
        http_info = parse_http_request(packet[Raw].load.decode(errors="ignore"))
    # Now rules can check method, url, headers


    first_line_parts = payload.split("\r\n", 1)[0].split()
    method, url = (first_line_parts[0], first_line_parts[1]) if len(first_line_parts) >= 2 else ("", "")

    # Separate body from headers
    parts = payload.split("\r\n\r\n", 1)
    body = parts[1] if len(parts) > 1 else ""
    headers = parse_http_headers(payload)

    if DEBUG:
        print(f"[HTTP] {method} {url} ({len(body)} body bytes)")

    for rule in rules:
        if rule.get("protocol") != "http":
            continue
        match = True
        for p in rule.get("patterns", []):
            field = p.get("field", "")
            if field == "method":
                if p.get("match") and p["match"] != method:
                    match = False
            elif field == "url":
                # support either substring 'match' or 'regex'
                if "match" in p and p["match"] not in url:
                    match = False
                if "regex" in p and not re.search(p["regex"], url):
                    match = False
            elif field.startswith("header:"):
                hname = field.split(":", 1)[1]
                hv = headers.get(hname)
                if hv is None:
                    match = False
                else:
                    # use search, not match (header injections usually not at index 0)
                    if "regex" in p and not re.search(p["regex"], hv):
                        match = False
                    if "match" in p and p["match"] != hv:
                        match = False
            elif field == "body":
                if "regex" in p and not re.search(p["regex"], body):
                    match = False
                if "match" in p and p["match"] not in body:
                    match = False
            else:
                # Unknown field -> fail closed so you notice misconfigured rules
                match = False
            if not match:
                break
        if match:
            log_alert(rule, packet[IP].src, packet[IP].dst, payload[:120])

# ------------------ DNS ------------------
def detect_dns(packet):
    if not packet.haslayer(IP) or not packet.haslayer(DNSQR):
        return
    try:
        query_name = packet[DNSQR].qname.decode().strip(".")
    except Exception:
        return

    if DEBUG:
        print(f"[DNS] {query_name}")

    for rule in rules:
        if rule.get("protocol") != "dns":
            continue
        for p in rule.get("patterns", []):
            if "regex" in p and re.match(p["regex"], query_name, re.IGNORECASE):
                log_alert(rule, packet[IP].src, packet[IP].dst, f"Query: {query_name}")

# ------------------ TLS ------------------
def _extract_sni(packet):
    """
    Try to get SNI safely. Scapy TLS may not always decode on Windows.
    Return None if not available.
    """
    if not HAVE_TLS:
        return None
    try:
        if packet.haslayer(TLSClientHello):
            ch = packet[TLSClientHello]
            # Common attribute name in Scapy for SNI extension:
            if hasattr(ch, "ext_servername") and ch.ext_servername:
                try:
                    return ch.ext_servername.decode(errors="ignore")
                except Exception:
                    return str(ch.ext_servername)
    except Exception:
        return None
    return None

def detect_tls(packet):
    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return
    # Only client->server ClientHello will have SNI; ignore the rest quietly
    sni = _extract_sni(packet)
    if not sni:
        return

    if DEBUG:
        print(f"[TLS] SNI: {sni}")

    for rule in rules:
        if rule.get("protocol") != "tls":
            continue
        for p in rule.get("patterns", []):
            if "regex" in p and re.search(p["regex"], sni, re.IGNORECASE):
                log_alert(rule, packet[IP].src, packet[IP].dst, f"SNI: {sni}")

# ------------------ FTP ------------------
def detect_ftp(packet):
    if not packet.haslayer(IP) or not packet.haslayer(Raw):
        return
    try:
        payload = packet[Raw].load.decode(errors="ignore")
    except Exception:
        return
    parts = payload.strip().split()
    if len(parts) < 2:
        return

    command, filename = parts[0].upper(), parts[1]

    if DEBUG:
        print(f"[FTP] {command} {filename}")

    for rule in rules:
        if rule.get("protocol") != "ftp":
            continue
        match = True
        for p in rule.get("patterns", []):
            if p.get("field") == "command" and p.get("match") and p["match"] != command:
                match = False
            elif p.get("field") == "filename":
                if "regex" in p and not re.match(p["regex"], filename, re.IGNORECASE):
                    match = False
                if "match" in p and p["match"] != filename:
                    match = False
            else:
                # Unknown field in FTP context
                pass
            if not match:
                break
        if match:
            log_alert(rule, packet[IP].src, packet[IP].dst, f"{command} {filename}")

# ------------------ Visualization ------------------
def visualize_alerts():
    if not alerts:
        print("No alerts collected yet.")
        return
    df = pd.DataFrame(alerts)
    plt.figure(figsize=(8,5))
    sns.countplot(x="rule_name", data=df, order=df["rule_name"].value_counts().index)
    plt.title("Alerts per Rule")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.show()

# ------------------ Sniffer helper ------------------
def start_sniffer(name, bpf, handler, iface):
    def runner():
        try:
            print(f"[*] {name} sniffer on {iface} | filter: {bpf}")
            sniff(iface=iface, filter=bpf, prn=handler, store=False)
        except Exception as e:
            print(f"[!] {name} sniffer error: {e}")
    t = threading.Thread(target=runner, daemon=True)
    t.start()
    return t

# ------------------ Main ------------------
if __name__ == "__main__":
    iface = pick_iface()
    if not iface:
        print("[!] Could not auto-select a network interface. "
              "Run as Administrator and ensure Npcap is installed (WinPcap compatible, Raw 802.11).")
        print("[!] You can hardcode iface, e.g.: r\"\\Device\\NPF_{...GUID...}\"")
    else:
        print("[*] Live packet capture started (Press Ctrl+C to stop)...")
        print(f"    Using interface: {iface}")

        # Start sniffers
        start_sniffer("HTTP", "tcp port 80", detect_http, iface)
        start_sniffer("DNS", "udp port 53", detect_dns, iface)
        start_sniffer("TLS", "tcp port 443", detect_tls, iface)
        start_sniffer("FTP", "tcp port 21", detect_ftp, iface)

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[+] Capture stopped. Visualizing results...")
            visualize_alerts()
