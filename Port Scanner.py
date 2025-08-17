import socket
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import time
import datetime as dt
import re
import json
import csv
import queue
import sys

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
except Exception as e:
    print("Tkinter is required to run this app.")
    raise

# ---------------------------- Utility helpers ----------------------------

def ping_host(ip: str, timeout_ms: int = 800):
    """Ping host once. Return (alive: bool, latency_ms: float|None, ttl: int|None). macOS/Linux compatible."""
    timeout_opt = str(timeout_ms)
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", timeout_opt, ip],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        out = proc.stdout
        alive = proc.returncode == 0
        latency = None
        ttl = None
        if out:
            m = re.search(r"time=([0-9.]+) ms", out)
            if m:
                latency = float(m.group(1))
            m2 = re.search(r"ttl=([0-9]+)", out)
            if m2:
                ttl = int(m2.group(1))
        return alive, latency, ttl
    except Exception:
        return False, None, None


def reverse_dns(ip: str):
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def arp_mac(ip: str):
    """Attempt to fetch MAC via ARP table (best-effort)."""
    try:
        proc = subprocess.run(["arp", "-n", ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out = proc.stdout
        m = re.search(r" at ([0-9a-f:]{11,17}) ", out, re.I)
        if m:
            return m.group(1).lower()
    except Exception:
        pass
    return None


def os_guess_from_ttl(ttl: int | None):
    if ttl is None:
        return None
    if ttl >= 120:
        return "Linux/Unix/BSD (ttl≈255)"
    if 60 <= ttl < 120:
        return "Windows (ttl≈128)"
    if 30 <= ttl < 60:
        return "Older/Linux (ttl≈64)"
    return "Unknown"

# Small built-in OUI vendor hints (common prefixes only; best-effort)
OUI_VENDOR = {
    "00:1a:79": "Cisco",
    "00:1b:21": "HP",
    "00:1c:b3": "Apple",
    "00:1d:d8": "Dell",
    "00:24:e8": "Ubiquiti",
    "00:50:56": "VMware",
    "3c:5a:b4": "MikroTik",
    "b8:27:eb": "Raspberry Pi",
    "fc:ec:da": "Samsung",
    "f4:f5:e8": "Xiaomi",
}

def mac_vendor(mac: str | None):
    if not mac:
        return None
    prefix = ":".join(mac.split(":")[:3]).lower()
    return OUI_VENDOR.get(prefix)


COMMON_PORTS = [
    21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143,
    161, 389, 443, 445, 465, 502, 514, 515, 543, 548, 554, 587, 631,
    636, 873, 990, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2375,
    3000, 3128, 3306, 3389, 3690, 4000, 4444, 4567, 5000, 5060, 5432,
    5601, 5672, 5900, 5985, 5986, 6379, 6443, 6667, 7001, 7002, 8000,
    8008, 8080, 8081, 8200, 8443, 8500, 8585, 8761, 8888, 9000, 9092,
    9200, 9300, 11211, 27017
]

SERVICE_GUESSES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    502: "Modbus",
    515: "LPD",
    548: "AFP",
    554: "RTSP",
    587: "SMTP (Submission)",
    631: "IPP (Printing)",
    636: "LDAPS",
    873: "rsync",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2375: "Docker",
    3000: "Dev web",
    3128: "Proxy",
    3306: "MySQL",
    3389: "RDP",
    3690: "SVN",
    4000: "Remote mgmt",
    4444: "Metasploit/Custom",
    4567: "Galera",
    5000: "HTTP/Flask",
    5060: "SIP",
    5432: "PostgreSQL",
    5601: "Kibana",
    5672: "RabbitMQ",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM(SSL)",
    6379: "Redis",
    6443: "K8s API",
    6667: "IRC",
    7001: "WebLogic",
    7002: "WebLogic SSL",
    8000: "HTTP",
    8008: "HTTP",
    8080: "HTTP",
    8081: "HTTP",
    8200: "UPnP/Media",
    8443: "HTTPS",
    8500: "Consul",
    8585: "Code server",
    8761: "Eureka",
    8888: "Jupyter/HTTP",
    9000: "Sonar/Dev",
    9092: "Kafka",
    9200: "Elasticsearch",
    9300: "Elastic internal",
    11211: "Memcached",
    27017: "MongoDB",
}

# ---------------------------- Enrichment helpers ----------------------------

def _safe_recv(sock: socket.socket, nbytes: int = 4096, timeout: float = 0.8):
    """Receive some bytes with a short timeout; non-fatal if nothing."""
    try:
        sock.settimeout(timeout)
        return sock.recv(nbytes)
    except Exception:
        return b""


def parse_http_response(raw: bytes):
    """Very small HTTP parser for status line + headers; returns (status, headers_dict, body_snippet)."""
    try:
        text = raw.decode("iso-8859-1", errors="ignore")
        head, _, body = text.partition("\r\n\r\n")
        lines = head.split("\r\n")
        status = None
        if lines:
            m = re.match(r"HTTP/\d\.\d\s+(\d{3})", lines[0])
            if m:
                status = int(m.group(1))
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body_snippet = body[:512]
        return status, headers, body_snippet
    except Exception:
        return None, {}, ""
    

def try_fetch_tls_info(ip: str, port: int, timeout: float):
    """Connect with TLS and extract certificate and cipher details (no HTTP logic here)."""
    info = {}
    try:
        ctx = ssl.create_default_context()
        # Do not verify hostname (we're scanning by IP); but keep cert structure
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                info["tls_version"] = ssock.version()
                try:
                    ciph, proto, bits = ssock.cipher()
                    info["tls_cipher"] = ciph
                    info["tls_cipher_bits"] = bits
                except Exception:
                    pass
                subject = dict(x[0] for x in cert.get('subject', []))
                issuer = dict(x[0] for x in cert.get('issuer', []))
                info["tls_subject"] = subject.get('commonName')
                info["tls_issuer"] = issuer.get('commonName')
                info["tls_serialNumber"] = cert.get('serialNumber')
                # SANs
                sans = [v for (k, v) in cert.get("subjectAltName", []) if k.lower() in ("dns","ip address")]
                if sans:
                    info["tls_SANs"] = ", ".join(sans)
                # Validity / flags
                nb = cert.get('notBefore')
                na = cert.get('notAfter')
                info["tls_notBefore"] = nb
                info["tls_notAfter"] = na
                try:
                    nb_ts = ssl.cert_time_to_seconds(nb)
                    na_ts = ssl.cert_time_to_seconds(na)
                    now = time.time()
                    if na_ts < now:
                        info["tls_flag_expired"] = True
                    elif (na_ts - now) < 30*24*3600:
                        info["tls_flag_expiring_30d"] = True
                except Exception:
                    pass
                # Heuristic self-signed
                if info.get("tls_subject") and info.get("tls_issuer") and info["tls_subject"] == info["tls_issuer"]:
                    info["tls_flag_self_signed"] = True
    except Exception:
        pass
    return info


def http_enrich(ip: str, port: int, timeout: float = 0.8):
    """Best-effort HTTP/HTTPS enrichment using raw sockets + minimal parsing."""
    hints = {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            host_hdr = ip
            # Try HEAD first
            req = f"HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: adv-scan/1.0\r\nConnection: close\r\n\r\n".encode()
            s.sendall(req)
            data = _safe_recv(s, 8192, timeout)
            if not data:
                return hints
            status, headers, body_snip = parse_http_response(data)
            if status:
                hints["http_status"] = status
            if "server" in headers:
                hints["http_server"] = headers["server"]
            if "x-powered-by" in headers:
                hints["http_x_powered_by"] = headers["x-powered-by"]
            if "strict-transport-security" in headers:
                hints["http_hsts"] = headers["strict-transport-security"]
            if "location" in headers:
                hints["http_location"] = headers["location"]
                hints["http_flag_redirect"] = True
            # If it's HTML-ish and we have no title, try a tiny GET for <title>
            if b"<html" in data.lower() or b"<title" in data.lower():
                title = re.search(r"<title>(.*?)</title>", data.decode(errors="ignore"), re.I | re.S)
                if title:
                    hints["http_title"] = re.sub(r"\s+", " ", title.group(1).strip())
            else:
                # tiny GET to look for a title
                try:
                    s2 = socket.create_connection((ip, port), timeout=timeout)
                    s2.settimeout(timeout)
                    req2 = f"GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: adv-scan/1.0\r\nConnection: close\r\n\r\n".encode()
                    s2.sendall(req2)
                    data2 = _safe_recv(s2, 8192, timeout)
                    if data2:
                        title = re.search(r"<title>(.*?)</title>", data2.decode(errors="ignore"), re.I | re.S)
                        if title:
                            hints["http_title"] = re.sub(r"\s+", " ", title.group(1).strip())
                except Exception:
                    pass
            return hints
    except Exception:
        return hints


def ssh_banner(ip: str, port: int, timeout: float = 0.8):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = _safe_recv(s, 512, timeout)
            if data:
                line = data.decode(errors="ignore").strip()
                if line.startswith("SSH-"):
                    return {"ssh_banner": line}
    except Exception:
        pass
    return {}


def smtp_enrich(ip: str, port: int, timeout: float = 0.8):
    """Read greeting, EHLO, detect STARTTLS (safe/no auth)."""
    hints = {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            greet = _safe_recv(s, 1024, timeout).decode(errors="ignore")
            if greet:
                first = greet.splitlines()[0] if greet.splitlines() else greet.strip()
                hints["smtp_greeting"] = first.strip()
            # EHLO
            try:
                s.sendall(b"EHLO scanner.example\r\n")
                resp = _safe_recv(s, 2048, timeout).decode(errors="ignore").lower()
                if "starttls" in resp:
                    hints["smtp_starttls"] = True
                if resp:
                    # Keep only first 300 chars for UI
                    hints["smtp_ehlo"] = resp[:300]
            except Exception:
                pass
    except Exception:
        pass
    return hints


def imap_pop_ftp_banner(ip: str, port: int, timeout: float = 0.8):
    """For IMAP/POP/FTP, just collect the initial greeting banner."""
    key = {143: "imap_banner", 993: "imaps_banner", 110: "pop3_banner",
           995: "pop3s_banner", 21: "ftp_banner"}.get(port, "service_banner")
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = _safe_recv(s, 1024, timeout)
            if data:
                return {key: data.decode(errors="ignore").strip()}
    except Exception:
        pass
    return {}


def vnc_enrich(ip: str, port: int, timeout: float = 0.8):
    """Read VNC version and (if possible) offered security types."""
    hints = {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # Server should send "RFB xxx.yyy\n"
            ver = _safe_recv(s, 64, timeout)
            if not ver:
                return hints
            try:
                ver_str = ver.decode(errors="ignore").strip()
            except Exception:
                ver_str = str(ver)
            hints["vnc_protocol"] = ver_str
            # Echo back a supported version to receive security types
            # Default to 3.8 if server offered it; else fall back to what we saw (best-effort)
            chosen = b"RFB 003.008\n" if b"003.008" in ver else ver
            try:
                s.sendall(chosen)
                # For 3.3/3.7/3.8 servers, next bytes indicate security types
                sec = _safe_recv(s, 32, timeout)
                if sec:
                    hints["vnc_security_raw"] = sec.hex()
            except Exception:
                pass
    except Exception:
        pass
    return hints


def try_fetch_tls_info_on_known_https(ip: str, port: int, timeout: float):
    """For HTTPS-like ports, combine TLS cert/cipher info with HTTP hints when possible."""
    hints = {}
    # TLS layer info
    hints.update(try_fetch_tls_info(ip, port, timeout))
    # Sometimes HTTPS servers also respond to HTTP/1.1 over TLS (we won't do HTTP parsing here)
    return hints


def grab_banner(ip: str, port: int, timeout: float = 0.8):
    """
    Enrichment per port. Intentionally lightweight and safe:
    - HTTP: status/headers/title
    - HTTPS: TLS cert+version+cipher
    - SSH: version banner
    - SMTP: greeting + EHLO + STARTTLS flag
    - IMAP/POP/FTP: greeting banner
    - VNC: version + security raw
    - Others: send CRLF once and capture any banner
    """
    hints = {}
    try:
        if port in (80, 8000, 8008, 8080, 8081):
            hints.update(http_enrich(ip, port, timeout))
            return hints
        if port in (443, 8443, 9443, 4443):
            hints.update(try_fetch_tls_info_on_known_https(ip, port, timeout))
            return hints
        if port == 22:
            hints.update(ssh_banner(ip, port, timeout))
            return hints
        if port in (25, 587):
            hints.update(smtp_enrich(ip, port, timeout))
            return hints
        if port in (143, 993, 110, 995, 21):
            hints.update(imap_pop_ftp_banner(ip, port, timeout))
            return hints
        if port == 5900:
            hints.update(vnc_enrich(ip, port, timeout))
            return hints
        if port == 3389:
            # Non-intrusive: if we can connect, we at least know RDP is speaking something
            # Some servers send nothing until client hello; we mark presence only.
            hints["rdp_hint"] = "RDP service reachable"
            return hints

        # Generic banner poke
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                s.sendall(b"\r\n")
            except Exception:
                pass
            data = _safe_recv(s, 512, timeout)
            if data:
                hints["banner"] = data.decode(errors='ignore').strip()
    except Exception:
        pass
    return hints


# ---------------------------- Scanner core ----------------------------

class Scanner:
    def __init__(self, ip_input: str, ports_mode: str, timeout: float, max_workers: int, stop_event: threading.Event, progress_cb=None, per_host_cb=None, port_progress_cb=None, per_port_scan_cb=None):
        self.ip_input = ip_input.strip()
        self.ports_mode = ports_mode
        self.timeout = timeout
        self.max_workers = max_workers
        self.stop_event = stop_event
        self.progress_cb = progress_cb or (lambda *a, **k: None)
        self.per_host_cb = per_host_cb or (lambda *a, **k: None)
        self.port_progress_cb = port_progress_cb or (lambda *a, **k: None)
        self.per_port_scan_cb = per_port_scan_cb or (lambda *a, **k: None)
        self.targets = self._expand_targets(self.ip_input)
        self.total_ports = 65535 if ports_mode == "all" else len(COMMON_PORTS)

    def _expand_targets(self, text: str):
        parts = [p.strip() for p in text.split(',') if p.strip()]
        ips = []
        for p in parts:
            try:
                if '/' in p:
                    net = ipaddress.ip_network(p, strict=False)
                    ips.extend([str(ip) for ip in net.hosts()])
                else:
                    ips.append(str(ipaddress.ip_address(p)))
            except Exception:
                pass
        return ips

    def _port_iter(self):
        if self.ports_mode == "all":
            return range(1, 65536)
        else:
            return COMMON_PORTS

    def scan(self):
        total_hosts = len(self.targets)
        scanned_hosts = 0
        for ip in self.targets:
            if self.stop_event.is_set():
                break
            host_result = self.scan_single_host(ip)
            scanned_hosts += 1
            self.progress_cb(scanned_hosts, total_hosts)
            self.per_host_cb(host_result)
        return

    def scan_single_host(self, ip: str):
        alive, latency, ttl = ping_host(ip)
        hostname = reverse_dns(ip)
        mac = arp_mac(ip)
        os_guess = os_guess_from_ttl(ttl)
        vendor = mac_vendor(mac)
        open_ports = []
        service_info = {}
        risk_flags = set()
        if alive and not self.stop_event.is_set():
            port_list = list(self._port_iter())
            scanned_ports = 0
            with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
                futs = {ex.submit(self._scan_port, ip, p): p for p in port_list}
                for f in as_completed(futs):
                    if self.stop_event.is_set():
                        break
                    p, is_open, hints = f.result()
                    scanned_ports += 1
                    self.port_progress_cb(ip, scanned_ports, len(port_list))
                    try:
                        self.per_port_scan_cb(ip, p, is_open, hints)
                    except Exception:
                        pass
                    if is_open:
                        open_ports.append(p)
                        service_info[p] = hints
                        # Simple risk heuristics
                        if p in (23, 21):  # Telnet/FTP
                            risk_flags.add("plaintext_mgmt_service")
                        if p == 80 and "http_status" in hints and hints.get("http_status") == 200 and not hints.get("http_hsts"):
                            risk_flags.add("http_no_hsts")
                        if p in (443, 8443) and hints.get("tls_flag_expired"):
                            risk_flags.add("expired_tls_cert")
                        if p in (443, 8443) and hints.get("tls_flag_self_signed"):
                            risk_flags.add("self_signed_cert")
                        if p in (6379, 11211, 9200) and ("banner" in hints or hints):  # best effort flag
                            risk_flags.add("datastore_exposed_check_config")
        return {
            "ip": ip,
            "alive": alive,
            "latency_ms": latency,
            "ttl": ttl,
            "os_guess": os_guess,
            "hostname": hostname,
            "mac": mac,
            "mac_vendor": vendor,
            "open_ports": sorted(open_ports),
            "services": service_info,
            "risk_flags": sorted(risk_flags),
            "scanned_at": dt.datetime.now().isoformat(timespec='seconds')
        }

    def _scan_port(self, ip: str, port: int):
        if self.stop_event.is_set():
            return port, False, {}
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                hints = {"service": SERVICE_GUESSES.get(port)}
                # Enrich per protocol
                hints.update(grab_banner(ip, port, timeout=self.timeout))
                return port, True, hints
        except Exception:
            return port, False, {}

# ---------------------------- GUI ----------------------------

class App(ttk.Frame):
    def __init__(self, master):
        super().__init__(master)
        self.master = master
        self.stop_event = threading.Event()
        self.scanner_thread = None
        self.results = []
        self.port_results_full = []  # Keep all port rows for filtering
        self.host_detail_windows = {}
        self._build_ui()

    def _build_ui(self):
        self.master.title("Advanced Network Scanner")
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        self.master.geometry(f"{screen_width}x{screen_height}")
        self.master.minsize(900, 540)
        try:
            # macOS will ignore PNG for icns, so we just ignore failures
            self.master.iconphoto(True, tk.PhotoImage(file="/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/ToolbarInfo.icns"))
        except Exception:
            pass

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#0f172a")
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0")
        style.configure("TButton", padding=8)
        style.configure("Accent.TButton", background="#2563eb", foreground="#ffffff")
        style.map("Accent.TButton", background=[("active", "#1d4ed8")])
        style.configure("TEntry", fieldbackground="#0b1220", foreground="#e2e8f0")
        style.configure("TCheckbutton", background="#0f172a", foreground="#e2e8f0")
        style.configure("Treeview", background="#0b1220", fieldbackground="#0b1220", foreground="#e2e8f0")
        style.configure("Treeview.Heading", background="#111827", foreground="#e5e7eb")

        container = ttk.Frame(self.master, padding=16)
        container.pack(fill=tk.BOTH, expand=True)

        header = ttk.Label(container, text="Advanced Network Scanner", font=("SF Pro Text", 20, "bold"))
        header.pack(anchor=tk.W, pady=(0, 12))

        controls = ttk.Frame(container)
        controls.pack(fill=tk.X)

        # IP / Range
        ttk.Label(controls, text="IP / CIDR / List (comma-separated):").grid(row=0, column=0, sticky=tk.W)
        self.ip_entry = ttk.Entry(controls)
        self.ip_entry.grid(row=1, column=0, sticky=tk.EW, padx=(0, 12))
        self.ip_entry.insert(0, "192.168.1.0/24")

        # Ports mode
        port_mode_frame = ttk.Frame(controls)
        self.ports_var = tk.StringVar(value="common")
        ttk.Radiobutton(port_mode_frame, text="Common Ports (fast)", variable=self.ports_var, value="common").pack(side=tk.LEFT)
        ttk.Radiobutton(port_mode_frame, text="All Ports 1-65535 (slow)", variable=self.ports_var, value="all").pack(side=tk.LEFT, padx=(12,0))
        ttk.Label(controls, text="Port Scan Mode:").grid(row=0, column=1, sticky=tk.W)
        port_mode_frame.grid(row=1, column=1, sticky=tk.W)

        # Timeout
        ttk.Label(controls, text="Socket timeout (s):").grid(row=0, column=2, sticky=tk.W)
        self.timeout_spin = ttk.Spinbox(controls, from_=0.1, to=5.0, increment=0.1)
        self.timeout_spin.grid(row=1, column=2, sticky=tk.W)
        self.timeout_spin.delete(0, tk.END)
        self.timeout_spin.insert(0, "0.6")

        # Workers
        ttk.Label(controls, text="Threads per host:").grid(row=0, column=3, sticky=tk.W)
        self.workers_spin = ttk.Spinbox(controls, from_=8, to=1024, increment=8)
        self.workers_spin.grid(row=1, column=3, sticky=tk.W)
        self.workers_spin.delete(0, tk.END)
        self.workers_spin.insert(0, "128")

        # Buttons
        btns = ttk.Frame(controls)
        btns.grid(row=1, column=4, sticky=tk.E)
        self.start_btn = ttk.Button(btns, text="Start Scan", command=self.start_scan, style="Accent.TButton")
        self.start_btn.pack(side=tk.LEFT)
        self.stop_btn = ttk.Button(btns, text="Stop", command=self.stop_scan)
        self.stop_btn.pack(side=tk.LEFT, padx=(8,0))
        self.save_btn = ttk.Button(btns, text="Save Results", command=self.save_results)
        self.save_btn.pack(side=tk.LEFT, padx=(8,0))

        for i in range(5):
            controls.columnconfigure(i, weight=1)

        # Progress
        prog_frame = ttk.Frame(container)
        prog_frame.pack(fill=tk.X, pady=(12, 8))
        self.progress = ttk.Progressbar(prog_frame, mode="determinate")
        self.progress.pack(fill=tk.X)
        self.status_lbl = ttk.Label(prog_frame, text="Status: Idle")
        self.status_lbl.pack(anchor=tk.W, pady=(6,0))
        self.port_progress_lbl = ttk.Label(prog_frame, text="Ports: 0/0")
        self.port_progress_lbl.pack(anchor=tk.W)

        # ------------------ HOST FILTER ------------------
        host_filter_frame = ttk.Frame(container)
        host_filter_frame.pack(fill=tk.X, pady=(8,2))
        ttk.Label(host_filter_frame, text="Host Filter:").pack(side=tk.LEFT)
        self.host_filter_entry = ttk.Entry(host_filter_frame, width=20)
        self.host_filter_entry.pack(side=tk.LEFT, padx=(4,4))
        ttk.Label(host_filter_frame, text="Alive:").pack(side=tk.LEFT)
        self.host_alive_var = tk.StringVar(value="All")
        ttk.Combobox(host_filter_frame, textvariable=self.host_alive_var, values=["All","Yes","No"], width=6).pack(side=tk.LEFT, padx=(2,4))
        ttk.Button(host_filter_frame, text="Apply Filter", command=self.apply_host_filter).pack(side=tk.LEFT)

        # Host Treeview
        self.tree = ttk.Treeview(container, columns=("IP","Hostname","MAC","Vendor","Alive","Latency","TTL","OS","Open Ports"), show="headings")
        for c in self.tree["columns"]:
            self.tree.heading(c, text=c)
        self.tree.pack(fill=tk.BOTH, expand=True, pady=(0,12))
        self.tree.bind("<Double-1>", self.on_host_double_click)

        # ------------------ PORT FILTER ------------------
        port_filter_frame = ttk.Frame(container)
        port_filter_frame.pack(fill=tk.X, pady=(4,2))
        ttk.Label(port_filter_frame, text="Port Filter:").pack(side=tk.LEFT)
        self.port_num_entry = ttk.Entry(port_filter_frame, width=10)
        self.port_num_entry.pack(side=tk.LEFT, padx=(2,4))
        ttk.Label(port_filter_frame, text="Status:").pack(side=tk.LEFT)
        self.port_status_var = tk.StringVar(value="All")
        ttk.Combobox(port_filter_frame, textvariable=self.port_status_var, values=["All","Open","Closed"], width=6).pack(side=tk.LEFT, padx=(2,4))
        ttk.Label(port_filter_frame, text="Service contains:").pack(side=tk.LEFT)
        self.port_service_entry = ttk.Entry(port_filter_frame, width=12)
        self.port_service_entry.pack(side=tk.LEFT, padx=(2,4))
        ttk.Label(port_filter_frame, text="Info contains:").pack(side=tk.LEFT)
        self.port_info_entry = ttk.Entry(port_filter_frame, width=20)
        self.port_info_entry.pack(side=tk.LEFT, padx=(2,4))
        ttk.Button(port_filter_frame, text="Apply Filter", command=self.apply_port_filter).pack(side=tk.LEFT)

        # Port Treeview
        self.port_tree = ttk.Treeview(container, columns=("IP","Port","Status","Service","Info"), show="headings")
        for c in self.port_tree["columns"]:
            self.port_tree.heading(c, text=c)
        self.port_tree.pack(fill=tk.BOTH, expand=True)
        # Bind double-click for port details popup
        self.port_tree.bind("<Double-1>", self.on_port_double_click)

    # ------------------ HOST FILTER LOGIC ------------------
    def apply_host_filter(self):
        f_text = self.host_filter_entry.get().lower()
        alive_filter = self.host_alive_var.get()
        self.tree.delete(*self.tree.get_children())
        for r in self.results:
            hay = " ".join([str(r.get("ip","")), str(r.get("hostname","")), str(r.get("mac","")), str(r.get("mac_vendor","")), str(r.get("os_guess",""))]).lower()
            if f_text and f_text not in hay:
                continue
            if alive_filter != "All":
                if alive_filter=="Yes" and not r.get("alive",False):
                    continue
                if alive_filter=="No" and r.get("alive",False):
                    continue
            self.tree.insert("", tk.END, values=(
                r.get("ip"), r.get("hostname"), r.get("mac"), r.get("mac_vendor"),
                "Yes" if r.get("alive") else "No",
                r.get("latency_ms"), r.get("ttl"), r.get("os_guess"),
                ",".join(map(str,r.get("open_ports",[])))
            ))

    # ------------------ PORT FILTER LOGIC ------------------
    def apply_port_filter(self):
        f_port = self.port_num_entry.get()
        f_status = self.port_status_var.get()
        f_service = self.port_service_entry.get().lower()
        f_info = self.port_info_entry.get().lower()
        self.port_tree.delete(*self.port_tree.get_children())
        for r in self.port_results_full:
            ip, port, status, service, info = r
            if f_port:
                if "-" in f_port:
                    try:
                        pmin, pmax = map(int, f_port.split("-",1))
                        if not (pmin <= int(port) <= pmax):
                            continue
                    except Exception:
                        continue
                else:
                    if str(port) != f_port:
                        continue
            if f_status != "All":
                if f_status=="Open" and status!="Open":
                    continue
                if f_status=="Closed" and status!="Closed":
                    continue
            if f_service and f_service not in str(service).lower():
                continue
            if f_info and f_info not in str(info).lower():
                continue
            self.port_tree.insert("", tk.END, values=(ip, port, status, service, info))

    # ------------------ SCAN CALLBACKS ------------------
    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            messagebox.showwarning("Scan Running", "A scan is already running.")
            return
        ip_input = self.ip_entry.get()
        ports_mode = self.ports_var.get()
        try:
            timeout = float(self.timeout_spin.get())
            workers = int(self.workers_spin.get())
        except Exception:
            messagebox.showerror("Invalid input", "Check timeout and threads.")
            return
        self.stop_event.clear()
        self.results.clear()
        self.port_results_full.clear()
        self.tree.delete(*self.tree.get_children())
        self.port_tree.delete(*self.port_tree.get_children())
        scanner = Scanner(ip_input, ports_mode, timeout, workers, self.stop_event,
                          progress_cb=self.update_host_progress,
                          per_host_cb=self.add_host_result,
                          port_progress_cb=self.update_port_progress,
                          per_port_scan_cb=self.add_port_row)
        self.scanner_thread = threading.Thread(target=scanner.scan, daemon=True)
        self.scanner_thread.start()
        self.status_lbl.config(text="Status: Scanning...")

    def stop_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            self.stop_event.set()
            self.status_lbl.config(text="Status: Stopping...")

    def update_host_progress(self, scanned, total):
        self.progress["maximum"] = total
        self.progress["value"] = scanned
        self.status_lbl.config(text=f"Status: Scanned {scanned}/{total} hosts")

    def update_port_progress(self, ip, scanned, total):
        self.port_progress_lbl.config(text=f"{ip} Ports: {scanned}/{total}")

    def add_host_result(self, res):
        self.results.append(res)
        self.apply_host_filter()

    def add_port_row(self, ip, port, is_open, hints):
        status = "Open" if is_open else "Closed"
        service = hints.get("service") or ""
        # Format info as compact key:value pairs (omit 'service' key itself)
        info_pairs = []
        for k, v in hints.items():
            if k == "service":
                continue
            sv = v
            if isinstance(v, (dict, list)):
                try:
                    sv = json.dumps(v)[:200]
                except Exception:
                    sv = str(v)[:200]
            info_pairs.append(f"{k}:{sv}")
        info = ", ".join(info_pairs)
        row = (ip, port, status, service, info)
        self.port_results_full.append(row)
        self.apply_port_filter()

    def save_results(self):
        file = filedialog.asksaveasfilename(defaultextension=".csv",
                                            filetypes=[("CSV","*.csv"),("JSON","*.json"),("All files","*.*")])
        if not file:
            return
        try:
            if file.lower().endswith(".json"):
                # Save full, enriched dataset
                with open(file, "w", encoding="utf-8") as f:
                    json.dump(self.results, f, ensure_ascii=False, indent=2)
            else:
                # Backwards-compatible CSV summary (host-level)
                with open(file, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["IP","Hostname","MAC","Vendor","Alive","Latency","TTL","OS","Open Ports","Risk Flags","Scanned At"])
                    for r in self.results:
                        w.writerow([
                            r.get("ip"), r.get("hostname"), r.get("mac"), r.get("mac_vendor"),
                            "Yes" if r.get("alive") else "No",
                            r.get("latency_ms"), r.get("ttl"),
                            r.get("os_guess"),
                            ",".join(map(str,r.get("open_ports",[]))),
                            ",".join(r.get("risk_flags",[])),
                            r.get("scanned_at")
                        ])
            messagebox.showinfo("Saved", f"Results saved to {file}")
        except Exception as e:
            messagebox.showerror("Save failed", f"Could not save file:\n{e}")

    # ------------------ Host detail popup ------------------
    def on_host_double_click(self, event):
        item = self.tree.focus()
        if not item:
            return
        vals = self.tree.item(item, "values")
        if not vals:
            return
        ip = vals[0]
        # Find the host result by IP
        target = None
        for r in self.results:
            if r.get("ip") == ip:
                target = r
                break
        if not target:
            return
        self.open_host_detail_window(target)

    def open_host_detail_window(self, host):
        ip = host.get("ip")
        if ip in self.host_detail_windows:
            try:
                self.host_detail_windows[ip].lift()
                self.host_detail_windows[ip].focus_force()
            except Exception:
                pass
            return
        win = tk.Toplevel(self.master)
        win.title(f"Details: {ip}")
        win.geometry("720x520")
        win.minsize(480, 300)
        self.host_detail_windows[ip] = win
        win.protocol("WM_DELETE_WINDOW", lambda: self.close_detail_window(ip))

        frm = ttk.Frame(win, padding=12)
        frm.pack(fill=tk.BOTH, expand=True)

        # Summary
        summary = (
            f"IP: {host.get('ip')}\n"
            f"Hostname: {host.get('hostname')}\n"
            f"Alive: {'Yes' if host.get('alive') else 'No'}   "
            f"Latency: {host.get('latency_ms')} ms   TTL: {host.get('ttl')}   OS Guess: {host.get('os_guess')}\n"
            f"MAC: {host.get('mac')}   Vendor: {host.get('mac_vendor')}\n"
            f"Open Ports: {', '.join(map(str, host.get('open_ports', [])))}\n"
            f"Risk Flags: {', '.join(host.get('risk_flags', [])) or '-'}\n"
            f"Scanned At: {host.get('scanned_at')}\n"
        )
        lbl = tk.Text(frm, height=10, wrap="word", bg="#0b1220", fg="#e2e8f0")
        lbl.insert("1.0", summary)
        lbl.configure(state="disabled")
        lbl.pack(fill=tk.X)

        # Per-port details view
        tree = ttk.Treeview(frm, columns=("Port","Service","Details"), show="headings")
        for c in tree["columns"]:
            tree.heading(c, text=c)
        tree.pack(fill=tk.BOTH, expand=True, pady=(8,0))

        for p in sorted(host.get("services", {}).keys()):
            hints = host["services"][p]
            service = hints.get("service") or SERVICE_GUESSES.get(p) or ""
            # Render a human-friendly details string
            lines = []
            for k, v in hints.items():
                if k == "service":
                    continue
                if isinstance(v, (dict, list)):
                    v = json.dumps(v)
                lines.append(f"{k}: {v}")
            details_str = "; ".join(lines) if lines else "-"
            tree.insert("", tk.END, values=(p, service, details_str))

        # Copy JSON button
        btn_frame = ttk.Frame(frm)
        btn_frame.pack(fill=tk.X, pady=(8,0))
        def copy_json():
            try:
                data = json.dumps(host, ensure_ascii=False, indent=2)
                win.clipboard_clear()
                win.clipboard_append(data)
                messagebox.showinfo("Copied", "Full host JSON copied to clipboard.")
            except Exception as e:
                messagebox.showerror("Copy failed", str(e))
        ttk.Button(btn_frame, text="Copy Host JSON", command=copy_json).pack(side=tk.LEFT)

    def close_detail_window(self, ip):
        try:
            self.host_detail_windows[ip].destroy()
        except Exception:
            pass
        self.host_detail_windows.pop(ip, None)

    # ------------------ Port detail popup (new) ------------------
    def on_port_double_click(self, event):
        sel = self.port_tree.selection()
        if not sel:
            return
        item = self.port_tree.item(sel[0])
        vals = item.get("values") or ()
        if not vals or len(vals) < 2:
            return
        ip = vals[0]
        try:
            port = int(vals[1])
        except Exception:
            return

        # Attempt to find stored hints from scan results first
        stored_hints = {}
        host_obj = None
        for h in self.results:
            if h.get("ip") == ip:
                host_obj = h
                break
        if host_obj:
            stored_hints = host_obj.get("services", {}).get(port, {})

        # Build details (non-blocking enrichment may take a little time, but keep it synchronous here)
        details = self.build_port_details(ip, port, stored_hints)

        # Popup with scrollbars and resizable
        popup = tk.Toplevel(self.master)
        popup.title(f"Port details — {ip}:{port}")
        popup.geometry("760x520")
        popup.minsize(480, 260)

        # Frame + scrollbar + text
        frame = ttk.Frame(popup, padding=8)
        frame.pack(fill=tk.BOTH, expand=True)

        text = tk.Text(frame, wrap="word")
        text.insert("1.0", details)
        text.configure(state="disabled")
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        vsb = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        text['yscrollcommand'] = vsb.set

        # Close button
        btn = ttk.Button(popup, text="Close", command=popup.destroy)
        btn.pack(pady=6)

    def build_port_details(self, ip: str, port: int, stored_hints: dict):
        """
        Construct a detailed, human-friendly report for ip:port.
        Uses stored_hints when available, otherwise performs best-effort enrichment
        by calling the same helpers used during scanning.
        """
        lines = []
        lines.append(f"IP: {ip}")
        rev = None
        try:
            rev = reverse_dns(ip)
        except Exception:
            rev = None
        lines.append(f"Reverse DNS: {rev or '-'}")
        lines.append(f"Port: {port}")
        lines.append(f"Service guess: {SERVICE_GUESSES.get(port, '-')}")
        lines.append("")

        # Use stored hints first
        hints = dict(stored_hints or {})

        # If no stored hints for this port, or if some common keys are missing, attempt on-demand enrichment (lightweight)
        need_tls = port in (443, 8443, 9443, 4443)
        need_http = port in (80, 8000, 8008, 8080, 8081)
        need_ssh = port == 22
        need_smtp = port in (25, 587)
        need_imap_pop_ftp = port in (143, 993, 110, 995, 21)
        need_vnc = port == 5900

        # Try to fetch missing or additional info safely
        try:
            if need_tls and not any(k.startswith("tls_") for k in hints.keys()):
                extra = try_fetch_tls_info_on_known_https(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            if need_http and not any(k.startswith("http_") for k in hints.keys()):
                extra = http_enrich(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            if need_ssh and "ssh_banner" not in hints:
                extra = ssh_banner(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            if need_smtp and "smtp_greeting" not in hints:
                extra = smtp_enrich(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            if need_imap_pop_ftp and not any(k.endswith("_banner") for k in hints.keys()):
                extra = imap_pop_ftp_banner(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            if need_vnc and "vnc_protocol" not in hints:
                extra = vnc_enrich(ip, port, timeout=0.8)
                if extra:
                    hints.update(extra)
            # Generic banner if nothing else
            if not hints.get("banner") and not any(k.startswith(("http_","tls_","ssh_","smtp_","imap_","vnc_","rdp_")) for k in hints.keys()):
                # attempt a tiny banner poke
                try:
                    with socket.create_connection((ip, port), timeout=0.8) as s:
                        s.settimeout(0.8)
                        try:
                            s.sendall(b"\r\n")
                        except Exception:
                            pass
                        data = _safe_recv(s, 512, timeout=0.8)
                        if data:
                            hints["banner"] = data.decode(errors="ignore").strip()
                except Exception:
                    pass
        except Exception:
            pass

        # Render general hint fields
        if hints:
            lines.append("=== Detected / Captured Service Info ===")
            # order keys for readability
            key_order = [
                "service", "banner", "http_status", "http_server", "http_x_powered_by", "http_title", "http_location", "http_hsts",
                "ssh_banner", "smtp_greeting", "smtp_ehlo", "imap_banner", "pop3_banner", "ftp_banner",
                "vnc_protocol", "vnc_security_raw", "rdp_hint"
            ]
            # TLS keys
            tls_keys = ["tls_version","tls_cipher","tls_cipher_bits","tls_subject","tls_issuer","tls_SANs","tls_serialNumber","tls_notBefore","tls_notAfter","tls_flag_expired","tls_flag_self_signed","tls_flag_expiring_30d"]
            for k in key_order:
                if k in hints:
                    lines.append(f"{k}: {hints[k]}")
            # TLS section
            tls_present = any(k in hints for k in tls_keys)
            if tls_present:
                lines.append("")
                lines.append("=== TLS / Certificate ===")
                for k in tls_keys:
                    if k in hints:
                        lines.append(f"{k}: {hints[k]}")
                # If SANs exist, present them nicely
                if "tls_SANs" in hints:
                    lines.append(f"Cert SANs: {hints.get('tls_SANs')}")
                # Present CN separately
                if "tls_subject" in hints:
                    lines.append(f"Cert CN: {hints.get('tls_subject')}")
        else:
            lines.append("No service-specific hints captured.")

        # Additional heuristics & helpful commands
        lines.append("")
        lines.append("=== Helpful Notes / Heuristics ===")
        if rev:
            lines.append(f"- Reverse DNS suggests domain: {rev}")
        if hints.get("tls_SANs"):
            lines.append(f"- TLS SANs: {hints.get('tls_SANs')}")
        if hints.get("tls_subject") and hints.get("tls_subject") != rev:
            lines.append(f"- Certificate CN ({hints.get('tls_subject')}) differs from reverse DNS ({rev or '-'})")
        if hints.get("http_title"):
            lines.append(f"- HTTP page title: {hints.get('http_title')}")
        if hints.get("http_server"):
            lines.append(f"- Web server header: {hints.get('http_server')}")
        if hints.get("smtp_starttls"):
            lines.append("- SMTP advertises STARTTLS")
        if hints.get("vnc_protocol"):
            lines.append(f"- VNC protocol: {hints.get('vnc_protocol')}")
        if hints.get("rdp_hint"):
            lines.append(f"- RDP hint: {hints.get('rdp_hint')}")
        if hints.get("banner") and "SSH-" in str(hints.get("banner")):
            lines.append("- Banner contains SSH version string")

        # Raw JSON dump (trim to avoid extremely long popups)
        try:
            lines.append("")
            lines.append("=== Raw captured hints (JSON) ===")
            j = json.dumps(hints, ensure_ascii=False, indent=2)
            # truncate if very long
            if len(j) > 4000:
                j = j[:4000] + "\n... (truncated)"
            lines.append(j)
        except Exception:
            pass

        return "\n".join(lines)

if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    app.pack(fill=tk.BOTH, expand=True)
    root.mainloop()
