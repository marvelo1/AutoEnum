#!/usr/bin/env python3
"""
Advanced Nmap Automation Scanner
──────────────────────────────────
Multi-threaded, resumable, service-aware vulnerability scanner
with per-phase checkpointing, targeted NSE scripts, and report generation.
"""

import subprocess
import sys
import os
import ctypes

def is_admin():
    """Check if the script is running with administrative/root privileges."""
    try:
        if sys.platform == "win32":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.getuid() == 0
    except AttributeError:
        return False

# Fix Windows terminal encoding
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    os.system('')  # Enable ANSI escape codes on Windows

    # Auto-detect nmap install path on Windows
    _nmap_paths = [
        r"C:\Program Files (x86)\Nmap",
        r"C:\Program Files\Nmap",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Nmap"),
        os.path.expandvars(r"%ProgramData%\chocolatey\bin"),
    ]
    for _np in _nmap_paths:
        if os.path.isfile(os.path.join(_np, "nmap.exe")):
            os.environ["PATH"] = _np + ";" + os.environ.get("PATH", "")
            break
import re
import json
import argparse
import ipaddress
import time
import logging
from pathlib import Path
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

# ──────────────────────────────────────────────
#  Color & Logging Setup
# ──────────────────────────────────────────────

class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    @staticmethod
    def disable():
        for attr in ['RED','GREEN','YELLOW','BLUE','MAGENTA','CYAN','WHITE','BOLD','DIM','RESET']:
            setattr(Colors, attr, '')


class ColorFormatter(logging.Formatter):
    LEVEL_COLORS = {
        logging.DEBUG:    Colors.DIM,
        logging.INFO:     Colors.CYAN,
        logging.WARNING:  Colors.YELLOW,
        logging.ERROR:    Colors.RED,
        logging.CRITICAL: Colors.RED + Colors.BOLD,
    }

    def format(self, record):
        color = self.LEVEL_COLORS.get(record.levelno, Colors.RESET)
        timestamp = datetime.now().strftime("%H:%M:%S")
        level = record.levelname[0]  # Single char: I, W, E, etc.
        msg = record.getMessage()
        return f"{Colors.DIM}{timestamp}{Colors.RESET} {color}{level}{Colors.RESET} {msg}"


def setup_logging(verbose=False):
    logger = logging.getLogger("scanner")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()  # Prevent duplicate handlers on re-init
    handler = logging.StreamHandler()
    handler.setFormatter(ColorFormatter())
    logger.addHandler(handler)
    return logger


log = setup_logging()

# ──────────────────────────────────────────────
#  Thread-safe progress tracker
# ──────────────────────────────────────────────

class ProgressTracker:
    def __init__(self, total):
        self.total = total
        self.completed = 0
        self.failed = 0
        self.skipped = 0
        self._lock = Lock()

    def mark_done(self):
        with self._lock:
            self.completed += 1
            self._print()

    def mark_failed(self):
        with self._lock:
            self.failed += 1
            self._print()

    def mark_skipped(self):
        with self._lock:
            self.skipped += 1
            self._print()

    def _print(self):
        done = self.completed + self.failed + self.skipped
        pct = (done / self.total) * 100 if self.total else 0
        bar_len = 30
        filled = int(bar_len * done / self.total) if self.total else 0
        bar = "█" * filled + "░" * (bar_len - filled)
        sys.stdout.write(
            f"\r{Colors.BOLD}[{bar}] {pct:5.1f}% "
            f"({self.completed}✓ {self.failed}✗ {self.skipped}⊘ / {self.total}){Colors.RESET}  "
        )
        sys.stdout.flush()
        if done == self.total:
            print()  # newline when complete


# ──────────────────────────────────────────────
#  Resource-aware thread calculation
# ──────────────────────────────────────────────

def calculate_workers(max_threads=10):
    if not HAS_PSUTIL:
        log.warning("psutil not installed — defaulting to 3 threads (pip install psutil for auto-tuning)")
        return min(3, max_threads)

    cpu_count = psutil.cpu_count(logical=True) or 2
    mem = psutil.virtual_memory()

    total_mb = mem.total // (1024 * 1024)
    avail_mb = mem.available // (1024 * 1024)

    # Reserve 20% CPU and 20% RAM
    usable_cpu = max(1, int(cpu_count * 0.8))
    max_by_mem = max(1, avail_mb // 250)  # ~250MB per nmap thread headroom

    result = min(max_threads, usable_cpu, max_by_mem)

    log.info(
        f"Resources → CPU: {cpu_count} cores ({usable_cpu} usable), "
        f"RAM: {avail_mb}MB free / {total_mb}MB total → {Colors.GREEN}{result} threads{Colors.RESET}"
    )
    return result


# ──────────────────────────────────────────────
#  Port → Service mapping (expanded)
# ──────────────────────────────────────────────

PORT_SERVICE_MAP = {
    # TCP
    21:    "ftp",      22:    "ssh",      23:    "telnet",
    25:    "smtp",     53:    "dns",      80:    "http",
    88:    "kerberos", 110:   "pop3",     111:   "rpcbind",
    135:   "msrpc",    139:   "smb",      143:   "imap",
    389:   "ldap",     443:   "ssl",      445:   "smb",
    465:   "smtp",     587:   "smtp",     636:   "ldaps",
    993:   "imap",     995:   "pop3",     1433:  "mssql",
    1521:  "oracle",   2049:  "nfs",      3306:  "mysql",
    3389:  "rdp",      5432:  "pgsql",    5900:  "vnc",
    5985:  "winrm",    5986:  "winrm",    6379:  "redis",
    8080:  "http",     8443:  "ssl",      8888:  "http",
    9200:  "elasticsearch", 11211: "memcached",
    27017: "mongodb",  161:   "snmp",
}

# ──────────────────────────────────────────────
#  NSE script definitions (service → port-aware)
# ──────────────────────────────────────────────

NSE_SCRIPTS = {
    "ftp":    ["ftp-anon", "ftp-vsftpd-backdoor", "ftp-proftpd-backdoor", "ftp-syst", "ftp-bounce"],
    "ssh":    ["ssh-hostkey", "ssh2-enum-algos", "ssh-auth-methods", "ssh-brute"],
    "telnet": ["telnet-encryption", "telnet-ntlm-info"],
    "smtp":   ["smtp-commands", "smtp-open-relay", "smtp-enum-users", "smtp-ntlm-info", "smtp-vuln-cve2010-4344"],
    "dns":    ["dns-zone-transfer", "dns-recursion", "dns-cache-snoop", "dns-nsid"],
    "http":   [
        "http-methods", "http-headers", "http-title", "http-cookie-flags",
        "http-enum", "http-vuln-cve2017-5638", "http-trace", "http-sql-injection",
        "http-robots.txt", "http-shellshock", "http-server-header",
        "http-security-headers", "http-cors",
    ],
    "ssl":    [
        "ssl-cert", "ssl-enum-ciphers", "ssl-heartbleed", "ssl-ccs-injection",
        "ssl-dh-params", "ssl-poodle", "tls-ticketbleed",
    ],
    "mysql":      ["mysql-enum", "mysql-empty-password", "mysql-info", "mysql-databases", "mysql-vuln-cve2012-2122"],
    "mssql":      ["ms-sql-info", "ms-sql-empty-password", "ms-sql-ntlm-info"],
    "pgsql":      ["pgsql-info"],
    "oracle":     ["oracle-tns-version", "oracle-sid-brute"],
    "smb":        [
        "smb-os-discovery", "smb-protocols", "smb-enum-shares",
        "smb-enum-users", "smb-vuln-ms08-067", "smb-vuln-ms17-010",
        "smb-vuln-cve-2017-7494", "smb-security-mode",
    ],
    "rdp":        ["rdp-enum-encryption", "rdp-ntlm-info", "rdp-vuln-ms12-020"],
    "msrpc":      ["msrpc-enum"],
    "redis":      ["redis-info"],
    "snmp":       ["snmp-info", "snmp-processes", "snmp-sysdescr", "snmp-netstat", "snmp-interfaces"],
    "ldap":       ["ldap-rootdse", "ldap-search"],
    "ldaps":      ["ldap-rootdse"],
    "nfs":        ["nfs-showmount", "nfs-statfs", "nfs-ls"],
    "mongodb":    ["mongodb-info", "mongodb-databases"],
    "vnc":        ["vnc-info", "vnc-brute", "vnc-title"],
    "winrm":      ["http-methods"],
    "kerberos":   ["krb5-enum-users"],
    "pop3":       ["pop3-capabilities", "pop3-ntlm-info"],
    "imap":       ["imap-capabilities", "imap-ntlm-info"],
    "memcached":  ["memcached-info"],
    "elasticsearch": ["http-title", "http-methods"],
}

# Ports worth scanning over UDP
UDP_PORTS = "53,67,68,69,123,161,162,500,514,520,1900,4500"


# ──────────────────────────────────────────────
#  IP input parsing (supports CIDR, ranges, files)
# ──────────────────────────────────────────────

def parse_targets(filepath):
    """Parse ip.txt supporting single IPs, CIDR notation, and IP ranges (x.x.x.1-254)."""
    targets = []
    try:
        with open(filepath) as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                # CIDR notation
                if "/" in line:
                    try:
                        network = ipaddress.ip_network(line, strict=False)
                        targets.extend(str(h) for h in network.hosts())
                    except ValueError:
                        log.warning(f"Invalid CIDR: {line}")
                    continue

                # Range notation: 192.168.1.1-50
                range_match = re.match(r'^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$', line)
                if range_match:
                    base, start, end = range_match.groups()
                    for i in range(int(start), int(end) + 1):
                        if 0 <= i <= 255:
                            targets.append(f"{base}{i}")
                    continue

                # Single IP validation
                try:
                    ipaddress.ip_address(line)
                    targets.append(line)
                except ValueError:
                    # Could be a hostname
                    if re.match(r'^[a-zA-Z0-9._-]+$', line):
                        targets.append(line)
                    else:
                        log.warning(f"Invalid target: {line}")

    except FileNotFoundError:
        log.critical(f"Target file '{filepath}' not found!")
        sys.exit(1)

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            unique.append(t)

    return unique


# ──────────────────────────────────────────────
#  Nmap runner with error handling
# ──────────────────────────────────────────────

def run_nmap(args, label, timeout_sec=600, stream=False):
    """Execute nmap with error capture and timeout. Returns (success, output_text).
    
    If stream=True, output is printed to terminal in real-time (for long scans).
    """
    cmd_str = ' '.join(args[1:])[:120]
    log.debug(f"  -> {label}: nmap {cmd_str}")

    try:
        if stream:
            # Real-time streaming mode — shows nmap progress live
            process = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            output_lines = []
            try:
                for line in iter(process.stdout.readline, ''):
                    line = line.rstrip()
                    if not line:
                        continue
                    output_lines.append(line)

                    # Show progress lines, stats, and important findings
                    if any(kw in line.lower() for kw in [
                        'stats:', 'about', '% done', 'elapsed',
                        'open', 'discovered', 'completed',
                        'warning', 'error', 'failed',
                        'scanned', 'hosts up'
                    ]):
                        # Format nmap progress lines cleanly
                        print(f"    {Colors.DIM}{line}{Colors.RESET}", flush=True)
                    elif '/tcp' in line and 'open' in line:
                        # Show discovered open ports immediately
                        print(f"    {Colors.GREEN}{line.strip()}{Colors.RESET}", flush=True)

                process.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                process.kill()
                log.error(f"  X {label}: timed out after {timeout_sec}s")
                return False, '\n'.join(output_lines)

            output_text = '\n'.join(output_lines)
            if process.returncode != 0:
                # If nmap failed, show the last few lines of its output which likely contain the error
                error_context = '\n'.join(output_lines[-5:])
                if error_context:
                    log.error(f"  ! {label} failed. Nmap output:\n{Colors.DIM}{error_context}{Colors.RESET}")
                
                # Check for known non-fatal warnings
                if 'warning' in output_text.lower() and any(
                    kw in output_text.lower() for kw in ['host seems down', 'quitting']
                ):
                    log.warning(f"  ! {label}: completed with warnings")
                else:
                    log.warning(f"  ! {label}: exit code {process.returncode}")
                return False, output_text
            return True, output_text

        else:
            # Quiet mode — capture output, no streaming
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            if result.returncode != 0:
                stderr = result.stderr.strip()
                if stderr:
                    log.warning(f"  ! {label}: {stderr[:200]}")
                return False, result.stdout
            return True, result.stdout

    except subprocess.TimeoutExpired:
        log.error(f"  X {label}: timed out after {timeout_sec}s")
        return False, ""
    except FileNotFoundError:
        log.critical("nmap is not installed or not in PATH!")
        sys.exit(1)
    except Exception as e:
        log.error(f"  X {label}: {e}")
        return False, ""


# ──────────────────────────────────────────────
#  Phase checkpoint helpers
# ──────────────────────────────────────────────

def phase_done(ip_dir, phase_name):
    return (ip_dir / f".phase_{phase_name}").exists()

# ──────────────────────────────────────────────
#  Global Discovery Phase (Optimized for 100+ IPs)
# ──────────────────────────────────────────────

def global_discovery(targets, config, batch_size=5):
    """
    Scans all targets in batches to discover open ports.
    - Full: All 65535 ports
    - Fast: High packet rate
    - Batch: 5 hosts at once (as requested)
    Returns: dict {ip: [open_ports]}
    """
    total = len(targets)
    log.info(f"{Colors.BOLD}{Colors.BLUE}▶ Phase 0: Discovery ({total} targets, Batch Size: {batch_size}){Colors.RESET}")
    
    results = {ip: [] for ip in targets}
    
    # Process in chunks of batch_size
    for i in range(0, total, batch_size):
        batch = targets[i:i + batch_size]
        batch_label = f"Batch {i//batch_size + 1}/{ (total + batch_size - 1)//batch_size }"
        log.info(f"  {Colors.CYAN}{batch_label}{Colors.RESET} → {', '.join(batch)}")
        
        # Write batch to temp file
        temp_ips = Path(config.output_dir) / f"batch_{i}.txt"
        temp_ips.write_text("\n".join(batch))
        
        output_gnmap = Path(config.output_dir) / f"discovery_batch_{i}.gnmap"
        
        # Discovery ALWAYS uses top-ports for reliability (Phase 0)
        # Full scan (-p-) happens in the per-IP enumeration phase (Phase 1)
        port_range = ["--top-ports", "2000"]
        
        # Use -sS (SYN) if Admin (MUCH FASTER), fallback to -sT
        is_root = is_admin()
        scan_type = ["-sS"] if is_root else ["-sT"]
        if not is_root and sys.platform == "win32":
            log.warning(f"{Colors.YELLOW}Not running as Admin. Using slow Connect Scan (-sT). Speed will be limited.{Colors.RESET}")
        
        # Simple, Compatible Discovery
        discovery_cmd = [
            "nmap", "-Pn", "-n", "-T4",
            "-oG", str(output_gnmap),
            "-iL", str(temp_ips),
            "--min-rate", str(config.min_rate)
        ] + scan_type + port_range

        if config.spoof:
            discovery_cmd += ["-S", config.spoof]
        if config.decoys:
            discovery_cmd += ["-D", config.decoys]

        if config.interface:
            discovery_cmd += ["-e", config.interface]

        # Run this batch
        success, _ = run_nmap(discovery_cmd, f"Discovery {batch_label}", timeout_sec=1200, stream=True)
        
        if output_gnmap.exists():
            content = output_gnmap.read_text()
            for line in content.splitlines():
                # Track both open ports AND host status (Up)
                if "Host:" in line:
                    ip_match = re.search(r"Host: ([\d\.]+)", line)
                    if ip_match:
                        ip = ip_match.group(1)
                        # Check Status: Up
                        if "status: Up" in line.lower() or "Ports:" in line:
                            # Use a non-empty list to signal the host is alive
                            if ip not in results or not results[ip]:
                                results[ip] = [-1] # Special marker for "Alive but no ports found yet"
                        
                        # Add any open ports found
                        ports_match = re.findall(r"(\d+)/open/tcp", line)
                        if ports_match:
                            actual_ports = [int(p) for p in ports_match]
                            # Remove marker and add real ports
                            if results.get(ip) == [-1]:
                                results[ip] = actual_ports
                            else:
                                results[ip] = sorted(list(set(results.get(ip, []) + actual_ports)))
                            
    return results

def mark_phase(ip_dir, phase_name):
    (ip_dir / f".phase_{phase_name}").touch()


# ──────────────────────────────────────────────
#  Core scanner — per IP
# ──────────────────────────────────────────────


# ──────────────────────────────────────────────
#  Core scanner — per IP
# ──────────────────────────────────────────────

def scan_ip(ip, config, discovered_ports=None):
    """Run the full scan pipeline for a single IP."""
    ip_dir = Path(config.output_dir) / ip
    completed_flag = ip_dir / ".completed"

    if completed_flag.exists():
        log.info(f"{Colors.DIM}⊘ Skipping {ip} (already completed){Colors.RESET}")
        return {"ip": ip, "status": "skipped"}

    log.info(f"{Colors.BOLD}{Colors.BLUE}▶ Enumerating {ip}{Colors.RESET}")
    ip_dir.mkdir(parents=True, exist_ok=True)

    scan_result = {
        "ip": ip,
        "status": "completed",
        "tcp_ports": [],
        "udp_ports": [],
        "services": [],
        "screenshots": [],
        "errors": [],
    }

    # Reliable Timing (Safer for firewalled hosts)
    nmap_timing = ["-T3" if config.safe_timing else "-T4"]
    nmap_rate   = ["--min-rate", str(max(config.min_rate, 100))]
    
    # Use -sS (SYN) if Admin, fallback to -sT (Connect)
    is_root = is_admin()
    scan_type = ["-sS"] if is_root else ["-sT"]
    
    # Persistent Flags
    nmap_base = ["nmap", "-Pn"] + scan_type + nmap_timing
    
    if not is_root:
        nmap_base += ["--unprivileged"]
    
    if config.interface:
        nmap_base += ["-e", config.interface]
    
    if config.spoof:
        nmap_base += ["-S", config.spoof]
    if config.decoys:
        nmap_base += ["-D", config.decoys]

    # Initialize ports from discovery or existing state
    tcp_ports = set(discovered_ports) if discovered_ports else set()

    # Discovery fallback if not pre-discovered
    if not tcp_ports:
        # ── Phase 1a: Quick Top-1000 Port Scan ─────────
        if not phase_done(ip_dir, "tcp_ports_quick"):
            log.info(f"  {Colors.CYAN}[1/7]{Colors.RESET} Quick port scan (top 1000) -> {ip}")
            success, _ = run_nmap(
                nmap_base + [
                    "--top-ports", "1000", *nmap_rate,
                    "-oN", str(ip_dir / "tcp_ports_quick.txt"),
                    "-oG", str(ip_dir / "tcp_ports_quick.gnmap"),
                    ip
                ],
                label=f"{ip}/quick-ports",
                timeout_sec=300,
                stream=True,
            )
            if success:
                mark_phase(ip_dir, "tcp_ports_quick")

    # ── Phase 1b: Full 65535 Port Scan ───────────
    # If --full is enabled, we run this even if we found some ports in Phase 0 or Phase 1a
    if config.full and not phase_done(ip_dir, "tcp_ports"):
        log.info(f"  {Colors.CYAN}[1/7]{Colors.RESET} Full port scan (all 65535) -> {ip}")
        success, _ = run_nmap(
            nmap_base + [
                "-p-", *nmap_rate,
                "--stats-every", "10s",
                "-oN", str(ip_dir / "tcp_ports.txt"),
                "-oG", str(ip_dir / "tcp_ports.gnmap"),
                ip
            ],
            label=f"{ip}/full-ports",
            timeout_sec=2700,
            stream=True,
        )
        if success:
            mark_phase(ip_dir, "tcp_ports")
        else:
            scan_result["errors"].append("full_port_scan_failed")

    # Parse open TCP ports (merge quick + full scan results)
    # tcp_ports initialized above, now we merge results from Phase 1 files if they exist
    # Parse all available gnmap/txt files (both quick and full)
    for gnmap_name in ["tcp_ports.gnmap", "tcp_ports_quick.gnmap"]:
        gnmap_file = ip_dir / gnmap_name
        if gnmap_file.exists():
            try:
                content = gnmap_file.read_text()
                for match in re.finditer(r'(\d+)/open/tcp', content):
                    tcp_ports.add(int(match.group(1)))
            except Exception:
                pass

    for txt_name in ["tcp_ports.txt", "tcp_ports_quick.txt"]:
        txt_file = ip_dir / txt_name
        if txt_file.exists():
            try:
                for line in txt_file.read_text().splitlines():
                    if "/tcp" in line and "open" in line:
                        tcp_ports.add(int(line.strip().split("/")[0]))
            except Exception:
                pass

    tcp_ports = sorted(set(tcp_ports))
    scan_result["tcp_ports"] = tcp_ports

    if not tcp_ports:
        log.warning(f"  No open TCP ports on {ip}")
        # Only mark as completed if no severe errors occurred (prevent skipping on Nmap crashes)
        if not scan_result["errors"]:
            completed_flag.touch()
        return scan_result

    port_str = ",".join(map(str, tcp_ports))
    log.info(f"  {Colors.GREEN}Found {len(tcp_ports)} open ports:{Colors.RESET} {port_str[:80]}{'...' if len(port_str)>80 else ''}")

    # ── Phase 2: Service Version Detection ───────
    if not phase_done(ip_dir, "service_version"):
        log.info(f"  {Colors.CYAN}[2/7]{Colors.RESET} Service version detection -> {ip}")
        success, _ = run_nmap(
            nmap_base + [
                "-sV", "--version-intensity", "5",
                "-p", port_str,
                "--max-retries", "2",
                "--stats-every", "15s",
                "-oN", str(ip_dir / "service_versions.txt"),
                ip
            ],
            label=f"{ip}/service-version",
            timeout_sec=1800,  # 30 min max
            stream=True,
        )
        if success:
            mark_phase(ip_dir, "service_version")
        else:
            scan_result["errors"].append("service_version_failed")
    else:
        log.debug(f"  [2/7] Service version (cached)")

    # ── Phase 3: OS Detection ────────────────────
    if not phase_done(ip_dir, "os_detect"):
        log.info(f"  {Colors.CYAN}[3/7]{Colors.RESET} OS detection → {ip}")
        success, _ = run_nmap(
            nmap_base + [
                "-O", "--osscan-guess",
                "-p", port_str,
                "-oN", str(ip_dir / "os_detection.txt"),
                ip
            ],
            label=f"{ip}/os-detect",
            timeout_sec=600,  # 10 min max
        )
        if success:
            mark_phase(ip_dir, "os_detect")
        else:
            scan_result["errors"].append("os_detection_failed")
    else:
        log.debug(f"  [3/7] OS detection (cached)")

    # ── Phase 4: Targeted NSE Scripts ────────────
    detected = {}  # service → [ports]
    for port in tcp_ports:
        svc = PORT_SERVICE_MAP.get(port)
        if svc:
            detected.setdefault(svc, []).append(port)

    scan_result["services"] = list(detected.keys())

    if not phase_done(ip_dir, "nse_scripts"):
        log.info(f"  {Colors.CYAN}[4/7]{Colors.RESET} NSE scripts → {', '.join(detected.keys()) or 'no known services'}")
        nse_errors = False

        for service, svc_ports in detected.items():
            scripts = NSE_SCRIPTS.get(service, [])
            if not scripts:
                continue

            svc_port_str = ",".join(map(str, svc_ports))
            success, _ = run_nmap(
                nmap_base + [
                    "-p", svc_port_str,
                    "--script", ",".join(scripts),
                    "--max-retries", "2",
                    "-oN", str(ip_dir / f"nse_{service}.txt"),
                    ip
                ],
                label=f"{ip}/nse-{service}",
                timeout_sec=600,  # 10 min per service
            )
            if not success:
                nse_errors = True

        if not nse_errors:
            mark_phase(ip_dir, "nse_scripts")
        else:
            scan_result["errors"].append("some_nse_scripts_failed")
    else:
        log.debug(f"  [4/7] NSE scripts (cached)")

    # ── Phase 5: Vulnerability Scan ──────────────
    if not phase_done(ip_dir, "vuln_scan"):
        log.info(f"  {Colors.CYAN}[5/7]{Colors.RESET} Vulnerability scan -> {ip}")
        success, _ = run_nmap(
            nmap_base + [
                "-p", port_str,
                "--script", "vuln",
                "--max-retries", "2",
                "--stats-every", "15s",
                "-oN", str(ip_dir / "vuln_scan.txt"),
                ip
            ],
            label=f"{ip}/vuln-scan",
            timeout_sec=1800,  # 30 min max
            stream=True,
        )
        if success:
            mark_phase(ip_dir, "vuln_scan")
        else:
            scan_result["errors"].append("vuln_scan_failed")
    else:
        log.debug(f"  [5/7] Vuln scan (cached)")

    # ── Phase 6: UDP Scan (optional) ─────────────
    if config.udp:
        if not phase_done(ip_dir, "udp_scan"):
            log.info(f"  {Colors.CYAN}[6/7]{Colors.RESET} UDP scan (top ports) → {ip}")
            success, _ = run_nmap(
                ["nmap", "-Pn", "-sU"] + nmap_timing + [
                    "-p", UDP_PORTS,
                    "--max-retries", "1",
                    "-oN", str(ip_dir / "udp_scan.txt"),
                    ip
                ],
                label=f"{ip}/udp-scan",
                timeout_sec=1800,  # 30 min max
            )
            if success:
                mark_phase(ip_dir, "udp_scan")

                # Parse UDP results
                udp_file = ip_dir / "udp_scan.txt"
                if udp_file.exists():
                    for line in udp_file.read_text().splitlines():
                        if "/udp" in line and "open" in line and "filtered" not in line:
                            try:
                                scan_result["udp_ports"].append(int(line.strip().split("/")[0]))
                            except ValueError:
                                pass
            else:
                scan_result["errors"].append("udp_scan_failed")
        else:
            log.debug(f"  [6/7] UDP scan (cached)")
    else:
        log.debug(f"  [6/7] UDP scan (disabled)")

    # ── Mark complete ────────────────────────────
    completed_flag.touch()

    # Save machine-readable summary
    scan_result["completed_at"] = datetime.now().isoformat()
    with open(ip_dir / "scan_summary.json", "w") as f:
        json.dump(scan_result, f, indent=2)

    status_icon = "✓" if not scan_result["errors"] else "⚠"
    log.info(
        f"  {Colors.GREEN}{status_icon} Completed {ip}{Colors.RESET} — "
        f"{len(tcp_ports)} TCP, {len(scan_result['udp_ports'])} UDP"
    )

    return scan_result


# ──────────────────────────────────────────────
#  Report generation
# ──────────────────────────────────────────────

def generate_report(results, output_dir, elapsed):
    """Generate a consolidated summary report."""
    report_path = Path(output_dir) / "SCAN_REPORT.txt"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    duration = str(timedelta(seconds=int(elapsed)))

    lines = [
        "=" * 70,
        "  NMAP AUTOMATED SCAN REPORT",
        f"  Generated: {timestamp}",
        f"  Duration:  {duration}",
        "=" * 70,
        "",
    ]

    # Summary table
    total     = len(results)
    completed = sum(1 for r in results if r["status"] == "completed")
    skipped   = sum(1 for r in results if r["status"] == "skipped")
    failed    = sum(1 for r in results if r["status"] == "failed")

    lines.append(f"  Targets Scanned:  {total}")
    lines.append(f"  Completed:        {completed}")
    lines.append(f"  Skipped (cached): {skipped}")
    lines.append(f"  Failed:           {failed}")
    lines.append("")
    lines.append("-" * 70)

    for r in sorted(results, key=lambda x: x["ip"]):
        ip = r["ip"]
        status = r["status"]

        if status == "skipped":
            lines.append(f"\n  [{ip}]  (previously completed — skipped)")
            continue

        tcp = r.get("tcp_ports", [])
        udp = r.get("udp_ports", [])
        svcs = r.get("services", [])
        errs = r.get("errors", [])

        lines.append(f"\n  [{ip}]")
        lines.append(f"    TCP Ports ({len(tcp)}): {', '.join(map(str, tcp)) if tcp else 'none'}")
        if udp:
            lines.append(f"    UDP Ports ({len(udp)}): {', '.join(map(str, udp))}")
        # Pull key findings from vuln scan
        vuln_file = Path(output_dir) / ip / "vuln_scan.txt"
        if vuln_file.exists():
            vulns_found = []
            try:
                for line in vuln_file.read_text().splitlines():
                    if "VULNERABLE" in line.upper():
                        vulns_found.append(line.strip())
            except Exception:
                pass
            if vulns_found:
                lines.append(f"    {Colors.RED}★ VULNERABILITIES:{Colors.RESET}")
                for v in vulns_found[:10]:
                    lines.append(f"      • {v}")

    lines.append("\n" + "=" * 70)
    lines.append(f"  Output directory: {output_dir}/")
    lines.append("=" * 70)

    report_text = "\n".join(lines)
    report_path.write_text(report_text, encoding="utf-8")
    return report_path, report_text


# ──────────────────────────────────────────────
#  CLI argument parsing
# ──────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Advanced Nmap Automation Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scan.py --full --batch-size 5  # Full 65k port scan, 5 IPs at a time (FAST)
  python scan.py -f targets.txt -o out/  # Custom input/output
  python scan.py --udp --rate 10000     # Turbo speed (10k packets/sec)
  python scan.py --clean 10.0.0.5       # Re-scan specific IP (clears cache)
        """,
    )
    parser.add_argument("-f", "--file", default="ip.txt",
                        help="Target file (default: ip.txt)")
    parser.add_argument("-o", "--output", default="scan_results",
                        help="Output directory (default: scan_results)")
    parser.add_argument("-t", "--threads", type=int, default=0,
                        help="Thread count (0 = auto-detect, default: 0)")
    parser.add_argument("--rate", type=int, default=5000,
                        help="Min packet rate (default: 5000)")
    parser.add_argument("--full", action="store_true",
                        help="Scan all 65535 ports (default: top 2000 for speed)")
    parser.add_argument("--batch-discovery", action="store_true", default=True,
                        help="Enable batch discovery (default: True)")
    parser.add_argument("--batch-size", type=int, default=5,
                        help="IPs per batch (default: 5)")
    parser.add_argument("--timeout", type=int, default=300,
                        help="Host timeout in seconds (default: 300)")
    parser.add_argument("--udp", action="store_true",
                        help="Include UDP scan on common ports")
    parser.add_argument("--safe", action="store_true",
                        help="Use T4 timing template instead of T5")
    parser.add_argument("--clean", nargs="*", metavar="IP",
                        help="Clear cached results for specific IPs (or all if no IP given)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose debug logging")
    parser.add_argument("-e", "--interface", default=None,
                        help="Network interface for nmap (e.g., eth2). Auto-detected if not set.")
    parser.add_argument("--spoof", default=None, metavar="IP",
                        help="Spoof source IP address (-S)")
    parser.add_argument("--decoys", default=None, metavar="DECOY1,DECOY2...",
                        help="Use decoys to mask scan (-D)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")

    return parser.parse_args()


# ──────────────────────────────────────────────
#  Cache cleaning
# ──────────────────────────────────────────────

def clean_cache(output_dir, ips=None):
    """Remove phase checkpoints and completed flags to force re-scan."""
    import shutil
    output_path = Path(output_dir)

    if not output_path.exists():
        log.info("Nothing to clean.")
        return

    if ips:
        dirs_to_clean = [output_path / ip for ip in ips]
    else:
        dirs_to_clean = [d for d in output_path.iterdir() if d.is_dir()]

    for d in dirs_to_clean:
        if d.exists():
            shutil.rmtree(d)
            log.info(f"Cleaned: {d}")

    log.info("Cache cleaned. Re-run to scan fresh.")


# ──────────────────────────────────────────────
#  Banner
# ──────────────────────────────────────────────

BANNER = (
    f"\n{Colors.CYAN}{Colors.BOLD}"
    f"    +===================================================+\n"
    f"    |          ADVANCED NMAP AUTOMATION SCANNER         |\n"
    f"    |     Multi-threaded - Resumable - Service-aware    |\n"
    f"    +===================================================+\n"
    f"{Colors.RESET}"
)


# ──────────────────────────────────────────────
#  Main
# ──────────────────────────────────────────────

def main():
    args = parse_args()

    if args.no_color:
        Colors.disable()

    # Re-initialize logger with verbosity setting
    global log
    log = setup_logging(verbose=args.verbose)

    print(BANNER)

    # Handle cache cleaning
    if args.clean is not None:
        clean_cache(args.output, args.clean if args.clean else None)
        return

    # Parse targets
    targets = parse_targets(args.file)
    if not targets:
        log.critical("No valid targets found!")
        sys.exit(1)

    log.info(f"Loaded {Colors.BOLD}{len(targets)}{Colors.RESET} targets from {args.file}")
    log.info(f"{Colors.DIM}Note: Scanner is resumable. Completed phases will be skipped automatically.{Colors.RESET}")

    # Create output directory
    Path(args.output).mkdir(parents=True, exist_ok=True)

    # Determine thread count
    thread_count = args.threads if args.threads > 0 else calculate_workers()

    # Build config namespace
    config = argparse.Namespace(
        output_dir=args.output,
        min_rate=args.rate,
        host_timeout=args.timeout,
        safe_timing=args.safe,
        udp=args.udp,
        interface=args.interface,
        fast=not args.full,
        full=args.full,
        spoof=args.spoof,
        decoys=args.decoys
    )

    # 1. GLOBAL DISCOVERY (Accelerated discovery for 100+ IPs)
    discovered_data = {}
    targets_to_scan = targets # DEFAULT: Try to scan everything if discovery fails
    
    if args.batch_discovery and len(targets) > 0:
        # Pass batch_size from args
        discovered_data = global_discovery(targets, config, batch_size=args.batch_size)
        # Filter only active targets with open ports OR status:Up
        active_targets = [ip for ip, ports in discovered_data.items() if ports]
        
        if active_targets:
            log.info(f"Found {Colors.GREEN}{len(active_targets)}{Colors.RESET} active hosts out of {len(targets)}")
            targets_to_scan = active_targets
        else:
            log.warning("No open ports found during quick discovery. Proceeding with ALL targets for full scan (safer).")
            targets_to_scan = targets
    else:
        targets_to_scan = targets

    log.info(
        f"Config → Threads: {Colors.GREEN}{thread_count}{Colors.RESET}, "
        f"Rate: {args.rate}, Timeout: {args.timeout}s, "
        f"Mode: {'Full' if args.full else 'Fast (Top 2000)'}, "
        f"UDP: {'yes' if args.udp else 'no'}"
    )
    print()

    # Launch scans
    progress = ProgressTracker(len(targets_to_scan))
    results = []
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=thread_count) as executor:
        future_map = {}
        for ip in targets_to_scan:
            # If discovery only found "Up" status but no ports, pass None to force full scan
            host_ports = discovered_data.get(ip)
            if host_ports == [-1]:
                host_ports = None # Marker for "alive but needs full scan"
            
            future_map[executor.submit(scan_ip, ip, config, host_ports)] = ip

        for future in as_completed(future_map):
            ip = future_map[future]
            try:
                result = future.result()
                results.append(result)

                if result["status"] == "skipped":
                    progress.mark_skipped()
                else:
                    progress.mark_done()

            except Exception as e:
                log.error(f"Unhandled error scanning {ip}: {e}")
                results.append({"ip": ip, "status": "failed", "tcp_ports": [], "udp_ports": [], "services": [], "errors": [str(e)]})
                progress.mark_failed()

    elapsed = time.time() - start_time

    # Generate report
    print()
    report_path, report_text = generate_report(results, args.output, elapsed)
    print(report_text)
    log.info(f"Report saved: {Colors.BOLD}{report_path}{Colors.RESET}")
    log.info(f"Detailed results: {Colors.BOLD}{args.output}/{Colors.RESET}")


if __name__ == "__main__":
    main()