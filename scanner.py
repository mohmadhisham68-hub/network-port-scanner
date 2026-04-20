#!/usr/bin/env python3
"""
Network Port Scanner
====================
A lightweight Python port scanner for authorized network reconnaissance.
Identifies open ports, grabs service banners, and exports results to a report.

Author : Mohamed Hishamudeen
Purpose: Cybersecurity portfolio — network reconnaissance tooling
Usage  : python3 scanner.py --target 192.168.1.1 --ports 1-1024
"""

import socket
import argparse
import datetime
import sys
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── Common ports and their typical services ──────────────────────────────────
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB"
}

BANNER = r"""
 ____            _     ____                                  
|  _ \ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __ 
| |_) / _ \| '__| __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
|  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |   
|_|   \___/|_|   \__| |____/ \___\__,_|_| |_|_| |_|\___|_|   

  Network Reconnaissance Tool | For authorized use only
"""


def parse_port_range(port_str: str) -> list:
    """Parse a port range like '1-1024' or '80,443,8080' into a list."""
    ports = []
    for part in port_str.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab a service banner from an open port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send a generic HTTP-style probe
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            # Return first line only (cleaner output)
            return banner.split("\n")[0][:80]
    except Exception:
        return ""


def scan_port(ip: str, port: int, timeout: float, grab: bool) -> dict | None:
    """Scan a single port. Returns result dict if open, None if closed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                banner = grab_banner(ip, port) if grab else ""
                return {
                    "port": port,
                    "state": "OPEN",
                    "service": service,
                    "banner": banner
                }
    except socket.error:
        pass
    return None


def resolve_target(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)


def print_result(result: dict) -> None:
    """Pretty-print a single open port result."""
    port    = result["port"]
    service = result["service"]
    banner  = result["banner"]
    banner_str = f"  └─ Banner: {banner}" if banner else ""
    print(f"  [+] Port {port:>5}/tcp   OPEN   {service:<15}{banner_str}")


def save_report(target: str, ip: str, open_ports: list, output_file: str) -> None:
    """Save scan results to a JSON report file."""
    report = {
        "scan_metadata": {
            "target": target,
            "resolved_ip": ip,
            "scan_time": datetime.datetime.now().isoformat(),
            "tool": "PortScanner v1.0 — Mohamed Hishamudeen"
        },
        "summary": {
            "total_open_ports": len(open_ports),
        },
        "open_ports": open_ports
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[*] Report saved to: {output_file}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Python Network Port Scanner — Educational cybersecurity tool"
    )
    parser.add_argument("--target",  required=True,         help="Target IP or hostname")
    parser.add_argument("--ports",   default="1-1024",      help="Port range, e.g. 1-1024 or 80,443,8080")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int,   default=100,  help="Number of concurrent threads (default: 100)")
    parser.add_argument("--banner",  action="store_true",   help="Attempt to grab service banners")
    parser.add_argument("--output",  default="",            help="Save results to JSON file (optional)")
    args = parser.parse_args()

    # Resolve target
    ip = resolve_target(args.target)
    ports = parse_port_range(args.ports)

    print(f"[*] Target     : {args.target} ({ip})")
    print(f"[*] Port Range : {args.ports}  ({len(ports)} ports)")
    print(f"[*] Threads    : {args.threads}")
    print(f"[*] Timeout    : {args.timeout}s")
    print(f"[*] Banner Grab: {'Enabled' if args.banner else 'Disabled'}")
    print(f"[*] Started    : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 60)

    open_ports = []
    scanned = 0

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(scan_port, ip, p, args.timeout, args.banner): p
            for p in ports
        }
        for future in as_completed(futures):
            scanned += 1
            result = future.result()
            if result:
                open_ports.append(result)
                print_result(result)

    # Sort by port number for clean output
    open_ports.sort(key=lambda x: x["port"])

    print("-" * 60)
    print(f"\n[*] Scan complete. {len(open_ports)} open port(s) found out of {len(ports)} scanned.")
    print(f"[*] Finished   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    if args.output:
        save_report(args.target, ip, open_ports, args.output)

    # Risk summary
    risky = [p for p in open_ports if p["port"] in [23, 21, 445, 3389, 5900]]
    if risky:
        print("\n[!] RISK NOTICE — High-risk services detected:")
        for p in risky:
            print(f"    Port {p['port']} ({p['service']}) — consider reviewing exposure")


if __name__ == "__main__":
    main()
