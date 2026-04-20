# 🔍 Python Network Port Scanner

A lightweight, multi-threaded Python port scanner built for **authorized network reconnaissance**. Identifies open TCP ports, maps services, optionally grabs banners, and exports results to a structured JSON report.

> ⚠️ **Legal Notice:** Only use this tool on networks and systems you own or have **explicit written permission** to test. Unauthorized scanning is illegal.

---

## Features

- ⚡ **Multi-threaded** — scans hundreds of ports concurrently (configurable threads)
- 🎯 **Flexible targeting** — accepts IP addresses or hostnames
- 📋 **Service mapping** — identifies 23 common services (SSH, HTTP, RDP, SMB, etc.)
- 🏷️ **Banner grabbing** — optionally retrieves service banners for fingerprinting
- 📊 **JSON reports** — exports structured results for documentation
- 🚨 **Risk flagging** — highlights high-risk services (Telnet, RDP, SMB, VNC)

---

## Usage

```bash
# Basic scan — top 1024 ports
python3 scanner.py --target 192.168.1.1

# Scan specific ports
python3 scanner.py --target 192.168.1.1 --ports 80,443,8080,8443

# Full scan with banner grabbing and report
python3 scanner.py --target 192.168.1.1 --ports 1-65535 --banner --output report.json

# Fast scan with more threads
python3 scanner.py --target 192.168.1.1 --threads 200 --timeout 0.5
```

### Arguments

| Argument | Default | Description |
|---|---|---|
| `--target` | required | Target IP address or hostname |
| `--ports` | `1-1024` | Port range (`1-1024`) or list (`80,443,8080`) |
| `--timeout` | `1.0` | Socket timeout in seconds |
| `--threads` | `100` | Concurrent scanning threads |
| `--banner` | off | Enable service banner grabbing |
| `--output` | none | Save results to JSON file |

---

## Example Output

```
[*] Target     : 192.168.1.1 (192.168.1.1)
[*] Port Range : 1-1024  (1024 ports)
[*] Threads    : 100
------------------------------------------------------------
  [+] Port    22/tcp   OPEN   SSH
  [+] Port    80/tcp   OPEN   HTTP
  [+] Port   443/tcp   OPEN   HTTPS
  [+] Port  3389/tcp   OPEN   RDP
------------------------------------------------------------
[*] Scan complete. 4 open port(s) found out of 1024 scanned.

[!] RISK NOTICE — High-risk services detected:
    Port 3389 (RDP) — consider reviewing exposure
```

---

## Skills Demonstrated

- Python socket programming and network fundamentals
- Multi-threading with `concurrent.futures`
- CLI tool development with `argparse`
- Service fingerprinting and banner analysis
- Structured data output (JSON reporting)
- Responsible disclosure and ethical use documentation

---

## Requirements

```bash
# No external libraries needed — pure Python 3.x standard library
python3 --version  # Python 3.8+
```

---

## Legal & Ethical Use

This tool is built for:
- Personal home lab environments
- CTF (Capture The Flag) challenges
- Authorized penetration testing engagements
- Educational learning and skill development

**Never scan systems without permission.**

---

*Part of my cybersecurity portfolio — Mohamed Hishamudeen | [LinkedIn](https://linkedin.com/in/hishamudeen)*
