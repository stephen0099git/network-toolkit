# 🌐 Network Diagnostics Toolkit

A Python-based collection of network diagnostic tools for IT support professionals. Includes ping, ping sweep, port scanning, DNS lookup, traceroute, connection testing, and quick network health checks — all from one script with zero dependencies.

![Quick Diagnostics](screenshots/quick-diagnostics.png)

---

## 🔍 Overview

Network Diagnostics Toolkit packages the most common network troubleshooting tools into a single, portable Python script. It's built for the kind of work IT support techs do daily: checking if a host is reachable, finding what ports are open, resolving DNS issues, tracing network paths, and running quick health checks.

Every tool outputs clean, structured results to the terminal and can optionally save JSON reports for documentation or automation.

---

## ✨ Features

| Tool | What It Does | Command |
|---|---|---|
| **Ping** | Test if a host is reachable | `ping 8.8.8.8` |
| **Ping Sweep** | Discover live hosts on a subnet | `sweep 192.168.1.0/24` |
| **Port Scan** | Find open ports on a host (common or custom range) | `portscan google.com` |
| **DNS Lookup** | Forward/reverse DNS resolution, MX records | `dns github.com` |
| **Traceroute** | Map the network path to a host | `trace google.com` |
| **Connection Test** | Test TCP connection to a specific host:port with banner grab | `connect google.com 443` |
| **Network Info** | Display local IP, gateway, DNS servers, interfaces | `info` |
| **Quick Diagnostics** | All-in-one health check against common services | `quick` |

### Additional Capabilities

- **Multi-threaded scanning** — ping sweep and port scan use thread pools for speed
- **JSON report export** — save any result with `--save` for documentation
- **Banner grabbing** — connection test captures service banners where possible
- **Cross-platform** — works on macOS, Linux, and Windows
- **Zero dependencies** — runs on Python 3.8+ standard library only
- **Interactive + CLI modes** — menu-driven or scriptable

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8+
- No external packages required

### Installation

```bash
git clone https://github.com/stephen0099git/network-toolkit.git
cd network-toolkit
```

### Usage

#### Interactive Mode

```bash
python nettools.py
```

Launches a menu where you choose which tool to run.

#### CLI Mode

```bash
# Ping a host
python nettools.py ping 8.8.8.8

# Ping sweep a subnet
python nettools.py sweep 192.168.1.0/24

# Port scan (common ports)
python nettools.py portscan google.com

# Port scan (custom range)
python nettools.py portscan google.com --range 1-1000

# DNS lookup
python nettools.py dns github.com

# Traceroute
python nettools.py trace google.com

# Test connection to specific port
python nettools.py connect google.com 443

# Show local network configuration
python nettools.py info

# Quick network health check
python nettools.py quick

# Save any result as JSON report
python nettools.py quick --save
python nettools.py portscan example.com --save
```

---

## 📊 Example Output — Quick Diagnostics

```
  ═══════════════════════════════════════════════════════
  ⚡ QUICK NETWORK DIAGNOSTICS
  ═══════════════════════════════════════════════════════
  ✅ Google DNS              8.8.8.8                      12.3ms
  ✅ Cloudflare DNS          1.1.1.1                      8.7ms
  ✅ Google HTTPS            google.com                   23.1ms
  ✅ Microsoft 365           outlook.office365.com         45.2ms
  ✅ GitHub                  github.com                   31.8ms

  ✅ All checks passed — network is healthy
  ═══════════════════════════════════════════════════════
```

---

## 📁 Project Structure

```
network-toolkit/
├── nettools.py          # Main script — all diagnostic tools
├── reports/             # JSON reports (auto-generated, gitignored)
├── screenshots/         # Screenshots for README
├── .gitignore
├── LICENSE
└── README.md
```

---

## 💡 What This Demonstrates

| Skill Area | How It's Demonstrated |
|---|---|
| **Networking Fundamentals** | TCP/IP, DNS resolution, ICMP, port states, routing |
| **Troubleshooting** | Systematic approach: ping → DNS → port → trace → diagnose |
| **Subnetting** | CIDR notation parsing, subnet scanning with `ipaddress` module |
| **Common Services** | Knowledge of standard ports (SSH, HTTP, RDP, SMB, etc.) |
| **Scripting & Automation** | CLI tool with arguments, multi-threaded scanning, JSON export |
| **Cross-Platform** | Handles differences between macOS, Linux, and Windows commands |
| **Documentation** | Clean output formatting, optional report saving |

---

## 🗺️ Roadmap

- [ ] HTML report generation with latency charts
- [ ] Scheduled monitoring (run checks on interval, alert on failure)
- [ ] WiFi signal strength analysis
- [ ] ARP table display for local network mapping
- [ ] SNMP basic queries for managed switches/routers
- [ ] Integration with system-health-monitor for combined reporting

---

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Stephen Smith**  
- GitHub: [@stephen0099git](https://github.com/stephen0099git)
