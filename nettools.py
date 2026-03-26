#!/usr/bin/env python3
"""
Network Diagnostics Toolkit
============================
A collection of network diagnostic tools for IT support professionals.
Includes ping sweep, port scanning, DNS lookup, traceroute, bandwidth
testing, and connection diagnostics.

Author: Stephen Smith
License: MIT
"""

import socket
import subprocess
import sys
import os
import platform
import datetime
import json
import argparse
import ipaddress
import concurrent.futures
import time
import struct


REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def save_report(name, data):
    """Save results as a JSON report."""
    os.makedirs(REPORT_DIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORT_DIR, f"{name}_{ts}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"\n  📄 Report saved: {path}")
    return path


# ──────────────────────────────────────────────
# 1. PING — Test host reachability
# ──────────────────────────────────────────────

def ping_host(host, count=4, timeout=2):
    """Ping a single host and return results."""
    system = platform.system().lower()

    if system == "windows":
        cmd = ["ping", "-n", str(count), "-w", str(timeout * 1000), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout), host]

    print(f"\n  🏓 PING {host}")
    print(f"  {'─' * 50}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=count * timeout + 5)
        output = result.stdout

        # Parse results
        alive = result.returncode == 0
        lines = output.strip().split("\n")

        for line in lines:
            if line.strip():
                print(f"  {line.strip()}")

        status = "✅ REACHABLE" if alive else "❌ UNREACHABLE"
        print(f"\n  Result: {status}")
        print(f"  {'─' * 50}")

        return {
            "host": host,
            "reachable": alive,
            "output": output,
            "timestamp": timestamp(),
        }
    except subprocess.TimeoutExpired:
        print(f"  ❌ Ping timed out after {count * timeout}s")
        return {"host": host, "reachable": False, "output": "Timeout", "timestamp": timestamp()}
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return {"host": host, "reachable": False, "output": str(e), "timestamp": timestamp()}


# ──────────────────────────────────────────────
# 2. PING SWEEP — Discover live hosts on a subnet
# ──────────────────────────────────────────────

def _ping_check(ip, timeout=1):
    """Quick ping check for sweep (returns True/False)."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), str(ip)]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), str(ip)]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        return result.returncode == 0
    except Exception:
        return False


def ping_sweep(subnet, timeout=1, max_workers=20):
    """
    Sweep a subnet to find live hosts.
    Example: 192.168.1.0/24
    """
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError as e:
        print(f"  ❌ Invalid subnet: {e}")
        return None

    hosts = list(network.hosts())
    total = len(hosts)

    print(f"\n  📡 PING SWEEP — {subnet}")
    print(f"  Scanning {total} hosts (timeout: {timeout}s, threads: {max_workers})")
    print(f"  {'─' * 50}")

    alive_hosts = []
    start = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_ping_check, ip, timeout): ip for ip in hosts}
        done_count = 0
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            done_count += 1
            try:
                if future.result():
                    hostname = ""
                    try:
                        hostname = socket.gethostbyaddr(str(ip))[0]
                    except Exception:
                        pass
                    alive_hosts.append({"ip": str(ip), "hostname": hostname})
                    print(f"  ✅ {str(ip):<16} {hostname}")
            except Exception:
                pass

            # Progress indicator every 10%
            if done_count % max(1, total // 10) == 0:
                pct = int(done_count / total * 100)
                sys.stdout.write(f"\r  Progress: {pct}% ({done_count}/{total})  ")
                sys.stdout.flush()

    elapsed = round(time.time() - start, 1)
    print(f"\r  {'─' * 50}")
    print(f"  Scan complete: {len(alive_hosts)}/{total} hosts alive ({elapsed}s)")

    result = {
        "subnet": subnet,
        "total_hosts": total,
        "alive_count": len(alive_hosts),
        "alive_hosts": alive_hosts,
        "scan_time_seconds": elapsed,
        "timestamp": timestamp(),
    }
    return result


# ──────────────────────────────────────────────
# 3. PORT SCAN — Check open ports on a host
# ──────────────────────────────────────────────

def _check_port(host, port, timeout=1):
    """Check if a single port is open."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def port_scan(host, ports=None, timeout=1, max_workers=50):
    """
    Scan ports on a host.
    Default: common IT ports. Can specify custom range.
    """
    if ports is None:
        ports = sorted(COMMON_PORTS.keys())

    # Resolve hostname
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"  ❌ Cannot resolve hostname: {host}")
        return None

    print(f"\n  🔍 PORT SCAN — {host} ({ip})")
    print(f"  Scanning {len(ports)} ports (timeout: {timeout}s)")
    print(f"  {'─' * 50}")

    open_ports = []
    start = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_check_port, ip, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            port = futures[future]
            try:
                if future.result():
                    service = COMMON_PORTS.get(port, "Unknown")
                    open_ports.append({"port": port, "service": service, "state": "open"})
                    print(f"  ✅ Port {port:<6} OPEN    ({service})")
            except Exception:
                pass

    open_ports.sort(key=lambda x: x["port"])
    elapsed = round(time.time() - start, 1)

    print(f"  {'─' * 50}")
    print(f"  {len(open_ports)} open port(s) found ({elapsed}s)")

    if not open_ports:
        print("  ℹ️  No open ports detected (host may be filtered or down)")

    result = {
        "host": host,
        "ip": ip,
        "ports_scanned": len(ports),
        "open_ports": open_ports,
        "scan_time_seconds": elapsed,
        "timestamp": timestamp(),
    }
    return result


def port_scan_range(host, start_port, end_port, timeout=1):
    """Scan a range of ports."""
    ports = list(range(start_port, end_port + 1))
    return port_scan(host, ports, timeout)


# ──────────────────────────────────────────────
# 4. DNS LOOKUP — Resolve hostnames and records
# ──────────────────────────────────────────────

def dns_lookup(hostname):
    """
    Perform DNS lookups for a hostname.
    Forward lookup (hostname → IP) and reverse lookup (IP → hostname).
    Also uses nslookup/dig for additional records if available.
    """
    print(f"\n  🌐 DNS LOOKUP — {hostname}")
    print(f"  {'─' * 50}")

    results = {
        "hostname": hostname,
        "forward": [],
        "reverse": [],
        "details": [],
        "timestamp": timestamp(),
    }

    # Forward lookup
    try:
        ips = socket.getaddrinfo(hostname, None)
        seen = set()
        for entry in ips:
            ip = entry[4][0]
            family = "IPv4" if entry[0] == socket.AF_INET else "IPv6"
            if ip not in seen:
                seen.add(ip)
                results["forward"].append({"ip": ip, "family": family})
                print(f"  A/AAAA:  {ip} ({family})")
    except socket.gaierror as e:
        print(f"  ❌ Forward lookup failed: {e}")
        results["forward_error"] = str(e)

    # Reverse lookup for each IP
    for entry in results["forward"]:
        try:
            rev = socket.gethostbyaddr(entry["ip"])
            results["reverse"].append({"ip": entry["ip"], "hostname": rev[0], "aliases": list(rev[1])})
            print(f"  PTR:     {entry['ip']} → {rev[0]}")
            if rev[1]:
                print(f"           Aliases: {', '.join(rev[1])}")
        except Exception:
            print(f"  PTR:     {entry['ip']} → (no reverse record)")

    # Try nslookup for more detail
    try:
        nslookup = subprocess.run(
            ["nslookup", hostname], capture_output=True, text=True, timeout=10
        )
        if nslookup.returncode == 0:
            print(f"\n  nslookup output:")
            for line in nslookup.stdout.strip().split("\n"):
                if line.strip():
                    print(f"    {line.strip()}")
                    results["details"].append(line.strip())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Try MX record lookup via host command (Unix)
    if platform.system().lower() != "windows":
        try:
            mx = subprocess.run(
                ["host", "-t", "MX", hostname], capture_output=True, text=True, timeout=10
            )
            if mx.returncode == 0 and "mail" in mx.stdout.lower():
                print(f"\n  MX Records:")
                for line in mx.stdout.strip().split("\n"):
                    if "mail" in line.lower():
                        print(f"    {line.strip()}")
                        results["details"].append(f"MX: {line.strip()}")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    print(f"  {'─' * 50}")
    return results


# ──────────────────────────────────────────────
# 5. TRACEROUTE — Map the path to a host
# ──────────────────────────────────────────────

def traceroute(host, max_hops=30):
    """Run a traceroute to a host."""
    system = platform.system().lower()

    if system == "windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), host]
    else:
        # Try traceroute, fall back to tracepath
        cmd = ["traceroute", "-n", "-m", str(max_hops), host]

    print(f"\n  🗺️  TRACEROUTE — {host}")
    print(f"  Max hops: {max_hops}")
    print(f"  {'─' * 50}")

    hops = []
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=max_hops * 3)
        for line in result.stdout.strip().split("\n"):
            if line.strip():
                print(f"  {line.strip()}")
                hops.append(line.strip())

        if result.returncode != 0 and result.stderr:
            # Try tracepath as fallback on Linux
            if system != "windows":
                try:
                    result2 = subprocess.run(
                        ["tracepath", "-n", host],
                        capture_output=True, text=True, timeout=max_hops * 3,
                    )
                    hops = []
                    for line in result2.stdout.strip().split("\n"):
                        if line.strip():
                            print(f"  {line.strip()}")
                            hops.append(line.strip())
                except FileNotFoundError:
                    print(f"  ⚠️  traceroute/tracepath not found. Install with: sudo apt install traceroute")

    except FileNotFoundError:
        print(f"  ⚠️  traceroute not found.")
        if system != "windows":
            print(f"  Install with: brew install traceroute (macOS) or sudo apt install traceroute (Linux)")
    except subprocess.TimeoutExpired:
        print(f"  ⚠️  Traceroute timed out after {max_hops * 3}s")

    print(f"  {'─' * 50}")

    return {
        "host": host,
        "max_hops": max_hops,
        "hops": hops,
        "timestamp": timestamp(),
    }


# ──────────────────────────────────────────────
# 6. CONNECTION TEST — Verify specific services
# ──────────────────────────────────────────────

def test_connection(host, port, timeout=5):
    """Test TCP connection to a specific host:port with detailed diagnostics."""
    print(f"\n  🔌 CONNECTION TEST — {host}:{port}")
    print(f"  {'─' * 50}")

    service = COMMON_PORTS.get(port, "Unknown")
    print(f"  Service:  {service}")
    print(f"  Timeout:  {timeout}s")

    # DNS resolution
    try:
        ip = socket.gethostbyname(host)
        print(f"  Resolved: {host} → {ip}")
    except socket.gaierror as e:
        print(f"  ❌ DNS resolution failed: {e}")
        return {"host": host, "port": port, "success": False, "error": f"DNS: {e}", "timestamp": timestamp()}

    # TCP connection
    start = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        elapsed = round((time.time() - start) * 1000, 1)

        if result == 0:
            print(f"  ✅ Connected successfully ({elapsed}ms)")

            # Try to grab a banner
            try:
                sock.settimeout(2)
                if port not in [443, 993, 995, 8443]:  # Skip TLS ports
                    sock.send(b"\r\n")
                    banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                    if banner:
                        print(f"  Banner:   {banner[:100]}")
                else:
                    banner = "(TLS — banner not captured)"
            except Exception:
                banner = ""

            sock.close()
            print(f"  {'─' * 50}")
            return {
                "host": host, "ip": ip, "port": port, "service": service,
                "success": True, "latency_ms": elapsed, "banner": banner,
                "timestamp": timestamp(),
            }
        else:
            sock.close()
            print(f"  ❌ Connection refused (error code: {result})")
            print(f"  {'─' * 50}")
            return {
                "host": host, "ip": ip, "port": port, "service": service,
                "success": False, "error": f"Refused (code {result})",
                "timestamp": timestamp(),
            }
    except socket.timeout:
        print(f"  ❌ Connection timed out after {timeout}s")
        print(f"  {'─' * 50}")
        return {
            "host": host, "ip": ip, "port": port, "service": service,
            "success": False, "error": "Timeout",
            "timestamp": timestamp(),
        }
    except Exception as e:
        print(f"  ❌ Error: {e}")
        print(f"  {'─' * 50}")
        return {
            "host": host, "ip": ip, "port": port, "service": service,
            "success": False, "error": str(e),
            "timestamp": timestamp(),
        }


# ──────────────────────────────────────────────
# 7. NETWORK INFO — Local machine network config
# ──────────────────────────────────────────────

def network_info():
    """Display local network configuration."""
    print(f"\n  🖧  LOCAL NETWORK INFO")
    print(f"  {'─' * 50}")

    # Hostname
    hostname = socket.gethostname()
    print(f"  Hostname:     {hostname}")

    # Local IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        print(f"  Local IP:     {local_ip}")
    except Exception:
        local_ip = "N/A"
        print(f"  Local IP:     N/A (no network)")

    # External IP (via DNS — no HTTP needed)
    try:
        result = subprocess.run(
            ["dig", "+short", "myip.opendns.com", "@resolver1.opendns.com"],
            capture_output=True, text=True, timeout=5,
        )
        external_ip = result.stdout.strip()
        if external_ip:
            print(f"  External IP:  {external_ip}")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        external_ip = "N/A"

    # Default gateway
    system = platform.system().lower()
    gateway = "N/A"
    if system == "darwin":
        try:
            r = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5)
            for line in r.stdout.split("\n"):
                if "gateway" in line.lower():
                    gateway = line.split(":")[-1].strip()
                    break
        except Exception:
            pass
    elif system == "linux":
        try:
            r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
            parts = r.stdout.split()
            if "via" in parts:
                gateway = parts[parts.index("via") + 1]
        except Exception:
            pass
    elif system == "windows":
        try:
            r = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5)
            for line in r.stdout.split("\n"):
                if "default gateway" in line.lower() and ":" in line:
                    gw = line.split(":")[-1].strip()
                    if gw:
                        gateway = gw
                        break
        except Exception:
            pass

    print(f"  Gateway:      {gateway}")

    # DNS servers
    dns_servers = []
    if system != "windows":
        try:
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.strip().startswith("nameserver"):
                        dns_servers.append(line.strip().split()[1])
        except Exception:
            pass
    if dns_servers:
        print(f"  DNS Servers:  {', '.join(dns_servers)}")

    # Network interfaces (using ifconfig/ip/ipconfig)
    print(f"\n  Interfaces:")
    try:
        if system == "windows":
            r = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=10)
        elif system == "darwin":
            r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        else:
            r = subprocess.run(["ip", "addr"], capture_output=True, text=True, timeout=5)

        for line in r.stdout.split("\n"):
            stripped = line.strip()
            if stripped and ("inet" in stripped or "addr" in stripped.lower() or "ether" in stripped):
                print(f"    {stripped}")
    except Exception as e:
        print(f"    (Could not retrieve: {e})")

    print(f"  {'─' * 50}")

    return {
        "hostname": hostname,
        "local_ip": local_ip,
        "external_ip": external_ip,
        "gateway": gateway,
        "dns_servers": dns_servers,
        "timestamp": timestamp(),
    }


# ──────────────────────────────────────────────
# 8. QUICK DIAGNOSTICS — All-in-one health check
# ──────────────────────────────────────────────

def quick_diagnostics():
    """Run a quick network health check against common targets."""
    print("\n  " + "═" * 55)
    print("  ⚡ QUICK NETWORK DIAGNOSTICS")
    print("  " + "═" * 55)

    targets = [
        ("Google DNS", "8.8.8.8", 53),
        ("Cloudflare DNS", "1.1.1.1", 53),
        ("Google HTTPS", "google.com", 443),
        ("Microsoft 365", "outlook.office365.com", 443),
        ("GitHub", "github.com", 443),
    ]

    results = []
    for name, host, port in targets:
        try:
            ip = socket.gethostbyname(host)
            dns_ok = True
        except Exception:
            ip = None
            dns_ok = False

        if dns_ok:
            start = time.time()
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                code = sock.connect_ex((ip, port))
                latency = round((time.time() - start) * 1000, 1)
                sock.close()
                connected = code == 0
            except Exception:
                connected = False
                latency = None
        else:
            connected = False
            latency = None

        status = "✅" if connected else "❌"
        lat_str = f"{latency}ms" if latency else "N/A"
        print(f"  {status} {name:<22} {host:<28} {lat_str}")
        results.append({
            "name": name, "host": host, "port": port,
            "dns_ok": dns_ok, "connected": connected, "latency_ms": latency,
        })

    all_ok = all(r["connected"] for r in results)
    print(f"\n  {'✅ All checks passed — network is healthy' if all_ok else '⚠️  Some checks failed — see above'}")
    print("  " + "═" * 55)

    return {"checks": results, "all_ok": all_ok, "timestamp": timestamp()}


# ──────────────────────────────────────────────
# Interactive Mode
# ──────────────────────────────────────────────

def interactive_menu():
    """Run the toolkit in interactive mode."""
    print("\n" + "=" * 55)
    print("  🌐 Network Diagnostics Toolkit — Interactive Mode")
    print("=" * 55)

    while True:
        print("\n  ┌─────────────────────────────────────────┐")
        print("  │  1. Ping a Host                         │")
        print("  │  2. Ping Sweep (subnet discovery)       │")
        print("  │  3. Port Scan                           │")
        print("  │  4. DNS Lookup                          │")
        print("  │  5. Traceroute                          │")
        print("  │  6. Connection Test (host:port)         │")
        print("  │  7. Local Network Info                  │")
        print("  │  8. Quick Diagnostics (all-in-one)      │")
        print("  │  0. Exit                                │")
        print("  └─────────────────────────────────────────┘")

        choice = input("\n  Select an option: ").strip()

        if choice == "1":
            host = input("  Host/IP: ").strip()
            if host:
                result = ping_host(host)
                if input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("ping", result)

        elif choice == "2":
            subnet = input("  Subnet (e.g. 192.168.1.0/24): ").strip()
            if subnet:
                result = ping_sweep(subnet)
                if result and input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("sweep", result)

        elif choice == "3":
            host = input("  Host/IP: ").strip()
            mode = input("  Scan common ports or custom range? (common/range): ").strip().lower()
            if host:
                if mode == "range":
                    start_p = int(input("  Start port: ").strip())
                    end_p = int(input("  End port: ").strip())
                    result = port_scan_range(host, start_p, end_p)
                else:
                    result = port_scan(host)
                if result and input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("portscan", result)

        elif choice == "4":
            host = input("  Hostname: ").strip()
            if host:
                result = dns_lookup(host)
                if input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("dns", result)

        elif choice == "5":
            host = input("  Host/IP: ").strip()
            if host:
                result = traceroute(host)
                if input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("traceroute", result)

        elif choice == "6":
            host = input("  Host: ").strip()
            port = input("  Port: ").strip()
            if host and port:
                result = test_connection(host, int(port))
                if input("  Save report? (y/n): ").strip().lower() == "y":
                    save_report("connection", result)

        elif choice == "7":
            result = network_info()
            if input("  Save report? (y/n): ").strip().lower() == "y":
                save_report("netinfo", result)

        elif choice == "8":
            result = quick_diagnostics()
            if input("  Save report? (y/n): ").strip().lower() == "y":
                save_report("quickdiag", result)

        elif choice == "0":
            print("\n  👋 Exiting Network Diagnostics Toolkit.\n")
            break

        else:
            print("  ❌ Invalid option.")


# ──────────────────────────────────────────────
# CLI Entry Point
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Network Diagnostics Toolkit — IT support network tools.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python nettools.py                                    # Interactive mode
  python nettools.py ping 8.8.8.8
  python nettools.py sweep 192.168.1.0/24
  python nettools.py portscan google.com
  python nettools.py portscan google.com --range 1-1000
  python nettools.py dns github.com
  python nettools.py trace google.com
  python nettools.py connect google.com 443
  python nettools.py info
  python nettools.py quick
        """,
    )
    parser.add_argument("--save", action="store_true", help="Save results as JSON report")

    sub = parser.add_subparsers(dest="command")

    # Ping
    p_ping = sub.add_parser("ping", help="Ping a host")
    p_ping.add_argument("host", help="Target host/IP")
    p_ping.add_argument("-c", "--count", type=int, default=4, help="Number of pings")

    # Sweep
    p_sweep = sub.add_parser("sweep", help="Ping sweep a subnet")
    p_sweep.add_argument("subnet", help="Subnet in CIDR notation (e.g. 192.168.1.0/24)")
    p_sweep.add_argument("-t", "--timeout", type=int, default=1, help="Timeout per host")
    p_sweep.add_argument("-w", "--workers", type=int, default=20, help="Concurrent threads")

    # Port scan
    p_port = sub.add_parser("portscan", help="Scan ports on a host")
    p_port.add_argument("host", help="Target host/IP")
    p_port.add_argument("--range", help="Port range (e.g. 1-1000)")
    p_port.add_argument("-t", "--timeout", type=int, default=1, help="Timeout per port")

    # DNS
    p_dns = sub.add_parser("dns", help="DNS lookup")
    p_dns.add_argument("hostname", help="Hostname to resolve")

    # Traceroute
    p_trace = sub.add_parser("trace", help="Traceroute to a host")
    p_trace.add_argument("host", help="Target host/IP")
    p_trace.add_argument("-m", "--max-hops", type=int, default=30, help="Max hops")

    # Connection test
    p_conn = sub.add_parser("connect", help="Test TCP connection")
    p_conn.add_argument("host", help="Target host")
    p_conn.add_argument("port", type=int, help="Target port")

    # Network info
    sub.add_parser("info", help="Show local network info")

    # Quick diagnostics
    sub.add_parser("quick", help="Run quick network diagnostics")

    args = parser.parse_args()

    if args.command is None:
        interactive_menu()
    elif args.command == "ping":
        result = ping_host(args.host, args.count)
        if args.save:
            save_report("ping", result)
    elif args.command == "sweep":
        result = ping_sweep(args.subnet, args.timeout, args.workers)
        if result and args.save:
            save_report("sweep", result)
    elif args.command == "portscan":
        if args.range:
            s, e = args.range.split("-")
            result = port_scan_range(args.host, int(s), int(e), args.timeout)
        else:
            result = port_scan(args.host, timeout=args.timeout)
        if result and args.save:
            save_report("portscan", result)
    elif args.command == "dns":
        result = dns_lookup(args.hostname)
        if args.save:
            save_report("dns", result)
    elif args.command == "trace":
        result = traceroute(args.host, args.max_hops)
        if args.save:
            save_report("traceroute", result)
    elif args.command == "connect":
        result = test_connection(args.host, args.port)
        if args.save:
            save_report("connection", result)
    elif args.command == "info":
        result = network_info()
        if args.save:
            save_report("netinfo", result)
    elif args.command == "quick":
        result = quick_diagnostics()
        if args.save:
            save_report("quickdiag", result)


if __name__ == "__main__":
    main()
