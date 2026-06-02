#!/usr/bin/env python3

import socket
import subprocess
import platform
import ipaddress
import threading
import queue
import time
import sys
import os
import json
import struct
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Optional

# ─── ANSI кольори ─────────────────────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BG_DARK = "\033[40m"


# ─── Дата клас для хоста ──────────────────────────────────────────────────────
@dataclass
class HostResult:
    ip: str
    hostname: str = "N/A"
    status: str = "down"          # up / down
    latency_ms: float = -1.0
    open_ports: list = field(default_factory=list)
    os_guess: str = "Unknown"
    mac_address: str = "N/A"
    scan_time: str = ""

    def to_dict(self):
        return asdict(self)


# ─── BANNER ───────────────────────────────────────────────────────────────────
def print_banner():
    banner = f"""
{C.CYAN}{C.BOLD}
  ██╗██████╗     ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
  ██║██╔══██╗    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
  ██║██████╔╝    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
  ██║██╔═══╝     ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
  ██║██║         ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
  ╚═╝╚═╝         ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
{C.RESET}
{C.GRAY}  Курсова робота • Комп'ютерна інженерія 3 курс • macOS Apple Silicon{C.RESET}
{C.DIM}  ─────────────────────────────────────────────────────────────────────{C.RESET}
"""
    print(banner)


# ─── Ping (ICMP) ──────────────────────────────────────────────────────────────
def ping_host(ip: str, timeout: float = 1.0) -> tuple[bool, float]:
    """
    Ping через системну утиліту ping.
    macOS: ping -c 1 -W <ms> <ip>
    """
    try:
        if platform.system() == "Darwin":
            # macOS: таймаут у мілісекундах
            timeout_ms = int(timeout * 1000)
            cmd = ["ping", "-c", "1", "-W", str(timeout_ms), "-q", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(int(timeout)), "-q", ip]

        start = time.perf_counter()
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 1
        )
        elapsed = (time.perf_counter() - start) * 1000

        if result.returncode == 0:
            # Витягти реальний RTT із виводу
            output = result.stdout.decode(errors="ignore")
            rtt_match = re.search(r"min/avg/max/stddev = ([\d.]+)", output)
            if rtt_match:
                elapsed = float(rtt_match.group(1))
            return True, round(elapsed, 2)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return False, -1.0


# ─── Reverse DNS ──────────────────────────────────────────────────────────────
def resolve_hostname(ip: str, timeout: float = 2.0) -> str:
    try:
        socket.setdefaulttimeout(timeout)
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return "N/A"


# ─── Port Scanner ─────────────────────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP",    22: "SSH",     23: "Telnet",  25: "SMTP",
    53: "DNS",    80: "HTTP",    110: "POP3",   143: "IMAP",
    443: "HTTPS", 445: "SMB",    3306: "MySQL", 3389: "RDP",
    5432: "PgSQL",5900: "VNC",   6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}

def scan_port(ip: str, port: int, timeout: float = 0.5) -> Optional[dict]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                # Спроба отримати банер
                banner = ""
                try:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(64).decode(errors="ignore").strip()[:40]
                except Exception:
                    pass
                return {"port": port, "service": service, "banner": banner}
    except (socket.error, OSError):
        pass
    return None


def scan_ports(ip: str, ports: list, max_threads: int = 100) -> list:
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_port, ip, p): p for p in ports}
        for f in as_completed(futures):
            result = f.result()
            if result:
                open_ports.append(result)
    return sorted(open_ports, key=lambda x: x["port"])


# ─── OS Fingerprint (TTL-based) ───────────────────────────────────────────────
def guess_os_by_ttl(ip: str) -> str:
    """Груба оцінка ОС по TTL значенню з ping."""
    try:
        cmd = ["ping", "-c", "1", "-W", "500", ip]
        result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=2)
        output = result.stdout.decode(errors="ignore")
        ttl_match = re.search(r"ttl=(\d+)", output, re.IGNORECASE)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64:
                return "Linux / macOS"
            elif ttl <= 128:
                return "Windows"
            elif ttl <= 255:
                return "Cisco / Network Device"
    except Exception:
        pass
    return "Unknown"


# ─── ARP (MAC address, тільки локальна мережа) ────────────────────────────────
def get_mac_address(ip: str) -> str:
    """Читаємо ARP-кеш ОС після ping."""
    try:
        result = subprocess.run(
            ["arp", "-n", ip],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2
        )
        output = result.stdout.decode(errors="ignore")
        mac_match = re.search(
            r"([0-9a-fA-F]{1,2}[:\-]){5}[0-9a-fA-F]{1,2}", output
        )
        if mac_match:
            return mac_match.group(0).upper()
    except Exception:
        pass
    return "N/A"


# ─── Сканування одного хоста ──────────────────────────────────────────────────
def scan_host(ip: str, scan_ports_flag: bool = True,
              port_list: list = None) -> HostResult:
    host = HostResult(ip=ip, scan_time=datetime.now().strftime("%H:%M:%S"))

    # 1. Ping
    is_up, latency = ping_host(ip)
    if not is_up:
        host.status = "down"
        return host

    host.status = "up"
    host.latency_ms = latency

    # 2. Hostname
    host.hostname = resolve_hostname(ip)

    # 3. MAC (тільки якщо в локальній мережі — після ping ARP кеш заповнений)
    host.mac_address = get_mac_address(ip)

    # 4. OS fingerprint
    host.os_guess = guess_os_by_ttl(ip)

    # 5. Port scan
    if scan_ports_flag:
        ports = port_list if port_list else list(COMMON_PORTS.keys())
        host.open_ports = scan_ports(ip, ports)

    return host


# ─── Сканування мережі ────────────────────────────────────────────────────────
def scan_network(cidr: str, max_threads: int = 50,
                 scan_ports_flag: bool = True,
                 port_list: list = None,
                 progress_cb=None) -> list[HostResult]:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        print(f"{C.RED}Помилка: {e}{C.RESET}")
        return []

    hosts = list(network.hosts())
    total = len(hosts)
    results = []
    done = 0
    lock = threading.Lock()

    def worker(ip):
        nonlocal done
        result = scan_host(str(ip), scan_ports_flag, port_list)
        with lock:
            done += 1
            results.append(result)
            if progress_cb:
                progress_cb(done, total, result)
        return result

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        executor.map(worker, hosts)

    return sorted(results, key=lambda h: [int(x) for x in h.ip.split(".")])


# ─── Прогрес-бар ──────────────────────────────────────────────────────────────
def progress_callback(done, total, latest: HostResult):
    pct = done / total
    bar_len = 30
    filled = int(bar_len * pct)
    bar = "█" * filled + "░" * (bar_len - filled)

    status_icon = f"{C.GREEN}●{C.RESET}" if latest.status == "up" else f"{C.GRAY}○{C.RESET}"
    latency_str = f"{C.YELLOW}{latest.latency_ms:.1f}ms{C.RESET}" \
        if latest.latency_ms > 0 else f"{C.GRAY}---{C.RESET}"

    line = (
        f"\r  {C.CYAN}{bar}{C.RESET} "
        f"{C.BOLD}{pct*100:5.1f}%{C.RESET} "
        f"[{done}/{total}]  "
        f"{status_icon} {C.WHITE}{latest.ip:<15}{C.RESET} "
        f"{latency_str}  "
    )
    print(line, end="", flush=True)
    if done == total:
        print()


# ─── Виведення результатів ────────────────────────────────────────────────────
def print_results(results: list[HostResult]):
    up_hosts = [h for h in results if h.status == "up"]

    print(f"\n{C.BOLD}{C.CYAN}  ╔══════════════════════════════════════════════════════╗")
    print(f"  ║           РЕЗУЛЬТАТИ СКАНУВАННЯ                       ║")
    print(f"  ╚══════════════════════════════════════════════════════╝{C.RESET}\n")

    print(f"  {C.BOLD}Знайдено активних хостів: {C.GREEN}{len(up_hosts)}{C.RESET} "
          f"{C.GRAY}/ {len(results)} всього{C.RESET}\n")

    if not up_hosts:
        print(f"  {C.YELLOW}Активних хостів не знайдено.{C.RESET}\n")
        return

    # Заголовок таблиці
    print(f"  {C.BOLD}{C.DIM}{'IP':<18}{'Hostname':<25}{'Latency':>10}  "
          f"{'MAC':<20}{'OS':>18}  {'Ports'}{C.RESET}")
    print(f"  {'─'*100}")

    for h in up_hosts:
        ports_str = ", ".join(
            f"{C.GREEN}{p['port']}{C.GRAY}/{p['service']}{C.RESET}"
            for p in h.open_ports
        ) if h.open_ports else f"{C.GRAY}немає{C.RESET}"

        latency_color = C.GREEN if h.latency_ms < 5 else (
            C.YELLOW if h.latency_ms < 50 else C.RED
        )
        lat_str = f"{latency_color}{h.latency_ms:.1f}ms{C.RESET}" \
            if h.latency_ms >= 0 else f"{C.GRAY}N/A{C.RESET}"

        hostname_short = h.hostname[:23] + ".." \
            if len(h.hostname) > 25 else h.hostname

        print(f"  {C.BOLD}{C.WHITE}{h.ip:<18}{C.RESET}"
              f"{C.CYAN}{hostname_short:<25}{C.RESET}"
              f"{lat_str:>10}  "
              f"{C.GRAY}{h.mac_address:<20}{C.RESET}"
              f"{C.MAGENTA}{h.os_guess:>18}{C.RESET}  "
              f"{ports_str}")

        # Деталі портів
        if h.open_ports:
            for p in h.open_ports:
                if p.get("banner"):
                    print(f"  {' '*45}{C.DIM}↳ {p['port']}: {p['banner']}{C.RESET}")

    print(f"\n  {'─'*100}\n")


# ─── Збереження у JSON ────────────────────────────────────────────────────────
def save_results(results: list[HostResult], filename: str = None):
    if not filename:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_result_{ts}.json"

    data = {
        "scan_date": datetime.now().isoformat(),
        "total_hosts": len(results),
        "up_hosts": len([h for h in results if h.status == "up"]),
        "results": [h.to_dict() for h in results]
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"  {C.GREEN}✓{C.RESET} Результати збережено у {C.CYAN}{filename}{C.RESET}\n")


# ─── Отримати локальну мережу ─────────────────────────────────────────────────
def get_local_network() -> str:
    """Визначити підмережу поточного інтерфейсу (macOS)."""
    try:
        # Підключитися до 8.8.8.8 щоб дізнатися свій IP
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        # Припустимо /24
        parts = local_ip.rsplit(".", 1)
        return f"{parts[0]}.0/24"
    except Exception:
        return "192.168.1.0/24"


# ─── Інтерактивне меню ────────────────────────────────────────────────────────
def interactive_menu():
    print_banner()

    local_net = get_local_network()

    print(f"  {C.BOLD}Режими сканування:{C.RESET}\n")
    print(f"  {C.CYAN}[1]{C.RESET} Швидке сканування мережі (тільки ping)")
    print(f"  {C.CYAN}[2]{C.RESET} Повне сканування мережі (ping + порти)")
    print(f"  {C.CYAN}[3]{C.RESET} Сканування одного хоста")
    print(f"  {C.CYAN}[4]{C.RESET} Сканування портів одного хоста")
    print(f"  {C.CYAN}[0]{C.RESET} Вихід\n")

    choice = input(f"  {C.BOLD}Оберіть режим [{C.CYAN}1-4{C.BOLD}]: {C.RESET}").strip()

    if choice == "0":
        print(f"\n  {C.GRAY}До побачення!{C.RESET}\n")
        sys.exit(0)

    elif choice in ("1", "2"):
        target = input(
            f"  Введіть CIDR {C.DIM}[Enter = {local_net}]{C.RESET}: "
        ).strip() or local_net

        threads = input(
            f"  Кількість потоків {C.DIM}[Enter = 50]{C.RESET}: "
        ).strip()
        threads = int(threads) if threads.isdigit() else 50

        scan_p = (choice == "2")
        port_input = ""
        port_list = None
        if scan_p:
            port_input = input(
                f"  Порти {C.DIM}[Enter = стандартні, або напр. 22,80,443]{C.RESET}: "
            ).strip()
            if port_input:
                port_list = [int(p.strip()) for p in port_input.split(",")
                             if p.strip().isdigit()]

        print(f"\n  {C.BOLD}Сканування {C.CYAN}{target}{C.RESET}"
              f"{C.BOLD}, потоків: {threads}{C.RESET}\n")
        start_time = time.time()

        results = scan_network(
            target, max_threads=threads,
            scan_ports_flag=scan_p,
            port_list=port_list,
            progress_cb=progress_callback
        )

        elapsed = time.time() - start_time
        print(f"\n  {C.DIM}Час сканування: {elapsed:.1f}s{C.RESET}")
        print_results(results)

        save = input(f"  Зберегти у JSON? {C.DIM}[y/N]{C.RESET}: ").strip().lower()
        if save == "y":
            save_results(results)

    elif choice == "3":
        ip = input(f"  Введіть IP адресу: ").strip()
        print(f"\n  {C.BOLD}Сканування {C.CYAN}{ip}{C.RESET}{C.BOLD}...{C.RESET}\n")
        result = scan_host(ip, scan_ports_flag=True)
        print_results([result])

    elif choice == "4":
        ip = input(f"  Введіть IP адресу: ").strip()
        port_range = input(
            f"  Діапазон портів {C.DIM}[напр. 1-1024 або 22,80,443]{C.RESET}: "
        ).strip()

        if "-" in port_range:
            start, end = port_range.split("-", 1)
            port_list = list(range(int(start.strip()), int(end.strip()) + 1))
        elif port_range:
            port_list = [int(p.strip()) for p in port_range.split(",")
                         if p.strip().isdigit()]
        else:
            port_list = list(COMMON_PORTS.keys())

        print(f"\n  Сканування {C.CYAN}{ip}{C.RESET}, "
              f"{C.BOLD}{len(port_list)}{C.RESET} портів...\n")
        start_time = time.time()
        open_ports = scan_ports(ip, port_list, max_threads=200)
        elapsed = time.time() - start_time

        if open_ports:
            print(f"  {C.BOLD}Відкриті порти:{C.RESET}\n")
            print(f"  {'─'*50}")
            for p in open_ports:
                banner_str = f" {C.DIM}» {p['banner']}{C.RESET}" \
                    if p.get("banner") else ""
                print(f"  {C.GREEN}●{C.RESET} {C.BOLD}{p['port']:>5}{C.RESET}/"
                      f"{C.CYAN}{p['service']:<12}{C.RESET}{banner_str}")
        else:
            print(f"  {C.YELLOW}Відкритих портів не знайдено.{C.RESET}")

        print(f"\n  {C.DIM}Знайдено: {len(open_ports)}, час: {elapsed:.1f}s{C.RESET}\n")
    else:
        print(f"\n  {C.RED}Невірний вибір.{C.RESET}\n")


# ─── CLI аргументи (без argparse для простоти) ────────────────────────────────
def main():
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg in ("-h", "--help"):
            print_banner()
            print("  Використання:")
            print("    python scanner.py               — інтерактивне меню")
            print("    python scanner.py <IP>          — сканування хоста")
            print("    python scanner.py <CIDR>        — сканування мережі")
            print("    python scanner.py <CIDR> -p     — з портами")
            print()
        elif "/" in arg:
            # CIDR
            scan_p = "-p" in sys.argv
            print_banner()
            print(f"  Сканування мережі: {C.CYAN}{arg}{C.RESET}\n")
            start = time.time()
            results = scan_network(arg, scan_ports_flag=scan_p,
                                   progress_cb=progress_callback)
            print(f"\n  Час: {time.time()-start:.1f}s")
            print_results(results)
        else:
            # Одиничний хост
            print_banner()
            print(f"  Сканування: {C.CYAN}{arg}{C.RESET}\n")
            result = scan_host(arg)
            print_results([result])
    else:
        interactive_menu()


if __name__ == "__main__":
    main()
