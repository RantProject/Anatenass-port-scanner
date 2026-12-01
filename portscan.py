#!/usr/bin/env python3
"""
portscan.py — pemindai port TCP sederhana, default ke localhost.

Contoh:
    python portscan.py                          # 60 port umum di 127.0.0.1
    python portscan.py -p 1-1024                # range port
    python portscan.py -p 22,80,443,8000-8100   # campuran
    python portscan.py --all -q                 # semua 65535 port
    python portscan.py --json > hasil.json      # output JSON

Hanya TCP. Tanpa dependensi eksternal (Python 3.8+).
Scan hanya host yang kamu miliki / punya izin untuk memindai.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import errno
import ipaddress
import json
import socket
import sys
import time
from dataclasses import dataclass, field

DEFAULT_HOST = "127.0.0.1"

# Port yang paling sering terbuka / layak dicek, urut prioritas.
TOP_PORTS: list[int] = [
    80, 443, 22, 8080, 8000, 3000, 5000, 8443, 3306, 5432, 6379, 27017,
    21, 23, 25, 53, 110, 143, 445, 3389, 139, 111, 135, 5900, 5800,
    8888, 9000, 9090, 9200, 9300, 11211, 15672, 5672, 7001, 8081, 8086,
    1521, 2049, 2181, 2375, 2376, 3128, 4444, 5601, 5984, 8161, 9042,
    10000, 27018, 50000, 61616, 8500, 9092, 15692, 3001, 4000, 7000,
    8001, 8088, 8090, 9001,
]

# Port yang biasanya bicara HTTP -> dikirimi request probe agar banner keluar.
WEB_PORTS = {80, 88, 443, 3000, 3001, 4000, 5000, 7000, 7001, 8000, 8001,
             8080, 8081, 8086, 8088, 8090, 8161, 8888, 9000, 9001, 9090,
             9200, 15672}

# Hanya RST eksplisit yang dianggap "closed". Error lain (timeout, unreachable,
# WSAEWOULDBLOCK 10035 saat timeout Windows) = tidak ada jawaban = "filtered".
CLOSED_ERRNOS = {
    errno.ECONNREFUSED,
    getattr(errno, "WSAECONNREFUSED", -1),   # 10061 Windows
}


@dataclass
class PortResult:
    port: int
    state: str                    # open | closed | filtered
    service: str = ""
    latency_ms: float = 0.0
    banner: str = ""


@dataclass
class Summary:
    host: str
    ip: str
    results: list[PortResult] = field(default_factory=list)
    elapsed_s: float = 0.0

    def count(self, state: str) -> int:
        return sum(1 for r in self.results if r.state == state)


# --------------------------------------------------------------------------- #
# Port spec parsing
# --------------------------------------------------------------------------- #

def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8100' -> [22, 80, 8000, ... 8100]"""
    ports: set[int] = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            lo, _, hi = chunk.partition("-")
            try:
                start, end = int(lo), int(hi)
            except ValueError:
                raise ValueError(f"range tidak valid: '{chunk}'") from None
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(chunk))
            except ValueError:
                raise ValueError(f"port tidak valid: '{chunk}'") from None

    invalid = sorted(p for p in ports if not 1 <= p <= 65535)
    if invalid:
        raise ValueError(f"port di luar 1-65535: {invalid[:5]}")
    if not ports:
        raise ValueError("daftar port kosong")
    return sorted(ports)


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #

def _family_for(ip: str) -> int:
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"


def _banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Banner best-effort: baca sapaan layanan, atau dorong dengan HTTP HEAD."""
    def read_line() -> str:
        data = sock.recv(256)
        if not data:
            return ""
        text = data.decode("latin-1", "replace").strip()
        return text.splitlines()[0][:70] if text else ""

    try:
        if port in WEB_PORTS:
            sock.settimeout(min(max(timeout * 2, 0.2), 2.0))
            sock.sendall(HTTP_PROBE)
            return read_line()
        # Layanan aktif (SSH, SMTP, VNC) langsung menyapa; yang pasif didorong probe.
        sock.settimeout(min(max(timeout, 0.15), 0.5))
        try:
            return read_line()
        except socket.timeout:
            sock.settimeout(min(max(timeout * 2, 0.2), 2.0))
            sock.sendall(HTTP_PROBE)
            return read_line()
    except OSError:
        return ""


def scan_port(ip: str, port: int, timeout: float, grab: bool) -> PortResult:
    family = _family_for(ip)
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        rc = sock.connect_ex((ip, port))
        latency = (time.perf_counter() - started) * 1000
        if rc == 0:
            banner = _banner(sock, port, timeout) if grab else ""
            return PortResult(port, "open", service_name(port),
                              round(latency, 1), banner)
        if rc in CLOSED_ERRNOS:
            return PortResult(port, "closed", "")
        return PortResult(port, "filtered", "")
    except socket.timeout:
        return PortResult(port, "filtered", "")
    except OSError as exc:
        return PortResult(port, "closed" if exc.errno in CLOSED_ERRNOS else "filtered", "")
    finally:
        sock.close()


def run_scan(host: str, ip: str, ports: list[int], timeout: float,
             threads: int, grab: bool) -> Summary:
    summary = Summary(host=host, ip=ip)
    started = time.perf_counter()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
            futures = [pool.submit(scan_port, ip, p, timeout, grab) for p in ports]
            for future in concurrent.futures.as_completed(futures):
                summary.results.append(future.result())
    except KeyboardInterrupt:
        print("\nDibatalkan.", file=sys.stderr)
        summary.elapsed_s = time.perf_counter() - started
        summary.results.sort(key=lambda r: r.port)
        return summary

    summary.elapsed_s = time.perf_counter() - started
    summary.results.sort(key=lambda r: r.port)
    return summary


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def print_table(summary: Summary, show_closed: bool) -> None:
    rows = [r for r in summary.results
            if r.state == "open" or (show_closed and r.state != "closed")]

    if rows:
        w_port = max(9, max(len(f"{r.port}/tcp") for r in rows))
        w_state = max(8, max(len(r.state) for r in rows))
        w_svc = max(7, max(len(r.service) for r in rows))
        header = f"{'PORT':<{w_port}} {'STATE':<{w_state}} {'SERVICE':<{w_svc}} {'LATENCY':>8}  BANNER"
        print(header)
        print("-" * len(header))
        for r in rows:
            print(f"{f'{r.port}/tcp':<{w_port}} {r.state:<{w_state}} "
                  f"{r.service:<{w_svc}} {f'{r.latency_ms:.1f}ms':>8}  {r.banner}")
    else:
        print("Tidak ada port terbuka.")

    print()
    print(f"Host      : {summary.host} ({summary.ip})")
    print(f"Dipindai  : {len(summary.results)} port TCP dalam {summary.elapsed_s:.2f}s")
    print(f"Terbuka   : {summary.count('open')}")
    print(f"Tertutup  : {summary.count('closed')}")
    print(f"Tersaring : {summary.count('filtered')}")
    if summary.count("filtered") and summary.count("filtered") == len(summary.results):
        print("Catatan   : semua port 'filtered' — firewall kemungkinan men-drop paket.")
    elif summary.count("filtered") and not summary.count("closed"):
        print("Catatan   : tidak ada RST sama sekali. Di Windows, port tertutup kadang")
        print("            baru menjawab RST setelah ~2 detik; coba --timeout 2.5")
        print("            untuk membedakan 'tertutup' vs 'tersaring'.")


def print_json(summary: Summary) -> None:
    payload = {
        "host": summary.host,
        "ip": summary.ip,
        "elapsed_s": round(summary.elapsed_s, 3),
        "open": [{"port": r.port, "service": r.service,
                  "latency_ms": r.latency_ms, "banner": r.banner}
                 for r in summary.results if r.state == "open"],
        "closed": summary.count("closed"),
        "filtered": summary.count("filtered"),
    }
    print(json.dumps(payload, indent=2))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscan.py",
        description="Pemindai port TCP (default localhost).",
        epilog="Contoh: python portscan.py -p 1-1024 --show-closed",
    )
    parser.add_argument("host", nargs="?", default=DEFAULT_HOST,
                        help=f"host/IP target (default: {DEFAULT_HOST})")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-p", "--ports", metavar="SPEC",
                       help="mis. '22,80,8000-8100'")
    group.add_argument("--top", type=int, metavar="N",
                       help=f"pindai N port umum pertama (maks {len(TOP_PORTS)})")
    group.add_argument("--all", action="store_true",
                       help="pindai 1-65535 (lambat)")
    parser.add_argument("-t", "--threads", type=int, default=200,
                        help="jumlah thread (default: 200)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="timeout koneksi per port, detik (default: 0.4)")
    parser.add_argument("--no-banner", action="store_true",
                        help="jangan ambil banner")
    parser.add_argument("--show-closed", action="store_true",
                        help="tampilkan port tertutup/filtered juga")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="hanya tampilkan port terbuka")
    parser.add_argument("--allow-remote", action="store_true",
                        help="izinkan target non-loopback (pastikan kamu berwenang)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else None
    except ValueError as exc:
        parser.error(str(exc))

    if args.all:
        ports = list(range(1, 65536))
    elif args.top is not None:
        n = max(1, min(args.top, len(TOP_PORTS)))
        ports = sorted(TOP_PORTS[:n])
    elif ports is None:
        ports = sorted(TOP_PORTS)

    if args.threads < 1:
        parser.error("--threads harus >= 1")
    if args.timeout <= 0:
        parser.error("--timeout harus > 0")

    host = args.host
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        print(f"Gagal resolve host '{host}': {exc}", file=sys.stderr)
        return 3

    is_loopback = ipaddress.ip_address(ip).is_loopback
    if not is_loopback and not args.allow_remote:
        print(f"Menolak memindai {host} ({ip}): bukan loopback.\n"
              "Gunakan --allow-remote hanya untuk host yang kamu miliki\n"
              "atau punya izin tertulis untuk dipindai.", file=sys.stderr)
        return 2

    if not args.json:
        label = " (localhost)" if is_loopback else ""
        print(f"Memindai {host}{label} — {len(ports)} port TCP, "
              f"timeout {args.timeout}s, {args.threads} thread ...")
        print()

    summary = run_scan(host, ip, ports, args.timeout, args.threads,
                       not args.no_banner)

    if args.json:
        print_json(summary)
    elif args.quiet:
        for r in summary.results:
            if r.state == "open":
                print(f"{r.port}/tcp open {r.service} {r.banner}".rstrip())
        print(f"\n{summary.count('open')} open / {len(summary.results)} port "
              f"in {summary.elapsed_s:.2f}s", file=sys.stderr)
    else:
        print_table(summary, args.show_closed)

    # 0 = pemindaian selesai (berapa pun port terbuka), 2/3 = error input/resolve.
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
