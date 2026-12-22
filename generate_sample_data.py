#!/usr/bin/env python3
"""
Generate a synthetic, clearly-labelled sample network-traffic dataset.

This does NOT capture real traffic and does NOT contact any host.
All addresses are private lab addresses (192.168.56.0/24) or the
documentation-only TEST-NET ranges reserved by RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which are not
routable on the public Internet. The dataset imitates the shape of
flow records a SOC analyst would review, with a few deliberately
planted suspicious patterns for the analyzer to detect:

  1. A port scan against the lab server.
  2. Repeated SSH connection attempts (brute-force pattern).
  3. Cleartext Telnet / FTP sessions.
  4. Periodic beaconing to an unusual port with one large transfer.
  5. A burst of ICMP echo requests.

Usage:
    python3 generate_sample_data.py
    python3 generate_sample_data.py --output sample_data/sample_traffic.csv
"""

from __future__ import annotations

import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

# Fixed seed -> the same dataset every run, so results are reproducible.
SEED = 42

LAB_HOSTS = {
    "workstation-1": "192.168.56.21",
    "workstation-2": "192.168.56.22",
    "workstation-3": "192.168.56.23",
    "server": "192.168.56.10",
    "gateway": "192.168.56.1",
    "dns": "192.168.56.53",
}

# Documentation-only external addresses (RFC 5737 TEST-NET).
WEB_SERVERS = ["203.0.113.10", "203.0.113.11", "198.51.100.20", "192.0.2.30"]
SCANNER_IP = "203.0.113.45"
BRUTE_FORCE_IP = "198.51.100.23"
BEACON_IP = "203.0.113.99"

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 443: "HTTPS", 3389: "RDP", 8080: "HTTP-Alt",
    4444: "Unknown/4444",
}

FIELDS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "protocol", "service", "bytes", "packets", "tcp_flags",
]


def flow(ts, src, dst, sport, dport, proto, nbytes, packets, flags=""):
    return {
        "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport,
        "protocol": proto,
        "service": SERVICES.get(dport, "Other") if proto != "ICMP" else "ICMP",
        "bytes": nbytes, "packets": packets, "tcp_flags": flags,
    }


def generate() -> list[dict]:
    rng = random.Random(SEED)
    start = datetime(2026, 12, 22, 9, 0, 0)  # a Monday-morning lab window
    rows: list[dict] = []
    workstations = [LAB_HOSTS[k] for k in
                    ("workstation-1", "workstation-2", "workstation-3")]

    # ---- Normal background traffic (about 3 hours) -------------------
    for _ in range(420):
        ts = start + timedelta(seconds=rng.randint(0, 3 * 3600))
        src = rng.choice(workstations)
        roll = rng.random()
        if roll < 0.52:        # HTTPS web browsing
            rows.append(flow(ts, src, rng.choice(WEB_SERVERS),
                             rng.randint(49152, 65535), 443, "TCP",
                             rng.randint(4_000, 180_000),
                             rng.randint(8, 220), "SYN,ACK,PSH,FIN"))
        elif roll < 0.68:      # DNS lookups to the lab DNS server
            rows.append(flow(ts, src, LAB_HOSTS["dns"],
                             rng.randint(49152, 65535), 53, "UDP",
                             rng.randint(120, 900), rng.randint(1, 4)))
        elif roll < 0.78:      # plain HTTP (some legacy sites)
            rows.append(flow(ts, src, rng.choice(WEB_SERVERS),
                             rng.randint(49152, 65535), 80, "TCP",
                             rng.randint(2_000, 90_000),
                             rng.randint(6, 140), "SYN,ACK,PSH,FIN"))
        elif roll < 0.86:      # SSH administration of the lab server
            rows.append(flow(ts, src, LAB_HOSTS["server"],
                             rng.randint(49152, 65535), 22, "TCP",
                             rng.randint(3_000, 45_000),
                             rng.randint(20, 300), "SYN,ACK,PSH,FIN"))
        elif roll < 0.92:      # mail submission
            rows.append(flow(ts, src, "198.51.100.25",
                             rng.randint(49152, 65535), 25, "TCP",
                             rng.randint(1_500, 25_000),
                             rng.randint(8, 60), "SYN,ACK,PSH,FIN"))
        elif roll < 0.97:      # occasional ping for connectivity checks
            rows.append(flow(ts, src, LAB_HOSTS["gateway"], 0, 0, "ICMP",
                             rng.randint(64, 512), rng.randint(1, 4)))
        else:                  # internal web app on 8080
            rows.append(flow(ts, src, LAB_HOSTS["server"],
                             rng.randint(49152, 65535), 8080, "TCP",
                             rng.randint(5_000, 70_000),
                             rng.randint(10, 120), "SYN,ACK,PSH,FIN"))

    # ---- Planted pattern 1: port scan of the lab server --------------
    scan_start = start + timedelta(minutes=47)
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
                  993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 10000]
    for i, port in enumerate(scan_ports):
        ts = scan_start + timedelta(seconds=i * 2)
        rows.append(flow(ts, SCANNER_IP, LAB_HOSTS["server"],
                         rng.randint(40000, 60000), port, "TCP",
                         rng.randint(40, 120), 1, "SYN"))

    # ---- Planted pattern 2: repeated SSH attempts --------------------
    bf_start = start + timedelta(minutes=95)
    for i in range(18):
        ts = bf_start + timedelta(seconds=i * 11)
        rows.append(flow(ts, BRUTE_FORCE_IP, LAB_HOSTS["server"],
                         rng.randint(40000, 60000), 22, "TCP",
                         rng.randint(300, 900), rng.randint(3, 7),
                         "SYN,ACK,RST"))

    # ---- Planted pattern 3: cleartext Telnet + FTP -------------------
    rows.append(flow(start + timedelta(minutes=63), LAB_HOSTS["workstation-2"],
                     LAB_HOSTS["server"], 51234, 23, "TCP", 18_400, 96,
                     "SYN,ACK,PSH,FIN"))
    rows.append(flow(start + timedelta(minutes=121), LAB_HOSTS["workstation-3"],
                     LAB_HOSTS["server"], 51310, 21, "TCP", 240_000, 180,
                     "SYN,ACK,PSH,FIN"))

    # ---- Planted pattern 4: beaconing + one large outbound transfer --
    beacon_start = start + timedelta(minutes=20)
    for i in range(9):
        ts = beacon_start + timedelta(minutes=i * 15)  # every 15 minutes
        rows.append(flow(ts, LAB_HOSTS["workstation-1"], BEACON_IP,
                         rng.randint(49152, 65535), 4444, "TCP",
                         rng.randint(280, 420), rng.randint(3, 6),
                         "SYN,ACK,PSH"))
    rows.append(flow(start + timedelta(minutes=142),
                     LAB_HOSTS["workstation-1"], BEACON_IP,
                     52001, 4444, "TCP", 2_450_000, 1_700, "SYN,ACK,PSH"))

    # ---- Planted pattern 5: ICMP burst --------------------------------
    icmp_start = start + timedelta(minutes=158)
    for i in range(30):
        ts = icmp_start + timedelta(seconds=i)
        rows.append(flow(ts, SCANNER_IP, LAB_HOSTS["server"], 0, 0,
                         "ICMP", 64, 1))

    rows.sort(key=lambda r: r["timestamp"])
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", default="sample_data/sample_traffic.csv",
        help="where to write the CSV (default: %(default)s)")
    args = parser.parse_args()

    rows = generate()
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} synthetic flow records to {out}")
    print("NOTE: sample/lab data only - no real traffic was captured.")


if __name__ == "__main__":
    main()
