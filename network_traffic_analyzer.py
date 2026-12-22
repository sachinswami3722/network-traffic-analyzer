#!/usr/bin/env python3
"""
Network Traffic Analyzer (beginner SOC lab project).

Reads flow records from a CSV file (timestamp, src_ip, dst_ip,
src_port, dst_port, protocol, service, bytes, packets, tcp_flags),
summarises the traffic, and applies simple rule-based detections a
junior SOC analyst would use when triaging network logs:

  R1  Possible port scan      - one source touches many destination
                                ports on one host in a short window.
  R2  Possible brute force    - many connection attempts to SSH/RDP
                                from one source in a short window.
  R3  Cleartext service       - Telnet/FTP sessions (credentials and
                                data travel unencrypted).
  R4  Suspicious port/beacon  - repeated small flows to an unusual
                                port (4444) at regular intervals, or
                                a very large single outbound transfer.
  R5  ICMP burst              - a rapid burst of echo requests, which
                                can indicate host discovery or flooding.

The tool only *reads a file*. It does not capture packets, scan, or
contact any host, so it is safe to run anywhere. The bundled dataset
is synthetic sample/lab data (see generate_sample_data.py).

Outputs (written to --output-dir, default: output/):
  summary.json    machine-readable summary + findings
  findings.csv    one row per finding, for a spreadsheet/SIEM import
  analysis.txt    human-readable report (also printed to the terminal)
  *.png           charts, if matplotlib is installed (optional)

Usage:
    python3 network_traffic_analyzer.py
    python3 network_traffic_analyzer.py --input sample_data/sample_traffic.csv
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

TIME_FMT = "%Y-%m-%d %H:%M:%S"

# --- Detection thresholds (kept simple and explainable) ---------------
PORT_SCAN_MIN_PORTS = 15        # distinct dst ports ...
PORT_SCAN_WINDOW_SEC = 120      # ... within this many seconds
BRUTE_FORCE_MIN_ATTEMPTS = 10   # attempts to SSH/RDP ...
BRUTE_FORCE_WINDOW_SEC = 300    # ... within this many seconds
BRUTE_FORCE_PORTS = {22, 3389}
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet"}
SUSPICIOUS_PORTS = {4444, 1337, 31337}
BEACON_MIN_FLOWS = 5            # repeated flows to a suspicious port
LARGE_TRANSFER_BYTES = 1_000_000
ICMP_BURST_MIN = 20             # echo requests ...
ICMP_BURST_WINDOW_SEC = 60      # ... within this many seconds

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def load_flows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    flows = []
    for r in rows:
        flows.append({
            "ts": datetime.strptime(r["timestamp"], TIME_FMT),
            "src_ip": r["src_ip"], "dst_ip": r["dst_ip"],
            "src_port": int(r["src_port"]), "dst_port": int(r["dst_port"]),
            "protocol": r["protocol"], "service": r["service"],
            "bytes": int(r["bytes"]), "packets": int(r["packets"]),
            "tcp_flags": r.get("tcp_flags", ""),
        })
    flows.sort(key=lambda f: f["ts"])
    return flows


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def finding(rule, title, severity, src, dst, count, first, last, detail):
    return {
        "rule": rule, "title": title, "severity": severity,
        "src_ip": src, "dst_ip": dst, "events": count,
        "first_seen": first.strftime(TIME_FMT),
        "last_seen": last.strftime(TIME_FMT),
        "detail": detail,
    }


# ----------------------------------------------------------------------
# Detection rules
# ----------------------------------------------------------------------
def detect_port_scans(flows):
    """R1: many distinct destination ports, same src->dst, short window."""
    by_pair = defaultdict(list)
    for f in flows:
        if f["protocol"] == "TCP":
            by_pair[(f["src_ip"], f["dst_ip"])].append(f)
    out = []
    for (src, dst), group in by_pair.items():
        # sliding window over the pair's flows
        for i, f in enumerate(group):
            window = [g for g in group[i:]
                      if (g["ts"] - f["ts"]).total_seconds()
                      <= PORT_SCAN_WINDOW_SEC]
            ports = {g["dst_port"] for g in window}
            if len(ports) >= PORT_SCAN_MIN_PORTS:
                out.append(finding(
                    "R1", "Possible port scan", "High", src, dst,
                    len(window), window[0]["ts"], window[-1]["ts"],
                    f"{len(ports)} distinct destination ports probed in "
                    f"{int((window[-1]['ts'] - window[0]['ts']).total_seconds())}s "
                    f"(ports: {', '.join(str(p) for p in sorted(ports))}). "
                    "Reconnaissance is usually the first step before an attack."))
                break  # one finding per src->dst pair is enough
    return out


def detect_brute_force(flows):
    """R2: many attempts to SSH/RDP from one source in a short window."""
    by_key = defaultdict(list)
    for f in flows:
        if f["dst_port"] in BRUTE_FORCE_PORTS:
            by_key[(f["src_ip"], f["dst_ip"], f["dst_port"])].append(f)
    out = []
    for (src, dst, port), group in by_key.items():
        for i, f in enumerate(group):
            window = [g for g in group[i:]
                      if (g["ts"] - f["ts"]).total_seconds()
                      <= BRUTE_FORCE_WINDOW_SEC]
            if len(window) >= BRUTE_FORCE_MIN_ATTEMPTS:
                service = "SSH" if port == 22 else "RDP"
                out.append(finding(
                    "R2", f"Possible {service} brute-force attempts", "High",
                    src, dst, len(window), window[0]["ts"], window[-1]["ts"],
                    f"{len(window)} {service} connection attempts in "
                    f"{int((window[-1]['ts'] - window[0]['ts']).total_seconds())}s. "
                    "Repeated login attempts suggest password guessing; "
                    "check authentication logs and consider rate limiting / MFA."))
                break
    return out


def detect_cleartext(flows):
    """R3: Telnet / FTP sessions send credentials and data in cleartext."""
    out = []
    for f in flows:
        # Ignore bare SYN probes (e.g. from a port scan): a real session
        # exchanges data, a probe is a single tiny SYN packet.
        if f["tcp_flags"] == "SYN" and f["bytes"] < 1000:
            continue
        if f["dst_port"] in CLEARTEXT_PORTS:
            name = CLEARTEXT_PORTS[f["dst_port"]]
            safer = "SSH" if name == "Telnet" else "SFTP/SCP"
            out.append(finding(
                "R3", f"Cleartext {name} session", "Medium",
                f["src_ip"], f["dst_ip"], 1, f["ts"], f["ts"],
                f"{name} on port {f['dst_port']} ({human_bytes(f['bytes'])}). "
                f"Credentials and data are unencrypted; migrate to {safer}."))
    return out


def detect_suspicious_port(flows):
    """R4: beaconing to an unusual port and/or a huge outbound transfer."""
    out = []
    by_key = defaultdict(list)
    for f in flows:
        if f["dst_port"] in SUSPICIOUS_PORTS:
            by_key[(f["src_ip"], f["dst_ip"], f["dst_port"])].append(f)
    for (src, dst, port), group in by_key.items():
        large = [g for g in group if g["bytes"] >= LARGE_TRANSFER_BYTES]
        small = [g for g in group if g["bytes"] < LARGE_TRANSFER_BYTES]
        if len(small) >= BEACON_MIN_FLOWS:
            gaps = [(small[i + 1]["ts"] - small[i]["ts"]).total_seconds() / 60
                    for i in range(len(small) - 1)]
            regular = gaps and (max(gaps) - min(gaps) <= 2)
            out.append(finding(
                "R4", "Possible C2 beaconing to suspicious port", "High",
                src, dst, len(small), small[0]["ts"], small[-1]["ts"],
                f"{len(small)} small flows to port {port}"
                + (f" at regular ~{gaps[0]:.0f}-minute intervals"
                   if regular else "")
                + ". Small, periodic outbound connections to an unusual "
                  "port are a classic malware command-and-control pattern."))
        for g in large:
            out.append(finding(
                "R4", "Large outbound transfer to suspicious port", "High",
                src, dst, 1, g["ts"], g["ts"],
                f"Single flow of {human_bytes(g['bytes'])} to port {port}. "
                "Verify what was sent; this size plus the unusual port is "
                "consistent with possible data exfiltration."))
    return out


def detect_icmp_burst(flows):
    """R5: rapid ICMP echo burst (host discovery or flooding)."""
    by_pair = defaultdict(list)
    for f in flows:
        if f["protocol"] == "ICMP":
            by_pair[(f["src_ip"], f["dst_ip"])].append(f)
    out = []
    for (src, dst), group in by_pair.items():
        for i, f in enumerate(group):
            window = [g for g in group[i:]
                      if (g["ts"] - f["ts"]).total_seconds()
                      <= ICMP_BURST_WINDOW_SEC]
            if len(window) >= ICMP_BURST_MIN:
                out.append(finding(
                    "R5", "ICMP echo burst", "Low", src, dst,
                    len(window), window[0]["ts"], window[-1]["ts"],
                    f"{len(window)} ICMP echo requests in "
                    f"{int((window[-1]['ts'] - window[0]['ts']).total_seconds())}s. "
                    "Can indicate host discovery (ping sweep) or the start "
                    "of a flood; correlate with the port-scan finding."))
                break
    return out


# ----------------------------------------------------------------------
# Summary + reporting
# ----------------------------------------------------------------------
def summarise(flows):
    protocols = Counter(f["protocol"] for f in flows)
    services = Counter(f["service"] for f in flows)
    dst_ports = Counter(f["dst_port"] for f in flows if f["dst_port"])
    talkers = Counter()
    for f in flows:
        talkers[f["src_ip"]] += f["bytes"]
    return {
        "total_flows": len(flows),
        "total_bytes": sum(f["bytes"] for f in flows),
        "total_packets": sum(f["packets"] for f in flows),
        "window_start": flows[0]["ts"].strftime(TIME_FMT),
        "window_end": flows[-1]["ts"].strftime(TIME_FMT),
        "unique_src_ips": len({f["src_ip"] for f in flows}),
        "unique_dst_ips": len({f["dst_ip"] for f in flows}),
        "protocols": dict(protocols.most_common()),
        "services": dict(services.most_common()),
        "top_dst_ports": {str(k): v for k, v in dst_ports.most_common(10)},
        "top_talkers_by_bytes": {k: v for k, v in talkers.most_common(5)},
    }


def render_text(summary, findings):
    lines = []
    lines.append("=" * 68)
    lines.append("NETWORK TRAFFIC ANALYSIS - SUMMARY")
    lines.append("=" * 68)
    lines.append(f"Capture window : {summary['window_start']}  to  "
                 f"{summary['window_end']}")
    lines.append(f"Total flows    : {summary['total_flows']}")
    lines.append(f"Total traffic  : {human_bytes(summary['total_bytes'])} "
                 f"in {summary['total_packets']:,} packets")
    lines.append(f"Unique sources : {summary['unique_src_ips']}   "
                 f"Unique destinations: {summary['unique_dst_ips']}")
    lines.append("")
    lines.append("Protocols:")
    for name, count in summary["protocols"].items():
        pct = 100 * count / summary["total_flows"]
        lines.append(f"  {name:<6} {count:>5} flows  ({pct:.1f}%)")
    lines.append("")
    lines.append("Top services:")
    for name, count in list(summary["services"].items())[:8]:
        lines.append(f"  {name:<14} {count:>5} flows")
    lines.append("")
    lines.append("Top talkers (by bytes sent):")
    for ip, nbytes in summary["top_talkers_by_bytes"].items():
        lines.append(f"  {ip:<16} {human_bytes(nbytes)}")
    lines.append("")
    lines.append("-" * 68)
    lines.append(f"FINDINGS ({len(findings)})")
    lines.append("-" * 68)
    for i, f in enumerate(findings, 1):
        lines.append(f"[{i}] ({f['severity']}) {f['title']}  [{f['rule']}]")
        lines.append(f"    {f['src_ip']} -> {f['dst_ip']}   "
                     f"events: {f['events']}   "
                     f"{f['first_seen']} .. {f['last_seen']}")
        lines.append(f"    {f['detail']}")
        lines.append("")
    if not findings:
        lines.append("No rule matched. (That is not proof of safety - "
                     "only that these simple rules saw nothing.)")
    return "\n".join(lines)


def make_charts(flows, summary, findings, out_dir: Path):
    """Optional charts; silently skipped if matplotlib is unavailable."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed - skipping charts "
              "(pip install matplotlib to enable).")
        return []

    navy, teal, amber, red, grey = "#1f3a5f", "#2a9d8f", "#e9c46a", "#c0392b", "#95a5a6"
    made = []

    # 1) Protocol distribution (donut)
    labels = list(summary["protocols"])
    values = list(summary["protocols"].values())
    fig, ax = plt.subplots(figsize=(5.2, 4.2))
    ax.pie(values, labels=[f"{l}\n{v}" for l, v in zip(labels, values)],
           colors=[navy, teal, amber, grey][:len(labels)],
           wedgeprops=dict(width=0.45, edgecolor="white"))
    ax.set_title("Flows by protocol")
    fig.tight_layout(); fig.savefig(out_dir / "protocol_distribution.png", dpi=200)
    plt.close(fig); made.append("protocol_distribution.png")

    # 2) Top destination ports (bar)
    ports = list(summary["top_dst_ports"].items())[:8]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.bar([p for p, _ in ports], [c for _, c in ports], color=navy)
    ax.set_xlabel("Destination port"); ax.set_ylabel("Flows")
    ax.set_title("Top destination ports")
    for i, (_, c) in enumerate(ports):
        ax.text(i, c + 2, str(c), ha="center", fontsize=9)
    fig.tight_layout(); fig.savefig(out_dir / "top_destination_ports.png", dpi=200)
    plt.close(fig); made.append("top_destination_ports.png")

    # 3) Traffic volume per 10 minutes (line), findings marked
    buckets = Counter()
    t0 = flows[0]["ts"].replace(minute=0, second=0)
    for f in flows:
        mins = int((f["ts"] - t0).total_seconds() // 600) * 10
        buckets[mins] += f["bytes"]
    xs = sorted(buckets)
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    ax.plot(xs, [buckets[x] / 1024 for x in xs], color=teal, marker="o", ms=3)
    ax.fill_between(xs, [buckets[x] / 1024 for x in xs], color=teal, alpha=0.15)
    ax.set_xlabel("Minutes from start of capture window")
    ax.set_ylabel("Traffic (KB per 10 min)")
    ax.set_title("Traffic volume over time")
    ax.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig(out_dir / "traffic_over_time.png", dpi=200)
    plt.close(fig); made.append("traffic_over_time.png")

    # 4) Findings by severity (bar)
    sev = Counter(f["severity"] for f in findings)
    order = [s for s in ("High", "Medium", "Low", "Info") if sev.get(s)]
    fig, ax = plt.subplots(figsize=(5.2, 4.2))
    ax.bar(order, [sev[s] for s in order],
           color={"High": red, "Medium": amber, "Low": teal, "Info": grey}
           .get(order[0], navy) if len(order) == 1 else
           [{"High": red, "Medium": amber, "Low": teal, "Info": grey}[s]
            for s in order])
    ax.set_ylabel("Findings"); ax.set_title("Findings by severity")
    for i, s in enumerate(order):
        ax.text(i, sev[s] + 0.05, str(sev[s]), ha="center")
    fig.tight_layout(); fig.savefig(out_dir / "findings_by_severity.png", dpi=200)
    plt.close(fig); made.append("findings_by_severity.png")
    return made


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="sample_data/sample_traffic.csv",
                        help="flow-record CSV to analyse")
    parser.add_argument("--output-dir", default="output",
                        help="folder for summary/findings/charts")
    parser.add_argument("--no-charts", action="store_true",
                        help="skip PNG chart generation")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        raise SystemExit(f"Input file not found: {in_path}\n"
                         "Run generate_sample_data.py first, or pass "
                         "--input <your-flow-records.csv>.")
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    flows = load_flows(in_path)
    summary = summarise(flows)
    findings = (detect_port_scans(flows) + detect_brute_force(flows)
                + detect_cleartext(flows) + detect_suspicious_port(flows)
                + detect_icmp_burst(flows))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 f["first_seen"]))
    summary["findings_by_severity"] = dict(
        Counter(f["severity"] for f in findings))

    text = render_text(summary, findings)
    print(text)
    (out_dir / "analysis.txt").write_text(text + "\n", encoding="utf-8")
    (out_dir / "summary.json").write_text(
        json.dumps({"summary": summary, "findings": findings}, indent=2),
        encoding="utf-8")
    with (out_dir / "findings.csv").open("w", newline="",
                                         encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=[
            "rule", "title", "severity", "src_ip", "dst_ip", "events",
            "first_seen", "last_seen", "detail"])
        writer.writeheader()
        writer.writerows(findings)

    charts = [] if args.no_charts else make_charts(
        flows, summary, findings, out_dir)
    print(f"\nWrote: {out_dir}/analysis.txt, summary.json, findings.csv"
          + (f", {', '.join(charts)}" if charts else ""))


if __name__ == "__main__":
    main()
