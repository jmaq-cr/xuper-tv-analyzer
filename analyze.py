"""
Unified CLI Entrypoint for the Xuper TV Binary, BlueStacks & Remote LAN Smart TV Security Analyzer.

Usage examples:
  python analyze.py all --duration 20
  python analyze.py static --apk "binaries/app.apk"
  python analyze.py network --duration 30
  python analyze.py network --tv-ip 192.168.50.130 --duration 20
  python analyze.py all --tv-ip 192.168.50.130 --pull-apk --duration 20
  python analyze.py report
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any, Dict, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.static_analyzer import run_static_analysis
from src.network_analyzer import (
    connect_remote_tv_adb,
    find_adb,
    pair_remote_tv_adb,
    pull_apk_from_device,
    run_network_analysis,
    validate_local_tv_ip,
)
from src.report_generator import generate_markdown_report


DEFAULT_OUTPUT_DIR = "output"

console = Console()


def resolve_apk_path(explicit_apk: Optional[str]) -> pathlib.Path:
    """Resolves an explicit --apk path or auto-discovers the first .apk inside binaries/."""
    if explicit_apk:
        p = pathlib.Path(explicit_apk)
        if not p.is_file():
            raise FileNotFoundError(f"APK file not found at specified path: {p.resolve()}")
        return p

    for folder_name in ("binaries", "Binaries", "."):
        folder = pathlib.Path(folder_name)
        if folder.is_dir():
            apks = sorted(folder.glob("*.apk"))
            if apks:
                return apks[0]

    raise FileNotFoundError(
        "No APK file found. Place an .apk inside the 'binaries/' folder, pass --apk <path>, or use --tv-ip <IP> --pull-apk."
    )


def print_static_summary(data: Dict[str, Any]) -> None:
    meta = data["file_metadata"]
    manifest = data["manifest"]
    dex0 = (data.get("dex_files") or [{}])[0]

    console.print(
        Panel.fit(
            f"[bold cyan]APK:[/bold cyan] {meta['file_name']} ({meta['size_mb']} MB)\n"
            f"[bold cyan]SHA-256:[/bold cyan] {meta['sha256']}\n"
            f"[bold cyan]Package:[/bold cyan] {manifest.get('package')} v{manifest.get('version_name')} "
            f"(minSdk={manifest.get('min_sdk')}, targetSdk={manifest.get('target_sdk')})\n"
            f"[bold cyan]Packer:[/bold cyan] {', '.join(p['name'] for p in data.get('packers_detected', [])) or 'None'}\n"
            f"[bold cyan]DEX Hidden/Encrypted Payload:[/bold cyan] "
            f"{round(dex0.get('encrypted_payload_bytes_estimate', 0)/(1024*1024), 2)} MB / "
            f"{round(dex0.get('size_bytes', 0)/(1024*1024), 2)} MB "
            f"({round(dex0.get('encrypted_payload_ratio', 0)*100, 1)}% hidden, "
            f"{dex0.get('hidden_secneo_classes_recovered', 0):,} hidden classes recovered)",
            title="Static Binary Analysis Summary",
            border_style="cyan",
        )
    )

    tbl = Table(title="Detected Security & Privacy Vulnerabilities", show_lines=True)
    tbl.add_column("ID", style="bold")
    tbl.add_column("Severity")
    tbl.add_column("CVSS", justify="right")
    tbl.add_column("Title")
    for v in data.get("vulnerabilities", []):
        sev = v["severity"]
        color = "bold red" if sev == "CRITICAL" else ("red" if sev == "HIGH" else "yellow")
        tbl.add_row(v["id"], f"[{color}]{sev}[/{color}]", str(v["cvss_estimate"]), v["title"])
    console.print(tbl)


def print_network_summary(data: Dict[str, Any]) -> None:
    guest = data.get("guest_telemetry") or {}
    guest_socks = guest.get("guest_uid_sockets") or []
    host_flows = data.get("host_bluestacks_flows") or []
    root_info = guest.get("runtime_root_inspection") or {}
    ustats = guest.get("uid_cumulative_traffic") or {}

    traffic_line = ""
    if ustats.get("rx_bytes") or ustats.get("tx_bytes"):
        rx_mb = round(ustats["rx_bytes"] / (1024 * 1024), 2)
        tx_mb = round(ustats["tx_bytes"] / (1024 * 1024), 2)
        ratio = round((ustats["tx_bytes"] / max(1, ustats["rx_bytes"])) * 100, 1)
        traffic_line = f"\n[bold green]App UID Kernel NetStats:[/bold green] RX={rx_mb} MB | TX={tx_mb} MB ({ratio}% upload ratio)"

    live_tp = guest.get("live_interface_throughput") or {}
    if live_tp:
        tp_parts = [
            f"{ifn}: RX={v['rx_kbps']} kbps, TX={v['tx_kbps']} kbps ({v['tx_to_rx_ratio_pct']}% TX/RX)"
            for ifn, v in live_tp.items()
        ]
        traffic_line += f"\n[bold green]Live Window Throughput:[/bold green] {' | '.join(tp_parts)}"

    if data.get("target_mode") == "remote_lan_tv":
        lan = data.get("remote_tv_lan_probe") or {}
        dev = guest.get("device_profile") or {}
        dev_line = (
            f"\n[bold green]TV Model / OS:[/bold green] {dev.get('manufacturer', '')} {dev.get('model', '')} "
            f"(Android {dev.get('android_version')}, Tags={dev.get('build_tags')})"
            if dev.get("model")
            else ""
        )
        apk_line = (
            f"\n[bold green]On-TV APK SHA-256:[/bold green] {guest.get('installed_apk_sha256')} (v{guest.get('installed_version')})"
            if guest.get("installed_apk_sha256")
            else ""
        )
        mcast = lan.get("passive_multicast") or {}
        console.print(
            Panel.fit(
                f"[bold green]Remote TV Target:[/bold green] {lan.get('tv_ip')}:{lan.get('adb_port_checked')} "
                f"(Ping={lan.get('ping_reachable')}, MAC={lan.get('arp_mac_address') or 'N/A'}, ADB Port Open={lan.get('adb_tcp_port_open')})\n"
                f"[bold green]Wireless ADB Status:[/bold green] {data.get('adb_status')} — {data.get('adb_status_detail', '')}"
                f"{dev_line}{apk_line}\n"
                f"[bold green]App Processes:[/bold green] "
                f"{', '.join(p['name'] for p in guest.get('running_processes', [])) or 'N/A'} (UID={guest.get('app_uid', 'N/A')})\n"
                f"[bold green]TV App Sockets:[/bold green] {len(guest_socks)} | "
                f"[bold green]Live UPnP/SSDP Packets:[/bold green] {len(mcast.get('ssdp_upnp_packets_from_tv', []))} | "
                f"[bold green]mDNS Announcements:[/bold green] {len(mcast.get('mdns_announcements_from_tv', []))}"
                f"{traffic_line}",
                title="Live Remote LAN TV Network & Runtime Telemetry",
                border_style="green",
            )
        )
        return

    console.print(
        Panel.fit(
            f"[bold green]BlueStacks Host PIDs:[/bold green] {data['bluestacks_discovery']['player_pids']}\n"
            f"[bold green]ADB Connected:[/bold green] {data['adb_connected']} "
            f"({guest.get('adb_serial', 'N/A')}, UID={guest.get('app_uid', 'N/A')})\n"
            f"[bold green]App Processes:[/bold green] "
            f"{', '.join(p['name'] for p in guest.get('running_processes', [])) or 'N/A'}\n"
            f"[bold green]Guest App Sockets:[/bold green] {len(guest_socks)} | "
            f"[bold green]Host VM Flows:[/bold green] {len(host_flows)} | "
            f"[bold green]Runtime Decrypted URLs:[/bold green] {len(root_info.get('extracted_urls', []))}"
            f"{traffic_line}",
            title="Live BlueStacks 5 Network & Runtime Telemetry",
            border_style="green",
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Xuper TV Binary, BlueStacks & Remote LAN TV Security Analyzer")
    parser.add_argument(
        "mode",
        choices=["all", "static", "network", "report"],
        default="all",
        nargs="?",
        help="Analysis stage to execute (default: all)",
    )
    parser.add_argument(
        "--apk",
        default=None,
        help="Path to target APK file (auto-detects first *.apk in binaries/ if omitted)",
    )
    parser.add_argument(
        "--package",
        default=None,
        help="Android package name to monitor (defaults to APK manifest package or com.android.mgstv)",
    )
    parser.add_argument(
        "--tv-ip",
        default=None,
        help="Local LAN IP address of an Android TV / Smart TV Box to audit via Wireless ADB & passive LAN multicast (e.g., 192.168.50.130)",
    )
    parser.add_argument(
        "--adb-port",
        type=int,
        default=5555,
        help="Wireless ADB TCP port on the target TV (default: 5555; pass dynamic port if using Android 11+ Wireless Debugging)",
    )
    parser.add_argument(
        "--pair-port",
        type=int,
        default=None,
        help="Optional Android 11+ Wireless Debugging pairing port shown under 'Pair device with pairing code'",
    )
    parser.add_argument(
        "--pair-code",
        default=None,
        help="Optional 6-digit pairing code for Android 11+ Wireless Debugging (used with --pair-port)",
    )
    parser.add_argument(
        "--pull-apk",
        action="store_true",
        help="Pull the installed APK directly from the ADB-connected TV/emulator into binaries/ before static analysis",
    )
    parser.add_argument("--duration", type=int, default=16, help="Live network capture duration in seconds (default: 16)")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR, help="Output directory for JSON and Markdown reports")
    args = parser.parse_args()

    out_dir = pathlib.Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    static_json_path = out_dir / "static_analysis.json"
    network_json_path = out_dir / "network_analysis.json"
    report_md_path = out_dir / "SECURITY_REPORT.md"

    static_data: Dict[str, Any] = {}
    network_data: Dict[str, Any] = {}

    if args.pair_port and args.pair_code:
        if not args.tv_ip:
            console.print("[bold red][!] --pair-port/--pair-code require --tv-ip <TV_IP>.[/bold red]")
            return 1
        adb_bin = find_adb()
        if not adb_bin:
            console.print("[bold red][!] Cannot pair: no ADB binary found.[/bold red]")
            return 1
        try:
            ok, pair_msg = pair_remote_tv_adb(adb_bin, args.tv_ip, args.pair_port, args.pair_code)
        except ValueError as exc:
            console.print(f"[bold red][!] {exc}[/bold red]")
            return 1
        if ok:
            console.print(f"[bold green][+] Wireless Debugging paired: {pair_msg}[/bold green]")
        else:
            console.print(f"[bold red][!] Wireless Debugging pairing failed: {pair_msg}[/bold red]")
            return 1

    pulled_apk_path: Optional[pathlib.Path] = None
    if args.pull_apk:
        adb_bin = find_adb()
        if not adb_bin:
            console.print("[bold red][!] Cannot --pull-apk: no ADB binary found.[/bold red]")
            return 1
        pull_pkg = args.package or "com.android.mgstv"
        if args.tv_ip:
            try:
                valid_ip = validate_local_tv_ip(args.tv_ip)
            except ValueError as exc:
                console.print(f"[bold red][!] {exc}[/bold red]")
                return 1
            serial, status, msg = connect_remote_tv_adb(adb_bin, valid_ip, args.adb_port)
            if not serial:
                console.print(f"[bold red][!] Cannot --pull-apk ({status}): {msg}[/bold red]")
                return 1
            pulled_apk_path = pull_apk_from_device(adb_bin, serial, pull_pkg)
        if pulled_apk_path:
            console.print(f"[bold cyan][+] Pulled installed APK from device -> {pulled_apk_path}[/bold cyan]")

    if args.mode in ("all", "static"):
        try:
            apk_path = pulled_apk_path or resolve_apk_path(args.apk)
        except FileNotFoundError as exc:
            console.print(f"[bold red][!] {exc}[/bold red]")
            return 1
        console.print(f"[bold cyan][*] Running deep static analysis on APK: {apk_path}[/bold cyan]")
        static_data = run_static_analysis(str(apk_path))
        static_json_path.write_text(json.dumps(static_data, indent=2, ensure_ascii=False), encoding="utf-8")
        print_static_summary(static_data)
        console.print(f"[dim]Saved static telemetry -> {static_json_path}[/dim]\n")

    if args.mode in ("all", "network"):
        target_pkg = args.package or static_data.get("manifest", {}).get("package") or "com.android.mgstv"
        target_label = f"remote LAN TV {args.tv_ip}:{args.adb_port}" if args.tv_ip else "local BlueStacks 5"
        console.print(
            f"[bold green][*] Capturing live network & ADB telemetry for '{target_pkg}' on {target_label} ({args.duration}s)...[/bold green]"
        )
        try:
            network_data = run_network_analysis(
                package_name=target_pkg,
                duration_sec=args.duration,
                tv_ip=args.tv_ip,
                adb_port=args.adb_port,
            )
        except ValueError as exc:
            console.print(f"[bold red][!] {exc}[/bold red]")
            return 1
        network_json_path.write_text(json.dumps(network_data, indent=2, ensure_ascii=False), encoding="utf-8")
        print_network_summary(network_data)
        console.print(f"[dim]Saved network telemetry -> {network_json_path}[/dim]\n")

    if args.mode in ("all", "report"):
        if not static_data and static_json_path.is_file():
            static_data = json.loads(static_json_path.read_text(encoding="utf-8"))
        if not network_data and network_json_path.is_file():
            network_data = json.loads(network_json_path.read_text(encoding="utf-8"))
        if not static_data:
            console.print("[bold red][!] static_analysis.json missing; run 'static' or 'all' first.[/bold red]")
            return 1
        md = generate_markdown_report(static_data, network_data)
        report_md_path.write_text(md, encoding="utf-8")
        console.print(f"[bold magenta][+] Generated comprehensive security report -> {report_md_path}[/bold magenta]")

    return 0


if __name__ == "__main__":
    sys.exit(main())
