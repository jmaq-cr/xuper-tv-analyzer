"""
Live BlueStacks 5 Network Traffic, ADB Socket (/proc/net), & Runtime Telemetry Analyzer.

Combines three complementary telemetry layers:
1. Android In-Guest UID Socket Attribution (via BlueStacks HD-Adb.exe):
   Maps exact TCP/UDP/TCP6/UDP6 sockets in /proc/net/* to com.android.mgstv's Linux UID,
   identifying listening local/LAN servers (0.0.0.0 vs 127.0.0.1) and remote peer connections
   purely attributable to Xuper TV (:gomediad, :channel, main process).
2. Android Runtime Process, Logcat & Decrypted Config Inspection:
   Enumerates active processes, granted permissions, logcat network/DNS/Ranger indicators,
   and (when BlueStacks su binary /system/xbin/bstk/su is accessible) inspects runtime
   shared_prefs/files/memory-mapped DEX/configs to recover packer-hidden C2 & data-collection domains.
3. Windows Host Hypervisor Socket Capture (psutil on HD-Player.exe):
   Continuously polls TCP/UDP flows on the BlueStacks VM host process over a configurable time window
   to catch transient HTTP, TLS, DoH, STUN, UPnP/SSDP (239.255.255.250:1900), and P2P UDP bursts,
   enriching public IPs with reverse DNS and protocol heuristics.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re
import select
import shutil
import socket
import struct
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil


DEFAULT_ADB_CANDIDATES = [
    r"C:\Program Files\BlueStacks_nxt\HD-Adb.exe",
    r"C:\Program Files (x86)\BlueStacks_nxt\HD-Adb.exe",
]

BLUESTACKS_CONF_PATHS = [
    r"C:\ProgramData\BlueStacks_nxt\bluestacks.conf",
]

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

KNOWN_DOH_IPS = {
    "1.1.1.1": "Cloudflare DoH/DNS",
    "1.0.0.1": "Cloudflare DoH/DNS",
    "8.8.8.8": "Google DoH/DNS",
    "8.8.4.4": "Google DoH/DNS",
    "9.9.9.9": "Quad9 DoH/DNS",
    "9.9.9.10": "Quad9 DoH/DNS (dns10.quad9.net)",
    "149.112.112.10": "Quad9 DoH/DNS (dns10.quad9.net)",
    "223.5.5.5": "Alibaba AliDNS / DoH (dns.alidns.com)",
    "223.6.6.6": "Alibaba AliDNS / DoH (dns.alidns.com)",
}


def find_adb() -> Optional[str]:
    env_adb = os.environ.get("ADB_PATH")
    if env_adb and os.path.isfile(env_adb):
        return env_adb
    which_adb = shutil.which("adb")
    if which_adb:
        return which_adb
    for candidate in DEFAULT_ADB_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
    ]
    for root in sdk_roots:
        if root:
            for exe_name in ("adb.exe", "adb"):
                candidate = os.path.join(root, "platform-tools", exe_name)
                if os.path.isfile(candidate):
                    return candidate
    return None


def discover_bluestacks_processes_and_ports() -> Dict[str, Any]:
    """Finds running BlueStacks processes (HD-Player.exe) and candidate ADB ports."""
    bs_procs: List[Dict[str, Any]] = []
    listen_localhost_ports: List[int] = []

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            pname = (proc.info.get("name") or "").lower()
            if any(k in pname for k in ("hd-player", "bluestacks", "bstksvc")):
                bs_procs.append({
                    "pid": proc.info["pid"],
                    "name": proc.info["name"],
                    "cmdline": proc.info.get("cmdline") or [],
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    player_pids = {p["pid"] for p in bs_procs if "hd-player" in p["name"].lower()}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.pid in player_pids and conn.status == psutil.CONN_LISTEN and conn.laddr:
                if conn.laddr.ip in ("127.0.0.1", "0.0.0.0", "::1"):
                    listen_localhost_ports.append(conn.laddr.port)
    except (psutil.AccessDenied, RuntimeError, OSError):
        pass

    conf_info: Dict[str, Any] = {"readable": False, "adb_enabled": None, "configured_adb_ports": []}
    for conf_path in BLUESTACKS_CONF_PATHS:
        p = pathlib.Path(conf_path)
        try:
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="replace")
                conf_info["readable"] = True
                conf_info["path"] = conf_path
                m_en = re.search(r'bst\.enable_adb_access="([^"]+)"', txt)
                if m_en:
                    conf_info["adb_enabled"] = m_en.group(1) == "1"
                for m_port in re.finditer(r'bst\.instance\.([^.]+)\.status\.adb_port="(\d+)"', txt):
                    port_val = int(m_port.group(2))
                    if port_val > 0:
                        conf_info["configured_adb_ports"].append({
                            "instance": m_port.group(1),
                            "port": port_val,
                        })
        except OSError as exc:
            conf_info["error"] = str(exc)

    candidate_ports: List[int] = []
    for entry in conf_info.get("configured_adb_ports", []):
        if entry["port"] not in candidate_ports:
            candidate_ports.append(entry["port"])
    for p in sorted(set(listen_localhost_ports)):
        if p >= 5000 and p not in candidate_ports:
            candidate_ports.append(p)
    for fallback in (5555, 5556, 5565, 5575):
        if fallback not in candidate_ports:
            candidate_ports.append(fallback)

    return {
        "processes": bs_procs,
        "player_pids": sorted(player_pids),
        "player_listening_ports": sorted(set(listen_localhost_ports)),
        "bluestacks_conf": conf_info,
        "candidate_adb_ports": candidate_ports,
    }


def run_adb_cmd(adb_bin: str, args: List[str], timeout: int = 12) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            [adb_bin, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TimeoutExpired"
    except OSError as exc:
        return -1, "", str(exc)


def connect_adb_device(adb_bin: str, candidate_ports: List[int]) -> Optional[str]:
    """Attempts to find an already-attached ADB serial or connect to BlueStacks localhost ADB port."""
    rc, out, _ = run_adb_cmd(adb_bin, ["devices"])
    if rc == 0:
        for line in out.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                return parts[0]

    for port in candidate_ports[:10]:
        target = f"127.0.0.1:{port}"
        rc, out, _ = run_adb_cmd(adb_bin, ["connect", target], timeout=5)
        if "connected to" in out.lower():
            rc2, out2, _ = run_adb_cmd(adb_bin, ["devices"])
            for line in out2.splitlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == target and parts[1] == "device":
                    return target
    return None


def validate_local_tv_ip(tv_ip: str) -> str:
    """Ensures --tv-ip is strictly a private RFC1918 / link-local / ULA LAN address."""
    cleaned = tv_ip.strip()
    ip_obj = ipaddress.ip_address(cleaned)
    if not (ip_obj.is_private or ip_obj.is_link_local):
        raise ValueError(
            f"Refusing non-private IP '{cleaned}': --tv-ip only supports devices on your private local network."
        )
    return str(ip_obj)


def passive_lan_multicast_listen(tv_ip: str, listen_sec: int = 5) -> Dict[str, Any]:
    """
    Passively listens on standard LAN multicast groups (SSDP/UPnP 239.255.255.250:1900
    and mDNS 224.0.0.251:5353) without transmitting packets, recording any UPnP port-forward
    discovery or mDNS/Wireless-ADB announcements originating from `tv_ip`.
    """
    ssdp_events: List[str] = []
    mdns_hints: List[str] = []
    discovered_adb_ports: List[int] = []
    sockets_to_close: List[socket.socket] = []

    for mcast_grp, mcast_port in (("239.255.255.250", 1900), ("224.0.0.251", 5353)):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", mcast_port))
            mreq = struct.pack("4s4s", socket.inet_aton(mcast_grp), socket.inet_aton("0.0.0.0"))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            s.setblocking(False)
            sockets_to_close.append(s)
        except OSError:
            continue

    deadline = time.time() + max(2, listen_sec)
    while time.time() < deadline and sockets_to_close:
        readable, _, _ = select.select(sockets_to_close, [], [], 0.5)
        for rs in readable:
            try:
                data, (src_ip, src_port) = rs.recvfrom(4096)
            except OSError:
                continue
            if src_ip != tv_ip:
                continue
            local_p = rs.getsockname()[1]
            if local_p == 1900:
                snippet = data.decode("utf-8", "replace").strip().replace("\r\n", " | ")[:240]
                if snippet not in ssdp_events:
                    ssdp_events.append(snippet)
            elif local_p == 5353:
                ascii_tokens = [x.decode("ascii", "replace") for x in re.findall(rb"[\x20-\x7e]{4,}", data)]
                joined = " ".join(ascii_tokens)[:240]
                if joined and joined not in mdns_hints:
                    mdns_hints.append(joined)
                # If _adb-tls-connect or _adb._tcp SRV record present, extract port candidates
                if b"_adb" in data:
                    for idx in range(len(data) - 2):
                        cand = struct.unpack_from(">H", data, idx)[0]
                        if 30000 <= cand <= 49151 and cand not in discovered_adb_ports:
                            discovered_adb_ports.append(cand)

    for s in sockets_to_close:
        try:
            s.close()
        except OSError:
            pass

    return {
        "ssdp_upnp_packets_from_tv": ssdp_events[:20],
        "mdns_announcements_from_tv": mdns_hints[:20],
        "mdns_candidate_adb_ports": discovered_adb_ports[:5],
    }


def probe_remote_tv_lan(tv_ip: str, adb_port: int, multicast_sec: int = 4) -> Dict[str, Any]:
    """Checks ICMP/ARP reachability, ADB TCP port state, and passive multicast traffic for a LAN TV."""
    ping_reachable = False
    try:
        proc = subprocess.run(
            ["ping", "-n" if os.name == "nt" else "-c", "1", "-w", "1200", tv_ip],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=4,
        )
        ping_reachable = proc.returncode == 0 and ("ttl=" in proc.stdout.lower())
    except Exception:
        pass

    arp_mac: Optional[str] = None
    try:
        arp_proc = subprocess.run(
            ["arp", "-a", tv_ip],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=4,
        )
        m_mac = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", arp_proc.stdout)
        if m_mac:
            arp_mac = m_mac.group(0).lower().replace("-", ":")
    except Exception:
        pass

    adb_tcp_open = False
    try:
        with socket.create_connection((tv_ip, adb_port), timeout=2.0):
            adb_tcp_open = True
    except OSError:
        adb_tcp_open = False

    mcast = passive_lan_multicast_listen(tv_ip, listen_sec=multicast_sec)

    return {
        "tv_ip": tv_ip,
        "adb_port_checked": adb_port,
        "ping_reachable": ping_reachable,
        "arp_mac_address": arp_mac,
        "adb_tcp_port_open": adb_tcp_open,
        "passive_multicast": mcast,
    }


def pair_remote_tv_adb(
    adb_bin: str,
    tv_ip: str,
    pair_port: int,
    pair_code: str,
) -> Tuple[bool, str]:
    """Pairs with an Android 11+ Google TV / Android TV Wireless Debugging pairing port & 6-digit code."""
    valid_ip = validate_local_tv_ip(tv_ip)
    target = f"{valid_ip}:{pair_port}"
    rc, out, err = run_adb_cmd(adb_bin, ["pair", target, pair_code.strip()], timeout=15)
    combined = f"{out} {err}".strip()
    ok = rc == 0 and ("successfully paired" in combined.lower())
    return ok, combined


def connect_remote_tv_adb(
    adb_bin: str,
    tv_ip: str,
    adb_port: int = 5555,
    wait_for_auth_sec: int = 14,
) -> Tuple[Optional[str], str, str]:
    """
    Connects to an Android TV / TV Box over official Wireless ADB (`tv_ip:adb_port`).
    Returns (serial_if_authorized, status_code, detail_message).
    """
    target = f"{tv_ip}:{adb_port}"
    _, out_conn, err_conn = run_adb_cmd(adb_bin, ["connect", target], timeout=10)
    combined = f"{out_conn} {err_conn}".strip()
    connected_msg = "connected to" in combined.lower() or "already connected" in combined.lower()

    deadline = time.time() + max(2, wait_for_auth_sec)
    saw_unauthorized = False
    saw_offline = False
    while time.time() < deadline:
        rc, dev_out, _ = run_adb_cmd(adb_bin, ["devices"], timeout=5)
        if rc == 0:
            for line in dev_out.splitlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == target:
                    if parts[1] == "device":
                        return target, "authorized", f"Connected and authorized on {target}"
                    if parts[1] == "unauthorized":
                        saw_unauthorized = True
                        break
                    if parts[1] == "offline":
                        saw_offline = True
                        break
        if not (saw_unauthorized or saw_offline or connected_msg):
            break
        time.sleep(2)

    if saw_unauthorized:
        return (
            None,
            "unauthorized",
            f"ADB connected to {target}, but waiting for on-screen TV authorization ('Allow USB/Network debugging?'). "
            "Accept the prompt on your TV remote and re-run.",
        )

    if saw_offline:
        return (
            None,
            "offline",
            f"ADB connected to {target}, but device remained offline. Toggle Network/USB Debugging off and back on.",
        )

    return (
        None,
        "unreachable_or_disabled",
        f"Could not establish Wireless ADB to {target} ({combined or 'connection refused/timed out'}). "
        "Enable Developer Options -> USB/Network Debugging (or Wireless Debugging -> use --adb-port <PORT>) on the TV.",
    )


def pull_apk_from_device(
    adb_bin: str,
    serial: str,
    package_name: str,
    dest_dir: str = "binaries",
) -> Optional[pathlib.Path]:
    """Pulls the installed base.apk for `package_name` from an ADB-connected TV/emulator into `binaries/`."""
    rc, out, _ = run_adb_cmd(adb_bin, ["-s", serial, "shell", f"pm path {package_name}"], timeout=10)
    if rc != 0 or "package:" not in out:
        return None
    remote_apk = None
    for ln in out.splitlines():
        ln = ln.strip()
        if ln.startswith("package:"):
            cand = ln.split("package:", 1)[1].strip()
            remote_apk = cand
            if cand.endswith("base.apk"):
                break
    if not remote_apk:
        return None

    dest_folder = pathlib.Path(dest_dir)
    dest_folder.mkdir(parents=True, exist_ok=True)
    safe_serial = re.sub(r"[^A-Za-z0-9._-]", "_", serial)
    local_target = dest_folder / f"pulled_{package_name}_{safe_serial}.apk"
    rc_pull, _, _ = run_adb_cmd(adb_bin, ["-s", serial, "pull", remote_apk, str(local_target)], timeout=60)
    if rc_pull == 0 and local_target.is_file():
        return local_target
    return None


def decode_proc_net_addr(hex_ip_port: str, is_ipv6: bool = False) -> Tuple[str, int]:
    """Decodes /proc/net/{tcp,udp,tcp6,udp6} little-endian hex IP:PORT entries."""
    ip_hex, port_hex = hex_ip_port.split(":")
    port = int(port_hex, 16)
    if not is_ipv6:
        raw = bytes.fromhex(ip_hex)
        # Android ARM/x86 little-endian 32-bit word
        ip_str = socket.inet_ntoa(raw[::-1])
        return ip_str, port
    else:
        raw = bytes.fromhex(ip_hex)
        # 4 little-endian 32-bit words
        reordered = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        ip6 = ipaddress.IPv6Address(reordered)
        if ip6.ipv4_mapped:
            return str(ip6.ipv4_mapped), port
        return str(ip6), port


def parse_proc_net_table(content: str, proto: str, target_uid: Optional[int]) -> List[Dict[str, Any]]:
    """Parses /proc/net/{tcp,tcp6,udp,udp6} rows and filters or tags by target Android UID."""
    is_v6 = proto.endswith("6")
    sockets: List[Dict[str, Any]] = []
    lines = content.strip().splitlines()
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 10:
            continue
        try:
            local_ip, local_port = decode_proc_net_addr(cols[1], is_v6)
            remote_ip, remote_port = decode_proc_net_addr(cols[2], is_v6)
            state_code = cols[3].upper()
            state = TCP_STATES.get(state_code, state_code) if proto.startswith("tcp") else (
                "UNCONNECTED/LISTEN" if remote_port == 0 else "ACTIVE_FLOW"
            )
            uid = int(cols[7])
            inode = cols[9]
        except Exception:
            continue

        if target_uid is not None and uid != target_uid:
            continue

        sockets.append({
            "protocol": proto.upper(),
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": state,
            "uid": uid,
            "inode": inode,
        })
    return sockets


def classify_endpoint(ip_str: str, port: int, proto: str) -> Dict[str, Any]:
    """Classifies an IP/port endpoint into security-relevant categories."""
    tags: List[str] = []
    risk = "INFO"

    try:
        ip_obj = ipaddress.ip_address(ip_str)
        is_private = ip_obj.is_private
        is_multicast = ip_obj.is_multicast
        is_loopback = ip_obj.is_loopback
    except ValueError:
        is_private = is_multicast = is_loopback = False

    if ip_str in KNOWN_DOH_IPS:
        tags.append(f"DoH/Custom DNS ({KNOWN_DOH_IPS[ip_str]})")
        risk = "MEDIUM"
    if ip_str == "239.255.255.250" or port == 1900:
        tags.append("SSDP / UPnP Router Discovery (239.255.255.250:1900)")
        risk = "HIGH"
    if port in (3478, 3479, 5349, 19302):
        tags.append("STUN / TURN NAT Traversal")
        risk = "MEDIUM"
    if port == 80 or port == 8080:
        tags.append("Cleartext HTTP")
        risk = max_risk(risk, "MEDIUM")
    elif port == 443:
        tags.append("HTTPS / TLS (or DoH / HTTP2)")
    elif port == 53 or port == 853:
        tags.append("DNS / DoT")
    elif proto.startswith("UDP") and not is_loopback and not is_multicast and port > 1024:
        tags.append("High-Port UDP (Candidate P2P/CDP/QUIC Peer Flow)")
        risk = max_risk(risk, "MEDIUM")
    elif proto.startswith("TCP") and not is_loopback and port not in (80, 443, 8080, 5228):
        tags.append(f"Non-Standard TCP Port ({port}) (Candidate ACCS/P2P/Tracker/Stream)")
        risk = max_risk(risk, "MEDIUM")

    if is_private and not is_loopback and ip_str not in ("0.0.0.0", "10.0.2.2", "10.0.2.3", "10.0.2.15"):
        tags.append("Local LAN Peer/Gateway Interaction")
        risk = max_risk(risk, "HIGH")

    return {
        "tags": tags or ["General Remote Endpoint"],
        "risk": risk,
        "is_private": is_private,
        "is_loopback": is_loopback,
        "is_multicast": is_multicast,
    }


def max_risk(a: str, b: str) -> str:
    order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    return a if order.get(a, 0) >= order.get(b, 0) else b


def reverse_dns_lookup(ip_str: str) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
            return None
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return None


def batch_reverse_dns(ips: Set[str], max_ips: int = 40, timeout_sec: float = 3.0) -> Dict[str, Optional[str]]:
    target_list = list(ips)[:max_ips]
    if not target_list:
        return {}
    results: Dict[str, Optional[str]] = {}
    with ThreadPoolExecutor(max_workers=min(16, len(target_list))) as pool:
        fut_map = {pool.submit(reverse_dns_lookup, ip): ip for ip in target_list}
        for fut, ip in fut_map.items():
            try:
                results[ip] = fut.result(timeout=timeout_sec)
            except Exception:
                results[ip] = None
    return results


def collect_guest_adb_telemetry(
    adb_bin: str,
    serial: str,
    package_name: str = "com.android.mgstv",
    duration_sec: int = 15,
) -> Dict[str, Any]:
    """Collects deep runtime process, UID socket, logcat, and config telemetry inside BlueStacks via ADB."""
    def shell(cmd: str, timeout: int = 12) -> str:
        _, out, _ = run_adb_cmd(adb_bin, ["-s", serial, "shell", cmd], timeout=timeout)
        return out

    # 0. Device & Firmware Security Profile (crucial for auditing Android TVs & TV Boxes)
    device_profile = {
        "manufacturer": shell("getprop ro.product.manufacturer").strip(),
        "model": shell("getprop ro.product.model").strip(),
        "device": shell("getprop ro.product.device").strip(),
        "android_version": shell("getprop ro.build.version.release").strip(),
        "sdk_int": shell("getprop ro.build.version.sdk").strip(),
        "security_patch": shell("getprop ro.build.version.security_patch").strip(),
        "build_tags": shell("getprop ro.build.tags").strip(),
        "selinux_mode": shell("getenforce").strip(),
    }

    # 1. Package UID, Installed APK Hash & Granted Permissions / AppOps
    dumpsys_pkg = shell(f"dumpsys package {package_name}")
    uid: Optional[int] = None
    m_uid = re.search(r"userId=(\d+)", dumpsys_pkg)
    if m_uid:
        uid = int(m_uid.group(1))

    m_vname = re.search(r"versionName=([^\s]+)", dumpsys_pkg)
    installed_version = m_vname.group(1) if m_vname else None

    pm_path_out = shell(f"pm path {package_name}")
    installed_apk_path: Optional[str] = None
    installed_apk_sha256: Optional[str] = None
    for ln in pm_path_out.splitlines():
        if ln.strip().startswith("package:"):
            installed_apk_path = ln.strip().split("package:", 1)[1].strip()
            if installed_apk_path.endswith("base.apk"):
                break
    if installed_apk_path:
        sha_out = shell(f"sha256sum '{installed_apk_path}' 2>/dev/null", timeout=15).strip()
        if sha_out and re.match(r"^[0-9a-fA-F]{64}\b", sha_out):
            installed_apk_sha256 = sha_out.split()[0].lower()

    appops_out = shell(f"cmd appops get {package_name} 2>/dev/null")
    appops_flags = [
        ln.strip()
        for ln in appops_out.splitlines()
        if any(k in ln for k in ("REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "GET_USAGE_STATS"))
    ]

    granted_perms = sorted(set(re.findall(r"([a-zA-Z0-9._]+):\s+granted=true", dumpsys_pkg)))

    # Helper to sample live interface rx/tx byte counters (wlan0 / eth0) for real-time upload/download throughput
    def read_iface_bytes() -> Dict[str, Dict[str, int]]:
        stats: Dict[str, Dict[str, int]] = {}
        raw_if = shell(
            "for f in /sys/class/net/wlan0 /sys/class/net/eth0; do "
            "if [ -d $f ]; then echo $(basename $f) $(cat $f/statistics/rx_bytes 2>/dev/null) $(cat $f/statistics/tx_bytes 2>/dev/null); fi; done"
        )
        for ln in raw_if.splitlines():
            parts = ln.split()
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                stats[parts[0]] = {"rx_bytes": int(parts[1]), "tx_bytes": int(parts[2])}
        return stats

    iface_t0 = read_iface_bytes()
    t0_ts = time.time()

    # 2. Running Processes of com.android.mgstv (ps -A + Android 10+ hidepid=2 fallback via dumpsys activity)
    ps_out = shell("ps -A || ps")
    app_processes: List[Dict[str, Any]] = []
    seen_pids: Set[str] = set()
    for line in ps_out.splitlines():
        if package_name in line or "gomediad" in line:
            cols = line.split()
            if len(cols) >= 9 and cols[1].isdigit():
                seen_pids.add(cols[1])
                app_processes.append({
                    "user": cols[0],
                    "pid": cols[1],
                    "ppid": cols[2],
                    "vsz": cols[3],
                    "rss": cols[4],
                    "name": cols[-1],
                })

    if not app_processes:
        dumpsys_proc = shell(f"dumpsys activity processes {package_name}")
        # Match lines like: ProcessRecord{4163dfa 19503:com.android.mgstv/u0a74} or *APP* UID 10074 ProcessRecord{... pid:pname/u0a...}
        for m in re.finditer(r"(\d+):([A-Za-z0-9._:]+)/u\d+a\d+", dumpsys_proc):
            pid_s, pname_s = m.group(1), m.group(2)
            if package_name in pname_s and pid_s not in seen_pids:
                seen_pids.add(pid_s)
                app_processes.append({
                    "user": f"u0_a{(uid - 10000) if uid and uid >= 10000 else 'app'}",
                    "pid": pid_s,
                    "ppid": "zygote",
                    "vsz": "-",
                    "rss": "-",
                    "name": pname_s,
                })

    # Detect BlueStacks root helper early (supports both stdin pipe on BlueStacks 5 Rvc64 and -c syntax)
    def run_root_shell(root_cmd: str, timeout: int = 12) -> Tuple[bool, str]:
        # Method 1: stdin to /system/xbin/bstk/su (BlueStacks 5 Android 11 Rvc64 native root shell)
        try:
            proc = subprocess.run(
                [adb_bin, "-s", serial, "shell", "/system/xbin/bstk/su"],
                input=root_cmd + "\nexit\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return True, proc.stdout
        except Exception:
            pass
        # Method 2: standard su -c
        out_c = shell(f"/system/xbin/bstk/su -c '{root_cmd}' 2>/dev/null || su -c '{root_cmd}' 2>/dev/null", timeout=timeout)
        if out_c.strip():
            return True, out_c
        return False, ""

    has_root, id_out = run_root_shell("id")
    has_root = has_root and "uid=0" in id_out

    if has_root and not app_processes:
        _, root_ps = run_root_shell("ps -A")
        for line in root_ps.splitlines():
            if package_name in line or "gomediad" in line:
                cols = line.split()
                if len(cols) >= 9 and cols[1].isdigit() and cols[1] not in seen_pids:
                    seen_pids.add(cols[1])
                    app_processes.append({
                        "user": cols[0],
                        "pid": cols[1],
                        "ppid": cols[2],
                        "vsz": cols[3],
                        "rss": cols[4],
                        "name": cols[-1],
                    })

    # 3. Poll /proc/net/{tcp,tcp6,udp,udp6} across duration_sec to catch active & listening sockets for UID
    observed_guest_sockets: Dict[str, Dict[str, Any]] = {}
    polls = max(1, duration_sec // 2)
    ref_pid = app_processes[0]["pid"] if app_processes else "1"
    for i in range(polls):
        if has_root:
            _, net_blob = run_root_shell(
                f"head -n 500 /proc/{ref_pid}/net/tcp /proc/{ref_pid}/net/tcp6 /proc/{ref_pid}/net/udp /proc/{ref_pid}/net/udp6 2>/dev/null"
            )
            sections_map: Dict[str, List[str]] = defaultdict(list)
            cur_p = ""
            for ln in net_blob.splitlines():
                if "==>" in ln and "/net/" in ln:
                    cur_p = ln.split("/net/")[-1].split()[0].strip()
                elif cur_p:
                    sections_map[cur_p].append(ln)
            tables_iter = [(p, "\n".join(sections_map[p])) for p in ("tcp", "tcp6", "udp", "udp6")]
        else:
            tables_iter = [(p, shell(f"cat /proc/net/{p}")) for p in ("tcp", "tcp6", "udp", "udp6")]

        for proto, tbl in tables_iter:
            for sock in parse_proc_net_table(tbl, proto, uid):
                key = f"{sock['protocol']}|{sock['local_ip']}:{sock['local_port']}->{sock['remote_ip']}:{sock['remote_port']}|{sock['state']}"
                if key not in observed_guest_sockets:
                    cls = classify_endpoint(sock["remote_ip"] if sock["remote_port"] else sock["local_ip"], sock["remote_port"] or sock["local_port"], sock["protocol"])
                    sock["classification"] = cls["tags"]
                    sock["risk"] = cls["risk"]
                    if sock["state"] in ("LISTEN", "UNCONNECTED/LISTEN") and sock["local_ip"] in ("0.0.0.0", "::"):
                        sock["classification"].append("EXPOSED_ALL_INTERFACES_LISTENER (0.0.0.0/::)")
                        sock["risk"] = max_risk(sock["risk"], "HIGH")
                    sock["hit_count"] = 1
                    observed_guest_sockets[key] = sock
                else:
                    observed_guest_sockets[key]["hit_count"] += 1
        if i + 1 < polls:
            time.sleep(2)

    # 4. Logcat inspection for URLs, domains, Ranger, AppMetrica, ACCS, OkHttp, DNS
    logcat_raw = shell("logcat -d -t 4000", timeout=15)
    url_matches = sorted(set(re.findall(r"https?://[A-Za-z0-9._:/?=&%-]{5,180}", logcat_raw)))
    domain_matches = sorted(set(
        m.group(1).lower()
        for m in re.finditer(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", logcat_raw, re.I)
        if any(m.group(1).lower().endswith(tld) for tld in (".com", ".net", ".org", ".tv", ".io", ".vip", ".xyz", ".top", ".cc", ".cn", ".ru", ".br", ".me", ".live", ".club", ".info", ".biz", ".site", ".online", ".app"))
        and not m.group(1).lower().startswith(("com.android", "com.google", "com.interactive", "com.secneo", "com.main", "com.vod", "com.live", "com.mine", "com.module", "com.taobao", "com.umeng", "com.qiniu", "com.bytedance", "org.coolx", "org.apache", "io.appmetrica", "android.", "androidx.", "java.", "javax.", "kotlin."))
    ))
    app_log_lines: List[str] = []
    pids_set = {p["pid"] for p in app_processes}
    for line in logcat_raw.splitlines():
        if any(k in line.lower() for k in ("mgstv", "brasiliptv", "ranger", "gomedia", "appmetrica", "accs", "agoo", "umeng", "upnp", "peerdock", "proxystation", "dccore", "datacollect", "coolx")) or any(f" {pid} " in line for pid in pids_set):
            if len(app_log_lines) < 120:
                app_log_lines.append(line.strip())

    # 5. Check if BlueStacks root helper (/system/xbin/bstk/su) allows reading runtime decrypted configs/domains
    root_extraction: Dict[str, Any] = {"available": has_root, "shared_prefs_domains": [], "files_list": [], "extracted_urls": [], "loaded_dex_maps": []}
    if has_root:
        root_extraction["su_binary"] = "/system/xbin/bstk/su"

        _, files_listing = run_root_shell(
            f"ls -la /data/data/{package_name}/ /data/data/{package_name}/shared_prefs/ /data/data/{package_name}/files/ 2>/dev/null"
        )
        root_extraction["files_list"] = files_listing.splitlines()[:120]

        _, prefs_dump = run_root_shell(f"cat /data/data/{package_name}/shared_prefs/*.xml 2>/dev/null", timeout=15)
        _, files_strings = run_root_shell(
            f"grep -Ehro 'https?://[A-Za-z0-9._:/?=&%-]+' /data/data/{package_name}/shared_prefs /data/data/{package_name}/files /data/data/{package_name}/cache 2>/dev/null | head -n 300",
            timeout=15,
        )

        combined_runtime_text = prefs_dump + "\n" + files_strings
        raw_urls = sorted(set(re.findall(r"https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._/-]*)?", combined_runtime_text)))
        sanitized_urls = sorted({u.split("?")[0] for u in raw_urls if "schemas.android.com" not in u})
        root_extraction["extracted_urls"] = sanitized_urls[:200]

        domain_kv: List[Dict[str, str]] = []
        for m in re.finditer(r'(upgrade|portal|epg|market|diamond|notice|dccore|datacollect|ad|tracker|proxy|stun|api|domain|dcs)[A-Za-z0-9_"-]{0,35}[:=>"\s]+([A-Za-z0-9._:/-]{6,140})', prefs_dump, re.I):
            val = m.group(2).strip('"<>, ')
            if "." in val and not val.startswith(("java.", "android.", "com.android")):
                domain_kv.append({"key_context": m.group(0)[:60], "value": val.split("?")[0]})
        root_extraction["config_endpoint_mappings"] = domain_kv[:120]

        for p in app_processes[:3]:
            pid_val = p["pid"]
            _, maps_out = run_root_shell(f"cat /proc/{pid_val}/maps 2>/dev/null")
            interesting_maps = sorted({
                line.split()[-1]
                for line in maps_out.splitlines()
                if len(line.split()) >= 6 and any(k in line for k in (".dex", ".odex", ".vdex", ".jar", ".so", package_name, "secneo"))
                and not line.split()[-1].startswith(("/system/", "/apex/", "/vendor/"))
            })
            root_extraction["loaded_dex_maps"].append({
                "process": p["name"],
                "pid": p["pid"],
                "mapped_files": interesting_maps[:60],
            })

    # 3b. Per-UID Network Byte/Packet Accounting via dumpsys netstats detail (works without root on Android 11+)
    shell("cmd netstats poll 2>/dev/null")
    iface_t1 = read_iface_bytes()
    elapsed_window = max(0.5, time.time() - t0_ts)
    live_interface_throughput: Dict[str, Any] = {}
    for ifname, s1 in iface_t1.items():
        if ifname in iface_t0:
            drx = max(0, s1["rx_bytes"] - iface_t0[ifname]["rx_bytes"])
            dtx = max(0, s1["tx_bytes"] - iface_t0[ifname]["tx_bytes"])
            if drx > 0 or dtx > 0:
                live_interface_throughput[ifname] = {
                    "window_seconds": round(elapsed_window, 2),
                    "rx_bytes_delta": drx,
                    "tx_bytes_delta": dtx,
                    "rx_kbps": round((drx * 8) / (elapsed_window * 1000), 1),
                    "tx_kbps": round((dtx * 8) / (elapsed_window * 1000), 1),
                    "tx_to_rx_ratio_pct": round((dtx / max(1, drx)) * 100, 1),
                }

    # Connectivity & DNS Server posture on the Android device
    conn_dump = shell("dumpsys connectivity 2>/dev/null")
    dns_servers_on_device = sorted(set(re.findall(r"DnsAddresses:\s*\[([^\]]+)\]", conn_dump)))
    private_dns_mode = re.findall(r"PrivateDnsMode:\s*([A-Za-z0-9_]+)", conn_dump)

    uid_traffic_stats: Dict[str, int] = {"rx_bytes": 0, "rx_packets": 0, "tx_bytes": 0, "tx_packets": 0}
    if uid is not None:
        netstats_out = shell("dumpsys netstats detail")
        # Parse uid=<uid> st=... rb=... rp=... tb=... tp=... blocks
        in_uid_block = False
        for ln in netstats_out.splitlines():
            s_ln = ln.strip()
            if s_ln.startswith("ident=[") and "uid=" in s_ln:
                in_uid_block = f"uid={uid}" in s_ln
            elif in_uid_block:
                for m_st in re.finditer(r"rb=(\d+)\s+rp=(\d+)\s+tb=(\d+)\s+tp=(\d+)", s_ln):
                    uid_traffic_stats["rx_bytes"] += int(m_st.group(1))
                    uid_traffic_stats["rx_packets"] += int(m_st.group(2))
                    uid_traffic_stats["tx_bytes"] += int(m_st.group(3))
                    uid_traffic_stats["tx_packets"] += int(m_st.group(4))

    return {
        "adb_serial": serial,
        "device_profile": device_profile,
        "package_name": package_name,
        "installed_version": installed_version,
        "installed_apk_path": installed_apk_path,
        "installed_apk_sha256": installed_apk_sha256,
        "app_uid": uid,
        "appops_special_access": appops_flags,
        "uid_cumulative_traffic": uid_traffic_stats,
        "live_interface_throughput": live_interface_throughput,
        "device_dns_configuration": {
            "active_dns_lists": dns_servers_on_device[:5],
            "private_dns_modes": sorted(set(private_dns_mode))[:5],
        },
        "granted_permissions": granted_perms,
        "running_processes": app_processes,
        "guest_uid_sockets": list(observed_guest_sockets.values()),
        "logcat_urls": [u.split("?")[0] for u in url_matches][:100],
        "logcat_candidate_domains": domain_matches[:100],
        "logcat_relevant_events": app_log_lines,
        "runtime_root_inspection": root_extraction,
    }


def monitor_host_bluestacks_connections(
    player_pids: List[int],
    duration_sec: int = 15,
    poll_interval: float = 0.5,
) -> List[Dict[str, Any]]:
    """Polls Windows TCP/UDP sockets owned by BlueStacks HD-Player.exe over a live capture window."""
    if not player_pids:
        return []

    pid_set = set(player_pids)
    flows: Dict[str, Dict[str, Any]] = {}
    end_time = time.time() + duration_sec

    while time.time() < end_time:
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, RuntimeError, OSError):
            break

        for c in conns:
            if c.pid not in pid_set:
                continue
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            lip = c.laddr.ip if c.laddr else ""
            lport = c.laddr.port if c.laddr else 0
            rip = c.raddr.ip if c.raddr else ""
            rport = c.raddr.port if c.raddr else 0
            status = c.status if proto == "TCP" else ("ACTIVE" if rip else "BOUND")

            # Skip purely internal localhost IPC unless listening on all interfaces
            if lip == "127.0.0.1" and (not rip or rip == "127.0.0.1"):
                continue

            key = f"{proto}|{lip}:{lport}->{rip}:{rport}|{status}"
            if key not in flows:
                target_ip = rip or lip
                target_port = rport or lport
                cls = classify_endpoint(target_ip, target_port, proto)
                flows[key] = {
                    "pid": c.pid,
                    "protocol": proto,
                    "local_ip": lip,
                    "local_port": lport,
                    "remote_ip": rip,
                    "remote_port": rport,
                    "state": status,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "samples": 1,
                    "classification": cls["tags"],
                    "risk": cls["risk"],
                }
            else:
                flows[key]["last_seen"] = now_iso
                flows[key]["samples"] += 1

        time.sleep(poll_interval)

    # Enrich unique external remote IPs with parallel reverse DNS
    unique_rips = {
        f["remote_ip"] for f in flows.values() if f["remote_ip"]
    }
    rdns_cache = batch_reverse_dns(unique_rips, max_ips=40)
    for f in flows.values():
        f["reverse_dns"] = rdns_cache.get(f["remote_ip"])

    return sorted(flows.values(), key=lambda x: (-x["samples"], x["protocol"], x["remote_ip"]))


def run_network_analysis(
    package_name: str = "com.android.mgstv",
    duration_sec: int = 16,
    tv_ip: Optional[str] = None,
    adb_port: int = 5555,
) -> Dict[str, Any]:
    """
    Runs live network & runtime telemetry capture against either:
    - A remote Android TV / Smart TV Box on the local LAN (`tv_ip` provided), or
    - A local BlueStacks 5 emulator (`tv_ip` omitted).
    """
    started_at = datetime.now(timezone.utc).isoformat()
    adb_bin = find_adb()

    if tv_ip:
        validated_ip = validate_local_tv_ip(tv_ip)
        lan_probe = probe_remote_tv_lan(
            validated_ip,
            adb_port=adb_port,
            multicast_sec=min(6, max(3, duration_sec // 3)),
        )
        effective_port = adb_port
        if not lan_probe["adb_tcp_port_open"] and lan_probe["passive_multicast"]["mdns_candidate_adb_ports"]:
            effective_port = lan_probe["passive_multicast"]["mdns_candidate_adb_ports"][0]

        adb_serial: Optional[str] = None
        adb_status = "adb_not_found"
        adb_message = "No ADB binary found on host."
        if adb_bin:
            adb_serial, adb_status, adb_message = connect_remote_tv_adb(
                adb_bin=adb_bin,
                tv_ip=validated_ip,
                adb_port=effective_port,
            )

        guest_telemetry: Optional[Dict[str, Any]] = None
        if adb_bin and adb_serial:
            guest_telemetry = collect_guest_adb_telemetry(
                adb_bin=adb_bin,
                serial=adb_serial,
                package_name=package_name,
                duration_sec=max(6, duration_sec),
            )
            guest_ips = {
                s["remote_ip"]
                for s in guest_telemetry.get("guest_uid_sockets", [])
                if s.get("remote_ip") and s.get("remote_port", 0) > 0
            }
            rdns_map = batch_reverse_dns(guest_ips, max_ips=40)
            for s in guest_telemetry.get("guest_uid_sockets", []):
                s["reverse_dns"] = rdns_map.get(s["remote_ip"])

        return {
            "target_mode": "remote_lan_tv",
            "capture_started_utc": started_at,
            "capture_finished_utc": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": duration_sec,
            "adb_binary": adb_bin,
            "adb_connected": adb_serial is not None,
            "adb_status": adb_status,
            "adb_status_detail": adb_message,
            "remote_tv_lan_probe": lan_probe,
            "bluestacks_discovery": {"processes": [], "player_pids": []},
            "guest_telemetry": guest_telemetry,
            "host_bluestacks_flows": [],
        }

    bs_discovery = discover_bluestacks_processes_and_ports()
    adb_serial = None
    if adb_bin:
        adb_serial = connect_adb_device(adb_bin, bs_discovery["candidate_adb_ports"])

    # Split capture window between in-guest UID socket polling and host socket polling
    guest_duration = max(6, duration_sec // 2)
    host_duration = max(6, duration_sec - guest_duration)

    guest_telemetry = None
    if adb_bin and adb_serial:
        guest_telemetry = collect_guest_adb_telemetry(
            adb_bin=adb_bin,
            serial=adb_serial,
            package_name=package_name,
            duration_sec=guest_duration,
        )
        guest_ips = {
            s["remote_ip"]
            for s in guest_telemetry.get("guest_uid_sockets", [])
            if s.get("remote_ip") and s.get("remote_port", 0) > 0
        }
        rdns_map = batch_reverse_dns(guest_ips, max_ips=40)
        for s in guest_telemetry.get("guest_uid_sockets", []):
            s["reverse_dns"] = rdns_map.get(s["remote_ip"])

    host_flows = monitor_host_bluestacks_connections(
        player_pids=bs_discovery["player_pids"],
        duration_sec=host_duration,
    )

    return {
        "target_mode": "bluestacks_local",
        "capture_started_utc": started_at,
        "capture_finished_utc": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": duration_sec,
        "adb_binary": adb_bin,
        "adb_connected": adb_serial is not None,
        "adb_status": "authorized" if adb_serial else "not_connected",
        "bluestacks_discovery": bs_discovery,
        "guest_telemetry": guest_telemetry,
        "host_bluestacks_flows": host_flows,
    }
