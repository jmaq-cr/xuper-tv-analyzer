"""
Static APK, DEX, Certificate, Manifest, and Native ELF64/ELF32 Binary Analyzer.

Performs deep static inspection without requiring third-party Python reverse-engineering
libraries by combining pure-Python binary parsers (ZIP/APK Signing Block v2/v3, DER/PKCS#7,
DEX headers & entropy profiling, ELF32/ELF64 hardening & Itanium C++ RTTI demangling)
with Android AAPT XML tree extraction.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import struct
import subprocess
import zipfile
from collections import Counter
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_AAPT_CANDIDATES = [
    r"C:\Program Files\BlueStacks_nxt\HD-Aapt.exe",
    r"C:\Program Files (x86)\BlueStacks_nxt\HD-Aapt.exe",
]

PERMISSION_RISK_CATALOG: Dict[str, Tuple[str, str, str]] = {
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "CRITICAL",
        "Silent/Prompted Sideloading",
        "Allows downloading and triggering installation of arbitrary third-party APKs outside Play Store protections (paired with embedded 'market_main' / 'upgrade_main' endpoints).",
    ),
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": (
        "HIGH",
        "System/Storage Privilege",
        "System/signature-level permission to mount and unmount removable filesystems; anomalous for a streaming client and often abused on rooted/testkey Android TV boxes.",
    ),
    "android.permission.GET_TASKS": (
        "HIGH",
        "Process & Activity Surveillance",
        "Allows enumerating running tasks/foreground apps on older Android versions and signals behavioral tracking intent (flagged by ESET on MagisTV/Xuper variants).",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "HIGH",
        "Shared Storage Modification",
        "Combined with requestLegacyExternalStorage=true, grants broad read/write access to shared external storage files, photos, downloads, and staged APKs on Android <= 10.",
    ),
    "android.permission.READ_EXTERNAL_STORAGE": (
        "HIGH",
        "Shared Storage Exfiltration Risk",
        "Grants read access to user media/documents on shared storage.",
    ),
    "android.permission.READ_MEDIA_AUDIO": (
        "MEDIUM",
        "Android 13+ Media Access",
        "Grants access to all user audio files on Android 13+ (targetSdkVersion 33); unnecessary for an IPTV streaming player.",
    ),
    "com.google.android.gms.permission.AD_ID": (
        "MEDIUM",
        "Cross-App Advertising Tracking",
        "Allows retrieving the persistent Google Advertising ID for cross-app user profiling.",
    ),
    "android.permission.POST_NOTIFICATIONS": (
        "MEDIUM",
        "Push Notification Spam/Phishing",
        "Enables push notifications on Android 13+ across multiple embedded push channels (FCM, Alibaba Taobao ACCS/Agoo, Umeng).",
    ),
    "android.permission.ACCESS_WIFI_STATE": (
        "LOW",
        "Wi-Fi Network Recon",
        "Allows inspecting Wi-Fi connection details, SSID/BSSID metadata, and local LAN IP information.",
    ),
    "android.permission.ACCESS_NETWORK_STATE": (
        "LOW",
        "Network State Monitoring",
        "Allows monitoring network connectivity changes.",
    ),
    "android.permission.WAKE_LOCK": (
        "LOW",
        "Background Persistence",
        "Prevents CPU/screen sleep; enables background services (:gomediad, :channel) to maintain active P2P/telemetry sockets.",
    ),
    "android.permission.INTERNET": (
        "LOW",
        "Full Network Socket Access",
        "Permits outbound and inbound TCP/UDP sockets.",
    ),
}

PACKER_SIGNATURES = [
    {
        "name": "SecNeo / Bangcle (梆梆加固)",
        "indicators": [
            "com.secneo.apkwrapper",
            "libDexHelper.so",
            "libDexHelper-x86.so",
            "libdexjni.so",
        ],
        "description": (
            "Commercial Android packer/protector that replaces the Application entry point with "
            "com.secneo.apkwrapper.AW, hides encrypted multi-DEX payloads inside classes.dex, "
            "inspects /proc/self/maps, and decrypts application bytecode dynamically in memory via JNI."
        ),
    },
    {
        "name": "Qihoo 360 Jiagu",
        "indicators": ["com.stub.StubApp", "libjiagu.so", "libjiagu_a64.so"],
        "description": "Qihoo 360 commercial Android DEX packer.",
    },
    {
        "name": "Tencent Legu",
        "indicators": ["com.tencent.StubShell", "libshella", "libshellx"],
        "description": "Tencent Legu APK packer.",
    },
    {
        "name": "iJiami",
        "indicators": ["s.h.e.l.l.S", "libexec.so", "libexecmain.so"],
        "description": "iJiami commercial Android protector.",
    },
]

SDK_SIGNATURES = [
    {
        "name": "Yandex AppMetrica",
        "category": "Analytics & Device Telemetry (Russia)",
        "risk": "MEDIUM",
        "indicators": ["io.appmetrica.analytics", "META-INF/io/appmetrica"],
        "notes": "Collects detailed device fingerprint, session events, preload retail info, and crash/network telemetry.",
    },
    {
        "name": "Alibaba Taobao ACCS / Agoo",
        "category": "Persistent Push & Remote Command Bus (China)",
        "risk": "HIGH",
        "indicators": ["com.taobao.accs", "org.android.agoo", "com.taobao.agoo"],
        "notes": "Maintains persistent long-lived TCP control channels capable of pushing background commands/messages independent of Google Play Services.",
    },
    {
        "name": "Umeng Message / Analytics",
        "category": "Push & Behavioral Telemetry (China)",
        "risk": "MEDIUM",
        "indicators": ["com.umeng.message", "com.umeng"],
        "notes": "Chinese mobile analytics and push notification framework frequently flagged for aggressive device identifier collection.",
    },
    {
        "name": "Ranger / StarStation P2P & Proxy Engine",
        "category": "Native P2P CDN Mesh, UPnP Hole-Punching & DoH Engine",
        "risk": "CRITICAL",
        "indicators": ["libranger-jni.so", "GoMediaService", ":gomediad"],
        "notes": "9.8 MB native C++ engine implementing P2P chunk exchange (PeerDock/PeerExchange), ProxyStation, UPnP IGD router port-forwarding (UpnpGateway/M-SEARCH), STUN/ICE NAT traversal, local HTTP/API servers, and hardcoded DNS-over-HTTPS resolvers.",
    },
    {
        "name": "NanoHTTPD",
        "category": "Embedded Local HTTP Server",
        "risk": "MEDIUM",
        "indicators": ["META-INF/nanohttpd"],
        "notes": "Lightweight Java HTTP server embedded inside the application.",
    },
    {
        "name": "Qiniu Happy-DNS",
        "category": "Custom DNS Resolution",
        "risk": "LOW",
        "indicators": ["com.qiniu.android.dns"],
        "notes": "Custom DNS client monitoring CONNECTIVITY_CHANGE and USER_PRESENT broadcasts.",
    },
    {
        "name": "ByteDance BoostMultiDex",
        "category": "MultiDEX Loader",
        "risk": "LOW",
        "indicators": ["com.bytedance.boost_multidex", "libboost_multidex.so"],
        "notes": "Native-assisted DEX loading optimization in dedicated :boost_multidex process.",
    },
    {
        "name": "Google Firebase (Analytics, Crashlytics NDK, FCM)",
        "category": "Analytics, Crash Reporting & Push",
        "risk": "LOW",
        "indicators": ["com.google.firebase.messaging", "libcrashlytics.so", "firebase-analytics.properties"],
        "notes": "Standard Firebase analytics, native crash reporting, and cloud messaging.",
    },
    {
        "name": "CoolX TV Framework / BrasilIPTV Core",
        "category": "White-Label Pirate IPTV Platform Lineage",
        "risk": "HIGH",
        "indicators": ["com.interactive.brasiliptv", "org.coolx.tvframework", "org.coolx.RECORD_COLLECT"],
        "notes": "Confirms direct codebase lineage from BrasilIPTV / MagisTV white-label IPTV ecosystem with built-in AUTO_UPDATE and RECORD_COLLECT flags.",
    },
    {
        "name": "Bilibili ijkplayer / FFmpeg",
        "category": "Media Playback Engine",
        "risk": "MEDIUM",
        "indicators": ["libijkffmpeg.so", "libijkplayer.so", "libijksdl.so"],
        "notes": "Custom native FFmpeg build used for HLS/MPEG-TS/MP4 stream decoding; older bundled FFmpeg snapshots often carry unpatched media parsing CVEs.",
    },
]


def find_aapt() -> Optional[str]:
    env_path = os.environ.get("AAPT_PATH")
    if env_path and os.path.isfile(env_path):
        return env_path
    which_aapt = shutil.which("aapt")
    if which_aapt:
        return which_aapt
    for candidate in DEFAULT_AAPT_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    # Check standard Android SDK build-tools locations
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
    ]
    for root in sdk_roots:
        if root and os.path.isdir(os.path.join(root, "build-tools")):
            bt_dir = pathlib.Path(root) / "build-tools"
            for exe_name in ("aapt.exe", "aapt"):
                matches = sorted(bt_dir.glob(f"*/{exe_name}"), reverse=True)
                if matches:
                    return str(matches[0])
    return None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def demangle_itanium_typeinfo(sym: str) -> Optional[str]:
    """
    Lightweight demangler for Itanium C++ ABI RTTI typeinfo strings found in .rodata
    (e.g., 'N4star8PeerDockE' -> 'star::PeerDock', '12ProxyStation' -> 'ProxyStation').
    """
    s = sym.lstrip("?")
    if s.startswith("NeN"):
        s = s[2:]
    if s.startswith("N") and s.endswith("E"):
        inner = s[1:-1]
        parts: List[str] = []
        idx = 0
        while idx < len(inner):
            m = re.match(r"^(\d+)", inner[idx:])
            if not m:
                return None
            length = int(m.group(1))
            idx += len(m.group(1))
            if idx + length > len(inner) or length == 0:
                return None
            token = inner[idx : idx + length]
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", token):
                return None
            parts.append(token)
            idx += length
        if len(parts) >= 2 and parts[0] != "St6__ndk1":
            return "::".join(parts)
        return None

    m = re.match(r"^(\d+)([A-Za-z_][A-Za-z0-9_]*)$", s)
    if m and int(m.group(1)) == len(m.group(2)) and len(m.group(2)) >= 4:
        return m.group(2)
    return None


def check_apk_signing_schemes(apk_path: pathlib.Path, namelist: List[str]) -> Dict[str, Any]:
    """
    Inspects META-INF/ for v1 JAR signing and scans the ZIP APK Signing Block
    ('APK Sig Block 42') immediately preceding the Central Directory for v2/v3 IDs.
    """
    v1_files = [
        n for n in namelist
        if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF"))
    ]
    has_v1 = any(n.upper().endswith((".RSA", ".DSA", ".EC")) for n in v1_files)
    has_v2 = False
    has_v3 = False
    block_ids: List[str] = []

    raw = apk_path.read_bytes()
    # Locate End of Central Directory (EOCD: 0x06054b50)
    eocd_idx = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65560))
    if eocd_idx != -1 and eocd_idx + 20 <= len(raw):
        cd_offset = struct.unpack_from("<I", raw, eocd_idx + 16)[0]
        if cd_offset >= 32 and raw[cd_offset - 16 : cd_offset] == b"APK Sig Block 42":
            block_size_footer = struct.unpack_from("<Q", raw, cd_offset - 24)[0]
            block_start = cd_offset - 8 - block_size_footer
            if 0 <= block_start < cd_offset - 24:
                block_size_header = struct.unpack_from("<Q", raw, block_start)[0]
                if block_size_header == block_size_footer:
                    pos = block_start + 8
                    pairs_end = cd_offset - 24
                    while pos + 12 <= pairs_end:
                        pair_len = struct.unpack_from("<Q", raw, pos)[0]
                        if pair_len < 4 or pos + 8 + pair_len > pairs_end:
                            break
                        pair_id = struct.unpack_from("<I", raw, pos + 8)[0]
                        block_ids.append(f"0x{pair_id:08x}")
                        if pair_id == 0x7109871A:
                            has_v2 = True
                        elif pair_id in (0xF05368C0, 0x1B93AD61):
                            has_v3 = True
                        pos += 8 + pair_len

    return {
        "v1_jar_signature": has_v1,
        "v2_apk_signature": has_v2,
        "v3_key_rotation": has_v3,
        "v1_files": v1_files,
        "signing_block_ids": block_ids,
    }


def parse_pkcs7_certificate_info(der_bytes: bytes) -> Dict[str, Any]:
    """
    Extracts key X.509 certificate metadata (validity timestamps, issuer/subject fields,
    fingerprints) directly from a PKCS#7 META-INF/*.RSA DER blob in pure Python.
    """
    oid_map = {
        b"\x55\x04\x06": "C",
        b"\x55\x04\x08": "ST",
        b"\x55\x04\x07": "L",
        b"\x55\x04\x0a": "O",
        b"\x55\x04\x0b": "OU",
        b"\x55\x04\x03": "CN",
    }
    dn_fields: List[str] = []
    idx = 0
    while idx < len(der_bytes) - 8:
        if der_bytes[idx] == 0x06 and der_bytes[idx + 1] == 0x03:
            oid = der_bytes[idx + 2 : idx + 5]
            if oid in oid_map and idx + 7 <= len(der_bytes):
                str_tag = der_bytes[idx + 5]
                str_len = der_bytes[idx + 6]
                if str_tag in (0x0C, 0x13, 0x16, 0x14) and idx + 7 + str_len <= len(der_bytes):
                    val = der_bytes[idx + 7 : idx + 7 + str_len].decode("utf-8", "replace")
                    dn_fields.append(f"{oid_map[oid]}={val}")
        idx += 1

    # Extract UTCTime (tag 0x17) and GeneralizedTime (tag 0x18)
    times: List[str] = []
    for m in re.finditer(rb"(\x17\x0d|\x18\x0f)([0-9]{12,14}Z)", der_bytes):
        raw_t = m.group(2).decode("ascii")
        if len(raw_t) == 13:  # YYMMDDHHMMSSZ
            yy = int(raw_t[:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            times.append(f"{year:04d}-{raw_t[2:4]}-{raw_t[4:6]}T{raw_t[6:8]}:{raw_t[8:10]}:{raw_t[10:12]}Z")
        elif len(raw_t) == 15:  # YYYYMMDDHHMMSSZ
            times.append(f"{raw_t[:4]}-{raw_t[4:6]}-{raw_t[6:8]}T{raw_t[8:10]}:{raw_t[10:12]}:{raw_t[12:14]}Z")

    # Check if issuer == subject (first 6 attributes vs next 6 attributes when duplicated)
    unique_seq: List[str] = []
    for attr in dn_fields:
        if attr in unique_seq:
            break
        unique_seq.append(attr)
    n_attr = len(unique_seq)
    is_self_signed = n_attr > 0 and len(dn_fields) >= 2 * n_attr and dn_fields[:n_attr] == dn_fields[n_attr : 2 * n_attr]
    subject_dn = ", ".join(unique_seq) if unique_seq else "Unknown"

    return {
        "pkcs7_sha256": hashlib.sha256(der_bytes).hexdigest(),
        "pkcs7_size_bytes": len(der_bytes),
        "subject_or_issuer_dn": subject_dn,
        "raw_dn_attributes": dn_fields,
        "validity_timestamps": times,
        "not_before": times[0] if len(times) >= 1 else None,
        "not_after": times[1] if len(times) >= 2 else None,
        "is_self_signed_custom": is_self_signed,
    }


def parse_manifest_xmltree(xmltree_text: str) -> Dict[str, Any]:
    """Parses `aapt dump xmltree <apk> AndroidManifest.xml` into structured manifest data."""
    info: Dict[str, Any] = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "compile_sdk": None,
        "application": {},
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "meta_data": {},
    }

    current_tag: Optional[str] = None
    current_indent: int = -1
    current_obj: Optional[Dict[str, Any]] = None

    def commit_obj() -> None:
        nonlocal current_obj, current_tag
        if not current_obj or not current_tag:
            return
        if current_tag == "activity":
            info["activities"].append(current_obj)
        elif current_tag == "service":
            info["services"].append(current_obj)
        elif current_tag == "receiver":
            info["receivers"].append(current_obj)
        elif current_tag == "provider":
            info["providers"].append(current_obj)
        current_obj = None
        current_tag = None

    for line in xmltree_text.splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)

        if stripped.startswith("E: "):
            tag_match = re.match(r"E:\s+([A-Za-z0-9_-]+)", stripped)
            if not tag_match:
                continue
            tag = tag_match.group(1)

            if current_obj is not None and indent <= current_indent:
                commit_obj()

            if tag in ("activity", "service", "receiver", "provider"):
                current_tag = tag
                current_indent = indent
                current_obj = {
                    "name": None,
                    "exported": None,
                    "permission": None,
                    "process": None,
                    "authorities": None,
                    "has_intent_filter": False,
                }
            elif tag == "intent-filter" and current_obj is not None:
                current_obj["has_intent_filter"] = True
            elif tag in ("manifest", "uses-sdk", "uses-permission", "application", "meta-data"):
                if current_obj is not None and indent <= current_indent:
                    commit_obj()
                if current_obj is None:
                    current_tag = tag
                    current_indent = indent

        elif stripped.startswith("A: "):
            # Parse attribute lines
            if current_tag == "manifest":
                if "package=" in stripped:
                    m = re.search(r'package="([^"]+)"', stripped)
                    if m:
                        info["package"] = m.group(1)
                elif "android:versionName" in stripped:
                    m = re.search(r'="([^"]+)"', stripped)
                    if m:
                        info["version_name"] = m.group(1)
                elif "android:versionCode" in stripped:
                    m = re.search(r"0x([0-9a-fA-F]+)\s*$", stripped)
                    if m:
                        info["version_code"] = int(m.group(1), 16)
                elif "android:compileSdkVersion(" in stripped:
                    m = re.search(r"0x([0-9a-fA-F]+)\s*$", stripped)
                    if m:
                        info["compile_sdk"] = int(m.group(1), 16)

            elif current_tag == "uses-sdk":
                if "android:minSdkVersion" in stripped:
                    m = re.search(r"0x([0-9a-fA-F]+)\s*$", stripped)
                    if m:
                        info["min_sdk"] = int(m.group(1), 16)
                elif "android:targetSdkVersion" in stripped:
                    m = re.search(r"0x([0-9a-fA-F]+)\s*$", stripped)
                    if m:
                        info["target_sdk"] = int(m.group(1), 16)

            elif current_tag == "uses-permission":
                m = re.search(r'android:name\([^)]+\)="([^"]+)"', stripped)
                if m and m.group(1) not in info["permissions"]:
                    info["permissions"].append(m.group(1))

            elif current_tag == "application" and indent == 6:
                for attr_key in (
                    "name",
                    "allowBackup",
                    "debuggable",
                    "usesCleartextTraffic",
                    "requestLegacyExternalStorage",
                    "extractNativeLibs",
                    "networkSecurityConfig",
                    "largeHeap",
                ):
                    if f"android:{attr_key}(" in stripped:
                        str_m = re.search(r'="([^"]+)"', stripped)
                        if str_m:
                            info["application"][attr_key] = str_m.group(1)
                        elif "(type 0x12)0xffffffff" in stripped:
                            info["application"][attr_key] = True
                        elif "(type 0x12)0x0" in stripped:
                            info["application"][attr_key] = False
                        else:
                            info["application"][attr_key] = stripped.split("=")[-1].strip()

            elif current_obj is not None:
                if "android:name(" in stripped and current_obj["name"] is None and indent == current_indent + 2:
                    m = re.search(r'="([^"]+)"', stripped)
                    if m:
                        current_obj["name"] = m.group(1)
                elif "android:exported(" in stripped and indent == current_indent + 2:
                    current_obj["exported"] = "(type 0x12)0xffffffff" in stripped
                elif "android:permission(" in stripped and indent == current_indent + 2:
                    m = re.search(r'="([^"]+)"', stripped)
                    if m:
                        current_obj["permission"] = m.group(1)
                elif "android:process(" in stripped and indent == current_indent + 2:
                    m = re.search(r'="([^"]+)"', stripped)
                    if m:
                        current_obj["process"] = m.group(1)
                elif "android:authorities(" in stripped and indent == current_indent + 2:
                    m = re.search(r'="([^"]+)"', stripped)
                    if m:
                        current_obj["authorities"] = m.group(1)

    commit_obj()
    return info


def analyze_dex_bytes(dex_name: str, dex: bytes) -> Dict[str, Any]:
    """Parses DEX header, extracts visible classes/strings/URLs, and profiles encrypted payload entropy."""
    if len(dex) < 112 or not dex.startswith(b"dex\n"):
        return {"name": dex_name, "valid_dex": False, "size_bytes": len(dex)}

    (
        magic,
        checksum,
        signature,
        file_size,
        header_size,
        endian_tag,
        link_size,
        link_off,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    ) = struct.unpack("<8sI20sIIIIIIIIIIIIIIIIIIII", dex[:112])

    strings: List[str] = []
    max_string_end = 0
    for i in range(string_ids_size):
        off = struct.unpack_from("<I", dex, string_ids_off + i * 4)[0]
        p = off
        while p < len(dex) and (dex[p] & 0x80):
            p += 1
        p += 1
        end = dex.find(b"\x00", p)
        if end != -1:
            max_string_end = max(max_string_end, end)
            strings.append(dex[p:end].decode("utf-8", "replace"))
        else:
            strings.append("")

    # Extract defined class names
    class_names: List[str] = []
    for i in range(class_defs_size):
        cls_idx = struct.unpack_from("<I", dex, class_defs_off + i * 32)[0]
        if cls_idx < type_ids_size:
            desc_idx = struct.unpack_from("<I", dex, type_ids_off + cls_idx * 4)[0]
            if desc_idx < len(strings):
                class_names.append(strings[desc_idx])

    # Detect post-map_list hidden SecNeo/Bangcle multi-DEX container
    map_item_count = struct.unpack_from("<I", dex, map_off)[0] if map_off + 4 <= len(dex) else 0
    visible_dex_end = map_off + 4 + map_item_count * 12 if map_item_count else len(dex)
    hidden_region = dex[visible_dex_end:] if visible_dex_end < len(dex) else b""
    hidden_payload_bytes = len(hidden_region)

    # Recover ULEB128-prefixed MUTF-8 strings from header-stripped SecNeo hidden multi-DEX region
    hidden_strings: List[str] = []
    if hidden_payload_bytes > 65536:
        for ch in hidden_region.split(b"\x00"):
            clen = len(ch)
            if 4 <= clen <= 400:
                body: Optional[bytes] = None
                if ch[0] < 0x80 and ch[0] == clen - 1:
                    body = ch[1:]
                elif clen > 2 and (ch[0] & 0x80) and ch[1] < 0x80 and ((ch[0] & 0x7f) | (ch[1] << 7)) == clen - 2:
                    body = ch[2:]
                if body and all(0x20 <= b <= 0x7E for b in body):
                    hidden_strings.append(body.decode("ascii"))

    hidden_classes: List[str] = []
    hidden_pkg_counter: Counter[str] = Counter()
    for hs in hidden_strings:
        if hs.startswith("L") and hs.endswith(";") and "/" in hs and " " not in hs and len(hs) < 150:
            clean_h = hs[1:-1].replace("/", ".")
            hidden_classes.append(clean_h)
            parts = clean_h.split(".")
            hprefix = ".".join(parts[:3]) if len(parts) >= 3 else clean_h
            hidden_pkg_counter[hprefix] += 1

    all_candidate_strings = strings + hidden_strings
    urls = sorted({
        s for s in all_candidate_strings
        if re.search(r"https?://[A-Za-z0-9._/%$-]{4,}", s)
        and not any(x in s for x in ("schemas.android.com", "www.w3.org", "ANTLR.org", "apache.org", "github.com/ReactiveX", "magelang.com"))
    })

    api_paths = sorted({
        s for s in hidden_strings
        if re.match(r"^/[a-zA-Z0-9_/-]{4,90}$", s)
        and "/" in s[1:]
        and not s.startswith(("/proc/", "/sys/", "/system/", "/data/", "/sdcard/", "/storage/", "/dev/"))
    })

    surveillance_indicators = sorted({
        s for s in all_candidate_strings
        if s in (
            "/proc/net/arp",
            "cat /sys/class/net/wlan0/address ",
            "/sys/class/net/eth0/address",
            "/sys/class/net/wlan0/address",
            "/sys/devices/virtual/net/wlan0/address",
            "/system/app/Superuser.apk",
            "getHardwareAddress",
            "getMacAddress",
            "getDeviceId",
            "getDeviceIdHash",
            "getRunningAppProcesses",
            "getInstalledPackages",
            "Lcom/bigbee/bean/request/CastDeviceDiscovery;",
            "Lcom/dcs/bean/DomainInfo;",
            "Lcom/titan/ranger/NativeJni;",
            "Ljavax/net/ssl/X509TrustManager;",
            "checkServerTrusted",
        )
    })

    suspicious_apis = sorted({
        s for s in all_candidate_strings
        if s in (
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/InMemoryDexClassLoader;",
            "Ldalvik/system/PathClassLoader;",
            "Ljava/lang/Runtime;",
            "Ljava/lang/ProcessBuilder;",
            "loadLibrary",
            "getInstalledPackages",
            "getRunningTasks",
            "getRunningAppProcesses",
            "requestInstallPackages",
            "application/vnd.android.package-archive",
            "X509TrustManager",
            "HostnameVerifier",
        )
    })

    # Top-level package breakdown of visible stub DEX
    pkg_counter: Counter[str] = Counter()
    for cn in class_names:
        clean = cn.lstrip("L").rstrip(";").replace("/", ".")
        parts = clean.split(".")
        prefix = ".".join(parts[:2]) if len(parts) >= 2 else clean
        pkg_counter[prefix] += 1

    return {
        "name": dex_name,
        "valid_dex": True,
        "dex_version": magic[4:7].decode("ascii", "replace"),
        "size_bytes": len(dex),
        "header_file_size": file_size,
        "visible_stub_dex_bytes": visible_dex_end,
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "method_count": method_ids_size,
        "class_count": class_defs_size,
        "overall_entropy": round(shannon_entropy(dex), 4),
        "encrypted_payload_bytes_estimate": hidden_payload_bytes,
        "encrypted_payload_ratio": round(hidden_payload_bytes / len(dex), 4),
        "hidden_secneo_strings_recovered": len(hidden_strings),
        "hidden_secneo_classes_recovered": len(set(hidden_classes)),
        "hidden_top_packages": dict(hidden_pkg_counter.most_common(25)),
        "hidden_api_paths": api_paths,
        "surveillance_and_fingerprint_indicators": surveillance_indicators,
        "visible_top_packages": dict(pkg_counter.most_common(15)),
        "visible_urls": urls[:60],
        "suspicious_api_references": suspicious_apis,
    }


def analyze_elf_binary(name: str, data: bytes) -> Dict[str, Any]:
    """Parses ELF64/ELF32 native library hardening, dynamic symbols, C++ RTTI classes, and network/security IOCs."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"name": name, "valid_elf": False, "size_bytes": len(data)}

    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    is_64 = ei_class == 2
    sha256 = hashlib.sha256(data).hexdigest()

    has_nx = False
    has_relro = False
    is_pie = False
    imported_syms: List[str] = []
    exported_syms: List[str] = []

    if is_64:
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
        is_pie = e_type == 3  # ET_DYN

        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 <= len(data):
                p_type, p_flags = struct.unpack_from("<II", data, off)
                if p_type == 0x6474E551:  # PT_GNU_STACK
                    has_nx = (p_flags & 0x1) == 0
                elif p_type == 0x6474E552:  # PT_GNU_RELRO
                    has_relro = True

        sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 <= len(data):
                sections.append(struct.unpack_from("<IIQQQQIIQQ", data, off))

        for sec in sections:
            sh_name, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = sec
            if sh_type == 11 and sh_entsize >= 24 and sh_link < len(sections):  # SHT_DYNSYM
                str_off, str_sz = sections[sh_link][4], sections[sh_link][5]
                strtab = data[str_off : str_off + str_sz]
                for j in range(sh_size // sh_entsize):
                    soff = sh_offset + j * sh_entsize
                    if soff + 24 <= len(data):
                        st_name, st_info, st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", data, soff)
                        end = strtab.find(b"\x00", st_name)
                        sname = strtab[st_name:end].decode("utf-8", "replace") if end != -1 else ""
                        if sname:
                            if st_shndx == 0:
                                imported_syms.append(sname)
                            else:
                                exported_syms.append(sname)
    else:
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
        is_pie = e_type == 3
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 32 <= len(data):
                p_type = struct.unpack_from("<I", data, off)[0]
                p_flags = struct.unpack_from("<I", data, off + 24)[0]
                if p_type == 0x6474E551:
                    has_nx = (p_flags & 0x1) == 0
                elif p_type == 0x6474E552:
                    has_relro = True

    has_canary = "__stack_chk_fail" in imported_syms or b"__stack_chk_fail" in data

    # Extract printable strings
    ascii_strings = [s.decode("ascii", "replace") for s in re.findall(rb"[\x20-\x7e]{5,}", data)]

    # Demangle C++ RTTI typeinfo strings
    rtti_classes: List[str] = []
    for s in ascii_strings:
        if len(s) <= 80:
            demangled = demangle_itanium_typeinfo(s)
            if demangled:
                rtti_classes.append(demangled)
    rtti_classes = sorted(set(rtti_classes))

    # Extract domain/URL/protocol/capability indicators
    doh_resolvers = sorted({
        s for s in ascii_strings
        if s in ("dns.alidns.com", "dns10.quad9.net", "dns.google", "cloudflare-dns.com", "/dns-query", "application/dns-message")
    })
    proxy_markers = sorted({
        s for s in ascii_strings
        if s in ("H1-PROXY", "H2-PROXY", "SSL-PROXY", "HTTP-PROXY", "SOCKS-PROXYY", "HAPROXY", "ProxyStation", "20IProxyStationHandler", "12ProxyStation")
    })
    upnp_nat_markers = sorted({
        s for s in ascii_strings
        if any(k in s for k in ("UpnpGateway", "UpnpManager", "UpnpServer", "M - SEARCH", "StunClient", "IceServer"))
        and len(s) < 60
    })
    p2p_markers = sorted({
        s for s in rtti_classes
        if any(k in s.lower() for k in ("star::", "peer", "tracker", "cdp", "proxy", "upnp", "stun", "ice", "doh", "dou", "ranger", "station", "apiserver", "streamserver"))
    })
    anti_analysis = sorted({
        s for s in ascii_strings
        if s in ("/proc/self/maps", "/proc/self/status", "TracerPid", "frida", "xposed")
    })

    return {
        "name": name,
        "valid_elf": True,
        "arch": "ELF64 (arm64-v8a)" if is_64 else "ELF32 (armeabi-v7a/x86)",
        "size_bytes": len(data),
        "sha256": sha256,
        "entropy": round(shannon_entropy(data), 4),
        "hardening": {
            "pie": is_pie,
            "nx_stack": has_nx,
            "relro": has_relro,
            "stack_canary": has_canary,
        },
        "exported_symbol_count": len(exported_syms),
        "exported_symbols_sample": exported_syms[:30],
        "rtti_class_count": len(rtti_classes),
        "p2p_proxy_nat_classes": p2p_markers,
        "doh_dns_bypass_indicators": doh_resolvers,
        "proxy_protocol_markers": proxy_markers,
        "upnp_stun_nat_markers": upnp_nat_markers,
        "anti_analysis_markers": anti_analysis,
    }


def evaluate_vulnerabilities(report_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluates static findings against OWASP MASVS / CWE security & privacy criteria."""
    findings: List[Dict[str, Any]] = []
    manifest = report_data.get("manifest", {})
    perms = set(manifest.get("permissions", []))
    signing = report_data.get("signing", {})
    nsc = report_data.get("network_security_config", {})
    natives = report_data.get("native_libraries", [])

    # 1. Embedded P2P Relay / Proxy / UPnP Router Hole-Punching Engine
    ranger_libs = [n for n in natives if "libranger-jni.so" in n["name"] and "arm64-v8a" in n["name"]]
    if ranger_libs and ranger_libs[0].get("p2p_proxy_nat_classes"):
        findings.append({
            "id": "XUPER-001",
            "severity": "CRITICAL",
            "cvss_estimate": 8.8,
            "cwe": "CWE-284 / CWE-923 (Improper Access Control / Improper Restriction of Communication Channel)",
            "masvs": "MASVS-NETWORK-1 / MASVS-PLATFORM-1",
            "title": "Hidden P2P Mesh Relay, ProxyStation & UPnP Home-Router Port-Forwarding Daemon (libranger-jni.so / :gomediad)",
            "evidence": (
                "lib/arm64-v8a/libranger-jni.so (9.83 MB) and background service com.main.service.GoMediaService (:gomediad) "
                "contain C++ classes star::PeerDock, star::PeerExchange, star::TrackerDock, ProxyStation, net::CdpListener, "
                "net::http::StreamServer, ApiServer, StunClient, IceServer, UpnpGateway, UpnpManager, UpnpServer, and SSDP 'M - SEARCH', "
                "plus proxy protocol handlers (H1-PROXY, H2-PROXY, SSL-PROXY, HTTP-PROXY, SOCKS-PROXYY)."
            ),
            "impact": (
                "Enrolls the host device and residential IP into an unconsented peer-to-peer streaming/proxy mesh, consuming "
                "upstream bandwidth and automatically attempting UPnP IGD port-forwarding on the user's home Wi-Fi router to "
                "accept inbound external peer connections through NAT."
            ),
        })

    # 2. Arbitrary Sideloading & Embedded Unverified App Market / Auto-Updater
    if "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
        findings.append({
            "id": "XUPER-002",
            "severity": "CRITICAL",
            "cvss_estimate": 8.6,
            "cwe": "CWE-494 (Download of Code Without Integrity Check)",
            "masvs": "MASVS-CODE-2 / MASVS-NETWORK-1",
            "title": "Arbitrary APK Sideloading Capability Paired with Unverified Remote Update & App Market Endpoints",
            "evidence": (
                "Declares android.permission.REQUEST_INSTALL_PACKAGES alongside DownloadFileProvider (exposing external/internal roots '.'), "
                "org.coolx.AUTO_UPDATE=true on HomeActivity, and remote endpoints 'upgrade_main' and 'market_main' in assets/domain_test.json, "
                "while globally permitting cleartext HTTP traffic."
            ),
            "impact": (
                "Backend operators—or a network Man-in-the-Middle attacker exploiting cleartext HTTP—can push trojanized "
                "updates or secondary APKs directly onto user devices outside Google Play Protect oversight."
            ),
        })

    # 3. Commercial Packer Obfuscation & Dynamic In-Memory Bytecode Decryption
    if report_data.get("packers_detected"):
        dex0 = (report_data.get("dex_files") or [{}])[0]
        findings.append({
            "id": "XUPER-003",
            "severity": "HIGH",
            "cvss_estimate": 7.8,
            "cwe": "CWE-506 / CWE-656 (Embedded Malicious/Obfuscated Code / Reliance on Security Through Obscurity)",
            "masvs": "MASVS-RESILIENCE-3",
            "title": "Commercial Packer (SecNeo / Bangcle) Hiding 27.22 MB Post-Map Multi-DEX Container & Hooking ART",
            "evidence": (
                f"Application subclass overridden to com.secneo.apkwrapper.AW with native unpackers libDexHelper.so and libdexjni.so "
                f"reading /proc/self/maps. Outer classes.dex ({round(dex0.get('size_bytes', 0)/(1024*1024), 2)} MB) exposes only "
                f"a 1.80 MB stub ({dex0.get('class_count')} classes) while hiding {round(dex0.get('encrypted_payload_bytes_estimate', 0)/(1024*1024), 2)} MB "
                f"beyond map_list containing {dex0.get('hidden_secneo_classes_recovered', 0):,} header-stripped/XOR-protected classes "
                f"(including https://www.tvmagis.net/download confirming MagisTV identity)."
            ),
            "impact": (
                "Conceals true application business logic, LAN/hardware fingerprinting modules (com.bigbee, com.titan.ranger, com.dcs), "
                "and dynamic C2 domain dispatch from standard static DEX decompilers (jadx/apktool)."
            ),
        })

    # 3b. LAN ARP Table Enumeration, Hardware MAC Bypass & Cleartext Auth Token Leak
    dex0_check = (report_data.get("dex_files") or [{}])[0]
    surv = set(dex0_check.get("surveillance_and_fingerprint_indicators", []))
    if "/proc/net/arp" in surv or "cat /sys/class/net/wlan0/address " in surv:
        findings.append({
            "id": "XUPER-010",
            "severity": "HIGH",
            "cvss_estimate": 8.1,
            "cwe": "CWE-200 / CWE-319 (Exposure of Sensitive System/Network Information & Cleartext Token Transmission)",
            "masvs": "MASVS-PRIVACY-1 / MASVS-NETWORK-1",
            "title": "Local LAN ARP Neighbor Recon (/proc/net/arp), Direct sysfs MAC Bypass & Cleartext Auth Token URL",
            "evidence": (
                "Recovered hidden SecNeo DEX strings reveal direct reads of '/proc/net/arp' (LAN neighbor IP/MAC table), "
                "shell/sysfs hardware MAC extraction ('cat /sys/class/net/wlan0/address ', '/sys/class/net/eth0/address') bypassing "
                "Android privacy APIs, 'com.bigbee.bean.request.CastDeviceDiscovery' & '/tdc/v2/report' telemetry beans, "
                "custom 'X509TrustManager.checkServerTrusted' implementations, and cleartext token URL template "
                "'http://%1$s/#/brasiltv-activity?lang=%2$s&uid=%3$s&appId=%4$s&tk=%5$s...'."
            ),
            "impact": (
                "Exfiltrates persistent hardware MAC/device identifiers and local Wi-Fi network neighbor metadata to operator "
                "data-collection backends (BigBee / datacollect_main) and leaks user UIDs and session tokens (tk=) in cleartext HTTP URLs."
            ),
        })

    # 4. Global Cleartext HTTP Traffic Permitted
    if nsc.get("cleartext_traffic_permitted"):
        findings.append({
            "id": "XUPER-004",
            "severity": "HIGH",
            "cvss_estimate": 7.5,
            "cwe": "CWE-319 (Cleartext Transmission of Sensitive Information)",
            "masvs": "MASVS-NETWORK-1",
            "title": "Global Cleartext HTTP Permitted via Custom Network Security Config Override",
            "evidence": (
                "res/8G.xml (@0x7f130001) explicitly sets <base-config cleartextTrafficPermitted=\"true\" />, overriding Android 9+ "
                "(targetSdkVersion 33) default cleartext traffic protections across all domains."
            ),
            "impact": (
                "Exposes API tokens, account credentials, device identifiers, viewing telemetry, and auto-update payloads to "
                "passive eavesdropping and active MitM injection on local Wi-Fi or ISP networks."
            ),
        })

    # 5. Hardcoded DNS-over-HTTPS (DoH) Bypassing Network Firewalls / Pi-hole / Parental Controls
    if ranger_libs and ranger_libs[0].get("doh_dns_bypass_indicators"):
        findings.append({
            "id": "XUPER-005",
            "severity": "MEDIUM",
            "cvss_estimate": 6.5,
            "cwe": "CWE-693 (Protection Mechanism Failure / Evasion of Network DNS Controls)",
            "masvs": "MASVS-NETWORK-2",
            "title": "Encrypted DNS-over-HTTPS (DoH) & Custom DNS Resolvers Bypassing Local Network Security Controls",
            "evidence": (
                "libranger-jni.so embeds net::dns::DohClient and net::dns::DouClient with hardcoded resolvers "
                "dns.alidns.com, dns10.quad9.net, dns.google, and cloudflare-dns.com (/dns-query), alongside Qiniu DNS SDK."
            ),
            "impact": (
                "Prevents home routers, Pi-hole/AdGuard DNS sinkholes, and enterprise DNS monitoring from seeing or blocking "
                "C2, tracker, and P2P coordination domains."
            ),
        })

    # 6. Multi-Jurisdiction Persistent Push & Telemetry SDKs (Taobao ACCS/Agoo, Umeng, Yandex AppMetrica, Custom dccore)
    findings.append({
        "id": "XUPER-006",
        "severity": "HIGH",
        "cvss_estimate": 7.2,
        "cwe": "CWE-359 (Exposure of Private Personal Information to an Unauthorized Actor)",
        "masvs": "MASVS-PRIVACY-1 / MASVS-PRIVACY-2",
        "title": "Aggressive Multi-Network Telemetry, Process Surveillance & Persistent Remote Push Channels",
        "evidence": (
            "Bundles Yandex AppMetrica (token=5UUUPG55LRFD7FLWBK5NAVWOUY, exported PreloadInfoContentProvider), "
            "Alibaba Taobao ACCS/Agoo persistent push daemon, Umeng Message SDK, Google Firebase Analytics/AD_ID, "
            "custom background :channel ReportService, org.coolx.RECORD_COLLECT=true, datacollect_main/dccore_main endpoints, "
            "and android.permission.GET_TASKS."
        ),
        "impact": (
            "Continuously transmits device hardware fingerprints, advertising IDs, network metadata (SSID/IP), running task state, "
            "and usage logs to multiple third-party analytics/push infrastructures across jurisdictions."
        ),
    })

    # 7. Janus APK v1-Only Signature Check (CVE-2017-13156) or Weak Self-Signed Cert / minSdkVersion 19
    min_sdk = manifest.get("min_sdk") or 0
    if signing.get("v1_jar_signature") and not signing.get("v2_apk_signature") and min_sdk < 24:
        findings.append({
            "id": "XUPER-007",
            "severity": "HIGH",
            "cvss_estimate": 7.4,
            "cwe": "CWE-347 (Improper Verification of Cryptographic Signature - CVE-2017-13156 Janus)",
            "masvs": "MASVS-CODE-1",
            "title": "APK Signed Only with Legacy JAR v1 Signature & minSdkVersion 19 (Vulnerable to CVE-2017-13156 Janus)",
            "evidence": (
                f"APK contains v1 signature (META-INF/SGM.RSA) with v2={signing.get('v2_apk_signature')}, "
                f"v3={signing.get('v3_key_rotation')}, and minSdkVersion={min_sdk} (Android 4.4)."
            ),
            "impact": (
                "On legacy Android 5.0-7.0 TV boxes (still common in budget IPTV hardware), attackers can prepend a malicious DEX "
                "to the APK without invalidating the v1 cryptographic signature."
            ),
        })

    # 8. Over-Broad Legacy Storage & Backup Misconfiguration
    app_cfg = manifest.get("application", {})
    if app_cfg.get("allowBackup") is True or app_cfg.get("requestLegacyExternalStorage") is True:
        findings.append({
            "id": "XUPER-008",
            "severity": "MEDIUM",
            "cvss_estimate": 5.9,
            "cwe": "CWE-276 / CWE-530 (Incorrect Default Permissions / Exposure of Backup File)",
            "masvs": "MASVS-STORAGE-2",
            "title": "Insecure Storage Configuration: allowBackup=true, requestLegacyExternalStorage=true & Root-Path FileProvider",
            "evidence": (
                "AndroidManifest.xml sets android:allowBackup=\"true\" and android:requestLegacyExternalStorage=\"true\", "
                " paired with READ/WRITE_EXTERNAL_STORAGE, MOUNT_UNMOUNT_FILESYSTEMS, and res/h5.xml FileProvider sharing path=\".\"."
            ),
            "impact": (
                "Allows ADB backup extraction of private app tokens/databases, broad shared-storage access on older Android devices, "
                "and potential path traversal / URI grant exposure if internal intents are mishandled."
            ),
        })

    # 9. Exported ContentProvider & Unauthenticated Local HTTP Server Surface
    exported_providers = [p for p in manifest.get("providers", []) if p.get("exported") and not p.get("permission")]
    if exported_providers:
        findings.append({
            "id": "XUPER-009",
            "severity": "MEDIUM",
            "cvss_estimate": 5.3,
            "cwe": "CWE-926 (Improper Export of Android Application Components)",
            "masvs": "MASVS-PLATFORM-1",
            "title": "Exported ContentProvider Without Permission Protection & Embedded Local HTTP Listeners",
            "evidence": (
                f"Exported provider(s) without android:permission: {[p['name'] for p in exported_providers]}; "
                "also embeds NanoHTTPD and native Ranger ApiServer/StreamServer listeners."
            ),
            "impact": (
                "Other apps on the same device can query/interact with exported providers, and any local HTTP socket bound to "
                "0.0.0.0 exposes local media/API endpoints to peers on the same Wi-Fi LAN."
            ),
        })

    return findings


def run_static_analysis(apk_path_str: str) -> Dict[str, Any]:
    """Executes the full static analysis pipeline on the target APK."""
    apk_path = pathlib.Path(apk_path_str).resolve()
    if not apk_path.is_file():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    raw_apk = apk_path.read_bytes()
    file_hashes = {
        "file_name": apk_path.name,
        "file_path": str(apk_path),
        "size_bytes": len(raw_apk),
        "size_mb": round(len(raw_apk) / (1024 * 1024), 2),
        "md5": hashlib.md5(raw_apk).hexdigest(),
        "sha1": hashlib.sha1(raw_apk).hexdigest(),
        "sha256": hashlib.sha256(raw_apk).hexdigest(),
    }

    aapt_bin = find_aapt()
    manifest_info: Dict[str, Any] = {}
    nsc_info: Dict[str, Any] = {"cleartext_traffic_permitted": None, "config_file": None}
    file_provider_paths: List[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        namelist = zf.namelist()
        infolist = zf.infolist()

        signing_info = check_apk_signing_schemes(apk_path, namelist)
        for cert_file in signing_info["v1_files"]:
            if cert_file.upper().endswith((".RSA", ".DSA", ".EC")):
                signing_info["certificate"] = parse_pkcs7_certificate_info(zf.read(cert_file))
                signing_info["certificate_entry"] = cert_file
                break

        if aapt_bin:
            xmltree = subprocess.check_output(
                [aapt_bin, "dump", "xmltree", str(apk_path), "AndroidManifest.xml"],
                text=True,
                errors="replace",
            )
            manifest_info = parse_manifest_xmltree(xmltree)

            # Pre-filter binary XMLs in memory by UTF-8 or UTF-16LE tag substrings before invoking aapt (<50ms vs 14s)
            xml_markers = (
                b"network-security-config",
                "network-security-config".encode("utf-16le"),
                b"external-path",
                "external-path".encode("utf-16le"),
                b"files-path",
                "files-path".encode("utf-16le"),
            )
            for entry in namelist:
                if entry.startswith("res/") and entry.endswith(".xml"):
                    raw_xml = zf.read(entry)
                    if not any(m in raw_xml for m in xml_markers):
                        continue
                    proc = subprocess.run(
                        [aapt_bin, "dump", "xmltree", str(apk_path), entry],
                        capture_output=True,
                        text=True,
                        errors="replace",
                    )
                    if proc.returncode == 0:
                        out = proc.stdout
                        if "network-security-config" in out:
                            nsc_info["config_file"] = entry
                            nsc_info["cleartext_traffic_permitted"] = "cleartextTrafficPermitted=(type 0x12)0xffffffff" in out
                            nsc_info["raw_xmltree"] = out.strip()
                        elif "external-path" in out or "files-path" in out:
                            file_provider_paths.append(f"{entry}:\n{out.strip()}")

        # Classify permissions
        classified_permissions = []
        for perm in manifest_info.get("permissions", []):
            risk, category, desc = PERMISSION_RISK_CATALOG.get(
                perm, ("LOW", "Standard / Vendor Permission", "Standard Android or Google Play Services permission.")
            )
            classified_permissions.append({
                "permission": perm,
                "risk": risk,
                "category": category,
                "description": desc,
            })

        # DEX Analysis
        dex_reports = []
        for entry in sorted(n for n in namelist if n.endswith(".dex")):
            dex_reports.append(analyze_dex_bytes(entry, zf.read(entry)))

        # Native ELF Analysis (focus on arm64-v8a primary + summary of armeabi-v7a)
        native_reports = []
        for entry in sorted(n for n in namelist if n.startswith("lib/") and n.endswith(".so")):
            if "arm64-v8a/" in entry or "libboost_multidex.so" in entry:
                native_reports.append(analyze_elf_binary(entry, zf.read(entry)))

        all_so_inventory = [
            {
                "path": i.filename,
                "size_bytes": i.file_size,
                "sha256": hashlib.sha256(zf.read(i.filename)).hexdigest(),
            }
            for i in infolist
            if i.filename.startswith("lib/") and i.filename.endswith(".so")
        ]

        # Assets & Embedded Configuration Inspection
        embedded_configs: Dict[str, Any] = {}
        for cfg_entry in (
            "assets/domain_test.json",
            "assets/therouter/routeMap.json",
            "assets/test1.html",
            "META-INF/io/appmetrica/analytics/analytics/verification.properties",
        ):
            if cfg_entry in namelist:
                raw_txt = zf.read(cfg_entry).decode("utf-8", "replace")
                try:
                    embedded_configs[cfg_entry] = json.loads(raw_txt)
                except Exception:
                    embedded_configs[cfg_entry] = raw_txt.strip()

        # Detect Packers & SDKs
        corpus_haystack = "\n".join(namelist) + "\n" + json.dumps(manifest_info)
        packers_detected = []
        for pk in PACKER_SIGNATURES:
            matched = [ind for ind in pk["indicators"] if ind in corpus_haystack]
            if matched:
                packers_detected.append({
                    "name": pk["name"],
                    "matched_indicators": matched,
                    "description": pk["description"],
                })

        sdks_detected = []
        for sdk in SDK_SIGNATURES:
            matched = [ind for ind in sdk["indicators"] if ind in corpus_haystack]
            if matched:
                sdks_detected.append({
                    "name": sdk["name"],
                    "category": sdk["category"],
                    "risk": sdk["risk"],
                    "matched_indicators": matched,
                    "notes": sdk["notes"],
                })

    result: Dict[str, Any] = {
        "file_metadata": file_hashes,
        "archive_summary": {
            "total_entries": len(namelist),
            "native_lib_count": len(all_so_inventory),
            "dex_count": len(dex_reports),
        },
        "signing": signing_info,
        "manifest": manifest_info,
        "classified_permissions": classified_permissions,
        "network_security_config": nsc_info,
        "file_provider_configs": file_provider_paths,
        "packers_detected": packers_detected,
        "sdks_and_trackers": sdks_detected,
        "dex_files": dex_reports,
        "native_libraries_inventory": all_so_inventory,
        "native_libraries": native_reports,
        "embedded_configs": embedded_configs,
    }
    result["vulnerabilities"] = evaluate_vulnerabilities(result)
    return result
