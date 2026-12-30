---
name: apk-network-audit
description: >-
  Run static Android APK reverse engineering and live BlueStacks 5 network traffic
  auditing using xuper-tv-analyzer. Use this skill whenever the user wants to analyze
  an APK in binaries/, inspect a running app in BlueStacks, check for covert P2P/proxy
  traffic or data harvesting, or generate SECURITY_REPORT.md.
---

# APK Binary & BlueStacks Network Security Audit Runbook

Follow these steps to execute a complete static and dynamic audit with `xuper-tv-analyzer`.

## Step 1: Verify Environment & Target APK

1. Confirm Python dependencies (`psutil`, `rich`) are installed:
   ```powershell
   python -m pip install -r requirements.txt
   ```
2. Check `binaries/` for the target `.apk` file (or use the `--apk` path provided by the user). If `binaries/` does not exist yet, create it and ask the user to place the `.apk` there (or pass `--apk`).

## Step 2: Execute Static Binary Analysis

Run the static analyzer:
```powershell
python analyze.py static
```
*(Pass `--apk "<path>"` if the APK is outside `binaries/`.)*

Inspect `output/static_analysis.json` for:
- **Packer & Hidden Bytecode (`dex_files`):** Check `packers_detected` (e.g., SecNeo/Bangcle `com.secneo.apkwrapper.AW`) and `hidden_secneo_classes_recovered` / `surveillance_and_fingerprint_indicators` (such as `/proc/net/arp`, `sysfs` MAC reads, `X509TrustManager`, or cleartext token URL templates).
- **Native Libraries (`native_libraries`):** Inspect ELF hardening (`pie`, `nx_stack`, `relro`, `stack_canary`) and reconstructed C++ RTTI classes (`p2p_proxy_nat_classes`, `doh_dns_bypass_indicators`, `proxy_protocol_markers`, `upnp_stun_nat_markers`).
- **Manifest & Permissions (`classified_permissions`, `network_security_config`):** Check `REQUEST_INSTALL_PACKAGES`, `GET_TASKS`, `MOUNT_UNMOUNT_FILESYSTEMS`, storage flags, and `cleartext_traffic_permitted`.
- **Distinguish Fact from Rumor:** Explicitly check whether `BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, `READ_CONTACTS`, `RECORD_AUDIO`, or `CAMERA` are absent so you do not overstate unverified malware claims.

## Step 3: Execute Live Network & Runtime Capture (BlueStacks 5 OR Remote LAN Smart TV)

1. Determine the package name from `output/static_analysis.json` (`manifest.package`, default `com.android.mgstv`).
2. Choose target mode:
   - **Local BlueStacks 5:**
     ```powershell
     python analyze.py network --package <package_name> --duration 20
     ```
   - **Remote Smart TV / Android TV Box on Local LAN (`--tv-ip`):**
     ```powershell
     python analyze.py network --tv-ip <PRIVATE_LAN_IP> --adb-port 5555 --package <package_name> --duration 20
     ```
     *(Never use ARP spoofing or offensive interception. `--tv-ip` validates RFC1918 private IPs, passively listens for UPnP/SSDP `239.255.255.250:1900` & mDNS `224.0.0.251:5353` broadcasts from the TV, and connects via official Wireless ADB. For Android 11+ Wireless Debugging pairing codes, pass `--pair-port <PORT> --pair-code <CODE>`. If `adb_status` is `unauthorized`, ask the user to press **Allow** on their TV screen; if `unreachable_or_disabled`, guide them to enable **Settings -> About -> Build (7x) -> Developer Options -> Network/Wireless Debugging**, and remind them to disable it after auditing. You can also pass `--pull-apk` with `all` to pull `base.apk` straight off the TV into `binaries/`.)*
3. Inspect `output/network_analysis.json`:
   - **If `adb_connected` is `false`:** For BlueStacks, tell the user to enable **BlueStacks 5 -> Settings -> Advanced -> Android Debug Bridge (ADB)** while noting any `host_bluestacks_flows` already captured from `HD-Player.exe`. For a remote TV, share the LAN probe (`ping_reachable`, `arp_mac_address`, `adb_tcp_port_open`) and `adb_status_detail`.
   - **Check `uid_cumulative_traffic`:** Compare `tx_bytes` (uploaded) to `rx_bytes` (downloaded). Normal video streaming has a `1%–2%` TX/RX ratio; ratios above `10%–100%+` confirm active upstream P2P/proxy relay (note that outbound STUN/ICE UDP hole-punching continues seeding even when router UPnP is disabled).
   - **Check `device_profile`, `installed_apk_sha256`, `appops_special_access` & `device_dns_configuration`:** Verify whether the on-device APK matches the static sample, whether `REQUEST_INSTALL_PACKAGES` is `allow`, and note outdated security patches or `test-keys` firmware.
   - **Check `host_bluestacks_flows`, `guest_uid_sockets` & `logcat_relevant_events`:** Flag DoH DNS bypasses (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`, `223.5.5.5:443`) bypassing local DNS/AdGuard, cleartext HTTP (`port 80`), non-standard TCP control channels (e.g., high-port VPS connections), exposed `0.0.0.0`/`::` LAN listeners, high-port UDP socket swarms, and `avc: denied` SELinux probing logs from `ranger`.

## Step 4: Generate Technical Security Report

Compile the combined telemetry into `output/SECURITY_REPORT.md`:
```powershell
python analyze.py report
```
Review `output/SECURITY_REPORT.md` and present clear, evidence-backed conclusions and containment steps (disabling router UPnP, Guest Wi-Fi VLAN client isolation, revoking `Install Unknown Apps` / storage permissions, or Windows Firewall rules for `HD-Player.exe`).
