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

## Step 3: Execute Live BlueStacks 5 Network & Runtime Capture (Optional / When Emulator Is Running)

1. Determine the package name from `output/static_analysis.json` (`manifest.package`, default `com.android.mgstv`).
2. Ensure the user has BlueStacks 5 open with the target application actively streaming video.
3. Run the network capture (requires host process/socket visibility outside restricted sandboxes):
   ```powershell
   python analyze.py network --package <package_name> --duration 20
   ```
4. Inspect `output/network_analysis.json`:
   - **If `adb_connected` is `false`:** Tell the user they can enable **BlueStacks 5 -> Settings -> Advanced -> Android Debug Bridge (ADB)** for per-UID kernel traffic stats, while noting any `host_bluestacks_flows` already captured from `HD-Player.exe`.
   - **Check `uid_cumulative_traffic`:** Compare `tx_bytes` (uploaded) to `rx_bytes` (downloaded). Normal video streaming has a `1%–2%` TX/RX ratio; ratios above `10%–40%` confirm active upstream P2P/proxy relay.
   - **Check `host_bluestacks_flows` & `guest_uid_sockets`:** Flag DoH DNS bypasses (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`, `223.5.5.5:443`), cleartext HTTP (`port 80`), non-standard TCP control channels (e.g., high-port VPS connections), SSDP/UPnP (`239.255.255.250:1900`), and large clusters of `0.0.0.0` high-port UDP sockets.

## Step 4: Generate Technical Security Report

Compile the combined telemetry into `output/SECURITY_REPORT.md`:
```powershell
python analyze.py report
```
Review `output/SECURITY_REPORT.md` and present clear, evidence-backed conclusions and containment steps (disabling router UPnP, Guest Wi-Fi VLAN client isolation, revoking `Install Unknown Apps` / storage permissions, or Windows Firewall rules for `HD-Player.exe`).
