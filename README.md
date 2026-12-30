# Xuper TV Binary & BlueStacks Network Security Analyzer

A lightweight, Python-based Android binary and live network security analysis toolkit built to audit unofficial Android IPTV/streaming applications (such as **Xuper TV / MagisTV / BrasilIPTV**, e.g. `com.android.mgstv`) both **statically** from an `.apk` file and **dynamically** while running inside **BlueStacks 5**.

---

## Key Capabilities

1. **Deep Static APK & Native Binary Analysis (`src/static_analyzer.py`)**
   - **Cryptographic Identity & Signing Audit:** Computes MD5/SHA-1/SHA-256 hashes, inspects ZIP `APK Sig Block 42` (`v1` JAR vs `v2`/`v3` APK Signing Schemes, checking for **CVE-2017-13156 Janus** exposure), and parses PKCS#7 / X.509 DER certificates in pure Python.
   - **Manifest & Network Security Config Inspection:** Uses BlueStacks' bundled `HD-Aapt.exe` (or Android SDK `aapt`) to extract `AndroidManifest.xml`, classify dangerous/anomalous permissions (`REQUEST_INSTALL_PACKAGES`, `GET_TASKS`, `MOUNT_UNMOUNT_FILESYSTEMS`, storage permissions), detect `cleartextTrafficPermitted="true"` overrides, and flag exposed `FileProvider` roots or unprotected exported components.
   - **Commercial Packer Detection & Hidden Multi-DEX Extraction:** Detects **SecNeo / Bangcle**, Qihoo 360 Jiagu, Tencent Legu, and iJiami packers, and statically unpacks ULEB128-verified MUTF-8 strings, hidden class hierarchies, API routes, and LAN/hardware fingerprinting indicators (`/proc/net/arp`, `sysfs` MAC bypasses, cleartext token templates) from post-`map_list` SecNeo multi-DEX containers.
   - **ELF64 / ELF32 Native `.so` Reverse Engineering:** Audits native library hardening (`PIE`, `NX` stack, `RELRO`, stack canaries), demangles Itanium C++ ABI RTTI classes (e.g., `star::PeerDock`, `ProxyStation`, `UpnpGateway`, `StunClient`, `net::dns::DohClient`), and identifies embedded P2P relays, proxy handlers, UPnP router port-forwarding, and DNS-over-HTTPS (DoH) resolvers.
   - **OWASP MASVS / CWE Vulnerability Mapping:** Produces severity-scored findings mapped to CWE IDs, OWASP MASVS controls, and CVSS v3.1 estimates.

2. **Live BlueStacks 5 Runtime & Network Traffic Analyzer (`src/network_analyzer.py`)**
   - **Zero-Config BlueStacks Discovery:** Automatically locates running BlueStacks 5 hypervisor processes (`HD-Player.exe`), parses `bluestacks.conf`, and connects via `HD-Adb.exe` (or standard `adb`).
   - **Android Kernel Per-UID Traffic Accounting:** Queries `dumpsys netstats detail` for the target app's exact Linux UID to measure cumulative downloaded (`RX`) vs. uploaded (`TX`) bytes/packets—exposing covert P2P/proxy upstream bandwidth consumption.
   - **In-Guest Process, Logcat & Socket Inspection:** Enumerates running app processes, granted runtime permissions, `logcat` events, `/proc/net/{tcp,tcp6,udp,udp6}` sockets, and (when root is enabled in BlueStacks) extracts decrypted runtime URLs/domains from `shared_prefs` and memory mappings.
   - **Host Hypervisor Flow Monitoring:** Continuously samples Windows TCP/UDP sockets owned by `HD-Player.exe`, performs parallel reverse-DNS enrichment, and classifies DoH DNS bypasses (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`, `223.5.5.5`), cleartext HTTP (`port 80`), SSDP/UPnP (`port 1900`), STUN/TURN, non-standard TCP control channels, and P2P UDP port swarms.

3. **Automated Markdown Security Report (`src/report_generator.py`)**
   - Compiles static and live network JSON telemetry into a structured vulnerability assessment at `output/SECURITY_REPORT.md`.

---

## Prerequisites

- **OS:** Windows 10/11 (recommended for live **BlueStacks 5** monitoring; static APK analysis also works anywhere Python + `aapt` are available).
- **Python:** Python **3.10+**
- **Android Tooling (at least one of the following):**
  - **BlueStacks 5** installed at the default path (`C:\Program Files\BlueStacks_nxt\`), which automatically provides both `HD-Aapt.exe` and `HD-Adb.exe` — **no Android Studio installation required**; **OR**
  - **Android SDK** (`aapt` and `adb` available in `PATH`, `ANDROID_HOME`, or `%LOCALAPPDATA%\Android\Sdk`).

---

## Installation

1. **Clone the repository:**
   ```powershell
   git clone https://github.com/jmaq-cr/xuper-tv-analyzer.git
   cd xuper-tv-analyzer
   ```

2. **(Optional) Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install Python dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```

---

## Usage Guide

### 1. Prepare Your Target APK (For Static or Full Analysis)

Create a `binaries/` folder in the project root and copy the `.apk` file you want to analyze into it (both `binaries/` and `output/` are excluded by `.gitignore` so APKs and personal network captures are never committed):

```powershell
mkdir binaries
copy "C:\Downloads\Xuper.apk" .\binaries\
```

*(Alternatively, pass `--apk "C:\path\to\your.apk"` to any command.)*

---

### 2. Scenario A — Analyze an APK File Only (No Emulator Needed)

Run static binary, manifest, certificate, hidden-DEX, and native `.so` vulnerability analysis without running the app:

```powershell
# Auto-detects the .apk placed inside binaries/
python analyze.py static

# Or specify an explicit APK path
python analyze.py static --apk "C:\path\to\target.apk"

# Generate the Markdown report from the static results
python analyze.py report
```

---

### 3. Scenario B — Analyze a Running Xuper TV Instance on BlueStacks 5

To capture real-time network flows, P2P UDP socket swarms, DoH connections, and Android kernel upload/download byte counters while the app runs:

1. **Enable ADB in BlueStacks 5** *(recommended for guest UID attribution and upload/download byte counters)*:
   - Open **BlueStacks 5 → Settings (⚙️) → Advanced**.
   - Turn **ON** **Android Debug Bridge (ADB)** and save changes.
2. **Launch Xuper TV inside BlueStacks 5** and play a live channel or VOD stream so its streaming and background P2P/telemetry engines are active.
3. **Run the live network analyzer** from PowerShell or Command Prompt:
   ```powershell
   # Monitor com.android.mgstv for 30 seconds
   python analyze.py network --duration 30

   # If analyzing a variant with a different Android package name:
   python analyze.py network --package com.msandroid.mobile --duration 30
   ```

> **Tip:** Even if ADB is disabled in BlueStacks settings, `network` mode will still automatically discover `HD-Player.exe` and capture all Windows host-level TCP/UDP flows from the emulator. Enabling ADB unlocks per-app Linux UID attribution, granted permission audits, `logcat` scraping, and exact kernel `RX`/`TX` upload ratio metrics.

---

### 4. Scenario C — Analyze a Smart TV / Android TV Box on Your Local Wi-Fi Network (`--tv-ip`)

You can audit an Android TV, Google TV, Fire TV, or Android TV Box running the app on your local network by providing its private LAN IP address:

1. **Enable ADB / Network Debugging on the TV** *(required for deep per-app upload/download metrics, process inspection, and on-TV APK hash verification)*:
   - On the TV, open **Settings → Device Preferences (or System) → About**, scroll to **Build**, and press **OK** 7 times on your remote until *Developer mode* is enabled.
   - Go back to **Developer Options** and turn **ON** **USB Debugging** / **Network Debugging** (or **Wireless Debugging** on Android 11+ Google TV—note the `IP:PORT` shown on screen).
2. **Run the analyzer pointing to your TV's IP** (and click **"Allow"** on your TV screen when the ADB authorization prompt appears):
   ```powershell
   # Standard Android TV / TV Box (default ADB port 5555)
   python analyze.py network --tv-ip 192.168.50.130 --duration 20

   # Android 11+ Google TV / Wireless Debugging with a dynamic port shown on TV screen
   python analyze.py network --tv-ip 192.168.50.130 --adb-port 39123 --duration 20

   # Pull the installed APK straight from the TV into binaries/ + run full static + live network + report!
   python analyze.py all --tv-ip 192.168.50.130 --pull-apk --duration 20
   ```
3. **Security Hygiene After Auditing:** Turn **OFF** *Network/Wireless Debugging* in the TV's Developer Options once your audit is finished so port `5555` is not left exposed on your LAN.

> **How Switched Wi-Fi LAN Visibility Works:** On a standard home Wi-Fi network, your router sends unicast internet packets directly to the TV (`192.168.50.130`) rather than copying every packet to your PC. Using `--tv-ip` solves this safely (without ARP spoofing) by querying the TV's own Android kernel via **Wireless ADB** (recovering exact per-app `RX`/`TX` upload ratios, live `wlan0`/`eth0` bitrates, installed APK `SHA-256` verification, `test-keys` firmware posture, `appops`, and sockets) while **passively** listening on LAN multicast (`239.255.255.250:1900` SSDP/UPnP and `224.0.0.251:5353` mDNS) for router port-forwarding attempts. If you *also* want full external destination IP/packet visibility for an unrooted Android 10+ TV without BlueStacks, temporarily connect the TV to **Windows Mobile Hotspot** on your PC so your PC acts as the TV's gateway.

---

### 5. Scenario D — Run the Complete Pipeline (Static + Live BlueStacks + Report)

With the `.apk` in `binaries/` and the app running in BlueStacks 5, run everything in a single command:

```powershell
python analyze.py all --duration 20
```

This automatically:
1. Runs static binary unpacking & vulnerability scoring on the APK (`output/static_analysis.json`).
2. Extracts the exact `package` name from `AndroidManifest.xml` and monitors the live BlueStacks 5 instance (`output/network_analysis.json`).
3. Builds the unified Markdown security assessment (`output/SECURITY_REPORT.md`).

---

## CLI Reference

```text
usage: analyze.py [-h] [--apk APK] [--package PACKAGE] [--tv-ip TV_IP]
                  [--adb-port ADB_PORT] [--pull-apk] [--duration DURATION]
                  [--output-dir OUTPUT_DIR]
                  [{all,static,network,report}]
```

| Argument / Flag | Default | Description |
| :--- | :--- | :--- |
| `mode` | `all` | Pipeline stage to run: `all`, `static`, `network`, or `report`. |
| `--apk <path>` | Auto-detect in `binaries/` | Path to the target `.apk` file. |
| `--package <name>` | Manifest package or `com.android.mgstv` | Android package name to inspect via ADB. |
| `--tv-ip <ip>` | `None` (uses local BlueStacks) | Private local LAN IP of an Android TV / Smart TV Box (e.g., `192.168.50.130`). |
| `--adb-port <port>` | `5555` | Wireless ADB TCP port on the target TV (use custom port for Android 11+ Wireless Debugging). |
| `--pair-port <port>` | `None` | Optional Android 11+ Wireless Debugging pairing port (used with `--pair-code`). |
| `--pair-code <code>` | `None` | Optional 6-digit pairing code for Android 11+ Google TV Wireless Debugging. |
| `--pull-apk` | `False` | Pull the installed `base.apk` directly from the ADB-connected TV/emulator into `binaries/`. |
| `--duration <sec>` | `16` | Duration (in seconds) to sample live guest, LAN multicast, or host network sockets. |
| `--output-dir <dir>` | `output` | Directory where JSON telemetry and `SECURITY_REPORT.md` are saved. |

### Custom Tool Paths (Environment Variables)
If BlueStacks or Android SDK tools are installed in a non-standard directory, you can override binary discovery via environment variables:
```powershell
$env:AAPT_PATH = "D:\CustomPath\aapt.exe"
$env:ADB_PATH  = "D:\CustomPath\HD-Adb.exe"
```

---

## Using with AI Coding Assistants (Gemini, Antigravity, Claude Code, Cursor, Codex)

This repository includes pre-configured agent instructions, progressive-disclosure skills, and slash commands so AI assistants can run static unpacking, monitor BlueStacks 5 traffic, interpret P2P/DoH/packer indicators, and generate technical or plain-language reports automatically:

| AI Tool | Auto-Loaded Context & Skills |
| :--- | :--- |
| **Google Antigravity & Gemini CLI** | `GEMINI.md`, `AGENTS.md`, and `.agents/skills/*/SKILL.md` (`apk-network-audit`, `plain-language-report`) |
| **Claude Code** | `CLAUDE.md` (imports `AGENTS.md`) + slash commands `/project:analyze-apk`, `/project:analyze-network`, `/project:non-technical-report` |
| **Cursor, Codex, Copilot, Windsurf** | `AGENTS.md` and `.agents/skills/*/SKILL.md` |

### Ready-to-Use Prompts

Open this repository in your AI assistant, drop an `.apk` into `binaries/` (and optionally start the app in BlueStacks 5), then ask:

- **Full Technical Audit (APK + Live BlueStacks):**
  > *"Analyze the APK in `binaries/` and capture live network traffic from my running BlueStacks 5 instance for 30 seconds. Summarize confirmed security risks vs. rumors."*
- **Static APK Audit Only:**
  > *"Run a static security audit on `binaries/` and check if the APK uses commercial packers, hidden P2P/proxy libraries, or invasive permissions."*  
  *(In Claude Code: `/project:analyze-apk`)*
- **Live BlueStacks Traffic Check:**
  > *"Monitor my running Xuper TV session on BlueStacks for 30 seconds and check how much data it is uploading and whether it bypasses DNS."*  
  *(In Claude Code: `/project:analyze-network --duration 30`)*
- **Live Smart TV / Android TV Audit over Local Wi-Fi:**
  > *"Analyze my TV running Xuper TV at 192.168.50.130 on my local network, verify if the installed APK matches our static sample, and check its upload ratio."*  
  *(In Claude Code: `/project:analyze-network --tv-ip 192.168.50.130 --duration 20`)*
- **Non-Technical / Family-Friendly Decision Guide (Any Language):**
  > *"Based on the analysis findings, create a non-technical report in Spanish explaining what is compromised and helping a regular user decide whether to uninstall the app or keep it isolated."*  
  *(In Claude Code: `/project:non-technical-report spanish`)*

---

## Output Files

All generated artifacts are stored in `output/` (git-ignored by default):

- **`output/static_analysis.json`** — Hashes, signing schemes, X.509 metadata, manifest components, classified permissions, recovered packer strings/classes, ELF64 hardening & C++ RTTI classes, and OWASP MASVS vulnerability records.
- **`output/network_analysis.json`** — BlueStacks host PIDs, ADB UID & cumulative `RX`/`TX` byte stats, active app processes, `logcat` indicators, and classified TCP/UDP socket flows with reverse DNS.
- **`output/SECURITY_REPORT.md`** — Human-readable Markdown vulnerability & network status report.

---

## Project Structure

```text
xuper-tv-analyzer/
├── analyze.py                 # Unified CLI entrypoint with Rich terminal summary tables
├── requirements.txt           # Minimal Python dependencies (psutil, rich)
├── README.md                  # Setup and usage documentation
├── AGENTS.md                  # Universal AI assistant instructions & safety rules
├── GEMINI.md                  # Gemini CLI / Google Antigravity execution notes
├── CLAUDE.md                  # Claude Code guide
├── .agents/
│   └── skills/                # Modular runbooks (apk-network-audit, plain-language-report)
├── .claude/
│   └── commands/              # Claude Code slash commands (/project:analyze-apk, etc.)
├── binaries/                  # [Git-ignored] Place target .apk files here
├── output/                    # [Git-ignored] Generated JSON telemetry & Markdown reports
└── src/
    ├── __init__.py
    ├── static_analyzer.py     # APK, AXML, PKCS#7, SecNeo DEX & ELF64/RTTI static engine
    ├── network_analyzer.py    # BlueStacks 5 host socket & Android ADB UID telemetry collector
    └── report_generator.py    # Markdown security assessment generator
```

---

## Troubleshooting

- **`ADB Connected: False` during `network` capture:**
  Open **BlueStacks 5 → Settings → Advanced → Enable Android Debug Bridge (ADB)**, note the localhost port shown (e.g., `127.0.0.1:5555`), and re-run `python analyze.py network`.
- **`aapt` not found during `static` analysis:**
  Ensure BlueStacks 5 is installed (`HD-Aapt.exe`) or install Android SDK Build-Tools and set `$env:AAPT_PATH`.
- **Testing inside an isolated environment:**
  Always perform dynamic analysis of untrusted third-party APKs inside an isolated emulator/VLAN without personal Google accounts, banking credentials, or shared host folders, and disable UPnP on your home router.

---

## Disclaimer

This toolkit is provided strictly for **defensive cybersecurity research, privacy auditing, and educational analysis** of software on devices and networks you own or are authorized to test. Do not commit proprietary or copyrighted APK binaries to public repositories.

## License

This project is licensed under the [MIT License](LICENSE).
