---
description: Canonical instructions for AI coding assistants operating in xuper-tv-analyzer.
---

# AGENTS.md — AI Assistant Guide for `xuper-tv-analyzer`

This repository is a defensive Android APK binary and live **BlueStacks 5** network security analysis suite focused on auditing unofficial IPTV/streaming applications (such as **Xuper TV / MagisTV / BrasilIPTV**, e.g., `com.android.mgstv`).

## 1. Safety & Repository Hygiene Rules (Mandatory)

1. **Defensive Analysis Only:** Use this repository strictly for defensive reverse engineering, privacy auditing, vulnerability reporting, and network containment guidance (firewall rules, VLAN isolation, UPnP hardening). Never weaponize findings or bypass external service authentication.
2. **Never Commit Binaries or Captures:** Ensure `binaries/` (`.apk`, `.dex`, `.so`) and `output/` (`*.json`, `*.md`, `*.pcap`) remain untracked before running `git commit` or `git push`. Always verify staged files with `git diff --cached --name-only`.
3. **Credential & PII Redaction:** When inspecting live `logcat` or runtime `shared_prefs`, never expose user passwords, session tokens (`tk=`), or personal email addresses in reports or commits.

## 2. Environment & Tooling

- **Python:** Python 3.10+ (`pip install -r requirements.txt` installs `psutil` and `rich`).
- **External Android Tools (Auto-Discovered):**
  - `src/static_analyzer.py` searches `AAPT_PATH`, `PATH` (`aapt`), BlueStacks 5 (`C:\Program Files\BlueStacks_nxt\HD-Aapt.exe`), and Android SDK `build-tools`.
  - `src/network_analyzer.py` searches `ADB_PATH`, `PATH` (`adb`), BlueStacks 5 (`C:\Program Files\BlueStacks_nxt\HD-Adb.exe`), and Android SDK `platform-tools`.

## 3. Core Commands

```powershell
# Full pipeline: Static APK unpacking + Live BlueStacks capture + Markdown report
python analyze.py all --duration 20

# Static APK analysis only (auto-selects first *.apk in binaries/ if --apk omitted)
python analyze.py static
python analyze.py static --apk "binaries/target.apk"

# Live BlueStacks 5 host + Android ADB guest network capture
python analyze.py network --duration 30
python analyze.py network --package com.android.mgstv --duration 30

# Live Remote LAN Smart TV / Android TV Box capture (Wireless ADB + passive SSDP/mDNS)
python analyze.py network --tv-ip 192.168.50.130 --duration 20
python analyze.py all --tv-ip 192.168.50.130 --pull-apk --duration 20

# Rebuild output/SECURITY_REPORT.md from output/static_analysis.json & output/network_analysis.json
python analyze.py report
```

## 4. Codebase Architecture

- `analyze.py` — Unified CLI entrypoint and Rich terminal tables.
- `src/static_analyzer.py` — Pure-Python ZIP `APK Sig Block 42` (`v1`/`v2`/`v3`) verifier, PKCS#7/X.509 certificate parser, AAPT manifest/Network-Security-Config parser, **SecNeo/Bangcle post-`map_list` hidden multi-DEX string & class unpacker**, ELF64/ELF32 hardening & Itanium C++ RTTI demangler, and OWASP MASVS/CWE vulnerability evaluator.
- `src/network_analyzer.py` — BlueStacks 5 `HD-Player.exe` & `bluestacks.conf` discovery, ADB guest `dumpsys netstats detail` per-UID (`rx_bytes` vs `tx_bytes`) upload-ratio calculator, `/proc/net/*` UID socket mapper, optional root config extractor, and multi-threaded Windows host TCP/UDP flow classifier.
- `src/report_generator.py` — Generates `output/SECURITY_REPORT.md` from JSON telemetry.

## 5. Specialized Workflows (Skills)

When assisting users with analysis or reporting, consult the step-by-step runbooks in `.agents/skills/`:
- **`.agents/skills/apk-network-audit/SKILL.md`** — End-to-end procedure for running static APK unpacking, troubleshooting BlueStacks 5 ADB connectivity, capturing live traffic, and interpreting P2P/Proxy/DoH/Packer telemetry.
- **`.agents/skills/plain-language-report/SKILL.md`** — Procedure for translating technical JSON/Markdown telemetry into a clear, non-technical user decision guide (in English, Spanish, or the user's preferred language) comparing uninstall vs. isolated containment steps.
