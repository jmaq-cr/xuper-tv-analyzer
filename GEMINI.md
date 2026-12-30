---
description: Gemini CLI and Google Antigravity environment notes for xuper-tv-analyzer.
---

# GEMINI.md — Gemini & Antigravity Execution Notes

Follow the project architecture, CLI commands, and git-hygiene rules in `AGENTS.md`. In addition, observe these Gemini / Antigravity runtime behaviors:

## Sandbox vs. Host Execution (`run_command`)

- **Run Inside Sandbox (`BypassSandbox: false`):**
  - `python analyze.py static` (and `HD-Aapt.exe` manifest/resource dumps on workspace APKs)
  - `python analyze.py report`
  - All file edits, Python syntax checks (`python -m py_compile`), and local `git` staging/commits
- **Requires Host Network & Process Visibility (`BypassSandbox: true` when sandbox blocks host APIs):**
  - `python analyze.py network` (local BlueStacks 5) calls Windows IP Helper APIs (`psutil.net_connections` / `GetExtendedTcpTable` on `HD-Player.exe`), reads `C:\ProgramData\BlueStacks_nxt\bluestacks.conf`, and connects to the local BlueStacks ADB daemon (`127.0.0.1:5555` / `emulator-5554`).
  - `python analyze.py network --tv-ip <LAN_IP>` (remote Android TV / TV Box) connects over Wireless ADB (`<LAN_IP>:<port>`), runs ICMP/ARP reachability probes, and passively listens for SSDP/mDNS multicast packets on the local LAN.
  - Keep `static` and `report` steps separate from `network` so only the live capture command runs outside the sandbox.

## Shell Compatibility on Windows

- When the active shell is Windows PowerShell 5.1, avoid `&&` chaining; run commands on separate lines or with `;` and check exit codes.

## Available Project Skills

- Activate **`apk-network-audit`** (`.agents/skills/apk-network-audit/SKILL.md`) when asked to analyze an APK or monitor a live BlueStacks 5 session.
- Activate **`plain-language-report`** (`.agents/skills/plain-language-report/SKILL.md`) when asked to explain findings to non-technical users or help decide whether to keep or remove an app.
