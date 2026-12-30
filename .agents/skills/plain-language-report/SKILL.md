---
name: plain-language-report
description: >-
  Translate technical APK and network security findings from output/static_analysis.json
  and output/network_analysis.json into a clear, non-technical user decision report
  (in English, Spanish, or any requested language) helping everyday users understand
  what is compromised and decide whether to uninstall or isolate the app.
---

# Plain-Language User Security & Decision Report Runbook

Use this skill when the user asks for a non-technical explanation, an executive/family-friendly summary, or a decision guide on whether to keep or remove the analyzed streaming application.

## Inputs

Read the generated telemetry in `output/` (run `python analyze.py static` or `python analyze.py all` first if missing):
- `output/static_analysis.json`
- `output/network_analysis.json` (if live BlueStacks capture was performed)

## Report Structure & Guidelines

Write the report entirely in the **language requested by the user** (e.g., Spanish or English), avoiding unexplained jargon (`ELF64`, `RTTI`, `ULEB128`, `AXML`, `MASVS`). Replace technical terms with accurate everyday analogies:

1. **One-Sentence Verdict (Top Callout):**
   - State clearly what the app actually does in plain words (e.g., whether it acts as an unconsented internet relay/repeater using home upload bandwidth and scans local Wi-Fi neighbors, while clarifying whether banking-trojan/camera/SMS spying is absent in this specific file).
2. **What Is Confirmed vs. What Is Not Found (Fact vs. Rumor):**
   - **Confirmed Risks:** Explain upload/download byte ratios (comparing normal `1%–2%` streaming upload vs. observed P2P upload), home router automatic port-opening (*UPnP*), Wi-Fi neighbor discovery, unencrypted (*no padlock*) sessions, hardware fingerprinting, and remote update/app-install capabilities.
   - **Not Present in This Specific File:** Honestly list scary permissions that are **not** present (e.g., no SMS reading, no microphone/camera activation, no Contacts theft, no Accessibility screen takeover), while warning about fake modified clones online and future unverified updates.
3. **Risk Matrix by Device Type:**
   - **Personal Smartphone / Daily Tablet:** Unacceptable risk (co-located with banking, personal email, photos, mobile data).
   - **Primary Work/Personal PC (via BlueStacks):** High risk (shares PC network stack, consumes upstream bandwidth while open).
   - **Dedicated Secondary TV Box / Smart TV:** Controllable moderate-to-high risk *only* if isolated on a Guest Wi-Fi network.
4. **Clear Decision Flowchart & Action Checklists:**
   - **Option A — Uninstall (Recommended for personal devices):** Uninstall app, check for unfamiliar sideloaded apps, rotate any reused password, and reboot the home router (to clear temporary UPnP port forwards).
   - **Option B — Keep with Mandatory Quarantine Rules:**
     1. Dedicated TV device only (no personal Google account, banking, or private photos).
     2. Connect exclusively to **Guest Wi-Fi with Client Isolation**.
     3. Turn **OFF UPnP** on the home router.
     4. Deny **Storage/Files** and **Install Unknown Apps** permissions in Android Settings.
     5. Use throwaway credentials only.
     6. If running in BlueStacks on PC: completely exit BlueStacks from the system tray after watching, avoid shared Windows folders, and optionally restrict `HD-Player.exe` P2P ports in Windows Defender Firewall.

Save the generated user-facing guide in `output/` (e.g., `output/USER_GUIDE_EN.md` or `output/REPORTE_USUARIOS_ES.md`).
