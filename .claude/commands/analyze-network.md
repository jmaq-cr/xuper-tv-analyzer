Capture and analyze live network traffic and Android ADB telemetry from either a running BlueStacks 5 instance or a Smart TV / Android TV Box on the local LAN (`--tv-ip <IP>`) using `xuper-tv-analyzer`.

Follow `.agents/skills/apk-network-audit/SKILL.md` (Step 3 & Step 4):
1. Use `$ARGUMENTS` for custom `--tv-ip`, `--adb-port`, `--pair-port`, `--pair-code`, `--duration`, or `--package` options if provided (default: `python analyze.py network --duration 20`, or `python analyze.py network --tv-ip <IP> --duration 20` when a TV IP is given).
2. Run `python analyze.py network` (ensure host socket and localhost/LAN ADB access are permitted) followed by `python analyze.py report`.
3. Inspect `output/network_analysis.json`, focusing on:
   - Whether ADB connected (`adb_connected`), the app's Linux UID (`app_uid`), and on remote TVs `device_profile`, `installed_apk_sha256`, and `appops_special_access`.
   - Cumulative kernel `rx_bytes` vs. `tx_bytes` upload ratio (`uid_cumulative_traffic`) to detect covert P2P/proxy seeding.
   - Active DoH DNS bypasses (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`, `223.5.5.5`), cleartext HTTP (`port 80`), non-standard TCP control ports, exposed `0.0.0.0`/`::` LAN listeners, and high-port UDP socket swarms.
4. Summarize the live network behavior and recommended containment/firewall mitigations (remind the user to disable TV Network/USB Debugging after auditing).
