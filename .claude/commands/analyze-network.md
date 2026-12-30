Capture and analyze live network traffic and Android ADB telemetry from a running BlueStacks 5 instance using `xuper-tv-analyzer`.

Follow `.agents/skills/apk-network-audit/SKILL.md` (Step 3 & Step 4):
1. Use `$ARGUMENTS` for custom `--duration` or `--package` options if provided (default: `python analyze.py network --duration 20`).
2. Run `python analyze.py network` (ensure host socket and localhost ADB access are permitted) followed by `python analyze.py report`.
3. Inspect `output/network_analysis.json`, focusing on:
   - Whether ADB connected to BlueStacks (`adb_connected`) and the app's Linux UID (`app_uid`).
   - Cumulative kernel `rx_bytes` vs. `tx_bytes` upload ratio (`uid_cumulative_traffic`) to detect covert P2P/proxy seeding.
   - Active DoH DNS bypasses (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`, `223.5.5.5`), cleartext HTTP (`port 80`), non-standard TCP control ports, and high-port `0.0.0.0` UDP socket swarms.
4. Summarize the live network behavior and recommended containment/firewall mitigations.
