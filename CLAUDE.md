# CLAUDE.md — Claude Code Guide for `xuper-tv-analyzer`

@AGENTS.md

## Claude Code Quick Reference

### Slash Commands Available in This Repo
- `/project:analyze-apk` — Run static APK binary, packer, DEX, and native `.so` vulnerability analysis and summarize findings.
- `/project:analyze-network` — Capture live BlueStacks 5 network sockets and Android ADB per-UID upload/download telemetry.
- `/project:non-technical-report` — Generate a plain-language decision and mitigation guide for non-technical users (supports Spanish, English, or any requested language).

### Execution Notes for Claude Code
1. **Dependencies:** Verify `psutil` and `rich` are installed (`python -m pip show psutil rich` or `python -m pip install -r requirements.txt`).
2. **Live Capture Permissions:** `python analyze.py network` inspects host `HD-Player.exe` network sockets via `psutil` and invokes BlueStacks' `HD-Adb.exe` against `127.0.0.1:<adb_port>`; allow host network/process inspection if running in a sandboxed mode.
3. **Git Safety:** Before committing any changes, run `git status` and confirm nothing under `binaries/` or `output/` is staged.
