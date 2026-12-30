Run a static binary and vulnerability analysis on the target Android APK using `xuper-tv-analyzer`.

Follow `.agents/skills/apk-network-audit/SKILL.md`:
1. If `$ARGUMENTS` provides a path to an `.apk`, pass `--apk "$ARGUMENTS"`; otherwise let `python analyze.py static` auto-detect the `.apk` in `binaries/`.
2. Run `python analyze.py static` and `python analyze.py report`.
3. Inspect `output/static_analysis.json` and `output/SECURITY_REPORT.md`.
4. Present a concise, evidence-based summary of cryptographic identity, commercial packers/hidden DEX findings, native `.so` capabilities (P2P, Proxy, UPnP, DoH, ELF hardening), dangerous permissions, and what malicious behaviors are confirmed vs. absent in this specific build.
