Generate a plain-language, non-technical security and decision report from the latest `output/static_analysis.json` and `output/network_analysis.json` telemetry.

Follow `.agents/skills/plain-language-report/SKILL.md`:
1. If `output/static_analysis.json` does not exist yet, run `python analyze.py static` first.
2. Write the report in the language specified in `$ARGUMENTS` (default to English if unspecified; use Spanish if `$ARGUMENTS` mentions `es`, `spanish`, or `español`).
3. Clearly explain without technical jargon what is compromised, separate confirmed risks from unverified rumors, compare risk across device types (phone vs. PC emulator vs. dedicated TV Box), and provide step-by-step instructions for both uninstalling and keeping the app in strict network isolation.
