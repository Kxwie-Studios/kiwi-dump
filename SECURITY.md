# Security Policy

`kiwi-dump` is built strictly for defensive PE32+ forensics, malware/packer triage, and incident response on processes and samples you own or are authorized to inspect.

## Scope guardrails

- Refuses inspection and dumping of Windows credential authorities and critical OS processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, PID `<= 4`).
- Local workstation UI binds only to `127.0.0.1`, checks the HTTP `Host` header against loopback origins, and requires a per-session `X-Kiwi-Dump-Token` header on all `POST` endpoints.

## Reporting issues

Report security bugs or PE parser crashes via GitHub Issues or email `lukas.seidl1304@icloud.com`.
