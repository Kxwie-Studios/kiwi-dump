# Changelog

## v1.1.0

- Removed the 16-module hook-diff cap by probing `QueryWorkingSetEx` private executable pages across every loaded module and caching live reads, and added `WIPED_MODULE_HEADER`, `UNLINKED_PEB_MODULE`, `STAGED_UNBACKED_PE`, and cross-module IAT detour detection.
- Added thread start-address and live `RIP` forensics (`TH32CS_SNAPTHREAD` + `NtQueryInformationThread`) and `GetProcessMitigationPolicy` reporting (`DEP`, `ASLR`, `CFG`, `ACG`, `CIG`).
- Masked delay-import thunks and Windows 10/11 `DynamicValueRelocTable` (`DVRT`) loader patches during `.text` disk-vs-memory normalization to cut false positives on modern system DLLs.
- Hardened the Win32 tracer with pre-launch path validation, WOW64 rejection, `VirtualAlloc` + `VirtualProtect` interception for reflective unpackers, per-page `cur_prot | PAGE_GUARD` preservation, per-thread breakpoint/step tracking, a 16,384 re-arm budget, and clean debugger detachment on drop.
- Upgraded `ExportIndex` and IAT reconstruction to 4-pass multi-hop forwarder resolution, `api-ms-win-*` host mapping, export alias preservation, clustered primary `DIR_IAT` bounds, and `SizeOfHeaders` updates on `.kiwiiat` append.
- Added relocation-safe YARA rule generation (`scan --yara` and `/api/report/yara`) and baseline-vs-live snapshot diffing (`/api/baseline`, `/api/diff`).
- Hardened the local workstation server (`X-Frame-Options: DENY`, CSP, header-authenticated Blob downloads by artifact ID, URL decoding, 16-connection cap, post-`OpenProcess` path verification) and added byte-level hook diff highlighting, clickable branch navigation with history, live 64 KB hex/text search, and inline `Dump`/`Trace` controls to the UI.
- Added strict CLI flag validation and `--json` support for `trace` and `rebuild`.

## v1.0.0

- Initial release of `kiwi-dump` with local desktop workstation UI, CLI (`ps`, `scan`, `dump`, `trace`, `rebuild`), and Rust library.
- Added forensic scanner for unbacked executable/RWX regions, reflective PE headers, relocation-normalized disk-vs-memory `.text` inline hooks, and IAT detours.
- Added controlled Win32 Debug API tracer supporting EntryPoint (`ep`), explicit `--oep` (`INT3`), and multi-section `PAGE_GUARD` OEP capture (`oep`).
- Added Scylla-style ExportIndex (with forwarder resolution), x86_64 RIP-relative IAT thunk scanner + contiguous sweeper, `.kiwiiat` section synthesizer, raw-align and compact PE32+ unmapper, and live `pe-lens` verification.
- Added defensive process denylist refusing Windows credential and kernel/session processes.
