# Changelog

## v1.2.0

- Added process runtime profiling (`CLR`, `Chakra`, `V8`, `JVM`, `ShaderJIT`, `ATL`, `Native`) to separate expected JIT code heaps, ATL thunk pages, and CLR write-barrier self-patches into `INFO` (`runtime_noise`), eliminating false positives on clean Windows 11 processes (`powershell.exe`, `explorer.exe`, `SearchHost.exe`, `TextInputHost.exe` all scan `Clean 0/100`) while still flagging unbacked PE images, wiped headers, `gs:[0x60]` shellcode, and real hooks as `HIGH`.
- Added inline hook detour target decoding (`E9`, `E8`, `EB`, `FF 25`, `mov rax, imm64; jmp rax`, `push+ret`, and `ret` bypass patches) resolving exact destination module or unbacked address (`detour_target` / `detour_owner`), expanded DVRT masking to v1/v2 + CFG function pointers, skipped ring-0 `IMAGE_SUBSYSTEM_NATIVE` resource views, added PE security-directory hints on modules, and resolved `RIP` symbols on threads.
- Filtered `INFO` runtime noise and benign CLR self-patches out of generated YARA rules and snapshot diffs.
- Added `--args` support and a debugger event timeline (`trace_events`) to `kiwi-dump trace` and `/api/trace`.
- Redesigned the local workstation UI from the ground up into a dense 3-pane native desktop workbench (process rail, compact single-line telemetry/mitigations bar, dense tables with runtime-info toggle, and docked bottom Hex + symbol-annotated Disassembly / Hook Diff inspector).

## v1.1.0

- Removed the 16-module hook-diff cap by probing `QueryWorkingSetEx` private executable pages across every loaded module, matched `MEM_IMAGE` regions by `AllocationBase`, and added `WIPED_MODULE_HEADER`, `UNLINKED_PEB_MODULE`, `STAGED_UNBACKED_PE`, and cross-module IAT detour detection.
- Added thread start-address and live `RIP` forensics (`TH32CS_SNAPTHREAD` + `NtQueryInformationThread`) and `GetProcessMitigationPolicy` reporting (`DEP`, `ASLR`, `CFG`, `ACG`, `CIG`).
- Masked delay-import thunks and Windows 10/11 `DynamicValueRelocTable` (`DVRT`) loader patches during `.text` disk-vs-memory normalization.
- Hardened the Win32 tracer with pre-launch path validation, WOW64 rejection, `VirtualAlloc` + `VirtualProtect` interception for reflective unpackers, per-page `cur_prot | PAGE_GUARD` preservation, per-thread breakpoint/step tracking, a 16,384 re-arm budget, and clean debugger detachment on drop.
- Upgraded `ExportIndex` and IAT reconstruction to 4-pass multi-hop forwarder resolution, `api-ms-win-*` host mapping, export alias preservation, clustered primary `DIR_IAT` bounds, and `SizeOfHeaders` updates on `.kiwiiat` append.
- Added relocation-safe YARA rule generation (`scan --yara` and `/api/report/yara`) and baseline-vs-live snapshot diffing (`/api/baseline`, `/api/diff`).

## v1.0.0

- Initial release of `kiwi-dump` with local desktop workstation UI, CLI (`ps`, `scan`, `dump`, `trace`, `rebuild`), and Rust library.
- Added forensic scanner for unbacked executable/RWX regions, reflective PE headers, relocation-normalized disk-vs-memory `.text` inline hooks, and IAT detours.
- Added controlled Win32 Debug API tracer supporting EntryPoint (`ep`), explicit `--oep` (`INT3`), and multi-section `PAGE_GUARD` OEP capture (`oep`).
- Added Scylla-style ExportIndex, x86_64 RIP-relative IAT thunk scanner, `.kiwiiat` section synthesizer, PE32+ unmapper, and live `pe-lens` verification.
