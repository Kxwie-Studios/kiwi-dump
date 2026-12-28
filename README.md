<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-dump logo" />
  <h1>kiwi-dump</h1>
  <p><strong>Windows x64 PE32+ memory forensics scanner, Auto-OEP unpacker, and IAT rebuilder</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-dump?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-dump/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Local workstation UI, CLI, and Rust library for defensive Windows PE32+ memory analysis. Flags unbacked executable pages, wiped or unlinked modules, suspicious thread start addresses, and relocation-normalized disk-vs-memory `.text` hooks. Traces packed binaries to OEP via `VirtualProtect` + `VirtualAlloc` + `PAGE_GUARD`, rebuilds `.kiwiiat`, exports relocation-safe YARA rules, and checks the result with <a href="https://github.com/Kxwie-Studios/pe-lens">pe-lens</a>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## What it does

`kiwi-dump` starts as a loopback desktop workstation UI (`127.0.0.1`) or runs headless from the CLI. It splits memory forensics into five stages:

| Stage | Mechanism |
| --- | --- |
| Live memory and thread scan | Walks `VirtualQueryEx` regions, all loaded modules via `QueryWorkingSetEx` private-page checks, `TH32CS_SNAPTHREAD` + `NtQueryInformationThread` start addresses and live `RIP`, and `GetProcessMitigationPolicy` (`DEP`, `ASLR`, `CFG`, `ACG`, `CIG`). |
| Hook diffing | Relocates each on-disk PE via `DIR_BASERELOC`, masks IAT, delay-import, and Windows 10/11 `DynamicValueRelocTable` (`DVRT`) loader patches, and disassembles remaining `.text` mismatches alongside cross-module IAT detours. |
| Auto-OEP tracing | Launches a target under `DEBUG_ONLY_THIS_PROCESS` with `VirtualProtect` and `VirtualAlloc` interception plus page-aligned `PAGE_GUARD` and Trap Flag re-arming (16,384 step budget) to catch unpacked transitions into either in-image sections or newly allocated regions. |
| IAT reconstruction and unmapping | Resolves 4-pass multi-hop export forwarders and `api-ms-win-*` API sets, scans x86_64 RIP-relative thunks (`FF 15`, `FF 25`, `48/4C 8B [rip+disp32]`), builds a clean `.kiwiiat` section, recalculates PE `CheckSum`, and validates through `pe_lens::analyze_bytes`. |
| Diffing and YARA export | Pins a baseline scan to diff new executable allocations, protection escalations (`RW- -> RWX`), hooks, and threads over time, and generates relocation-safe YARA rules by wildcarding x64 RIP-relative 32-bit displacements. |

### Workstation UI

Running `kiwi-dump` with no arguments (or `kiwi-dump ui`) binds `127.0.0.1` with a per-session `X-Kiwi-Dump-Token` header, `X-Frame-Options: DENY`, strict CSP, and a loopback `Host` allowlist. The UI has a process picker, process mitigation badges, clickable executable memory map, filterable module/memory views, byte-diffed inline hook and IAT hook tables, thread forensics, baseline snapshot diffing, symbol-annotated hex + disassembly with clickable branch navigation (`Alt+Left` / `Alt+Right`) and live 64 KB pattern search, inline dump/trace controls, and Blob export for YARA, HTML, JSON, and rebuilt `.exe` files.

### Defensive scope guard

`kiwi-dump` refuses Windows credential authorities, defender services, and kernel/session processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, `msmpeng.exe`, `mpdefendercoreservice.exe`, `sgrmbroker.exe`, PID `<= 4`), verifies the real executable path after `OpenProcess` via `QueryFullProcessImageNameW` to eliminate PID reuse races, and rejects UNC network paths in `trace`.

## Usage

```bash
# Launch standalone workstation window
kiwi-dump

# List inspectable processes
kiwi-dump ps

# Run forensic scan (JSON, standalone HTML report, or relocation-safe YARA rule)
kiwi-dump scan 4812
kiwi-dump scan 4812 --html report.html --yara sample.yar

# Dump a running process image (or an unbacked PE base) and rebuild .kiwiiat
kiwi-dump dump 4812 --out dumped.exe

# Launch a packed binary under the Win32 debugger, catch OEP, dump, and rebuild IAT
kiwi-dump trace packed.exe --mode oep --out unpacked.exe --json

# Offline memory-dump unmapper (Windows, Linux, and macOS)
kiwi-dump rebuild raw_mem.bin --oep 0x1000 --out fixed.exe --json
```

## Build and test

Requires Rust stable (`1.80+`).

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
