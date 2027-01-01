<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-dump logo" />
  <h1>kiwi-dump</h1>
  <p><strong>Windows PE32/PE32+ memory forensics scanner, Auto-OEP unpacker, and IAT rebuilder</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-dump?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-dump/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Native-style loopback workstation UI, CLI, and Rust library for defensive Windows PE32+ memory analysis. Separates expected JIT/runtime allocations (CLR, V8, Chakra, JVM, D3D WARP, ATL) from real implants, resolves inline hook detour destinations, masks Windows 10/11 DVRT and CFG loader patches, traces packed binaries to OEP via <code>VirtualProtect</code> + <code>VirtualAlloc</code> + <code>PAGE_GUARD</code>, rebuilds <code>.kiwiiat</code>, exports relocation-safe YARA rules, and validates output with <a href="https://github.com/Kxwie-Studios/pe-lens">pe-lens</a>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## What it does

`kiwi-dump` starts as a loopback desktop workstation (`127.0.0.1`) or runs headless from the CLI.

| Stage | Mechanism |
| --- | --- |
| Runtime-aware memory and thread scan | Detects loaded runtimes (`CLR`, `Chakra`, `V8`, `JVM`, `ShaderJIT`, `ATL`, `Native`) so clean Windows processes scan `Clean (0/100)` with JIT heaps and CLR write-barrier pages separated into `INFO`, while unbacked PE images, wiped headers, `gs:[0x60]` shellcode, unlinked PEB modules, active `Dr0`-`Dr3` hardware-breakpoint hooks (`HARDWARE_BREAKPOINT_HOOK`), unbacked call-stack return frames (`UNBACKED_CALL_STACK`), and suspicious threads alert `HIGH`. |
| Detour-resolving hook diffing | Relocates each on-disk PE via `DIR_BASERELOC`, masks IAT, delay-import, CFG dispatch pointers, and DVRT v1/v2 loader patches, skips ring-0 `IMAGE_SUBSYSTEM_NATIVE` resource views, classifies CLR self-patches as `INFO`, and decodes live `E9`/`E8`/`FF 25`/`mov rax, imm64; jmp rax` hooks to resolve exact detour target modules or unbacked addresses. |
| Auto-OEP tracing | Launches a target under `DEBUG_ONLY_THIS_PROCESS` (with optional `--args` and `--hwbp` `Dr0` mode) using `VirtualProtect`, `VirtualAlloc`, and `ntdll` (`NtProtectVirtualMemory`, `NtAllocateVirtualMemory`, `NtMapViewOfSection`) interception plus page-aligned `PAGE_GUARD` and Trap Flag re-arming (16,384 step budget), recording an ordered debugger event timeline and catching OEP in both in-image and reflective allocations. |
| IAT reconstruction and unmapping | Resolves 4-pass multi-hop export forwarders, `api-ms-win-*` API sets, and 1-to-3 hop IAT trampoline stubs (`E9`, `EB`, `FF 25`, `mov rax/r10/r11, imm64; jmp reg`, `push+ret`), scans both PE32+ RIP-relative and PE32 WOW64 thunks, synthesizes `.kiwiiat`, recalculates PE `CheckSum`, and validates through `pe_lens::analyze_bytes` (`v2.6.0`). |
| Diffing and YARA export | Pins a baseline scan to diff new executable allocations, protection escalations (`RW- -> RWX`), actionable hooks, and threads, and generates relocation-safe YARA rules from actionable findings only. |

### Workstation UI

Running `kiwi-dump` with no arguments (or `kiwi-dump ui`) binds `127.0.0.1` with a per-session `X-Kiwi-Dump-Token` header, `X-Frame-Options: DENY`, strict CSP, and a loopback `Host` allowlist. The UI uses a dense 3-pane desktop workbench layout: process rail on the left, compact single-line telemetry/mitigations bar and dense sortable tables (`Findings`, `Hooks`, `Memory`, `Modules`, `Threads`, `Trace & Unpack`, `Baseline Diff`) in the center with a toggle for filtered runtime/JIT info, and a docked bottom inspector showing side-by-side 16-byte hex + symbol-annotated x86_64 disassembly (with clickable branch targets, `Alt+Left`/`Alt+Right` navigation, and 64 KB hex/ASCII search) and byte-level disk-vs-live hook diffs.

### Defensive scope guard

`kiwi-dump` refuses Windows credential authorities, defender services, and kernel/session processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, `msmpeng.exe`, `mpdefendercoreservice.exe`, `sgrmbroker.exe`, PID `<= 4`), verifies the real executable path after `OpenProcess` via `QueryFullProcessImageNameW`, and rejects UNC network paths in `trace`.

## Usage

```bash
# Launch standalone desktop workbench
kiwi-dump

# List inspectable processes
kiwi-dump ps

# Run forensic scan (JSON, standalone HTML snapshot, or relocation-safe YARA rule)
kiwi-dump scan 4812
kiwi-dump scan 4812 --html report.html --yara sample.yar

# Dump a running process image (or an unbacked PE base) and rebuild .kiwiiat
kiwi-dump dump 4812 --out dumped.exe

# Launch a packed binary under the Win32 debugger, catch OEP, dump, and rebuild IAT
kiwi-dump trace packed.exe --mode oep --args "--test" --out unpacked.exe --json
kiwi-dump trace packed.exe --oep 0x1000 --hwbp --out unpacked.exe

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
