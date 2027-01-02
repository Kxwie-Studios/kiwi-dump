<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-dump logo" />
  <h1>kiwi-dump</h1>
  <p><strong>Runtime-aware Windows x64 memory forensics scanner, HWBP Auto-OEP unpacker, and IAT rebuilder</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-dump?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-dump/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Separates expected Windows 11 JIT/CLR/DVRT noise from real implants, catches packed OEPs via <code>ntdll</code> hooks and <code>Dr0</code> hardware breakpoints, resolves multi-hop IAT trampolines, and validates rebuilt PEs with <a href="https://github.com/Kxwie-Studios/pe-lens">pe-lens</a>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest">Download Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

<p align="center">
  <img src="./docs/preview.webp" alt="kiwi-dump desktop workbench scanning Windows 11 powershell.exe as Clean 0/100 with CLR runtime profiling, process rail, and docked Hex + symbol-annotated x86_64 disassembly" width="100%" />
</p>

## Why kiwi-dump

Naive memory scanners flag clean Windows 11 processes like `powershell.exe` and `explorer.exe` with dozens of false alerts from CLR write-barriers, V8/Chakra JIT pages, and Windows Dynamic Value Relocation Tables (DVRT). `kiwi-dump` profiles loaded runtimes first so expected JIT/loader patches drop into filterable `INFO` (`powershell.exe` scans `Clean 0/100`), while unbacked PEs, wiped headers, `Dr0`-`Dr3` hardware-breakpoint hooks, unbacked call stacks, and real inline detours alert `HIGH` with resolved detour destinations.

| Tool | Best for | Trade-off |
| --- | --- | --- |
| **PE-sieve / HollowsHunter** | Fast CLI process hunting and dumping across all PIDs | No interactive workbench UI or Auto-OEP debugger tracer |
| **x64dbg + Scylla** | Manual interactive unpacking of complex commercial protectors | Manual workflow, heavier setup |
| **`kiwi-dump`** | Zero-FP runtime-aware triage UI + automated HWBP/PAGE_GUARD OEP unpacking + `.kiwiiat` rebuild | Defensive user-mode scope only (no kernel driver); Windows x64 live scanning |

## Install

Download `kiwi-dump-windows-x86_64.exe` (or Linux `kiwi-dump-linux-x86_64` for offline `rebuild`) from [GitHub Releases](https://github.com/Kxwie-Studios/kiwi-dump/releases/latest), or install from source:

```bash
cargo install --git https://github.com/Kxwie-Studios/kiwi-dump.git --tag v1.3.0
```

## Quick start

```bash
# Launch standalone local desktop workbench (127.0.0.1, CSRF-protected)
kiwi-dump

# List inspectable processes and run a runtime-aware forensic scan
kiwi-dump ps
kiwi-dump scan 4812 --html report.html --yara sample.yar

# Dump a live process image and rebuild .kiwiiat (with 1-to-3 hop trampoline resolution)
kiwi-dump dump 4812 --out dumped.exe

# Trace a packed executable to OEP under Win32 debugger (or Dr0 hardware breakpoint mode)
kiwi-dump trace packed.exe --mode oep --args "--test" --out unpacked.exe --json
kiwi-dump trace packed.exe --oep 0x1000 --hwbp --out unpacked.exe

# Offline memory-dump unmapper (Windows, Linux, macOS)
kiwi-dump rebuild raw_mem.bin --oep 0x1000 --out fixed.exe --json
```

## How it works

| Stage | Mechanism |
| --- | --- |
| Runtime-aware memory & thread scan | Profiles `CLR`, `Chakra`, `V8`, `JVM`, `ShaderJIT`, `ATL`, and `Native` runtimes so clean Windows processes scan `Clean (0/100)` while flagging unbacked PE images, wiped headers, `gs:[0x60]` shellcode, unlinked PEB modules, `Dr0`-`Dr3` hardware-breakpoint hooks (`HARDWARE_BREAKPOINT_HOOK`), and unbacked call-stack return frames (`UNBACKED_CALL_STACK`). |
| Detour-resolving hook diffing | Relocates each on-disk PE via `DIR_BASERELOC`, masks IAT, delay-import, CFG dispatch pointers, and DVRT v1/v2 loader patches, classifies CLR self-patches as `INFO`, and decodes live `E9`/`E8`/`FF 25`/`mov rax, imm64; jmp rax` hooks to resolve exact detour target modules or unbacked addresses. |
| Auto-OEP tracing (`--hwbp` & `ntdll`) | Launches targets under `DEBUG_ONLY_THIS_PROCESS`, hooks `VirtualProtect`, `VirtualAlloc`, and `ntdll` (`NtProtectVirtualMemory`, `NtAllocateVirtualMemory`, `NtMapViewOfSection`) alongside `PAGE_GUARD` and Trap Flag re-arming, or arms a zero-`0xCC` `Dr0` hardware breakpoint staged via `ntdll!RtlUserThreadStart` (`--hwbp`). |
| IAT reconstruction & validation | Resolves 4-pass multi-hop export forwarders, `api-ms-win-*` API sets, and 1-to-3 hop IAT trampoline stubs (`E9`, `EB`, `FF 25`, `mov rax/r10/r11, imm64; jmp`, `push+ret`), handles both PE32+ and PE32 (WOW64) thunks, synthesizes `.kiwiiat`, and verifies output through `pe-lens` v2.6.0. |
| Baseline diff & YARA export | Pins a baseline scan to diff new executable pages, protection escalations (`RW- -> RWX`), hooks, and threads, and generates relocation-safe YARA rules from actionable findings only. |

### Defensive scope guard

`kiwi-dump` refuses Windows credential authorities, defender services, and kernel/session processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, `msmpeng.exe`, `mpdefendercoreservice.exe`, `sgrmbroker.exe`, PID `<= 4`), verifies the real executable path after `OpenProcess` via `QueryFullProcessImageNameW`, and rejects UNC network paths in `trace`.

## Build and test

Requires Rust `1.80+`.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
